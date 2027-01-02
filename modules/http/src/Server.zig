// SPDX-License-Identifier: MIT

//! HTTP/1.1 server: request codec + serving loop (Phase 2), modeled after
//! Go `net/http`'s Server (minimal subset). No TLS — Caddy (or any reverse
//! proxy) terminates TLS and forwards plain HTTP/1.1.
//!
//! Layering mirrors the client: `h1.zig` stays the pure wire codec (request
//! head parse, chunked/Content-Length framing); `serveStream` is the
//! per-connection HTTP state machine over any `std.Io.Reader`/`Writer` pair —
//! fully socket-free, which is what the offline tests (and the future
//! `router`) use; `Server` adds the TCP listener, accept loop and threads.
//!
//! Concurrency model: **task-per-connection** (Go's thread-per-connection
//! shape, expressed with `std.Io`). `serve` accepts on the caller's thread
//! and spawns one concurrent task per connection into an `Io.Group` — with
//! `std.Io.Threaded` that is one OS thread per connection; if the Io cannot
//! run the task concurrently the connection is dropped and reported
//! (`Options.serve_inline_without_concurrency` serves it inline). The group is
//! awaited before `serve` returns, so no connection outlives it. The
//! handler runs on those connection tasks — it must be thread-safe if it
//! shares state. Concurrency *limiting* is deliberately out of scope (the
//! later `throttle` module); the kernel backlog is the only cap.
//!
//! Multicore accept engine (opt-in, `Options.accept_threads` > 1): bind N
//! listener sockets on the same address — each with SO_REUSEPORT
//! (`reuse_port`, forced on in this mode) — and run N independent accept
//! loops, each on its own OS thread pinned to a distinct core (Linux
//! `sched_setaffinity`; a best-effort no-op elsewhere). The kernel
//! load-balances incoming connections across the listeners
//! (nginx/glommio model), so there is zero cross-core accept contention and
//! no thundering herd on one listen queue — the shape an API gateway wants.
//! Each accept loop owns its own `Io.Group` (no shared-group contention);
//! `shutdown` drains all N. `accept_threads == 1` (the default) is the
//! classic single accept loop on the caller's thread, byte-for-byte
//! unchanged. io_uring is deliberately not used: its net vtable is
//! `Unavailable` in std 0.16.
//!
//! Timeout model: `read_timeout_ms` bounds every read *stall* (request head,
//! body, keep-alive idle); `request_timeout_ms` is a whole-request read
//! deadline from the request's first byte (Go ReadTimeout: head + body share
//! one budget, so a dribbling client cannot stretch a request forever);
//! `read_header_timeout_ms` (Go ReadHeaderTimeout) and `idle_timeout_ms` (Go
//! IdleTimeout) are absolute deadlines on the head and on the keep-alive
//! wait; `write_timeout_ms` bounds every write stall (a peer that stops
//! reading) and `response_timeout_ms` (Go WriteTimeout) the whole response.
//! A handler moves its own read/write deadline (`Request.setReadDeadline`,
//! `setWriteDeadline`, Go's ResponseController).
//! All of them are enforced through `std.Io` alone: each blocking read or
//! write arms a deadline, and one `Reaper` task per `serve` shuts down the
//! sockets whose deadline passed, at most a tick (a tenth of the shortest
//! timeout, 1..100 ms) late. An `Io` that cannot run that task concurrently
//! serves without timeouts.
//!
//! Hardening (Phase 2.1, ../SPEC.md) — built to face the
//! internet without a reverse proxy: the handler sees the socket peer
//! address and a per-connection request index (`Request.peerAddress` /
//! `Request.connRequestIndex`); `Options.on_connect` accepts or rejects a
//! connection right after accept (the mechanism for `abuseguard`'s per-IP
//! caps + bans; a reject closes the socket silently, see the option doc);
//! `Server.activeConnections()` exposes a thread-safe connection count;
//! size limits answer 431 (`max_header_bytes`), 414
//! (`max_request_line_bytes`) and 413 (`max_body_bytes` — an oversized
//! declared Content-Length is refused before the handler runs, a chunked
//! body is capped while streaming; a request body is never buffered). An
//! optional Go-ConnState-style `on_conn_state` callback observes
//! new/active/idle/closed transitions for metrics.
//!
//! Compression (Phase 2.2, ../SPEC.md): `Options.compression`
//! (null = off) enables negotiated gzip response compression. Eligible
//! responses — the request's Accept-Encoding admits gzip, the
//! content-type is on the allowlist, the body is worth it — are
//! compressed transparently (handler code unchanged), **streaming**:
//! handler bytes → gzip encoder (`std.compress.flate` raw deflate, framed
//! and CRC-32-checksummed by `gzip.Scratch`) → the existing
//! chunked framing (an explicit Content-Length is dropped from the wire,
//! like Go's gzip middleware / nginx — the byte count is still
//! enforced). `Vary: Accept-Encoding` goes on every response while
//! enabled. Negotiation/eligibility helpers live in `gzip.zig`.
//!
//! HTTP/2 (Phase 3.1, opt-in): with `Options.enable_h2c` a connection
//! that opens with the HTTP/2 client preface (RFC 9113 §3.3 prior
//! knowledge — the only cleartext path; RFC 9113 removed `Upgrade: h2c`)
//! is served by `h2_server.zig` through the same `Options.handler`;
//! everything else takes the HTTP/1.1 loop below unchanged.
//!
//! Bring-your-own-TLS (Phase 3.3): `serveStream` doubles as the
//! h1-over-provided-stream entry — a caller that terminates TLS itself
//! dispatches on the negotiated ALPN protocol (`http.protocolFromAlpn`,
//! RFC 7301) and hands the TLS connection's plaintext reader/writer either
//! here (`.http11`/`.unknown`) or to `h2_server.serveStream` (`.h2`); pass
//! the socket peer via `StreamOptions.peer` so `Request.peerAddress` keeps
//! working. The accept loop and `enable_h2c` detection are untouched by
//! this — they remain the cleartext path.

const std = @import("std");
const zl_options = @import("zl_options");
const testkit = @import("testkit");
const builtin = @import("builtin");
const http = @import("root.zig");
const h1 = @import("h1.zig");
const helpers = @import("helpers.zig");
const h2 = @import("h2.zig");
const h2_client = @import("h2_client.zig");
const h2s = @import("h2_server.zig");
const gzip = @import("gzip.zig");
const crc32 = @import("crc32");
const conneg = @import("conneg.zig");
const bufpool = @import("bufpool.zig");
const zeroize = @import("zeroize.zig");
const rebody = @import("rebody.zig");

/// Re-readable request body (opt-in): memory up to a threshold, then a
/// caller-supplied spool; see `rebody.zig`.
pub const RewindableBody = rebody.RewindableBody;
pub const RewindableBodyOptions = rebody.Options;
pub const BodySpool = rebody.BodySpool;
pub const SpoolSource = rebody.SpoolSource;
pub const RequestBodyTap = rebody.Tap;
pub const FileSpool = rebody.FileSpool;
// The branchless civil-from-days calendar, for the `Date` header. std has one
// too, and it walks a year at a time from 1970 -- see `formatHttpDate`.
const datefmt = @import("datefmt");
const netaddr = @import("netaddr");
const proxyproto = @import("proxyproto");
pub const tls_listener = @import("tls_listener.zig");

/// Whether the TLS listener is compiled in: `-Dhttp-tls` (CONVENTIONS §4.2),
/// default `true`, `false` under `-Dprofile=small`. Without it `tlsserver`
/// and the TLS stack behind it are not analysed or linked into a server, and
/// `Options.tls` has the type `?void`: a TLS configuration does not compile,
/// and `.tls = {}` is refused by `bind` with `error.InvalidOptions`.
/// `Options.tls` is a runtime value, so a server that never sets it still
/// carried the whole TLS server before this option (SPEC § Build options).
pub const tls_enabled: bool = zl_options.http_tls orelse switch (zl_options.profile) {
    .default => true,
    .small => false,
};
/// `Options.tls`'s payload: `tls_listener.Options`, or `void` without TLS.
pub const TlsOptions = if (tls_enabled) tls_listener.Options else void;
const TlsSession = if (tls_enabled) tls_listener.Session else NoTlsSession;

/// Stands in for `tls_listener.Session` in a build without TLS: never made
/// (the session pointer is always null there), so nothing here runs.
const NoTlsSession = struct {
    in_buf: []u8,
    out_buf: []u8,
    app_in: struct { reader: Reader },
    app_out: struct { writer: Writer },
    fn handshake(_: *NoTlsSession, _: *Reader, _: *Writer, _: []u8, _: []u8) error{Unsupported}!?[]const u8 {
        unreachable;
    }
    fn close(_: *NoTlsSession) void {
        unreachable;
    }
    fn early(_: *NoTlsSession) StreamOptions.Early {
        unreachable;
    }
    fn destroy(_: *NoTlsSession) void {
        unreachable;
    }
};
const held_mod = @import("held.zig");
/// Long-lived responses (see `held.zig`): Go's `Request.Context().Done()` +
/// `context.AfterFunc` (`PeerWatch`) and a response held open and fed from
/// other threads (`Hold`).
pub const PeerWatch = held_mod.PeerWatch;
pub const Hold = held_mod.Hold;
pub const GoneHook = held_mod.GoneHook;
pub const PeerWatchError = held_mod.StartError;
/// A tunnel whose handler has returned (`Upgraded.leave`).
pub const LeftTunnel = @import("left_tunnel.zig").LeftTunnel;
const flate = std.compress.flate;
const net = std.Io.net;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const Server = @This();

io: std.Io,
gpa: std.mem.Allocator,
options: Options,
/// Listener #0 — bound in both modes; `boundAddress` reports its address.
listener: ?net.Server,
/// Additional SO_REUSEPORT listeners #1..N-1 for the multicore accept
/// engine (`Options.accept_threads` > 1); empty in the single-listener
/// default. Heap-owned, freed in `deinit`.
aux_listeners: []net.Server,
/// Tracks the per-connection tasks of the single-listener path; awaited
/// before `serve` returns. In the multicore path each accept thread owns
/// its own group instead.
group: std.Io.Group,
/// How many tasks of `group` run.
running: Running = .{},
/// While `serve` runs the multicore engine: its threads, each with the
/// connections it accepted.
accepting: []AcceptThread = &.{},
/// Enforces the read/write timeouts of every connection (see `Reaper`).
reaper: Reaper,
/// Connections currently admitted and being served (see
/// `activeConnections`). Atomic: touched by the accept loop and every
/// connection task.
active_conns: std.atomic.Value(usize),
/// Set by `shutdownGraceful`/`close`: every connection closes at its next
/// request boundary (h1) or once its streams are done (h2, after GOAWAY).
draining: std.atomic.Value(bool) = .init(false),
/// Set by `close` before it sweeps: a connection that registers behind the
/// sweep ends at its first wait.
closed: std.atomic.Value(bool) = .init(false),
/// Set by `endServing`: what breaks now was broken here.
ended: std.atomic.Value(bool) = .init(false),
/// `setKeepAlivesEnabled`: off answers every request `Connection: close`.
keep_alives: std.atomic.Value(bool) = .init(true),
/// Every live socket connection, for `shutdownGraceful` and `close`.
registry: Registry = .{},
/// The Zig error name behind the most recent `BadAddress`/`ListenFailed`
/// from `bind` — see `bindErrorName`. Same shape as `probe.ConnectOutcome.
/// err_name`: `std.Io.net` reports an `anyerror`, not an errno, so there is
/// no numeric code to carry, only `@errorName`'s static string. Null before
/// the first failing `bind` call and after a successful one.
last_bind_error: ?[]const u8,

/// Called once per request, from the connection's thread. Errors turn into
/// a 500 when nothing was sent yet, otherwise the connection is closed.
pub const Handler = *const fn (*Request, *ResponseWriter) anyerror!void;

/// `Options.proxy_protocol`. Anyone can write a PROXY line, so a header is
/// honored only from `trusted` peers (go-proxyproto's and nginx's rule): from
/// any other peer it is `proxyproto.ReadError.UntrustedPeer`, the connection
/// is dropped and `on_error` hears `request_refused` with that error and
/// status 0. A LOCAL command, an UNSPEC family and a non-TCP family leave the
/// socket peer as it is.
pub const ProxyProtocol = struct {
    /// Peers allowed to send a header. EMPTY TRUSTS NOBODY.
    trusted: []const netaddr.Prefix,
    /// A connection without a header is refused (`error.Missing`). True by
    /// default: with `false`, a trusted peer's first request bytes are
    /// examined as a candidate header (see `proxyproto.read`).
    required: bool = true,
};

/// Verdict of an `on_connect` hook.
pub const ConnDecision = enum { accept, reject };

/// Accept hook — see `Options.on_connect`.
pub const OnConnectFn = *const fn (?*anyopaque, peer: net.IpAddress) ConnDecision;

/// Connection lifecycle phases, mirroring Go net/http's `ConnState`:
/// `.new` when serving starts (right after admission), `.active` once a
/// request head has arrived, `.idle` between keep-alive requests, `.closed`
/// when the connection is done. Rejected connections fire nothing.
pub const ConnState = enum { new, active, idle, closed };

/// Lifecycle observer — see `Options.on_conn_state`. `peer` is null only
/// when driven socket-free (`serveStream` without `StreamOptions.peer`).
pub const ConnStateFn = *const fn (?*anyopaque, peer: ?net.IpAddress, state: ConnState) void;

/// Why a socket-served connection ended — `ConnSummary.end`.
pub const ConnEnd = enum {
    /// The connection ended without a fault: the peer closed it, a
    /// `Connection: close` / `max_requests_per_conn` / drain ended it, or an
    /// h2 session finished (GOAWAY). A request answered with an error status
    /// is still an answer, not an `errored` end.
    normal,
    /// A deadline cut it off — the same event `on_error` reports as
    /// `ErrorKind.timed_out` (read/idle/head/body/write/response stall, the
    /// h2c lifetime cap).
    timed_out,
    /// The socket failed under the connection (reset, broken pipe …) and no
    /// deadline was involved.
    errored,
    /// Admitted by `on_connect` but never served: no working memory for it, or
    /// no task to run it on. `requests` is 0.
    refused,
};

/// Which deadline ended a connection — `ConnSummary.timeout_phase`. The same
/// distinction `on_error` makes in its `ErrorKind.timed_out` error name.
pub const TimeoutPhase = enum {
    /// Nothing arrived while waiting for a request: the keep-alive idle wait
    /// (`error.IdleTimeout`) or a first request that never started
    /// (`error.NoRequestTimeout`). Also what an HTTP/2 connection that stalls
    /// or exceeds its lifetime cap reports (`error.ReadTimeout`; h2 has no
    /// body phase at the connection level), and a connection handed to its
    /// handler (`Request.upgraded`: a WebSocket) whose read ran into a clock
    /// the handler set (`error.ReadTimeout` as well).
    idle,
    /// The request head did not complete in time (`error.HeadTimeout`). Over
    /// HTTP/2: a header block that stayed open for `h2_limits.head_timeout`.
    head,
    /// The request body stalled or ran past its deadline (`error.BodyTimeout`).
    body,
    /// The peer stopped reading the response (`error.WriteTimeout`), or the
    /// whole-response deadline passed (`error.ResponseTimeout`).
    write,
};

/// What `Options.on_conn_closed` is told about one finished connection.
pub const ConnSummary = struct {
    /// The remote address; null only if unknown.
    peer: ?net.IpAddress,
    /// Requests of this connection whose first byte arrived (h1) or HTTP/2
    /// streams handed to the handler; a request refused before the handler
    /// ran still counts. 0 for a connection that sent nothing.
    requests: u64,
    /// Monotonic time from the start of serving to the end, nanoseconds.
    duration_ns: u64,
    end: ConnEnd,
    /// Which deadline ended the connection; set exactly when `end ==
    /// .timed_out`, null otherwise. Lets an observer join the summary with
    /// `on_error`'s timeout without keeping state between the two hooks.
    timeout_phase: ?TimeoutPhase = null,
};

/// Connection summary observer — see `Options.on_conn_closed`.
pub const ConnClosedFn = *const fn (?*anyopaque, summary: ConnSummary) void;

/// What `Options.on_error` is told about — the failures Go's `Server.ErrorLog`
/// reports, plus the requests refused before a handler ran.
pub const ErrorKind = enum {
    /// The handler returned `err`. A 500 went out, or — when the head was
    /// already on the wire — the connection was cut.
    handler_failed,
    /// The request was refused for what the client sent, as a rule before a
    /// handler ran: a malformed or oversized head, a bad version, a body over
    /// a cap … `err` is one of `RefusedError`, `status` what was answered; 0
    /// where HTTP/2 or HTTP/3 reset the stream instead. Once for a request.
    /// A connection turned away before its first request (`proxy_protocol`, a
    /// TLS handshake that failed) is reported with this kind as well: then
    /// `err` is of `proxyproto` or `tlsserver`, and `status` 0.
    request_refused,
    /// The server could not serve a request it accepted: no working memory
    /// (503), no memory for a body collected over HTTP/2 or HTTP/3 (413,
    /// `error.OutOfMemory`), the response framing broke after the handler (500), or — `err`
    /// set, status 0 — no task could be spawned for an accepted connection
    /// and it was dropped (`Options.serve_inline_without_concurrency`).
    server_failed,
    /// `accept` failed with `err`: a transient error (the loop keeps
    /// accepting, after a short back-off on resource exhaustion) or a fatal
    /// one (`serve` returns).
    accept_failed,
    /// A socket-served connection was cut off at a timeout; once per
    /// connection, after it ended, with the peer. `err` names the phase:
    /// `NoRequestTimeout` (connected, never sent a request byte),
    /// `IdleTimeout` (keep-alive wait), `HeadTimeout` (head trickled past
    /// `read_header_timeout_ms` / `request_timeout_ms` / the stall bound),
    /// `BodyTimeout` (request body), `WriteTimeout` (the peer stopped
    /// reading), `ResponseTimeout` (`response_timeout_ms`), `ReadTimeout`
    /// (an h2 connection's read). What a server facing the internet logs and
    /// bans on (slowloris, slow readers). Added 2026-10-31.
    timed_out,
    /// HTTP/2: the client broke the rules of the connection, or went past a
    /// limit that protects it (a flood of resets is `EnhanceYourCalm`), and it
    /// ended with a GOAWAY of ours. `err` is one of `h2.Error`, whose code
    /// `h2.errorCode` gives; `status` 0. Once for a connection, and the last
    /// of it but for what its handlers still fail with. (HTTP/3 tells how each
    /// connection ended in a hook of its own, `http3.Admission.gone_why`.)
    /// Added 2027-01-02.
    connection_violated,
    /// HTTP/2: the client broke the rules of one stream, which was reset; the
    /// connection goes on. `err` and `status` as above. A client can do so
    /// again and again: at most `h2_limits.max_reset_streams` times, plus one,
    /// on one connection, which then ends as `connection_violated`. Added
    /// 2027-01-02.
    stream_violated,
};

/// What a client did that had its request refused: the `err` of
/// `ErrorKind.request_refused`, the same names over HTTP/1.1, HTTP/2 and
/// HTTP/3. Nothing of the request is in it. A head can break several rules;
/// the name is then one of them. Names may be added. What the HTTP/2 layer finds
/// by itself ends a stream or the connection, and has a name of `h2.Error`: a
/// header block that is too large is `connection_violated`, trailers that do not
/// end the stream are `stream_violated`.
pub const RefusedError = error{
    /// Its head has more octets, or more fields, than are taken (431). Over
    /// HTTP/3 with status 0: a head that had to wait for the table of QPACK
    /// with more octets than are kept for that.
    HeadTooLarge,
    /// Its head breaks the protocol's rules, in a way none of the names here
    /// says better (400, or a reset).
    MalformedHead,
    /// HTTP/3: the stream ended before a whole head (a reset).
    IncompleteHead,
    /// A version of HTTP/1 other than 1.0 and 1.1 (505).
    UnsupportedVersion,
    /// The request line is above `Options.max_request_line_bytes`, or the path
    /// above `max_normalized_path` (414).
    TargetTooLong,
    /// A target that its method may not have: `*` but for OPTIONS, neither a
    /// path nor a URL of http or https, an authority that is none (400, or a
    /// reset).
    BadTarget,
    /// A NUL in the path, `%00` included (400).
    ForbiddenPath,
    /// No Host, and no authority in its place (400; over HTTP/3 a reset.
    /// HTTP/2 serves it).
    MissingHost,
    /// Host and the authority of the target differ (400, or a reset).
    HostMismatch,
    /// HTTP/1.1: a transfer coding other than `chunked` alone, or any in
    /// HTTP/1.0 (400).
    UnsupportedTransferEncoding,
    /// HTTP/1.1: `Content-Length` beside `Transfer-Encoding` (400).
    AmbiguousBodyLength,
    /// The body has more or fewer octets than declared (400, or a reset).
    BodyLengthMismatch,
    /// HTTP/1.1: the chunks of the body, or the trailers behind it, could not
    /// be read (400).
    MalformedBody,
    /// HTTP/2, HTTP/3: trailers that break the rules, or where none may be (a
    /// reset).
    MalformedTrailers,
    /// HTTP/3: trailers above the limit of a field section (a reset).
    TrailersTooLarge,
    /// A body above the limit, declared or sent (413). Over HTTP/2 and HTTP/3
    /// also one of several that are above it together.
    BodyTooLarge,
    /// A gzip body above `Options.max_decompressed_request_bytes` once it is
    /// decoded (413).
    DecompressedBodyTooLarge,
    /// A content coding that is not decoded here (415).
    UnsupportedContentEncoding,
    /// HTTP/3: a request that is not safe to repeat, sent as early data (425).
    UnsafeEarlyData,
    /// HTTP/2, HTTP/3: a CONNECT where the server takes none, or that its
    /// handler answered with success without opening a tunnel (501).
    TunnelNotServed,
    /// HTTP/2, HTTP/3: an extended CONNECT for a protocol that the server does
    /// not take (501, or a reset where it takes none).
    UnsupportedConnectProtocol,
    /// HTTP/3: a datagram for a request that has none (a reset).
    UnexpectedDatagram,
};

/// What HTTP/1.1 answers for each name; those of the other protocols alone
/// have here what they would be.
fn refusedStatus(why: RefusedError) u16 {
    return switch (why) {
        error.HeadTooLarge, error.TrailersTooLarge => 431,
        error.UnsupportedVersion => 505,
        error.TargetTooLong => 414,
        error.BodyTooLarge, error.DecompressedBodyTooLarge => 413,
        error.UnsupportedContentEncoding => 415,
        error.UnsafeEarlyData => 425,
        error.TunnelNotServed, error.UnsupportedConnectProtocol => 501,
        error.MalformedHead,
        error.IncompleteHead,
        error.BadTarget,
        error.ForbiddenPath,
        error.MissingHost,
        error.HostMismatch,
        error.UnsupportedTransferEncoding,
        error.AmbiguousBodyLength,
        error.BodyLengthMismatch,
        error.MalformedBody,
        error.MalformedTrailers,
        error.UnexpectedDatagram,
        => 400,
    };
}

/// Failure observer — see `Options.on_error`. `err` is null only for a
/// `server_failed` that has none; `status` is 0 where none was sent. `peer`
/// is null for `accept_failed` and socket-free serving. Runs on the
/// connection's task or, over HTTP/2 and HTTP/3, on that of the handler, with
/// no lock held, after the fact: it cannot change the answer.
pub const ErrorFn = *const fn (ctx: ?*anyopaque, kind: ErrorKind, err: ?anyerror, status: u16, peer: ?net.IpAddress) void;

/// Out of line so the serving frame (`frame_probe`) pays one null check, not
/// the call, on the paths that never fail.
noinline fn fireError(hook: ?ErrorFn, ctx: ?*anyopaque, kind: ErrorKind, err: ?anyerror, status: u16, peer: ?net.IpAddress) void {
    if (hook) |h| h(ctx, kind, err, status, peer);
}

/// Where a connection's per-request working memory comes from, when the
/// caller would rather **lend** it than own it.
///
/// ## Why this exists
///
/// `StreamBuffers` is otherwise the caller's for the whole connection, and
/// for a server holding many connections open that is most of what it costs.
/// Measured on this repo's own bench box, a TLS connection parked between
/// requests held 28 KiB of buffer containing nothing, of which 16 KiB was the
/// codec's `head`, `response_body` and `chunk` — memory that is scratch by
/// construction, rewritten before it is read, and dead every moment the
/// connection is waiting.
///
/// A provider makes that memory belong to a **request** instead of a
/// connection, so the steady-state cost is `set_size * in-flight requests`
/// rather than `set_size * open connections`. `bufpool.BufferPool` is the
/// obvious backing and `PooledBuffers` wires the two together in three lines.
///
/// ⭐ **Release has to be cheap.** The naive version of this idea hands the
/// pages back to the kernel at each request boundary; measured, that is a
/// syscall per request and it cost **57% of throughput** (79,099 req/s
/// against 34,216). A pool release is a push onto a list, and the kernel only
/// hears about it when the pool overflows. That difference is the whole
/// design.
///
/// `acquire` returning null is **backpressure**, not an error: the connection
/// is answered 503 and closed. A server that would rather queue should block
/// inside `acquire` instead.
/// A `BuffersProvider` backed by `bufpool.BufferPool`: one slab per in-flight
/// request, carved into the buffers the codec asks for.
///
/// The three lines a caller writes:
///
/// ```zig
/// var pool: http.bufpool.BufferPool = try .init(gpa, layout.slabSize(), 64);
/// var layout: http.Server.PooledBuffers = .{ .pool = &pool, .head_len = 8192, ... };
/// opts.buffers_provider = try layout.provider();
/// ```
///
/// The pool's `max_idle_slabs` is the memory ceiling this buys: a server
/// holding ten thousand connections that are mostly waiting keeps
/// `slab_size * max_idle_slabs`, not `slab_size * 10,000`.
///
/// Sub-buffers are carved in a fixed order from one slab, so a released slab
/// is recovered from the head buffer's pointer. Handing `release` anything
/// this did not produce is a bug in the caller and is asserted in safe
/// builds.
pub const PooledBuffers = struct {
    pool: *bufpool.BufferPool,
    head_len: usize,
    request_body_len: usize,
    response_body_len: usize,
    chunk_len: usize,
    trailers_len: usize = 0,

    /// What to construct the pool with. A pool whose slabs are a different
    /// size cannot serve this layout.
    ///
    /// ⚠ Deliberately NOT in the slab: the serving loop's own per-request
    /// state (the response writer, the path-normalization buffer). It was
    /// tried -- measured at 200-connection saturation, in-flight borrows
    /// approach the connection count (responses park on full sockets), so a
    /// bigger slab is paid per CONNECTION exactly when memory is scarcest:
    /// +14 KiB of slab cost +18 KiB/conn of RSS. A caller who parks its
    /// keep-alive wait outside `serveStep` gets those frame pages back for
    /// free between requests; a slab carries them forever.
    pub fn slabSize(l: PooledBuffers) usize {
        var total: usize = 0;
        for ([_]usize{ l.head_len, l.request_body_len, l.response_body_len, l.chunk_len, l.trailers_len }) |n| {
            // Saturating: an overflowing layout can match no real pool, so
            // `provider` refuses it.
            total +|= n;
        }
        return total;
    }

    /// `error.SlabSizeMismatch` when `pool` serves slabs of another size than
    /// `slabSize()` (or the layout overflows `usize`): every lent buffer
    /// would be sliced out of bounds.
    pub fn provider(self: *PooledBuffers) error{SlabSizeMismatch}!BuffersProvider {
        const want = self.slabSize();
        if (want == std.math.maxInt(usize) or self.pool.slab_size != want) return error.SlabSizeMismatch;
        return .{ .ctx = self, .acquire = acquireFn, .release = releaseFn };
    }

    fn acquireFn(ctx: ?*anyopaque) ?StreamBuffers {
        const self: *PooledBuffers = @ptrCast(@alignCast(ctx.?));
        const slab = self.pool.acquire() catch return null;
        var at: usize = 0;
        const head = slab[at..][0..self.head_len];
        at += self.head_len;
        const request_body = slab[at..][0..self.request_body_len];
        at += self.request_body_len;
        const response_body = slab[at..][0..self.response_body_len];
        at += self.response_body_len;
        const chunk = slab[at..][0..self.chunk_len];
        at += self.chunk_len;
        const trailers = slab[at..][0..self.trailers_len];
        return .{
            .head = head,
            .request_body = request_body,
            .response_body = response_body,
            .chunk = chunk,
            .trailers = trailers,
        };
    }

    fn releaseFn(ctx: ?*anyopaque, b: StreamBuffers) void {
        const self: *PooledBuffers = @ptrCast(@alignCast(ctx.?));
        const slab = b.head.ptr[0..self.slabSize()];
        self.pool.release(slab);
    }
};

pub const BuffersProvider = struct {
    ctx: ?*anyopaque = null,
    /// Called before each request on the connection.
    acquire: *const fn (?*anyopaque) ?StreamBuffers,
    /// Called after each request, with exactly what `acquire` returned.
    release: *const fn (?*anyopaque, StreamBuffers) void,
};

/// Gzip response-compression config — see `Options.compression` and
/// `gzip.zig` (min_size 1 KiB / level 6 / text+JSON+XML+JS defaults).
pub const Compression = gzip.Compression;

/// Working memory for the gzip encoder (deflate state + 64 KiB window,
/// ~290 KiB): one per connection while compression is enabled; the
/// serving loop allocates it, `serveStream` callers pass it via
/// `StreamBuffers.gzip`. Re-initialized per response — provide the
/// memory, nothing else.
pub const GzipScratch = gzip.Scratch;

/// A response content-coding other than the built-in gzip (zstd, br), put
/// in by the caller: `ResponseWriter.encoder`. This module negotiates
/// nothing for it and links no codec for it -- the embedder that armed it
/// decided the request admits the coding and prefers it over gzip, and owns
/// the codec's memory. Everything else is the gzip pipeline's, unchanged:
/// `Compression`'s eligibility gate (types, `min_size`, HEAD/1xx/204/304/206,
/// HTTP/1.0, a handler-set `Content-Encoding`), chunked framing, the plain
/// byte count enforced against a declared `Content-Length`, the weakened
/// `ETag`, `Vary: Accept-Encoding`.
///
/// Why a table of functions rather than a zstd dependency: this module is
/// every web module's base, and a codec here would be compiled into every
/// server that answers HTTP. Behind a pointer, only a binary that builds an
/// `Encoder` carries one.
pub const Encoder = struct {
    /// The `Content-Encoding` token this encoder produces, e.g. "zstd"
    /// (RFC 9110 §8.4.1, lowercase). Must outlive the response.
    name: []const u8,
    ctx: *anyopaque,
    /// Start one body. Compressed bytes go to `dst`, which stays at its
    /// address until `finish`; the result is the writer the plain body is
    /// written into, valid until `finish`. `plain_len` is the plain body's
    /// exact size when known (fully buffered, or declared), for a codec
    /// that records it in its header or sizes its state by it.
    ///
    /// **A flush of that writer puts all of the plain body so far into `dst`,
    /// in a form the client can decode at once** (zlib's `Z_SYNC_FLUSH`,
    /// `ZSTD_e_flush`, brotli's `BROTLI_OPERATION_FLUSH`; `dst` itself is not
    /// flushed). It is what `ResponseWriter.flush` relies on: an encoder that
    /// holds octets back holds back Server-Sent Events too. It is called only
    /// when something was written since the last one.
    begin: *const fn (ctx: *anyopaque, dst: *Writer, plain_len: ?u64) Writer.Error!*Writer,
    /// Everything written so far, and the coding's own end, into `dst`.
    /// `dst` itself is not flushed.
    finish: *const fn (ctx: *anyopaque) Writer.Error!void,
};

/// A second response coding next to gzip (zstd, br) that the serving loops
/// negotiate themselves: `Options.encoder_provider`, `StreamOptions`' and
/// `h2_server.Options`' of the same name. Like `Encoder`, a table of
/// functions -- the codec and its memory are the caller's, so this module
/// links none.
///
/// Negotiated per request against `Accept-Encoding` (RFC 9110 §12.5.3):
/// the provider's coding wins when its q-value is at least gzip's (a tie
/// goes to it, as nginx, Caddy and Go's `klauspost/compress` handlers pick
/// zstd over gzip) or gzip is not acceptable; an absent header admits
/// nothing (`gzip.acceptsGzip`'s posture). Everything else is
/// `Options.compression`'s, which the provider rides on: without it
/// nothing is compressed at all.
///
/// An encoder is acquired only once a response has passed the whole
/// eligibility gate (type, `min_size`, status, ...), so a small or binary
/// answer never touches the pool, and released when the serving loop is
/// done with the request -- detached responses included, whose writer
/// is gone by then too.
pub const EncoderProvider = struct {
    /// The `Content-Encoding` token every encoder of this provider
    /// produces, e.g. "zstd" (lowercase). Must outlive the server.
    name: []const u8,
    ctx: *anyopaque,
    /// One encoder for one response, or null (none free, out of memory):
    /// the response then falls back to gzip when the request admits it,
    /// else identity -- never an error. Called from whatever thread or
    /// fiber serves the request; a provider shared by several must be safe
    /// for that.
    acquire: *const fn (ctx: *anyopaque) ?Encoder,
    /// Give back an encoder `acquire` returned, once its response is over
    /// (finished, failed or abandoned mid-frame).
    release: *const fn (ctx: *anyopaque, enc: Encoder) void,
    /// The negotiation: `preferredBy` (what `init` sets), or the caller's
    /// own rule. Behind a pointer, and with no default, so that a server
    /// which never builds a provider links none of it -- the serving loops
    /// are every embedder's codec. A web-server consumer absence check caught `conneg` in a
    /// bare build twice: with a direct call, and with this field defaulting
    /// to `preferredBy` (a default value is compiled with the type).
    prefers: *const fn (p: *const EncoderProvider, accept_encoding: ?[]const u8) bool,

    /// A provider with the standard negotiation (`preferredBy`).
    pub fn init(
        name: []const u8,
        ctx: *anyopaque,
        acquire: *const fn (ctx: *anyopaque) ?Encoder,
        release: *const fn (ctx: *anyopaque, enc: Encoder) void,
    ) EncoderProvider {
        return .{ .name = name, .ctx = ctx, .acquire = acquire, .release = release, .prefers = preferredBy };
    }

    /// Whether `accept_encoding` prefers this provider's coding to gzip;
    /// see the type doc for the rule.
    pub fn preferredBy(p: *const EncoderProvider, accept_encoding: ?[]const u8) bool {
        const raw = accept_encoding orelse return false;
        if (std.mem.trim(u8, raw, " \t").len == 0) return false;
        const q = conneg.encodingQuality(raw, p.name) orelse return false;
        const gq = conneg.encodingQuality(raw, "gzip") orelse
            conneg.encodingQuality(raw, "x-gzip") orelse return true;
        return q >= gq;
    }
};

/// Working memory for the inbound gzip request-body decoder (Task 1): the
/// flate decoder + its 64 KiB history window (~68 KiB). One per connection
/// while `Options.max_decompressed_request_bytes` is nonzero; the serving
/// loop allocates it and passes it via `StreamBuffers.gunzip`. Re-initialized
/// per request — provide the memory, nothing else.
pub const GunzipScratch = gzip.DecodeScratch;

pub const Options = struct {
    handler: Handler,
    /// Opaque pointer handed to the handler as `Request.context`.
    context: ?*anyopaque = null,
    /// Listen address, an IP literal (this module does no name resolution).
    addr: []const u8 = "127.0.0.1",
    /// TCP port; 0 picks an ephemeral port (see `boundAddress`).
    port: u16 = 0,
    /// Called on the accept-loop thread right after `accept`, with the
    /// socket peer address, before the connection is admitted (before any
    /// allocation, read or task spawn) — the plug-in point for per-IP
    /// connection caps, bans and global load shedding (`abuseguard` /
    /// `throttle`). `.reject` closes the socket immediately and **writes
    /// nothing** — no 429/503 (nginx `limit_conn` answers 503; we drop at
    /// the TCP level instead so abusive peers cost no response bytes; a
    /// polite 503 can always be layered as middleware since it needs the
    /// request anyway). Must be fast and thread-safe: it runs inline in the
    /// accept loop, stalling all other incoming connections while it runs.
    on_connect: ?OnConnectFn = null,
    /// Opaque pointer passed to `on_connect`.
    on_connect_ctx: ?*anyopaque = null,
    /// PROXY protocol (HAProxy v1/v2) on the accept path: read the header a
    /// balancer in front sends first, and serve the connection as the real
    /// client's — `Request.peerAddress` (and so `ratelimit`, `abuseguard`,
    /// `accesslog`) sees the address in the header. Null (default) reads
    /// nothing. The hooks `on_connect`, `on_conn_state`, `on_conn_closed`
    /// and `on_error` keep reporting the socket peer (the balancer): the
    /// header is read after admission. See `ProxyProtocol`.
    proxy_protocol: ?ProxyProtocol = null,
    /// Terminate TLS on the listener (HTTPS served directly, Go's
    /// `ServeTLS`): every accepted connection runs a `tlsserver` handshake
    /// first, then the HTTP/1.1 loop, or the HTTP/2 one when ALPN chose `h2`.
    /// Null (default) serves plain HTTP (and h2c with `enable_h2c`). The PROXY
    /// header, when `proxy_protocol` is set, is read from the raw socket
    /// before the handshake. Both have to arrive within `request_timeout_ms`
    /// of `accept` (and `read_header_timeout_ms`, when set), each read within
    /// `read_timeout_ms`.
    /// ⚠ `read_buffer_size` and `write_buffer_size` are the HTTP loops'
    /// buffers; the TLS record buffers are separate (about 16 KiB in, the
    /// handshake flight out). See `tls_listener.Options`. `?void` in a build
    /// with `-Dhttp-tls=false` (`tls_enabled`).
    ///
    /// 0-RTT: with `early_data` set in the TLS configuration (and tickets),
    /// a returning client's first requests are read and answered before its
    /// handshake is complete, over HTTP/1.1 and HTTP/2. Such a request can be
    /// a replay of a recorded one (RFC 8446 section 8): it carries
    /// `Request.early_data`, and a route that must not run twice calls
    /// `Request.requireNoEarlyData` (425 Too Early, RFC 8470 section 5.2).
    /// Requests read after the client's Finished are not marked. Leave
    /// `early_data` null (the default) to take none. The configuration's
    /// replay guard bounds how often one ClientHello is taken; it does not
    /// make an early request safe to repeat. That guard is asked on every
    /// connection's task: one without a lock of its own
    /// (`tlsserver.server.strikeRegisterGuard`) goes behind
    /// `tls_listener.ReplayLock`.
    tls: ?TlsOptions = null,
    /// Lend a connection its working memory one request at a time instead of
    /// taking the caller's for the whole connection. Null keeps the buffers
    /// the serving loop allocates per connection, which is what every caller
    /// did before this existed.
    ///
    /// ⚠ **HTTP/1.1 only.** The h2 codec's working memory is per stream
    /// rather than per request and lending it is a different change; an h2
    /// connection ignores this. See `BuffersProvider`.
    buffers_provider: ?BuffersProvider = null,
    /// Optional Go-ConnState-style lifecycle observer (metrics/debugging);
    /// runs on the connection's task. See `ConnState`.
    on_conn_state: ?ConnStateFn = null,
    /// Opaque pointer passed to `on_conn_state`.
    on_conn_state_ctx: ?*anyopaque = null,
    /// Optional per-connection summary, fired exactly once for every
    /// connection `on_connect` admitted (served over h1, h2c, or refused for
    /// want of memory/a task), on the connection's task, AFTER `.closed` and
    /// after the cause is known — a deadline that ended it is
    /// `ConnEnd.timed_out` (`on_error` hears `ErrorKind.timed_out` just before).
    /// Rejected connections fire nothing. Same threading rules as
    /// `on_conn_state`; `ConnStateFn` is unchanged. Socket serving only:
    /// `serveStream` driven by a caller fires none. Consumer request 2026-11-15.
    on_conn_closed: ?ConnClosedFn = null,
    /// Opaque pointer passed to `on_conn_closed`.
    on_conn_closed_ctx: ?*anyopaque = null,
    /// Optional failure observer — Go's `Server.ErrorLog`, as a callback so
    /// the caller picks the logger: handler errors, refused requests,
    /// `accept` failures (see `ErrorKind`). Same threading rules as
    /// `on_conn_state`. Null = failures are only answered, never reported.
    on_error: ?ErrorFn = null,
    on_error_ctx: ?*anyopaque = null,
    /// Max time a single read may stall (head wait, body wait, keep-alive
    /// idle) before the connection is dropped; 0 = no timeout.
    read_timeout_ms: u32 = 10_000,
    /// Whole-request read deadline (Go `ReadTimeout`): from the request's
    /// first byte, head + body must arrive within this budget, dribble
    /// included — the hard slowloris bound that `read_timeout_ms` alone
    /// cannot give. The keep-alive wait before that byte is not counted
    /// (it was until 2026-10-12; Go never counted it): `idle_timeout_ms` or
    /// `read_timeout_ms` bounds it. Response writing and handler compute time
    /// are not counted. HTTP/1.1 only. 0 = no deadline.
    ///
    /// It bounds what comes before the first request as well, on every
    /// connection: from `accept`, the PROXY header, the TLS handshake and the
    /// look for the HTTP/2 preface share one such budget (and
    /// `read_header_timeout_ms`, when set). And the request's own budget
    /// starts with the first octet that arrives during the wait for it: over
    /// TLS that octet need not belong to a request at all.
    request_timeout_ms: u32 = 60_000,
    /// Absolute deadline for the request head (Go `ReadHeaderTimeout`): from
    /// the request's first byte to the end of its head. A peer that sends a
    /// header line every few seconds passes every stall timeout; not this.
    /// HTTP/1.1 only. 0 = only `request_timeout_ms` bounds the head.
    read_header_timeout_ms: u32 = 0,
    /// Absolute deadline for the wait for the next request on a keep-alive
    /// connection (Go `IdleTimeout`), in place of `read_timeout_ms` during
    /// that wait. HTTP/1.1 only. 0 = `read_timeout_ms` bounds the wait.
    idle_timeout_ms: u32 = 0,
    /// Absolute deadline for writing the response (Go `WriteTimeout`): from
    /// the end of the request head to the last byte of the response, handler
    /// time included, enforced on the writes. A handler that streams for
    /// longer (SSE, a large download) moves it with
    /// `Request.setWriteDeadline`. `write_timeout_ms` still bounds each
    /// stalled write. HTTP/1.1 only. 0 = no deadline.
    response_timeout_ms: u32 = 0,
    /// Absolute lifetime cap for an HTTP/2 connection, over TLS as well as
    /// `enable_h2c` (the name is older than HTTP/2 over TLS here); 0 = no
    /// cap. It ends reads and writes alike: a client that takes a response a
    /// little at a time holds the connection's task in a write, where the
    /// cap was not looked at before 2027-01-01. A server with `tls` or
    /// `enable_h2c` runs its clock for this cap alone, every other timeout
    /// at 0 included.
    /// `request_timeout_ms` is deliberately h1-only (its doc says so) — a
    /// multiplexed h2 connection has no single "request" to time, and
    /// re-arming it per-stream would let one that never fully idles run
    /// forever. That is exactly the gap this closes (A1 http F7): a peer
    /// that keeps exactly one stream fed with occasional single-byte DATA
    /// frames stays "productive" for every protocol-layer budget
    /// (`Limits.max_unproductive_frames` resets on any non-empty DATA) while
    /// paying for `Options.max_body_bytes` of server memory indefinitely.
    /// Armed once, at connection start, and never re-armed — a legitimate
    /// long-lived connection simply reconnects after a graceful close
    /// instead of running unbounded. Ignored on the HTTP/1.1 path, where
    /// `request_timeout_ms` bounds every request and `idle_timeout_ms` /
    /// `read_timeout_ms` every keep-alive wait.
    max_h2c_connection_ms: u32 = 4 * std.time.ms_per_hour,
    /// Max time a single write may stall because the peer stopped reading
    /// (slow-read attack), per socket write; 0 = no timeout.
    ///
    /// Leave it on with `tls` and an `h2_dispatcher`: while a write of such a
    /// connection waits, nothing is read from it, and a client on one
    /// blocking thread that writes before it reads (its HTTP/2 window larger
    /// than the socket buffers) is ended by this limit alone.
    write_timeout_ms: u32 = 10_000,
    /// Per-connection read buffer; also bounds a single request head line.
    read_buffer_size: usize = 16 * 1024,
    /// Socket write buffer.
    write_buffer_size: usize = 4 * 1024,
    /// Disable Nagle's algorithm (`TCP_NODELAY`) on every accepted
    /// connection. Default **on**: an API/RPC server writes a complete
    /// response and then waits for the next request, so Nagle buffering the
    /// last small segment until an ACK — which delayed-ACK holds for up to
    /// ~40 ms — adds a flat per-response latency floor that request/response
    /// traffic never benefits from (measured ~41 ms p50 with it off). Set
    /// false only for a connection that streams many tiny writes it wants
    /// coalesced. Applies to the built-in accept loop; a bring-your-own-TLS
    /// caller that owns the socket sets it via `setTcpNoDelay` on its fd.
    tcp_nodelay: bool = true,
    /// Upper bound for a whole request head (Go `MaxHeaderBytes`) → 431.
    max_header_bytes: usize = 16 * 1024,
    /// Upper bound for the request line (method + target + version) → 414.
    /// Applies to lines within `max_header_bytes`; a request line so long
    /// it blows the whole head budget gets the 431. null = no extra bound.
    max_request_line_bytes: ?usize = 8 * 1024,
    /// Upper bound for a request body → 413 (nginx `client_max_body_size`
    /// shape): an over-limit declared Content-Length is refused before the
    /// handler runs; a chunked body is capped while streaming — the
    /// handler's body reader fails once decoded bytes cross the limit, and
    /// the connection closes. On h1 this bounds bandwidth, not server
    /// memory: the body is never buffered, only streamed through the fixed
    /// per-connection slab. **On h2 (`enable_h2c`) it bounds memory
    /// directly, because the default (non-`stream_request`) surface DOES
    /// buffer the body until END_STREAM** (A1 http F2 — this comment used
    /// to claim "bodies are never buffered either way", which was true only
    /// for h1). **null = unlimited — set this for any route that accepts
    /// real uploads**, or every body over 1 MiB gets a 413 (see README
    /// "Direct-internet posture"). Applies to `enable_h2c` requests too:
    /// `connMain` forwards this exact value into `h2_server.Options` when
    /// dispatching an h2 connection, and it is enforced there **for the
    /// buffered total across the whole connection, not per stream**
    /// (`Session.totalBufferedBodyBytes`) — with h2 multiplexing,
    /// `Limits.max_concurrent_streams` bodies can be buffered at once, and
    /// checking each one against this cap independently let one
    /// connection hold `max_concurrent_streams` times as much (150 MB at
    /// the shipped defaults) as this field's name promises. With the
    /// connection-wide total, a `Server`-based consumer really is hardened
    /// identically on both protocols by default — the lower-level
    /// `h2_server.Options.max_body_bytes` (like `StreamOptions.max_body_bytes`)
    /// defaults to null only because that struct is the permissive
    /// composable-codec layer this one wraps, not because h2 is
    /// intentionally left uncapped when served through `Server`.
    max_body_bytes: ?u64 = 1 << 20,
    /// Response body buffering: bodies fully written within this get an
    /// exact Content-Length, larger ones stream chunked. **A response
    /// larger than this switches to chunked framing silently** — a peer
    /// whose HTTP client does not decode chunked transfer coding (a minimal
    /// hand-rolled client is the common case) needs an explicit
    /// `rw.setHeader("Content-Length", …)` on every such response instead
    /// of relying on the auto framing.
    response_buffer_size: usize = 4 * 1024,
    /// Max requests served on a single keep-alive connection before it is
    /// closed gracefully: the response to the last permitted request carries
    /// `Connection: close` and the connection ends (Go `Server` /
    /// nginx `keepalive_requests` shape — bounds a connection that pipelines
    /// forever inside the timeouts). 0 = unlimited.
    max_requests_per_conn: u32 = 1000,
    /// Negotiated gzip response compression (../SPEC.md). null =
    /// off (the default — zero behavior change); `.{}` = on with safe
    /// defaults (compress bodies ≥ 1 KiB of text/JSON/XML/JS at level 6
    /// when the request's Accept-Encoding admits gzip — see
    /// `Compression`). Compressed responses always stream chunked; while
    /// enabled every response carries `Vary: Accept-Encoding`, and each
    /// connection costs an extra ~290 KiB of encoder state.
    compression: ?Compression = null,
    /// A second coding (zstd, br) negotiated next to gzip; see
    /// `EncoderProvider`. Active only while `compression` is set. Reaches
    /// the h1 loop and h2c alike.
    encoder_provider: ?EncoderProvider = null,
    /// Transparent inbound gzip request-body decoding (Task 1): when a
    /// request carries `Content-Encoding: gzip`, the body the handler reads
    /// via `req.reader()` is decompressed on the fly, capped at this many
    /// **decompressed** bytes (a zip-bomb bound — a small compressed body
    /// can inflate enormously). 0 = off: a `Content-Encoding: gzip` request
    /// is then refused with 415 rather than handing the handler compressed
    /// bytes. Any other non-identity `Content-Encoding` answers 415
    /// regardless of this knob. Costs an extra ~68 KiB (decoder window) per
    /// connection while enabled. Reaches the h1 loop and h2c alike (on h2
    /// per gzip stream, see `h2_server.Options`).
    max_decompressed_request_bytes: u64 = 0,
    /// Check the inbound gzip trailer's CRC-32 and ISIZE against the
    /// decompressed bytes, failing the body read on a mismatch (a corrupt
    /// or truncated trailer). Active only alongside
    /// `max_decompressed_request_bytes` — a behavior change from the
    /// no-check default std's `flate.Decompress` has always had (it reads
    /// the trailer but never compares it), so off by default; zlib, Go's
    /// `compress/gzip` and Python's `gzip` all refuse it. See
    /// `Server.GunzipBody`.
    verify_inbound_trailer: bool = false,
    /// Auto `Server` response header, overridable per response. null =
    /// omit the header entirely (matches `StreamOptions.server_name`'s
    /// null-means-omit shape — see `emit_date` for why the socket path
    /// needed this and did not have it).
    server_name: ?[]const u8 = "zig-libs-http/0.1",
    /// Extra headers on every response the server writes ITSELF — the
    /// 4xx/5xx answers no handler saw (431/414/413/400/503, a 500 for broken
    /// framing) and the 500 that replaces a failed handler's response (its
    /// own headers, a middleware's security headers included, are discarded
    /// with it). E.g. `security-headers`' `SecurityHeaders.staticHeaders`.
    /// An entry whose name is not a token or is managed by the server
    /// (`Content-Length`, `Content-Type`, `Connection`, `Transfer-Encoding`,
    /// `Date`, `Server`, or a connection-specific one HTTP/2 forbids), or whose
    /// value cannot go on the wire, is skipped; the first `max_error_headers`
    /// usable ones are used.
    error_headers: []const http.Header = &.{},
    /// Auto `Date` header (IMF-fixdate) on every response. true (default)
    /// installs the server's own wall clock, exactly as before this field
    /// existed; false omits the header. This mirrors
    /// `StreamOptions.now`/`h2_server.Options.now` being `?Now` with
    /// null = omit, but stays a plain bool here — `Server.Options` only
    /// ever wants "the server's clock or nothing", never a caller-supplied
    /// `Now`, so there is no reason to spend the `Now` type on this surface.
    /// Before this field existed, the socket path (`connMain`) always built
    /// a non-null `Now`, so a consumer moving from a header-free bespoke
    /// server onto this one saw a new `Date` on every response with no way
    /// to turn it off — this field, and `server_name` becoming optional
    /// above, close that gap.
    emit_date: bool = true,
    /// `Alt-Svc` (RFC 7838) on every final response over HTTP/1.1 and HTTP/2,
    /// the server's own error answers included, e.g.
    /// `h3=":443"; ma=86400`. A handler that sets `Alt-Svc` itself wins (so
    /// does an `error_headers` entry, on the answers no handler makes). Never
    /// on 1xx, nor on 421: a client must ignore it there (RFC 7838 section 6).
    /// `bind` refuses an empty value, or one that cannot be a field value
    /// (CR, LF, NUL, another control octet), with `error.InvalidOptions`.
    /// The value's syntax is not checked. Null (default) = not sent. A handler
    /// leaves it off one response with `rw.alt_svc = null`. `ProxyHandler`
    /// does not relay a backend's `Alt-Svc`.
    alt_svc: ?[]const u8 = null,
    kernel_backlog: u31 = 128,
    /// SO_REUSEADDR, as Go sets on every listener: a restart can bind while
    /// the previous run's closed connections sit in TIME_WAIT (otherwise
    /// `AddressInUse` for up to a minute). It never lets a second listener
    /// take the port — that is `reuse_port`. Linux only (std's `listen` sets
    /// SO_REUSEPORT along with it, so `bind` makes the socket itself);
    /// elsewhere ignored unless `reuse_port`. Default true since 2026-10-31
    /// (it was false, and true meant both options).
    reuse_address: bool = true,
    /// SO_REUSEPORT (with SO_REUSEADDR): another socket of the same user may
    /// bind the same address and the kernel splits the connections between
    /// them — a second instance started by mistake silently takes part of
    /// the traffic. Forced on by `accept_threads` > 1, which needs it.
    reuse_port: bool = false,
    /// Multicore accept engine (SO_REUSEPORT thread-per-core). 1 (the
    /// default) = the classic single accept loop on the caller's thread. N >
    /// 1 = bind N listener sockets on the same address (each SO_REUSEPORT —
    /// `reuse_port` is forced on) and run N independent accept loops, each
    /// on its own OS thread pinned to a distinct core; the kernel
    /// load-balances accepts across them. `serve` returns only after every
    /// listener's accept loop has drained its connections. `shutdown` stops
    /// all N. Pass `Server.cpuCount()` for one listener per core. 0 is
    /// treated as 1. See the module-level "Multicore accept engine" note.
    accept_threads: u32 = 1,
    /// A connection whose task cannot be spawned (`Io.Group.concurrent`
    /// fails: thread or pid limit, or an `Io` with no concurrency) is
    /// dropped, reported to `on_error` as `server_failed` with the error.
    /// True serves it on the accept loop instead, which then accepts nothing
    /// else until that connection ends — only for an `Io` that never has
    /// concurrency (it was the behaviour until 2026-10-31).
    serve_inline_without_concurrency: bool = false,
    /// Opt-in cleartext HTTP/2 (h2c via **prior knowledge**, RFC 9113
    /// §3.3 — RFC 9113 removed the `Upgrade: h2c` mechanism): when a
    /// connection opens with the HTTP/2 client preface it is served as
    /// HTTP/2 through the same `handler` (see `h2_server.zig`); anything
    /// else takes the HTTP/1.1 path unchanged. Off (the default) the
    /// server never even peeks — behavior is byte-for-byte the h1 server.
    /// Detection needs `read_buffer_size` ≥ 24 (the preface length).
    enable_h2c: bool = false,
    /// HTTP/2 DoS-hardening limits (rapid reset CVE-2023-44487,
    /// CONTINUATION flood CVE-2024-27316, SETTINGS_MAX_CONCURRENT_STREAMS,
    /// control-frame floods, total streams per connection). Only meaningful
    /// with `enable_h2c`; the defaults harden an h2c server out of the box.
    /// See `h2_server.Limits`.
    h2_limits: H2Limits = .{},
    /// Per-request opt-in to HTTP/2's **incremental request body** (only
    /// meaningful with `enable_h2c`, or via `h2_server.serveStream`).
    ///
    /// On HTTP/1.1 a handler always reads the request body straight off the
    /// socket as it arrives. HTTP/2 cannot do that by default and stay
    /// compatible: the answers this server gives *before* a handler runs —
    /// 413 for a body over `max_body_bytes`, 400 for a `content-length`
    /// disagreeing with the DATA total (RFC 9113 §8.1.1) — need the whole
    /// body first. Returning true from this predicate trades those two
    /// pre-dispatch answers for h1's behavior on the routes that want it:
    /// the handler starts at HEADERS and reads DATA as it lands (the two
    /// checks still happen, but as read failures — 413 and a failed stream
    /// respectively). Null (the default) keeps every request buffered.
    ///
    /// See `h2_server.Options.stream_request`.
    h2_stream_request: ?H2StreamRequestFn = null,
    /// The limits of a request's body for one route over HTTP/2, where they
    /// differ from `h2_limits.body_timeout`, `h2_limits.body_rate` and
    /// `max_body_bytes`: see `h2_server.Options.body_limits`. Null: `body_limits`
    /// is asked over HTTP/2 as well.
    h2_body_limits: ?H2BodyLimitsFn = null,
    /// The limits of a request's body for one route, over HTTP/1.1 and (where
    /// `h2_body_limits` is null) over HTTP/2: asked once for a request that
    /// brings a body, with `context` and a preview of its head, before a body
    /// octet is looked at and before a `100 Continue` invites one. A field of
    /// the answer left null keeps the server's value. Over HTTP/1.1:
    ///
    /// - `max_bytes` stands in for `max_body_bytes`, above it or below: a
    ///   `Content-Length` over it is answered 413 before the handler runs, a
    ///   chunked body is held to it as it is read. `std.math.maxInt(u64)`: no
    ///   limit.
    /// - `timeout` (nanoseconds, taken up to the next millisecond) stands in
    ///   for `read_timeout_ms` while the body is read: the longest one read of
    ///   it may wait for an octet. 0: the body has no clock at all, neither
    ///   this one nor `request_timeout_ms` nor a rate.
    /// - `rate` (octets a second) stands in for `request_timeout_ms`, which is
    ///   this protocol's bound on a body that comes an octet at a time. 0: no
    ///   such bound, an octet in every `timeout` is enough. Otherwise the
    ///   body is judged as over HTTP/2: whenever its reads have waited for
    ///   `timeout` together (the route's, else `read_timeout_ms`), fewer
    ///   octets than `rate` times that are too few, and the connection ends
    ///   as for any read that timed out. Time in which nobody reads the body
    ///   is not counted. A rate without any such time to judge it by does
    ///   nothing, and `request_timeout_ms` stays. The octets counted are the
    ///   connection's: the framing of a chunked body and, under TLS, of its
    ///   records are among them, so the rate bounds what the client has to
    ///   send, and `max_bytes` what the body comes to.
    ///
    /// The route's clocks hold while its handler has the request. What the
    /// handler leaves unread is read under the server's again, with the
    /// request's deadline back (before the next request), or for the second
    /// a connection lingers before it closes.
    ///
    /// The clocks need the server's own (any of its timeouts set), as
    /// `Request.setReadDeadline` does, which moves the deadline of a request
    /// from its handler all the same. The hook runs on the connection's task:
    /// a decision on the fields, nothing that waits. Over HTTP/1.1 the
    /// preview's `path()` is the path the handler is routed on; over HTTP/2
    /// it is `:path` as sent, with its dot segments, so there a route is to be
    /// told from the others toward the stricter side.
    body_limits: ?BodyLimitsFn = null,
    /// Hand HTTP/2 `CONNECT` to the handler (the stream is the tunnel) instead
    /// of answering 501: see `h2_server.Options.allow_connect`.
    h2_allow_connect: bool = false,
    /// Take WebSockets over HTTP/2: see `h2_server.Options.websocket`. Only with
    /// `h2_dispatcher`.
    h2_websocket: bool = false,
    /// Take extended CONNECT of these protocols over HTTP/2: see
    /// `h2_server.Options.connect_protocols`. Only with `h2_dispatcher`.
    h2_connect_protocols: []const []const u8 = &.{},
    /// Send the responses of an HTTP/2 connection in the order its client asks
    /// for (RFC 9218): see `h2_server.Options.priorities`. A response waits for
    /// the more urgent ones for as long as those move, without a clock of its own.
    h2_priorities: bool = false,
    /// Run HTTP/2 handlers on a caller-supplied bounded worker pool instead
    /// of on the connection's own task (only meaningful with `enable_h2c`,
    /// or via `h2_server.serveStream`). Null (the default) keeps the
    /// historical sequential behavior. See `h2_server.Dispatcher` and the
    /// "Concurrent handlers" section of that module's doc — in particular
    /// the obligation that `gpa` and `on_conn_state` be thread-safe once a
    /// dispatcher is installed. This does NOT affect HTTP/1.1, which is
    /// already one connection per thread.
    h2_dispatcher: ?H2Dispatcher = null,
    /// Most responses held open at once (`Hold.begin`) over the whole
    /// server; one more fails `error.TooManyHeld` (the handler answers 503).
    /// Null (the default) = no cap, as Go, hyper and Starlette, which bound
    /// streaming handlers only through their connection limits.
    max_held_responses: ?u32 = null,
};

/// Re-export of `h2_server.Limits` for `Options.h2_limits`.
pub const H2Limits = h2s.Limits;

/// Re-export of `h2_server.StreamRequestFn` for `Options.h2_stream_request`.
pub const H2StreamRequestFn = h2s.StreamRequestFn;

/// Re-export of `h2_server.BodyLimitsFn` for `Options.h2_body_limits`, and of
/// what it answers.
pub const H2BodyLimitsFn = h2s.BodyLimitsFn;
pub const H2BodyLimits = h2s.BodyLimits;

/// Re-export of `h2_server.RequestPreview` — what `h2_stream_request` sees.
pub const H2RequestPreview = h2s.RequestPreview;

/// The same three for `Options.body_limits` and `StreamOptions.body_limits`,
/// which are asked over HTTP/1.1 too.
pub const BodyLimitsFn = h2s.BodyLimitsFn;
pub const BodyLimits = h2s.BodyLimits;
pub const RequestPreview = h2s.RequestPreview;

/// Re-export of `h2_server.Dispatcher` for `Options.h2_dispatcher`.
pub const H2Dispatcher = h2s.Dispatcher;

/// Re-export of `h2_server.Task` — the unit `H2Dispatcher.spawn` receives.
pub const H2Task = h2s.Task;

/// `io` must support the net + concurrency vtable operations (e.g.
/// `std.Io.Threaded`). The allocator provides per-connection buffers.
/// `options` no connection could be served with -- a zero
/// `read_buffer_size` (std's reader cannot peek through an empty buffer) or
/// buffer sizes whose per-connection sum overflows `usize` -- are refused by
/// `bind` with `error.InvalidOptions`.
pub fn init(io: std.Io, gpa: std.mem.Allocator, options: Options) Server {
    return .{
        .io = io,
        .gpa = gpa,
        .options = options,
        .listener = null,
        .aux_listeners = &.{},
        .group = .init,
        .reaper = .{ .tick_ms = reaperTickMs(&options) },
        .active_conns = .init(0),
        .last_bind_error = null,
    };
}

/// One listener/accept-thread per online CPU — the usual argument for
/// `Options.accept_threads` in the multicore engine. Falls back to 1 when
/// the count is unavailable.
pub fn cpuCount() u32 {
    return @intCast(std.Thread.getCpuCount() catch 1);
}

/// Number of connections currently admitted and being served (accepted,
/// past `on_connect`, not yet closed). Thread-safe; callable from any
/// thread while `serve` runs — the enforcement point for a global
/// connection cap (`throttle`) inside an `on_connect` hook.
pub fn activeConnections(s: *const Server) usize {
    return s.active_conns.load(.monotonic);
}

/// The live connections and the shutdown hooks, under one lock.
const Registry = struct {
    mutex: std.Io.Mutex = .init,
    list: std.DoublyLinkedList = .{},
    /// Responses held open (`Hold`), woken by a shutdown.
    holds: std.DoublyLinkedList = .{},
    holds_len: usize = 0,
    hooks: [max_shutdown_hooks]ShutdownHook = undefined,
    hooks_len: usize = 0,
};

/// `registerOnShutdown` capacity.
pub const max_shutdown_hooks = 8;

pub const ShutdownHook = struct { ctx: ?*anyopaque, f: *const fn (?*anyopaque) void };

pub const ShutdownError = error{
    /// Connections were still open when the deadline passed; they are left
    /// running (`close` ends them), as Go's `Shutdown` leaves them.
    DeadlineExceeded,
    Canceled,
};

/// Go's `Server.Shutdown`: stop accepting, run the `registerOnShutdown`
/// hooks, close every idle connection now, and let each active one finish
/// its request — answered `Connection: close` — and close (an HTTP/2
/// connection sends GOAWAY and finishes its open streams). As in Go, a
/// connection that has not sent its first request yet is not idle until it
/// is 5 s old: its request (or TLS handshake) may be on the way. Returns once no
/// connection is left, or `error.DeadlineExceeded` after `timeout_ms`
/// (0 = wait as long as it takes). Callable from any thread while `serve`
/// runs; `serve` returns when its connections are gone. Held responses
/// (`Hold`) are woken and end with `.shutdown`. Hijacked
/// connections (`ResponseWriter.upgrade`, a detached response) are the
/// hooks' to end — Go does not track them either.
pub fn shutdownGraceful(s: *Server, timeout_ms: u32) ShutdownError!void {
    s.draining.store(true, .seq_cst);
    s.shutdown();
    s.registry.mutex.lockUncancelable(s.io);
    const hooks = s.registry.hooks;
    const hooks_len = s.registry.hooks_len;
    s.registry.mutex.unlock(s.io);
    for (hooks[0..hooks_len]) |h| h.f(h.ctx);
    s.wakeHolds();

    const deadline_ns: u64 = if (timeout_ms == 0) 0 else nowNs(s.io) + @as(u64, timeout_ms) * std.time.ns_per_ms;
    while (true) {
        s.closeConnections(.idle);
        if (s.active_conns.load(.acquire) == 0) return;
        if (deadline_ns != 0 and nowNs(s.io) >= deadline_ns) return error.DeadlineExceeded;
        // Go polls with a growing interval up to 500 ms; connections end on
        // their own here (they see `draining`), so a short fixed tick only
        // bounds how late this call notices.
        sleepMs(s.io, 10) catch return error.Canceled;
    }
}

/// Go's `Server.Close`: stop accepting and end every connection now, in
/// flight or not. Returns at once; `serve` returns when the connection
/// tasks have unwound.
pub fn close(s: *Server) void {
    s.draining.store(true, .seq_cst);
    s.closed.store(true, .seq_cst);
    s.shutdown();
    s.wakeHolds();
    s.closeConnections(.any);
}

/// Every held response ends its `run` with `.shutdown`.
fn wakeHolds(s: *Server) void {
    s.registry.mutex.lockUncancelable(s.io);
    defer s.registry.mutex.unlock(s.io);
    var it = s.registry.holds.first;
    while (it) |n| : (it = n.next) {
        const h: *Hold = @fieldParentPtr("node", n);
        h.wakeForShutdown();
    }
}

/// `Hold.begin`: count the response against `Options.max_held_responses`.
/// A server already draining still admits it, ended at once (`.shutdown`).
pub fn registerHold(s: *Server, h: *Hold) error{TooManyHeld}!void {
    s.registry.mutex.lockUncancelable(s.io);
    defer s.registry.mutex.unlock(s.io);
    if (s.options.max_held_responses) |max| if (s.registry.holds_len >= max) return error.TooManyHeld;
    s.registry.holds.append(&h.node);
    s.registry.holds_len += 1;
    if (s.draining.load(.seq_cst)) h.shutdown.store(true, .release);
}

/// `Hold.end`.
pub fn unregisterHold(s: *Server, h: *Hold) void {
    s.registry.mutex.lockUncancelable(s.io);
    defer s.registry.mutex.unlock(s.io);
    s.registry.holds.remove(&h.node);
    s.registry.holds_len -= 1;
}

/// Responses held open now (`Hold`). Thread-safe.
pub fn heldResponses(s: *Server) usize {
    s.registry.mutex.lockUncancelable(s.io);
    defer s.registry.mutex.unlock(s.io);
    return s.registry.holds_len;
}

/// Whether `shutdownGraceful`/`close` has begun — for a long-running handler
/// (SSE, long poll) that should wrap up.
pub fn isDraining(s: *const Server) bool {
    return s.draining.load(.monotonic);
}

/// Go's `SetKeepAlivesEnabled`: false answers every request `Connection:
/// close` (the connection ends after it) until set back.
pub fn setKeepAlivesEnabled(s: *Server, enabled: bool) void {
    s.keep_alives.store(enabled, .monotonic);
}

/// Go's `RegisterOnShutdown`: `f(ctx)` runs once when `shutdownGraceful`
/// begins, on the caller's thread — for connections the server does not
/// track (upgraded, detached) to be told. It must not block.
pub fn registerOnShutdown(s: *Server, ctx: ?*anyopaque, f: *const fn (?*anyopaque) void) error{TooManyHooks}!void {
    s.registry.mutex.lockUncancelable(s.io);
    defer s.registry.mutex.unlock(s.io);
    if (s.registry.hooks_len == max_shutdown_hooks) return error.TooManyHooks;
    s.registry.hooks[s.registry.hooks_len] = .{ .ctx = ctx, .f = f };
    s.registry.hooks_len += 1;
}

/// How long `shutdownGraceful` leaves a connection alone that has not sent
/// its first request (Go's `closeIdleConns`: 5 s in `StateNew`).
const fresh_grace_ns = 5 * std.time.ns_per_s;

/// Shut down the sockets of the registered connections: `.idle` only those
/// waiting for a request (claimed, so the claim and the connection's own
/// draining check cannot both miss), `.any` every one.
fn closeConnections(s: *Server, which: enum { idle, any }) void {
    s.registry.mutex.lockUncancelable(s.io);
    defer s.registry.mutex.unlock(s.io);
    const now = nowNs(s.io);
    var it = s.registry.list.first;
    while (it) |n| : (it = n.next) {
        const c: *ConnControl = @fieldParentPtr("node", n);
        const claimed = switch (which) {
            .idle => c.state.cmpxchgStrong(.idle, .closing, .seq_cst, .seq_cst) == null or
                (now -| c.accepted_ns >= fresh_grace_ns and
                    c.state.cmpxchgStrong(.fresh, .closing, .seq_cst, .seq_cst) == null),
            .any => c.state.swap(.closing, .seq_cst) != .closing,
        };
        // An idle connection loses only its read side: the blocked read
        // ends, and an h2 session can still send its GOAWAY before closing.
        if (claimed) c.stream.shutdown(s.io, if (which == .idle) .recv else .both) catch {};
    }
}

fn register(s: *Server, c: *ConnControl) void {
    s.registry.mutex.lockUncancelable(s.io);
    defer s.registry.mutex.unlock(s.io);
    s.registry.list.append(&c.node);
}

fn unregister(s: *Server, c: *ConnControl) void {
    s.registry.mutex.lockUncancelable(s.io);
    defer s.registry.mutex.unlock(s.io);
    s.registry.list.remove(&c.node);
}

/// Closes every listener if still open. Only call after `serve` returned.
pub fn deinit(s: *Server) void {
    if (s.listener) |*l| l.deinit(s.io);
    for (s.aux_listeners) |*l| l.deinit(s.io);
    if (s.aux_listeners.len != 0) s.gpa.free(s.aux_listeners);
    s.* = undefined;
}

/// `InvalidOptions`: see `init`. `AlreadyBound`: `bind` was called twice.
pub const BindError = error{ BadAddress, ListenFailed, Canceled, InvalidOptions, AlreadyBound };

/// Bind + listen on `options.addr:port`. `boundAddress` is valid afterwards
/// (an ephemeral port is resolved). Split from `serve` so callers can learn
/// the port before serving; `listen` does both.
///
/// `BadAddress`/`ListenFailed` collapse `std.Io.net`'s real error (a parse
/// failure or a `ListenError` tag like `AddressInUse`/`AddressUnavailable`)
/// into one of two tags — the underlying name is not lost, it lands in
/// `last_bind_error`/`bindErrorName()` (set right before each such return,
/// cleared at the top of `bind`), the same "classified tag + `@errorName`
/// alongside it" shape `probe.ConnectOutcome.err_name` uses for the same
/// reason: `std.Io.net` reports an `anyerror` here, not an errno, so there
/// is no numeric code to carry.
pub fn bind(s: *Server) BindError!void {
    if (s.listener != null) return error.AlreadyBound;
    if (s.options.read_buffer_size == 0 or slabSize(&s.options) == null) return error.InvalidOptions;
    if (!tls_enabled and s.options.tls != null) return error.InvalidOptions;
    if (s.options.alt_svc) |v| if (v.len == 0 or !h1.isValidFieldValue(v)) return error.InvalidOptions;
    s.last_bind_error = null;
    const n = @max(1, s.options.accept_threads);
    // The multicore engine needs SO_REUSEPORT on every listener; the kernel
    // refuses a second bind on the same address otherwise.
    const reuse_port = s.options.reuse_port or n > 1;

    const addr0 = net.IpAddress.parse(s.options.addr, s.options.port) catch |err| {
        s.last_bind_error = @errorName(err);
        return error.BadAddress;
    };
    // `os.tag` first: off Linux the branch is comptime-dead, never analysed.
    s.listener = (if (builtin.os.tag == .linux and !reuse_port and s.options.reuse_address)
        listenReuseAddr(addr0, s.options.kernel_backlog)
    else
        addr0.listen(s.io, .{
            .kernel_backlog = s.options.kernel_backlog,
            .reuse_address = reuse_port,
        })) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => {
            s.last_bind_error = @errorName(err);
            return error.ListenFailed;
        },
    };
    if (n == 1) return;

    // Bind the remaining N-1 listeners on the *resolved* port: with port 0
    // each listener would otherwise be handed a different ephemeral port and
    // the SO_REUSEPORT group would never form.
    const resolved_port = s.listener.?.socket.address.getPort();
    const addr = net.IpAddress.parse(s.options.addr, resolved_port) catch |err| {
        s.last_bind_error = @errorName(err);
        return error.BadAddress;
    };
    const aux = s.gpa.alloc(net.Server, n - 1) catch |err| {
        s.last_bind_error = @errorName(err);
        return error.ListenFailed;
    };
    errdefer s.gpa.free(aux);
    var bound: usize = 0;
    errdefer for (aux[0..bound]) |*l| l.deinit(s.io);
    while (bound < aux.len) : (bound += 1) {
        aux[bound] = addr.listen(s.io, .{
            .kernel_backlog = s.options.kernel_backlog,
            .reuse_address = true,
        }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                s.last_bind_error = @errorName(err);
                return error.ListenFailed;
            },
        };
    }
    s.aux_listeners = aux;
}

/// A listening TCP socket with SO_REUSEADDR and never SO_REUSEPORT — std's
/// `listen(.reuse_address = true)` sets both (Threaded.netListenIpPosix),
/// and SO_REUSEPORT lets a second process bind the port and take part of
/// its connections. Linux, made with the raw calls std itself uses; the
/// address is read back with `getsockname`, so port 0 reports the port the
/// kernel chose. The errors are `IpAddress.ListenError`'s names.
fn listenReuseAddr(addr: net.IpAddress, backlog: u31) net.IpAddress.ListenError!net.Server {
    const linux = std.os.linux;
    const family: u32 = switch (addr) {
        .ip4 => linux.AF.INET,
        .ip6 => linux.AF.INET6,
    };
    const rc = linux.socket(family, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .AFNOSUPPORT => return error.AddressFamilyUnsupported,
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        .NOBUFS, .NOMEM => return error.SystemResources,
        else => return error.Unexpected,
    }
    const fd: linux.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    const one: c_int = 1;
    if (linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&one), @sizeOf(c_int))) != .SUCCESS)
        return error.Unexpected;

    var storage: std.Io.Threaded.PosixAddress = undefined;
    const len = std.Io.Threaded.addressToPosix(&addr, &storage);
    switch (linux.errno(linux.bind(fd, &storage.any, len))) {
        .SUCCESS => {},
        .ADDRINUSE => return error.AddressInUse,
        .ADDRNOTAVAIL => return error.AddressUnavailable,
        .ACCES, .PERM => return error.AccessDenied,
        .NOMEM, .NOBUFS => return error.SystemResources,
        else => return error.Unexpected,
    }
    switch (linux.errno(linux.listen(fd, backlog))) {
        .SUCCESS => {},
        .ADDRINUSE => return error.AddressInUse,
        else => return error.Unexpected,
    }
    var bound: std.Io.Threaded.PosixAddress = undefined;
    var bound_len: linux.socklen_t = @sizeOf(std.Io.Threaded.PosixAddress);
    if (linux.errno(linux.getsockname(fd, &bound.any, &bound_len)) != .SUCCESS) return error.Unexpected;
    return .{
        .socket = .{ .handle = fd, .address = std.Io.Threaded.addressFromPosix(&bound) },
        .options = {},
    };
}

/// The Zig error name behind the most recent failing `bind()` call (e.g.
/// `"AddressInUse"`, `"AddressFamilyUnsupported"`, an `IpAddress.parse`
/// error like `"InvalidCharacter"`, or `"OutOfMemory"` from the multicore
/// listener array). Null before any `bind` call, after a successful one, or
/// after a `Canceled` `bind` (cancellation is not itself a diagnostic — the
/// error tag already says what happened). An `@errorName` result: a static
/// string, never allocated or freed.
pub fn bindErrorName(s: *const Server) ?[]const u8 {
    return s.last_bind_error;
}

test "bind: ListenFailed carries the underlying AddressInUse error name" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Bind #1 on an ephemeral port, so the exact port is known but held.
    var first = init(io, testing.allocator, .{ .handler = testHandler });
    defer first.deinit();
    first.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    try testing.expectEqual(@as(?[]const u8, null), first.bindErrorName());
    const held_port = first.boundAddress().getPort();

    // Bind #2 on the exact same address:port — the kernel refuses it (also
    // with SO_REUSEADDR, now the default: it never lets two listeners share
    // a port), and the old two-error-tag `bind` discarded exactly which
    // failure that was (the SPEC report this fixes).
    var second = init(io, testing.allocator, .{ .handler = testHandler, .port = held_port });
    defer second.deinit();
    try testing.expectError(error.ListenFailed, second.bind());
    try testing.expectEqualStrings("AddressInUse", second.bindErrorName().?);
}

test "bind: an address that is not ours is AddressUnavailable; a privileged port is AccessDenied" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // 192.0.2.1 (TEST-NET-1) is not an address of this host.
    var foreign = init(io, testing.allocator, .{ .handler = testHandler, .addr = "192.0.2.1" });
    defer foreign.deinit();
    if (foreign.bind()) |_| return error.SkipZigTest else |err| {
        try testing.expectEqual(error.ListenFailed, err);
        try testing.expectEqualStrings("AddressUnavailable", foreign.bindErrorName().?);
    }

    // Port 1 is privileged: refused unless the test runs as root or the sysctl is lowered.
    var low = init(io, testing.allocator, .{ .handler = testHandler, .addr = "127.0.0.1", .port = 1 });
    defer low.deinit();
    if (low.bind()) |_| return error.SkipZigTest else |err| {
        try testing.expectEqual(error.ListenFailed, err);
        try testing.expectEqualStrings("AccessDenied", low.bindErrorName().?);
    }
}

test "bind: the default rebinds over TIME_WAIT but never shares the port; reuse_port shares it" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var first = init(io, testing.allocator, .{ .handler = testHandler, .addr = "127.0.0.1" });
    defer first.deinit();
    first.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const addr = first.boundAddress();
    const port = addr.getPort();

    // A connection the server closes first leaves the server side in
    // TIME_WAIT, on the listening port.
    const client = addr.connect(io, .{ .mode = .stream }) catch |err| return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    const accepted = try first.listener.?.accept(io);
    accepted.close(io);
    var rbuf: [16]u8 = undefined;
    var cr = client.reader(io, &rbuf);
    _ = cr.interface.discardRemaining() catch {};
    client.close(io);
    first.listener.?.deinit(io);
    first.listener = null;

    // Without SO_REUSEADDR the restart fails — the TIME_WAIT is really there.
    var plain = init(io, testing.allocator, .{ .handler = testHandler, .addr = "127.0.0.1", .port = port, .reuse_address = false });
    defer plain.deinit();
    try testing.expectError(error.ListenFailed, plain.bind());
    try testing.expectEqualStrings("AddressInUse", plain.bindErrorName().?);

    // The default binds over it…
    var restarted = init(io, testing.allocator, .{ .handler = testHandler, .addr = "127.0.0.1", .port = port });
    defer restarted.deinit();
    try restarted.bind();
    try testing.expectEqual(port, restarted.boundAddress().getPort());
    // …and still refuses a second instance on the live port.
    var intruder = init(io, testing.allocator, .{ .handler = testHandler, .addr = "127.0.0.1", .port = port });
    defer intruder.deinit();
    try testing.expectError(error.ListenFailed, intruder.bind());
    try testing.expectEqualStrings("AddressInUse", intruder.bindErrorName().?);

    // Two `reuse_port` servers share a port, as documented.
    var a = init(io, testing.allocator, .{ .handler = testHandler, .addr = "127.0.0.1", .reuse_port = true });
    defer a.deinit();
    try a.bind();
    var b = init(io, testing.allocator, .{ .handler = testHandler, .addr = "127.0.0.1", .port = a.boundAddress().getPort(), .reuse_port = true });
    defer b.deinit();
    try b.bind();
}

test "bind: BadAddress carries the underlying parse-error name" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = init(io, testing.allocator, .{ .handler = testHandler, .addr = "not-an-ip" });
    defer server.deinit();
    try testing.expectEqual(@as(?[]const u8, null), server.bindErrorName());
    try testing.expectError(error.BadAddress, server.bind());
    // Not pinned to a specific std parse-error tag (IPv4 vs IPv6 parsers
    // may change which one std picks) — the load-bearing assertion is that
    // *some* real error name survived instead of being discarded.
    const name = server.bindErrorName() orelse return error.TestExpectedNonNull;
    try testing.expect(name.len > 0);
}

/// The address actually bound, with the resolved port — for ephemeral-port
/// (port 0) setups. Valid after `bind`; before it, the unspecified IPv4
/// address with port 0.
pub fn boundAddress(s: *const Server) net.IpAddress {
    const l = s.listener orelse return .{ .ip4 = .unspecified(0) };
    return l.socket.address;
}

/// `NotBound`: `serve` before a successful `bind`.
pub const ServeError = error{ AcceptFailed, Canceled, NotBound };

/// Accept loop: dispatches connections until `shutdown` is called from
/// another thread (or accepting fails fatally), then waits for all
/// connection tasks to finish before returning. Call `bind` first. With
/// `Options.accept_threads` > 1 this fans the accept work out across N
/// core-pinned threads (see `serveMulti`).
///
/// An error, a cancelation at any time included, also while the connections are
/// waited for, ends them as `close` does, and cancels their tasks. The server is
/// then closed.
pub fn serve(s: *Server) ServeError!void {
    if (s.listener == null) return error.NotBound;
    // The timeouts' enforcer outlives every connection: the groups are
    // awaited before this defer cancels it. An `Io` with no concurrency to
    // give runs no reaper, and then no timeout applies.
    var reaper: ?std.Io.Future(std.Io.Cancelable!void) = if (wantsReaper(&s.options))
        s.io.concurrent(Reaper.run, .{ &s.reaper, s.io }) catch null
    else
        null;
    s.reaper.running = reaper != null;
    defer if (reaper) |*r| {
        r.cancel(s.io) catch {};
        s.reaper.running = false;
    };
    if (s.aux_listeners.len == 0) return s.serveOn(&s.listener.?, &s.group, &s.running);
    return s.serveMulti();
}

/// Accept on `listener` until `shutdown`, then wait for its connections.
fn serveOn(s: *Server, listener: *net.Server, group: *std.Io.Group, running: *Running) ServeError!void {
    // Every way out but the orderly one: a cancelation of either wait, and an
    // accept that failed for good.
    errdefer {
        s.endServing();
        group.cancel(s.io);
    }
    try s.acceptLoop(listener, group, running);
    try running.drain(s.io);
    try group.await(s.io);
}

/// `serve` fails: no connection may keep it waiting. A cancelation reaches a
/// task once, and a handler or a write may have used it up, so their sockets
/// are shut as well.
fn endServing(s: *Server) void {
    s.ended.store(true, .seq_cst);
    s.close();
    for (s.accepting) |*t| t.running.end(s.io);
}

/// The connection tasks of one accept loop, counted. What `serve` waits on before
/// it awaits their group: canceled there, a group cancels its tasks and waits for
/// them all before it says so.
const Running = struct {
    /// Twice the tasks that run; and 1 once `drain` is to wait no longer.
    state: std.atomic.Value(u32) = .init(0),

    fn spawn(r: *Running, group: *std.Io.Group, s: *Server, stream: net.Stream) std.Io.ConcurrentError!void {
        _ = r.state.fetchAdd(2, .acq_rel);
        errdefer _ = r.state.fetchSub(2, .acq_rel);
        try group.concurrent(s.io, run, .{ r, s, stream });
    }

    fn run(r: *Running, s: *Server, stream: net.Stream) void {
        // The group is awaited after this task, so `r` outlives the wake.
        defer if (r.state.fetchSub(2, .acq_rel) <= 3) s.io.futexWake(u32, &r.state.raw, 1);
        connMain(s, stream);
    }

    /// Until no task is left. `Canceled`: this wait was canceled, or `end` called.
    fn drain(r: *Running, io: std.Io) std.Io.Cancelable!void {
        while (true) {
            const now = r.state.load(.acquire);
            if (now & 1 != 0) return error.Canceled;
            if (now == 0) return;
            try io.futexWait(u32, &r.state.raw, now);
        }
    }

    /// Another thread's `drain` ends. It alone may cancel its group.
    fn end(r: *Running, io: std.Io) void {
        _ = r.state.fetchOr(1, .acq_rel);
        io.futexWake(u32, &r.state.raw, 1);
    }
};

/// One accept loop over `listener`, dispatching each admitted connection as
/// a concurrent task into `group`. Returns on `shutdown` (the listener
/// stops listening) or a fatal accept error; the caller awaits `group`.
fn acceptLoop(s: *Server, listener: *net.Server, group: *std.Io.Group, running: *Running) ServeError!void {
    while (true) {
        const stream = listener.accept(s.io) catch |err| switch (err) {
            error.SocketNotListening => return, // shutdown()
            error.Canceled => return error.Canceled,
            // Per-connection failures: keep accepting.
            error.ConnectionAborted,
            error.ProtocolFailure,
            error.BlockedByFirewall,
            => {
                fireError(s.options.on_error, s.options.on_error_ctx, .accept_failed, err, 0, null);
                continue;
            },
            // Resource exhaustion: back off briefly, keep accepting (Go logs
            // "Accept error: …; retrying" here).
            error.ProcessFdQuotaExceeded,
            error.SystemFdQuotaExceeded,
            error.SystemResources,
            => {
                fireError(s.options.on_error, s.options.on_error_ctx, .accept_failed, err, 0, null);
                sleepMs(s.io, 50) catch return error.Canceled;
                continue;
            },
            else => {
                fireError(s.options.on_error, s.options.on_error_ctx, .accept_failed, err, 0, null);
                return error.AcceptFailed;
            },
        };
        // Admission control, before anything is spent on the connection.
        // A reject closes the socket without writing a byte (documented on
        // `Options.on_connect`) and never counts as active.
        if (s.options.on_connect) |hook| {
            if (hook(s.options.on_connect_ctx, stream.socket.address) == .reject) {
                stream.close(s.io);
                continue;
            }
        }
        if (s.options.tcp_nodelay) setTcpNoDelay(stream.socket.handle);
        _ = s.active_conns.fetchAdd(1, .monotonic); // connMain decrements
        running.spawn(group, s, stream) catch |err| {
            // No task for it (thread or pid limit). Served inline, one
            // keep-alive client would hold the only accept loop for up to
            // `max_requests_per_conn` requests and nothing else would be
            // accepted; Go has no such fallback. Dropped, as `connMain` drops
            // a connection it has no memory for — unless the caller's `Io`
            // has no concurrency at all and asked for inline serving.
            if (s.options.serve_inline_without_concurrency) {
                connMain(s, stream);
            } else {
                _ = s.active_conns.fetchSub(1, .monotonic);
                fireError(s.options.on_error, s.options.on_error_ctx, .server_failed, err, 0, stream.socket.address);
                if (s.options.on_conn_state) |hook| {
                    hook(s.options.on_conn_state_ctx, stream.socket.address, .new);
                    hook(s.options.on_conn_state_ctx, stream.socket.address, .closed);
                }
                if (s.options.on_conn_closed) |hook| hook(s.options.on_conn_closed_ctx, .{
                    .peer = stream.socket.address,
                    .requests = 0,
                    .duration_ns = 0,
                    .end = .refused,
                });
                stream.close(s.io);
            }
        };
    }
}

/// Per-listener accept thread: pin to a core, run the accept loop, then
/// drain this thread's connection tasks before it exits.
const AcceptThread = struct {
    s: *Server,
    listener: *net.Server,
    group: std.Io.Group = .init,
    running: Running = .{},
    cpu: usize,
    /// Threads that have not finished, which `serveMulti` waits on.
    left: *std.atomic.Value(u32),
    result: ServeError!void = {},

    fn main(t: *AcceptThread) void {
        pinToCpu(t.cpu);
        t.result = t.s.serveOn(t.listener, &t.group, &t.running);
        // `serveMulti` joins the thread, so `left` outlives the wake.
        if (t.left.fetchSub(1, .acq_rel) == 1) t.s.io.futexWake(u32, &t.left.raw, 1);
    }
};

/// Multicore accept engine: one core-pinned OS thread per listener, each
/// with its own accept loop and connection group. Joins them all (drains
/// every connection) before returning; reports the first fatal accept error,
/// which ends the other loops and their connections too.
fn serveMulti(s: *Server) ServeError!void {
    const n = s.aux_listeners.len + 1;
    const gpa = s.gpa;

    const threads = gpa.alloc(AcceptThread, n) catch return error.AcceptFailed;
    defer gpa.free(threads);
    const handles = gpa.alloc(?std.Thread, n) catch return error.AcceptFailed;
    defer gpa.free(handles);

    var left: std.atomic.Value(u32) = .init(@intCast(n));
    for (threads, 0..) |*t, i| {
        t.* = .{
            .s = s,
            .listener = if (i == 0) &s.listener.? else &s.aux_listeners[i - 1],
            .cpu = i,
            .left = &left,
        };
    }
    s.accepting = threads;
    defer s.accepting = &.{};

    var spawn_failed = false;
    for (threads, handles) |*t, *h| {
        h.* = std.Thread.spawn(.{}, AcceptThread.main, .{t}) catch blk: {
            spawn_failed = true;
            _ = left.fetchSub(1, .acq_rel);
            break :blk null;
        };
    }
    // A spawn failure leaves some loops running; stop them all so the join
    // below cannot hang, then report the failure.
    if (spawn_failed) s.endServing();

    // Joining a thread is no cancelation point; this is.
    const waited: std.Io.Cancelable!void = while (true) {
        const now = left.load(.acquire);
        if (now == 0) break {};
        s.io.futexWait(u32, &left.raw, now) catch |err| break err;
    };
    if (waited) |_| {} else |_| s.endServing();

    var failed = spawn_failed;
    var canceled = false;
    for (threads, handles) |*t, h| if (h) |handle| {
        handle.join();
        // A thread's own `Canceled` is mostly `endServing` for another's failure.
        t.result catch |err| switch (err) {
            error.Canceled => canceled = true,
            else => failed = true,
        };
    };
    try waited;
    if (failed) return error.AcceptFailed;
    if (canceled) return error.Canceled;
}

/// Best-effort core pinning (Linux `sched_setaffinity`; a no-op elsewhere).
/// `cpu` indexes the CPUs this process may run on (a container's or service's
/// cpuset need not start at CPU 0), modulo their count so more listeners than
/// cores still spread deterministically instead of failing.
fn pinToCpu(cpu: usize) void {
    if (builtin.os.tag != .linux) return;
    const allowed = std.posix.sched_getaffinity(0) catch return;
    const set = nthAllowedCpu(allowed, cpu) orelse return;
    std.os.linux.sched_setaffinity(0, &set) catch {};
}

/// The set holding only the `n`-th (modulo their count) CPU of `allowed`;
/// null when `allowed` is empty.
fn nthAllowedCpu(allowed: std.os.linux.cpu_set_t, n: usize) ?std.os.linux.cpu_set_t {
    const count: usize = std.os.linux.CPU_COUNT(allowed);
    if (count == 0) return null;
    var left = n % count;
    for (allowed, 0..) |word, i| {
        const here: usize = @popCount(word);
        if (left >= here) {
            left -= here;
            continue;
        }
        var bits = word;
        while (left > 0) : (left -= 1) bits &= bits - 1; // drop the lowest set bit
        var set = std.mem.zeroes(std.os.linux.cpu_set_t);
        set[i] = bits & (~bits + 1);
        return set;
    }
    unreachable;
}

/// Best-effort `TCP_NODELAY` on a socket fd — disables Nagle so a completed
/// small response is not held back waiting for the peer's delayed ACK (see
/// `Options.tcp_nodelay` for the latency rationale). Failure is ignored: a
/// missing NODELAY only costs latency, never correctness, and a non-TCP fd
/// (e.g. a Unix socket) simply rejects the option. Public so a
/// bring-your-own-TLS server — which accepts the socket itself and hands the
/// decrypted stream to `serveStream`, bypassing this module's accept loop —
/// can apply the same tuning on the fd it owns.
pub fn setTcpNoDelay(handle: std.posix.socket_t) void {
    std.posix.setsockopt(
        handle,
        std.posix.IPPROTO.TCP,
        std.posix.TCP.NODELAY,
        &std.mem.toBytes(@as(c_int, 1)),
    ) catch {};
}

/// Convenience: `bind` + `serve`.
pub fn listen(s: *Server) (BindError || ServeError)!void {
    try s.bind();
    try s.serve();
}

/// Stop accepting: wakes every blocked accept loop (all N listeners in the
/// multicore engine), which then drain their connections and return. Safe to
/// call from another thread while `serve` runs.
pub fn shutdown(s: *Server) void {
    if (s.listener) |l| {
        const stream: net.Stream = .{ .socket = l.socket };
        stream.shutdown(s.io, .both) catch {};
    }
    for (s.aux_listeners) |l| {
        const stream: net.Stream = .{ .socket = l.socket };
        stream.shutdown(s.io, .both) catch {};
    }
}

fn sleepMs(io: std.Io, ms: u32) error{Canceled}!void {
    const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake };
    d.sleep(io) catch return error.Canceled;
}

// ── per-connection plumbing (socket side) ───────────────────────────────────

/// Interface buffer for the request-body decoders (mirrors the client).
const body_scratch_len = 4096;
/// Chunked-encoder scratch; only aggregates small writes, large writes pass
/// through as single chunks.
const chunk_scratch_len = 512;
/// Capture buffer for an incoming chunked request's trailer section (Task 3);
/// a trailer block larger than this is truncated (excess still drained).
const trailer_scratch_len = 1024;
/// How much unread request body to drain after the handler before giving up
/// on keep-alive (Go's maxPostHandlerReadBytes).
const max_unread_body_drain = 256 * 1024;
/// Scratch bound for request-path normalization (a private copy so the raw
/// `Request.target` is preserved): the longest request PATH this server will
/// normalize, and so the longest it will serve -- above it the answer is 414
/// rather than routing raw. The query string is not counted; `path` is the
/// target up to the '?'.
///
/// ⚠ This is NOT `max_request_line_bytes`, which still defaults to 8 KiB: a
/// request line may carry that much, and a query string may use all of it,
/// but the path half of it stops here.
///
/// ⭐⭐ 8 KiB until 2026-08-29, and the number is not free: this buffer sits on
/// the serving frame, and that frame is the per-connection memory of any server
/// that gives a connection its own stack (see `frame_probe`). Measured against
/// a live server -- 256 TLS connections at saturation, io_uring, ReleaseFast --
/// dropping it to 2 KiB took anonymous memory from 41.4-42.5 KiB per connection
/// to 38.1 and the serving frame from 18,640 B to 12,496. Dropping it further,
/// to 512 B, bought nothing measurable (37.7 KiB): residency is counted in
/// pages and the rest of the frame is already dense.
///
/// ⚠ And it has to be the DECLARED size that shrinks. Not writing to the
/// buffer does nothing at all -- the frame is one contiguous allocation whose
/// every page carries something live -- which is why the dot-segment skip
/// above this saves work but not a byte of memory.
const max_normalized_path = 2 * 1024;

/// What the origin-form path guard turns away, and the status each maps to
/// on both protocols: `PathTooLong` → 414, `PathForbidden` → 400.
pub const PathGuardError = error{ PathTooLong, PathForbidden };

/// The path guard the h1 request line has always had, as one predicate so
/// the h2 `:path` is held to exactly the same thing (RFC 3986 §5.2.4 +
/// path-truncation tricks): longer than `max_normalized_path` is 414, an
/// embedded NUL or `%00` is 400. Origin-form only — the caller has already
/// established `path[0] == '/'`. Normalization itself is `normalizePathInto`,
/// and `pathHasDotSegments` says whether it has anything to do.
pub fn checkOriginPath(path: []const u8) PathGuardError!void {
    if (path.len > max_normalized_path) return error.PathTooLong;
    if (std.mem.findScalar(u8, path, 0) != null or
        std.ascii.findIgnoreCase(path, "%00") != null)
        return error.PathForbidden;
}

/// Whether `removeDotSegments` would move a byte of `path`: every branch of
/// it that does needs a "/." to fire, and a path without one comes back byte
/// for byte at the same length — so a caller may skip the copy.
pub fn pathHasDotSegments(path: []const u8) bool {
    return std.mem.find(u8, path, "/.") != null;
}

/// Copy `path` into `buf` (which must hold `path.len` bytes) and collapse
/// its `.`/`..` segments there, so a `..` cannot walk a route prefix. The
/// raw target is never touched; percent-encoding is NOT decoded, so `%2F`/
/// `%2E` can never turn into a routing separator or a dot-segment;
/// `removeDotSegments` clamps at root (a leading `..` is dropped, never
/// escapes). Returns the normalized path, a prefix of `buf`;
/// `error.NoSpaceLeft` when `buf` is shorter than `path`.
pub fn normalizePathInto(buf: []u8, path: []const u8) error{NoSpaceLeft}![]const u8 {
    if (buf.len < path.len) return error.NoSpaceLeft;
    @memcpy(buf[0..path.len], path);
    return buf[0..http.removeDotSegments(buf[0..path.len])];
}

/// The per-connection slab `connMain` allocates, or null on `usize` overflow.
fn slabSize(o: *const Options) ?usize {
    var total: usize = body_scratch_len + chunk_scratch_len + trailer_scratch_len;
    for ([_]usize{ o.read_buffer_size, o.write_buffer_size, o.max_header_bytes, o.response_buffer_size }) |n| {
        total = std.math.add(usize, total, n) catch return null;
    }
    return total;
}

fn connMain(s: *Server, stream: net.Stream) void {
    defer stream.close(s.io);
    defer _ = s.active_conns.fetchSub(1, .monotonic); // paired with serve()

    // `Options.on_conn_closed`: declared first so it runs last, after `.closed`
    // and after `reportTimeout`. Every exit below that has served something
    // sets `end` / `requests`; the default is a connection that was dropped.
    const started_ns = nowNs(s.io);
    var sum_end: ConnEnd = .refused;
    var sum_requests: u64 = 0;
    var sum_phase: ?TimeoutPhase = null;
    defer if (s.options.on_conn_closed) |hook| hook(s.options.on_conn_closed_ctx, .{
        .peer = stream.socket.address,
        .requests = sum_requests,
        .duration_ns = nowNs(s.io) -| started_ns,
        .end = sum_end,
        .timeout_phase = if (sum_end == .timed_out) sum_phase else null,
    });

    // `on_connect` already admitted this connection up in the accept loop,
    // but `.new`/`.closed` are fired by the serving functions below — so
    // every exit that happens BEFORE one of them runs reports nothing at
    // all. A consumer that counts admissions and decrements on `.closed`
    // (which is exactly what `abuseguard`'s per-IP and global connection
    // caps do) then leaks that slot permanently.
    //
    // That was not merely the OOM edge it was documented as. With h2c
    // enabled, `detectH2Preface` below turns a stalled or reset peer into
    // `error.ReadFailed` and drops the connection — client-triggered, one
    // idle socket per leaked slot, which is precisely the traffic shape
    // such a consumer exists to defend against.
    //
    // Both states are reported, not just `.closed`: the pair is what an
    // observer is promised, and a bare `.closed` for a connection it never
    // saw open is its own inconsistency. `serveStream` and the h2 session
    // keep firing their own pair — they are public entry points in their
    // own right — so this runs only when neither of them was reached.
    var served = false;
    defer if (!served) {
        if (s.options.on_conn_state) |hook| {
            hook(s.options.on_conn_state_ctx, stream.socket.address, .new);
            hook(s.options.on_conn_state_ctx, stream.socket.address, .closed);
        }
    };

    const o = &s.options;
    const tls_sess: ?*TlsSession = if (comptime tls_enabled)
        (if (o.tls) |t| TlsSession.create(s.gpa, s.io, t) catch return else null)
    else
        null;
    defer if (tls_sess) |t| t.destroy();
    const total = slabSize(o) orelse return; // refused by `init`; `options` is a pub field
    const slab = s.gpa.alloc(u8, total) catch return; // overloaded: drop the connection
    defer s.gpa.free(slab);

    // Compression working memory (deflate state + window), only when the
    // feature is on. Same overload policy as the slab.
    const gz: ?*GzipScratch = if (o.compression != null)
        s.gpa.create(GzipScratch) catch return
    else
        null;
    defer if (gz) |p| s.gpa.destroy(p);

    // Inbound gzip request-body decoder working memory (Task 1), only when
    // request decoding is enabled. Same overload policy as the slab.
    const gunzip: ?*GunzipScratch = if (o.max_decompressed_request_bytes != 0)
        s.gpa.create(GunzipScratch) catch return
    else
        null;
    defer if (gunzip) |p| s.gpa.destroy(p);

    var off: usize = 0;
    const read_buf = slab[off..][0..o.read_buffer_size];
    off += o.read_buffer_size;
    const write_buf = slab[off..][0..o.write_buffer_size];
    off += o.write_buffer_size;
    const bufs: StreamBuffers = .{
        .head = slab[off..][0..o.max_header_bytes],
        .response_body = slab[off + o.max_header_bytes ..][0..o.response_buffer_size],
        .request_body = slab[off + o.max_header_bytes + o.response_buffer_size ..][0..body_scratch_len],
        .chunk = slab[off + o.max_header_bytes + o.response_buffer_size + body_scratch_len ..][0..chunk_scratch_len],
        .trailers = slab[off + o.max_header_bytes + o.response_buffer_size + body_scratch_len + chunk_scratch_len ..][0..trailer_scratch_len],
        .gzip = gz,
        .gunzip = gunzip,
    };

    // All read buffering lives in the TimeoutReader (bounds head lines and
    // lets the timeout check see leftover bytes); the stream reader itself
    // is unbuffered. Same shape on the write side: the TimeoutWriter owns
    // the buffer so every socket write runs under its stall deadline.
    // The wrappers take the concrete socket reader/writer, not just their
    // interfaces: `err` — the only place a cancelation survives — lives on
    // the concrete type.
    var watch: Watch = .{ .stream = stream };
    const watched = s.reaper.running;
    if (watched) s.reaper.add(s.io, &watch);
    defer if (watched) s.reaper.remove(s.io, &watch);
    const w: ?*Watch = if (watched) &watch else null;
    var sr = stream.reader(s.io, read_buf[0..0]);
    // Under TLS the transport buffers are the TLS record ones (the HTTP
    // loops get `read_buf` / `write_buf` through the adapters below).
    var tr: TimeoutReader = .init(&sr, s.io, w, o.read_timeout_ms, o.request_timeout_ms, if (tls_sess) |t| t.in_buf else read_buf);
    var sw = stream.writer(s.io, write_buf[0..0]);
    var tw: TimeoutWriter = .init(&sw, s.io, w, o.write_timeout_ms, if (tls_sess) |t| t.out_buf else write_buf);
    tr.header_timeout_ms = o.read_header_timeout_ms;
    tr.idle_timeout_ms = o.idle_timeout_ms;
    var control: ConnControl = .{ .server = s, .stream = stream, .tr = &tr, .tw = &tw, .response_timeout_ms = o.response_timeout_ms, .state = .init(.fresh), .accepted_ns = nowNs(s.io) };
    // Registered before the first wait (a PROXY header, a TLS handshake and
    // the h2c preface are waits too: `fresh`, as Go's `StateNew`). A connection
    // that registers behind `close`'s sweep finds `closed` set and ends itself;
    // `shutdownGraceful` sweeps again until no connection is left.
    s.register(&control);
    defer s.unregister(&control);
    if (s.closed.load(.seq_cst)) return;
    tr.beginAccept();

    // PROXY protocol: the real client's address replaces the socket peer
    // for everything the handler and the access-side modules see.
    var peer = stream.socket.address;
    if (o.proxy_protocol) |pp| {
        var hbuf: [proxyproto.default_max_v2_len]u8 = undefined;
        const got = proxyproto.read(&tr.reader, &hbuf, .{
            .peer = netaddr.Ip.fromStd(stream.socket.address),
            .trusted = pp.trusted,
            .required = pp.required,
            .max_v2_len = @min(proxyproto.default_max_v2_len, o.read_buffer_size),
        }) catch |e| {
            fireError(o.on_error, o.on_error_ctx, .request_refused, e, 0, stream.socket.address);
            sum_end = if (tr.timed_out or tw.timed_out) s.connEnd(&tr, &tw) else .errored;
            return;
        };
        if (got) |h| if (h.command == .proxy and (h.family == .tcp4 or h.family == .tcp6)) {
            if (h.source) |src| switch (src) {
                .inet => |i| peer = i.ip.toStd(i.port),
                .unix => {},
            };
        };
    }

    // TLS: handshake over the raw transport, then the loops read and write
    // through the adapters.
    var app_in: *Reader = &tr.reader;
    var app_out: *Writer = &tw.writer;
    var tls_h2 = false;
    if (tls_sess) |t| {
        const alpn = t.handshake(&tr.reader, &tw.writer, read_buf, write_buf) catch |e| {
            fireError(o.on_error, o.on_error_ctx, .request_refused, e, 0, stream.socket.address);
            sum_end = if (tr.timed_out or tw.timed_out) s.connEnd(&tr, &tw) else .errored;
            return;
        };
        app_in = &t.app_in.reader;
        app_out = &t.app_out.writer;
        control.tls = t;
        tls_h2 = if (alpn) |p| std.mem.eql(u8, p, http.alpn_h2) else false;
        if (comptime tls_enabled) if (tls_h2 and o.h2_dispatcher != null) t.share();
    }
    var tls_closed = false;
    defer if (tls_sess) |t| {
        if (!tls_closed) t.close();
    };

    // h2c (opt-in): a connection that opens with the HTTP/2 client preface
    // is served as HTTP/2 with the same handler; anything else falls
    // through to the HTTP/1.1 loop below with nothing consumed. The stall
    // timeout guards the peek; the whole-REQUEST deadline stays h1-only
    // (it has no natural shape on a multiplexed connection) — but the
    // connection as a whole still gets an absolute lifetime cap, armed once
    // below (A1 http F7).
    if ((tls_sess != null and tls_h2) or (tls_sess == null and o.enable_h2c)) {
        const is_h2 = if (tls_sess != null) true else detectH2Preface(&tr.reader) catch { // stalled/reset: drop
            sum_end = s.connEnd(&tr, &tw);
            // The peer never got past the protocol peek: no request began, so
            // the reader's phase (still its initial one) says nothing; idle.
            sum_phase = timeoutPhase(&tr, &tw, true);
            return;
        };
        if (is_h2) {
            served = true;
            tr.endAccept();
            tr.armConnection(o.max_h2c_connection_ms);
            // The cap holds for what the connection writes as well: while its
            // task stands in a write nothing reads, and nothing looks at the
            // reader's deadline.
            tw.conn_deadline_ns = tr.conn_deadline_ns;
            // h2 has no per-request deadlines: the control carries only the
            // drain state there.
            control.tr = null;
            control.tw = null;
            tr.control = &control;
            if (control.state.cmpxchgStrong(.fresh, .active, .seq_cst, .seq_cst) != null) return;
            h2s.serve(s.gpa, .{
                .handler = o.handler,
                .context = o.context,
                .server_name = o.server_name,
                .alt_svc = o.alt_svc,
                .error_headers = o.error_headers,
                .now = if (o.emit_date) .{ .ctx = @ptrCast(&s.io), .epochSeconds = ioEpochSeconds } else null,
                .peer = peer,
                .is_tls = tls_sess != null,
                .early = if (tls_sess) |t| t.early() else null,
                .max_header_bytes = o.max_header_bytes,
                .max_body_bytes = o.max_body_bytes,
                .response_buffer_size = o.response_buffer_size,
                .compression = o.compression,
                .gzip_scratch = gz,
                .encoder_provider = o.encoder_provider,
                .max_decompressed_request_bytes = o.max_decompressed_request_bytes,
                .verify_inbound_trailer = o.verify_inbound_trailer,
                .on_conn_state = o.on_conn_state,
                .on_conn_state_ctx = o.on_conn_state_ctx,
                .on_error = o.on_error,
                .on_error_ctx = o.on_error_ctx,
                .control = &control,
                // Deliberately not forwarded: the h2 codec's working memory
                // has a different shape (per-stream, not per-request) and
                // lending it is a separate change. `Options.buffers_provider`
                // is documented as h1-only for that reason.
                .limits = o.h2_limits,
                .stream_request = o.h2_stream_request,
                .body_limits = o.h2_body_limits orelse o.body_limits,
                .allow_connect = o.h2_allow_connect,
                .websocket = o.h2_websocket,
                .connect_protocols = o.h2_connect_protocols,
                .priorities = o.h2_priorities,
                .dispatcher = o.h2_dispatcher,
            }, app_in, app_out);
            reportTimeout(o, stream, &tr, &tw, true);
            sum_end = s.connEnd(&tr, &tw);
            sum_phase = timeoutPhase(&tr, &tw, true);
            // The session's own clock, which it reported itself: what ended
            // the connection, whatever became of the GOAWAY after it.
            if (control.head_late) {
                sum_end = .timed_out;
                sum_phase = .head;
            }
            sum_requests = control.requests.load(.monotonic);
            if (control.read_ended.load(.acquire)) awaitTaken(s.io, stream, taken_stall_ms, taken_max_ms);
            lingerClose(s.io, stream, &tr.reader);
            return;
        }
    }

    served = true;
    serveLoop(.{
        .handler = o.handler,
        .context = o.context,
        .server_name = o.server_name,
        .alt_svc = o.alt_svc,
        .error_headers = o.error_headers,
        .now = if (o.emit_date) .{ .ctx = @ptrCast(&s.io), .epochSeconds = ioEpochSeconds } else null,
        .peer = peer,
        .is_tls = tls_sess != null,
        .early = if (tls_sess) |t| t.early() else null,
        .max_request_line_bytes = o.max_request_line_bytes,
        .max_body_bytes = o.max_body_bytes,
        .body_limits = o.body_limits,
        .on_conn_state = o.on_conn_state,
        .on_conn_state_ctx = o.on_conn_state_ctx,
        .on_error = o.on_error,
        .on_error_ctx = o.on_error_ctx,
        .buffers_provider = o.buffers_provider,
        .compression = o.compression,
        .encoder_provider = o.encoder_provider,
        .max_decompressed_request_bytes = o.max_decompressed_request_bytes,
        .verify_inbound_trailer = o.verify_inbound_trailer,
        .max_requests_per_conn = o.max_requests_per_conn,
        .control = &control,
    }, app_in, app_out, bufs);
    reportTimeout(o, stream, &tr, &tw, false);
    sum_end = s.connEnd(&tr, &tw);
    sum_phase = timeoutPhase(&tr, &tw, false);
    sum_requests = control.requests.load(.monotonic);
    // The connection ends by our choice, with a request the client may still
    // be sending. Not one that is lost or timed out, and not while the
    // server stops: `enterIdle` refuses then, and a shutdown that begins
    // meanwhile finds the connection idle and ends its read
    // (`closeConnections`), so no `shutdownGraceful` waits for this.
    if (control.unread and sum_end == .normal and !s.ended.load(.seq_cst) and control.enterIdle()) {
        // The end of TLS first: what follows our FIN is not looked at.
        if (tls_sess) |t| {
            t.close();
            tls_closed = true;
        }
        lingerUnread(s.io, stream, &tr);
    }
}

/// How a served connection ended, from what its reader and writer recorded.
fn connEnd(s: *const Server, tr: *const TimeoutReader, tw: *const TimeoutWriter) ConnEnd {
    if (tr.timed_out or tw.timed_out) return .timed_out;
    // A canceled wait is the server shutting down, not a fault of the peer; so is
    // a socket that `endServing` shut.
    if (s.ended.load(.seq_cst)) return .normal;
    if (tr.src.err != null and !tr.canceled) return .errored;
    if (tw.dst.err != null and !tw.canceled) return .errored;
    return .normal;
}

/// The deadline that ended the connection (null when none did), from what its
/// reader and writer recorded. Shared by `reportTimeout` (the `on_error` error
/// name) and `ConnSummary.timeout_phase`, so the two cannot disagree.
fn timeoutPhase(tr: *const TimeoutReader, tw: *const TimeoutWriter, is_h2: bool) ?TimeoutPhase {
    if (tw.timed_out) return .write;
    if (!tr.timed_out) return null;
    if (is_h2 or tr.upgraded) return .idle;
    return switch (tr.phase) {
        .idle => .idle,
        .head => .head,
        .body => .body,
    };
}

/// `ErrorKind.timed_out` for a connection a deadline ended, naming the phase.
fn reportTimeout(o: *const Options, stream: net.Stream, tr: *const TimeoutReader, tw: *const TimeoutWriter, is_h2: bool) void {
    const hook = o.on_error orelse return;
    const phase = timeoutPhase(tr, tw, is_h2) orelse return;
    const err: anyerror = switch (phase) {
        .write => if (tw.response_deadline_ns != 0 and nowNs(tw.io) >= tw.response_deadline_ns) error.ResponseTimeout else error.WriteTimeout,
        .idle => if (is_h2 or tr.upgraded) error.ReadTimeout else if (tr.keep_alive_wait) error.IdleTimeout else error.NoRequestTimeout,
        .head => error.HeadTimeout,
        .body => error.BodyTimeout,
    };
    hook(o.on_error_ctx, .timed_out, err, 0, stream.socket.address);
}

/// Bytes `lingerClose` reads and drops before it gives up on a peer that keeps
/// sending after we stopped.
const max_linger_drain = 64 * 1024;

/// Close the write side, then read and drop what the peer still sends until
/// it closes too (or `max_linger_drain` bytes, or the reader's stall timeout).
///
/// An h2 session ends with frames the peer has not read yet — our GOAWAY,
/// the last responses — while the peer may still be sending (a PING after its
/// own GOAWAY, a request racing the close). Closing a socket with unread input
/// makes the kernel answer with RST instead of FIN, and a RST can discard the
/// peer's unread receive buffer: the GOAWAY that explains the close is lost
/// exactly when it matters. h2spec 3.8/1 and 7/1 caught it (a GOAWAY then a
/// PING: "connection reset by peer"). The h1 loop's equivalent is its bounded
/// unread-body drain.
fn lingerClose(io: std.Io, stream: net.Stream, in: *Reader) void {
    return lingerFor(io, stream, in, max_linger_drain);
}

/// How long `awaitTaken` waits while the peer takes nothing, and in all
/// (nginx lingers for up to 30 s, too).
const taken_stall_ms = 5_000;
const taken_max_ms = 30_000;

/// For a connection whose read was ended by shutting the receive side down
/// (`ConnControl.wakeRead`): `lingerClose` finds the end of the stream there and
/// waits for nobody. Once our FIN is queued the kernel then answers whatever the
/// peer still sends (credit, the answer to a PING) with a reset, and drops what
/// the peer has not taken yet, the tail of the last response. So the FIN waits
/// until all that was written is taken. Linux only: elsewhere the system does
/// not say what is taken.
fn awaitTaken(io: std.Io, stream: net.Stream, stall_ms: u32, max_ms: u32) void {
    const nap_ms = 5;
    var least: usize = std.math.maxInt(usize);
    var still: u32 = 0;
    for (0..max_ms / nap_ms) |_| {
        const left = h2_client.unsentOctets(stream.socket) orelse return;
        if (left == 0) return;
        still = if (left < least) 0 else still + nap_ms;
        if (still >= stall_ms) return;
        least = @min(least, left);
        io.sleep(.fromMilliseconds(nap_ms), .awake) catch return;
    }
}

test "awaitTaken: waits while the peer takes something, not for one that takes nothing, and not for ever" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    const any: net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = any.listen(io, .{}) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer listener.deinit(io);
    const peer = listener.socket.address.connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer peer.close(io);
    const ours = try listener.accept(io);
    defer ours.close(io);
    const Since = struct {
        fn ms(of: std.Io, start: std.Io.Timestamp) i64 {
            return start.durationTo(std.Io.Clock.awake.now(of)).toMilliseconds();
        }
    };

    // Nothing is on its way: no wait.
    var start = std.Io.Clock.awake.now(io);
    awaitTaken(io, ours, 60_000, 60_000);
    try testing.expect(Since.ms(io, start) < 30_000);

    // The peer reads nothing until its socket is full, and some stays with us.
    const linux = std.os.linux;
    const some: [4096]u8 = @splat('x');
    while (true) {
        const rc = linux.sendto(ours.socket.handle, &some, some.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .AGAIN => if (h2_client.unsentOctets(ours.socket).? != 0) break,
            else => return error.TestUnexpectedResult,
        }
    }
    start = std.Io.Clock.awake.now(io);
    awaitTaken(io, ours, 200, 60_000); // takes nothing
    var took = Since.ms(io, start);
    try testing.expect(took >= 190 and took < 30_000);
    start = std.Io.Clock.awake.now(io);
    awaitTaken(io, ours, 60_000, 200); // in all
    took = Since.ms(io, start);
    try testing.expect(took >= 190 and took < 30_000);

    // It reads, with pauses that together are longer than the wait for one that takes nothing.
    const Reader_ = struct {
        fn run(of: std.Io, s: net.Stream, left: *std.atomic.Value(bool)) void {
            var buf: [65_536]u8 = undefined;
            while (!left.load(.acquire)) {
                _ = linux.recvfrom(s.socket.handle, &buf, buf.len, linux.MSG.DONTWAIT, null, null);
                of.sleep(.fromMilliseconds(20), .awake) catch return;
            }
        }
    };
    var left: std.atomic.Value(bool) = .init(false);
    const thread = try std.Thread.spawn(.{}, Reader_.run, .{ io, peer, &left });
    defer thread.join();
    defer left.store(true, .release);
    awaitTaken(io, ours, 2_000, 60_000);
    try testing.expectEqual(0, h2_client.unsentOctets(ours.socket).?);
}

/// How long, and for how many octets, an HTTP/1.1 connection that ends with
/// a request unread goes on reading after its last answer (`lingerUnread`).
/// nginx reads for up to 30 s (`lingering_time`), Go sleeps half a second
/// and reads nothing. Enough for a client to see the answer and stop; a
/// client that sends on gets its reset after this.
const unread_linger_ms = 1000;
const max_unread_linger = 1024 * 1024;

/// `lingerClose` for an HTTP/1.1 connection that ends while its client may
/// still be sending (`ConnControl.unread`): an answer that went out ahead of
/// the request's end (a 413, a handler that read nothing) is followed by our
/// FIN, and the client's octets are read and dropped for a while. Closing at
/// once, with octets unread or more of them on their way, makes the kernel
/// send a reset: it drops what of the answer was not sent yet, and on some
/// systems what the client has not read yet. Needs the `Reaper` for its
/// clock: without one a silent client would hold the connection for ever, so
/// nothing is waited for then.
fn lingerUnread(io: std.Io, stream: net.Stream, tr: *TimeoutReader) void {
    if (tr.watch == null) return;
    // Its own clock alone: not the request's, nor its route's (`body_limits`).
    tr.body = .{};
    tr.deadline_ns = 0;
    tr.keep_alive_wait = false;
    tr.phase = .body;
    tr.phase_deadline_ns = tr.afterMs(unread_linger_ms);
    lingerFor(io, stream, &tr.reader, max_unread_linger);
}

fn lingerFor(io: std.Io, stream: net.Stream, in: *Reader, most: usize) void {
    stream.shutdown(io, .send) catch return;
    var left: usize = most;
    while (left != 0) {
        const n = in.discard(.limited(left)) catch return; // EOF, reset or stall: done
        if (n == 0) return;
        left -= n;
    }
}

/// Peek (never consume) whether the connection opens with the HTTP/2
/// client preface (RFC 9113 §3.3 prior knowledge). Compares incrementally
/// against whatever has arrived, so a short HTTP/1.1 request never blocks
/// waiting for 24 bytes — any real h1 method token diverges from
/// "PRI * HTTP/2.0" within its first bytes.
fn detectH2Preface(in: *Reader) error{ReadFailed}!bool {
    if (in.buffer.len < h2.preface.len) return false; // cannot peek that far
    var need: usize = 1;
    while (true) {
        const got = in.peekGreedy(need) catch |err| switch (err) {
            // Closed before 24 bytes: not a preface — the h1 path answers
            // (or quietly closes), exactly as without detection.
            error.EndOfStream => return false,
            error.ReadFailed => return error.ReadFailed,
        };
        const n = @min(got.len, h2.preface.len);
        if (!std.mem.eql(u8, got[0..n], h2.preface[0..n])) return false;
        if (got.len >= h2.preface.len) return true;
        need = got.len + 1;
    }
}

fn ioEpochSeconds(ctx: ?*anyopaque) i64 {
    const io: *const std.Io = @ptrCast(@alignCast(ctx.?));
    const ts = std.Io.Clock.real.now(io.*);
    return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_s));
}

/// Monotonic now (the `Io`'s `.awake` clock) in nanoseconds.
fn nowNs(io: std.Io) u64 {
    return @intCast(@max(0, std.Io.Timestamp.now(io, .awake).nanoseconds));
}

/// One connection's deadlines, as the server's `Reaper` sees them. Each is
/// the absolute `.awake` time by which the blocking read (or write) now in
/// progress must finish; 0 = no such call in progress. Separate for reads
/// and writes: an h2 dispatcher may do both at once on one connection.
const Watch = struct {
    stream: net.Stream,
    read_deadline_ns: std.atomic.Value(u64) = .init(0),
    write_deadline_ns: std.atomic.Value(u64) = .init(0),
    /// Set by the reaper before it shuts the socket down, so the blocked
    /// call's failure is filed as a timeout and not as a dead peer.
    read_expired: std.atomic.Value(bool) = .init(false),
    write_expired: std.atomic.Value(bool) = .init(false),
    node: std.DoublyLinkedList.Node = .{},
};

/// The server's timeout enforcer: one task per `serve`, not one per
/// connection. Every `tick_ms` it shuts down (`Stream.shutdown(.both)`) each
/// registered connection whose read or write deadline has passed, which ends
/// the blocked call inside `std.Io`. Timeouts therefore fire up to one tick
/// late, and the only per-read cost is a clock read and two atomic stores —
/// where a `poll(2)` before every read used to be, outside `std.Io` and
/// invisible to any `Io` but the OS one (a simulator, an evented `Io`).
const Reaper = struct {
    mutex: std.Io.Mutex = .init,
    list: std.DoublyLinkedList = .{},
    tick_ms: u32 = 100,
    /// The reaper task is running: connections register with it.
    running: bool = false,

    fn add(r: *Reaper, io: std.Io, w: *Watch) void {
        r.mutex.lockUncancelable(io);
        defer r.mutex.unlock(io);
        r.list.append(&w.node);
    }

    fn remove(r: *Reaper, io: std.Io, w: *Watch) void {
        r.mutex.lockUncancelable(io);
        defer r.mutex.unlock(io);
        r.list.remove(&w.node);
    }

    fn run(r: *Reaper, io: std.Io) std.Io.Cancelable!void {
        while (true) {
            try sleepMs(io, r.tick_ms);
            r.sweep(io, nowNs(io));
        }
    }

    fn sweep(r: *Reaper, io: std.Io, now: u64) void {
        r.mutex.lockUncancelable(io);
        defer r.mutex.unlock(io);
        var it = r.list.first;
        while (it) |n| : (it = n.next) {
            const w: *Watch = @fieldParentPtr("node", n);
            const read_late = expire(&w.read_deadline_ns, &w.read_expired, now);
            const write_late = expire(&w.write_deadline_ns, &w.write_expired, now);
            if (read_late or write_late) w.stream.shutdown(io, .both) catch {};
        }
    }

    /// Claims a passed deadline. The compare-and-swap loses to a connection
    /// that finished its call and re-armed in the meantime.
    fn expire(deadline: *std.atomic.Value(u64), expired: *std.atomic.Value(bool), now: u64) bool {
        const d = deadline.load(.acquire);
        if (d == 0 or now < d) return false;
        if (deadline.cmpxchgStrong(d, 0, .acq_rel, .acquire) != null) return false;
        expired.store(true, .release);
        return true;
    }
};

/// The tick that keeps a timeout's lateness under a tenth of the shortest
/// one configured, within 1..100 ms.
fn reaperTickMs(o: *const Options) u32 {
    var shortest: u32 = std.math.maxInt(u32);
    for ([_]u32{ o.read_timeout_ms, o.request_timeout_ms, o.write_timeout_ms, o.read_header_timeout_ms, o.idle_timeout_ms, o.response_timeout_ms }) |t| {
        if (t != 0) shortest = @min(shortest, t);
    }
    if (capsH2(o)) shortest = @min(shortest, o.max_h2c_connection_ms);
    return std.math.clamp(shortest / 10, 1, 100);
}

fn wantsReaper(o: *const Options) bool {
    return o.read_timeout_ms != 0 or o.request_timeout_ms != 0 or o.write_timeout_ms != 0 or
        o.read_header_timeout_ms != 0 or o.idle_timeout_ms != 0 or o.response_timeout_ms != 0 or
        capsH2(o);
}

/// A connection of this server can be HTTP/2 (cleartext by the preface, or by
/// ALPN over TLS) and has the lifetime cap then, which needs the clock as any
/// timeout does.
fn capsH2(o: *const Options) bool {
    return o.max_h2c_connection_ms != 0 and (o.enable_h2c or o.tls != null);
}

/// Wraps the connection reader: before every refill that would block, arms
/// the connection's read deadline — the stall timeout, clamped to the
/// whole-request deadline (armed per request by the serving loop) — for the
/// `Reaper`, and disarms it after. A stalled peer or an expired deadline
/// becomes `error.ReadFailed` with `timed_out` set and the connection is
/// dropped. Because the deadline is re-armed on every refill, a dribbling
/// client (one byte per stall window) is bounded too — the stall timeout
/// alone cannot do that. Without a `Watch` (no reaper running) nothing is
/// bounded.
///
/// Cancelation is recorded out of band, in `canceled`, for the same reason
/// std records it out of band on the socket reader: `Reader.StreamError`
/// cannot carry `error.Canceled`, so a vtable implementation has nowhere to
/// *return* it however well it knows. The reason a read failed survives
/// only on `src.err`, which `readFailure` consults before flattening.
///
/// `timed_out` and `canceled` stay separate deliberately: a peer that
/// stopped talking and a connection its own server gave up on are different
/// events, and folding either into the other is how a shutdown comes to
/// look like a slowloris.
///
/// Not movable after `reader` has been handed out.
const TimeoutReader = struct {
    io: std.Io,
    /// The socket reader itself, not just its interface — the concrete type
    /// is what carries `err`, and that is where a cancelation lives.
    src: *net.Stream.Reader,
    watch: ?*Watch,
    timeout_ms: u32,
    request_timeout_ms: u32,
    /// Monotonic whole-request deadline; 0 = unarmed.
    deadline_ns: u64 = 0,
    /// Monotonic absolute connection-lifetime deadline (A1 http F7); 0 =
    /// unarmed. Independent of `deadline_ns`: h1 arms only the request
    /// deadline (re-armed every request), `enable_h2c` arms only this one
    /// (once, at connection start) — see `armConnection`.
    conn_deadline_ns: u64 = 0,
    /// h1 only: where the connection is in its request cycle, and the
    /// absolute deadline of that phase (idle: `idle_timeout_ms`, head:
    /// `read_header_timeout_ms`; 0 = none). Set through `Deadlines`.
    phase: enum { idle, head, body } = .body,
    phase_deadline_ns: u64 = 0,
    header_timeout_ms: u32 = 0,
    idle_timeout_ms: u32 = 0,
    /// The wait in progress is between two requests, not the first one:
    /// only then does `idle_timeout_ms` replace the stall timeout (Go's
    /// `IdleTimeout` starts after the first response, too).
    keep_alive_wait: bool = false,
    /// A request head has arrived on this connection.
    had_request: bool = false,
    /// The connection was handed to its handler (`Request.upgraded`): what
    /// ends a read from here on is a clock the handler set, and no phase of a
    /// request.
    upgraded: bool = false,
    /// What `Options.body_limits` said of the clocks of the request in hand.
    /// Set when its head is in (`bodyClocks`), gone when its handler is done
    /// (`bodyOver`): no connection waits for a next request with it.
    body: BodyClock = .{},
    reader: Reader,
    timed_out: bool = false,
    /// The read that failed last did so because its task was canceled. The
    /// connection may go on after that (a handler gave up reading a body), and
    /// end for another reason.
    canceled: bool = false,
    /// Whose `ConnControl.probe` is asked before the stall timeout ends the
    /// connection.
    control: ?*ConnControl = null,

    fn init(src: *net.Stream.Reader, io: std.Io, watch: ?*Watch, timeout_ms: u32, request_timeout_ms: u32, buffer: []u8) TimeoutReader {
        return .{
            .io = io,
            .src = src,
            .watch = watch,
            .timeout_ms = timeout_ms,
            .request_timeout_ms = request_timeout_ms,
            .reader = .{
                .vtable = &.{ .stream = streamFn },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    /// One route's clocks for a body over HTTP/1.1 (`Options.body_limits`).
    const BodyClock = struct {
        /// In place of `timeout_ms` for a read of the body. Null: that one.
        stall_ms: ?u32 = null,
        /// The rate: the octets that `window_ns` of waiting has to bring.
        /// 0: no rate.
        need: u64 = 0,
        window_ns: u64 = 0,
        /// How long reads have waited in the window, and what they brought.
        waited_ns: u64 = 0,
        octets: u64 = 0,
        /// The request's deadline that the route took off (`deadline_ns`),
        /// for what is read of the body after its handler (`bodyOver`).
        took_deadline_ns: u64 = 0,

        /// How long a read that begins to wait now may wait before the body
        /// is late by its rate. Null: it is late.
        fn left(b: *BodyClock) ?u64 {
            if (b.waited_ns >= b.window_ns) {
                if (b.octets < b.need) return null;
                b.waited_ns = 0;
                b.octets = 0;
            }
            const rest = b.window_ns - b.waited_ns;
            // With enough already, the window that ends first is the next one, with nothing in it.
            return if (b.octets >= b.need) rest + b.window_ns else rest;
        }

        /// A read waited for `ns` and brought `n` octets.
        fn count(b: *BodyClock, ns: u64, n: usize) void {
            b.waited_ns += ns;
            if (b.waited_ns >= b.window_ns and b.octets >= b.need) {
                // The window ended within this wait, with enough: what came
                // now came at the end of the wait, into the next one.
                b.waited_ns -= b.window_ns;
                b.octets = 0;
            }
            b.octets += n;
        }
    };

    /// The head of a request is in and its route has limits of its own. See
    /// `Options.body_limits` for what each field means here.
    fn bodyClocks(t: *TimeoutReader, limits: BodyLimits) void {
        t.body = .{};
        if (t.watch == null) return;
        if (limits.timeout) |ns| {
            if (ns == 0) {
                // No clock at all, the request's deadline included.
                t.body.stall_ms = 0;
                t.body.took_deadline_ns = t.deadline_ns;
                t.deadline_ns = 0;
                return;
            }
            t.body.stall_ms = std.math.cast(u32, std.math.divCeil(u64, ns, std.time.ns_per_ms) catch unreachable) orelse std.math.maxInt(u32);
        }
        const rate = limits.rate orelse return;
        const window_ms: u64 = t.body.stall_ms orelse t.timeout_ms;
        // Nothing to judge a rate by: the request's deadline stays.
        if (rate != 0 and window_ms == 0) return;
        t.body.took_deadline_ns = t.deadline_ns;
        t.deadline_ns = 0;
        if (rate == 0) return;
        t.body.window_ns = window_ms * std.time.ns_per_ms;
        t.body.need = @max(1, @as(u64, rate) * window_ms / std.time.ms_per_s);
    }

    /// The handler is done with the request. What it left of the body is
    /// read under the server's clocks (the drain before the next request,
    /// the linger before a close): nobody asked for those octets, so the
    /// route's patience is not theirs. The request's deadline is back where
    /// the route took it off and the handler set none of its own.
    fn bodyOver(t: *TimeoutReader) void {
        if (t.deadline_ns == 0) t.deadline_ns = t.body.took_deadline_ns;
        t.body = .{};
    }

    /// Start the whole-request read budget (Go ReadTimeout shape): from
    /// here, keep-alive idle + head + body reads share one deadline.
    fn armRequest(t: *TimeoutReader) void {
        if (t.watch == null or t.request_timeout_ms == 0) return;
        t.deadline_ns = nowNs(t.io) + @as(u64, t.request_timeout_ms) * std.time.ns_per_ms;
    }

    /// Start the absolute connection-lifetime deadline (A1 http F7). Unlike
    /// `armRequest`, this is meant to be called exactly ONCE, at connection
    /// start — arming it per-request (there is no "request" on a
    /// multiplexed h2 connection to hang it on anyway) would let a
    /// perpetually-productive-enough peer push it out forever.
    fn armConnection(t: *TimeoutReader, max_connection_ms: u32) void {
        if (t.watch == null or max_connection_ms == 0) return;
        t.conn_deadline_ns = nowNs(t.io) + @as(u64, max_connection_ms) * std.time.ns_per_ms;
    }

    /// The earlier of the two deadlines that are currently armed, or 0 if
    /// neither is. In practice exactly one of `deadline_ns`/`conn_deadline_ns`
    /// is ever nonzero on a given connection (h1 arms only the first,
    /// `enable_h2c` only the second) — `@min` is future-proofing, not load
    /// bearing today.
    fn earliestDeadlineNs(t: *const TimeoutReader) u64 {
        var d: u64 = 0;
        for ([_]u64{ t.deadline_ns, t.conn_deadline_ns, t.phase_deadline_ns }) |x| {
            if (x != 0 and (d == 0 or x < d)) d = x;
        }
        return d;
    }

    fn afterMs(t: *const TimeoutReader, ms: u32) u64 {
        return if (ms == 0) 0 else nowNs(t.io) + @as(u64, ms) * std.time.ns_per_ms;
    }

    /// The connection is accepted and nothing of a request is here yet: what
    /// is read first (a PROXY header, a TLS handshake, the look for the
    /// HTTP/2 preface) shares the whole-request budget, and the head deadline
    /// when one is configured (Go bounds its handshake by the smallest of its
    /// read and write timeouts). The stall timeout alone does not bound this
    /// phase: every octet renews it, so a ClientHello sent an octet at a time
    /// held a connection for days. Ended by `beginIdle` (HTTP/1.1) or
    /// `endAccept` (HTTP/2).
    fn beginAccept(t: *TimeoutReader) void {
        if (t.watch == null) return;
        t.armRequest();
        t.phase_deadline_ns = t.afterMs(t.header_timeout_ms);
    }

    /// HTTP/2 serves the connection from here: its clock is the connection's
    /// lifetime (`armConnection`), not a request's.
    fn endAccept(t: *TimeoutReader) void {
        t.deadline_ns = 0;
        t.phase_deadline_ns = 0;
    }

    /// Waiting for the next request: no request deadline yet. Between
    /// requests, the idle deadline if one is configured. Before the first
    /// one the stall timeout, and the head deadline from now (Go's
    /// `ReadHeaderTimeout` covers the first wait): a client that connects
    /// and sends nothing is not held for `idle_timeout_ms`.
    fn beginIdle(t: *TimeoutReader) void {
        if (t.watch == null) return;
        t.phase = .idle;
        t.deadline_ns = 0;
        t.keep_alive_wait = t.had_request;
        t.phase_deadline_ns = if (t.had_request) t.afterMs(t.idle_timeout_ms) else t.afterMs(t.header_timeout_ms);
    }

    /// The request's first byte is here: its whole-request deadline starts
    /// now, and its head deadline too — except on the first request, whose
    /// head deadline has run since the connection began (`beginIdle`).
    fn beginHead(t: *TimeoutReader) void {
        if (t.watch == null) return;
        const first = !t.had_request;
        t.had_request = true;
        t.phase = .head;
        t.armRequest();
        if (!(first and t.phase_deadline_ns != 0)) t.phase_deadline_ns = t.afterMs(t.header_timeout_ms);
    }

    /// The head is parsed: only the request deadline still bounds the body.
    fn endHead(t: *TimeoutReader) void {
        t.phase = .body;
        t.phase_deadline_ns = 0;
    }

    /// A read that reached the socket and failed: recover the real cause
    /// before it is flattened into an anonymous `ReadFailed`. A deadline
    /// the reaper enforced is a timeout; a canceled wait must not be filed
    /// as a dead or stalled peer.
    fn readFailure(t: *TimeoutReader) Reader.Error {
        if (t.expired()) {
            t.timed_out = true;
        } else if (t.src.err) |err| {
            t.canceled = err == error.Canceled;
        }
        return error.ReadFailed;
    }

    fn expired(t: *const TimeoutReader) bool {
        const w = t.watch orelse return false;
        return w.read_expired.load(.acquire);
    }

    fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const t: *TimeoutReader = @alignCast(@fieldParentPtr("reader", r));
        const in = &t.src.interface;
        // The reaper shut the socket down: whatever it now reports (an end
        // of stream, mostly) is the timeout.
        if (t.expired()) {
            t.timed_out = true;
            return error.ReadFailed;
        }
        if (t.watch != null and t.timeout_ms != 0 and in.bufferedLen() == 0) if (t.control) |c| if (c.probe) |p| if (p.wanted(p.ctx)) {
            if (try t.readOrAsk(w, limit, p)) |n| return n;
            // Asked: the wait below is the last one.
        };
        var armed: ?*Watch = null;
        defer if (armed) |watch| watch.read_deadline_ns.store(0, .release);
        // Since when this read counts as a wait of a body with a rate.
        var waits_since: ?u64 = null;
        if (t.watch) |watch| if (in.bufferedLen() == 0) {
            const deadline_ns = t.earliestDeadlineNs();
            // An idle deadline replaces the stall timeout for the wait, and a
            // route's own (`body`, unset outside a body) the server's.
            const stall_ms: u32 = if (t.phase == .idle and t.keep_alive_wait and t.idle_timeout_ms != 0) 0 else t.body.stall_ms orelse t.timeout_ms;
            // (A rate has a stall timeout with it: its window is one.)
            const rated = t.body.need != 0;
            if (stall_ms != 0 or deadline_ns != 0) {
                const now = nowNs(t.io);
                if (deadline_ns != 0 and now >= deadline_ns) {
                    t.timed_out = true;
                    return error.ReadFailed;
                }
                var until: u64 = if (stall_ms != 0) now + @as(u64, stall_ms) * std.time.ns_per_ms else std.math.maxInt(u64);
                if (deadline_ns != 0) until = @min(until, deadline_ns);
                if (rated) {
                    const rest = t.body.left() orelse {
                        t.timed_out = true;
                        return error.ReadFailed;
                    };
                    until = @min(until, now + rest);
                    waits_since = now;
                }
                watch.read_deadline_ns.store(until, .release);
                armed = watch;
            }
        };
        const n = in.stream(w, limit) catch |err| switch (err) {
            error.EndOfStream => {
                if (!t.expired()) return error.EndOfStream;
                t.timed_out = true;
                return error.ReadFailed;
            },
            error.WriteFailed => return error.WriteFailed,
            error.ReadFailed => return t.readFailure(),
        };
        if (waits_since) |since| t.body.count(nowNs(t.io) -| since, n);
        // Octets arrived while the connection waits for a request. Over TLS
        // they need not hold a single octet of one (a record that never ends,
        // records with nothing in them), so the request's first octet may
        // never be seen by `beginHead`: the request's budget starts here, with
        // the first octet of the wait, and what follows cannot renew it.
        if (n != 0 and t.phase == .idle and t.deadline_ns == 0) t.armRequest();
        return n;
    }

    /// One read that gives up after the stall timeout with nothing lost, and
    /// then asks the peer. Null: asked, or this `Io` has no read that gives up
    /// (then nobody is asked, and the stall timeout holds as ever). The read is
    /// the client's (`Client.timedReadVec`): a one-operation `Io.Batch`, a poll
    /// and no task, unlike the `Reaper`, which can only end the connection.
    fn readOrAsk(t: *TimeoutReader, w: *Writer, limit: std.Io.Limit, probe: ConnControl.Probe) Reader.StreamError!?usize {
        const wait_ns = @as(u64, t.timeout_ms) * std.time.ns_per_ms;
        const deadline_ns = t.earliestDeadlineNs();
        if (deadline_ns != 0) {
            const left = deadline_ns -| nowNs(t.io);
            if (left <= wait_ns) return null;
        }
        var dest: [1][]u8 = .{limit.slice(try w.writableSliceGreedy(1))};
        var storage: [1]std.Io.Operation.Storage = undefined;
        var batch: std.Io.Batch = .init(&storage);
        defer batch.cancel(t.io);
        batch.addAt(0, .{ .net_read = .{ .socket_handle = t.src.stream.socket.handle, .data = &dest, .control = &.{} } });
        var canceled = false;
        batch.awaitConcurrent(t.io, .{ .duration = .{ .raw = .fromNanoseconds(wait_ns), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => {},
            error.Canceled => canceled = true,
            error.ConcurrencyUnavailable => return null,
        };
        // A read that completed all the same took its octets off the socket.
        batch.cancel(t.io);
        if (batch.next()) |done| {
            if (canceled) t.io.recancel();
            const got = done.result.net_read catch |err| {
                t.src.err = err;
                return t.readFailure();
            };
            if (got.data_len == 0) return error.EndOfStream;
            w.advance(got.data_len);
            return got.data_len;
        }
        if (canceled) {
            t.canceled = true;
            return error.ReadFailed;
        }
        if (!probe.ask(probe.ctx)) return error.ReadFailed;
        return null;
    }
};

/// Wraps the connection writer: arms the connection's write deadline for the
/// `Reaper` around every socket write, so a peer that stops reading while a
/// response streams (slow-read attack) becomes `error.WriteFailed` with
/// `timed_out` set instead of pinning the connection task. Caveat (mirror of
/// the read side): a peer that drains a trickle restarts the window per
/// write — only full stalls are bounded.
///
/// `canceled` is the writer half of `TimeoutReader.canceled`: `Writer.Error`
/// is exactly `{WriteFailed}` and cannot carry a cancelation.
///
/// Not movable after `writer` has been handed out.
const TimeoutWriter = struct {
    io: std.Io,
    /// The socket writer itself — `err` is the writer-side equivalent of
    /// `net.Stream.Reader.err`.
    dst: *net.Stream.Writer,
    watch: ?*Watch,
    timeout_ms: u32,
    /// Absolute response deadline (`Options.response_timeout_ms`, or a
    /// handler's `Request.setWriteDeadline`); 0 = none.
    response_deadline_ns: u64 = 0,
    /// The write side of `TimeoutReader.conn_deadline_ns`, an HTTP/2
    /// connection's lifetime cap; 0 = none. A connection whose task stands in
    /// a write is not read, so the reader's copy alone never ended a client
    /// that takes a response a little at a time: each of its takes renews
    /// the stall timeout.
    conn_deadline_ns: u64 = 0,
    writer: Writer,
    timed_out: bool = false,
    canceled: bool = false,

    /// The earlier of two absolute deadlines, 0 being "none". (One connection
    /// has one of them at most today: HTTP/1.1 the response's, HTTP/2 the
    /// connection's.)
    fn earliestNs(a: u64, b: u64) u64 {
        if (a == 0) return b;
        if (b == 0) return a;
        return @min(a, b);
    }

    fn init(dst: *net.Stream.Writer, io: std.Io, watch: ?*Watch, timeout_ms: u32, buffer: []u8) TimeoutWriter {
        return .{
            .io = io,
            .dst = dst,
            .watch = watch,
            .timeout_ms = timeout_ms,
            .writer = .{
                .vtable = &.{ .drain = drainFn },
                .buffer = buffer,
            },
        };
    }

    /// The writer side of `TimeoutReader.readFailure`.
    fn writeFailure(t: *TimeoutWriter) Writer.Error {
        if (t.expired()) {
            t.timed_out = true;
        } else if (t.dst.err) |err| {
            if (err == error.Canceled) t.canceled = true;
        }
        return error.WriteFailed;
    }

    fn expired(t: *const TimeoutWriter) bool {
        const w = t.watch orelse return false;
        return w.write_expired.load(.acquire);
    }

    /// Write all of `bytes` to the (unbuffered) socket writer, each partial
    /// write under its own stall deadline.
    fn sendAll(t: *TimeoutWriter, bytes: []const u8) Writer.Error!void {
        var rem = bytes;
        while (rem.len != 0) {
            if (t.expired()) {
                t.timed_out = true;
                return error.WriteFailed;
            }
            const deadline_ns = earliestNs(t.response_deadline_ns, t.conn_deadline_ns);
            const watch: ?*Watch = if (t.timeout_ms != 0 or deadline_ns != 0) t.watch else null;
            if (watch) |w| {
                const now = nowNs(t.io);
                if (deadline_ns != 0 and now >= deadline_ns) {
                    t.timed_out = true;
                    return error.WriteFailed;
                }
                var until: u64 = if (t.timeout_ms != 0) now + @as(u64, t.timeout_ms) * std.time.ns_per_ms else std.math.maxInt(u64);
                if (deadline_ns != 0) until = @min(until, deadline_ns);
                w.write_deadline_ns.store(until, .release);
            }
            defer if (watch) |w| w.write_deadline_ns.store(0, .release);
            // Spelled out rather than caught bare: if `Writer.Error` ever
            // grows a second tag, this becomes a compile error instead of a
            // silent mis-map.
            const n = t.dst.interface.write(rem) catch |err| switch (err) {
                error.WriteFailed => return t.writeFailure(),
            };
            rem = rem[n..];
        }
    }

    fn drainFn(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const t: *TimeoutWriter = @alignCast(@fieldParentPtr("writer", w));
        try t.sendAll(w.buffered());
        w.end = 0;
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try t.sendAll(d);
            consumed += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| try t.sendAll(last);
        consumed += last.len * splat;
        return consumed;
    }
};

/// One socket connection as its `Server` sees it, reached through
/// `StreamOptions.control`: the serving loop moves it through the request
/// cycle (idle → head → body: the deadlines of `read_header_timeout_ms`,
/// `idle_timeout_ms`, `response_timeout_ms`), a handler adjusts it with
/// `Request.setReadDeadline` / `setWriteDeadline`, and `shutdownGraceful` /
/// `close` find it in the server's registry. Null when serving socket-free.
/// The serving loops' type: nothing here is for a caller to build.
pub const ConnControl = struct {
    server: *Server,
    stream: net.Stream,
    /// Null on the h2 path, which has no per-request deadlines.
    tr: ?*TimeoutReader = null,
    tw: ?*TimeoutWriter = null,
    response_timeout_ms: u32 = 0,
    /// Requests (h1) / streams (h2) served so far — `ConnSummary.requests`.
    /// Atomic: h2 workers may run on other threads.
    requests: std.atomic.Value(u64) = .init(0),
    /// `idle` while the connection waits for a request (h1) or has no open
    /// stream (h2); `closing` once `shutdownGraceful`/`close` claimed it.
    /// The claim and the loop's own check are ordered the same way round as
    /// in the web-server consumer's connection registry: the loop publishes `idle` and THEN reads
    /// `draining`, the shutdown sets `draining` and THEN claims `idle` — so
    /// one of the two always sees the other.
    state: std.atomic.Value(State) = .init(.active),
    /// `wakeRead` has shut the receive side down.
    read_ended: std.atomic.Value(bool) = .init(false),
    /// When the connection was accepted (`nowNs`), for `fresh_grace_ns`.
    accepted_ns: u64 = 0,
    /// HTTP/2 only: asks a quiet peer whether it is there, while WebSockets are
    /// open. Set by the session, and cleared before it ends. Read by the
    /// connection's own task.
    probe: ?Probe = null,
    /// HTTP/2 only: the session ended the connection for a header block that
    /// stayed open longer than `h2_limits.head_timeout`, and has told
    /// `on_error`. Written by the session's reading loop, which is the
    /// connection's own task, and read by that task after the session.
    head_late: bool = false,
    /// The connection's TLS session, once its handshake is through
    /// (`Upgraded.share`).
    tls: ?*TlsSession = null,
    /// HTTP/1.1: the client may still be sending the request that is served
    /// now, or that was served last and ended the connection. Its head was
    /// refused before it was understood, or it has a body, which nobody is
    /// known to have read to its end. A close then waits for the client first
    /// (`lingerUnread`). Written and read by the connection's own task.
    unread: bool = false,
    node: std.DoublyLinkedList.Node = .{},

    pub const Probe = struct {
        ctx: *anyopaque,
        /// Whether a quiet peer is to be asked at all.
        wanted: *const fn (ctx: *anyopaque) bool,
        /// Send the question. False: it cannot be sent any more.
        ask: *const fn (ctx: *anyopaque) bool,
    };

    /// `fresh`: accepted, its first request not begun (a PROXY header, a TLS
    /// handshake or the h2c preface may still be on the way). An HTTP/2
    /// connection leaves it when its session starts.
    pub const State = enum(u8) { active, fresh, idle, closing };

    /// `enterIdle` for the wait before the first request: a draining server
    /// still serves it, only `close` ends the connection here.
    pub fn enterFresh(c: *ConnControl) bool {
        const was = c.state.cmpxchgStrong(.active, .fresh, .seq_cst, .seq_cst);
        if (was != null and was.? != .fresh) return false;
        if (c.server.closed.load(.seq_cst)) return false;
        if (c.tr) |t| t.beginIdle();
        if (c.tw) |w| w.response_deadline_ns = 0;
        return true;
    }

    /// About to wait for the next request / frame with nothing in flight.
    /// False: the server is draining (or closed this connection) — close now
    /// instead of waiting.
    pub fn enterIdle(c: *ConnControl) bool {
        if (c.state.cmpxchgStrong(.active, .idle, .seq_cst, .seq_cst) != null) return false;
        if (c.server.draining.load(.seq_cst)) {
            _ = c.state.cmpxchgStrong(.idle, .active, .seq_cst, .seq_cst);
            return false;
        }
        if (c.tr) |t| t.beginIdle();
        if (c.tw) |w| w.response_deadline_ns = 0;
        return true;
    }

    /// The wait ended with bytes to serve. False: a shutdown claimed the
    /// connection meanwhile — drop it, as Go drops an idle connection a
    /// request raced into.
    pub fn leaveIdle(c: *ConnControl) bool {
        if (c.state.cmpxchgStrong(.idle, .active, .seq_cst, .seq_cst) != null and
            c.state.cmpxchgStrong(.fresh, .active, .seq_cst, .seq_cst) != null) return false;
        if (c.tr) |t| t.beginHead();
        return true;
    }

    /// Wake the connection task out of a blocking read: shut the socket's
    /// receive side down, so the read fails and the loop looks at its own
    /// state again. For a task that decided, on another thread, that the
    /// connection ends (an h2 worker whose response was `Connection: close`).
    /// The write side stays open for the GOAWAY and the responses in flight.
    pub fn wakeRead(c: *ConnControl) void {
        c.read_ended.store(true, .release);
        c.stream.shutdown(c.server.io, .recv) catch {};
    }

    /// Whether the response being made should end the connection: the
    /// server drains or has keep-alives off (Go `SetKeepAlivesEnabled`).
    pub fn mustClose(c: *const ConnControl) bool {
        return c.server.draining.load(.monotonic) or !c.server.keep_alives.load(.monotonic);
    }

    /// The head is parsed: the head deadline ends, the response one starts.
    fn headRead(c: *ConnControl) void {
        const t = c.tr orelse return;
        t.endHead();
        if (c.tw) |w| if (w.watch != null) {
            w.response_deadline_ns = t.afterMs(c.response_timeout_ms);
        };
    }
};

// ── the socket-free per-connection state machine ────────────────────────────

/// Everything `serveStream` needs besides the byte streams — socket-free so
/// the whole codec is drivable from fixed buffers (offline tests, `router`).
pub const StreamOptions = struct {
    handler: Handler,
    context: ?*anyopaque = null,
    /// Auto `Server` response header; null = omit.
    server_name: ?[]const u8 = "zig-libs-http/0.1",
    /// See `Options.alt_svc`. There is no `bind` here: a value it would
    /// refuse is not sent.
    alt_svc: ?[]const u8 = null,
    /// See `Options.error_headers`.
    error_headers: []const http.Header = &.{},
    /// Wall-clock source for the auto `Date` header; null = omit Date.
    now: ?Now = null,
    /// The socket peer address, surfaced on every `Request` of this
    /// connection (`Request.peerAddress`); null = unknown (socket-free).
    /// The serving loop always fills it from the accepted socket.
    peer: ?net.IpAddress = null,
    /// Surfaced as `Request.is_tls` on every request of this stream: set it
    /// when `in`/`out` are the plaintext side of a TLS connection.
    is_tls: bool = false,
    /// Surfaced as `Request.early_data`: set it when `in` carries TLS 0-RTT
    /// data (RFC 8470) -- with a TLS stack of your own, for as long as its
    /// handshake is not complete. It marks every request this stream or
    /// `serveStep` call reads.
    ///
    /// With `serveStream` or `serveByAlpn` that includes the requests sent
    /// after the handshake, so a route guarded by `requireNoEarlyData` answers
    /// 425 to the client's retry on the same connection too. Only a `serveStep`
    /// caller can drop the mark, once the early octets it buffered are read.
    /// `early` marks request by request instead.
    early_data: bool = false,
    /// Asked when a request's head has been read: while it answers true, the
    /// request is marked (`Request.early_data`). For a TLS stack that takes
    /// 0-RTT and hands the early octets to `in` before its handshake is
    /// complete. A request read after the client's Finished was verified is
    /// not marked, even when its octets came as early data: the completed
    /// handshake shows that the ClientHello was not replayed (RFC 8470
    /// section 3, the first of its three ways). The socket server sets it for
    /// `Options.tls` with `early_data` in the TLS configuration.
    early: ?Early = null,
    /// Request line longer than this → 414 (see `Options`). null = no
    /// extra bound (the head buffer still applies).
    max_request_line_bytes: ?usize = null,
    /// Request body cap → 413 (see `Options`); enforced up front for a
    /// declared Content-Length, while streaming for chunked. null =
    /// unlimited (default here so plain codec runs stay permissive; the
    /// socket serving loop passes the hardened `Options` default).
    max_body_bytes: ?u64 = null,
    /// One route's limits for its body (see `Options.body_limits`). Of the
    /// answer `max_bytes` holds wherever the stream is served; `timeout` and
    /// `rate` are clocks of the socket loop (`control`), and a caller with a
    /// transport of its own keeps its own.
    body_limits: ?BodyLimitsFn = null,
    /// Optional lifecycle observer — see `ConnState`. Driven socket-free,
    /// the whole stream counts as one connection.
    on_conn_state: ?ConnStateFn = null,
    on_conn_state_ctx: ?*anyopaque = null,
    /// Failure observer — see `Options.on_error`.
    on_error: ?ErrorFn = null,
    on_error_ctx: ?*anyopaque = null,
    /// The socket loop's connection control (see `ConnControl`); null =
    /// socket-free: no deadlines, no graceful shutdown, and
    /// `Request.setReadDeadline` / `setWriteDeadline` answer
    /// `error.Unsupported`.
    control: ?*ConnControl = null,
    /// Graceful stop of a connection served over the caller's own transport:
    /// set it, from any thread, and the next response head to go out says
    /// `Connection: close` and is the last. A response whose head is already
    /// out stays as it is, and a request that follows it is still answered. A
    /// connection waiting for a request does not see the flag: shut the
    /// receive side of the transport down to end that wait. Only while it
    /// waits, or a request still arriving is cut short: a caller that has to
    /// know runs the wait itself (`serveStep`).
    draining: ?*const std.atomic.Value(bool) = null,
    /// Lend this connection its working memory one request at a time instead
    /// of taking the caller's for the whole connection. Null keeps the
    /// buffers passed to `serveStream`, which is what every caller did before
    /// this existed. See `BuffersProvider`.
    buffers_provider: ?BuffersProvider = null,
    /// Negotiated gzip response compression (see `Options.compression`);
    /// active only when `StreamBuffers.gzip` is also provided. null = off.
    compression: ?Compression = null,
    /// See `Options.encoder_provider`; active only while compression is.
    encoder_provider: ?EncoderProvider = null,
    /// Transparent inbound gzip request-body decoding (see
    /// `Options.max_decompressed_request_bytes`); active only when
    /// `StreamBuffers.gunzip` is also provided. 0 = off (a gzip-encoded
    /// request is then refused with 415).
    max_decompressed_request_bytes: u64 = 0,
    /// See `Options.verify_inbound_trailer`; active only alongside
    /// `max_decompressed_request_bytes`.
    verify_inbound_trailer: bool = false,
    /// Max requests served on this connection before it closes gracefully
    /// (see `Options.max_requests_per_conn`). 0 = unlimited (the default
    /// here, so the plain codec stays permissive; the socket serving loop
    /// passes the hardened `Options` default).
    max_requests_per_conn: u32 = 0,

    pub const Now = struct {
        ctx: ?*anyopaque = null,
        epochSeconds: *const fn (?*anyopaque) i64,
    };

    /// `StreamOptions.early` and `h2_server.Options.early`: whether the TLS
    /// handshake under the stream is still open.
    pub const Early = struct {
        ctx: ?*anyopaque = null,
        /// True until the client's Finished has been verified. Called on the
        /// task that reads the stream, each time a request's head is in.
        pending: *const fn (?*anyopaque) bool,

        /// What `e` answers now; false without one.
        pub fn now(e: ?Early) bool {
            const p = e orelse return false;
            return p.pending(p.ctx);
        }
    };
};

fn fireConnState(opts: *const StreamOptions, state: ConnState) void {
    if (opts.on_conn_state) |hook| hook(opts.on_conn_state_ctx, opts.peer, state);
}

/// Caller-supplied working memory for one connection.
pub const StreamBuffers = struct {
    /// Bounds a whole request head (431 beyond it).
    head: []u8,
    /// Request-body decoder interface buffer.
    request_body: []u8,
    /// Response body buffering; also the auto-Content-Length threshold.
    response_body: []u8,
    /// Chunked-encoder scratch (small, must be non-empty; with
    /// compression enabled it must be at least 9 bytes — the gzip
    /// encoder's output-buffer floor).
    chunk: []u8,
    /// Capture buffer for an incoming chunked request's trailer fields
    /// (Task 3), surfaced via `Request.trailer` / `iterateTrailers`. Empty
    /// (the default) = trailers are consumed and discarded, as before.
    trailers: []u8 = &.{},
    /// Gzip-encoder working memory; required for
    /// `StreamOptions.compression` to take effect (compression stays off
    /// without it). The serving loop allocates one per connection.
    gzip: ?*GzipScratch = null,
    /// Inbound gzip request-body decoder working memory; required for
    /// `StreamOptions.max_decompressed_request_bytes` to take effect
    /// (request decoding stays off without it). The serving loop allocates
    /// one per connection.
    gunzip: ?*GunzipScratch = null,
};

/// Serve HTTP/1.1 requests from `in`, responding on `out`, until the
/// connection is done (Connection: close, protocol error, read failure or a
/// clean client close). `out` is flushed after every response. Pure
/// Reader/Writer logic: the serving loop wraps it around a socket, tests
/// drive it with fixed buffers. This is also the BYO-TLS h1 entry point:
/// when a caller-terminated TLS handshake negotiated ALPN "http/1.1" (or
/// nothing — `http.protocolFromAlpn` returns `.unknown`), hand the TLS
/// connection's plaintext reader/writer here (`h2_server.serveStream` is
/// the "h2" counterpart).
///
/// Cancelation is the caller's to recover here, unlike on the socket path.
/// A `std.Io` cancelation of a blocking read on `in` arrives as plain
/// `error.ReadFailed` — `std.Io.Reader.Error` is only
/// `{ReadFailed, EndOfStream}` and has nowhere to put `Canceled` — and this
/// function owns no fd, so it has no concrete reader to ask. The real cause
/// survives in the out-of-band `err` field of the reader/writer the caller
/// built (`std.Io.net.Stream.Reader.err`, `std.Io.File.Reader.err`); a
/// caller that must tell a canceled connection from a dead peer inspects
/// that field. `connMain`'s own wrappers do exactly this on the socket it
/// owns — see `TimeoutReader`.
pub fn serveStream(opts: StreamOptions, in: *Reader, out: *Writer, bufs: StreamBuffers) void {
    serveLoop(opts, in, out, bufs);
}

/// The per-connection loop behind `serveStream`; the socket serving loop
/// additionally passes its TimeoutReader so the whole-request deadline is
/// re-armed at every request boundary.
fn serveLoop(opts: StreamOptions, in: *Reader, out: *Writer, bufs: StreamBuffers) void {
    fireConnState(&opts, .new);
    var req_index: u32 = 0;
    while (true) {
        if (opts.control) |c| if (!(if (req_index == 0) c.enterFresh() else c.enterIdle())) break;

        // ⭐⭐⭐ Wait for the next request BEFORE borrowing anything.
        //
        // The wait is the whole point. A keep-alive connection spends most of
        // its life here, and if the borrow window covers the wait then a
        // borrowed set is held exactly as long as a per-connection one and
        // the mechanism buys nothing -- it costs, because now there is an
        // allocator in the path too. The first version of this did that: the
        // acquire sat above `serveOne`, whose first act is this same wait,
        // and a pool measured under 1024 connections at one request a second
        // grew to 896 slabs with an idle list that was empty every time it
        // was asked. Per-connection memory went UP by 4 KiB.
        //
        // Any failure here -- client hung up between requests, idle timeout
        // -- is a quiet close, as it was when `serveOne` owned this line.
        // A reader without a buffer (caller contract): close, never peek.
        if (!streamReaderOk(in)) break;
        _ = in.peekByte() catch break;
        if (opts.control) |c| if (!c.leaveIdle()) break;
        if (opts.control) |c| _ = c.requests.fetchAdd(1, .monotonic);

        if (serveStep(opts, in, out, bufs, req_index) == .close) break;
        req_index +|= 1; // saturating: an uncapped connection may outlive 2^32 requests
        fireConnState(&opts, .idle);
    }
    fireConnState(&opts, .closed);
}

/// Whether the response being made ends the connection: the socket server
/// says so (`ConnControl.mustClose`) or the caller does (`draining`).
fn mustClose(opts: *const StreamOptions) bool {
    if (opts.control) |c| if (c.mustClose()) return true;
    return if (opts.draining) |d| d.load(.monotonic) else false;
}

/// Serve exactly one request that is already known to be arriving -- the
/// borrow-serve-release slice of `serveLoop`, without the wait and without
/// the loop.
///
/// This exists for callers whose *frame layout* is the resource: the serving
/// loop's frame is tens of kilobytes (the per-request state below lives in
/// it), and a caller that parks INSIDE `serveStream`'s wait keeps that whole
/// frame on its stack for as long as the connection idles. A
/// fiber-per-connection engine that instead does the wait itself, in its own
/// small frame, and calls this only when bytes are there, holds the big
/// frame only while a request is actually in flight:
///
/// ```zig
/// var req_index: u32 = 0;
/// while (true) {
///     _ = reader.peekByte() catch break;       // park HERE, shallow
///     if (http.Server.serveStep(opts, reader, writer, bufs, req_index) == .close) break;
///     req_index +|= 1;
/// }
/// ```
///
/// Semantics match one turn of `serveStream`'s loop exactly, including the
/// `buffers_provider` borrow bracketing the request and the
/// `max_requests_per_conn` cap (derived from `req_index`, which the caller
/// increments per served request). What the caller owns instead: the wait
/// for the first byte, and the connection-lifecycle `ConnState` hooks other
/// than `.active` (`.new`/`.idle`/`.closed` fire only in `serveStream`,
/// which owns the connection's life).
pub fn serveStep(opts: StreamOptions, in: *Reader, out: *Writer, bufs: StreamBuffers, req_index: u32) ConnDisposition {
    // Per-connection request cap: when this request reaches the limit its
    // response is forced to `Connection: close` and the connection ends.
    const cap = opts.max_requests_per_conn;
    const force_close = cap != 0 and req_index +| 1 >= cap;

    // Borrowed for this request and given back after it. The pair brackets
    // exactly the time a request is being served.
    var lent: ?StreamBuffers = null;
    const use = if (opts.buffers_provider) |p| blk: {
        lent = p.acquire(p.ctx);
        break :blk lent orelse {
            // Nothing to lend: this is backpressure, and it is answered
            // rather than dropped. A connection closed without a word
            // looks like a crash from the other end. Its request is not
            // read at all.
            if (opts.control) |c| c.unread = true;
            _ = respondError(opts, out, null, 503, false);
            return .close;
        };
    } else bufs;
    defer if (opts.buffers_provider) |p| {
        if (lent) |l| p.release(p.ctx, l);
    };

    // Request bytes (request line, Authorization/Cookie, body, trailers) must
    // not outlive the request in a buffer that is reused or returned to a
    // pool. Declared AFTER the release `defer`, so it runs BEFORE
    // it, on every exit of this function -- `serveOne`'s early 4xx answers,
    // errors, detached and upgraded responses included. Only the prefixes
    // `serveOne` reports as touched are wiped (`RequestUsed`): a plain GET
    // costs its head's length, not the 8 KiB head buffer.
    var used: RequestUsed = .{ .head = use.head.len };
    defer {
        zeroize.zeroize(use.head[0..used.head]);
        zeroize.zeroize(use.request_body[0..used.request_body]);
        zeroize.zeroize(use.trailers[0..used.trailers]);
    }

    return serveOne(opts, in, out, use, req_index, force_close, &used);
}

/// How much of each request buffer one request may have written, reported by
/// `serveOne` to `serveStep`'s wipe. Starts conservative (the whole head
/// buffer: until `readHead` succeeds, a partial line may sit anywhere in it)
/// and narrows as the request is understood.
const RequestUsed = struct {
    head: usize = 0,
    request_body: usize = 0,
    trailers: usize = 0,
};

pub const ConnDisposition = enum { keep_alive, close };

/// How much stack one in-flight request costs, measured rather than reasoned
/// about.
///
/// ⭐⭐⭐ WHY THIS EXISTS. Measured against a live server (256 TLS connections
/// at saturation, io_uring, ReleaseFast): 36 KiB of every connection's stack
/// was resident, and every resident page of it lay between the codec's entry
/// and the handler's frame. Nothing else on that stack mattered -- the two
/// 16 KiB TLS record buffers a connection also holds had ZERO resident pages,
/// and nothing was left dead below the frame. On a server that gives every
/// connection its own stack, this frame IS the per-connection memory, and it
/// had no test.
///
/// ⚠ Two things make it unmeasurable if either is missed:
///
///   * ReleaseFast merges every inlined callee into ONE allocation taken in
///     the entry prologue, so two probes INSIDE the codec are ~200 B apart
///     however large that allocation is. The probe has to straddle a real
///     call boundary -- the caller's frame against the handler's.
///   * A `var` function pointer nothing ever stores to is proved constant and
///     inlined through, which collapses that boundary again. The harness loads
///     it through a `volatile` pointer, the way a server reaching the codec
///     through a vtable does by construction.
const frame_probe = struct {
    var caller: usize = 0;
    var measured: usize = 0;

    noinline fn here() usize {
        var x: usize = undefined;
        return @intFromPtr(&x);
    }

    fn markCaller() void {
        caller = here();
        measured = 0;
    }

    /// Called from the serving frame, just before the handler runs: the
    /// deepest point the codec reaches on its own.
    noinline fn record() void {
        if (caller == 0 or measured != 0) return;
        measured = caller -% here();
    }
};

/// Caller-contract check for the BYO entry points (`serveStream`/`serveStep`,
/// or what a `buffers_provider` lends), instead of the std asserts these
/// buffers would otherwise reach: an empty `request_body` or `chunk`, a
/// `chunk` under 9 bytes with compression, or a reader without a buffer.
/// `serveOne` answers 500 and closes the connection.
fn streamArgsOk(opts: StreamOptions, in: *const Reader, bufs: StreamBuffers) bool {
    if (!streamReaderOk(in)) return false;
    if (bufs.request_body.len == 0 or bufs.chunk.len == 0) return false;
    if (opts.compression != null and bufs.gzip != null and bufs.chunk.len < 9) return false;
    return true;
}

fn streamReaderOk(in: *const Reader) bool {
    return !(in.buffer.len == 0 and in.vtable.rebase == &Reader.defaultRebase);
}

fn serveOne(opts: StreamOptions, in: *Reader, out: *Writer, bufs: StreamBuffers, req_index: u32, force_close: bool, used: *RequestUsed) ConnDisposition {
    if (!streamArgsOk(opts, in, bufs)) {
        _ = respondError(opts, out, null, 500, false);
        return .close;
    }
    // The wait for this request already happened in `serveLoop`, above the
    // point where working memory is borrowed. See the comment there.

    var date_buf: [http_date_len]u8 = undefined;
    const date: ?[]const u8 = if (opts.now) |n| httpDateInto(n, &date_buf) else null;

    // Until its head says otherwise: a head that is refused has an end
    // nobody looked for.
    if (opts.control) |c| c.unread = true;
    const block = h1.readHead(in, bufs.head) catch |err| switch (err) {
        error.HeadTooLarge, error.MalformedHead => |e| return refuse(opts, out, date, e, false),
        error.ReadFailed, error.ConnectionClosed => return .close,
    };
    used.head = block.len;
    if (opts.control) |c| c.headRead();
    fireConnState(&opts, .active);

    // Request-line bound (Go checks its URI length the same way, after the
    // line is in memory — the head buffer already bounds the read itself).
    if (opts.max_request_line_bytes) |max| {
        const eol = std.mem.findScalar(u8, block, '\n') orelse block.len;
        if (std.mem.trimEnd(u8, block[0..eol], "\r").len > max)
            return refuse(opts, out, date, error.TargetTooLong, false);
    }

    var head = h1.RequestHead.parse(block) catch |err| return refuse(opts, out, date, err, false);

    // A request without a body is all here. One with a body counts as unread
    // until the connection is kept (the end of this function).
    if (opts.control) |c| c.unread = head.has_transfer_encoding or (head.content_length orelse 0) != 0;

    // From here the method is known, and the server's own answers follow it.
    const is_head = std.mem.eql(u8, head.method, "HEAD");

    // Semantic rejections (mirrors Go net/http): HTTP/1.1 requires Host; a
    // Transfer-Encoding without chunked leaves the body unframeable; only
    // methods in the shared vocabulary are dispatched.
    // CONNECT names its authority in the target and needs no Host (Go).
    if (!head.http1_0 and head.host == null and !std.mem.eql(u8, head.method, "CONNECT"))
        return refuse(opts, out, date, error.MissingHost, is_head);
    if (head.has_transfer_encoding and !head.chunked) return refuse(opts, out, date, error.UnsupportedTransferEncoding, is_head);
    // Request smuggling (RFC 9112 §6.1): a message carrying BOTH a
    // Content-Length and a Transfer-Encoding is ambiguous. The parser lets
    // TE override CL (smuggling-safe for us), but a fronting proxy that
    // instead trusts CL yields a classic CL.TE desync — so reject outright
    // and close, before the handler ever runs.
    if (head.has_transfer_encoding and head.has_content_length)
        return refuse(opts, out, date, error.AmbiguousBodyLength, is_head);
    // RFC 9112 §6.1: an HTTP/1.0 message with Transfer-Encoding MUST be
    // treated as having faulty framing (§6.3: 400, then close) -- a 1.0
    // intermediary does not know the coding and frames it some other way.
    // This used to decode it as chunked (Go oracle, 2026-10-05).
    if (head.http1_0 and head.has_transfer_encoding)
        return refuse(opts, out, date, error.UnsupportedTransferEncoding, is_head);
    // Every method token reaches the handler (Go; RFC 9110 §9.1 leaves an
    // unrecognized method to the origin): the parser checked it is a token,
    // `.other` + `Request.method_token` carry the ones outside `Method`.
    const method = http.Method.fromToken(head.method);

    // The request-target, reduced to what routing needs. Origin-form
    // ("/path?query") is what every client sends to an origin; asterisk-form
    // ("*") belongs to OPTIONS alone (RFC 9112 §3.2.4); absolute-form
    // ("http://host/path") is what a client sends to a proxy -- and a server
    // MUST accept it anyway (§3.2.2), using the authority in the target and
    // ignoring Host (§3.3). It used to be refused here as "a proxy concern";
    // a MUST is not a concern to weigh.
    var target: []const u8 = head.target;
    var query_of_empty_path: []const u8 = "";
    // Authority-form ("host:port") is CONNECT's alone (RFC 9112 §3.2.3); it
    // names no resource, so `path` and `query` are empty and `target` keeps
    // the authority (Go: `RequestURI` = the authority, `URL.Path` = "").
    // A CONNECT in origin-form is an ordinary request, as in Go.
    // `*` would pass `isValidHost` (a sub-delim is a reg-name byte); it is
    // OPTIONS' asterisk-form, refused below for every other method.
    const authority_form = method == .connect and target[0] != '/' and !std.mem.eql(u8, target, "*");
    if (authority_form) {
        if (!h1.isValidHost(target)) return refuse(opts, out, date, error.BadTarget, is_head);
        target = "";
    } else if (target[0] != '/' and !std.mem.eql(u8, target, "*")) {
        const scheme_end = std.mem.find(u8, target, "://") orelse return refuse(opts, out, date, error.BadTarget, is_head);
        const scheme = target[0..scheme_end];
        if (!std.ascii.eqlIgnoreCase(scheme, "http") and !std.ascii.eqlIgnoreCase(scheme, "https"))
            return refuse(opts, out, date, error.BadTarget, is_head);
        const rest = target[scheme_end + 3 ..];
        // The authority ends at the first '/' or '?'; a target with neither
        // ("http://host") names an empty path, which is "/" (§3.2.2).
        const end = std.mem.findAny(u8, rest, "/?") orelse rest.len;
        if (end == 0 or !h1.isValidHost(rest[0..end])) return refuse(opts, out, date, error.BadTarget, is_head);
        // §3.3: the target's authority is authoritative and Host is ignored.
        // Ignoring alone would still leave `Request.header("host")` reading
        // the raw (overridden) Host value — a host-confusion seam when a
        // handler routes on it while a front proxy routed on the authority —
        // so a Host that disagrees with the authority is rejected outright,
        // and `head.host` is pointed at the authority for the rest.
        const authority = rest[0..end];
        if (head.host) |sent| {
            if (!std.ascii.eqlIgnoreCase(sent, authority))
                return refuse(opts, out, date, error.HostMismatch, is_head);
        }
        head.host = authority;
        target = if (end == rest.len) "/" else if (rest[end] == '?') "/" else rest[end..];
        if (end != rest.len and rest[end] == '?') {
            // "http://host?q": an empty path with a query.
            query_of_empty_path = rest[end + 1 ..];
        }
    }
    if (std.mem.eql(u8, target, "*") and method != .options) return refuse(opts, out, date, error.BadTarget, is_head);
    var path: []const u8 = target;
    var query: []const u8 = query_of_empty_path;
    if (std.mem.findScalar(u8, target, '?')) |i| {
        path = target[0..i];
        query = target[i + 1 ..];
    }

    // Path normalization + traversal protection (RFC 3986 §5.2.4): collapse
    // `.`/`..` segments before routing so a `..` cannot walk a route prefix,
    // and reject an embedded NUL / `%00` (path-truncation tricks). The raw
    // `req.target` is preserved (normalization runs on a private copy);
    // percent-encoding is NOT decoded, so `%2F`/`%2E` can never turn into a
    // routing separator or dot-segment. `removeDotSegments` clamps at root
    // (a leading `..` is dropped, never escapes). Origin-form only — the
    // asterisk-form target ("*") is left untouched.
    // The guard and the normalization are `checkOriginPath` /
    // `normalizePathInto`, shared with the h2 `:path` — one definition, so
    // the two protocols cannot drift on what a handler may be routed on.
    var norm_buf: [max_normalized_path]u8 = undefined;
    if (path.len != 0 and path[0] == '/') {
        checkOriginPath(path) catch |err| return refuse(opts, out, date, switch (err) {
            error.PathTooLong => error.TargetTooLong,
            error.PathForbidden => error.ForbiddenPath,
        }, is_head);
        // ⭐⭐ The copy exists so that normalization -- which rewrites in
        // place -- cannot touch the raw target. Where there is nothing to
        // normalize there is nothing to protect (`pathHasDotSegments`), so
        // the copy is skipped, and `path` keeps pointing into the head buffer
        // it already pointed into.
        //
        // ⭐ Not a micro-optimization. `norm_buf` is 8 KiB of the serving
        // frame, and on a server that gives every connection its own stack
        // that frame IS the per-connection memory (see `frame_probe`): the
        // `@memcpy` makes its pages resident for every connection on the box,
        // and a static-asset path like `/app.js` -- a dot, but not a dot
        // SEGMENT -- was paying it. `/foo/./bar` and `/foo/../bar` still take
        // the copy, which is the only case that ever needed it.
        // `checkOriginPath` already capped the length at `norm_buf.len`.
        if (pathHasDotSegments(path)) path = normalizePathInto(&norm_buf, path) catch
            return refuse(opts, out, date, error.TargetTooLong, is_head);
    }

    // Persistence: HTTP/1.1 defaults to keep-alive unless the client asked
    // to close; HTTP/1.0 persists only on an explicit `Connection: keep-alive`
    // (RFC 9112 §9.3; Go oracle `http10-keepalive-pipeline`), and its
    // response then needs a known length (`beginStreaming` closes when there
    // is none). `force_close` (per-connection request cap reached) also ends it.
    // A graceful stop does too, asked when the head is written (`writeHead`).
    const keep_alive = (!head.http1_0 or head.connection_keep_alive) and !head.connection_close and !force_close;

    const has_body = head.chunked or (head.content_length orelse 0) != 0;
    // The limit of this request's body: its route's (`body_limits`, which
    // also sets the route's clocks), else the connection's.
    const max_body: ?u64 = if (has_body and opts.body_limits != null)
        routeBodyCap(&opts, &head, target, path)
    else
        opts.max_body_bytes;

    // Body cap, declared-length half: refuse before the handler runs (and
    // before any 100-continue invites the body onto the wire) — the nginx
    // `client_max_body_size` behavior. Chunked bodies (length unknown) are
    // capped while streaming, below.
    if (max_body) |max| {
        if ((head.content_length orelse 0) > max)
            return refuse(opts, out, date, error.BodyTooLarge, is_head);
    }

    // Inbound Content-Encoding (Task 1): a body we cannot decode must never
    // reach the handler as opaque bytes. `gzip` is decoded transparently
    // when enabled; anything else non-identity — and `gzip` while decoding
    // is off — answers 415 before the handler (and before 100-continue
    // invites the body onto the wire).
    const req_encoding = requestEncodingOf(&head);
    const decode_gzip = req_encoding == .gzip and
        opts.max_decompressed_request_bytes != 0 and bufs.gunzip != null;
    if (req_encoding == .unsupported or (req_encoding == .gzip and !decode_gzip))
        return refuse(opts, out, date, error.UnsupportedContentEncoding, is_head);

    // The body scratch is touched only when there is a body, and a
    // Content-Length body cannot put more than that into it; a chunked one
    // may fill all of it and the trailer capture.
    if (head.chunked) {
        used.request_body = bufs.request_body.len;
        used.trailers = bufs.trailers.len;
    } else if (has_body) {
        used.request_body = @intCast(@min(head.content_length.?, bufs.request_body.len));
    }

    var body: RequestBody = if (max_body) |max|
        .initCappedWithTrailers(&head, in, bufs.request_body, max, bufs.trailers)
    else
        .initWithTrailers(&head, in, bufs.request_body, bufs.trailers);
    var req: Request = .{
        .method = method,
        .method_token = head.method,
        .target = head.target,
        .path = path,
        .query = query,
        .head = head,
        .body = &body,
        .context = opts.context,
        .peer = opts.peer,
        .is_tls = opts.is_tls,
        .early_data = opts.early_data or StreamOptions.Early.now(opts.early),
        .conn_request_index = req_index,
        .control = opts.control,
        .io = if (opts.control) |c| c.server.io else null,
    };
    // Inbound gzip decoding (Task 1): route the handler's `req.reader()`
    // through the flate decoder wrapped in a decompressed-byte cap. The
    // framing body (`body`) stays the raw source — it is what the
    // post-handler drain consumes — while `req.decoded` overrides the
    // handler-facing reader with the plaintext stream.
    var gunzip_body: GunzipBody = undefined;
    if (decode_gzip) {
        const sc = bufs.gunzip.?;
        const src = body.reader();
        // `Options.verify_inbound_trailer`: decode raw deflate only (no
        // gzip container) — this file parses the RFC 1952 header itself
        // and checks the CRC-32/ISIZE trailer in `GunzipBody.streamFn`,
        // since std's `flate.Decompress` reads both but checks neither.
        const container: flate.Container = if (opts.verify_inbound_trailer) .raw else .gzip;
        const padded = sc.start(src, container);
        gunzip_body = .init(&sc.decompress.reader, opts.max_decompressed_request_bytes, &sc.out);
        gunzip_body.scratch = sc;
        if (opts.verify_inbound_trailer) gunzip_body.trailer_check = .{ .source = padded };
        req.decoded = &gunzip_body.reader;
        req.decoded_exceeded = &gunzip_body.exceeded;
    }
    // Compression is considered only when configured AND the working
    // memory is there; the Accept-Encoding negotiation is per request.
    const compression_on = opts.compression != null and bufs.gzip != null;
    const continue_pending = head.expect_continue and has_body and !head.http1_0;
    var rw: ResponseWriter = undefined;
    rw.initAt(out, bufs.response_body, bufs.chunk, .{
        .head_request = method == .head,
        .http1_0 = head.http1_0,
        .date = date,
        .server_name = opts.server_name,
        .alt_svc = usableAltSvc(opts.alt_svc),
        // A CONNECT ends the connection unless `tunnel` or `upgrade` takes
        // it over: what follows is tunnel bytes, never a next request.
        .close_connection = !keep_alive or method == .connect,
        .serving = &opts,
        .compression = if (compression_on) opts.compression else null,
        .gzip_scratch = if (compression_on) bufs.gzip else null,
        .accept_gzip = compression_on and gzip.acceptsGzip(head.header("accept-encoding")),
        .encoder_provider = if (compression_on and opts.encoder_provider != null) &opts.encoder_provider.? else null,
        .accept_encoding = head.header("accept-encoding"),
        .upgradable = !has_body and !head.http1_0,
        .tunnelable = method == .connect,
        .upgrade_in = if (!has_body and (!head.http1_0 or method == .connect)) in else null,
        .continue_pending = continue_pending,
    });
    // `Expect: 100-continue` is answered LAZILY: the interim `100 Continue`
    // goes out when the handler first asks for the body (`Request.reader`),
    // not before it runs -- a handler that refuses the request on its own
    // terms (a route's smaller body cap, auth, a media type) then answers
    // without having invited the body onto the wire. Go's net/http does the
    // same (`expectContinueReader`); RFC 9110 §10.1.1 allows either. Until
    // then the response closes the connection (`continue_pending`): a client
    // that was never invited may still send the body, or may not, so neither
    // draining it nor parsing a next request is safe. An HTTP/1.0 client
    // never sent the expectation on purpose -- 1.0 has no 1xx.
    //
    //
    // ⚠ Set through `init`'s options, never by writing `rw` after `init`:
    // that write made the compiler build `rw` in a temporary and copy all
    // 6,192 B of it into place -- a second ResponseWriter on this frame
    // (16,400 B -> 22,592 B, measured in ReleaseSafe).
    if (continue_pending) req.continue_rw = &rw;
    // Every return below, a detached response's included: its writer is
    // this frame's, so nothing can reach the encoder once we are gone.
    defer rw.releaseEncoder();

    // Compiled out entirely outside the test build; see `frame_probe`.
    if (builtin.is_test) frame_probe.record();
    opts.handler(&req, &rw) catch |err| {
        // Nothing on the wire yet → a clean 500; otherwise the response
        // framing is broken and the connection must die.
        if (rw.sent_head) {
            fireError(opts.on_error, opts.on_error_ctx, .handler_failed, err, 0, opts.peer);
            return .close;
        }
        // A body that crossed max_body_bytes failed the handler's reads —
        // that is the request's fault, not the handler's: answer 413 and
        // close (the remaining body is unbounded, never drain it). Same for
        // a gzip body that inflated past the decompressed cap (zip bomb).
        if (body == .capped and body.capped.exceeded)
            return refuse(opts, out, date, error.BodyTooLarge, is_head);
        if (decode_gzip and gunzip_body.exceeded)
            return refuse(opts, out, date, error.DecompressedBodyTooLarge, is_head);
        // A body whose FRAMING failed (a refused chunk line, a trailer
        // section past its cap, a body cut short of its Content-Length or
        // chunk) is the client's fault too: 400, as nginx answers a
        // malformed chunked body. The decoder's failure is final and the
        // connection closes either way.
        if (bodyFramingFault(&body)) |why|
            return refuse(opts, out, date, why, is_head);
        // `sent_head` was checked above, so this cannot fail; handled rather
        // than asserted so the guard survives ReleaseFast.
        fireError(opts.on_error, opts.on_error_ctx, .handler_failed, err, 500, opts.peer);
        rw.reset() catch return .close;
        rw.setStatus(500);
        rw.setHeader("Content-Type", "text/plain") catch return .close;
        var it = usableErrorHeaders(opts.error_headers);
        while (it.next()) |h| rw.setHeader(h.name, h.value) catch {};
        rw.writeAll("Internal Server Error\n") catch return .close;
    };
    // A detached response stays OPEN: no `end`, no chunked terminator, no
    // keep-alive — the loop stops (`.close`) and the embedder that knows
    // about the detach keeps writing the body (an SSE pump, say) before it
    // closes the socket. An embedder that does not know simply closes, which
    // is the h1 behavior `ResponseWriter.detach` documents.
    // One that does not stay open (`staysOpen`), or whose status cannot go
    // out, `end` below answers for.
    if (rw.staysOpen() and !rw.statusRefused()) {
        rw.flush() catch return .close;
        return .close;
    }
    // Its handler wants the connection for itself, so no next request on it.
    if (rw.detached) rw.close_connection = true;
    rw.end() catch {
        // Framing failed. When nothing hit the wire yet (e.g. the body did
        // not match a declared Content-Length), a 500 still fits; either
        // way the connection is done.
        if (!rw.sent_head) _ = respondError(opts, out, date, 500, is_head);
        return .close;
    };
    out.flush() catch return .close;
    if (rw.connectionMustClose() or !keep_alive) return .close;

    // Drain what the handler left of the request body so the next head
    // parses; beyond a sanity cap just close (Go behavior). Under the
    // server's clocks, whatever the route's were (`bodyOver`).
    if (opts.body_limits != null) if (opts.control) |c| if (c.tr) |t| t.bodyOver();
    var drained: u64 = 0;
    const r = body.reader();
    while (true) {
        const n = r.discard(.limited(16 * 1024)) catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadFailed => return .close,
        };
        drained += n;
        if (drained > max_unread_body_drain) return .close;
    }
    if (opts.control) |c| c.unread = false;
    return .keep_alive;
}

/// The request's content coding, every `Content-Encoding` line read. Two
/// lines are one coding list (RFC 9110 §5.3) -- `identity` + `br` is "the
/// body is br-coded" -- so a second line is `.unsupported` (415), as on h2
/// (`h2_server.serveJob` counts the fields). Reading only the first line let
/// `identity` + `br` reach the handler as opaque coded bytes, and `gzip` +
/// `gzip` reach it still once gzipped (audit 2026-10-19, O1-3). Out of line:
/// the serving frame is budgeted (`frame_probe`), and the walk runs only for
/// a request that carries the field at all.
noinline fn requestEncodingOf(head: *const h1.RequestHead) gzip.RequestEncoding {
    const first = head.header("content-encoding") orelse return .identity;
    var lines: usize = 0;
    var it = head.iterate();
    while (it.next()) |e| {
        if (!std.ascii.eqlIgnoreCase(e.name, "content-encoding")) continue;
        lines += 1;
        if (lines > 1) return .unsupported;
    }
    return gzip.requestContentEncoding(first);
}

/// `StreamOptions.body_limits` is asked for a request with a body: the most
/// octets that body may have, and its clocks go to the socket loop's reader.
/// Out of line: the serving frame is budgeted (`frame_probe`).
noinline fn routeBodyCap(opts: *const StreamOptions, head: *const h1.RequestHead, target: []const u8, path: []const u8) ?u64 {
    const limits = opts.body_limits.?(opts.context, .{ .first = .{ .head = head, .target = target, .path = path, .tls = opts.is_tls } });
    if (opts.control) |c| if (c.tr) |t| t.bodyClocks(limits);
    // (`maxInt(u64)`, "no limit", is a limit no body reaches.)
    return limits.max_bytes orelse opts.max_body_bytes;
}

/// What the request body's framing decoder refused the wire bytes for, if it
/// did. Out of line: the serving frame is budgeted (`frame_probe`).
noinline fn bodyFramingFault(body: *const RequestBody) ?RefusedError {
    return switch (body.*) {
        .chunked => |*c| if (c.fail_reason != null) error.MalformedBody else null,
        .capped => |*c| if (c.inner.fail_reason != null) error.MalformedBody else null,
        .limited => |*l| if (l.truncated) error.BodyLengthMismatch else null,
        .none, .external => null,
    };
}

/// The request's fault: reported by its name, answered by `refusedStatus`.
/// `head_only`: the request is known to be a HEAD.
fn refuse(opts: StreamOptions, out: *Writer, date: ?[]const u8, why: RefusedError, head_only: bool) ConnDisposition {
    return answerError(opts, out, date, .request_refused, why, refusedStatus(why), head_only);
}

/// The server's failure: 500 is broken framing after the handler, 503 no
/// working memory.
fn respondError(opts: StreamOptions, out: *Writer, date: ?[]const u8, status: u16, head_only: bool) ConnDisposition {
    return answerError(opts, out, date, .server_failed, null, status, head_only);
}

fn answerError(opts: StreamOptions, out: *Writer, date: ?[]const u8, kind: ErrorKind, err: ?anyerror, status: u16, head_only: bool) ConnDisposition {
    fireError(opts.on_error, opts.on_error_ctx, kind, err, status, opts.peer);
    writeErrorResponse(opts, out, date, status, head_only) catch {};
    out.flush() catch {};
    return .close;
}

/// Upper bound on the `Options.error_headers` entries used: the first this
/// many USABLE ones (skipped entries do not count); the rest are ignored.
pub const max_error_headers = 32;

/// Iterates the usable `error_headers` entries, at most `max_error_headers`.
pub const ErrorHeaderIterator = struct {
    hs: []const http.Header,
    i: usize = 0,
    used: usize = 0,

    pub fn next(it: *ErrorHeaderIterator) ?http.Header {
        while (it.i < it.hs.len and it.used < max_error_headers) {
            const h = it.hs[it.i];
            it.i += 1;
            if (errorHeaderUsable(h)) {
                it.used += 1;
                return .{ .name = h.name, .value = trimValue(h.value) };
            }
        }
        return null;
    }
};

pub fn usableErrorHeaders(hs: []const http.Header) ErrorHeaderIterator {
    return .{ .hs = hs };
}

/// Whether one `error_headers` entry may go on the wire (see the option):
/// a token name, a valid value, and not a header the server manages or one
/// HTTP/2 forbids (connection-specific: RFC 9113 §8.2.2).
pub fn errorHeaderUsable(h: http.Header) bool {
    if (!h1.isToken(h.name) or !h1.isValidFieldValue(h.value)) return false;
    const managed = [_][]const u8{ "content-length", "content-type", "connection", "transfer-encoding", "date", "server", "keep-alive", "upgrade", "proxy-connection", "te" };
    for (managed) |m| if (std.ascii.eqlIgnoreCase(m, h.name)) return false;
    return true;
}

fn writeErrorResponse(opts: StreamOptions, out: *Writer, date: ?[]const u8, status: u16, head_only: bool) Writer.Error!void {
    const reason = reasonPhrase(status);
    try out.print("HTTP/1.1 {d} {s}\r\n", .{ status, reason });
    if (date) |d| try out.print("Date: {s}\r\n", .{d});
    if (opts.server_name) |sn| try out.print("Server: {s}\r\n", .{sn});
    if (usableAltSvc(opts.alt_svc)) |v| if (status != 421 and !hasErrorHeader(opts.error_headers, "alt-svc"))
        try out.print("Alt-Svc: {s}\r\n", .{v});
    var it = usableErrorHeaders(opts.error_headers);
    while (it.next()) |h| try out.print("{s}: {s}\r\n", .{ h.name, h.value });
    try out.print("Content-Type: text/plain\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{reason.len + 1});
    // RFC 9110 §9.3.2: the head of the answer, and no content.
    if (!head_only) try out.print("{s}\n", .{reason});
}

fn usableAltSvc(value: ?[]const u8) ?[]const u8 {
    const v = value orelse return null;
    return if (v.len != 0 and h1.isValidFieldValue(v)) v else null;
}

/// Whether a usable `error_headers` entry already carries `name`.
fn hasErrorHeader(hs: []const http.Header, name: []const u8) bool {
    var it = usableErrorHeaders(hs);
    while (it.next()) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) return true;
    return false;
}

/// Method-token lookup against the shared vocabulary (case-sensitive, as
/// the wire demands); also used by the h2 path to map `:method`.
pub fn methodFromToken(token: []const u8) ?http.Method {
    const m = http.Method.fromToken(token);
    return if (m == .other) null else m;
}

// ── the request ─────────────────────────────────────────────────────────────

/// One parsed request. All slices point into per-connection buffers — valid
/// for the duration of the handler call only.
pub const Request = struct {
    method: http.Method,
    /// The method token as sent ("GET", "PURGE", "get"), always set by the
    /// server — the only name an `.other` method has. A hand-built Request
    /// (a test) may leave it empty; `methodName` covers both.
    method_token: []const u8 = "",
    /// Raw request-target as sent ("/path?q=1" or "*").
    target: []const u8,
    /// Target up to the '?' (the whole target when there is none), with
    /// `.`/`..` segments collapsed (`checkOriginPath`/`normalizePathInto`)
    /// — on h1 and h2 alike, so a `..` cannot walk a route prefix and a
    /// NUL/`%00` never reaches a router. Percent-encoding is untouched.
    path: []const u8,
    /// Target after the '?', or "".
    query: []const u8,
    /// The parsed head, for framing fields beyond `header`/`iterateHeaders`.
    head: h1.RequestHead,
    body: *RequestBody,
    /// Transparent inbound-decoding override (Task 1): when set, `reader`
    /// returns this decoded (e.g. gunzipped) stream instead of `body`'s raw
    /// framing reader. The framing `body` remains the drain source.
    decoded: ?*Reader = null,
    /// Where the over-cap flags of the two bodies live, for `bodyOverCap`:
    /// the decoder's `GunzipBody.exceeded`, and (h2 streaming, whose body is
    /// `.external`) `StreamBody.exceeded`. Null when no such cap is in play.
    decoded_exceeded: ?*const bool = null,
    body_exceeded: ?*const bool = null,
    /// Trailer-source override: when set, `trailer`/`iterateTrailers`/
    /// `trailers` read this raw CRLF field block instead of the chunked
    /// body's captured one. The h2 path uses it — there is no chunked
    /// framing there, the trailer section is a HEADERS frame, so the
    /// decoded fields are re-serialized into a block and pointed at here.
    /// That keeps ONE trailer surface for handlers across both protocols.
    trailer_block: ?[]const u8 = null,
    /// `Options.context` passthrough for stateful handlers.
    context: ?*anyopaque,
    /// Socket peer address — see `peerAddress`.
    peer: ?net.IpAddress = null,
    /// True when the request arrived over a TLS connection this server
    /// terminated itself (`Options.tls`, or `serveByAlpn`, whose caller
    /// handed over the TLS plaintext). False on plain TCP, on a socket-free
    /// `serveStream` without `StreamOptions.is_tls`, and always behind a
    /// TLS-terminating proxy: the hop to this server is the transport seen.
    is_tls: bool = false,
    /// 0-based request ordinal on this connection — see `connRequestIndex`.
    conn_request_index: u32 = 0,
    /// A pending `100 Continue` (h1 `Expect: 100-continue`): the response
    /// writer whose `continue_pending` the first `reader()` call answers --
    /// the interim line goes out on `rw.out` unless the final head already
    /// has. Null on every request that did not ask for one. See `serveOne`.
    continue_rw: ?*ResponseWriter = null,
    /// The connection's control (over a socket); null otherwise. See
    /// `setReadDeadline`.
    control: ?*ConnControl = null,
    /// The `Io` of the socket server that serves this request (`Server.init`);
    /// null without one (`serveStream`, `h2_server.serve` over a transport of
    /// your own, HTTP/3). A handler may start a task on it
    /// and let that task write the response, or read the body, while it works on
    /// something else, under two conditions. One task at a time uses the
    /// `ResponseWriter` and the body: the handler leaves them alone until the
    /// task has ended. And the task has ended (`await`, `cancel`) before the
    /// handler returns: what it works on is gone then. Over HTTP/2 without
    /// `Options.h2_dispatcher` a response that waits for its window reads the
    /// connection, as it does when the handler itself writes, so such a task is
    /// also the only one to touch any request of that connection. An allocator
    /// that both the task and the handler use has to be safe for threads (an
    /// arena of the request is not).
    io: ?std.Io = null,
    /// The request's stream id, so a handler that detaches its response
    /// (`ResponseWriter.detach`) can name the stream to
    /// `h2_server.Detached.push` later. Null on HTTP/1.1. 64 bits wide because
    /// an HTTP/3 (QUIC) stream id has up to 62; an HTTP/2 one fits in 31.
    stream_id: ?u64 = null,
    /// The HTTP version the request came over; `.h1` covers 1.0 and 1.1
    /// (`head.http1_0` tells them apart). Set by whoever makes the Request.
    protocol: Protocol = .h1,
    /// The `:protocol` of an extended CONNECT (RFC 8441, RFC 9220), "websocket":
    /// how HTTP/2 and HTTP/3 ask for what `Upgrade` asks for over HTTP/1.1.
    /// `ResponseWriter.upgrade` accepts it. `method` is `.get`, with the path,
    /// the query and the host of the request; the head has no `Upgrade`,
    /// `Connection` or `Sec-WebSocket-Key`, and the body is empty. Null over
    /// HTTP/1.1, and for every other request.
    connect_protocol: ?[]const u8 = null,
    /// True when the transport this server ended delivered the request as
    /// TLS / QUIC early data (0-RTT), which an attacker can replay (RFC 8470).
    /// It is about that transport only: an `Early-Data` header, set by a
    /// gateway in front, is not folded in here -- `requireNoEarlyData` reads
    /// both. The socket server sets it on a TLS listener that takes 0-RTT
    /// (`Options.tls`), for the requests it reads before the client's
    /// Finished; over your own TLS stream, set `StreamOptions.early` (and
    /// `h2_server.Options.early`) or keep 0-RTT off. On such a request the
    /// client is whoever holds a recording of the ClientHello: what a resumed
    /// session says of the client (its certificate) is not proved yet.
    /// `ProxyHandler` forwards such a request with `Early-Data: 1`.
    early_data: bool = false,
    /// HTTP/2 under `Options.h2_dispatcher`: how `PeerWatch` and `Hold` learn
    /// that the stream was reset or the connection ended. Null elsewhere.
    h2_live: ?*const held_mod.StreamLiveness = null,

    pub const Protocol = enum { h1, h2, h3 };

    /// For a route a replayed request must not reach. True: go on. False: the
    /// request may be a replay and has been answered `425 Too Early` (RFC 8470
    /// section 5.2), so return from the handler. It may be one when
    /// `early_data` is set or the request carries `Early-Data`, the mark a
    /// gateway that forwarded early data must add (section 5.1); the server
    /// there treats several or invalid instances as one `1`, so any counts.
    /// A client that sends the header itself only gets itself a 425. Fails
    /// like `ResponseWriter.writeError` (`HeadersSent` after the head).
    pub fn requireNoEarlyData(req: *const Request, rw: *ResponseWriter) (ResponseWriter.SetHeaderError || Writer.Error)!bool {
        if (!req.early_data and req.header("early-data") == null) return true;
        try rw.writeError(425, "Too Early");
        return false;
    }

    /// The socket peer address (the direct client — meaningful as a client
    /// identity only when no trusted proxy sits in front; `ratelimit` /
    /// `abuseguard` key on it when no forwarded header is present). Null
    /// only when the request was served socket-free (`serveStream` without
    /// `StreamOptions.peer`).
    pub fn peerAddress(req: *const Request) ?net.IpAddress {
        return req.peer;
    }

    /// 0-based index of this request on its keep-alive connection (Nth
    /// request served over the same socket).
    pub fn connRequestIndex(req: *const Request) u32 {
        return req.conn_request_index;
    }

    /// The method's name as sent — Go's `Request.Method`: `method_token`,
    /// or the standard token when a hand-built Request left it empty.
    pub fn methodName(req: *const Request) []const u8 {
        return if (req.method_token.len != 0) req.method_token else req.method.token();
    }

    /// First value of header `name` (case-insensitive), or null.
    pub fn header(req: *const Request, name: []const u8) ?[]const u8 {
        return req.head.header(name);
    }

    /// Iterate all header name/value pairs in wire order.
    pub fn iterateHeaders(req: *const Request) h1.HeaderIterator {
        return req.head.iterate();
    }

    /// Move this request's read deadline to `ms` from now — Go's
    /// `ResponseController.SetReadDeadline`: a handler that accepts a long
    /// upload extends the `request_timeout_ms` budget, one that wants less
    /// shortens it. `0` removes the deadline (the per-read stall timeout
    /// still applies). `error.Unsupported` when served socket-free, over
    /// HTTP/2, or by a `Server` with every timeout at 0 (no deadline is
    /// enforced at all then).
    pub fn setReadDeadline(req: *const Request, ms: u32) error{Unsupported}!void {
        const c = req.control orelse return error.Unsupported;
        const t = c.tr orelse return error.Unsupported;
        if (t.watch == null) return error.Unsupported;
        t.deadline_ns = t.afterMs(ms);
    }

    /// Move this response's write deadline (`Options.response_timeout_ms`)
    /// to `ms` from now — Go's `ResponseController.SetWriteDeadline`, the way
    /// an SSE or download handler outlives the server-wide budget. `0`
    /// removes it (`write_timeout_ms` still bounds each stalled write).
    /// `error.Unsupported` as for `setReadDeadline`.
    pub fn setWriteDeadline(req: *const Request, ms: u32) error{Unsupported}!void {
        const c = req.control orelse return error.Unsupported;
        const w = c.tw orelse return error.Unsupported;
        if (w.watch == null) return error.Unsupported;
        w.response_deadline_ns = c.tr.?.afterMs(ms);
    }

    /// Every value of header `name` (case-insensitive), one per field line,
    /// in wire order — Go's `Header.Values`. A comma-separated list in one
    /// line comes back as that one line.
    pub fn headerAll(req: *const Request, name: []const u8) HeaderValues {
        return .{ .it = req.head.iterate(), .name = name };
    }

    pub const HeaderValues = struct {
        it: h1.HeaderIterator,
        name: []const u8,

        pub fn next(v: *HeaderValues) ?[]const u8 {
            while (v.it.next()) |e| if (std.ascii.eqlIgnoreCase(e.name, v.name)) return e.value;
            return null;
        }
    };

    /// After `ResponseWriter.upgrade` put the 101 on the wire, or
    /// `ResponseWriter.tunnel` the 2xx to a CONNECT: the connection itself,
    /// for the new protocol or the tunnel — Go's `Hijack`. The reader
    /// may already hold bytes the client sent behind its request; write to
    /// `writer` and flush it. The connection's HTTP timeouts (per-read and
    /// per-write stalls, the request, phase and response deadlines) are
    /// lifted: the new protocol owns its liveness, and until the handler says
    /// otherwise a client that is silent, or reads nothing, holds the
    /// connection and its task for as long as it likes. The handler's three
    /// clocks are `Upgraded.setReadTimeout` (the idle bound),
    /// `Upgraded.setReadDeadline` (the end of an exchange, a closing
    /// handshake) and `Upgraded.setWriteTimeout`. Every call takes them all
    /// off again, so one that comes after `websocket.accept` (for `share`,
    /// for `shutdown`) leaves the connection with none: use the value the
    /// first call gave (`websocket.Accepted.up`), or set them again. The
    /// serving loop closes the
    /// connection when the handler returns. After an extended CONNECT it is the
    /// stream: only it ends with the handler, the deadlines of a request never
    /// held for it, and the connection keeps its own. Null before a successful
    /// `upgrade` or `tunnel`.
    pub fn upgraded(req: *Request, rw: *ResponseWriter) ?Upgraded {
        if (!rw.handed_over) return null;
        const in = rw.upgrade_in orelse return null;
        if (req.control) |c| {
            if (c.tr) |t| {
                t.timeout_ms = 0;
                t.deadline_ns = 0;
                t.phase = .body;
                t.phase_deadline_ns = 0;
                t.upgraded = true;
            }
            if (c.tw) |w| {
                w.timeout_ms = 0;
                w.response_deadline_ns = 0;
            }
        }
        return .{ .reader = in, .writer = rw.out, .control = req.control, .sink = if (rw.field_sink) |*sink| sink else null };
    }

    /// HTTP Basic credentials from the `Authorization` header (RFC 7617), as
    /// Go's `Request.BasicAuth`: scheme `Basic` in any case, one space,
    /// padded standard base64, split at the first `:`. `out` receives the
    /// decoded `user:password` (the header's length suffices); null when the
    /// header is absent, another scheme, malformed, or longer than `out`.
    /// Compare the password in constant time (`std.crypto.timing_safe.eql`
    /// over equal-length digests), never with `std.mem.eql`.
    pub fn basicAuth(req: *const Request, out: []u8) ?BasicCredentials {
        return helpers.basicAuth(req.header("authorization") orelse return null, out);
    }

    /// Streaming request-body reader — Content-Length / chunked framing
    /// already decoded, and (when `Options.max_decompressed_request_bytes`
    /// is enabled) a `Content-Encoding: gzip` body transparently
    /// decompressed; end-of-stream at the end of the body (immediately for
    /// bodyless requests).
    ///
    /// The first call answers a pending `Expect: 100-continue` with the
    /// interim `100 Continue` -- asking for the body is what invites it.
    pub fn reader(req: *Request) *Reader {
        if (req.continue_rw) |rw| if (rw.continue_pending) {
            rw.continue_pending = false;
            // A 100 after the final head would be a protocol error; a failed
            // write surfaces as the connection failing on the next read.
            if (!rw.sent_head) sendContinue(rw.out);
        };
        return req.decoded orelse req.body.reader();
    }

    /// True once a body read of this request failed because the body crossed
    /// a size cap the server enforces: a chunked or streamed body over
    /// `max_body_bytes`, or a gzip body that inflated past
    /// `max_decompressed_request_bytes`. These are the cases where a handler's
    /// read fails and the serving loop answers 413 instead of the handler's
    /// own error, so a middleware (an access log) that sees the handler fail
    /// asks this to log what the server answers. Meaningful after the handler
    /// returned (or after the failing read); false before any read hit a cap.
    pub fn bodyOverCap(req: *const Request) bool {
        if (req.body.* == .capped and req.body.capped.exceeded) return true;
        if (req.body_exceeded) |f| if (f.*) return true;
        if (req.decoded_exceeded) |f| if (f.*) return true;
        return false;
    }

    /// Out of line: the serving frame is budgeted (`frame_probe`).
    noinline fn sendContinue(out: *Writer) void {
        out.writeAll("HTTP/1.1 100 Continue\r\n\r\n") catch {};
        out.flush() catch {};
    }

    /// Incoming chunked **trailer** fields (RFC 7230 §4.1.2), captured when
    /// trailer support is enabled (`StreamBuffers.trailers` non-empty; the
    /// socket serving loop provides a buffer by default). Valid only **after
    /// the request body has been fully read** — trailers arrive on the wire
    /// after the last chunk, so a handler must drain `reader()` to
    /// end-of-stream first. Empty for non-chunked bodies or when capture is
    /// off. `trailer` looks one up (case-insensitive); `iterateTrailers`
    /// walks them in wire order; `trailers` returns the raw block.
    ///
    /// On HTTP/2 the same three functions surface the request's trailer
    /// HEADERS frame (RFC 9113 §8.1) via `trailer_block`, with the same
    /// "drain the body first" rule — so a handler reads trailers one way on
    /// both protocols. h2 field names are lowercase on the wire; the
    /// lookups are case-insensitive, so that difference does not leak.
    pub fn trailer(req: *const Request, name: []const u8) ?[]const u8 {
        return h1.blockHeader(req.trailers(), name);
    }

    /// Iterate captured incoming chunked trailers in wire order (see
    /// `trailer`).
    pub fn iterateTrailers(req: *const Request) h1.HeaderIterator {
        return h1.blockIterator(req.trailers());
    }

    /// The raw captured incoming chunked trailer block (see `trailer`).
    pub fn trailers(req: *const Request) []const u8 {
        return req.trailer_block orelse req.body.trailerBlock();
    }
};

pub const BasicCredentials = helpers.BasicCredentials;

/// An upgraded connection (see `Request.upgraded`).
pub const Upgraded = struct {
    /// Bytes from the client.
    reader: *Reader,
    /// Bytes to the client; flush to send them.
    writer: *Writer,
    control: ?*ConnControl,
    /// Of an extended CONNECT: the stream's side.
    sink: ?*const ResponseWriter.FieldSink = null,

    /// Shut the socket down both ways: a read blocked in another task
    /// returns. A no-op when served socket-free. After an extended CONNECT only
    /// the reads of this stream end (`error.ReadFailed`, now or blocked); a write waits for
    /// the client as before, and the handler's return ends the stream in order.
    pub fn shutdown(u: Upgraded) void {
        if (u.sink) |sink| {
            if (sink.cut) |cut| cut(sink.ctx);
            return;
        }
        const c = u.control orelse return;
        c.stream.shutdown(c.server.io, .both) catch {};
    }

    /// From now on a read that gets nothing from the client for `ms` fails
    /// (`error.ReadFailed`), and the socket is shut down with it: the idle
    /// bound of the new protocol. Every octet renews it, so a protocol with
    /// pings keeps a quiet client by asking it (its answer is what is read),
    /// and a client that sends an octet at a time is not bounded by this but
    /// by `setReadDeadline`. 0 is how an upgraded connection begins: a read
    /// waits for as long as the client is silent. Not while another task
    /// reads.
    ///
    /// Does nothing after an extended CONNECT (the connection asks a quiet
    /// peer by itself while such streams are open), when served socket-free,
    /// and on a server whose options name no timeout at all (it runs no
    /// clock).
    pub fn setReadTimeout(u: Upgraded, ms: u32) void {
        if (u.sink != null) return;
        const c = u.control orelse return;
        if (c.tr) |t| t.timeout_ms = ms;
    }

    /// Every read that would wait fails (`error.ReadFailed`) once `ms` from
    /// now have passed, whatever the client sent in between: the time an
    /// exchange may take as a whole, the closing handshake of a WebSocket
    /// above all. 0 takes the deadline away, which is how an upgraded
    /// connection begins. Not while another task reads.
    ///
    /// Does nothing where `setReadTimeout` does nothing.
    pub fn setReadDeadline(u: Upgraded, ms: u32) void {
        if (u.sink != null) return;
        const c = u.control orelse return;
        const t = c.tr orelse return;
        // (Without a watch nothing looks at it.)
        t.deadline_ns = t.afterMs(ms);
    }

    /// From now on a write of which the client takes nothing for `ms` fails
    /// (`error.WriteFailed`), and the socket is shut down with it, so a read
    /// blocked in another task returns too. 0 is how an upgraded connection
    /// begins: a write waits for as long as the client lets it. For a tunnel
    /// whose handler has a task that writes and no other way to notice a
    /// client that stopped reading. Call it before that task exists.
    ///
    /// Does nothing after an extended CONNECT (the stream has the bound of
    /// its connection), when served socket-free, and on a server whose
    /// options name no timeout at all (it runs no clock).
    pub fn setWriteTimeout(u: Upgraded, ms: u32) void {
        if (u.sink != null) return;
        const c = u.control orelse return;
        if (c.tw) |w| w.timeout_ms = ms;
    }

    /// The handler says that one task reads while another writes. Call it
    /// before the second task exists; what was written so far is flushed.
    ///
    /// Over TLS the two take turns at the connection's lock, and without this
    /// a write holds it while it waits for the client: a client that writes and
    /// reads nothing meanwhile is not read either, and both sides stand. After
    /// it a write that waits no longer stops the reads
    /// (`tls_listener.Session.share`), for a copy of what is written and up to
    /// about 80 KiB that stay with the connection, which a tunnel of one task
    /// need not pay. Without TLS, after an extended CONNECT (HTTP/2 has its
    /// own turns) and the second time it does nothing.
    pub fn share(u: Upgraded) Writer.Error!void {
        if (comptime !tls_enabled) return;
        if (u.sink != null) return;
        const c = u.control orelse return;
        const t = c.tls orelse return;
        if (t.raw != null) return;
        try u.writer.flush();
        t.share();
    }

    /// Leaves the tunnel to its connection, so that it holds no task: the
    /// handler calls this last and returns, and from then on `t` is told what
    /// the client sends (`LeftTunnel.on_data`), sends the other way from any
    /// task, and hears of the end. What the client sent before comes first,
    /// before this returns; what the handler wrote is out before it. Neither
    /// `reader` nor `writer` is of use afterwards. A handler that fails after it
    /// resets the tunnel.
    ///
    /// `error.Unsupported`, with nothing changed, for what has to keep its
    /// handler: an upgrade over HTTP/1.1, whose connection is the handler's
    /// task, and a stream of HTTP/3.
    pub fn leave(u: Upgraded, t: *LeftTunnel) LeftTunnel.LeaveError!void {
        const sink = u.sink orelse return error.Unsupported;
        const leaveFn = sink.leave orelse return error.Unsupported;
        try u.writer.flush();
        const pending = u.reader.buffered();
        try leaveFn(sink.ctx, t, pending);
        u.reader.tossBuffered();
    }
};

/// A request body capped below the server's `max_body_bytes` for one
/// handler — Go's `MaxBytesReader`. The handler owns the storage:
///
/// ```zig
/// var limit: http.Server.BodyLimit = undefined;
/// const r = limit.init(req, rw, 64 * 1024);
/// const n = r.readSliceShort(&buf) catch |e| switch (e) {
///     error.ReadFailed => if (limit.exceeded) return rw.writeError(413, "body too large") else return e,
/// };
/// ```
///
/// Reading past `max_bytes` fails with `error.ReadFailed` and sets
/// `exceeded`; a declared `Content-Length` above it fails the first read
/// before a byte is taken (and before a `100 Continue` invites the body).
/// Either way the response closes the connection, as Go's does: the rest of
/// the body is not drained. The limit only ever lowers the request's cap
/// (`max_body_bytes`, or its route's `body_limits.max_bytes`).
pub const BodyLimit = struct {
    max: u64,
    remaining: u64,
    rw: *ResponseWriter,
    req: *Request,
    exceeded: bool = false,
    reader: Reader,

    /// Not movable once `init` has returned the reader.
    pub fn init(l: *BodyLimit, req: *Request, rw: *ResponseWriter, max_bytes: u64) *Reader {
        l.* = .{
            .max = max_bytes,
            .remaining = max_bytes,
            .rw = rw,
            .req = req,
            .reader = .{
                .vtable = &.{ .stream = limitStream },
                .buffer = &.{},
                .seek = 0,
                .end = 0,
            },
        };
        return &l.reader;
    }

    fn trip(l: *BodyLimit) Reader.StreamError {
        l.exceeded = true;
        // Go: "it tells the ResponseWriter to close the connection".
        l.rw.close_connection = true;
        return error.ReadFailed;
    }

    fn limitStream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const l: *BodyLimit = @alignCast(@fieldParentPtr("reader", r));
        if (l.exceeded) return error.ReadFailed;
        // A declared length over the cap is refused before the body reader
        // is asked for, so no `100 Continue` invites it.
        if (l.req.head.content_length) |d| if (d > l.max) return l.trip();
        const inner = l.req.reader();
        if (l.remaining == 0) {
            // At the cap: the end of the body is fine, one octet more is not.
            // `discard` rather than `peek`, which needs a buffer the body
            // reader may not have; the connection closes either way. A
            // discard of 0 is no answer yet (a reader may fill its own
            // buffer and report nothing, as `GunzipBody` does when the
            // decoder makes no output): ask again, as `RequestBody.Capped`
            // does, rather than refuse a body that ends exactly at the cap
            // (audit 2026-10-19, O1-4).
            while (true) {
                const n = inner.discard(.limited(1)) catch |e| return e;
                if (n != 0) return l.trip();
            }
        }
        const n = try inner.stream(w, limit.min(.limited64(l.remaining)));
        l.remaining -= n;
        return n;
    }
};

/// Framing-decoded request body (RFC 7230 §3.3.3, server side: chunked wins,
/// then Content-Length, else no body). Keep at a stable address once
/// `reader` has been handed out.
pub const RequestBody = union(enum) {
    none: Reader,
    limited: h1.ContentLengthReader,
    chunked: h1.ChunkedReader,
    /// Chunked body under a `max_body_bytes` cap.
    capped: Capped,
    /// A body whose framing lives **outside** this union, handed over as a
    /// ready-made reader. HTTP/2 uses it: DATA frames are not an h1 framing
    /// at all, so the h2 serve loop decodes them itself and passes the
    /// handler-facing stream in here (`h2_server`'s incremental request
    /// surface). The trailer section travels via `Request.trailer_block`,
    /// which is why `trailerBlock` is empty for this variant.
    external: *Reader,

    pub fn init(head: *const h1.RequestHead, in: *Reader, scratch: []u8) RequestBody {
        return initWithTrailers(head, in, scratch, &.{});
    }

    /// Like `init`, additionally capturing an incoming chunked body's
    /// trailer section (RFC 7230 §4.1.2) into `trailer_buf` — readable via
    /// `trailerBlock` once the body is fully consumed. An empty `trailer_buf`
    /// disables capture (identical to `init`).
    pub fn initWithTrailers(head: *const h1.RequestHead, in: *Reader, scratch: []u8, trailer_buf: []u8) RequestBody {
        if (head.chunked) return .{ .chunked = .initCapturingTrailers(in, scratch, trailer_buf) };
        const n = head.content_length orelse 0;
        if (n != 0) return .{ .limited = .init(in, n, scratch) };
        return .{ .none = .fixed("") };
    }

    /// Like `init`, additionally capping bodies whose size is not known up
    /// front (chunked) at `max_body` decoded bytes. Content-Length bodies
    /// are inherently bounded by their declared length — the caller must
    /// reject declared lengths above the cap (the serving loop answers 413
    /// before the handler runs).
    pub fn initCapped(head: *const h1.RequestHead, in: *Reader, scratch: []u8, max_body: u64) RequestBody {
        return initCappedWithTrailers(head, in, scratch, max_body, &.{});
    }

    /// `initCapped` + chunked trailer capture into `trailer_buf` (see
    /// `initWithTrailers`).
    pub fn initCappedWithTrailers(head: *const h1.RequestHead, in: *Reader, scratch: []u8, max_body: u64, trailer_buf: []u8) RequestBody {
        if (head.chunked) return .{ .capped = .initCapturingTrailers(in, max_body, scratch, trailer_buf) };
        return initWithTrailers(head, in, scratch, trailer_buf);
    }

    pub fn reader(b: *RequestBody) *Reader {
        return switch (b.*) {
            .none => |*r| r,
            .limited => |*lr| &lr.reader,
            .chunked => |*cr| &cr.reader,
            .capped => |*cc| &cc.reader,
            .external => |r| r,
        };
    }

    /// The captured incoming chunked trailer section as a raw header block
    /// (empty unless the body was chunked, trailer capture was enabled, and
    /// the body has been fully read). Parse with `h1.blockHeader` /
    /// `h1.blockIterator` — or use `Request.trailer` / `iterateTrailers`.
    pub fn trailerBlock(b: *const RequestBody) []const u8 {
        return switch (b.*) {
            .chunked => |*cr| cr.trailers(),
            .capped => |*cc| cc.inner.trailers(),
            .none, .limited, .external => "",
        };
    }

    /// `max_body_bytes` enforcement for chunked request bodies: streams
    /// decoded bytes through until the cap, then fails the read with
    /// `exceeded` set (the serving loop turns that into a 413 when nothing
    /// was sent yet, and closes the connection either way). Memory use is
    /// the caller's `scratch` — nothing is buffered beyond it.
    ///
    /// Not movable after `reader` has been handed out.
    pub const Capped = struct {
        /// The framing decoder underneath; its interface stays unbuffered
        /// (all its reads write straight through), the consumer-facing
        /// buffer lives on `reader`.
        inner: h1.ChunkedReader,
        /// Decoded bytes still allowed.
        remaining: u64,
        exceeded: bool = false,
        reader: Reader,

        pub fn init(in: *Reader, max_body: u64, scratch: []u8) Capped {
            return .{
                .inner = .init(in, scratch[0..0]),
                .remaining = max_body,
                .reader = .{
                    .vtable = &.{ .stream = streamFn },
                    .buffer = scratch,
                    .seek = 0,
                    .end = 0,
                },
            };
        }

        /// `init` + chunked trailer capture into `trailer_buf` (see
        /// `ChunkedReader.initCapturingTrailers`).
        pub fn initCapturingTrailers(in: *Reader, max_body: u64, scratch: []u8, trailer_buf: []u8) Capped {
            var c = Capped.init(in, max_body, scratch);
            c.inner.trailer_buf = trailer_buf;
            return c;
        }

        fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
            const c: *Capped = @alignCast(@fieldParentPtr("reader", r));
            if (c.remaining == 0) {
                // At the cap: the body must end exactly here. Probe one
                // byte — a clean end-of-body passes, anything more is over
                // the limit.
                while (true) {
                    const n = c.inner.reader.discard(.limited(1)) catch |err| switch (err) {
                        error.EndOfStream => return error.EndOfStream,
                        error.ReadFailed => return error.ReadFailed,
                    };
                    if (n != 0) {
                        c.exceeded = true;
                        return error.ReadFailed;
                    }
                }
            }
            const n = try c.inner.reader.stream(w, limit.min(.limited64(c.remaining)));
            c.remaining -= n;
            return n;
        }
    };
};

/// Decompressed-size cap for a transparently-decoded gzip request body
/// (Task 1). Streams plaintext out of the `std.compress.flate` gzip decoder
/// under a decompressed-byte budget; once the budget is spent it probes for
/// a clean end of body — anything beyond it is a zip bomb, so the read fails
/// with `exceeded` set (the serving loop maps that to 413 when nothing was
/// sent yet, and closes the connection either way). Mirrors
/// `RequestBody.Capped`, but the bounded quantity is *decompressed* bytes.
/// Also verifies the inbound gzip trailer when `Options.verify_inbound_trailer`
/// is on (`trailer_check`, backlog 2026-09-28) — see `gzip.skipGzipHeader`
/// / `gzip.checkTrailer` for the RFC 1952 details.
///
/// Not movable after `reader` has been handed out.
pub const GunzipBody = struct {
    /// The flate decoder's reader (its window lives in `GunzipScratch`);
    /// `.gzip` container normally, `.raw` when `trailer_check` is set (see
    /// below — the header/trailer then bypass std's own unchecked parse).
    inner: *Reader,
    /// Decompressed bytes still allowed.
    remaining: u64,
    exceeded: bool = false,
    /// Set when `Options.verify_inbound_trailer` is on. `inner` decodes raw
    /// deflate only, so this file must parse the RFC 1952 header itself
    /// (lazily, on the first read below — the same laziness
    /// `flate.Decompress` already had, so a request that only asks for
    /// `Expect: 100-continue` still never touches the wire) and check the
    /// CRC-32/ISIZE trailer once `inner` reaches end of stream. Null keeps
    /// today's behavior: std reads the trailer but never checks it.
    trailer_check: ?TrailerCheck = null,
    /// The scratch `inner` decodes in, when it was set up by
    /// `DecodeScratch.start`: every read is then refused once the decoder
    /// has used a byte past the end of the body (a truncated stream -- see
    /// `gzip.PaddedSource`), and the bytes of that read are withheld.
    scratch: ?*const GunzipScratch = null,
    /// How the decoded stream ended, latched: a reader may be polled again
    /// after `EndOfStream` (std's `readVec` swallows the first one when it
    /// already copied bytes, and `readSliceShort` then asks once more), and
    /// the end check must not run twice -- the second `checkTrailer` read a
    /// trailer that was already consumed and failed a valid body. A read that
    /// failed is final, for whatever reason: the header and the trailer are
    /// read in pieces, and one that went on behind a time limit or a canceled
    /// read would take the middle of a header for its beginning.
    ended: enum { running, done, failed } = .running,
    reader: Reader,

    /// Running trailer-verification state (see `trailer_check`).
    pub const TrailerCheck = struct {
        /// The raw (still-compressed) source `inner` decodes from: the RFC
        /// 1952 header comes off it before decoding starts, the 8-byte
        /// trailer after decoding ends — both past `inner`'s own view,
        /// which only ever sees the raw deflate stream in between.
        source: *Reader,
        /// Whether `gzip.skipGzipHeader` has already run.
        header_done: bool = false,
        /// CRC-32 / plain byte count (mod 2^32) of the bytes read so far.
        crc: u32 = 0,
        size: u32 = 0,
    };

    pub fn init(inner: *Reader, max_body: u64, buffer: []u8) GunzipBody {
        return .{
            .inner = inner,
            .remaining = max_body,
            .reader = .{
                .vtable = &.{ .stream = streamFn },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const c: *GunzipBody = @alignCast(@fieldParentPtr("reader", r));
        switch (c.ended) {
            .running => {},
            .done => return error.EndOfStream,
            .failed => return error.ReadFailed,
        }
        return c.decode(w, limit) catch |err| {
            if (err == error.ReadFailed) c.ended = .failed;
            return err;
        };
    }

    fn decode(c: *GunzipBody, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        if (c.trailer_check) |*tc| {
            if (!tc.header_done) {
                gzip.skipGzipHeader(tc.source) catch |err| switch (err) {
                    error.ReadFailed => return error.ReadFailed,
                    error.EndOfStream => return error.EndOfStream,
                    // A malformed header is refused exactly like any other
                    // undecodable body (no dedicated status — falls through
                    // to the generic 500 the serving loop already gives a
                    // handler read that failed for an unrecognized reason).
                    error.BadHeader => return error.ReadFailed,
                };
                tc.header_done = true;
                try c.refuseTruncated();
            }
        }
        if (c.remaining == 0) {
            // At the cap: the decompressed body must end exactly here. Probe
            // one byte — a clean end passes, anything more is a zip bomb.
            while (true) {
                const n = c.inner.discard(.limited(1)) catch |err| switch (err) {
                    error.EndOfStream => return c.end(),
                    error.ReadFailed => return error.ReadFailed,
                };
                try c.refuseTruncated();
                if (n != 0) {
                    c.exceeded = true;
                    return error.ReadFailed;
                }
            }
        }
        // Decode into `w`'s free space without committing it: the bytes are
        // handed over only once the read is known to be good (no padding
        // used, see `scratch`). With `trailer_check` the CRC-32/size running
        // totals also see every byte exactly once, in order, the same
        // contract `Member.take` keeps on the encoder side above.
        const dest = limit.min(.limited64(c.remaining)).slice(try w.writableSliceGreedy(1));
        if (dest.len == 0) return 0;
        var fw: Writer = .fixed(dest);
        const n = c.inner.stream(&fw, .limited(dest.len)) catch |err| switch (err) {
            // `inner`'s stream ended exactly here (with `trailer_check`, its
            // raw deflate stream: the trailer must follow on `tc.source`).
            error.EndOfStream => return c.end(),
            // `fw` holds `dest.len` bytes, the limit; a decoder writing past
            // it would be a std bug -- refuse the body, never crash on it.
            error.ReadFailed, error.WriteFailed => return error.ReadFailed,
        };
        try c.refuseTruncated();
        if (c.trailer_check) |*tc| {
            tc.crc = crc32.extend(tc.crc, dest[0..n]);
            tc.size +%= @as(u32, @truncate(n));
        }
        w.advance(n);
        c.remaining -= n;
        return n;
    }

    /// The decoded stream ended: check the trailer when asked to, then that
    /// neither the stream nor its trailer ran past the end of the body.
    fn end(c: *GunzipBody) Reader.StreamError!usize {
        c.ended = .failed;
        if (c.trailer_check) |*tc| {
            gzip.checkTrailer(tc.source, tc.crc, tc.size) catch
                return error.ReadFailed;
        }
        try c.refuseTruncated();
        c.ended = .done;
        return error.EndOfStream;
    }

    fn refuseTruncated(c: *const GunzipBody) error{ReadFailed}!void {
        if (c.scratch) |sc| if (sc.paddingConsumed()) return error.ReadFailed;
    }
};

// ── the response writer ─────────────────────────────────────────────────────

const max_response_headers = 32;

/// Response **trailer** fields a handler may declare and emit
/// (`ResponseWriter.declareTrailers` / `setTrailer`). Small on purpose: a
/// trailer section is for a handful of computed-at-the-end facts (checksum,
/// row count, server timing), not a second header table.
pub const max_response_trailers = 8;

/// Stable storage for the generated `Trailer` header value ("A, B, C").
const trailer_decl_bytes = 256;

/// Backing store for COPIED response header and trailer bytes — see
/// `ResponseWriter.header_buf`. Sized so that a full table of 32 headers plus 8
/// trailers has ~100 bytes each with room to spare for the handful of headers
/// that are legitimately long (a `Content-Security-Policy` runs to a kilobyte,
/// a `Set-Cookie` with attributes to a few hundred bytes).
///
/// **Public because it is a cross-module contract, not an internal buffer
/// size.** `cookies.max_set_cookie_bytes` is bounded by it — that coupling
/// used to be a duplicated literal held together by a comment in each file,
/// which no mutation can test; `cookies` now imports this and asserts the
/// relation at comptime. It also decides, since `proxy.relayFailed`, whether
/// a proxied backend response relays or answers 502.
///
/// Pinned BY VALUE below (`test "header_copy_bytes …"`). The bounds test
/// spends `header_copy_bytes / 4`, which follows this number wherever it
/// goes and therefore cannot see it move: halving this to 2048 was measured
/// to leave the whole http + cookies suite green, 451/451, exit 0.
pub const header_copy_bytes = 4096;

/// Response builder + body writer for one request. Buffers the body up to
/// its buffer's capacity: a handler that finishes within it gets an exact
/// automatic `Content-Length`; larger bodies switch to chunked streaming
/// transparently (Go net/http behavior). Works against any `*Writer` — no
/// socket required.
///
/// Managed headers: `Content-Length` (when set, selects identity framing
/// and the written byte count is enforced), `Connection` (only "close" is
/// honored), `Transfer-Encoding` (ignored — framing is the writer's job);
/// `Date` and `Server` are added automatically unless set. Header and trailer
/// name/value bytes are COPIED into the writer, so a handler may build them in
/// a stack buffer that dies when it returns — see `header_buf` for why that is
/// a correctness requirement rather than a convenience. HEAD/204/304 responses
/// discard body writes and frame correctly.
///
/// Compression (when `InitOptions.compression` is set): eligible bodies
/// are routed through a gzip encoder into the chunked framing —
/// transparent to the handler; a handler-declared `Content-Length` is
/// then dropped from the wire (the written byte count stays enforced),
/// a handler-set `Content-Encoding` disables it (never double-compress),
/// and `Vary: Accept-Encoding` is added to every response unless the
/// handler's own `Vary` already covers it.
///
/// Response trailers (RFC 9112 §7.1.2 / RFC 9113 §8.1): `declareTrailers`
/// before the head goes out, `setTrailer` any time before `end` — see those
/// two functions for the rules and the security policy. Declaring trailers
/// **commits the response to chunked framing**, so `Trailer` and
/// `Content-Length` can never appear on the same response.
///
/// Not movable once `writer` has been handed out — nor once trailers are
/// declared: the emitted `Trailer` header value points into
/// `trailer_decl_buf`, i.e. into the writer itself.
/// `ResponseWriter.on_head`: a function and its context.
pub const HeadHook = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, rw: *ResponseWriter) void,
};

pub const ResponseWriter = struct {
    out: *Writer,
    chunk_buf: []u8,
    date: ?[]const u8,
    server_name: ?[]const u8,
    alt_svc: ?[]const u8 = null,
    head_request: bool,
    http1_0: bool,
    close_connection: bool,
    /// See `InitOptions.serving`. Null once the connection left HTTP
    /// (`upgrade`, `tunnel`).
    serving: ?*const StreamOptions = null,
    /// An `Expect: 100-continue` the handler has not answered by asking for
    /// the body (`Request.reader`): the response closes the connection. See
    /// `serveOne`.
    continue_pending: bool = false,
    /// Compression config; null = this response never compresses.
    compression: ?Compression = null,
    /// Gzip working memory; present whenever `compression` is set.
    gzip_scratch: ?*GzipScratch = null,
    /// The request's Accept-Encoding admits gzip (negotiation input).
    accept_gzip: bool = false,
    /// A coding the caller negotiated in place of gzip (see `Encoder`);
    /// takes effect only while `compression` is set, and wins over
    /// `accept_gzip`.
    encoder: ?Encoder = null,
    /// Where a coding preferred to gzip comes from when `encoder` is null
    /// (see `EncoderProvider`); asked only once a response is eligible.
    /// A pointer, not a copy: this struct lives in every serving frame.
    encoder_provider: ?*const EncoderProvider = null,
    /// The request prefers `encoder_provider`'s coding to gzip.
    provider_preferred: bool = false,
    /// `encoder` came from `encoder_provider` and is owed back
    /// (`releaseEncoder`).
    encoder_acquired: bool = false,
    /// Compression engaged: the `Content-Encoding` token to emit with the
    /// head ("gzip", or `encoder.name`); null = identity.
    content_encoding: ?[]const u8 = null,
    status: u16 = 200,
    /// Interim heads sent by `sendInterim`.
    interims: u8 = 0,
    headers: [max_response_headers]http.Header = undefined,
    headers_len: usize = 0,
    /// Explicit Content-Length set via `setHeader`.
    declared_len: ?u64 = null,
    /// Trailer field names advertised in the `Trailer` header, as slices
    /// into `trailer_decl_buf`. Non-empty ⇒ the response is committed to
    /// chunked framing (a trailer section has nowhere else to live).
    declared_trailers: [max_response_trailers][]const u8 = undefined,
    declared_trailers_len: usize = 0,
    /// Stable backing store for the `Trailer` header value; the header
    /// table entry and every `declared_trailers` slice point into it.
    trailer_decl_buf: [trailer_decl_bytes]u8 = undefined,
    trailer_decl_len: usize = 0,
    /// Trailer fields to emit after the body (`setTrailer`); like `headers`,
    /// the name/value bytes live in `header_buf`.
    trailers: [max_response_trailers]http.Header = undefined,
    trailers_len: usize = 0,
    /// Those of `endWithTrailers`, which are the caller's.
    relayed_trailers: []const http.Header = &.{},
    /// Stable backing store for every header and trailer name/value byte.
    ///
    /// WHY THIS EXISTS. `headers` and `trailers` used to hold the CALLER's
    /// slices. That is only sound if those slices outlive the response, and no
    /// realistic handler can promise it: `writeHead` runs inside `end()`, and
    /// both servers call `end()` AFTER the handler returns (`Server.zig`'s h1
    /// loop and `h2_server.zig`'s `serveJob`). A handler that formats a value
    /// into a stack buffer — the obvious way to write one — therefore had its
    /// bytes read after its frame was gone. It was documented ("slices must
    /// outlive the response") and still wrong in practice: two unrelated
    /// modules, `tracecontext` and `idempotency`, had already been pushed into
    /// `threadlocal var` buffers to satisfy it, which is the shape a contract
    /// takes when it cannot be met honestly.
    ///
    /// It hid because it is undefined behaviour, not a check: Debug and
    /// ReleaseFast happened to still find the original bytes in the dead frame
    /// and passed. Only ReleaseSafe reused the stack soon enough to expose it,
    /// which is why twelve green full-gate runs never saw it.
    ///
    /// A bump allocator, not a heap: nothing is compacted, so the slices of
    /// OTHER headers stay valid. Replacing a header by name reuses its own
    /// copy when the new value fits there or that copy is the last one in the
    /// store (`replaceInPlace`, since 2026-11-17); otherwise it appends and
    /// abandons the old bytes, as `delHeader` does.
    header_buf: [header_copy_bytes]u8 = undefined,
    header_buf_len: usize = 0,
    sent_head: bool = false,
    /// Called once, right after the response head has been written (h1 text
    /// or h2 fields), on the thread that wrote it: when the head is committed
    /// by a flush, by the body outgrowing the buffer, or by `end` after the
    /// handler returned. Go's `WriteHeader` moment, for instrumentation
    /// (`metrics`' time-to-write-header histogram); the hook sees the final
    /// `status`. A middleware that sets it owns the slot while it runs and
    /// restores the previous value (calling it from its own hook) before it
    /// returns: `ctx` must stay valid for as long as the slot holds it.
    on_head: ?HeadHook = null,
    /// When set, `writeHead` hands the response head over as (name, value)
    /// pairs instead of formatting it into HTTP/1.1 text. That is what the h2
    /// server uses: its framer needs fields, and formatting a head into text
    /// for it to parse straight back cost 6,354 instructions per response
    /// (measured 2026-09-20; a third of the h2 path's user-space cost).
    /// Null on the h1 path, which wants the text and is unaffected.
    field_sink: ?FieldSink = null,
    /// See `BodyTap`. Null (the default) costs one branch per drain, and a
    /// response that fits the body buffer never drains before `end`.
    body_tap: ?*const BodyTap = null,

    ended: bool = false,
    /// `end` is through: the message is whole, and takes nothing more.
    complete: bool = false,
    failed: bool = false,
    /// A head with a 1xx status was asked for (`refuseStatus`): this response
    /// stays failed, whatever status the handler sets afterwards.
    refused_status: bool = false,
    /// See `detach` and `staysOpen`.
    detached: bool = false,
    /// See `upgrade`: only the h1 serving loop sets it, and only for a
    /// request that carries no body.
    upgradable: bool = false,
    /// A CONNECT: a 2xx goes out without framing fields. `tunnel` is
    /// possible on h1 when the request carried no body.
    tunnelable: bool = false,
    /// `upgrade` or `tunnel` handed the connection over.
    handed_over: bool = false,
    /// The connection's reader, handed over by `Request.upgraded` after a
    /// 101 or a tunnel; set with `upgradable` / `tunnelable`.
    upgrade_in: ?*Reader = null,
    body: BodySink = .buffering,
    /// Body octets written through the `.until_close` sink (see
    /// `bodyBytesSent`); the chunked sinks count their own.
    until_close_len: u64 = 0,
    interface: Writer,

    const BodySink = union(enum) {
        /// Head unsent; body accumulates in the interface buffer.
        buffering,
        /// Streaming with `Transfer-Encoding: chunked`.
        chunked: h1.ChunkedWriter,
        /// Streaming against an explicit Content-Length; payload = bytes
        /// still owed.
        identity: u64,
        /// HTTP/1.0 fallback: identity body delimited by connection close.
        until_close,
        /// HEAD / 204 / 304: body writes are dropped.
        discard,
        /// Compressed streaming: plain handler bytes → gzip encoder (or the
        /// caller's `Encoder`) → chunked framing (Phase 2.2).
        encoded: EncodedBody,
    };

    const EncodedBody = struct {
        /// Chunked encoder the compressed bytes feed (owns `chunk_buf`).
        chunked: h1.ChunkedWriter,
        /// Where the plain body goes: the gzip member's writer (its state
        /// lives in `gzip_scratch`), or what `Encoder.begin` returned.
        plain: *Writer,
        /// Null: gzip, ended by `gzip_scratch.finish`.
        encoder: ?Encoder,
        /// Plain-body bytes still owed against a declared Content-Length
        /// (enforced exactly like the identity sink, though the length
        /// itself never reaches the wire); null = no declared length.
        plain_remaining: ?u64,
        /// The encoder got octets since it was last flushed. A flush without
        /// any would add an empty block each time.
        unflushed: bool = false,
    };

    /// An observer of the body bytes this writer drains out of its buffer
    /// -- the plain bytes the handler wrote, before any content coding and
    /// framing, in order. Set `ResponseWriter.body_tap` to watch a response
    /// as it streams; what is still buffered when the observer looks
    /// (`bufferedBody`) has not been shown to it yet. This is the
    /// interposition seam for a middleware that records a response it did
    /// not write (`idempotency`'s transparent capture), on h1 and h2 alike:
    /// both serve through this writer. `observe` cannot fail the write; an
    /// observer that runs out of room has to remember that itself. When a
    /// drain fails part-way the writer is `failed`: what the tap was shown
    /// is then not the response (some of it may still be buffered). A
    /// middleware that sets it restores the previous value on return and
    /// forwards to it, so taps nest.
    pub const BodyTap = struct {
        ctx: *anyopaque,
        observe: *const fn (ctx: *anyopaque, bytes: []const u8) void,
    };

    pub const InitOptions = struct {
        /// Response to a HEAD request: correct framing, no body bytes.
        head_request: bool = false,
        /// HTTP/1.0 peer: never emit chunked framing.
        http1_0: bool = false,
        /// Preformatted IMF-fixdate for the auto Date header; null = omit.
        date: ?[]const u8 = null,
        /// Auto Server header; null = omit.
        server_name: ?[]const u8 = null,
        /// `Alt-Svc` for a final response that carries none and is not 421;
        /// null = omit. Must be a valid field value (not checked here) and
        /// outlive the writer.
        alt_svc: ?[]const u8 = null,
        /// Emit `Connection: close` (the connection won't be reused).
        close_connection: bool = false,
        /// The h1 serving loop's options, asked when the head is written
        /// whether a graceful stop began (`Connection: close`). Must outlive the writer. Null everywhere
        /// but in that loop.
        serving: ?*const StreamOptions = null,
        /// An `Expect: 100-continue` awaiting the handler's first body read;
        /// see `ResponseWriter.continue_pending`.
        continue_pending: bool = false,
        /// Negotiated gzip response compression (Phase 2.2); null = off.
        /// Requires `gzip_scratch`, and `chunk_buf` of at least 9 bytes.
        /// While set, every response carries `Vary: Accept-Encoding`.
        compression: ?Compression = null,
        /// Working memory for the gzip encoder (usually per-connection).
        gzip_scratch: ?*GzipScratch = null,
        /// A coding negotiated in place of gzip; see `Encoder`.
        encoder: ?Encoder = null,
        /// A coding the writer negotiates itself; see `EncoderProvider`.
        /// Ignored while `encoder` is set. The serving loops set it only
        /// while compression is on, and release with `releaseEncoder`.
        /// Must outlive the writer.
        encoder_provider: ?*const EncoderProvider = null,
        /// The request's `Accept-Encoding`, for `encoder_provider`.
        accept_encoding: ?[]const u8 = null,
        /// Hand the head over as fields instead of text; see `FieldSink`.
        field_sink: ?FieldSink = null,
        /// The request's Accept-Encoding admits gzip (`gzip.acceptsGzip`)
        /// — evaluated by the serving loop, the negotiation input here.
        /// Without `gzip_scratch` it is ignored (the response is not compressed).
        accept_gzip: bool = false,
        /// `upgrade` may answer 101 on this connection. Set by the h1
        /// serving loop for an HTTP/1.1 request without a body; false
        /// everywhere else (h2, a hand-built writer), so `upgrade` refuses.
        upgradable: bool = false,
        tunnelable: bool = false,
        /// The connection's reader, for `Request.upgraded`. Set with
        /// `upgradable` by the h1 serving loop.
        upgrade_in: ?*Reader = null,
    };

    /// `body_buf` is the buffering/auto-Content-Length threshold;
    /// `chunk_buf` is small scratch for the chunked encoder (non-empty).
    pub fn init(out: *Writer, body_buf: []u8, chunk_buf: []u8, opts: InitOptions) ResponseWriter {
        var rw: ResponseWriter = undefined;
        initAt(&rw, out, body_buf, chunk_buf, opts);
        return rw;
    }

    /// `init`, built in place. The serving loop uses this: `init`'s result
    /// went through a temporary and a 6,192-byte copy onto its frame -- a
    /// second ResponseWriter, 16,400 -> 22,592 B (measured in ReleaseSafe
    /// once the lazy `100 Continue` state was added).
    pub fn initAt(rw: *ResponseWriter, out: *Writer, body_buf: []u8, chunk_buf: []u8, opts: InitOptions) void {
        rw.* = .{
            .out = out,
            .chunk_buf = chunk_buf,
            .date = opts.date,
            .server_name = opts.server_name,
            .alt_svc = opts.alt_svc,
            .head_request = opts.head_request,
            .http1_0 = opts.http1_0,
            .close_connection = opts.close_connection,
            .serving = opts.serving,
            .continue_pending = opts.continue_pending,
            .compression = opts.compression,
            .gzip_scratch = opts.gzip_scratch,
            .accept_gzip = opts.accept_gzip and opts.gzip_scratch != null, // no scratch: never compress
            .encoder = opts.encoder,
            .encoder_provider = if (opts.encoder == null) opts.encoder_provider else null,
            .provider_preferred = opts.encoder == null and opts.compression != null and
                if (opts.encoder_provider) |p| p.prefers(p, opts.accept_encoding) else false,
            .field_sink = opts.field_sink,
            .upgradable = opts.upgradable,
            .tunnelable = opts.tunnelable,
            .upgrade_in = opts.upgrade_in,
            .interface = .{
                .vtable = &.{ .drain = drainFn },
                .buffer = body_buf,
            },
        };
    }

    /// Set the response status (default 200). Ignored once the head is on
    /// the wire (mirrors Go's "superfluous WriteHeader"). A 1xx status is
    /// interim (RFC 9110 §15.2) and never goes out as the head of a response:
    /// the write, flush or `end` that would send it fails with
    /// `error.WriteFailed`, and the server answers 500. `sendInterim` sends one,
    /// `upgrade` 101.
    pub fn setStatus(rw: *ResponseWriter, status: u16) void {
        if (!rw.sent_head) rw.status = status;
    }

    pub const InterimError = Writer.Error || error{
        /// The final head is on the wire: nothing interim may follow it.
        HeadersSent,
        /// Not a 1xx status, or 101, which is `upgrade`'s.
        BadStatus,
        /// What `setHeader` refuses, or a field that frames a message or speaks
        /// of the connection (`Content-Length`, `Transfer-Encoding`, `Trailer`,
        /// `Connection`, `Upgrade` ...).
        InvalidHeader,
        /// More fields than a response may have.
        TooManyHeaders,
        /// `max_interim` went out already.
        TooManyInterim,
    };

    /// How many interim heads one response may have. Clients give up on many (this
    /// module's own after 8). The `100 Continue` that `Request.reader` sends by
    /// itself does not count.
    pub const max_interim = 4;

    /// Send an interim response (RFC 9110 §15.2) ahead of the final one, at once
    /// and with these fields only: 103 with `Link` fields while the handler still
    /// works on the answer (Early Hints, RFC 8297), or 100 to invite the body
    /// before asking for it. Status and headers set on the writer are neither
    /// sent nor changed. On HTTP/1.1, HTTP/2 and HTTP/3, for `HEAD` as well; an
    /// HTTP/1.0 client knows no interim response and gets none.
    ///
    /// Writes to the peer, so over HTTP/1.1 and HTTP/2 it may block as `flush`
    /// does. After `error.WriteFailed` the response is lost.
    pub fn sendInterim(rw: *ResponseWriter, status: u16, headers: []const http.Header) InterimError!void {
        if (rw.sent_head) return error.HeadersSent;
        if (status < 100 or status > 199 or status == 101) return error.BadStatus;
        if (headers.len > max_response_headers) return error.TooManyHeaders;
        for (headers) |hd| {
            if (!validHeaderName(hd.name) or !validHeaderValue(hd.value)) return error.InvalidHeader;
            if (managedHeader(hd.name) or http.mux.isConnectionSpecific(hd.name)) return error.InvalidHeader;
        }
        if (rw.http1_0) return;
        if (rw.interims == max_interim) return error.TooManyInterim;
        rw.interims += 1;
        // The client has its answer: the body comes, and is read or drained.
        if (status == 100) rw.continue_pending = false;
        errdefer rw.failed = true;
        if (rw.field_sink) |sink| return sink.interim(sink.ctx, status, headers);
        try rw.out.print("HTTP/1.1 {d} {s}\r\n", .{ status, reasonPhrase(status) });
        for (headers) |hd| try rw.out.print("{s}: {s}\r\n", .{ hd.name, trimValue(hd.value) });
        try rw.out.writeAll("\r\n");
        try rw.out.flush();
    }

    pub const SetHeaderError = error{ HeadersSent, TooManyHeaders, InvalidHeader, HeaderBytesExhausted };

    /// Set a header, replacing an existing one of the same name
    /// (case-insensitive). See the managed-header rules in the type doc.
    ///
    /// Response-splitting guard (RFC 9110 §5.1 / §5.5): the mechanism is
    /// **reject at set time** (fail fast) — the single mutation path for the
    /// header table, so a rejected header can never reach `writeHead` and
    /// thus never the wire; no separate write-time scrub is needed. The
    /// `name` must be a non-empty RFC 9110 token (tchar only); the `value`
    /// must hold RFC 9110 §5.5 field-value bytes only — no CR, LF, NUL or other
    /// control byte (CR/LF/NUL would inject a header or split the response when
    /// a handler reflects user input into a Location/Set-Cookie/filename header;
    /// any control byte is invalid on h2). Both fail with `InvalidHeader`.
    ///
    /// SP and HTAB around the value are not part of it (RFC 9110 §5.5) and are
    /// taken off, here and in every other call that takes a value: HTTP/1.1
    /// would send them for the peer to drop, over HTTP/2 and HTTP/3 a value
    /// must not have them.
    pub inline fn setHeader(rw: *ResponseWriter, name: []const u8, value: []const u8) SetHeaderError!void {
        // Small on purpose: a caller with literals keeps the call the compiler can fold.
        if (value.len != 0 and (value[0] <= ' ' or value[value.len - 1] <= ' ')) return rw.setPadded(name, value);
        return rw.setTrimmed(name, value);
    }

    noinline fn setPadded(rw: *ResponseWriter, name: []const u8, value: []const u8) SetHeaderError!void {
        @branchHint(.cold);
        return rw.setTrimmed(name, trimValue(value));
    }

    fn setTrimmed(rw: *ResponseWriter, name: []const u8, value: []const u8) SetHeaderError!void {
        if (rw.sent_head) return error.HeadersSent;
        if (!validHeaderName(name) or !validHeaderValue(value)) return error.InvalidHeader;
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            // Content-Length and a trailer section are mutually exclusive:
            // trailers exist only in chunked framing (RFC 9112 §7.1.2), so
            // a response that already advertised `Trailer` cannot take one.
            // Rejecting here closes the other half of the ordering — the
            // Content-Length-first order is caught by `declareTrailer`.
            if (rw.declared_trailers_len != 0) return error.InvalidHeader;
            rw.declared_len = std.fmt.parseInt(u64, value, 10) catch return error.InvalidHeader;
            return;
        }
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) return; // managed
        if (std.ascii.eqlIgnoreCase(name, "trailer")) {
            // One mutation path for the advert: a hand-written `Trailer`
            // header is parsed as the RFC 9110 §6.6.2 field-name list and
            // pushed through `declareTrailer`, so the advertised set and
            // the set `setTrailer` will accept can never disagree — and a
            // forbidden name cannot be smuggled in by writing the header
            // directly instead of calling `declareTrailers`. The precise
            // reasons (`ForbiddenTrailer`, `TrailersUnsupported`, …) are
            // flattened into this function's narrower error set; call
            // `declareTrailers` to see them.
            //
            // All-or-nothing: `Trailer: X-Ok, Content-Length` must declare
            // NOTHING, not quietly keep `X-Ok`. A partially applied advert
            // would put field names on the wire the handler never asked
            // for, and would widen the `setTrailer` allow-list as a side
            // effect of a call that reported failure.
            const saved_names = rw.declared_trailers_len;
            const saved_bytes = rw.trailer_decl_len;
            const saved_headers = rw.headers_len;
            var it = std.mem.splitScalar(u8, value, ',');
            while (it.next()) |raw| {
                const tok = std.mem.trim(u8, raw, " \t");
                if (tok.len == 0) continue;
                rw.declareTrailer(tok) catch |err| {
                    rw.declared_trailers_len = saved_names;
                    rw.trailer_decl_len = saved_bytes;
                    if (saved_names == 0) {
                        // The advert entry was appended by the first
                        // `declareTrailer` above and nothing else has
                        // touched the table since — drop it again.
                        rw.headers_len = saved_headers;
                    } else {
                        rw.putHeader("Trailer", rw.trailer_decl_buf[0..saved_bytes]) catch {};
                    }
                    return switch (err) {
                        error.HeadersSent => error.HeadersSent,
                        error.TooManyTrailers => error.TooManyHeaders,
                        else => error.InvalidHeader,
                    };
                };
            }
            return;
        }
        if (std.ascii.eqlIgnoreCase(name, "connection")) {
            if (h1.tokenListContains(value, "close")) rw.close_connection = true;
            return;
        }
        return rw.putHeader(name, value);
    }

    /// `setHeader` for a comptime-known name/value pair, with the ceremony
    /// paid at compile time instead of per request: validation and the
    /// managed-name checks become `@compileError`s, and the pair is stored as
    /// the rodata slices themselves — static strings outlive every response,
    /// so nothing is copied into `header_buf` and none of its budget is
    /// spent. Replace-by-name semantics are identical to `setHeader`; what a
    /// static call cannot do is set a managed header (`Content-Length`,
    /// `Transfer-Encoding`, `Trailer`, `Connection`), whose side effects are
    /// the point of setting them — those keep going through `setHeader`.
    pub fn setHeaderStatic(rw: *ResponseWriter, comptime name: []const u8, comptime value: []const u8) error{ HeadersSent, TooManyHeaders }!void {
        comptime {
            if (!validHeaderName(name))
                @compileError("setHeaderStatic: header name is not an RFC 9110 token: \"" ++ name ++ "\"");
            if (!validHeaderValue(value))
                @compileError("setHeaderStatic: header value contains a CR/LF/NUL/control byte: \"" ++ name ++ "\"");
            for ([_][]const u8{ "content-length", "transfer-encoding", "trailer", "connection" }) |managed| {
                if (std.ascii.eqlIgnoreCase(name, managed))
                    @compileError("setHeaderStatic: \"" ++ name ++ "\" is a managed header — use setHeader");
            }
        }
        return rw.storeHeader(name, comptime trimValue(value));
    }

    /// A header value checked once (no CR, LF, NUL or control byte,
    /// as `setHeader` checks), to be lent to many responses through `setHeaderBorrowed`.
    pub const HeaderValue = struct {
        bytes: []const u8,

        pub fn init(value: []const u8) error{InvalidHeader}!HeaderValue {
            if (!validHeaderValue(value)) return error.InvalidHeader;
            return .{ .bytes = trimValue(value) };
        }
    };

    /// `setHeaderStatic` for a value known only at run time -- a
    /// middleware's configured challenge, say: the value was validated once
    /// (`HeaderValue.init`), the caller keeps its bytes alive and unchanged
    /// until the response is finished, and it is stored as the caller's
    /// slice -- not checked again, not copied into `header_buf`. The name is
    /// comptime, checked as `setHeaderStatic` checks it.
    pub fn setHeaderBorrowed(rw: *ResponseWriter, comptime name: []const u8, value: HeaderValue) error{ HeadersSent, TooManyHeaders }!void {
        comptime {
            if (!validHeaderName(name))
                @compileError("setHeaderBorrowed: header name is not an RFC 9110 token: \"" ++ name ++ "\"");
            for ([_][]const u8{ "content-length", "transfer-encoding", "trailer", "connection" }) |managed| {
                if (std.ascii.eqlIgnoreCase(name, managed))
                    @compileError("setHeaderBorrowed: \"" ++ name ++ "\" is a managed header — use setHeader");
            }
        }
        return rw.storeHeader(name, value.bytes);
    }

    /// The table insert of `setHeaderStatic`/`setHeaderBorrowed`: replace by
    /// name, else append; the slices are stored as given.
    fn storeHeader(rw: *ResponseWriter, name: []const u8, value: []const u8) error{ HeadersSent, TooManyHeaders }!void {
        if (rw.sent_head) return error.HeadersSent;
        for (rw.headers[0..rw.headers_len]) |*hd| {
            if (std.ascii.eqlIgnoreCase(hd.name, name)) {
                hd.* = .{ .name = name, .value = value };
                return;
            }
        }
        if (rw.headers_len == max_response_headers) return error.TooManyHeaders;
        rw.headers[rw.headers_len] = .{ .name = name, .value = value };
        rw.headers_len += 1;
    }

    /// Raw header-table insert (replace by name, else append) — the single
    /// place the table grows, bypassing the managed-header interception in
    /// `setHeader` (which is how `declareTrailer` maintains its `Trailer`
    /// entry without recursing).
    fn putHeader(rw: *ResponseWriter, name: []const u8, value: []const u8) PutHeaderError!void {
        // Copy BEFORE touching the table: a `HeaderBytesExhausted` must leave
        // the response exactly as it was, not with a half-replaced entry whose
        // name is new and whose value is stale.
        const replacing = for (rw.headers[0..rw.headers_len]) |*hd| {
            if (std.ascii.eqlIgnoreCase(hd.name, name)) break hd;
        } else null;
        if (replacing == null and rw.headers_len == max_response_headers) return error.TooManyHeaders;

        // Rewind the copy store if the pair does not fit as a WHOLE. `dupe`
        // is a bump allocator, so without this the name of a rejected header
        // stays spent forever: a handler that retries with a shorter value
        // has strictly less room than before it asked, and since
        // `proxy.relayFailed` the same budget decides relay-versus-502.
        if (replacing) |hd| if (rw.replaceInPlace(hd, name, value)) return;
        const mark = rw.header_buf_len;
        errdefer rw.header_buf_len = mark;
        const n = try rw.dupe(name);
        const v = try rw.dupe(value);
        if (replacing) |hd| {
            hd.* = .{ .name = n, .value = v };
            return;
        }
        rw.headers[rw.headers_len] = .{ .name = n, .value = v };
        rw.headers_len += 1;
    }

    const PutHeaderError = error{ TooManyHeaders, HeaderBytesExhausted };

    /// Replace `hd` (a table entry whose name matches `name` case-insensitively)
    /// by rewriting the bytes its earlier copy occupies instead of appending a
    /// second copy, so a header set again (a per-response CSP nonce over the
    /// policy a middleware set, a handler overriding a default) does not spend
    /// the budget twice. Taken when the old value was copied into `header_buf`,
    /// no other header or trailer entry shares its bytes, and the new value
    /// fits: it is no longer than the old one, or the old one is the last copy
    /// in the store (then the store end moves with it, both ways). The name
    /// keeps its slot when its bytes are equal; a different spelling (same
    /// length) is rewritten in place under the same exclusivity rule.
    /// Otherwise false, and the caller appends as before -- the wire bytes are
    /// the same either way. `@memmove`: the new value may be a slice of the
    /// old one (a handler trimming what `getHeader` returned).
    fn replaceInPlace(rw: *ResponseWriter, hd: *http.Header, name: []const u8, value: []const u8) bool {
        const at = rw.copiedAt(hd.value) orelse return false;
        if (rw.shared(hd, at, hd.value.len)) return false;
        const tail = at + hd.value.len == rw.header_buf_len;
        if (value.len > hd.value.len and !(tail and value.len <= rw.header_buf.len - at)) return false;
        var n = hd.name;
        if (!std.mem.eql(u8, n, name)) {
            const name_at = rw.copiedAt(n) orelse return false;
            if (rw.shared(hd, name_at, n.len)) return false;
            @memcpy(rw.header_buf[name_at..][0..name.len], name);
            n = rw.header_buf[name_at..][0..name.len];
        }
        @memmove(rw.header_buf[at..][0..value.len], value);
        if (tail) rw.header_buf_len = at + value.len;
        hd.* = .{ .name = n, .value = rw.header_buf[at..][0..value.len] };
        return true;
    }

    /// Offset of `s` in the used part of `header_buf`, or null when `s` was
    /// not copied there (a static, borrowed or `trailer_decl_buf` slice).
    fn copiedAt(rw: *const ResponseWriter, s: []const u8) ?usize {
        const base = @intFromPtr(&rw.header_buf);
        const p = @intFromPtr(s.ptr);
        if (p < base or p - base > rw.header_buf_len or s.len > rw.header_buf_len - (p - base)) return null;
        return p - base;
    }

    /// Whether any header entry other than `self` has a name or value
    /// overlapping `header_buf[at..][0..len]` (a `setHeaderBorrowed` value
    /// lent from another header's copy, say). Trailers need no scan: every
    /// trailer byte is a copy of its own (`setTrailer`), and only the header
    /// table can borrow.
    fn shared(rw: *const ResponseWriter, self: *const http.Header, at: usize, len: usize) bool {
        const lo = @intFromPtr(&rw.header_buf) + at;
        const hi = lo + len;
        for (rw.headers[0..rw.headers_len]) |*e| {
            if (e == self) continue;
            for ([_][]const u8{ e.name, e.value }) |s| {
                const p = @intFromPtr(s.ptr);
                if (p < hi and lo < p + s.len) return true;
            }
        }
        return false;
    }

    /// Copy `bytes` into `header_buf` and return a slice of the copy, stable
    /// for the life of the response. The one place header/trailer bytes enter
    /// the writer.
    fn dupe(rw: *ResponseWriter, bytes: []const u8) error{HeaderBytesExhausted}!([]const u8) {
        if (bytes.len > rw.header_buf.len - rw.header_buf_len) return error.HeaderBytesExhausted;
        const at = rw.header_buf_len;
        @memcpy(rw.header_buf[at..][0..bytes.len], bytes);
        rw.header_buf_len += bytes.len;
        return rw.header_buf[at..][0..bytes.len];
    }

    /// Append a `Set-Cookie` response header (RFC 6265) — the one response
    /// header that is legitimately repeatable, which `setHeader`'s
    /// replace-by-name semantics cannot express (only the last would
    /// survive). Each call adds another line; `writeHead` emits every one on
    /// its own `Set-Cookie:` line, in call order. The value gets the same
    /// response-splitting validation `setHeader` applies (no CR/LF/NUL/control byte —
    /// `error.InvalidHeader` otherwise); the name is fixed, so it is always a
    /// valid token. Counts against the same `max_response_headers` budget
    /// (`error.TooManyHeaders`) and is likewise rejected once the head is on
    /// the wire (`error.HeadersSent`).
    pub fn addSetCookie(rw: *ResponseWriter, value: []const u8) SetHeaderError!void {
        if (rw.sent_head) return error.HeadersSent;
        if (!validHeaderValue(value)) return error.InvalidHeader;
        if (rw.headers_len == max_response_headers) return error.TooManyHeaders;
        // Appended straight to the header table (no replace scan), so
        // multiple Set-Cookie entries coexist and each is serialized by
        // `writeHead` like any other header.
        // The name is a literal and needs no copy; the value is the caller's
        // and gets the same stable storage every other header value gets.
        rw.headers[rw.headers_len] = .{ .name = "Set-Cookie", .value = try rw.dupe(trimValue(value)) };
        rw.headers_len += 1;
    }

    /// Add another line for `name` without replacing the ones set before —
    /// Go's `Header.Add` (`Vary`, `Link`, `Cache-Control` …; `Set-Cookie` has
    /// `addSetCookie`). Same validation and storage as `setHeader`; a managed
    /// name (`Content-Length`, `Transfer-Encoding`, `Trailer`, `Connection`)
    /// cannot repeat, so it is handed to `setHeader`.
    pub fn addHeader(rw: *ResponseWriter, name: []const u8, value: []const u8) SetHeaderError!void {
        if (rw.sent_head) return error.HeadersSent;
        if (!validHeaderName(name) or !validHeaderValue(value)) return error.InvalidHeader;
        if (managedHeader(name)) return rw.setHeader(name, value);
        if (rw.headers_len == max_response_headers) return error.TooManyHeaders;
        const mark = rw.header_buf_len;
        errdefer rw.header_buf_len = mark;
        const n = try rw.dupe(name);
        const v = try rw.dupe(trimValue(value));
        rw.headers[rw.headers_len] = .{ .name = n, .value = v };
        rw.headers_len += 1;
    }

    /// The first value set for `name` (case-insensitive) so far, or null —
    /// Go's `Header().Get` on a response. Managed headers the writer keeps
    /// out of the table (`Content-Length`, `Transfer-Encoding`, `Connection`)
    /// read as null; `Date`/`Server` added at write time likewise. The slice
    /// is valid until `name` is set or removed again (a replacement may
    /// rewrite these bytes in place) or the response ends; passing it back
    /// to `setHeader` itself is fine.
    pub fn getHeader(rw: *const ResponseWriter, name: []const u8) ?[]const u8 {
        for (rw.headers[0..rw.headers_len]) |hd| if (std.ascii.eqlIgnoreCase(hd.name, name)) return hd.value;
        return null;
    }

    /// Remove every line set for `name` — Go's `Header.Del`. `Content-Length`
    /// forgets the declared length; `Trailer` withdraws the advert and every
    /// declared trailer with it. `Connection` and `Transfer-Encoding` are the
    /// server's to decide and are left alone. The header storage the removed
    /// lines used is not reclaimed.
    pub fn delHeader(rw: *ResponseWriter, name: []const u8) error{HeadersSent}!void {
        if (rw.sent_head) return error.HeadersSent;
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            rw.declared_len = null;
            return;
        }
        if (std.ascii.eqlIgnoreCase(name, "connection") or std.ascii.eqlIgnoreCase(name, "transfer-encoding")) return;
        if (std.ascii.eqlIgnoreCase(name, "trailer")) {
            rw.declared_trailers_len = 0;
            rw.trailer_decl_len = 0;
            // The values already set go with their declarations: before
            // 2026-11-07 they stayed in `trailers` and were still sent after
            // the terminating chunk, with no `Trailer` advert (wave 3, F1).
            rw.trailers_len = 0;
        }
        var w: usize = 0;
        for (rw.headers[0..rw.headers_len]) |hd| {
            if (std.ascii.eqlIgnoreCase(hd.name, name)) continue;
            rw.headers[w] = hd;
            w += 1;
        }
        rw.headers_len = w;
    }

    fn managedHeader(name: []const u8) bool {
        for ([_][]const u8{ "content-length", "transfer-encoding", "trailer", "connection" }) |m|
            if (std.ascii.eqlIgnoreCase(name, m)) return true;
        return false;
    }

    pub const RedirectError = SetHeaderError || Writer.Error || helpers.LocationError || error{
        /// `status` is not a 3xx code.
        BadStatus,
    };

    /// Answer `req` with a redirect to `location` — Go's `http.Redirect`,
    /// held to its answers by the Go oracle. A path-only location is resolved
    /// against `req.path` and cleaned (`c` from `/a/b` → `/a/c`, `../d`,
    /// `?q=1`, a trailing slash kept); a location with a scheme or a host is
    /// sent as given. Non-ASCII is percent-encoded in the header. Unless a
    /// `Content-Type` was set, a GET gets a short HTML body linking to the
    /// target (and GET/HEAD the `text/html` type), as Go writes it.
    ///
    /// Stricter than Go in one place: a location resolving to `/\…`, which
    /// browsers follow to another host, is `error.InvalidLocation`.
    /// `req.path` is the raw (still percent-encoded) path, where Go joins to
    /// the decoded one; the two differ only for an encoded `/` in the path.
    pub fn redirect(rw: *ResponseWriter, req: *const Request, location: []const u8, status: u16) RedirectError!void {
        if (status < 300 or status > 399) return error.BadStatus;
        if (rw.sent_head) return error.HeadersSent;
        var buf: [helpers.redirect_buf_len]u8 = undefined;
        const loc = try helpers.redirectLocation(req.path, location, &buf);
        try rw.setHeader("Location", loc.header);
        const had_ct = rw.getHeader("content-type") != null;
        if (!had_ct and (req.method == .get or req.method == .head))
            try rw.setHeaderStatic("Content-Type", "text/html; charset=utf-8");
        rw.setStatus(status);
        if (!had_ct and req.method == .get) {
            try rw.interface.writeAll("<a href=\"");
            try helpers.writeHtmlEscaped(&rw.interface, loc.href);
            try rw.interface.print("\">{s}</a>.\n\n", .{reasonPhrase(status)});
        }
    }

    /// Answer with `status` and the plain-text `message` — Go's `http.Error`:
    /// a declared `Content-Length` is dropped, `Content-Type: text/plain;
    /// charset=utf-8` and `X-Content-Type-Options: nosniff` are set, the
    /// message is written with a newline after it. Other headers the handler
    /// set stay, as in Go. For JSON errors use `http.problem`.
    pub fn writeError(rw: *ResponseWriter, status: u16, message: []const u8) (SetHeaderError || Writer.Error)!void {
        if (rw.sent_head) return error.HeadersSent;
        rw.declared_len = null;
        try rw.setHeaderStatic("Content-Type", "text/plain; charset=utf-8");
        try rw.setHeaderStatic("X-Content-Type-Options", "nosniff");
        rw.setStatus(status);
        try rw.interface.writeAll(message);
        try rw.interface.writeByte('\n');
    }

    /// `writeError(404, "404 page not found")` — Go's `http.NotFound`.
    pub fn notFound(rw: *ResponseWriter) (SetHeaderError || Writer.Error)!void {
        return rw.writeError(404, "404 page not found");
    }

    pub const TrailerError = error{
        /// The head is already on the wire, so the `Trailer` advert can no
        /// longer be added (`declareTrailers` only).
        HeadersSent,
        /// Not a valid field name (RFC 9110 token), or the value carries
        /// a CR/LF/NUL/control byte.
        InvalidHeader,
        /// The field is never legal in a trailer section — see
        /// `forbiddenTrailerName` for the list and the reasoning.
        ForbiddenTrailer,
        /// `setTrailer` for a name that no `Trailer` header advertised
        /// (`endWithTrailers` takes it).
        TrailerNotDeclared,
        /// The response's copied-header storage is full — see
        /// `ResponseWriter.header_buf`. Distinct from `TooManyTrailers`,
        /// which is about the field COUNT: this is about total bytes.
        HeaderBytesExhausted,
        /// This response cannot carry a trailer section at all — see
        /// `trailersSupported`.
        TrailersUnsupported,
        /// More than `max_response_trailers` fields, or the advertised
        /// names outgrew `trailer_decl_bytes`.
        TooManyTrailers,
    };

    /// Whether a trailer section is possible on this response at all.
    /// False when the peer is HTTP/1.0 (no chunked transfer coding exists
    /// there, so there is no place to put trailers — and an HTTP/1.0
    /// response has no h2 equivalent either), when the response carries no
    /// body (HEAD / 1xx / 204 / 304 — no body means no trailer section),
    /// or when the handler declared a `Content-Length` (identity framing
    /// ends at the last body byte).
    ///
    /// Handlers that must serve HTTP/1.0 clients too should branch on this
    /// instead of eating `error.TrailersUnsupported`.
    pub fn trailersSupported(rw: *const ResponseWriter) bool {
        return !rw.http1_0 and !rw.noBody() and !rw.connectSuccess() and rw.declared_len == null;
    }

    /// Advertise the trailer fields this response will end with (the
    /// `Trailer` header, RFC 9110 §6.6.2) — repeatable and idempotent;
    /// each accepted name is appended to the emitted header value.
    ///
    /// Two things happen here, and both matter:
    ///
    ///  1. **It is the allow-list.** `setTrailer` refuses any name that was
    ///     not declared first (`error.TrailerNotDeclared`). See the policy
    ///     note on `setTrailer`.
    ///  2. **It commits the response to chunked framing.** Once anything is
    ///     declared, `setHeader("Content-Length", …)` is refused and `end`
    ///     emits a chunked body even for a payload that fit the buffer,
    ///     because a `Content-Length` response has nowhere to put a trailer
    ///     section. So `Trailer` and `Content-Length` can never both reach
    ///     the wire.
    ///
    /// Must be called before the head goes out (the advert rides in the
    /// head): before the first `flush`, and before the body outgrows the
    /// response buffer.
    ///
    /// The names are **copied** into the writer (unlike `setHeader`
    /// values), so a computed name does not need caller-stable memory.
    pub fn declareTrailers(rw: *ResponseWriter, names: []const []const u8) TrailerError!void {
        for (names) |n| try rw.declareTrailer(n);
    }

    /// `declareTrailers` for a single name.
    pub fn declareTrailer(rw: *ResponseWriter, name: []const u8) TrailerError!void {
        if (rw.sent_head) return error.HeadersSent;
        // Deny-list before the token check: a `:status` pseudo-header must
        // report as forbidden, not merely as a malformed name, so the
        // predicate keeps its meaning independent of the name validator.
        if (forbiddenTrailerName(name)) return error.ForbiddenTrailer;
        if (!validHeaderName(name)) return error.InvalidHeader;
        if (!rw.trailersSupported()) return error.TrailersUnsupported;
        if (rw.declaredTrailer(name)) return; // idempotent
        if (rw.declared_trailers_len == max_response_trailers) return error.TooManyTrailers;
        const sep: usize = if (rw.trailer_decl_len == 0) 0 else 2;
        if (rw.trailer_decl_len + sep + name.len > rw.trailer_decl_buf.len)
            return error.TooManyTrailers;
        // From here on the writer is mutated before the advert is
        // re-registered, and that re-registration (`putHeader` below) can
        // still fail on the copy-store budget. Rewind both counters on that
        // path — `setHeader`'s `Trailer` branch already does exactly this
        // (`:1730-1739`) and the two must not disagree about what a refused
        // declaration costs.
        //
        // The cost of not rewinding is not counter hygiene. `declared_trailers`
        // IS `setTrailer`'s allow-list, so a refused name stays emittable; the
        // caller's retry short-circuits as "already declared" (`:1903`) and
        // never re-advertises it; and the field then reaches the wire with no
        // `Trailer` header naming it (RFC 9110 §6.6.2) — after a call that
        // reported failure. `trailer_decl_len` is the second half: the refused
        // name stays in the generated advert text, so it reappears in, and
        // inflates the budget cost of, every later declaration.
        //
        // The header table needs no rewind: `putHeader` appends or replaces
        // only after both copies succeed, so a failure leaves either no
        // `Trailer` entry (first declaration) or the previous one (later
        // declaration) — in both cases the entry these counters now describe.
        const decl_mark = rw.trailer_decl_len;
        const names_mark = rw.declared_trailers_len;
        errdefer {
            rw.trailer_decl_len = decl_mark;
            rw.declared_trailers_len = names_mark;
        }
        if (sep != 0) {
            @memcpy(rw.trailer_decl_buf[rw.trailer_decl_len..][0..2], ", ");
            rw.trailer_decl_len += sep;
        }
        const at = rw.trailer_decl_len;
        @memcpy(rw.trailer_decl_buf[at..][0..name.len], name);
        rw.trailer_decl_len += name.len;
        rw.declared_trailers[rw.declared_trailers_len] = rw.trailer_decl_buf[at..][0..name.len];
        rw.declared_trailers_len += 1;
        // Re-register the advert every time: the value slice just grew, so
        // the header table's entry has to be replaced, not appended to.
        // Report what actually happened: `TrailerError` carries a distinct
        // `HeaderBytesExhausted` precisely so a byte-budget failure can be
        // told apart from a count-limit one, and flattening both into
        // `TooManyTrailers` tells a caller it declared too many trailers when
        // it declared too many BYTES. `setTrailer` already keeps them apart.
        rw.putHeader("Trailer", rw.trailer_decl_buf[0..rw.trailer_decl_len]) catch |err| switch (err) {
            error.TooManyHeaders => return error.TooManyTrailers,
            error.HeaderBytesExhausted => return error.HeaderBytesExhausted,
        };
    }

    /// Whether `name` was advertised in the `Trailer` header.
    pub fn declaredTrailer(rw: *const ResponseWriter, name: []const u8) bool {
        for (rw.declared_trailers[0..rw.declared_trailers_len]) |d|
            if (std.ascii.eqlIgnoreCase(d, name)) return true;
        return false;
    }

    /// Set a trailer field, replacing an existing one of the same name.
    /// Legal **after** the head and body have gone out — that is the whole
    /// point of a trailer: a value only known once the body is finished
    /// (payload checksum, row count, generation time). Emitted by `end`
    /// after the terminating chunk (h1) or as a final HEADERS frame (h2).
    ///
    /// Name and value bytes are COPIED into the writer, exactly like
    /// `setHeader` — the caller's slices only have to outlive this call.
    /// (They were borrowed until 2026-08-12, which made this the *most*
    /// exposed of the three setters: a trailer is read after the whole body,
    /// so the frame it was formatted in is longest dead by then.)
    ///
    /// ## Which fields are allowed, and why both gates exist
    ///
    /// A trailer is the single most inconsistently-handled part of an HTTP
    /// message: some intermediaries merge trailers into the header set,
    /// some forward them, some drop them, and caches disagree about what a
    /// trailer may modify. That makes a handler-controlled trailer a
    /// request-smuggling and cache-poisoning primitive unless it is
    /// constrained, so this implementation applies **both** available
    /// constraints rather than choosing between them:
    ///
    ///  * **Deny-list** (`forbiddenTrailerName`) — the RFC 9110 §6.5.1 set
    ///    of fields that must never appear in a trailer section: message
    ///    framing, routing, request modifiers, authentication, response
    ///    control data, payload-processing fields, plus h2/h3
    ///    pseudo-headers. Checked FIRST and unconditionally, so it holds
    ///    even for a name that somehow got advertised.
    ///  * **Allow-list** — the field must appear in the response's
    ///    `Trailer` header (`declareTrailers`). Recipients are only
    ///    entitled to act on trailers they were told to expect, and
    ///    forcing the advert means the sender decided the field set up
    ///    front, in the head, rather than at the end of a body whose
    ///    content may be attacker-influenced.
    ///
    /// Neither is sufficient alone. A deny-list alone cannot be exhaustive
    /// — it does not know about fields defined after this code was written,
    /// nor about the application's own routing/auth headers — and it leaves
    /// recipients with no advert. An allow-list alone puts the whole policy
    /// in handler code, so one `declareTrailers(&.{userSuppliedName})` or
    /// one careless `Content-Length` re-export reopens the vector. The
    /// intersection is what is safe to put on the wire.
    pub fn setTrailer(rw: *ResponseWriter, name: []const u8, value: []const u8) TrailerError!void {
        // Deny-list first: a forbidden field must report as forbidden even
        // if it somehow reached the advert, so this check never depends on
        // the declaration bookkeeping being correct — nor on the name
        // validator (`:status` is caught here, not as a bad token).
        if (forbiddenTrailerName(name)) return error.ForbiddenTrailer;
        if (!validHeaderName(name) or !validHeaderValue(value)) return error.InvalidHeader;
        if (!rw.declaredTrailer(name)) return error.TrailerNotDeclared;
        if (!rw.trailersSupported()) return error.TrailersUnsupported;
        const replacing = for (rw.trailers[0..rw.trailers_len]) |*t| {
            if (std.ascii.eqlIgnoreCase(t.name, name)) break t;
        } else null;
        if (replacing == null and rw.trailers_len == max_response_trailers) return error.TooManyTrailers;

        // Trailers are read even later than headers — after the body — so the
        // caller's slices are even less likely to be alive. Same storage, and
        // the same all-or-nothing rewind as `putHeader`.
        const mark = rw.header_buf_len;
        errdefer rw.header_buf_len = mark;
        const n = try rw.dupe(name);
        const v = try rw.dupe(trimValue(value));
        if (replacing) |t| {
            t.* = .{ .name = n, .value = v };
            return;
        }
        rw.trailers[rw.trailers_len] = .{ .name = n, .value = v };
        rw.trailers_len += 1;
    }

    /// `end` with the trailer fields somebody else sent, for a relay: behind
    /// those of `setTrailer`, in this order, a name as often as it comes. They
    /// need not be announced (gRPC servers do not, and Go relays them with
    /// `http.TrailerPrefix`), and neither the count nor the space of `setTrailer`
    /// limits them, as they are written before this returns and not copied. What
    /// a handler decides itself is better declared.
    ///
    /// A field that no trailer section may have (`forbiddenTrailerName`) is left
    /// out. On `error.InvalidHeader`, for any of the others, nothing was written
    /// and the response is not over. `error.TrailersUnsupported`: as for
    /// `setTrailer`, or it is over already. Over HTTP/1.1 a response still in the
    /// buffer goes out chunked because of the fields.
    pub fn endWithTrailers(rw: *ResponseWriter, fields: []const http.Header) (TrailerError || Writer.Error)!void {
        if (rw.ended or !rw.trailersSupported()) return error.TrailersUnsupported;
        for (fields) |f| if (!forbiddenTrailerName(f.name) and !(validHeaderName(f.name) and validHeaderValue(f.value)))
            return error.InvalidHeader;
        rw.relayed_trailers = fields;
        defer rw.relayed_trailers = &.{};
        return rw.end();
    }

    /// The response-body writer. First use beyond the buffer capacity (or a
    /// flush) puts the head on the wire and locks status + headers.
    pub fn writer(rw: *ResponseWriter) *Writer {
        return &rw.interface;
    }

    /// Convenience full-body write (same as `writer().writeAll`).
    pub fn writeAll(rw: *ResponseWriter, bytes: []const u8) Writer.Error!void {
        return rw.interface.writeAll(bytes);
    }

    /// Push everything written so far all the way to the socket — the head (on
    /// the first call) plus the buffered body, through the chunked framing and
    /// the connection writer. This is what makes **streaming responses**
    /// (Server-Sent Events, long-poll, progressive output) actually reach the
    /// client incrementally instead of at `end()`: write an event, `flush()`,
    /// repeat. The first flush commits the framing as chunked (no
    /// Content-Length was declared) and writes the head, so set the status and
    /// headers before it. A flush with nothing buffered is a no-op (the head
    /// is not forced out until there is a byte to send). Each one is a write to
    /// the socket, and the end of the response is one more, so the last piece
    /// needs none: it leaves with the end. A compressed response is flushed
    /// through its encoder, which costs a few octets and some of the ratio each
    /// time (gzip: an empty block). Does nothing useful on
    /// HTTP/1.0 peers, which get an until-close identity body.
    pub fn flush(rw: *ResponseWriter) Writer.Error!void {
        try rw.interface.flush(); // interface buffer → sink (begins streaming)
        switch (rw.body) {
            .chunked => |*cw| try cw.writer.flush(), // chunk buffer → rw.out
            .encoded => |*g| {
                if (g.unflushed) {
                    g.unflushed = false;
                    g.plain.flush() catch |err| {
                        rw.failed = true; // as in `drainFn`
                        return err;
                    };
                }
                try g.chunked.writer.flush();
            },
            else => {},
        }
        try rw.out.flush(); // connection writer → socket
    }

    /// Body bytes written and still held in the writer's buffer: the whole
    /// body so far while the head is unsent, the not-yet-drained tail once
    /// it streams. Borrowed; valid until the next write, `flush` or `end`.
    pub fn bufferedBody(rw: *const ResponseWriter) []const u8 {
        return rw.interface.buffer[0..rw.interface.end];
    }

    /// True once the response head is on the wire.
    pub fn headSent(rw: *const ResponseWriter) bool {
        return rw.sent_head;
    }

    /// `flush`, but the head goes out even with no body byte buffered (Go's
    /// `http.Flusher.Flush`): a held or streamed response (SSE, long-poll)
    /// whose client should see the status before the first event. Picks the
    /// streaming framing as the first drain would (chunked unless a length
    /// was declared). Set the status and headers first. Over HTTP/1.1, HTTP/2
    /// and HTTP/3; an error after it can no longer become a 500, it breaks the
    /// response off.
    pub fn commitHead(rw: *ResponseWriter) Writer.Error!void {
        // `body` leaves `.buffering` exactly when the head goes out
        // (`beginStreaming`), so `sent_head` alone decides.
        if (!rw.sent_head) try rw.beginStreaming();
        if (rw.field_sink) |sink| if (sink.commit) |f| f(sink.ctx);
        try rw.flush();
    }

    /// Hand the response back to the embedder with its framing left OPEN —
    /// the handler returns, and the response is not ended.
    ///
    /// On h2: the stream stays open past the handler and the
    /// embedder pushes DATA on it through `h2_server.Detached` (no
    /// END_STREAM until it closes the stream): inside
    /// `h2_server.Options.on_detached_idle`, or with a dispatcher from any task
    /// (`on_detached`, as on h3). Without that hook the flag is ignored and the
    /// response finishes normally. On h1: the serve loop stops
    /// without writing the chunked terminator and reports `.close`; an
    /// embedder that detached on purpose keeps writing body bytes — framed
    /// as the response was (chunked, unless the handler declared otherwise)
    /// — and then closes the socket, while one that did not simply closes,
    /// so a stray detach degrades to a truncated-looking close rather than
    /// a corrupted next response.
    ///
    /// Over HTTP/2 and HTTP/3 the response has to have begun, or it ends. The
    /// request may still be arriving: what is left of it is thrown away.
    ///
    /// A response without a body (to HEAD, 204, 304) ends all the same, on
    /// every protocol: nothing may follow its head. So does one the handler
    /// has ended. `staysOpen` says it, after this call. Whoever pushes to such
    /// a stream gets `error.StreamGone` (`mux.Detached.push`), and the
    /// `on_detached` hook never hears of it, nor of a stream that its client
    /// reset before the handler returned; on h1 the connection closes
    /// behind the response.
    ///
    /// Nor does a compressed response stay open: the encoder is this writer's,
    /// so what is pushed behind it could only be plain octets in a coded body.
    /// Call `detach` before the head goes out (before the first `flush` or
    /// `commitHead`) and the response is not compressed; called later, it ends
    /// a compressed one, whole, with the coding's own end.
    pub fn detach(rw: *ResponseWriter) void {
        rw.detached = true;
    }

    /// Whether the response is one that `detach`, or `upgrade` and `tunnel`,
    /// leave open when the handler returns.
    pub fn staysOpen(rw: *const ResponseWriter) bool {
        if (rw.handed_over) return true;
        return rw.detached and !rw.ended and !rw.failed and !rw.noBody() and rw.body != .encoded;
    }

    pub const UpgradeError = Writer.Error || error{ HeadersSent, Unsupported, InvalidHeader, TooManyHeaders, HeaderBytesExhausted };

    /// Accept what the request asks to switch to, on every protocol: the answer
    /// is put on the wire and `Request.upgraded` returns the two directions.
    ///
    /// Over HTTP/1.1: answer `101 Switching Protocols` (RFC 9110 §15.2.2) with
    /// `Connection: Upgrade` and `Upgrade: <protocol>` (§7.8), put it on the
    /// wire, and hand the connection over: the serving loop stops (`.close`)
    /// without reading another request, and the embedder speaks `protocol`
    /// on the same reader and writer — the reader may already hold bytes the
    /// client sent after its request (a WebSocket client may pipeline a
    /// frame behind its handshake), so the embedder must keep reading from
    /// THAT reader, not from the socket. Headers set before the call (e.g.
    /// `Sec-WebSocket-Accept`) go out with the 101.
    ///
    /// `Connection` is a managed header `setHeader` swallows, which is why
    /// this exists at all: without it no handler could put
    /// `Connection: Upgrade` on the wire.
    ///
    /// Over HTTP/2 and HTTP/3, to an extended CONNECT (`Request.connect_protocol`):
    /// a 200 without those two fields (RFC 8441 §5), and only the stream is
    /// handed over. It ends when the handler returns; an error of the handler
    /// cancels it.
    ///
    /// `error.Unsupported` where neither can be right: another request over
    /// HTTP/2 or HTTP/3 (RFC 9113 §8.6 removed Upgrade), HTTP/1.0 (no 1xx), a HEAD request, and a
    /// request that carries a body — whose unread bytes would otherwise sit
    /// in front of the new protocol's first byte.
    ///
    /// While `headSent` is false after an error, the response is as it was
    /// before the call, so the handler can still answer normally (e.g. 400).
    pub fn upgrade(rw: *ResponseWriter, protocol: []const u8) UpgradeError!void {
        if (rw.sent_head) return error.HeadersSent;
        if (!rw.upgradable or rw.http1_0 or rw.head_request) return error.Unsupported;
        const open_tunnel = if (rw.field_sink) |sink| sink.tunnel orelse return error.Unsupported else null;
        // RFC 9110 §7.8: protocol-name ["/" protocol-version], both tokens.
        const slash = std.mem.findScalar(u8, protocol, '/');
        const name = protocol[0 .. slash orelse protocol.len];
        if (!h1.isToken(name)) return error.InvalidHeader;
        if (slash) |i| if (!h1.isToken(protocol[i + 1 ..])) return error.InvalidHeader;
        if (rw.refused_status) return error.WriteFailed;
        if (open_tunnel == null) {
            const len = rw.headers_len;
            const used = rw.header_buf_len;
            errdefer {
                rw.headers_len = len;
                rw.header_buf_len = used;
            }
            try rw.putHeader("Connection", "Upgrade");
            try rw.putHeader("Upgrade", protocol);
        }
        const before = .{ rw.status, rw.close_connection, rw.serving };
        if (open_tunnel) |open| open(rw.field_sink.?.ctx);
        rw.status = if (open_tunnel == null) 101 else 200;
        // A 101 ends the HTTP exchange; `Connection: close` would contradict
        // the `Connection: Upgrade` above, and the loop stops either way.
        rw.close_connection = false;
        rw.serving = null;
        rw.body = .discard;
        rw.emitHead(.none) catch |err| {
            // As text, a part of the 101 may be with the client.
            if (open_tunnel == null) rw.failed = true else {
                rw.status, rw.close_connection, rw.serving = before;
                rw.body = .buffering;
            }
            return err;
        };
        rw.ended = true;
        rw.detached = true;
        rw.handed_over = true;
        try rw.out.flush();
    }

    pub const TunnelError = Writer.Error || error{ HeadersSent, Unsupported, BadStatus };

    /// Answer a CONNECT with `status` (2xx) and hand the connection over as
    /// the tunnel (RFC 9110 §9.3.6): the head goes out without
    /// Content-Length or Transfer-Encoding (a 2xx to CONNECT MUST NOT carry
    /// them), is flushed, and `Request.upgraded` returns the connection —
    /// in Go, `WriteHeader` + `Hijack`. Headers set before the call go out
    /// with it. The serving loop stops (`.close`) and closes the socket
    /// when the handler returns.
    ///
    /// `error.Unsupported` for anything but an h1 CONNECT without a body
    /// (h2 CONNECT is answered 501 before a handler runs); the writer is
    /// untouched then. `error.BadStatus` outside 200-299.
    pub fn tunnel(rw: *ResponseWriter, status: u16) TunnelError!void {
        if (rw.sent_head) return error.HeadersSent;
        if (!rw.tunnelable or rw.field_sink != null or rw.upgrade_in == null) return error.Unsupported;
        if (status < 200 or status > 299) return error.BadStatus;
        rw.status = status;
        // The tunnel, not HTTP, now owns the connection: neither
        // `Connection: close` nor the HTTP/1.0 `keep-alive` echo applies.
        rw.close_connection = false;
        rw.serving = null;
        rw.http1_0 = false;
        rw.body = .discard;
        try rw.writeHead(.none);
        rw.ended = true;
        rw.detached = true;
        rw.handed_over = true;
        try rw.out.flush();
    }

    /// Whether the connection must close after this response (explicit
    /// Connection: close, HTTP/1.0 until-close body, or broken framing).
    pub fn connectionMustClose(rw: *const ResponseWriter) bool {
        return rw.failed or rw.close_connection or rw.continue_pending;
    }

    /// Finish the response: emits the head with an exact Content-Length when
    /// the whole body fit the buffer, otherwise terminates the chunked
    /// stream / validates the declared length. Idempotent; the serving loop
    /// calls it after the handler, so handlers may omit it. Does not flush
    /// `out`. What is written behind it fails, or goes nowhere if there is no
    /// body.
    ///
    /// Fails if a write or a flush of a chunked or compressed response failed
    /// before, whether the handler looked or not: octets are missing, and the
    /// client has to see that. Over HTTP/1.1 the connection closes without the
    /// last chunk, over HTTP/2 and HTTP/3 the stream is reset.
    pub fn end(rw: *ResponseWriter) Writer.Error!void {
        // Before `ended`: a handler that swallows this error and returns must
        // not leave the serving loop with a response that looks finished.
        if (rw.statusRefused()) return rw.refuseStatus();
        if (rw.ended) {
            if (rw.failed) return error.WriteFailed;
            return;
        }
        rw.ended = true;
        errdefer rw.failed = true;
        defer rw.complete = true;
        if (rw.lostOctets()) return error.WriteFailed;
        // Trailers with no trailer section to put them in. `declareTrailer`
        // and `setTrailer` reject every framing that cannot carry one, so
        // the only way to get here is to declare trailers and *then* make
        // the response bodiless — `setStatus(204)` / `setStatus(304)`,
        // which returns void and so cannot report it. Fail the response:
        // silently dropping declared trailer fields is exactly the
        // "the client never learns the checksum" bug this API exists to
        // prevent, and `Trailer:` is already in the head by now.
        if (rw.declared_trailers_len != 0 and !rw.trailersSupported()) {
            rw.failed = true;
            return error.WriteFailed;
        }
        if (rw.body == .buffering and rw.shouldCompress(rw.interface.buffered().len)) {
            // Fully buffered body, eligible: compress it through the
            // streaming pipeline (single encoding path — see beginEncoded).
            const body_bytes = rw.interface.buffered();
            defer rw.interface.end = 0;
            const n = rw.declared_len orelse body_bytes.len;
            if (n != body_bytes.len) {
                rw.failed = true; // body ≠ declared Content-Length
                return error.WriteFailed;
            }
            try rw.beginEncoded(null, body_bytes.len); // length already validated above
            try rw.body.encoded.plain.writeAll(body_bytes);
            return rw.finishEncoded();
        }
        switch (rw.body) {
            .buffering => {
                const body_bytes = rw.interface.buffered();
                defer rw.interface.end = 0;
                if (rw.noBody()) {
                    // HEAD mirrors GET framing when the length is known.
                    const framing: Framing = if (rw.connectSuccess())
                        .none
                    else if (rw.declared_len) |n|
                        .{ .content_length = n }
                    else if (rw.head_request and body_bytes.len != 0)
                        .{ .content_length = body_bytes.len }
                    else
                        .none;
                    try rw.writeHead(framing);
                } else if (rw.connectSuccess()) {
                    try rw.writeHead(.none);
                    try rw.out.writeAll(body_bytes);
                } else if (rw.declared_trailers_len != 0 or rw.relayed_trailers.len != 0) {
                    // Declared trailers commit the response to chunked
                    // framing even though the whole body fit the buffer and
                    // an exact Content-Length was available: a
                    // Content-Length response has no trailer section.
                    try rw.writeHead(.chunked);
                    rw.body = .{ .chunked = try rw.chunkedWriter() };
                    try rw.body.chunked.writer.writeAll(body_bytes);
                    try rw.finishChunked(&rw.body.chunked);
                } else {
                    const n = rw.declared_len orelse body_bytes.len;
                    if (n != body_bytes.len) {
                        rw.failed = true; // body ≠ declared Content-Length
                        return error.WriteFailed;
                    }
                    try rw.writeHead(.{ .content_length = n });
                    try rw.out.writeAll(body_bytes);
                }
            },
            .chunked => {
                try rw.interface.flush();
                try rw.finishChunked(&rw.body.chunked);
            },
            .identity => {
                try rw.interface.flush();
                if (rw.body.identity != 0) {
                    rw.failed = true; // under-delivered declared length
                    return error.WriteFailed;
                }
            },
            .encoded => {
                try rw.interface.flush();
                try rw.finishEncoded();
            },
            .until_close, .discard => try rw.interface.flush(),
        }
    }

    /// Body octets of this response — after any content coding, without
    /// chunk framing: what `%b` means in an access log. A HEAD / 204 / 304
    /// answers 0. Exact at any point, bytes still buffered included, for
    /// every body but a compressed one; that one is exact after `end`, and
    /// before it counts only what the encoder has emitted (how many coded
    /// bytes the not-yet-coded rest becomes cannot be known in advance).
    ///
    /// Before 2026-09-28 a streamed body (chunked, compressed, HTTP/1.0
    /// until-close) had no count at all, so exactly the largest responses
    /// logged no size (accesslog, found by the web-server consumer M11.5c). The h2 path frames
    /// through the same sinks, so it is counted the same way.
    pub fn bodyBytesSent(rw: *const ResponseWriter) ?u64 {
        return switch (rw.body) {
            .buffering => rw.declared_len orelse rw.interface.end,
            .identity => rw.declared_len.?,
            .discard => 0,
            .chunked => |*cw| cw.payload_len + cw.writer.end + rw.interface.end,
            .encoded => |*g| g.chunked.payload_len + g.chunked.writer.end,
            .until_close => rw.until_close_len + rw.interface.end,
        };
    }

    pub const ResetError = error{HeadersSent};

    /// Discard everything composed so far and start the response over —
    /// status, header table, copied-header bytes, declared trailers and the
    /// buffered body. Legal only while nothing is on the wire; returns
    /// `error.HeadersSent` otherwise (check `headSent` first to avoid the
    /// error path entirely).
    ///
    /// The serving loop uses it for the automatic 500 on a handler error.
    /// Public because a handler needs the same move for the same reason: one
    /// that composes a response and only then discovers it cannot finish it
    /// — `proxy` relaying a backend's headers until the budget runs out —
    /// otherwise has no way to stop the half-built answer from riding along
    /// with the error status it replaces it with.
    ///
    /// The precondition is a returned error and NOT `std.debug.assert`,
    /// which is the whole point of this signature. `reset` clears `ended`
    /// and sets `body = .buffering` while leaving `sent_head` **true** — it
    /// is the one field `reset` does not touch — so a post-head call makes
    /// the next `end()` take the `.buffering` arm and call `writeHead` a
    /// second time: a second status line and header block on the same
    /// connection, with the first body left unterminated. That is a
    /// response-splitting shape reachable by ordinary API misuse, and an
    /// assert is compiled out in exactly the modes people deploy
    /// (ReleaseFast/ReleaseSmall) — a fail-open guard on a public API.
    /// Measured before this signature: ReleaseFast put two complete heads on
    /// the wire, while `setHeader` still returned `HeadersSent`, so a caller
    /// checking its return values saw nothing wrong.
    pub fn reset(rw: *ResponseWriter) ResetError!void {
        if (rw.sent_head) return error.HeadersSent;
        rw.status = 200;
        rw.headers_len = 0;
        rw.header_buf_len = 0;
        rw.declared_len = null;
        rw.declared_trailers_len = 0;
        rw.trailer_decl_len = 0;
        rw.trailers_len = 0;
        rw.ended = false;
        rw.complete = false;
        rw.failed = false;
        rw.refused_status = false;
        rw.content_encoding = null;
        rw.body = .buffering;
        rw.interface.end = 0;
    }

    /// Terminate a chunked body, appending the trailer section when the
    /// handler set one. Every chunked-termination path goes through here so
    /// there is exactly one place that knows trailers come after the
    /// 0-chunk — the plain streaming body, the buffered-body-forced-chunked
    /// body, and the gzip pipeline.
    fn finishChunked(rw: *ResponseWriter, cw: *h1.ChunkedWriter) Writer.Error!void {
        // `ChunkedWriter.finishWithTrailers`, for two lists.
        try cw.writer.flush();
        try cw.out.writeAll("0\r\n");
        for (rw.trailers[0..rw.trailers_len]) |t| try cw.out.print("{s}: {s}\r\n", .{ t.name, t.value });
        for (rw.relayed_trailers) |t| if (!forbiddenTrailerName(t.name)) try cw.out.print("{s}: {s}\r\n", .{ t.name, trimValue(t.value) });
        try cw.out.writeAll("\r\n");
    }

    /// A 2xx to CONNECT carries no Content-Length and no
    /// Transfer-Encoding (RFC 9110 §9.3.6): body octets a handler writes
    /// without `tunnel` go out as they are, and the connection closes.
    fn connectSuccess(rw: *const ResponseWriter) bool {
        return rw.tunnelable and rw.status >= 200 and rw.status < 300;
    }

    fn noBody(rw: *const ResponseWriter) bool {
        return rw.head_request or rw.status == 204 or rw.status == 304 or
            (rw.status >= 100 and rw.status < 200);
    }

    /// The Phase 2.2 eligibility gate: negotiated (Accept-Encoding admits
    /// gzip), a body exists (not HEAD/1xx/204/304), HTTP/1.1 (chunked
    /// framing is how compressed bodies stream; nginx also requires
    /// ≥ 1.1), not already Content-Encoding'd (never double-compress),
    /// compressible content-type, and worth it: `known_len` is the plain
    /// body size when known (fully buffered, or declared) and must reach
    /// `min_size`; null = size unknown at streaming time → compress
    /// (nginx's behavior for unknown-length responses).
    ///
    /// Last, when the request prefers `encoder_provider`'s coding, this is
    /// where an encoder is acquired -- only for a response that is going to
    /// be encoded; none free falls back to gzip, or to identity.
    fn shouldCompress(rw: *ResponseWriter, known_len: ?u64) bool {
        const cfg = rw.compression orelse return false;
        if (!rw.accept_gzip and rw.encoder == null and !rw.provider_preferred) return false;
        if (rw.http1_0) return false;
        if (rw.noBody() or rw.connectSuccess()) return false;
        if (rw.detached) return false; // see `detach`
        // A1 http/staticfiles F6: 206 describes a byte range of the
        // IDENTITY representation (`Content-Range: bytes a-b/total`, where
        // `total` is the plain length); re-encoding that range's bytes as
        // gzip and calling the result "bytes a-b" is simply wrong — a
        // client or intermediary that reassembles ranges writes compressed
        // bytes at identity offsets. nginx and Apache both exclude 206 from
        // their gzip filters for exactly this reason; neither this module
        // nor `staticfiles` did, and neither alone can fix it (the defect
        // is split across both scopes: this module builds the Content-
        // Range header wrong here, `staticfiles` is the only caller that
        // ever produces a 206 through this path).
        if (rw.status == 206) return false;
        if (known_len) |n| {
            if (n < cfg.min_size) return false;
        }
        var content_type: ?[]const u8 = null;
        for (rw.headers[0..rw.headers_len]) |hd| {
            if (std.ascii.eqlIgnoreCase(hd.name, "content-encoding")) return false;
            if (std.ascii.eqlIgnoreCase(hd.name, "content-type")) content_type = hd.value;
        }
        const ct = content_type orelse return false;
        if (!gzip.contentTypeCompressible(ct, cfg.content_types)) return false;
        if (rw.encoder == null and rw.provider_preferred) {
            const p = rw.encoder_provider.?;
            if (p.acquire(p.ctx)) |enc| {
                rw.encoder = enc;
                rw.encoder_acquired = true;
            } else if (!rw.accept_gzip) return false;
        }
        return true;
    }

    /// Give back an encoder this writer acquired from its
    /// `encoder_provider` (a no-op when it acquired none). The serving
    /// loops call it once the request is over; an embedder driving a
    /// `ResponseWriter` with a provider by hand does the same after `end`.
    pub fn releaseEncoder(rw: *ResponseWriter) void {
        if (!rw.encoder_acquired) return;
        const p = rw.encoder_provider.?;
        p.release(p.ctx, rw.encoder.?);
        rw.encoder = null;
        rw.encoder_acquired = false;
    }

    /// Put the head on the wire (`Content-Encoding` + chunked framing) and
    /// stand up the compression pipeline: handler bytes → the caller's
    /// `encoder` when set, else the gzip encoder (state + window in
    /// `gzip_scratch`) → chunked encoder → `out`. A declared Content-Length
    /// is dropped from the wire but still enforced via `plain_remaining`
    /// (pass null when the byte count was already validated); `plain_len`
    /// is the size handed to an `Encoder`, when known.
    fn beginEncoded(rw: *ResponseWriter, plain_remaining: ?u64, plain_len: ?u64) Writer.Error!void {
        std.debug.assert(!rw.sent_head);
        if (rw.encoder) |enc| {
            rw.content_encoding = enc.name;
            try rw.writeHead(.chunked);
            rw.body = .{ .encoded = .{
                .chunked = try rw.chunkedWriter(),
                .plain = undefined,
                .encoder = enc,
                .plain_remaining = plain_remaining,
            } };
            // After the body is in place: `begin` keeps a pointer to the
            // chunked writer.
            rw.body.encoded.plain = enc.begin(enc.ctx, &rw.body.encoded.chunked.writer, plain_len) catch |e| {
                // `plain` was never set: a handler that swallows this error
                // and still calls `end` must not drain through it.
                rw.failed = true;
                rw.body = .discard;
                return e;
            };
            return;
        }
        const scratch = rw.gzip_scratch.?;
        rw.content_encoding = "gzip";
        try rw.writeHead(.chunked);
        rw.body = .{ .encoded = .{
            .chunked = try rw.chunkedWriter(),
            .plain = undefined,
            .encoder = null,
            .plain_remaining = plain_remaining,
        } };
        // Emits the 10-byte gzip header — it lands in the chunked encoder's
        // buffer, safely after the response head. The chunked writer must
        // be at its final address by now (the encoder keeps a pointer to it).
        rw.body.encoded.plain = scratch.begin(
            &rw.body.encoded.chunked.writer,
            rw.compression.?.level,
        ) catch |e| {
            rw.failed = true;
            rw.body = .discard; // as above: `plain` and the deflate state were never set
            return switch (e) {
                error.WriteFailed => error.WriteFailed,
                // `serveStream` already refused a chunk buffer under 9 bytes
                // with compression on; a hand-built writer fails the same way.
                error.BufferTooSmall => error.WriteFailed,
            };
        };
    }

    /// Terminate a compressed body: enforce a declared length, flush the
    /// coding's tail (deflate tail + gzip footer, or `Encoder.finish`),
    /// then the chunked 0-terminator.
    /// The chunked framer over `chunk_buf`. `serveStream` already refused an
    /// empty `chunk_buf`; a hand-built writer without one fails the write.
    fn chunkedWriter(rw: *ResponseWriter) Writer.Error!h1.ChunkedWriter {
        return h1.ChunkedWriter.init(rw.out, rw.chunk_buf) catch error.WriteFailed;
    }

    fn finishEncoded(rw: *ResponseWriter) Writer.Error!void {
        const g = &rw.body.encoded;
        if (g.plain_remaining) |rem| {
            if (rem != 0) {
                rw.failed = true; // under-delivered declared length
                return error.WriteFailed;
            }
        }
        if (g.encoder) |enc| {
            enc.finish(enc.ctx) catch |e| {
                rw.failed = true;
                return e;
            };
        } else try rw.gzip_scratch.?.finish();
        try rw.finishChunked(&g.chunked);
    }

    /// A consumer of the response head as fields, for a protocol that frames
    /// headers itself (h2) rather than serialising them.
    ///
    /// ⭐ **Lifetime:** slices handed to `put` are NOT copied, and must outlive
    /// the response. Every one of them does: header names and values live in
    /// `header_buf`, the rest are literals, the caller's options, or the date
    /// buffer the server owns for the whole request.
    ///
    /// ⚠ **Names arrive lowercase** (RFC 9113 §8.2.1), lowered in `header_buf`
    /// by the writer that owns it. A sink must not lower them itself: the ones
    /// that are already lowercase may be literals in read-only memory.
    ///
    /// ⭐ **Values are not re-validated here.** `setHeader` is the single
    /// mutation path for the header table and rejects CR/LF/NUL/control bytes at set time, so
    /// nothing a handler set can reach a sink malformed. Fields this writer adds
    /// itself (`server_name` from the caller's options) do not pass through it,
    /// which is why the h2 sink checks them (see `sinkPut`).
    pub const FieldSink = struct {
        ctx: *anyopaque,
        put: *const fn (ctx: *anyopaque, name: []const u8, value: []const u8) Writer.Error!void,
        head_done: *const fn (ctx: *anyopaque, status: u16, chunked: bool, content_length: ?u64) Writer.Error!void,
        /// An interim head (`sendInterim`), whole. Unlike with `put`, the names
        /// come as the handler wrote them and a value may have blanks around it.
        /// The default drops it: a client can do without.
        interim: *const fn (ctx: *anyopaque, status: u16, headers: []const http.Header) Writer.Error!void = dropInterim,
        /// `commitHead`: the flush that follows sends the head, body octets or
        /// not. Null: the head leaves with the first of them, or with the end.
        commit: ?*const fn (ctx: *anyopaque) void = null,
        /// The head that follows accepts an extended CONNECT (`upgrade`), and
        /// `ResponseWriter.out` is the tunnel's one direction behind it. Null:
        /// this request cannot become one.
        tunnel: ?*const fn (ctx: *anyopaque) void = null,
        /// The head that began with the last `put`s is not coming: forget them,
        /// and what `tunnel` said. Another may follow. Null: it fails for good.
        undo: ?*const fn (ctx: *anyopaque) void = null,
        /// `Upgraded.shutdown` of that tunnel, from any task. Null: it does nothing.
        cut: ?*const fn (ctx: *anyopaque) void = null,
        /// `Upgraded.leave` of it, with the octets its reader holds. Null: it
        /// cannot be left.
        leave: ?*const fn (ctx: *anyopaque, t: *LeftTunnel, pending: []const u8) LeftTunnel.LeaveError!void = null,

        fn dropInterim(_: *anyopaque, _: u16, _: []const http.Header) Writer.Error!void {}
    };

    const Framing = union(enum) { none, content_length: u64, chunked };

    /// Whether the response can no longer go out: nothing is on the wire and
    /// its status is, or was, one that no final head may carry.
    fn statusRefused(rw: *const ResponseWriter) bool {
        return !rw.sent_head and (rw.refused_status or (rw.status >= 100 and rw.status < 200));
    }

    fn refuseStatus(rw: *ResponseWriter) Writer.Error {
        rw.refused_status = true;
        rw.failed = true;
        return error.WriteFailed;
    }

    /// The head of a response: every path but `upgrade`, on every protocol.
    fn writeHead(rw: *ResponseWriter, framing: Framing) Writer.Error!void {
        if (rw.statusRefused()) return rw.refuseStatus();
        return rw.emitHead(framing);
    }

    /// Emit the status line + headers. Header order: user headers (set
    /// order), then auto Date/Server, Vary/Content-Encoding (compression),
    /// Connection, framing.
    fn emitHead(rw: *ResponseWriter, framing: Framing) Writer.Error!void {
        if (rw.field_sink) |sink| {
            const used = rw.header_buf_len;
            return rw.writeHeadToSink(sink, framing) catch |err| {
                rw.header_buf_len = used;
                if (sink.undo) |f| f(sink.ctx);
                return err;
            };
        }
        const out = rw.out;
        try out.print("HTTP/1.1 {d} {s}\r\n", .{ rw.status, reasonPhrase(rw.status) });

        var saw_date = false;
        var saw_server = false;
        var vary_covered = false;
        for (rw.headers[0..rw.headers_len]) |hd| {
            if (std.ascii.eqlIgnoreCase(hd.name, "date")) saw_date = true;
            if (std.ascii.eqlIgnoreCase(hd.name, "server")) saw_server = true;
            if (std.ascii.eqlIgnoreCase(hd.name, "vary") and
                (h1.tokenListContains(hd.value, "accept-encoding") or
                    h1.tokenListContains(hd.value, "*"))) vary_covered = true;
            // A1 http/staticfiles F6: RFC 9110 §8.8.3 ties an ETag to the
            // SELECTED REPRESENTATION, and gzip vs. identity are two
            // different representations of the same resource — a strong
            // tag that does not change between them is wrong for BOTH (a
            // strong `If-Match`/`If-Range` on one is authorized to treat
            // the other as byte-identical, which it is not). Weakened only
            // on the WIRE, only when this response is actually being
            // gzipped; the handler's own stored value (and what it reads
            // back) is untouched.
            if (rw.content_encoding != null and std.ascii.eqlIgnoreCase(hd.name, "etag") and
                !std.mem.startsWith(u8, hd.value, "W/"))
            {
                try out.print("{s}: W/{s}\r\n", .{ hd.name, hd.value });
                continue;
            }
            // Four writes, not `print`: the format machinery was most of the
            // cost of a header line (aaa-gate's 401, 2026-10-25).
            try out.writeAll(hd.name);
            try out.writeAll(": ");
            try out.writeAll(hd.value);
            try out.writeAll("\r\n");
        }
        if (!saw_date) if (rw.date) |d| try out.print("Date: {s}\r\n", .{d});
        if (!saw_server) if (rw.server_name) |sn| try out.print("Server: {s}\r\n", .{sn});
        if (rw.altSvcToAdd()) |v| {
            try out.writeAll("Alt-Svc: ");
            try out.writeAll(v);
            try out.writeAll("\r\n");
        }
        // Cache safety: while compression is enabled, every response
        // could differ by Accept-Encoding — tell caches so, whether or
        // not this particular response is compressed (Go gzip-handler
        // behavior; an additional Vary line is legal next to a
        // handler-set one covering other headers).
        if (rw.compression != null and !vary_covered)
            try out.writeAll("Vary: Accept-Encoding\r\n");
        if (rw.content_encoding) |ce| try out.print("Content-Encoding: {s}\r\n", .{ce});
        // A shutdown that began while the handler ran still gets its
        // `Connection: close`, a streamed head included — Go decides
        // keep-alive when it writes the head, not when it reads the request.
        if (rw.serving) |opts| if (mustClose(opts)) {
            rw.close_connection = true;
        };
        if (rw.close_connection or rw.continue_pending)
            try out.writeAll("Connection: close\r\n")
        else if (rw.http1_0)
            // An HTTP/1.0 connection still open here was opted in by the
            // client; say it persists, or the client closes it (RFC 9112 §9.3).
            try out.writeAll("Connection: keep-alive\r\n");
        switch (framing) {
            .none => {},
            .content_length => |n| try out.print("Content-Length: {d}\r\n", .{n}),
            .chunked => try out.writeAll("Transfer-Encoding: chunked\r\n"),
        }
        try out.writeAll("\r\n");
        rw.sent_head = true;
        rw.fireHeadHook();
    }

    /// The `Alt-Svc` this head still lacks (see `Options.alt_svc`).
    fn altSvcToAdd(rw: *const ResponseWriter) ?[]const u8 {
        const v = rw.alt_svc orelse return null;
        if (rw.status < 200 or rw.status == 421) return null;
        for (rw.headers[0..rw.headers_len]) |hd| {
            if (std.ascii.eqlIgnoreCase(hd.name, "alt-svc")) return null;
        }
        return v;
    }

    fn fireHeadHook(rw: *ResponseWriter) void {
        if (rw.on_head) |h| h.func(h.ctx, rw);
    }

    /// RFC 9113 §8.2.1: field names go on the h2 wire lowercase.
    ///
    /// A name `setHeader` copied into `header_buf` -- this object's own
    /// storage -- is lowered in place. A name `setHeaderStatic` stored is the
    /// caller's string literal, read-only memory, and is lowered into a COPY
    /// in `header_buf` instead.
    ///
    /// ⛔ The first version asserted that the second kind never reached here,
    /// and it did from the day it shipped: `setHeaderStatic` exists and puts
    /// the literal in the table. A GET-only server answering a POST 405 sets
    /// `Allow` that way, so one request from anyone was an assert (Debug,
    /// ReleaseSafe) or a write into .rodata (ReleaseFast) -- a dead process
    /// either way. Found by the web-server consumer, 2026-09-21.
    fn lowerName(rw: *ResponseWriter, name: []const u8) Writer.Error![]const u8 {
        var upper = false;
        for (name) |c| {
            if (std.ascii.isUpper(c)) {
                upper = true;
                break;
            }
        }
        if (!upper) return name;
        const base = @intFromPtr(&rw.header_buf);
        const at = @intFromPtr(name.ptr);
        if (at >= base and at + name.len <= base + rw.header_buf.len) {
            for (@constCast(name)) |*c| c.* = std.ascii.toLower(c.*);
            return name;
        }
        const room = rw.header_buf[rw.header_buf_len..];
        if (room.len < name.len) return error.WriteFailed;
        const copy = room[0..name.len];
        for (name, copy) |c, *d| d.* = std.ascii.toLower(c);
        rw.header_buf_len += name.len;
        return copy;
    }

    /// The same head as `writeHead`, handed over as fields instead of text.
    /// It mirrors that function decision for decision -- the ETag weakening, the
    /// implicit Date/Server, the compression Vary -- because the two must put
    /// the same response on the wire in either protocol; the h2 test suite and
    /// the web-server consumer's conformance run are what hold them together.
    fn writeHeadToSink(rw: *ResponseWriter, sink: FieldSink, framing: Framing) Writer.Error!void {
        var saw_date = false;
        var saw_server = false;
        var vary_covered = false;
        for (rw.headers[0..rw.headers_len]) |hd| {
            if (std.ascii.eqlIgnoreCase(hd.name, "date")) saw_date = true;
            if (std.ascii.eqlIgnoreCase(hd.name, "server")) saw_server = true;
            if (std.ascii.eqlIgnoreCase(hd.name, "vary") and
                (h1.tokenListContains(hd.value, "accept-encoding") or
                    h1.tokenListContains(hd.value, "*"))) vary_covered = true;
            if (rw.content_encoding != null and std.ascii.eqlIgnoreCase(hd.name, "etag") and
                !std.mem.startsWith(u8, hd.value, "W/"))
            {
                // The weakened form needs bytes that outlive this call, and the
                // header store is the only place with that lifetime.
                const room = rw.header_buf[rw.header_buf_len..];
                if (room.len < hd.value.len + 2) return error.WriteFailed;
                room[0] = 'W';
                room[1] = '/';
                @memcpy(room[2..][0..hd.value.len], hd.value);
                const weak = room[0 .. hd.value.len + 2];
                rw.header_buf_len += weak.len;
                try sink.put(sink.ctx, try rw.lowerName(hd.name), weak);
                continue;
            }
            try sink.put(sink.ctx, try rw.lowerName(hd.name), hd.value);
        }
        if (!saw_date) if (rw.date) |d| try sink.put(sink.ctx, "date", d);
        if (!saw_server) if (rw.server_name) |sn| try sink.put(sink.ctx, "server", sn);
        if (rw.altSvcToAdd()) |v| try sink.put(sink.ctx, "alt-svc", v);
        if (rw.compression != null and !vary_covered)
            try sink.put(sink.ctx, "vary", "Accept-Encoding");
        if (rw.content_encoding) |ce| try sink.put(sink.ctx, "content-encoding", ce);
        // `connection: close` is §8.2.2-forbidden in h2 and the framer drops it
        // anyway, so it is not offered here.
        try sink.head_done(sink.ctx, rw.status, framing == .chunked, switch (framing) {
            .content_length => |n| n,
            else => null,
        });
        rw.sent_head = true;
        rw.fireHeadHook();
    }

    /// Put the head on the wire and pick the streaming framing. Called on
    /// the first drain (body outgrew the buffer, or the handler flushed).
    fn beginStreaming(rw: *ResponseWriter) Writer.Error!void {
        std.debug.assert(!rw.sent_head);
        if (rw.noBody()) {
            const framing: Framing = if (rw.connectSuccess())
                .none
            else if (rw.declared_len) |n|
                .{ .content_length = n }
            else
                .none;
            try rw.writeHead(framing);
            rw.body = .discard;
        } else if (rw.connectSuccess()) {
            try rw.writeHead(.none);
            rw.body = .until_close;
        } else if (rw.shouldCompress(rw.declared_len)) {
            // Streaming body: the size is the declared length when there
            // is one, else unknown (already outgrew the buffer).
            try rw.beginEncoded(rw.declared_len, rw.declared_len);
        } else if (rw.declared_len) |n| {
            try rw.writeHead(.{ .content_length = n });
            rw.body = .{ .identity = n };
        } else if (rw.http1_0) {
            // HTTP/1.0 peers do not understand chunked: identity body
            // delimited by connection close.
            rw.close_connection = true;
            try rw.writeHead(.none);
            rw.body = .until_close;
        } else {
            try rw.writeHead(.chunked);
            rw.body = .{ .chunked = try rw.chunkedWriter() };
        }
    }

    fn drainFn(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const rw: *ResponseWriter = @alignCast(@fieldParentPtr("interface", w));
        if (rw.body != .discard and (rw.complete or rw.lostOctets())) return error.WriteFailed;
        if (rw.body == .buffering) try rw.beginStreaming();
        if (rw.body_tap) |t| tapDrain(t, w.buffered(), data, splat);
        return drainSink(rw, w, data, splat) catch |err| {
            // The sink (socket, chunker, gzip) failed part-way: what it took
            // is unknown, so the response is not what the handler wrote --
            // and a `BodyTap` has already been shown bytes that may also
            // still sit in the buffer. Marked failed: the connection closes
            // and an observer (idempotency's capture) refuses it.
            rw.failed = true;
            return err;
        };
    }

    /// The client can tell by the missing last chunk, so that must not come.
    /// The other framings count for themselves, or cannot say it.
    fn lostOctets(rw: *const ResponseWriter) bool {
        return rw.failed and (rw.body == .chunked or rw.body == .encoded);
    }

    fn drainSink(rw: *ResponseWriter, w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        switch (rw.body) {
            .buffering => unreachable,
            .chunked => |*cw| return forwardDrain(w, &cw.writer, data, splat),
            .until_close => {
                const buffered = w.end;
                const consumed = try forwardDrain(w, rw.out, data, splat);
                rw.until_close_len += buffered + consumed;
                return consumed;
            },
            .encoded => |*g| {
                g.unflushed = true; // a drain always brings octets, or costs one flush
                if (g.plain_remaining) |rem| {
                    // Same over-delivery guard as the identity sink —
                    // counted in plain bytes, pre-compression.
                    var total: u64 = w.end;
                    for (data[0 .. data.len - 1]) |d| total += d.len;
                    total += data[data.len - 1].len * splat;
                    if (total > rem) {
                        rw.failed = true;
                        return error.WriteFailed;
                    }
                    const consumed = try forwardDrain(w, g.plain, data, splat);
                    g.plain_remaining = rem - total;
                    return consumed;
                }
                return forwardDrain(w, g.plain, data, splat);
            },
            .identity => {
                var total: u64 = w.end;
                for (data[0 .. data.len - 1]) |d| total += d.len;
                total += data[data.len - 1].len * splat;
                if (total > rw.body.identity) {
                    rw.failed = true; // more body than the declared Content-Length
                    return error.WriteFailed;
                }
                const consumed = try forwardDrain(w, rw.out, data, splat);
                rw.body.identity -= total;
                return consumed;
            },
            .discard => {
                var consumed: usize = 0;
                for (data[0 .. data.len - 1]) |d| consumed += d.len;
                consumed += data[data.len - 1].len * splat;
                w.end = 0;
                return consumed;
            },
        }
    }

    /// Show `body_tap` what this drain consumes: every sink consumes the
    /// buffer and all of `data` (the last slice `splat` times).
    fn tapDrain(t: *const BodyTap, buffered: []const u8, data: []const []const u8, splat: usize) void {
        if (buffered.len != 0) t.observe(t.ctx, buffered);
        for (data[0 .. data.len - 1]) |d| if (d.len != 0) t.observe(t.ctx, d);
        const last = data[data.len - 1];
        if (last.len != 0) for (0..splat) |_| t.observe(t.ctx, last);
    }

    /// Forward the interface buffer plus `data`/`splat` into `inner`,
    /// honoring the drain contract (returns bytes consumed from `data`).
    fn forwardDrain(w: *Writer, inner: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        try inner.writeAll(w.buffered());
        w.end = 0;
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try inner.writeAll(d);
            consumed += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| try inner.writeAll(last);
        consumed += last.len * splat;
        return consumed;
    }
};

/// A valid response header name: a non-empty RFC 9110 §5.1 token (tchar
/// only). Rejects the space/`:`/control bytes that would break the
/// `name: value` framing.
fn validHeaderName(name: []const u8) bool {
    return h1.isToken(name);
}

/// A valid response header value: RFC 9110 §5.5 field-value bytes only
/// (VCHAR / obs-text / SP / HTAB) — the same predicate as the inbound parser
/// and the h2 framer. Refusing only CR/LF/NUL here let a reflected `%01` or
/// DEL through `setHeader` on h1 and into the h2 framer's assert (panic in
/// ReleaseSafe, an RFC 9113 §8.2.1-invalid field in ReleaseFast).
fn validHeaderValue(value: []const u8) bool {
    return h1.isValidFieldValue(value);
}

/// The value without the SP and HTAB around it, which are not part of it
/// (RFC 9110 §5.5).
inline fn trimValue(value: []const u8) []const u8 {
    // Almost no value has any, and every response sets some.
    if (value.len == 0 or (value[0] > ' ' and value[value.len - 1] > ' ')) return value;
    return std.mem.trim(u8, value, " \t");
}

/// Fields that must never appear in a **trailer section** (RFC 9110 §6.5.1,
/// which keeps RFC 7230 §4.1.2's list). The reason a deny-list is needed at
/// all: intermediaries handle trailers inconsistently — some merge them into
/// the header set, some forward them, some drop them — so a field that
/// changes how a message is framed, routed, cached or authorized is a
/// request-smuggling / cache-poisoning primitive when it arrives *after* the
/// recipient has already acted on the head.
///
/// The RFC's categories, in order:
///   * message framing — a `Content-Length`/`Transfer-Encoding` that
///     contradicts the head is the classic desync;
///   * routing — `Host` after the request was already routed;
///   * request modifiers (controls and conditionals) — `Cache-Control` &
///     friends arriving too late to be honored consistently;
///   * authentication — credentials/challenges a proxy may or may not see;
///   * response control data — `Date`/`Location`/`Vary`/`Expires`… , the
///     fields a cache keys and validates on;
///   * payload processing — `Content-Type`/`Content-Encoding`/
///     `Content-Range`, plus `Trailer` itself (no recursion).
///
/// Beyond the RFC list this also rejects connection-specific fields (RFC
/// 9112 §9.1 / RFC 9113 §8.2.2 — they must not cross the h1↔h2 boundary at
/// all), `Cookie`/`Set-Cookie` (state-management fields whose late arrival
/// browsers and proxies treat differently), and anything starting with `:`
/// — an h2/h3 pseudo-header in a trailer block is malformed per RFC 9113
/// §8.1 and would be a direct `:status`/`:path` override primitive. The
/// pseudo-header test is kept even though `validHeaderName` already rejects
/// `:` (not a tchar): this predicate must stand on its own if the name
/// validator is ever relaxed.
///
/// Case-insensitive. Deliberately over-broad — a handler that needs one of
/// these has a design problem, not a missing feature.
pub fn forbiddenTrailerName(name: []const u8) bool {
    if (name.len == 0) return true;
    if (name[0] == ':') return true; // h2/h3 pseudo-header
    const forbidden = [_][]const u8{
        // message framing
        "content-length",
        "transfer-encoding",
        // routing
        "host",
        // request modifiers: controls and conditionals
        "cache-control",
        "expect",
        "max-forwards",
        "pragma",
        "range",
        "te",
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        "if-range",
        // authentication / state management
        "authorization",
        "proxy-authorization",
        "www-authenticate",
        "proxy-authenticate",
        "cookie",
        "set-cookie",
        // response control data
        "age",
        "date",
        "expires",
        "location",
        "retry-after",
        "vary",
        "warning",
        // payload processing (incl. the advert itself)
        "content-encoding",
        "content-type",
        "content-range",
        "trailer",
        // connection-specific
        "connection",
        "keep-alive",
        "proxy-connection",
        "upgrade",
    };
    for (forbidden) |f| if (std.ascii.eqlIgnoreCase(name, f)) return true;
    return false;
}

/// Reason phrase of every status code in the IANA HTTP Status Code Registry
/// (RFC 9110 §15 and the RFCs the registry cites); "" for an unassigned,
/// "(Unused)" (306, 418) or obsoleted (510) code — the status line stays
/// valid: "HTTP/1.1 599 \r\n". Held to CPython's `http.HTTPStatus` by
/// `problem_interop.zig`.
pub fn reasonPhrase(status: u16) []const u8 {
    return switch (status) {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        511 => "Network Authentication Required",
        else => "",
    };
}

/// Length of an IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT").
pub const http_date_len = 29;

/// The last stamp this thread formatted, and the second it is for.
///
/// A server answering the rate this codec is built for serves thousands of
/// responses inside one second, and every one of them carries the same 29
/// bytes. Formatting them separately is the single most expensive thing about
/// the `Date` header: measured in a consumer over TLS/h2, turning `Date` on
/// cost **+6,433 instructions per request**, of which the clock read was ~900
/// and the rest was almost entirely this call. nginx, ntex and hyper all keep
/// a stamp per second for the same reason.
///
/// Per thread rather than per process: it is written on every tick of the
/// clock, and a shared one would be a contended write on the response path to
/// save 29 bytes.
threadlocal var date_cache: [http_date_len]u8 = undefined;
threadlocal var date_cache_second: i64 = std.math.minInt(i64);

/// `formatHttpDate` for a caller that asks once per response, reusing the
/// stamp while the second lasts. The result is written into `buf` and is the
/// caller's, with exactly the lifetime `formatHttpDate` gave it.
///
/// ⭐ **The copy into `buf` is what makes this safe, and it is not a
/// leftover.** Returning `&date_cache` directly would hand out a pointer to
/// storage that the next tick rewrites, and a caller that yields between
/// taking the stamp and writing it — which a fibre-per-connection server does
/// whenever the response head does not fit the socket buffer — could then emit
/// a head half in one second and half in the next. Copying 29 bytes costs a
/// couple of instructions against the thousands this saves, and it cannot be
/// interrupted: nothing between here and the return can yield.
pub fn httpDateInto(now: StreamOptions.Now, buf: *[http_date_len]u8) []const u8 {
    const second = now.epochSeconds(now.ctx);
    if (second != date_cache_second) {
        _ = formatHttpDate(second, &date_cache);
        date_cache_second = second;
    }
    buf.* = date_cache;
    return buf;
}

/// Format epoch seconds as an RFC 9110 IMF-fixdate for Date headers.
///
/// The calendar conversion is `datefmt`'s `unixToParts` -- the branchless
/// civil-from-days core -- and the digits are written by hand rather than
/// through `Writer.print`. Both halves are the point: `std.time.epoch`'s
/// `calculateYearDay` walks **one iteration per year since 1970** (56 of them
/// in 2026, and one more every New Year) and `calculateMonthDay` then walks
/// the months, while `Writer.print` re-parses `{d:0>2}` at run time for each
/// of the six padded fields. Measured over 10M calls, ReleaseFast, `perf stat`:
/// **3,043 instructions before, 141 after -- 21x.**
///
/// That mattered because a server calls this once per response. It is now
/// called once a second (`httpDateInto`), so this is no longer on anyone's hot
/// path here -- but it is a public function, every other caller pays the full
/// price, and the cheap calendar was already in the next module along.
pub fn formatHttpDate(epoch_seconds: i64, buf: *[http_date_len]u8) []const u8 {
    const day_names = "ThuFriSatSunMonTueWed"; // 1970-01-01 was a Thursday
    const month_names = "JanFebMarAprMayJunJulAugSepOctNovDec";

    // Clamped on the way IN, and both ends are load-bearing. The field is four
    // digits wide and a caller may hand over any `i64`: before this the year
    // went out through `{d}`, so a five-digit year made the string longer than
    // the buffer and `catch unreachable` turned it into a panic. The upper
    // bound also keeps `datefmt` in range -- its `DateParts.year` is an `i32`,
    // and an unclamped `maxInt(i64)` of seconds overflows it.
    const max_secs = 253402300799; // 9999-12-31T23:59:59Z
    const secs = std.math.clamp(epoch_seconds, 0, max_secs);
    const p = datefmt.unixToParts(secs);
    const epoch_day = @divFloor(secs, std.time.s_per_day);
    const weekday: usize = @intCast(@mod(epoch_day, 7));
    const year: u32 = @intCast(p.year);

    @memcpy(buf[0..3], day_names[weekday * 3 ..][0..3]);
    buf[3] = ',';
    buf[4] = ' ';
    twoDigits(buf[5..7], p.day);
    buf[7] = ' ';
    @memcpy(buf[8..11], month_names[(p.month - 1) * 3 ..][0..3]);
    buf[11] = ' ';
    twoDigits(buf[12..14], year / 100);
    twoDigits(buf[14..16], year % 100);
    buf[16] = ' ';
    twoDigits(buf[17..19], p.hour);
    buf[19] = ':';
    twoDigits(buf[20..22], p.minute);
    buf[22] = ':';
    twoDigits(buf[23..25], p.second);
    @memcpy(buf[25..29], " GMT");
    return buf;
}

/// One zero-padded two-digit field. `v` is always in range here (0-99 for
/// every field, and the year is clamped to four digits before it is split), so
/// a value beyond it would be a bug in the caller rather than in the input.
fn twoDigits(out: *[2]u8, v: u32) void {
    std.debug.assert(v < 100);
    out[0] = '0' + @as(u8, @intCast(v / 10));
    out[1] = '0' + @as(u8, @intCast(v % 10));
}

// ── tests (offline — the codec without a socket) ────────────────────────────

const testing = std.testing;

const Hits = std.atomic.Value(u32);

fn bumpHits(req: *Request) void {
    if (req.context) |ctx| {
        const hits: *Hits = @ptrCast(@alignCast(ctx));
        _ = hits.fetchAdd(1, .monotonic);
    }
}

/// 87 bytes (0x57) — longer than the offline response buffer (64) so it
/// forces chunked streaming there.
const big_body = (strRepeat("0123456789", 8)) ++ "ABCDEFG";

/// 32 bytes of JSON — fits the offline response buffer (64), so it takes
/// the fully-buffered path; above the tests' min_size 16, below the 1 KiB
/// default.
const small_json = "{\"k\":\"" ++ (strRepeat("v", 24)) ++ "\"}";

/// ~1.8 KiB of repetitive JSON — above the default 1 KiB compression
/// min_size and every offline serving buffer, so it always streams.
const json_body = "{\"data\":[" ++ (strRepeat("\"abcdefgh\",", 160)) ++ "\"end\"]}";

/// A body reader that makes no progress once (returns 0, as a decoder that
/// filled only its own buffer does), then ends.
const StallThenEnd = struct {
    stalled: bool = false,
    reader: Reader,

    fn init() StallThenEnd {
        return .{ .reader = .{ .vtable = &.{ .stream = streamFn }, .buffer = &.{}, .seek = 0, .end = 0 } };
    }

    fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        _ = w;
        _ = limit;
        const s: *StallThenEnd = @alignCast(@fieldParentPtr("reader", r));
        if (s.stalled) return error.EndOfStream;
        s.stalled = true;
        return 0;
    }
};

test "BodyLimit: a body ending exactly at the cap passes though the reader first reports no progress (O1-4)" {
    var out_buf: [1024]u8 = undefined;
    const got = runStream(null, "GET /limit0-stall HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.endsWith(u8, got, "fits"));
}

/// What `/overcap` saw (`Request.bodyOverCap`); tests run one at a time.
var over_cap_seen: ?bool = null;

fn testHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    bumpHits(req);
    if (std.mem.eql(u8, req.path, "/method") or (req.method == .connect and req.path.len == 0)) {
        try rw.writer().print("{t}|{s}|{s}", .{ req.method, req.methodName(), req.target });
    } else if (std.mem.eql(u8, req.path, "/hello")) {
        try rw.setHeader("Content-Type", "text/plain");
        if (req.query.len != 0) try rw.setHeader("X-Query", req.query);
        try rw.writeAll("hello");
    } else if (std.mem.eql(u8, req.path, "/gzhash")) {
        // The hash of the (decoded) body, for the gzip-body fuzz harness.
        var buf: [512]u8 = undefined;
        const n = try req.reader().readSliceShort(&buf);
        var out: [24]u8 = undefined;
        try rw.writeAll(try std.mem.print(&out, "h={x:0>16}", .{std.hash.Wyhash.hash(0, buf[0..n])}));
    } else if (std.mem.eql(u8, req.path, "/overcap")) {
        // Drains the body, records `bodyOverCap` after the failing read (or
        // the clean end), then fails on its own when the query says so.
        _ = req.reader().discardRemaining() catch |e| {
            over_cap_seen = req.bodyOverCap();
            return e;
        };
        over_cap_seen = req.bodyOverCap();
        if (req.query.len != 0) return error.HandlerOwnFailure;
        try rw.writeAll("ok");
    } else if (std.mem.eql(u8, req.path, "/limit8")) {
        // Go `MaxBytesReader`: 8 octets, a 413 of the handler's own over it.
        var limit: BodyLimit = undefined;
        const r = limit.init(req, rw, 8);
        var buf: [64]u8 = undefined;
        var w: Writer = .fixed(&buf);
        _ = r.streamRemaining(&w) catch |e| switch (e) {
            error.ReadFailed => return if (limit.exceeded) rw.writeError(413, "too large") else e,
            else => return e,
        };
        try rw.writeAll(w.buffered());
    } else if (std.mem.eql(u8, req.path, "/limit0-stall")) {
        // O1-4: a body that ends exactly at the cap, read through a reader
        // that reports no progress once before it ends.
        var stall: StallThenEnd = .init();
        req.decoded = &stall.reader;
        var limit: BodyLimit = undefined;
        const r = limit.init(req, rw, 0);
        var buf: [8]u8 = undefined;
        var w: Writer = .fixed(&buf);
        _ = r.streamRemaining(&w) catch |e| switch (e) {
            error.ReadFailed => return if (limit.exceeded) rw.writeError(413, "too large") else e,
            else => return e,
        };
        try rw.writeAll("fits");
    } else if (std.mem.eql(u8, req.path, "/hdrs")) {
        try rw.addHeader("Vary", "Accept");
        try rw.addHeader("vary", "Origin");
        try rw.setHeader("X-Gone", "1");
        try rw.addHeader("X-Gone", "2");
        try rw.delHeader("x-gone");
        try rw.setHeader("X-First", rw.getHeader("VARY") orelse "none");
        try rw.addHeader("Content-Length", "2"); // managed: replaces, never repeats
        try rw.writeAll("ok");
    } else if (std.mem.eql(u8, req.path, "/whoami")) {
        var cred_buf: [128]u8 = undefined;
        const c = req.basicAuth(&cred_buf) orelse {
            try rw.setHeader("WWW-Authenticate", "Basic realm=\"t\"");
            return rw.writeError(401, "who?");
        };
        try rw.writer().print("{s}|{s}", .{ c.user, c.password });
    } else if (std.mem.eql(u8, req.path, "/vals")) {
        var it = req.headerAll("x-v");
        while (it.next()) |v| try rw.writer().print("[{s}]", .{v});
    } else if (std.mem.eql(u8, req.path, "/answer-then-read")) {
        // The final head goes out first, the body is read after: a pending
        // `100 Continue` must not follow a final response.
        try rw.writeAll("early");
        try rw.flush();
        var buf: [64]u8 = undefined;
        var w: Writer = .fixed(&buf);
        _ = try req.reader().streamRemaining(&w);
    } else if (std.mem.eql(u8, req.path, "/echo")) {
        var buf: [512]u8 = undefined;
        var w: Writer = .fixed(&buf);
        _ = try req.reader().streamRemaining(&w);
        try rw.writeAll(w.buffered());
    } else if (std.mem.eql(u8, req.path, "/big")) {
        try rw.writeAll(big_body);
    } else if (std.mem.eql(u8, req.path, "/nocontent")) {
        rw.setStatus(204);
    } else if (std.mem.eql(u8, req.path, "/declared")) {
        try rw.setHeader("Content-Length", "5");
        try rw.writeAll("12345");
    } else if (std.mem.eql(u8, req.path, "/short")) {
        try rw.setHeader("Content-Length", "10");
        try rw.writeAll("only5"); // deliberately under-delivers
    } else if (std.mem.eql(u8, req.path, "/identbig")) {
        var len_buf: [8]u8 = undefined;
        try rw.setHeader("Content-Length", try std.mem.print(&len_buf, "{d}", .{big_body.len}));
        try rw.writeAll(big_body);
    } else if (std.mem.eql(u8, req.path, "/overrun")) {
        try rw.setHeader("Content-Length", "5");
        try rw.writeAll(big_body); // deliberately over-delivers
    } else if (std.mem.eql(u8, req.path, "/fail")) {
        try rw.setHeader("X-Dropped", "yes");
        try rw.writeAll("partial");
        return error.Boom;
    } else if (std.mem.eql(u8, req.path, "/connmeta")) {
        // Report what the hardening surfaced: peer address + request index.
        var buf: [96]u8 = undefined;
        var w: Writer = .fixed(&buf);
        if (req.peerAddress()) |p| try w.print("{f}", .{p}) else try w.writeAll("none");
        try w.print(" #{d}", .{req.connRequestIndex()});
        try rw.writeAll(w.buffered());
    } else if (std.mem.eql(u8, req.path, "/json")) {
        try rw.setHeader("Content-Type", "application/json");
        try rw.writeAll(small_json);
    } else if (std.mem.eql(u8, req.path, "/jsonbig")) {
        try rw.setHeader("Content-Type", "application/json; charset=utf-8");
        try rw.writeAll(json_body);
    } else if (std.mem.eql(u8, req.path, "/declgz")) {
        // Declared Content-Length on a compressible body.
        try rw.setHeader("Content-Type", "application/json");
        var len_buf: [8]u8 = undefined;
        try rw.setHeader("Content-Length", try std.mem.print(&len_buf, "{d}", .{json_body.len}));
        try rw.writeAll(json_body);
    } else if (std.mem.eql(u8, req.path, "/bin")) {
        // Big but not a compressible type.
        try rw.setHeader("Content-Type", "application/octet-stream");
        try rw.writeAll(json_body);
    } else if (std.mem.eql(u8, req.path, "/range206")) {
        // A1 http/staticfiles F6: a 206 with a compressible content-type —
        // must never be compressed, whatever `Content-Range` says about it.
        // `small_json` (not `json_body`): stays inside the response buffer,
        // so an uncompressed answer gets an exact Content-Length and this
        // test does not also have to account for chunked framing.
        rw.setStatus(206);
        var cr_buf: [32]u8 = undefined;
        try rw.setHeader("Content-Range", try std.mem.print(&cr_buf, "bytes 0-{d}/{d}", .{ small_json.len - 1, small_json.len }));
        try rw.setHeader("Content-Type", "application/json");
        try rw.setHeader("ETag", "\"strong-tag\"");
        try rw.writeAll(small_json);
    } else if (std.mem.eql(u8, req.path, "/etagjson")) {
        // A1 http/staticfiles F6: a strong ETag on a response that DOES get
        // compressed must reach the wire weak — the gzip bytes are not the
        // identity bytes the strong tag was computed over. `json_body`
        // (not `small_json`): must actually cross `gz_on.min_size` to
        // compress at all.
        try rw.setHeader("ETag", "\"strong-tag\"");
        try rw.setHeader("Content-Type", "application/json");
        try rw.writeAll(json_body);
    } else if (std.mem.eql(u8, req.path, "/pregz")) {
        // Pretend pre-compressed content: must pass through untouched.
        try rw.setHeader("Content-Type", "application/json");
        try rw.setHeader("Content-Encoding", "gzip");
        try rw.writeAll("FAKE-GZIP-BYTES-FAKE-GZIP-BYTES");
    } else if (std.mem.eql(u8, req.path, "/drain")) {
        // Stream-discard the whole body (bounded memory by construction).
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
    } else if (std.mem.eql(u8, req.path, "/trailers")) {
        // Drain the body to end-of-stream (trailers arrive after the last
        // chunk), then echo a captured trailer field.
        const r = req.reader();
        while (true) {
            _ = r.discard(.limited(4096)) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return error.BodyReadFailed,
            };
        }
        const cs = req.trailer("X-Checksum") orelse "none";
        var buf: [96]u8 = undefined;
        try rw.writeAll(try std.mem.print(&buf, "trailer={s}", .{cs}));
    } else if (std.mem.eql(u8, req.path, "/outtrailers")) {
        // Response trailers on a body that FITS the response buffer: the
        // declaration alone must force chunked framing (an exact
        // Content-Length was available and must not be used).
        try rw.setHeader("Content-Type", "text/plain");
        try rw.declareTrailers(&.{ "X-Checksum", "X-Rows" });
        try rw.writeAll("hello");
        try rw.setTrailer("X-Checksum", "deadbeef");
        try rw.setTrailer("X-Rows", "3");
    } else if (std.mem.eql(u8, req.path, "/outtrailers-stream")) {
        // Same, on a body that outgrows the buffer (already chunked) and is
        // flushed mid-handler, i.e. the head is long gone when the trailer
        // value is computed — the case trailers exist for.
        try rw.setHeader("Content-Type", "text/plain");
        try rw.declareTrailer("X-Checksum");
        try rw.writeAll(big_body);
        try rw.flush();
        try rw.setTrailer("X-Checksum", "deadbeef");
    } else if (std.mem.eql(u8, req.path, "/commit-head")) {
        // commitHead with nothing buffered puts the head out; once it is out,
        // commitHead is a plain flush (no second head).
        try rw.setHeader("Content-Type", "text/event-stream");
        try rw.commitHead();
        try testing.expect(rw.headSent());
        try rw.writeAll("A");
        try rw.commitHead();
        try rw.commitHead();
    } else if (std.mem.eql(u8, req.path, "/stream")) {
        // Incremental streaming: each write+flush becomes its own chunk on the
        // wire (proves flush() reaches the socket mid-handler — the SSE path).
        try rw.setHeader("Content-Type", "text/event-stream");
        try rw.writeAll("A");
        try rw.flush();
        try rw.writeAll("B");
        try rw.flush();
    } else {
        rw.setStatus(404);
        try rw.writeAll("not found\n");
    }
}

fn fixedEpoch(_: ?*anyopaque) i64 {
    return 784111777; // Sun, 06 Nov 1994 08:49:37 GMT (RFC 9110's example)
}

const test_date = "Sun, 06 Nov 1994 08:49:37 GMT";

/// Hardening knobs for `runStreamWith` (defaults = the permissive
/// `StreamOptions` defaults, so `runStream` behaves as before).
const StreamTweaks = struct {
    peer: ?net.IpAddress = null,
    error_headers: []const http.Header = &.{},
    max_request_line_bytes: ?usize = null,
    max_body_bytes: ?u64 = null,
    on_conn_state: ?ConnStateFn = null,
    on_conn_state_ctx: ?*anyopaque = null,
    on_error: ?ErrorFn = null,
    on_error_ctx: ?*anyopaque = null,
    compression: ?Compression = null,
    encoder_provider: ?EncoderProvider = null,
    max_decompressed_request_bytes: u64 = 0,
    verify_inbound_trailer: bool = false,
    max_requests_per_conn: u32 = 0,
    /// Matches `runStream`'s historical fixed value; override to null to
    /// prove the `Server` auto-header can be suppressed.
    server_name: ?[]const u8 = "test",
    /// Matches `runStream`'s historical fixed clock; override to null to
    /// prove the `Date` auto-header can be suppressed.
    now: ?StreamOptions.Now = .{ .epochSeconds = fixedEpoch },
};

/// Run `serveStream` over canned wire bytes with small test buffers
/// (response buffer 64 → bodies beyond it stream chunked). The buffers
/// dwarf nothing: any body larger than ~1.5 KiB total proves streaming.
fn runStreamWith(tweaks: StreamTweaks, ctx: ?*anyopaque, wire: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(wire);
    var out: Writer = .fixed(out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    var trailer_buf: [256]u8 = undefined;
    var gz: ?*GzipScratch = null;
    defer if (gz) |p| testing.allocator.destroy(p);
    if (tweaks.compression != null)
        gz = testing.allocator.create(GzipScratch) catch @panic("OOM");
    var gunzip: ?*GunzipScratch = null;
    defer if (gunzip) |p| testing.allocator.destroy(p);
    if (tweaks.max_decompressed_request_bytes != 0)
        gunzip = testing.allocator.create(GunzipScratch) catch @panic("OOM");
    serveIndirect(.{
        .handler = testHandler,
        .context = ctx,
        .server_name = tweaks.server_name,
        .error_headers = tweaks.error_headers,
        .now = tweaks.now,
        .peer = tweaks.peer,
        .max_request_line_bytes = tweaks.max_request_line_bytes,
        .max_body_bytes = tweaks.max_body_bytes,
        .on_conn_state = tweaks.on_conn_state,
        .on_conn_state_ctx = tweaks.on_conn_state_ctx,
        .on_error = tweaks.on_error,
        .on_error_ctx = tweaks.on_error_ctx,
        .compression = tweaks.compression,
        .encoder_provider = tweaks.encoder_provider,
        .max_decompressed_request_bytes = tweaks.max_decompressed_request_bytes,
        .verify_inbound_trailer = tweaks.verify_inbound_trailer,
        .max_requests_per_conn = tweaks.max_requests_per_conn,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
        .trailers = &trailer_buf,
        .gzip = gz,
        .gunzip = gunzip,
    });
    return out.buffered();
}

/// A real call boundary, for `frame_probe`. See its doc comment for why a
/// direct call cannot measure the frame and why this pointer is loaded
/// through `volatile`.
var serve_indirect: *const fn (StreamOptions, *Reader, *Writer, StreamBuffers) void = &serveStream;

fn serveIndirect(opts: StreamOptions, in: *Reader, out: *Writer, bufs: StreamBuffers) void {
    // ⚠ A plain global pointer is not enough: nothing ever stores to it, so
    // LLVM proves it constant and inlines through it anyway -- the probe then
    // reads 208 B whatever the frame holds. A volatile load cannot be folded.
    const p: *volatile *const fn (StreamOptions, *Reader, *Writer, StreamBuffers) void = &serve_indirect;
    p.*(opts, in, out, bufs);
}

fn runStream(ctx: ?*anyopaque, wire: []const u8, out_buf: []u8) []const u8 {
    frame_probe.markCaller();
    return runStreamWith(.{}, ctx, wire, out_buf);
}

test "serveStream: golden fixed-length response" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 5\r\n" ++
        "\r\n" ++
        "hello", got);
}

test "serveStream: server_name = null omits Server, Date stays" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .server_name = null }, null, "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 5\r\n" ++
        "\r\n" ++
        "hello", got);
}

test "serveStream: now = null omits Date, Server stays" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .now = null }, null, "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Server: test\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 5\r\n" ++
        "\r\n" ++
        "hello", got);
}

/// The exact head `/hello` produces with both auto-headers suppressed —
/// reused by the live-socket agreement test below to prove `Server.Options`
/// (`server_name = null`, `emit_date = false`) and `StreamOptions`
/// (`server_name = null`, `now = null`) now emit byte-identical wire output
/// for the same request. That agreement — not either suppression alone — is
/// the finding: before `Options` gained these fields, the socket path could
/// not produce this string at all.
/// Head only (no blank-line terminator, no body) — the shape
/// `h1.readHead` returns, for the live-socket comparison.
const both_suppressed_head_only = "HTTP/1.1 200 OK\r\n" ++
    "Content-Type: text/plain\r\n" ++
    "Connection: close\r\n" ++
    "Content-Length: 5\r\n";
const both_suppressed_head = both_suppressed_head_only ++ "\r\n" ++ "hello";

test "serveStream: server_name = null and now = null omit both auto-headers" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .server_name = null, .now = null }, null, "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqualStrings(both_suppressed_head, got);
}

test "serveStream: golden chunked response when the body outgrows the buffer" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /big HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "\r\n" ++
        "57\r\n" ++ big_body ++ "\r\n0\r\n\r\n", got);
}

test "serveStream: commitHead sends the head with nothing buffered, once" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /commit-head HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/event-stream\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "\r\n" ++
        "1\r\nA\r\n" ++
        "0\r\n\r\n", got);
}

test "serveStream: flush() streams each write as its own chunk (SSE path)" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /stream HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    // Chunked framing, event-stream content type, and — the point — "A" and
    // "B" arrive as two separate 1-byte chunks (flush emitted each), not one.
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/event-stream\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "\r\n" ++
        "1\r\nA\r\n" ++
        "1\r\nB\r\n" ++
        "0\r\n\r\n", got);
}

test "serveStream: golden HEAD framing without a body" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "HEAD /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "Content-Length: 5\r\n" ++
        "\r\n", got);
}

test "serveStream: golden 204 — no Content-Length, no body" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /nocontent HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 204 No Content\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "\r\n", got);
}

test "serveStream: keep-alive serves two requests from one buffer" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    const got = runStream(&hits, "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(u32, 2), hits.load(.monotonic));
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 200 OK\r\n"));
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "\r\n\r\nhello"));
    // Only the second response announces the close.
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "Connection: close\r\n"));
    try testing.expect(std.mem.find(u8, got, "Connection: close").? > std.mem.find(u8, got, "hello").?);
}

test "serveStream: Content-Length request body reaches the handler" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\nhello", &out_buf);
    try testing.expect(std.mem.find(u8, got, "Content-Length: 5\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nhello"));
}

test "serveStream: chunked request body is decoded for the handler" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, got, "Content-Length: 9\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nWikipedia"));
}

test "serveStream: unread request body is drained before the next request" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    const got = runStream(&hits, "POST /hello HTTP/1.1\r\nHost: t\r\nContent-Length: 6\r\n\r\nignore" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(u32, 2), hits.load(.monotonic));
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 200 OK\r\n"));
}

test "serveStream: Expect: 100-continue is acknowledged before the body read" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "POST /echo HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nhello"));
}

test "serveStream: Expect: 100-continue is lazy -- a handler that never reads sends no 100, and the connection closes" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    // `/hello` answers without touching the body. The client was never
    // invited to send it, so what follows on the wire is not a request the web-server consumer
    // may parse: the second request must not be served.
    const got = runStream(&hits, "POST /hello HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, got, "100 Continue") == null);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
    // The client is told the connection ends here.
    try testing.expect(std.mem.find(u8, got, "Connection: close\r\n") != null);
    try testing.expectEqual(@as(u32, 1), hits.load(.monotonic));
}

test "serveStream: Expect: 100-continue -- no 100 after the final head, if the handler reads only then" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "POST /answer-then-read HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.find(u8, got, "100 Continue") == null);
}

test "serveStream: Expect: 100-continue on a request with no body -- nothing to invite, the connection keeps alive" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /hello HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, got, "100 Continue") == null);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 200 OK\r\n"));
}

test "serveStream: Expect: 100-continue -- a handler that reads gets its 100, and the connection keeps alive" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "POST /echo HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "HTTP/1.1 100 Continue\r\n\r\n"));
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"));
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 200 OK\r\n"));
}

test "serveStream: malformed request line → golden 400, connection closes" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    const got = runStream(&hits, "BOGUS\r\n\r\nGET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 400 Bad Request\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Content-Length: 12\r\n" ++
        "Connection: close\r\n" ++
        "\r\n" ++
        "Bad Request\n", got);
    // The pipelined request after the garbage was never served.
    try testing.expectEqual(@as(u32, 0), hits.load(.monotonic));
}

test "serveStream: bare-LF in the request head → 400, connection closes (smuggling guard)" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    // Bare LF terminating the request line (RFC 9112 §2.2 permits, but does
    // not require, a recipient to accept a bare LF as a line terminator —
    // this server deliberately declines that leniency for request-smuggling
    // hardening; see h1.zig's `stripCrlf` and `h11_interop.zig`) — answered
    // 400 like any malformed head, and the pipelined request behind it is
    // never served.
    const req_line = runStream(&hits, "GET /hello HTTP/1.1\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, req_line, "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expect(std.mem.endsWith(u8, req_line, "Connection: close\r\n\r\nBad Request\n"));
    try testing.expectEqual(@as(u32, 0), hits.load(.monotonic));
    // Bare LF between two header lines is rejected the same way.
    const between = runStream(null, "GET /hello HTTP/1.1\r\nHost: t\nAccept: */*\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, between, "HTTP/1.1 400 Bad Request\r\n"));
    // A head with no CRLF anywhere — every line bare-LF — is answered too.
    // It used to get no answer at all: the head reader kept looking for a
    // CRLF terminator, which on a live connection meant a hang until a
    // deadline (here, on a fixed input, a silent close).
    const all_lf = runStream(&hits, "GET /hello HTTP/1.1\nHost: t\n\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, all_lf, "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expectEqual(@as(u32, 0), hits.load(.monotonic));
    // The all-CRLF control still succeeds.
    const ok = runStream(null, "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, ok, "HTTP/1.1 200 OK\r\n"));
}

test "serveStream: a bare LF cannot stand in for the head-terminating CRLF and smuggle a pipelined request through (A1 http F4)" {
    // Distinct from the test above: that one puts the bare LF INSIDE a head
    // line, which `RequestHead.parse`'s own `stripCrlf` already rejected
    // before this fix. This one puts it where the FIRST request's head
    // would otherwise end validly (CRLF-terminated request line and header,
    // both fine) and asks whether a bare LF can serve as the terminating
    // blank line in place of a real one — the shape the audit's F16-adjacent
    // repro used: `takeLineInto`'s old `.blank` test accepted any
    // all-CR/-LF line, so `readHead` handed back a "complete" head one line
    // short, and the rest of the wire (a second, fully legitimate request)
    // was served as if the peer had pipelined it — 2 hits, 2×200. With the
    // terminator now required to be exactly `\r\n`, the bare LF is read on
    // as more head instead, and the embedded second request-line fails
    // `parseHeaderLine` (no colon) → the whole thing is one malformed head.
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    const got = runStream(&hits, "GET /hello HTTP/1.1\r\nHost: t\r\n\n" ++
        "GET /admin HTTP/1.1\r\nHost: internal\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "HTTP/1.1"));
    try testing.expectEqual(@as(u32, 0), hits.load(.monotonic));
}

test "serveStream: a chunked body the decoder refused is not resumed by the drain, no request rides behind it (O1-1, O1-2)" {
    // `/echo` `try`s its body read, so a refused chunk makes it fail and the
    // loop answers 400 (500 before 2026-11-19) -- and then drained the body for keep-alive. The drain
    // resumed the decoder behind the refused line (`40 `), decoded the `0`
    // a front end saw as chunk data, and served `/hello` behind it. The
    // second wire ends its trailer section on a bare LF line, which a
    // CRLF-only front end reads as still inside the trailers.
    const smuggled = "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n";
    const wires = [_][]const u8{
        "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n40 \r\n0\r\n\r\n" ++ smuggled,
        "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX\n\r\n" ++ smuggled,
    };
    for (wires) |wire| {
        for ([_]?u64{ null, 1024 }) |cap| { // plain chunked and `Capped`
            var hits: Hits = .init(0);
            var out_buf: [4096]u8 = undefined;
            const got = runStreamWith(.{ .max_body_bytes = cap }, &hits, wire, &out_buf);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 Bad Request\r\n"));
            try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "HTTP/1.1"));
            try testing.expect(std.mem.find(u8, got, "hello") == null);
            try testing.expectEqual(@as(u32, 1), hits.load(.monotonic));
        }
    }
}

test "serveStream: protocol rejections (505, 400s, 431)" {
    var out_buf: [4096]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET / HTTP/2.0\r\n\r\n", &out_buf), "HTTP/1.1 505 HTTP Version Not Supported\r\n"));
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET / HTTP/1.1\r\n\r\n", &out_buf), // missing Host
        "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expect(std.mem.startsWith(u8, runStream(null, "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\n\r\n", &out_buf), "HTTP/1.1 400 Bad Request\r\n"));
    // Chunked present but not the sole/final coding is a TE.TE
    // request-smuggling primitive (RFC 9112 §6.1) — reject, don't frame.
    try testing.expect(std.mem.startsWith(u8, runStream(null, "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, gzip\r\n\r\n", &out_buf), "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expect(std.mem.startsWith(u8, runStream(null, "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, chunked\r\n\r\n", &out_buf), "HTTP/1.1 400 Bad Request\r\n"));
    // Absolute-form is accepted, and its authority wins over Host (RFC 9112
    // §3.2.2, §3.3); a scheme this server does not speak, or no authority,
    // is still 400. A Host that DISAGREES with the authority is a client
    // protocol violation (§3.2.2: the two MUST be identical) and a
    // host-confusion vector — rejected, so a handler reading `header("host")`
    // can never see a value the routing layer ignored.
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET http://x/hello HTTP/1.1\r\nHost: x\r\n\r\n", &out_buf), "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET http://x/hello HTTP/1.1\r\nHost: other\r\n\r\n", &out_buf), "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET ftp://x/hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf), "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET http:///hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf), "HTTP/1.1 400 Bad Request\r\n"));
    // "*" is for OPTIONS alone (§3.2.4).
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET * HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf), "HTTP/1.1 400 Bad Request\r\n"));
    // A 1.0 client gets no 100 Continue (RFC 9110 §10.1.1).
    try testing.expect(std.mem.find(u8, runStream(null, "POST /echo HTTP/1.0\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi", &out_buf), "100 Continue") == null);
    const long_head = "GET / HTTP/1.1\r\nHost: t\r\nX-Big: " ++ (strRepeat("a", 2000)) ++ "\r\n\r\n";
    try testing.expect(std.mem.startsWith(u8, runStream(null, long_head, &out_buf), "HTTP/1.1 431 Request Header Fields Too Large\r\n"));
}

test "serveStream: a body whose framing failed is the client's fault: 400, not 500; a handler's own failure stays 500" {
    const wires = [_][]const u8{
        // Content-Length cut short by the end of the stream.
        "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\nabc",
        // A chunk cut short, and a chunked body that just ends.
        "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nabc",
        "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
        // A refused chunk size and a missing CRLF after the chunk data.
        "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n",
        // A trailer section past its cap (one line of 33 KiB).
        "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: " ++ strRepeat("a", 33 * 1024) ++ "\r\n\r\n",
    };
    for (wires) |wire| {
        for ([_]?u64{ null, 1024 }) |cap| { // plain chunked and `Capped`
            if (cap != null and std.mem.find(u8, wire, "chunked") == null) continue;
            var out_buf: [4096]u8 = undefined;
            const got = runStreamWith(.{ .max_body_bytes = cap }, null, wire, &out_buf);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 Bad Request\r\n"));
            try testing.expect(std.mem.find(u8, got, "Connection: close\r\n") != null);
        }
    }
    // Negative controls: the same bodies, well framed, are served; a handler
    // that fails over a well-framed body is a 500.
    var out_buf: [4096]u8 = undefined;
    var got = runStream(null, "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
    got = runStream(null, "POST /overcap?x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 "));
}

test "serveStream: handler error → clean 500, keep-alive survives" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    const got = runStream(&hits, "GET /fail HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 Internal Server Error\r\n"));
    // The partial body and headers staged before the error were dropped.
    try testing.expect(std.mem.find(u8, got, "partial") == null);
    try testing.expect(std.mem.find(u8, got, "X-Dropped") == null);
    try testing.expect(std.mem.find(u8, got, "Internal Server Error\n") != null);
    // The connection stayed usable for the next request.
    try testing.expectEqual(@as(u32, 2), hits.load(.monotonic));
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nhello"));
}

test "serveStream: error_headers go on the server's own 4xx/5xx answers, not on handler responses" {
    const extra = [_]http.Header{
        .{ .name = "X-Content-Type-Options", .value = "nosniff" },
        .{ .name = "Content-Security-Policy", .value = "default-src 'none'" },
        .{ .name = "Content-Type", .value = "text/html" }, // managed: skipped
        .{ .name = "Bad Name", .value = "x" }, // not a token: skipped
        .{ .name = "X-Bad-Value", .value = "a\r\nInjected: 1" }, // not a field value: skipped
    };
    var out_buf: [4096]u8 = undefined;
    // A request-refused answer (400: no Host).
    const refused = runStreamWith(.{ .error_headers = &extra }, null, "GET / HTTP/1.1\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 400 Bad Request\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "X-Content-Type-Options: nosniff\r\n" ++
        "Content-Security-Policy: default-src 'none'\r\n" ++
        "Content-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\n" ++
        "Bad Request\n", refused);
    // The 500 that replaces a failed handler's response.
    const failed = runStreamWith(.{ .error_headers = &extra }, null, "GET /fail HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, failed, "HTTP/1.1 500 Internal Server Error\r\n"));
    try testing.expect(std.mem.find(u8, failed, "\r\nX-Content-Type-Options: nosniff\r\n") != null);
    try testing.expect(std.mem.find(u8, failed, "\r\nContent-Security-Policy: default-src 'none'\r\n") != null);
    try testing.expect(std.mem.find(u8, failed, "text/html") == null);
    try testing.expect(std.mem.find(u8, failed, "Injected") == null);
    // A handler's own response is the handler's (and its middleware's).
    const ok = runStreamWith(.{ .error_headers = &extra }, null, "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, ok, "nosniff") == null);
}

test "serveStream: error_headers cap counts usable entries only" {
    var extra: [40]http.Header = undefined;
    var names: [40][8]u8 = undefined;
    extra[0] = .{ .name = "Server", .value = "x" }; // skipped, not counted
    for (extra[1..], names[1..], 1..) |*h, *nb, i| h.* = .{ .name = std.mem.print(nb, "X-H{d}", .{i}) catch unreachable, .value = "1" };
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .error_headers = &extra }, null, "GET / HTTP/1.1\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, got, "\r\nX-H32: 1\r\n") != null);
    try testing.expect(std.mem.find(u8, got, "\r\nX-H33: 1\r\n") == null);
    try testing.expect(std.mem.find(u8, got, "Server: x") == null);
}

test "serveStream: explicit Content-Length responses" {
    var out_buf: [4096]u8 = undefined;
    // Declared and delivered within the buffer.
    try testing.expect(std.mem.endsWith(u8, runStream(null, "GET /declared HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf), "Content-Length: 5\r\n\r\n12345"));
    // Declared and streamed past the buffer (identity framing, no chunking).
    const ident = runStream(null, "GET /identbig HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, ident, "Content-Length: 87\r\n") != null);
    try testing.expect(std.mem.find(u8, ident, "Transfer-Encoding") == null);
    try testing.expect(std.mem.endsWith(u8, ident, "\r\n\r\n" ++ big_body));
}

test "serveStream: broken declared Content-Length closes the connection" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    // Under-delivery is caught before the head is sent → 500 + close.
    const short = runStream(&hits, "GET /short HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, short, "HTTP/1.1 500 Internal Server Error\r\n"));
    try testing.expectEqual(@as(u32, 1), hits.load(.monotonic)); // pipelined request dropped

    // Over-delivery mid-stream: head already sent → connection just dies.
    hits = .init(0);
    const over = runStream(&hits, "GET /overrun HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, over, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.endsWith(u8, over, "Content-Length: 5\r\n\r\n")); // no body followed
    try testing.expectEqual(@as(u32, 1), hits.load(.monotonic));
}

test "serveStream: HTTP/1.0 gets identity-until-close instead of chunked" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /big HTTP/1.0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.find(u8, got, "Connection: close\r\n") != null);
    try testing.expect(std.mem.find(u8, got, "Transfer-Encoding") == null);
    try testing.expect(std.mem.find(u8, got, "Content-Length") == null);
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n" ++ big_body));
}

test "serveStream: HTTP/1.0 keep-alive persists with a known length, closes without one (RFC 9112 §9.3)" {
    var out_buf: [8192]u8 = undefined;
    // Opted in, fixed length: the head says so and the next request is served.
    const kept = runStream(null, "GET /hello HTTP/1.0\r\nConnection: keep-alive\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, kept, "HTTP/1.1 200 OK\r\n"));
    const first_end = std.mem.find(u8, kept, "\r\n\r\n").?;
    try testing.expect(std.mem.find(u8, kept[0..first_end], "Connection: keep-alive\r\n") != null);
    try testing.expect(std.mem.find(u8, kept[0..first_end], "Content-Length: ") != null);
    // Opted in, but the body outgrows the buffer with no declared length: an
    // HTTP/1.0 body can only end at the close, so the connection closes.
    var out_buf2: [8192]u8 = undefined;
    const closed = runStream(null, "GET /big HTTP/1.0\r\nConnection: keep-alive\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf2);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, closed, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.find(u8, closed, "Connection: close\r\n") != null);
    try testing.expect(std.mem.find(u8, closed, "keep-alive") == null);
    // Not opted in: closes as before, and `close` beats `keep-alive`.
    for ([_][]const u8{ "", "Connection: keep-alive, close\r\n" }) |conn| {
        var out_buf3: [8192]u8 = undefined;
        var wire_buf: [256]u8 = undefined;
        const wire = try std.mem.print(&wire_buf, "GET /hello HTTP/1.0\r\n{s}\r\nGET /hello HTTP/1.1\r\nHost: t\r\n\r\n", .{conn});
        const once = runStream(null, wire, &out_buf3);
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, once, "HTTP/1.1 200 OK\r\n"));
        try testing.expect(std.mem.find(u8, once, "Connection: close\r\n") != null);
    }
}

test "addHeader repeats, delHeader removes every line, getHeader reads the first; managed names never repeat" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /hdrs HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, got, "Vary: Accept\r\nvary: Origin\r\n") != null);
    try testing.expect(std.mem.find(u8, got, "X-Gone") == null);
    try testing.expect(std.mem.find(u8, got, "X-First: Accept\r\n") != null);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "Content-Length: 2\r\n"));
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nok"));
}

test "addHeader: same validation and budget as setHeader, and a refused pair leaves the budget as it was" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try testing.expectError(error.InvalidHeader, rw.addHeader("X-A", "a\r\nInjected: 1"));
    try testing.expectError(error.InvalidHeader, rw.addHeader("Bad Name", "v"));
    const before = rw.header_buf_len;
    var big: [header_copy_bytes]u8 = @splat('x');
    try testing.expectError(error.HeaderBytesExhausted, rw.addHeader("X-Big", &big));
    try testing.expectEqual(before, rw.header_buf_len);
    for (0..max_response_headers) |_| try rw.addHeader("X-N", "1");
    try testing.expectError(error.TooManyHeaders, rw.addHeader("X-N", "1"));
    try rw.delHeader("x-n");
    try rw.addHeader("X-N", "again");
    try testing.expectEqualStrings("again", rw.getHeader("x-n").?);
    try rw.end();
    try testing.expectError(error.HeadersSent, rw.addHeader("X-Late", "1"));
    try testing.expectError(error.HeadersSent, rw.delHeader("X-N"));
}

test "delHeader: Content-Length forgets the declared length, Trailer withdraws the declared trailers" {
    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try rw.setHeader("Content-Length", "99");
    try rw.delHeader("Content-Length");
    try rw.declareTrailers(&.{"X-Sum"});
    try rw.delHeader("trailer");
    try testing.expectError(error.TrailerNotDeclared, rw.setTrailer("X-Sum", "1"));
    try rw.writeAll("abc");
    try rw.end();
    try testing.expect(std.mem.find(u8, out.buffered(), "Content-Length: 3\r\n") != null);
    try testing.expect(std.mem.find(u8, out.buffered(), "Trailer") == null);
}

test "BodyLimit: under, exactly at and over the cap; a declared length over it never invites the body" {
    var out_buf: [4096]u8 = undefined;
    // Under and exactly at the cap: echoed, the connection stays open.
    for ([_][]const u8{ "1234567", "12345678" }) |b| {
        var wire_buf: [256]u8 = undefined;
        const wire = try std.mem.print(&wire_buf, "POST /limit8 HTTP/1.1\r\nHost: t\r\nContent-Length: {d}\r\n\r\n{s}GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{ b.len, b });
        const got = runStream(null, wire, &out_buf);
        try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 200 OK"));
        try testing.expect(std.mem.find(u8, got, b) != null);
    }
    // Chunked over the cap: the handler's 413, then the connection closes.
    const chunked = runStream(null, "POST /limit8 HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "5\r\n12345\r\n5\r\n67890\r\n0\r\n\r\nGET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, chunked, "HTTP/1.1 413 "));
    try testing.expect(std.mem.find(u8, chunked, "Connection: close\r\n") != null);
    try testing.expect(std.mem.find(u8, chunked, "12345") == null); // nothing past the cap echoed
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, chunked, "HTTP/1.1 "));
    // Declared over the cap with Expect: 100-continue: refused, never invited.
    var out_buf2: [4096]u8 = undefined;
    const declared = runStream(null, "POST /limit8 HTTP/1.1\r\nHost: t\r\nContent-Length: 9\r\nExpect: 100-continue\r\n\r\n", &out_buf2);
    try testing.expect(std.mem.startsWith(u8, declared, "HTTP/1.1 413 "));
    try testing.expect(std.mem.find(u8, declared, "100 Continue") == null);
}

test "Request.basicAuth and headerAll through serveStream" {
    var out_buf: [4096]u8 = undefined;
    const ok = runStream(null, "GET /whoami HTTP/1.1\r\nHost: t\r\nAuthorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.endsWith(u8, ok, "\r\n\r\nAladdin|open sesame"));
    var out_buf2: [4096]u8 = undefined;
    const no = runStream(null, "GET /whoami HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer x\r\nConnection: close\r\n\r\n", &out_buf2);
    try testing.expect(std.mem.startsWith(u8, no, "HTTP/1.1 401 "));
    try testing.expect(std.mem.find(u8, no, "X-Content-Type-Options: nosniff\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, no, "who?\n"));
    var out_buf3: [4096]u8 = undefined;
    const vals = runStream(null, "GET /vals HTTP/1.1\r\nHost: t\r\nX-V: a\r\nX-Other: z\r\nx-v: b, c\r\nConnection: close\r\n\r\n", &out_buf3);
    try testing.expect(std.mem.endsWith(u8, vals, "[a][b, c]"));
}

/// Records `on_error` events for the tests (`h2_server` has its own).
const ErrorLogForTest = struct {
    events: [8]struct { kind: ErrorKind, err: ?anyerror, status: u16 } = undefined,
    n: usize = 0,

    fn record(ctx: ?*anyopaque, kind: ErrorKind, err: ?anyerror, status: u16, _: ?net.IpAddress) void {
        const log: *ErrorLogForTest = @ptrCast(@alignCast(ctx.?));
        if (log.n == log.events.len) return;
        log.events[log.n] = .{ .kind = kind, .err = err, .status = status };
        log.n += 1;
    }
};

test "on_error: a handler error, a refused request and an over-cap body are reported once each; success is silent" {
    var log: ErrorLogForTest = .{};
    var out_buf: [8192]u8 = undefined;
    const tw: StreamTweaks = .{ .on_error = ErrorLogForTest.record, .on_error_ctx = &log, .max_body_bytes = 4 };
    _ = runStreamWith(tw, null, "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /fail HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(usize, 1), log.n);
    try testing.expectEqual(ErrorKind.handler_failed, log.events[0].kind);
    try testing.expectEqual(@as(?anyerror, error.Boom), log.events[0].err);
    try testing.expectEqual(@as(u16, 500), log.events[0].status);

    log = .{};
    _ = runStreamWith(tw, null, "GET / HTTP/1.1\r\n\r\n", &out_buf); // no Host on 1.1
    try testing.expectEqual(@as(usize, 1), log.n);
    try testing.expectEqual(ErrorKind.request_refused, log.events[0].kind);
    try testing.expectEqual(@as(u16, 400), log.events[0].status);

    log = .{};
    _ = runStreamWith(tw, null, "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n123456789\r\n0\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(usize, 1), log.n);
    try testing.expectEqual(ErrorKind.request_refused, log.events[0].kind);
    try testing.expectEqual(@as(u16, 413), log.events[0].status);

    log = .{};
    _ = runStreamWith(tw, null, "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(usize, 0), log.n);
}

test "ResponseWriter: standalone against any writer (no socket, no loop)" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    rw.setStatus(201);
    try rw.setHeader("X-Id", "42");
    try rw.setHeader("X-Id", "43"); // replaces
    try rw.writeAll("created");
    try rw.end();
    try rw.end(); // idempotent
    try testing.expectEqualStrings("HTTP/1.1 201 Created\r\n" ++
        "X-Id: 43\r\n" ++
        "Content-Length: 7\r\n" ++
        "\r\n" ++
        "created", out.buffered());
}

test "ResponseWriter: header validation and managed headers" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try testing.expectError(error.InvalidHeader, rw.setHeader("Content-Length", "12x"));
    try rw.setHeader("Transfer-Encoding", "chunked"); // managed → dropped
    try rw.setHeader("Connection", "close"); // managed → close flag
    try testing.expect(rw.connectionMustClose());
    try rw.end();
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", out.buffered());
    try testing.expectError(error.HeadersSent, rw.setHeader("X-Late", "1"));
}

test "ResponseWriter: setHeaderStatic — replace both ways, no header_buf spend" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try rw.setHeaderStatic("X-Static", "one");
    try testing.expectEqual(@as(usize, 0), rw.header_buf_len); // rodata slice, nothing copied
    try rw.setHeader("x-static", "two"); // dynamic replaces static
    try rw.setHeaderStatic("X-Static", "three"); // static replaces dynamic
    try rw.setHeaderStatic("Cache-Control", "no-store");
    try rw.end();
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "X-Static: three\r\n" ++
        "Cache-Control: no-store\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", out.buffered());
    try testing.expectError(error.HeadersSent, rw.setHeaderStatic("X-Late", "1"));
}

test "ResponseWriter: setHeaderBorrowed — HeaderValue checked once, lent not copied, replaces like setHeaderStatic" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    var held: [24]u8 = "Bearer realm=\"api\"".* ++ @as([6]u8, @splat(' '));
    const v = try ResponseWriter.HeaderValue.init(held[0..18]);
    try rw.setHeader("www-authenticate", "old");
    try rw.setHeaderBorrowed("WWW-Authenticate", v); // replaces the dynamic one
    try testing.expectEqual(@as(usize, "www-authenticate".len + "old".len), rw.header_buf_len); // nothing more copied
    try rw.end();
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "WWW-Authenticate: Bearer realm=\"api\"\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", out.buffered());
    try testing.expectError(error.HeadersSent, rw.setHeaderBorrowed("X-Late", v));
}

test "ResponseWriter: SP and HTAB around a value are taken off, whichever call brought it" {
    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try rw.setHeader("X-A", " \t a\tb \t");
    try rw.setHeader("X-B", "\t ");
    try rw.addHeader("X-A", "c ");
    try rw.addSetCookie("\tn=1");
    try rw.setHeaderStatic("X-C", " s\t");
    try rw.setHeaderBorrowed("X-D", try .init(" l"));
    // The store holds what goes out, not what was given.
    try testing.expectEqual(@as(usize, "X-Aa\tbX-BX-Acn=1".len), rw.header_buf_len);
    // What `getHeader` gives may be set again, in place too.
    try rw.setHeader("X-B", " x ");
    try rw.setHeader("X-B", rw.getHeader("X-B").?);
    // One side is enough.
    for ([_][]const u8{ " x", "x\t" }) |v| {
        try rw.setHeader("X-B", v);
        try testing.expectEqualStrings("x", rw.getHeader("X-B").?);
    }
    try rw.setHeader("Content-Length", " 2 ");
    try testing.expectError(error.InvalidHeader, rw.setHeader("X-E", " \r\n"));
    try rw.writeAll("ok");
    try rw.end();
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "X-A: a\tb\r\n" ++
        "X-B: x\r\n" ++
        "X-A: c\r\n" ++
        "Set-Cookie: n=1\r\n" ++
        "X-C: s\r\n" ++
        "X-D: l\r\n" ++
        "Content-Length: 2\r\n" ++
        "\r\nok", out.buffered());

    out = .fixed(&out_buf);
    rw = .init(&out, &body_buf, &chunk_buf, .{});
    try rw.declareTrailers(&.{"X-Sum"});
    try rw.writeAll("ok");
    try rw.setTrailer("X-Sum", "\t3 ");
    try rw.end();
    try testing.expect(std.mem.endsWith(u8, out.buffered(), "\r\n0\r\nX-Sum: 3\r\n\r\n"));

    var it = usableErrorHeaders(&.{.{ .name = "X-F", .value = " v " }});
    try testing.expectEqualStrings("v", it.next().?.value);
}

test "validHeaderValue / HeaderValue.init: CR, LF, NUL and control bytes refused at every position and length 0..40" {
    // The 16-byte vector chunks and the byte tail both see every bad byte.
    var buf: [40]u8 = undefined;
    for (0..buf.len + 1) |len| {
        @memset(buf[0..len], 'a');
        try testing.expect(validHeaderValue(buf[0..len]));
        for (0..len) |at| {
            for ("\r\n\x00\x01\x1f\x7f") |bad| {
                buf[at] = bad;
                try testing.expect(!validHeaderValue(buf[0..len]));
                try testing.expectError(error.InvalidHeader, ResponseWriter.HeaderValue.init(buf[0..len]));
                buf[at] = 'a';
            }
        }
    }
}

test "ResponseWriter: setHeaderStatic hits the same table limit as setHeader" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    inline for (0..max_response_headers) |i| {
        try rw.setHeaderStatic(std.fmt.comptimePrint("X-N{d}", .{i}), "v");
    }
    try testing.expectError(error.TooManyHeaders, rw.setHeaderStatic("X-Over", "v"));
    try rw.setHeaderStatic("X-N7", "replaced"); // replace still works at the limit
}

/// The handler half of the dead-frame test below: build a header name, a
/// header value, a `Set-Cookie` and a trailer in buffers that die with THIS
/// frame — the obvious way to write a handler — and return.
///
/// A separate `noinline` function, not a block inside the test, and that is
/// the whole point. A block scope does not free anything: Zig gives each
/// local its own slot for the enclosing function's entire body in Debug, so a
/// later local never lands on the "dead" buffer and the borrowed-slice bug
/// stays invisible. Only a returned frame is really reusable.
noinline fn setFromDeadFrame(rw: *ResponseWriter) !void {
    var scratch: [128]u8 = undefined;
    @memset(&scratch, 'v');
    const name = try std.mem.print(scratch[0..16], "X-Doomed-{d}", .{7});
    try rw.setHeader(name, scratch[16..64]);

    var cookie_buf: [64]u8 = undefined;
    try rw.addSetCookie(try std.mem.print(&cookie_buf, "sid={d}; Path=/", .{4242}));

    var tname_buf: [32]u8 = undefined;
    var tval_buf: [32]u8 = undefined;
    const tname = try std.mem.print(&tname_buf, "X-Rows-{d}", .{2});
    try rw.declareTrailers(&.{tname});
    try rw.setTrailer(tname, try std.mem.print(&tval_buf, "{d}", .{987654}));
}

/// Reuse the frame `setFromDeadFrame` just left, the way the next call down
/// the stack would have. Bigger than that frame so it covers every slot in
/// it, and `noinline` + `doNotOptimizeAway` so neither the call nor the
/// stores can be optimized out.
noinline fn clobberDeadFrame() void {
    var scratch: [2048]u8 = undefined;
    @memset(&scratch, '#');
    std.mem.doNotOptimizeAway(&scratch);
}

test "ResponseWriter: header, cookie and trailer bytes survive the caller's dead frame" {
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});

    // The bug this guards: `writeHead` runs inside `end()`, and both servers
    // call `end()` AFTER the handler returns — so a value formatted into the
    // handler's stack frame was read once that frame was gone. Reproduced
    // here with no server at all: `setFromDeadFrame` IS the handler, and the
    // clobber is what the next stack user would have written over it.
    try setFromDeadFrame(&rw);
    clobberDeadFrame();

    try rw.writeAll("body");
    try rw.end();
    const wire = out.buffered();

    // Header name AND value, the cookie, and the trailer — every byte that
    // went through the copy store, read back off the wire after its source
    // was overwritten.
    try testing.expect(std.mem.find(u8, wire, "X-Doomed-7: " ++ strRepeat("v", 48) ++ "\r\n") != null);
    try testing.expect(std.mem.find(u8, wire, "Set-Cookie: sid=4242; Path=/\r\n") != null);
    try testing.expect(std.mem.find(u8, wire, "Trailer: X-Rows-2\r\n") != null);
    try testing.expect(std.mem.find(u8, wire, "X-Rows-2: 987654\r\n") != null);
    // …and not one byte of the clobber pattern anywhere on it.
    try testing.expect(std.mem.find(u8, wire, "#") == null);
}

/// Spend the copy store down to exactly `leave` free bytes, in one header, so
/// the arithmetic in the tests below is exact rather than approximate.
fn spendCopyStore(rw: *ResponseWriter, leave: usize) !void {
    var pad: [header_copy_bytes]u8 = undefined;
    @memset(&pad, 'x');
    const name = "X-Pad";
    try rw.setHeader(name, pad[0 .. header_copy_bytes - name.len - leave]);
}

test "ResponseWriter: a REJECTED header returns its name's bytes to the budget" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});

    try spendCopyStore(&rw, 50);

    // `putHeader` dupes the name and THEN the value. This pair does not fit
    // (8 + 60 > 50), so it is refused — but the 8 bytes of name were already
    // committed to a bump allocator that never rewinds, and stayed spent.
    var value: [60]u8 = undefined;
    @memset(&value, 'v');
    try testing.expectError(error.HeaderBytesExhausted, rw.setHeader("X-Reject", &value));

    // The budget must be exactly as it was: a header costing all 50 remaining
    // bytes still fits. Before the rewind only 42 were left and this failed —
    // asking for a header and being refused made the response smaller.
    var v2: [47]u8 = undefined;
    @memset(&v2, 'w');
    try rw.setHeader("X-Y", &v2);
}

test "ResponseWriter: a replaced header reuses its own copy when the new value fits (no second spend)" {
    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try rw.setHeader("X-A", "aaaaaaaa");
    try rw.setHeader("X-B", "bbbb");
    const used = rw.header_buf_len;
    // A respelled name right after another header's copy (X-A's value ends
    // where X-B's name begins): adjacent is not shared.
    try rw.setHeader("x-b", "BBBB");
    try testing.expectEqual(used, rw.header_buf_len);
    try testing.expectEqualStrings("x-b", rw.headers[1].name);
    // Not the last copy, shorter: rewritten where it was, nothing appended.
    try rw.setHeader("X-A", "zz");
    try testing.expectEqual(used, rw.header_buf_len);
    // Same length, other spelling of the name: the name is rewritten too.
    try rw.setHeader("x-a", "yy");
    try testing.expectEqual(used, rw.header_buf_len);
    try testing.expectEqualStrings("x-a", rw.headers[0].name);
    // Not the last copy and longer: appended (name and value), as before.
    try rw.setHeader("X-A", "ccccccccc");
    try testing.expectEqual(used + "X-A".len + "ccccccccc".len, rw.header_buf_len);
    // Its own bytes passed back (a trimmed `getHeader`): an overlapping move.
    try rw.setHeader("X-A", rw.getHeader("X-A").?[3..]);
    try testing.expectEqual(used + "X-A".len + "cccccc".len, rw.header_buf_len);
    // An empty copy at the end of the store grows in place.
    try rw.setHeader("X-E", "");
    const before_e = rw.header_buf_len;
    try rw.setHeader("X-E", "eee");
    try testing.expectEqual(before_e + 3, rw.header_buf_len);
    try rw.end();
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "X-A: cccccc\r\n" ++
        "x-b: BBBB\r\n" ++
        "X-E: eee\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", out.buffered());
}

test "ResponseWriter: replacing the LAST copy moves the store end both ways, and a too-long one changes nothing" {
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try rw.setHeader("X-B", "bbbb");
    // The whole remaining budget in one header: before 2026-11-17 setting it
    // again, even to the same length, was `HeaderBytesExhausted`.
    const room = header_copy_bytes - "X-Pad".len - "X-B".len - "bbbb".len;
    const first: [header_copy_bytes]u8 = @splat('p');
    try rw.setHeader("X-Pad", first[0..room]);
    try testing.expectEqual(@as(usize, header_copy_bytes), rw.header_buf_len);
    const pad: [header_copy_bytes]u8 = @splat('q');
    try rw.setHeader("X-Pad", pad[0..room]);
    try testing.expectEqualStrings(pad[0..room], rw.getHeader("X-Pad").?);
    try testing.expectEqual(@as(usize, header_copy_bytes), rw.header_buf_len);
    // Shrinking the last copy gives the bytes back...
    try rw.setHeader("X-Pad", "short");
    const after_short = header_copy_bytes - room + "short".len;
    try testing.expectEqual(after_short, rw.header_buf_len);
    try rw.setHeader("X-C", "c");
    // ...and the last copy (now X-C) may grow up to the end of the store.
    const c_room = header_copy_bytes - after_short - "X-C".len;
    try rw.setHeader("X-C", pad[0..c_room]);
    try testing.expectEqual(@as(usize, header_copy_bytes), rw.header_buf_len);
    // One byte more is refused and leaves the entry and the store as they were.
    try testing.expectError(error.HeaderBytesExhausted, rw.setHeader("X-C", pad[0 .. c_room + 1]));
    try testing.expectEqual(@as(usize, header_copy_bytes), rw.header_buf_len);
    try testing.expectEqual(c_room, rw.getHeader("X-C").?.len);
    try testing.expectEqualStrings("short", rw.getHeader("X-Pad").?);
    try testing.expectEqualStrings("bbbb", rw.getHeader("X-B").?);
}

test "ResponseWriter: a replaced header whose bytes another entry borrows, or that was never copied, is appended" {
    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try rw.setHeader("X-A", "shared-bytes");
    // `X-L` is lent the copy of `X-A`'s value (and its name's bytes, below):
    // rewriting either in place would change `X-L` behind its back.
    try rw.setHeaderBorrowed("X-L", try ResponseWriter.HeaderValue.init(rw.getHeader("X-A").?));
    var used = rw.header_buf_len;
    try rw.setHeader("X-A", "other");
    try testing.expectEqual(used + "X-A".len + "other".len, rw.header_buf_len);
    // A name lent the same way blocks a respelled name the same way.
    try rw.setHeader("X-N", "nn");
    const name_copy = rw.headers[rw.headers_len - 1].name;
    try rw.setHeaderBorrowed("X-M", try ResponseWriter.HeaderValue.init(name_copy));
    used = rw.header_buf_len;
    try rw.setHeader("x-n", "mm");
    try testing.expectEqual(used + "x-n".len + "mm".len, rw.header_buf_len);
    // A static value was never copied: its replacement is a plain append.
    try rw.setHeaderStatic("X-S", "static");
    used = rw.header_buf_len;
    try rw.setHeader("X-S", "s");
    try testing.expectEqual(used + "X-S".len + "s".len, rw.header_buf_len);
    // A static NAME over a copied value (borrowed out of an orphaned copy):
    // a respelled name has no copy to rewrite, so the pair is appended.
    try rw.setHeaderBorrowed("X-T", try ResponseWriter.HeaderValue.init(rw.header_buf[0..3]));
    used = rw.header_buf_len;
    try rw.setHeader("x-t", "t");
    try testing.expectEqual(used + "x-t".len + "t".len, rw.header_buf_len);
    // The same spelling over a static name needs no name copy: the value is
    // rewritten where it lies (the orphaned bytes again), nothing appended.
    try rw.setHeaderBorrowed("X-U", try ResponseWriter.HeaderValue.init(rw.header_buf[0..3]));
    used = rw.header_buf_len;
    try rw.setHeader("X-U", "u");
    try testing.expectEqual(used, rw.header_buf_len);
    // Bytes past the used end of the store are not a copy: a value lent from
    // there (a shrunk tail's old bytes) is replaced by an append, else the
    // next copy would overwrite it.
    try rw.setHeader("X-V", "vvvv");
    try rw.setHeader("X-V", "");
    const gone = rw.header_buf_len;
    try rw.setHeaderBorrowed("X-W", try ResponseWriter.HeaderValue.init(rw.header_buf[gone..][0..4]));
    try rw.setHeader("X-W", "wxyz");
    try testing.expectEqual(gone + "X-W".len + "wxyz".len, rw.header_buf_len);
    try rw.setHeader("X-Z", "1234567");
    try testing.expectEqualStrings("wxyz", rw.getHeader("X-W").?);
    try rw.end();
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "X-A: other\r\n" ++
        "X-L: shared-bytes\r\n" ++
        "x-n: mm\r\n" ++
        "X-M: X-N\r\n" ++
        "X-S: s\r\n" ++
        "x-t: t\r\n" ++
        "X-U: u\r\n" ++
        "X-V: \r\n" ++
        "X-W: wxyz\r\n" ++
        "X-Z: 1234567\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n", out.buffered());
}

test "declareTrailers: byte exhaustion is reported as such, not as TooManyTrailers" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});

    // Five free bytes: far below the count limit (8 trailers), far below the
    // 10 bytes `Trailer: X-T` needs in the copy store. The caller declared
    // ONE trailer, so `TooManyTrailers` would be a lie about which limit it
    // hit — and `TrailerError` carries `HeaderBytesExhausted` to say so.
    try spendCopyStore(&rw, 5);
    try testing.expectError(error.HeaderBytesExhausted, rw.declareTrailers(&.{"X-T"}));
}

test "declareTrailers: a REJECTED declaration does not widen the setTrailer allow-list" {
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});

    // `declareTrailer` advances `trailer_decl_len` and `declared_trailers_len`
    // BEFORE it re-registers the `Trailer` advert through `putHeader`, and that
    // call can fail on the copy-store budget. Without a rewind the counters
    // keep the name the call reported it had refused, and the damage is not
    // counter hygiene: `declaredTrailer` is what `setTrailer` uses as its
    // allow-list, so a trailer the response never advertised becomes emittable.
    // A trailer field sent without a `Trailer` advert is an RFC 9110 §6.6.2
    // violation, produced by a call that told the caller it had failed.
    try spendCopyStore(&rw, 5);
    try testing.expectError(error.HeaderBytesExhausted, rw.declareTrailers(&.{"X-T"}));

    try testing.expect(!rw.declaredTrailer("X-T"));
    try testing.expectError(error.TrailerNotDeclared, rw.setTrailer("X-T", "1"));

    // …and the response is not silently committed to chunked framing by a
    // declaration that failed: `end` picks chunked purely off
    // `declared_trailers_len` (`:2097`), so a stuck counter changes the wire
    // framing of a response with no trailers at all.
    try rw.writeAll("body");
    try rw.end();
    const wire = out.buffered();
    try testing.expect(std.mem.find(u8, wire, "X-T") == null);
    try testing.expect(std.mem.find(u8, wire, "Content-Length: 4\r\n") != null);
    try testing.expect(std.mem.find(u8, wire, "Transfer-Encoding: chunked") == null);
}

test "declareTrailers: a REJECTED declaration does not poison the advert of a later one" {
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});

    // The other counter, pinned separately. `trailer_decl_buf` holds the
    // generated advert text and every `declareTrailer` re-registers the WHOLE
    // string, so a name left in it by a failed call reappears in — and inflates
    // the cost of — every later advert.
    //
    // Budget: 40 free. "X-A" costs `Trailer`(7) + `X-A`(3) = 10, leaving 30.
    // The advert is the last copy in the store, so a re-declaration rewrites
    // it in place (since 2026-11-17) and its value may grow to 40 - 7 = 33.
    // The 30-char name needs len("X-A, " ++ name) = 35 > 33 and is refused.
    // "X-C" afterwards needs len("X-A, X-C") = 8 ≤ 33 and must succeed —
    // with the refused name still in the buffer it would need
    // len("X-A, X-0123456789012345678901234567, X-C") = 40 and fail too. The
    // remaining 25 bytes cover both `setTrailer` pairs (4 each).
    try spendCopyStore(&rw, 40);
    try rw.declareTrailer("X-A");
    try testing.expectError(
        error.HeaderBytesExhausted,
        rw.declareTrailer("X-0123456789012345678901234567"),
    );
    try rw.declareTrailer("X-C");

    try rw.setTrailer("X-A", "1");
    try rw.setTrailer("X-C", "3");
    try rw.writeAll("body");
    try rw.end();
    const wire = out.buffered();
    try testing.expect(std.mem.find(u8, wire, "Trailer: X-A, X-C\r\n") != null);
    try testing.expect(std.mem.find(u8, wire, "X-01234567890123456") == null);
}

test "header_copy_bytes: pinned by value, in both directions" {
    // The one existing test that spends this budget is written in terms of
    // `header_copy_bytes / 4` — it verifies the MECHANISM (a rejection
    // happens, the table survives it) and is blind to the VALUE. Measured:
    // 4096 → 2048 left http + cookies at 451/451, exit 0. Only 4096 → 16384
    // went red. So the constant was pinned upward by accident and not at all
    // downward, while it decides proxy-502-versus-relay and bounds
    // `cookies.max_set_cookie_bytes`.
    //
    // WHERE 4096 COMES FROM: RFC 6265 §6.1 obliges a user agent to accept at
    // least 4096 bytes per cookie, "as measured by the sum of the length of
    // the cookie's name, value, and attributes" — i.e. the length of a
    // `Set-Cookie` header VALUE. That is the largest single header value the
    // response builder must be able to carry, so the copy store is sized to
    // it. Note it is sized to the value ALONE: emitting a maximal conforming
    // cookie also costs the 10 bytes of the `Set-Cookie` header name, so a
    // 4096-byte cookie does not in fact fit in a 4096-byte store — which is
    // exactly what `cookies`' "an over-long cookie is refused, not truncated"
    // test observes at `max_set_cookie_bytes - 8`. Recorded, not silently
    // rounded up: growing this is a per-response memory decision.
    try testing.expectEqual(@as(usize, 4096), header_copy_bytes);
}

test "ResponseWriter: reset after the head is on the wire is refused, not asserted" {
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [16]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});

    // Outgrow the body buffer so the writer switches to chunked streaming and
    // puts the head on the wire from INSIDE the handler — the state a
    // consumer reaches by accident, not by hostile input.
    try rw.setHeader("X-First", "1");
    try rw.writeAll(strRepeat("a", 26));
    try testing.expect(rw.headSent());

    // The precondition must hold in every optimize mode. When it was
    // `std.debug.assert(!rw.sent_head)` this call was a no-op in ReleaseFast:
    // `reset` cleared `ended` and set `body = .buffering` but left
    // `sent_head` true, so the `end()` below called `writeHead` a SECOND
    // time and put a second complete status line + header block on the same
    // connection, leaving the chunked body above unterminated.
    // Deliberately captured rather than asserted here: the wire is checked
    // FIRST below, so that a regression is reported as the response-splitting
    // defect it is rather than as a missing error code.
    const reset_result = rw.reset();

    try rw.writeAll("bb");
    try rw.end();
    const wire = out.buffered();

    // The response-splitting property, asserted directly: exactly one status
    // line on this connection. This is the assertion that failed in
    // ReleaseFast before the signature change (it counted 2).
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, wire, "HTTP/1.1 200 OK\r\n"));
    // And the framing is intact: the chunked body is terminated exactly once.
    try testing.expect(std.mem.endsWith(u8, wire, "0\r\n\r\n"));
    // Only then the contract itself.
    try testing.expectError(error.HeadersSent, reset_result);
}

test "ResponseWriter: the copy store is bounded, and says so instead of truncating" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});

    // Copying bought a byte budget that storing slices did not have. A budget
    // nothing exercises is where a wrong constant hides, so spend it: values
    // just under a quarter of the store, four of which cannot fit alongside
    // their names.
    var big: [header_copy_bytes / 4]u8 = undefined;
    @memset(&big, 'x');
    try rw.setHeader("X-A", &big);
    try rw.setHeader("X-B", &big);
    try rw.setHeader("X-C", &big);
    try testing.expectError(error.HeaderBytesExhausted, rw.setHeader("X-D", &big));

    // Refused cleanly: the table is unchanged and the response still works.
    try testing.expectEqual(@as(usize, 3), rw.headers_len);
    try rw.setHeader("X-Small", "ok");
    try testing.expectEqual(@as(usize, 4), rw.headers_len);
}

test "ResponseWriter: header CR/LF/NUL + invalid name rejected (response-splitting guard)" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});

    // Values that would inject a header / split the response (reflected
    // Location redirect, echoed input, smuggled Set-Cookie).
    try testing.expectError(error.InvalidHeader, rw.setHeader("Location", "/next\r\nSet-Cookie: pwned=1"));
    try testing.expectError(error.InvalidHeader, rw.setHeader("X-Echo", "a\nb"));
    try testing.expectError(error.InvalidHeader, rw.setHeader("X-Echo", "a\rb"));
    try testing.expectError(error.InvalidHeader, rw.setHeader("X-Echo", "a\x00b"));
    // Names that are not RFC 9110 tokens.
    try testing.expectError(error.InvalidHeader, rw.setHeader("Bad Name", "x"));
    try testing.expectError(error.InvalidHeader, rw.setHeader("X:Y", "x"));
    try testing.expectError(error.InvalidHeader, rw.setHeader("X\r", "x"));
    try testing.expectError(error.InvalidHeader, rw.setHeader("", "x"));

    // A well-formed header still works — and the serialized bytes prove the
    // injected header/value never reached the wire.
    try rw.setHeader("X-Ok", "clean");
    try rw.writeAll("body");
    try rw.end();
    const wire = out.buffered();
    try testing.expect(std.mem.find(u8, wire, "Set-Cookie") == null);
    try testing.expect(std.mem.find(u8, wire, "pwned") == null);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "X-Ok: clean\r\n" ++
        "Content-Length: 4\r\n" ++
        "\r\n" ++
        "body", wire);
}

test "ResponseWriter: addSetCookie emits multiple Set-Cookie lines (Task 2)" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    // A plain header alongside two cookies — all three survive; the cookies
    // are NOT collapsed into one the way setHeader-replace would.
    try rw.setHeader("Content-Type", "text/plain");
    try rw.addSetCookie("sid=abc; HttpOnly");
    try rw.addSetCookie("theme=dark; Path=/");
    try rw.writeAll("ok");
    try rw.end();
    const wire = out.buffered();
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, wire, "Set-Cookie: "));
    try testing.expect(std.mem.find(u8, wire, "Set-Cookie: sid=abc; HttpOnly\r\n") != null);
    try testing.expect(std.mem.find(u8, wire, "Set-Cookie: theme=dark; Path=/\r\n") != null);
    try testing.expect(std.mem.find(u8, wire, "Content-Type: text/plain\r\n") != null);
    // setHeader for a non-cookie header still replaces (semantics unchanged).
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, wire, "Content-Type: "));
}

test "ResponseWriter: addSetCookie validates the value + head-sent guard (Task 2)" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    // Same response-splitting guard as setHeader: an injected CRLF (or bare
    // CR/LF/NUL) is refused, so a second Set-Cookie can never be smuggled in.
    try testing.expectError(error.InvalidHeader, rw.addSetCookie("x=1\r\nSet-Cookie: pwned=1"));
    try testing.expectError(error.InvalidHeader, rw.addSetCookie("x=1\n"));
    try testing.expectError(error.InvalidHeader, rw.addSetCookie("x=1\r"));
    try testing.expectError(error.InvalidHeader, rw.addSetCookie("x=1\x00"));
    // A clean cookie still works, and none of the rejected bytes reached the wire.
    try rw.addSetCookie("ok=1");
    try rw.end();
    const wire = out.buffered();
    try testing.expect(std.mem.find(u8, wire, "pwned") == null);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, wire, "Set-Cookie: "));
    // Once the head is on the wire it is too late.
    try testing.expectError(error.HeadersSent, rw.addSetCookie("late=1"));
}

test "request codec: standalone parse + body decode from fixed bytes" {
    var in: Reader = .fixed("POST /up?k=v HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "3\r\nabc\r\n0\r\n\r\n");
    var head_buf: [256]u8 = undefined;
    const head = try h1.RequestHead.parse(try h1.readHead(&in, &head_buf));
    try testing.expectEqualStrings("POST", head.method);
    try testing.expectEqualStrings("/up?k=v", head.target);
    try testing.expect(head.chunked);

    var scratch: [64]u8 = undefined;
    var body: RequestBody = .init(&head, &in, &scratch);
    var plain: [64]u8 = undefined;
    var w: Writer = .fixed(&plain);
    _ = try body.reader().streamRemaining(&w);
    try testing.expectEqualStrings("abc", w.buffered());
}

test "formatHttpDate" {
    var buf: [http_date_len]u8 = undefined;
    try testing.expectEqualStrings("Thu, 01 Jan 1970 00:00:00 GMT", formatHttpDate(0, &buf));
    try testing.expectEqualStrings("Sun, 06 Nov 1994 08:49:37 GMT", formatHttpDate(784111777, &buf));
    try testing.expectEqualStrings("Thu, 29 Feb 2024 00:00:00 GMT", formatHttpDate(1709164800, &buf));
    try testing.expectEqualStrings("Thu, 01 Jan 1970 00:00:00 GMT", formatHttpDate(-5, &buf)); // clamped
}

test "methodFromToken" {
    try testing.expectEqual(@as(?http.Method, .get), methodFromToken("GET"));
    try testing.expectEqual(@as(?http.Method, .delete), methodFromToken("DELETE"));
    try testing.expectEqual(@as(?http.Method, null), methodFromToken("get")); // case-sensitive
    try testing.expectEqual(@as(?http.Method, null), methodFromToken("BREW"));
}

// ── tests (offline — Phase 2.1 hardening) ───────────────────────────────────

test "serveStream: over-long request line → 414; limit is configurable" {
    var out_buf: [4096]u8 = undefined;
    const wire_bytes = "GET /" ++ (strRepeat("a", 100)) ++ " HTTP/1.1\r\nHost: t\r\n\r\n";
    try testing.expect(std.mem.startsWith(
        u8,
        runStreamWith(.{ .max_request_line_bytes = 64 }, null, wire_bytes, &out_buf),
        "HTTP/1.1 414 URI Too Long\r\n",
    ));
    // The same wire under a permissive limit routes normally (404 path).
    try testing.expect(std.mem.startsWith(
        u8,
        runStreamWith(.{ .max_request_line_bytes = 512 }, null, wire_bytes, &out_buf),
        "HTTP/1.1 404 Not Found\r\n",
    ));
}

test "serveStream: declared Content-Length over max_body_bytes → golden 413 before the handler" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .max_body_bytes = 16 }, &hits, "POST /drain HTTP/1.1\r\nHost: t\r\nContent-Length: 17\r\n\r\n" ++ (strRepeat("b", 17)), &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 413 Content Too Large\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Content-Length: 18\r\n" ++
        "Connection: close\r\n" ++
        "\r\n" ++
        "Content Too Large\n", got);
    try testing.expectEqual(@as(u32, 0), hits.load(.monotonic)); // handler never ran

    // Exactly at the limit passes.
    const ok = runStreamWith(.{ .max_body_bytes = 16 }, &hits, "POST /drain HTTP/1.1\r\nHost: t\r\nContent-Length: 16\r\n\r\n" ++ (strRepeat("b", 16)), &out_buf);
    try testing.expect(std.mem.endsWith(u8, ok, "drained 16"));
    try testing.expectEqual(@as(u32, 1), hits.load(.monotonic));
}

test "serveStream: chunked body over max_body_bytes → 413 while streaming, memory bounded" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    // 4 KiB of decoded body in 64-byte chunks — more than every serving
    // buffer combined (head 1 KiB + request-body 256 + response 64 + chunk
    // 128), so it can only be handled streaming; the cap fires long before
    // the wire ends and nothing is ever buffered whole.
    const chunk = comptime "40\r\n" ++ (strRepeat("x", 0x40)) ++ "\r\n";
    const wire_bytes = "POST /drain HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        (strRepeat(chunk, 64)) ++ "0\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n";
    const got = runStreamWith(.{ .max_body_bytes = 1024 }, &hits, wire_bytes, &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 413 Content Too Large\r\n"));
    // One response only — the connection closed, the pipelined request died.
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "HTTP/1.1"));
    try testing.expectEqual(@as(u32, 1), hits.load(.monotonic)); // handler ran; its read failed
}

test "serveStream: chunked body exactly at max_body_bytes passes; unread overrun closes" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    const chunk = comptime "40\r\n" ++ (strRepeat("x", 0x40)) ++ "\r\n";
    const exact = "POST /drain HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        (strRepeat(chunk, 16)) ++ "0\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    const got = runStreamWith(.{ .max_body_bytes = 1024 }, &hits, exact, &out_buf);
    try testing.expect(std.mem.find(u8, got, "drained 1024") != null);
    try testing.expectEqual(@as(u32, 2), hits.load(.monotonic)); // keep-alive survived

    // A handler that ignores an over-cap body still responds, but the
    // post-handler drain hits the cap → the connection closes.
    hits = .init(0);
    const unread = "POST /hello HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        (strRepeat(chunk, 64)) ++ "0\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n";
    const got2 = runStreamWith(.{ .max_body_bytes = 1024 }, &hits, unread, &out_buf);
    try testing.expect(std.mem.startsWith(u8, got2, "HTTP/1.1 200 OK\r\n"));
    try testing.expectEqual(@as(u32, 1), hits.load(.monotonic)); // pipelined request dropped
}

test "serveStream: peer address and request index reach the handler" {
    var out_buf: [4096]u8 = undefined;
    const wire_bytes = "GET /connmeta HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /connmeta HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";

    // Socket-free without a peer: null surfaces, the index still counts.
    const bare = runStream(null, wire_bytes, &out_buf);
    try testing.expect(std.mem.find(u8, bare, "none #0") != null);
    try testing.expect(std.mem.find(u8, bare, "none #1") != null);

    // With `StreamOptions.peer` the handler sees the address on every
    // request of the connection.
    const peer = net.IpAddress.parseIp4("192.0.2.7", 4242) catch unreachable;
    const with_peer = runStreamWith(.{ .peer = peer }, null, wire_bytes, &out_buf);
    try testing.expect(std.mem.find(u8, with_peer, "192.0.2.7:4242 #0") != null);
    try testing.expect(std.mem.find(u8, with_peer, "192.0.2.7:4242 #1") != null);
}

const StateLog = struct {
    saw: [8]ConnState = undefined,
    len: usize = 0,

    fn record(ctx: ?*anyopaque, peer: ?net.IpAddress, state: ConnState) void {
        _ = peer;
        const log: *StateLog = @ptrCast(@alignCast(ctx.?));
        if (log.len < log.saw.len) {
            log.saw[log.len] = state;
            log.len += 1;
        }
    }
};

test "serveStream: ConnState callback sees new→active→idle→active→closed" {
    var log: StateLog = .{};
    var out_buf: [4096]u8 = undefined;
    _ = runStreamWith(.{ .on_conn_state = StateLog.record, .on_conn_state_ctx = &log }, null, "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqualSlices(ConnState, &.{ .new, .active, .idle, .active, .closed }, log.saw[0..log.len]);
}

test "serveStream: Content-Length + Transfer-Encoding together → 400 (CL.TE smuggling guard)" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    // Both framings present → rejected before the handler, connection closes.
    const got = runStream(&hits, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expect(std.mem.find(u8, got, "Connection: close\r\n") != null);
    try testing.expectEqual(@as(u32, 0), hits.load(.monotonic)); // handler never ran
    // Header order reversed is rejected identically.
    const got2 = runStream(null, "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got2, "HTTP/1.1 400 Bad Request\r\n"));
}

test "serveStream: HTTP/1.0 with Transfer-Encoding → 400, never decoded as chunked (RFC 9112 §6.1)" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    const got = runStream(&hits, "POST /echo HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expectEqual(@as(u32, 0), hits.load(.monotonic));
}

test "serveStream: request path normalized + traversal-clamped before routing" {
    var out_buf: [4096]u8 = undefined;
    // `..` and `.` segments collapse; the normalized path routes to /hello.
    try testing.expect(std.mem.endsWith(u8, runStream(null, "GET /x/../hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf), "\r\n\r\nhello"));
    try testing.expect(std.mem.endsWith(u8, runStream(null, "GET /./hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf), "\r\n\r\nhello"));
    // A leading `..` is clamped at root (never escapes): `/../hello` → `/hello`.
    try testing.expect(std.mem.endsWith(u8, runStream(null, "GET /../hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf), "\r\n\r\nhello"));
    // Query survives normalization of the path half.
    const q = runStream(null, "GET /a/../hello?x=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, q, "X-Query: x=1\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, q, "\r\n\r\nhello"));
    // Already-normal routes are byte-for-byte unaffected (404 path).
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET /nope HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf), "HTTP/1.1 404 Not Found\r\n"));
    // ⭐ A dot that is not a dot SEGMENT does not make a path need
    // normalizing, and one that is still does even when the other is present.
    // This pins the predicate that decides whether the 8 KiB copy happens at
    // all: "/." appears in the second target and not the first.
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET /app.js HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf), "HTTP/1.1 404 Not Found\r\n"));
    try testing.expect(std.mem.endsWith(u8, runStream(null, "GET /app.js/../hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf), "\r\n\r\nhello"));
}

test "serveStream: a path past max_normalized_path is 414, one under it serves" {
    // The limit is the buffer the path is normalized in, and that buffer is
    // per-connection memory on any server that gives a connection its own
    // stack -- so the number is worth pinning rather than left to whoever next
    // reads the constant. `max_request_line_bytes` is a different and larger
    // limit; this one is the path half alone.
    //
    // Its own buffers, not `runStream`'s: that harness lends a 1 KiB head
    // buffer, so a 2 KiB path is refused as 431 before the path limit is ever
    // reached -- which is a true answer to a different question.
    const Case = struct {
        fn run(path_len: usize, out_buf: []u8) []const u8 {
            var wire: [max_normalized_path + 512]u8 = undefined;
            var w: Writer = .fixed(&wire);
            w.writeAll("GET /") catch unreachable;
            w.splatByteAll('a', path_len - 1) catch unreachable;
            w.writeAll(" HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n") catch unreachable;

            var in: Reader = .fixed(w.buffered());
            var out: Writer = .fixed(out_buf);
            var head_buf: [max_normalized_path + 512]u8 = undefined;
            var request_body_buf: [256]u8 = undefined;
            var response_body_buf: [64]u8 = undefined;
            var chunk_buf: [128]u8 = undefined;
            serveStream(.{
                .handler = testHandler,
                .server_name = "test",
                .now = .{ .epochSeconds = fixedEpoch },
                .max_request_line_bytes = null,
            }, &in, &out, .{
                .head = &head_buf,
                .request_body = &request_body_buf,
                .response_body = &response_body_buf,
                .chunk = &chunk_buf,
            });
            return out.buffered();
        }
    };
    var out_buf: [4096]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, Case.run(max_normalized_path + 1, &out_buf), "HTTP/1.1 414 "));
    // One inside the limit routes normally -- a 404 here, because the test
    // handler serves /hello and the point is that it ROUTED at all.
    try testing.expect(std.mem.startsWith(u8, Case.run(max_normalized_path, &out_buf), "HTTP/1.1 404 "));
}

test "serveStream: NUL / encoded-NUL in the path → 400" {
    var out_buf: [4096]u8 = undefined;
    // Percent-encoded NUL: the parser passes it, normalization rejects it.
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET /a%00b HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf), "HTTP/1.1 400 Bad Request\r\n"));
    // A raw NUL never even parses (control byte in the target) → 400.
    try testing.expect(std.mem.startsWith(u8, runStream(null, "GET /a\x00b HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf), "HTTP/1.1 400 Bad Request\r\n"));
}

test "serveStream: per-connection request cap closes the connection" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    // Cap = 2 over three pipelined requests: two are served, the second
    // carries Connection: close, and the third is never read.
    const three = strRepeat("GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", 3);
    const got = runStreamWith(.{ .max_requests_per_conn = 2 }, &hits, three, &out_buf);
    try testing.expectEqual(@as(u32, 2), hits.load(.monotonic));
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 200 OK\r\n"));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "Connection: close\r\n"));

    // Cap = 0 (unlimited): all three are served, none forced closed.
    hits = .init(0);
    const all = runStreamWith(.{ .max_requests_per_conn = 0 }, &hits, three, &out_buf);
    try testing.expectEqual(@as(u32, 3), hits.load(.monotonic));
    try testing.expect(std.mem.find(u8, all, "Connection: close") == null);
}

// ── tests (offline — Phase 2.2 gzip response compression) ───────────────────

test {
    _ = gzip; // pull in gzip.zig's negotiation/eligibility unit tests
    _ = h2s; // pull in the h2c serving-loop tests (Phase 3.1)
}

/// min_size below `small_json.len` so both the buffered and the streaming
/// paths engage with the tiny offline buffers.
const gz_on: Compression = .{ .min_size = 16 };

/// Parse a raw compressed response: expect 200 + `Content-Encoding: gzip`
/// + `Vary: Accept-Encoding` + chunked framing (no Content-Length), then
/// decode both layers and compare against the plain body.
fn expectGzipResponse(raw: []const u8, expected_body: []const u8) !void {
    var r: Reader = .fixed(raw);
    var head_buf: [1024]u8 = undefined;
    const res = try h1.ResponseHead.parse(try h1.readHead(&r, &head_buf));
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqualStrings("gzip", res.header("content-encoding").?);
    try testing.expectEqualStrings("Accept-Encoding", res.header("vary").?);
    try testing.expect(res.chunked); // streaming framing…
    try testing.expectEqual(@as(?u64, null), res.content_length); // …never a length

    // Chunked-decode to the compressed bytes…
    var cbuf: [128]u8 = undefined;
    var cr: h1.ChunkedReader = .init(&r, &cbuf);
    var compressed_buf: [4096]u8 = undefined;
    var cw: Writer = .fixed(&compressed_buf);
    _ = try cr.reader.streamRemaining(&cw);

    // …then gunzip and compare: exactly what the handler wrote.
    var zin: Reader = .fixed(cw.buffered());
    var dc: flate.Decompress = .init(&zin, .gzip, &.{});
    var plain_buf: [4096]u8 = undefined;
    var pw: Writer = .fixed(&plain_buf);
    _ = try dc.reader.streamRemaining(&pw);
    try testing.expectEqualStrings(expected_body, pw.buffered());
}

test "serveStream gzip: negotiated response compresses and round-trips (streaming path)" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on }, null, "GET /jsonbig HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    try expectGzipResponse(got, json_body);
    // Actually smaller on the wire — headers included — than the body alone.
    try testing.expect(got.len < json_body.len);
}

test "serveStream gzip: fully buffered body compresses too" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on }, null, "GET /json HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    try expectGzipResponse(got, small_json);
}

test "serveStream gzip: a 206 is never compressed, whatever Content-Range says (A1 http/staticfiles F6)" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on }, null, "GET /range206 HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    var r: Reader = .fixed(got);
    var head_buf: [1024]u8 = undefined;
    const res = try h1.ResponseHead.parse(try h1.readHead(&r, &head_buf));
    try testing.expectEqual(@as(u16, 206), res.status);
    try testing.expect(res.header("content-encoding") == null);
    // The identity ETag is untouched too — nothing here is a different
    // representation from what the strong tag was computed over.
    try testing.expectEqualStrings("\"strong-tag\"", res.header("etag").?);
    // Content-Range describes the IDENTITY body, and since nothing was
    // compressed, Content-Length framing (not chunked) proves the bytes on
    // the wire really are the plain ones the handler wrote.
    try testing.expectEqual(@as(?u64, small_json.len), res.content_length);
    try testing.expect(std.mem.endsWith(u8, got, small_json));
    // Positive control: the SAME content-type/body at 200 does compress —
    // this is specifically about status 206, not about the route.
    const identity_ok = runStreamWith(.{ .compression = gz_on }, null, "GET /jsonbig HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    try expectGzipResponse(identity_ok, json_body);
}

test "serveStream gzip: a strong ETag reaches the wire weak when the response is actually compressed (A1 http/staticfiles F6)" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on }, null, "GET /etagjson HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    var r: Reader = .fixed(got);
    var head_buf: [1024]u8 = undefined;
    const res = try h1.ResponseHead.parse(try h1.readHead(&r, &head_buf));
    try testing.expectEqualStrings("gzip", res.header("content-encoding").?);
    try testing.expectEqualStrings("W/\"strong-tag\"", res.header("etag").?);

    // Positive control: no Accept-Encoding -> identity body -> the SAME
    // handler-set value reaches the wire strong, untouched.
    const identity = runStreamWith(.{ .compression = gz_on }, null, "GET /etagjson HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    var r2: Reader = .fixed(identity);
    const res2 = try h1.ResponseHead.parse(try h1.readHead(&r2, &head_buf));
    try testing.expect(res2.header("content-encoding") == null);
    try testing.expectEqualStrings("\"strong-tag\"", res2.header("etag").?);
}

test "serveStream gzip: no Accept-Encoding → identity, Vary still set" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on }, null, "GET /json HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    var r: Reader = .fixed(got);
    var head_buf: [1024]u8 = undefined;
    const res = try h1.ResponseHead.parse(try h1.readHead(&r, &head_buf));
    try testing.expect(res.header("content-encoding") == null);
    try testing.expectEqualStrings("Accept-Encoding", res.header("vary").?);
    try testing.expectEqual(@as(?u64, small_json.len), res.content_length);
    try testing.expect(std.mem.endsWith(u8, got, small_json));
}

test "serveStream gzip: q=0 refusal and HTTP/1.0 stay identity" {
    var out_buf: [4096]u8 = undefined;
    const refused = runStreamWith(.{ .compression = gz_on }, null, "GET /json HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip;q=0\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, refused, "Content-Encoding") == null);
    try testing.expect(std.mem.endsWith(u8, refused, small_json));

    // HTTP/1.0 cannot take chunked framing → never compressed (nginx
    // `gzip_http_version 1.1` behavior).
    var out_buf2: [4096]u8 = undefined;
    const old = runStreamWith(.{ .compression = gz_on }, null, "GET /jsonbig HTTP/1.0\r\nAccept-Encoding: gzip\r\n\r\n", &out_buf2);
    try testing.expect(std.mem.find(u8, old, "Content-Encoding") == null);
    try testing.expect(std.mem.endsWith(u8, old, json_body));
}

test "serveStream gzip: below min_size stays identity" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .compression = .{ .min_size = 1024 } }, null, "GET /json HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, got, "Content-Encoding") == null);
    try testing.expect(std.mem.find(u8, got, "Vary: Accept-Encoding\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, got, small_json));
}

test "serveStream gzip: content-type outside the allowlist stays identity" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on }, null, "GET /bin HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, got, "Content-Encoding") == null);
    // Big identity body → a *plain* chunked stream; decode and compare.
    var r: Reader = .fixed(got);
    var head_buf: [1024]u8 = undefined;
    const res = try h1.ResponseHead.parse(try h1.readHead(&r, &head_buf));
    try testing.expect(res.chunked);
    var cbuf: [128]u8 = undefined;
    var cr: h1.ChunkedReader = .init(&r, &cbuf);
    var plain_buf: [4096]u8 = undefined;
    var pw: Writer = .fixed(&plain_buf);
    _ = try cr.reader.streamRemaining(&pw);
    try testing.expectEqualStrings(json_body, pw.buffered());
}

test "serveStream gzip: pre-encoded response is never re-compressed" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on }, null, "GET /pregz HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    // The handler's own Content-Encoding header + bytes pass through verbatim.
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "Content-Encoding"));
    try testing.expect(std.mem.endsWith(u8, got, "FAKE-GZIP-BYTES-FAKE-GZIP-BYTES"));
}

test "serveStream gzip: HEAD and 204 are never compressed (Vary still set)" {
    var out_buf: [4096]u8 = undefined;
    const head_res = runStreamWith(.{ .compression = gz_on }, null, "HEAD /json HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, head_res, "Content-Encoding") == null);
    try testing.expect(std.mem.find(u8, head_res, "Vary: Accept-Encoding\r\n") != null);
    // HEAD mirrors the identity variant's length.
    try testing.expect(std.mem.find(u8, head_res, "Content-Length: 32\r\n") != null);

    var out_buf2: [4096]u8 = undefined;
    const nocontent = runStreamWith(.{ .compression = gz_on }, null, "GET /nocontent HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf2);
    try testing.expect(std.mem.startsWith(u8, nocontent, "HTTP/1.1 204 No Content\r\n"));
    try testing.expect(std.mem.find(u8, nocontent, "Content-Encoding") == null);
    try testing.expect(std.mem.find(u8, nocontent, "Vary: Accept-Encoding\r\n") != null);
}

test "serveStream gzip: declared Content-Length is dropped when compressing" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on }, null, "GET /declgz HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, got, "Content-Length") == null);
    try expectGzipResponse(got, json_body);
}

test "serveStream gzip: keep-alive survives a compressed response" {
    var hits: Hits = .init(0);
    var out_buf: [8192]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on }, &hits, "GET /jsonbig HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(u32, 2), hits.load(.monotonic));
    // The compressed chunked stream terminated cleanly right before the
    // second (identity) response.
    try testing.expect(std.mem.find(u8, got, "0\r\n\r\nHTTP/1.1 200 OK\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, got, "hello"));
}

// ── tests (offline — Task 3: incoming chunked trailers) ─────────────────────

test "serveStream: chunked request trailers reach the handler (Task 3)" {
    var out_buf: [4096]u8 = undefined;
    const wire = "POST /trailers HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: deadbeef\r\nX-Rows: 2\r\n\r\n";
    // Default path (no body cap): trailers captured, handler reads them.
    const got = runStream(null, wire, &out_buf);
    try testing.expect(std.mem.endsWith(u8, got, "trailer=deadbeef"));
    // Capped chunked path (max_body_bytes set) captures trailers too.
    const capped = runStreamWith(.{ .max_body_bytes = 1024 }, null, wire, &out_buf);
    try testing.expect(std.mem.endsWith(u8, capped, "trailer=deadbeef"));
}

test "serveStream: a body with no trailers reports none (Task 3)" {
    var out_buf: [4096]u8 = undefined;
    // Chunked but no trailer fields.
    const chunked = runStream(null, "POST /trailers HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "3\r\nabc\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.endsWith(u8, chunked, "trailer=none"));
    // Content-Length body: no trailer concept at all → none.
    const cl = runStream(null, "POST /trailers HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc", &out_buf);
    try testing.expect(std.mem.endsWith(u8, cl, "trailer=none"));
}

// ── tests (offline — response trailer WRITE side) ───────────────────────────

test "serveStream: response trailers land AFTER the terminating chunk (RFC 9112 §7.1.2)" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /outtrailers HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    // Byte golden. Two things it pins that nothing else would:
    //   * `Trailer: X-Checksum, X-Rows` is in the HEAD (RFC 9110 §6.6.2) —
    //     drop the advert and this string vanishes;
    //   * the fields come after `0\r\n`, not before it — swap the order and
    //     the two lines move above the last-chunk line.
    // The body ("hello", 5 bytes) fits the 64-byte response buffer, so the
    // chunked framing here is purely the trailer commitment at work.
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Trailer: X-Checksum, X-Rows\r\n" ++
        "Date: " ++ test_date ++ "\r\n" ++
        "Server: test\r\n" ++
        "Connection: close\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "\r\n" ++
        "5\r\nhello\r\n" ++
        "0\r\n" ++
        "X-Checksum: deadbeef\r\n" ++
        "X-Rows: 3\r\n" ++
        "\r\n", got);
    // No Content-Length anywhere: declaring trailers commits to chunked.
    try testing.expect(std.mem.find(u8, got, "Content-Length") == null);
}

test "serveStream: trailers on a streamed body arrive after the last chunk" {
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /outtrailers-stream HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.find(u8, got, "Trailer: X-Checksum\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, got, "0\r\nX-Checksum: deadbeef\r\n\r\n"));
    // The body really did stream (multiple chunks), so the head was on the
    // wire well before `setTrailer` ran.
    try testing.expect(std.mem.count(u8, got, "\r\n") > 8);
}

const HeadHookProbe = struct {
    calls: u32 = 0,
    status: u16 = 0,
    buffered_at_call: usize = 0,

    fn hook(ctx: ?*anyopaque, rw: *ResponseWriter) void {
        const p: *HeadHookProbe = @ptrCast(@alignCast(ctx.?));
        p.calls += 1;
        p.status = rw.status;
        p.buffered_at_call = rw.out.buffered().len;
    }
};

test "ResponseWriter.on_head fires once, as the head is written, with the final status" {
    // Buffered: the head goes out at `end`.
    {
        var out_buf: [512]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [64]u8 = undefined;
        var chunk_buf: [32]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        var probe: HeadHookProbe = .{};
        rw.on_head = .{ .ctx = &probe, .func = HeadHookProbe.hook };
        rw.setStatus(201);
        try rw.writeAll("hi");
        try testing.expectEqual(@as(u32, 0), probe.calls); // still buffered, nothing written
        try rw.end();
        try testing.expectEqual(@as(u32, 1), probe.calls);
        try testing.expectEqual(@as(u16, 201), probe.status);
        try testing.expect(std.mem.startsWith(u8, out.buffered(), "HTTP/1.1 201"));
        try testing.expect(probe.buffered_at_call > 0); // the head was already in the writer
    }
    // Streaming: the flush commits the head, the later end does not fire again.
    {
        var out_buf: [512]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [64]u8 = undefined;
        var chunk_buf: [32]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        var probe: HeadHookProbe = .{};
        rw.on_head = .{ .ctx = &probe, .func = HeadHookProbe.hook };
        try rw.writeAll("part");
        try rw.flush();
        try testing.expectEqual(@as(u32, 1), probe.calls);
        try testing.expectEqual(@as(u16, 200), probe.status);
        try rw.writeAll("more");
        try rw.end();
        try testing.expectEqual(@as(u32, 1), probe.calls);
    }
}

test "ResponseWriter.bodyBytesSent: chunked and until-close count body octets, not framing" {
    const body = strRepeat("0123456789", 10); // 100 bytes, past the 16-byte body buffer
    {
        var out_buf: [512]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [16]u8 = undefined;
        var chunk_buf: [32]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        try rw.writeAll(body);
        try testing.expectEqual(@as(?u64, 100), rw.bodyBytesSent()); // mid-stream: buffered bytes included
        try rw.end();
        try testing.expect(rw.body == .chunked);
        try testing.expectEqual(@as(?u64, 100), rw.bodyBytesSent());
        try testing.expect(std.mem.find(u8, out.buffered(), "\r\n0\r\n\r\n") != null);
    }
    {
        var out_buf: [512]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [16]u8 = undefined;
        var chunk_buf: [32]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .http1_0 = true });
        try rw.writeAll(body);
        try testing.expectEqual(@as(?u64, 100), rw.bodyBytesSent()); // mid-stream, part still buffered
        try rw.end();
        try testing.expect(rw.body == .until_close);
        try testing.expectEqual(@as(?u64, 100), rw.bodyBytesSent());
    }
}

test "ResponseWriter.bodyBytesSent: a compressed body counts the coded octets" {
    const gz = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(gz);
    var out_buf: [4096]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
        .compression = .{},
        .gzip_scratch = gz,
        .accept_gzip = true,
    });
    try rw.setHeader("Content-Type", "text/plain");
    const plain = strRepeat("all work and no play makes a dull log line\n", 40); // compresses well
    try rw.writeAll(plain);
    try rw.end();
    try testing.expect(rw.body == .encoded);
    const sent = rw.bodyBytesSent().?;
    try testing.expect(sent > 0 and sent < plain.len);
    // The octets counted are exactly the gzip member on the wire, de-chunked.
    var rr: Reader = .fixed(out.buffered());
    var head_buf: [1024]u8 = undefined;
    const head = try h1.ResponseHead.parse(try h1.readHead(&rr, &head_buf));
    try testing.expect(head.chunked);
    var scratch: [256]u8 = undefined;
    var cr: h1.ChunkedReader = .init(&rr, &scratch);
    var coded: [4096]u8 = undefined;
    var cw: Writer = .fixed(&coded);
    _ = try cr.reader.streamRemaining(&cw);
    try testing.expectEqual(@as(u64, cw.buffered().len), sent);
}

test "ResponseWriter: our own chunked reader recovers the written trailers" {
    // Writer ↔ reader round trip. On its own this proves little — a shared
    // misreading of the framing survives it, which is why the live-curl
    // tests in curl_interop.zig exist — but it does pin that the emitted
    // block is parseable as a trailer section at all.
    var out_buf: [4096]u8 = undefined;
    const got = runStream(null, "GET /outtrailers HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    var rr: Reader = .fixed(got);
    var head_buf: [1024]u8 = undefined;
    const res = try h1.ResponseHead.parse(try h1.readHead(&rr, &head_buf));
    try testing.expect(res.chunked);
    try testing.expectEqualStrings("X-Checksum, X-Rows", res.header("trailer").?);
    var scratch: [256]u8 = undefined;
    var tbuf: [256]u8 = undefined;
    var cr: h1.ChunkedReader = .initCapturingTrailers(&rr, &scratch, &tbuf);
    var body: [64]u8 = undefined;
    var bw: Writer = .fixed(&body);
    _ = try cr.reader.streamRemaining(&bw);
    try testing.expectEqualStrings("hello", bw.buffered());
    try testing.expectEqualStrings("deadbeef", cr.trailer("x-checksum").?);
    try testing.expectEqualStrings("3", cr.trailer("X-Rows").?);
}

/// A `ResponseWriter` over `out_buf` with the usual small test buffers.
fn trailerWriter(out: *Writer, body_buf: []u8, chunk_buf: []u8, opts: ResponseWriter.InitOptions) ResponseWriter {
    return .init(out, body_buf, chunk_buf, opts);
}

test "ResponseWriter: forbidden trailer fields are rejected, both ways in" {
    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw = trailerWriter(&out, &body_buf, &chunk_buf, .{});

    // RFC 9110 §6.5.1, one per category — the fields that make a trailer a
    // smuggling / cache-poisoning primitive.
    const forbidden = [_][]const u8{
        "Content-Length",   "Transfer-Encoding", "Host",
        "Cache-Control",    "TE",                "Authorization",
        "WWW-Authenticate", "Set-Cookie",        "Date",
        "Location",         "Vary",              "Expires",
        "Content-Type",     "Content-Encoding",  "Content-Range",
        "Trailer",          "Connection",        "Upgrade",
        "Keep-Alive",       "If-None-Match",     "Range",
    };
    for (forbidden) |name| {
        // Gate 1: the advert refuses them…
        try testing.expectError(error.ForbiddenTrailer, rw.declareTrailer(name));
        // …and gate 2 refuses them independently of the advert, so the
        // deny-list never relies on the declaration bookkeeping.
        try testing.expectError(error.ForbiddenTrailer, rw.setTrailer(name, "x"));
    }
    // h2/h3 pseudo-headers: a `:status` trailer would be a direct response
    // override. Rejected as forbidden even before the token check.
    try testing.expectError(error.ForbiddenTrailer, rw.declareTrailer(":status"));
    try testing.expectError(error.ForbiddenTrailer, rw.setTrailer(":status", "500"));
    // Case-insensitive: the deny-list is not a spelling test.
    try testing.expectError(error.ForbiddenTrailer, rw.declareTrailer("cOnTeNt-LeNgTh"));
    // …and neither is writing the advert by hand instead of declaring it —
    // setHeader routes `Trailer` through the same gate (flattened error).
    try testing.expectError(error.InvalidHeader, rw.setHeader("Trailer", "X-Ok, Content-Length"));
    // …all-or-nothing: the good name in that list was NOT kept, so a
    // rejected advert cannot widen the allow-list as a side effect.
    try testing.expect(!rw.declaredTrailer("X-Ok"));
    try testing.expectError(error.TrailerNotDeclared, rw.setTrailer("X-Ok", "1"));

    // Nothing above stuck: a legitimate trailer still works, and the wire
    // carries no trace of the rejected names.
    try rw.declareTrailer("X-Checksum");
    try rw.writeAll("hi");
    try rw.setTrailer("X-Checksum", "deadbeef");
    try rw.end();
    const wire = out.buffered();
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Trailer: X-Checksum\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "\r\n2\r\nhi\r\n0\r\nX-Checksum: deadbeef\r\n\r\n", wire);
}

test "ResponseWriter: an undeclared trailer is refused (the Trailer advert is the allow-list)" {
    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw = trailerWriter(&out, &body_buf, &chunk_buf, .{});
    try testing.expectError(error.TrailerNotDeclared, rw.setTrailer("X-Checksum", "deadbeef"));
    // Declaring by hand-writing the header works too, and enables it.
    try rw.setHeader("Trailer", "X-Checksum ,  X-Rows");
    try testing.expect(rw.declaredTrailer("x-checksum"));
    try testing.expect(rw.declaredTrailer("X-ROWS"));
    try rw.setTrailer("X-Checksum", "deadbeef");
    // Still refused for a sibling name that was never advertised.
    try testing.expectError(error.TrailerNotDeclared, rw.setTrailer("X-Other", "1"));
    // Malformed names/values never get that far.
    try testing.expectError(error.InvalidHeader, rw.setTrailer("Bad Name", "x"));
    try testing.expectError(error.InvalidHeader, rw.setTrailer("X-Checksum", "a\r\nX-Evil: 1"));
    try rw.end();
    const wire = out.buffered();
    try testing.expect(std.mem.find(u8, wire, "X-Evil") == null);
    try testing.expect(std.mem.find(u8, wire, "X-Other") == null);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Trailer: X-Checksum, X-Rows\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "\r\n0\r\nX-Checksum: deadbeef\r\n\r\n", wire);
}

test "ResponseWriter: trailers are refused on framings that cannot carry them" {
    var out_buf: [512]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;

    { // Declared Content-Length → identity framing, no trailer section.
        var out: Writer = .fixed(&out_buf);
        var rw = trailerWriter(&out, &body_buf, &chunk_buf, .{});
        try rw.setHeader("Content-Length", "2");
        try testing.expect(!rw.trailersSupported());
        try testing.expectError(error.TrailersUnsupported, rw.declareTrailer("X-Checksum"));
    }
    { // …and the other order: Content-Length after the advert is refused,
        // so `Trailer` + `Content-Length` can never both reach the wire.
        var out: Writer = .fixed(&out_buf);
        var rw = trailerWriter(&out, &body_buf, &chunk_buf, .{});
        try rw.declareTrailer("X-Checksum");
        try testing.expectError(error.InvalidHeader, rw.setHeader("Content-Length", "2"));
    }
    { // HTTP/1.0 peer: no chunked transfer coding exists there.
        var out: Writer = .fixed(&out_buf);
        var rw = trailerWriter(&out, &body_buf, &chunk_buf, .{ .http1_0 = true });
        try testing.expect(!rw.trailersSupported());
        try testing.expectError(error.TrailersUnsupported, rw.declareTrailer("X-Checksum"));
    }
    { // HEAD / 204 / 304: no body ⇒ no trailer section.
        var out: Writer = .fixed(&out_buf);
        var rw = trailerWriter(&out, &body_buf, &chunk_buf, .{ .head_request = true });
        try testing.expectError(error.TrailersUnsupported, rw.declareTrailer("X-Checksum"));
        var out2: Writer = .fixed(&out_buf);
        var rw2 = trailerWriter(&out2, &body_buf, &chunk_buf, .{});
        rw2.setStatus(204);
        try testing.expectError(error.TrailersUnsupported, rw2.declareTrailer("X-Checksum"));
    }
    { // The one case the setters cannot catch: declare first, THEN make the
        // response bodiless. `setStatus` returns void, so `end` must fail
        // the response instead of quietly dropping the advertised fields.
        var out: Writer = .fixed(&out_buf);
        var rw = trailerWriter(&out, &body_buf, &chunk_buf, .{});
        try rw.declareTrailer("X-Checksum");
        try rw.setTrailer("X-Checksum", "deadbeef");
        rw.setStatus(204);
        try testing.expectError(error.WriteFailed, rw.end());
        try testing.expect(rw.connectionMustClose());
    }
}

test "ResponseWriter: trailer capacity is bounded" {
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw = trailerWriter(&out, &body_buf, &chunk_buf, .{});
    const names = [_][]const u8{ "X-A", "X-B", "X-C", "X-D", "X-E", "X-F", "X-G", "X-H" };
    try rw.declareTrailers(&names); // exactly max_response_trailers
    try testing.expectError(error.TooManyTrailers, rw.declareTrailer("X-I"));
    // Re-declaring an existing name is idempotent, not a capacity charge.
    try rw.declareTrailer("x-a");
    try testing.expectEqualStrings("X-A, X-B, X-C, X-D, X-E, X-F, X-G, X-H", rw.headers[0].value);
    // A name list longer than `trailer_decl_bytes` is refused too.
    var out2: Writer = .fixed(&out_buf);
    var rw2 = trailerWriter(&out2, &body_buf, &chunk_buf, .{});
    const long = "X-" ++ (strRepeat("a", 200));
    try rw2.declareTrailer(long);
    try testing.expectError(error.TooManyTrailers, rw2.declareTrailer(long ++ "b"));
}

test "ResponseWriter: a gzip-compressed body still carries its trailers" {
    // The compressed pipeline terminates its own chunked stream; the
    // trailer section has to survive that path too, not just the plain one.
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(
        .{ .compression = .{ .min_size = 1 } },
        null,
        "GET /outtrailers HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        &out_buf,
    );
    try testing.expect(std.mem.find(u8, got, "Content-Encoding: gzip\r\n") != null);
    try testing.expect(std.mem.find(u8, got, "Trailer: X-Checksum, X-Rows\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, got, "0\r\nX-Checksum: deadbeef\r\nX-Rows: 3\r\n\r\n"));
}

// ── tests (offline — a caller's Encoder in place of gzip) ───────────────────

/// A toy coding, "x-test": `[<plain_len or ?>:` + the plain bytes uppercased
/// + `]`, through a writer of its own with a 5-byte buffer, so a body always
/// crosses several drains on its way to `dst`.
const TestEncoder = struct {
    dst: ?*Writer = null,
    buf: [5]u8 = undefined,
    w: Writer = undefined,
    plain_len: ?u64 = null,
    begun: u32 = 0,
    finished: u32 = 0,
    fail_begin: bool = false,

    fn encoder(t: *TestEncoder) Encoder {
        return .{ .name = "x-test", .ctx = t, .begin = begin, .finish = finish };
    }

    fn begin(ctx: *anyopaque, dst: *Writer, plain_len: ?u64) Writer.Error!*Writer {
        const t: *TestEncoder = @ptrCast(@alignCast(ctx));
        if (t.fail_begin) return error.WriteFailed;
        t.begun += 1;
        t.dst = dst;
        t.plain_len = plain_len;
        t.w = .{ .buffer = &t.buf, .vtable = &.{ .drain = drain } };
        if (plain_len) |n| try dst.print("[{d}:", .{n}) else try dst.writeAll("[?:");
        return &t.w;
    }

    fn put(t: *TestEncoder, bytes: []const u8) Writer.Error!void {
        for (bytes) |c| try t.dst.?.writeByte(std.ascii.toUpper(c));
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const t: *TestEncoder = @alignCast(@fieldParentPtr("w", w));
        try t.put(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try t.put(d);
            n += d.len;
        }
        for (0..splat) |_| try t.put(data[data.len - 1]);
        return n + data[data.len - 1].len * splat;
    }

    fn finish(ctx: *anyopaque) Writer.Error!void {
        const t: *TestEncoder = @ptrCast(@alignCast(ctx));
        t.finished += 1;
        try t.put(t.w.buffered());
        t.w.end = 0;
        try t.dst.?.writeAll("]");
    }
};

/// The head and the de-chunked body of a raw response in `raw`.
fn splitChunked(raw: []const u8, head_buf: []u8, body: *Writer) !h1.ResponseHead {
    var r: Reader = .fixed(raw);
    const res = try h1.ResponseHead.parse(try h1.readHead(&r, head_buf));
    try testing.expect(res.chunked);
    try testing.expectEqual(@as(?u64, null), res.content_length);
    var cbuf: [128]u8 = undefined;
    var cr: h1.ChunkedReader = .init(&r, &cbuf);
    _ = try cr.reader.streamRemaining(body);
    return res;
}

test "Encoder: a buffered body goes through the caller's coding, with its size" {
    var t: TestEncoder = .{};
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [256]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
        .compression = .{ .min_size = 4 },
        .encoder = t.encoder(),
    });
    try rw.setHeader("Content-Type", "text/plain");
    try rw.setHeader("ETag", "\"v1\"");
    try rw.interface.writeAll("hello, encoder");
    try rw.end();
    var head_buf: [1024]u8 = undefined;
    var body_out: [256]u8 = undefined;
    var bw: Writer = .fixed(&body_out);
    const res = try splitChunked(out.buffered(), &head_buf, &bw);
    try testing.expectEqualStrings("x-test", res.header("content-encoding").?);
    try testing.expectEqualStrings("Accept-Encoding", res.header("vary").?);
    try testing.expectEqualStrings("W/\"v1\"", res.header("etag").?);
    try testing.expectEqualStrings("[14:HELLO, ENCODER]", bw.buffered());
    try testing.expectEqual(@as(u32, 1), t.begun);
    try testing.expectEqual(@as(u32, 1), t.finished);
}

test "Encoder: a streamed body with a declared length hands over that length and is held to it" {
    var t: TestEncoder = .{};
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [8]u8 = undefined; // the body outgrows it: streaming path
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
        .compression = .{ .min_size = 4 },
        .encoder = t.encoder(),
    });
    try rw.setHeader("Content-Type", "application/json");
    try rw.setHeader("Content-Length", "20");
    try rw.interface.writeAll("{\"a\":\"bcdefghijk\"}");
    // 18 of the 20 declared bytes: the end fails, the coding is not finished.
    try testing.expectError(error.WriteFailed, rw.end());
    try testing.expect(rw.connectionMustClose());
    try testing.expectEqual(@as(?u64, 20), t.plain_len);
    try testing.expectEqual(@as(u32, 0), t.finished);

    var t2: TestEncoder = .{};
    var out2: Writer = .fixed(&out_buf);
    var rw2: ResponseWriter = .init(&out2, &body_buf, &chunk_buf, .{
        .compression = .{ .min_size = 4 },
        .encoder = t2.encoder(),
    });
    try rw2.setHeader("Content-Type", "application/json");
    try rw2.setHeader("Content-Length", "18");
    try rw2.interface.writeAll("{\"a\":\"bcdefghijk\"}");
    try rw2.end();
    var head_buf: [1024]u8 = undefined;
    var body_out: [256]u8 = undefined;
    var bw: Writer = .fixed(&body_out);
    const res = try splitChunked(out2.buffered(), &head_buf, &bw);
    try testing.expectEqualStrings("x-test", res.header("content-encoding").?);
    try testing.expectEqualStrings("[18:{\"A\":\"BCDEFGHIJK\"}]", bw.buffered());
}

// ── tests (offline — the serving loops negotiate a provider's coding) ──────

/// One `TestEncoder` behind an `EncoderProvider`, counting loans; `none`
/// makes every `acquire` come back empty (a pool that is all out).
const TestProvider = struct {
    enc: TestEncoder = .{},
    out: bool = false,
    none: bool = false,
    acquired: u32 = 0,
    released: u32 = 0,

    fn provider(t: *TestProvider) EncoderProvider {
        return .init("x-test", t, acquire, release);
    }

    fn acquire(ctx: *anyopaque) ?Encoder {
        const t: *TestProvider = @ptrCast(@alignCast(ctx));
        if (t.none or t.out) return null;
        t.out = true;
        t.acquired += 1;
        return t.enc.encoder();
    }

    fn release(ctx: *anyopaque, enc: Encoder) void {
        const t: *TestProvider = @ptrCast(@alignCast(ctx));
        std.debug.assert(t.out and enc.ctx == @as(*anyopaque, &t.enc));
        t.out = false;
        t.released += 1;
    }
};

test "EncoderProvider.preferredBy: q-values pick, a tie goes to the provider, absence admits nothing" {
    var t: TestProvider = .{};
    const p = t.provider();
    const cases = [_]struct { ae: ?[]const u8, want: bool }{
        .{ .ae = "gzip, x-test", .want = true }, // tie
        .{ .ae = "x-test", .want = true }, // gzip not acceptable
        .{ .ae = "gzip;q=1, x-test;q=0.5", .want = false },
        .{ .ae = "gzip;q=0.4, X-Test;q=0.5", .want = true },
        .{ .ae = "x-gzip, x-test;q=0.9", .want = false }, // the gzip alias counts
        .{ .ae = "gzip, x-test;q=0", .want = false },
        .{ .ae = "*", .want = true }, // both via *, a tie
        .{ .ae = "gzip", .want = false },
        .{ .ae = "", .want = false },
        .{ .ae = null, .want = false },
    };
    for (cases) |c| try testing.expectEqual(c.want, p.preferredBy(c.ae));
}

/// The de-chunked body and `Content-Encoding` of one raw response.
fn encodedAnswer(raw: []const u8, body: *Writer) !?[]const u8 {
    var head_buf: [1024]u8 = undefined;
    const res = try splitChunked(raw, &head_buf, body);
    return res.header("content-encoding");
}

test "serveStream EncoderProvider: the preferred coding is negotiated, acquired once and given back" {
    var t: TestProvider = .{};
    var out_buf: [8192]u8 = undefined;
    const got = runStreamWith(.{ .compression = gz_on, .encoder_provider = t.provider() }, null, "GET /jsonbig HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip, x-test\r\nConnection: close\r\n\r\n", &out_buf);
    var body_out: [8192]u8 = undefined;
    var bw: Writer = .fixed(&body_out);
    try testing.expectEqualStrings("x-test", (try encodedAnswer(got, &bw)).?);
    try testing.expect(std.mem.startsWith(u8, bw.buffered(), "["));
    try testing.expectEqual(@as(u32, 1), t.acquired);
    try testing.expectEqual(@as(u32, 1), t.released);
    try testing.expectEqual(@as(u32, 1), t.enc.finished);
}

test "serveStream EncoderProvider: a response the gate refuses never touches the pool" {
    for ([_][]const u8{ "/hello", "/bin", "/nocontent" }) |path| {
        var t: TestProvider = .{};
        var out_buf: [8192]u8 = undefined;
        var req_buf: [256]u8 = undefined;
        const req = try std.mem.print(&req_buf, "GET {s} HTTP/1.1\r\nHost: t\r\nAccept-Encoding: x-test\r\nConnection: close\r\n\r\n", .{path});
        const got = runStreamWith(.{ .compression = gz_on, .encoder_provider = t.provider() }, null, req, &out_buf);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 "));
        try testing.expect(std.mem.find(u8, got, "Content-Encoding") == null);
        try testing.expectEqual(@as(u32, 0), t.acquired);
    }
}

test "serveStream EncoderProvider: none free falls back to gzip, or to identity; gzip preferred leaves it alone" {
    {
        var t: TestProvider = .{ .none = true };
        var out_buf: [8192]u8 = undefined;
        const got = runStreamWith(.{ .compression = gz_on, .encoder_provider = t.provider() }, null, "GET /jsonbig HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip, x-test\r\nConnection: close\r\n\r\n", &out_buf);
        try expectGzipResponse(got, json_body);
        try testing.expectEqual(@as(u32, 0), t.released);
    }
    {
        var t: TestProvider = .{ .none = true };
        var out_buf: [8192]u8 = undefined;
        const got = runStreamWith(.{ .compression = gz_on, .encoder_provider = t.provider() }, null, "GET /jsonbig HTTP/1.1\r\nHost: t\r\nAccept-Encoding: x-test\r\nConnection: close\r\n\r\n", &out_buf);
        var body_out: [8192]u8 = undefined;
        var bw: Writer = .fixed(&body_out);
        try testing.expectEqual(@as(?[]const u8, null), try encodedAnswer(got, &bw));
        try testing.expectEqualStrings(json_body, bw.buffered());
    }
    {
        var t: TestProvider = .{};
        var out_buf: [8192]u8 = undefined;
        const got = runStreamWith(.{ .compression = gz_on, .encoder_provider = t.provider() }, null, "GET /jsonbig HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip, x-test;q=0.5\r\nConnection: close\r\n\r\n", &out_buf);
        try expectGzipResponse(got, json_body);
        try testing.expectEqual(@as(u32, 0), t.acquired);
    }
    {
        // Without `compression` the provider is inert.
        var t: TestProvider = .{};
        var out_buf: [8192]u8 = undefined;
        const got = runStreamWith(.{ .encoder_provider = t.provider() }, null, "GET /jsonbig HTTP/1.1\r\nHost: t\r\nAccept-Encoding: x-test\r\nConnection: close\r\n\r\n", &out_buf);
        try testing.expect(std.mem.find(u8, got, "Content-Encoding") == null);
        try testing.expectEqual(@as(u32, 0), t.acquired);
    }
}

test "Encoder: wins over gzip; ignored without compression; the gate still applies" {
    const Case = struct { compression: ?Compression, ct: []const u8, body: []const u8, want: ?[]const u8 };
    const cases = [_]Case{
        .{ .compression = .{ .min_size = 4 }, .ct = "text/plain", .body = "plain text", .want = "x-test" },
        .{ .compression = null, .ct = "text/plain", .body = "plain text", .want = null },
        .{ .compression = .{ .min_size = 4 }, .ct = "image/png", .body = "plain text", .want = null },
        .{ .compression = .{ .min_size = 64 }, .ct = "text/plain", .body = "plain text", .want = null },
    };
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    for (cases) |c| {
        var t: TestEncoder = .{};
        var out_buf: [1024]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [256]u8 = undefined;
        var chunk_buf: [32]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
            .compression = c.compression,
            .gzip_scratch = scratch,
            .accept_gzip = true,
            .encoder = t.encoder(),
        });
        try rw.setHeader("Content-Type", c.ct);
        try rw.interface.writeAll(c.body);
        try rw.end();
        var r: Reader = .fixed(out.buffered());
        var head_buf: [1024]u8 = undefined;
        const res = try h1.ResponseHead.parse(try h1.readHead(&r, &head_buf));
        const ce = res.header("content-encoding");
        if (c.want) |w| try testing.expectEqualStrings(w, ce.?) else try testing.expectEqual(@as(?[]const u8, null), ce);
        try testing.expectEqual(@as(u32, if (c.want != null) 1 else 0), t.begun);
    }
}

test "Encoder: a begin that fails fails the response, after the head" {
    var t: TestEncoder = .{ .fail_begin = true };
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [256]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
        .compression = .{ .min_size = 4 },
        .encoder = t.encoder(),
    });
    try rw.setHeader("Content-Type", "text/plain");
    try rw.interface.writeAll("hello, encoder");
    try testing.expectError(error.WriteFailed, rw.end());
    try testing.expect(rw.connectionMustClose());
}

test "Encoder: the h2 field sink names the caller's coding" {
    const Sink = struct {
        ce: ?[]const u8 = null,
        fn put(ctx: *anyopaque, name: []const u8, value: []const u8) Writer.Error!void {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            if (std.mem.eql(u8, name, "content-encoding")) s.ce = value;
        }
        fn headDone(_: *anyopaque, _: u16, _: bool, _: ?u64) Writer.Error!void {}
    };
    var sink: Sink = .{};
    var t: TestEncoder = .{};
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [256]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
        .compression = .{ .min_size = 4 },
        .encoder = t.encoder(),
        .field_sink = .{ .ctx = &sink, .put = Sink.put, .head_done = Sink.headDone },
    });
    try rw.setHeader("Content-Type", "text/plain");
    try rw.interface.writeAll("hello, encoder");
    try rw.end();
    try testing.expectEqualStrings("x-test", sink.ce.?);
    try testing.expectEqual(@as(u32, 1), t.finished);
}

// ── tests (offline — Task 1: inbound gzip request-body decoding) ────────────

/// gzip-compress `plain` into a freshly allocated buffer (caller frees).
fn gzipAlloc(plain: []const u8) ![]u8 {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    var aw: Writer.Allocating = try .initCapacity(testing.allocator, 64);
    defer aw.deinit();
    try gzip.initCompress(&scratch.compress, &aw.writer, &scratch.window, .gzip, gzip.levelOptions(6));
    try scratch.compress.writer.writeAll(plain);
    try scratch.compress.finish();
    return testing.allocator.dupe(u8, aw.written());
}

/// Build a `POST /echo` request whose body is `compressed` under the given
/// `Content-Encoding` (caller frees).
fn gzipRequest(content_encoding: []const u8, compressed: []const u8) ![]u8 {
    return testing.allocator.print("POST /echo HTTP/1.1\r\nHost: t\r\n" ++
        "Content-Encoding: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{
        content_encoding, compressed.len, compressed,
    });
}

test "serveStream: gzip request body is decompressed for the handler" {
    // 52 decompressed bytes: fits /echo's response buffer (64) so the reply
    // is exact-Content-Length — endsWith(plain) proves the decoded plaintext.
    const plain = strRepeat("gzipped-body!", 4);
    const compressed = try gzipAlloc(plain);
    defer testing.allocator.free(compressed);
    try testing.expect(compressed.len < plain.len); // repetitive → shrinks
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);

    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .max_decompressed_request_bytes = 1 << 20 }, null, wire, &out_buf);
    var lenbuf: [32]u8 = undefined;
    const cl = try std.mem.print(&lenbuf, "Content-Length: {d}\r\n", .{plain.len});
    try testing.expect(std.mem.find(u8, got, cl) != null);
    try testing.expect(std.mem.endsWith(u8, got, plain));
    // The x-gzip alias decodes identically.
    const wire2 = try gzipRequest("x-gzip", compressed);
    defer testing.allocator.free(wire2);
    const got2 = runStreamWith(.{ .max_decompressed_request_bytes = 1 << 20 }, null, wire2, &out_buf);
    try testing.expect(std.mem.endsWith(u8, got2, plain));
}

test "serveStream: gzip request body over the decompressed cap → 413 (zip-bomb guard)" {
    const plain = strRepeat("gzipped-body!", 4); // 52 decompressed bytes
    const compressed = try gzipAlloc(plain);
    defer testing.allocator.free(compressed);
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);

    var out_buf: [4096]u8 = undefined;
    // Cap of 16 < 52 decoded → the handler's read fails, mapped to 413
    // before the head is sent.
    const got = runStreamWith(.{ .max_decompressed_request_bytes = 16 }, null, wire, &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 413 Content Too Large\r\n"));
    try testing.expect(std.mem.find(u8, got, "Connection: close\r\n") != null);
}

test "Request.bodyOverCap: true exactly when the serving loop answers 413 for a body cap, false for any other failure" {
    var out_buf: [4096]u8 = undefined;
    const chunked = "POST /overcap HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    // A chunked body over `max_body_bytes`: 413, and the middleware's view agrees.
    over_cap_seen = null;
    var got = runStreamWith(.{ .max_body_bytes = 8 }, null, chunked ++ "14\r\n01234567890123456789\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 413 "));
    try testing.expectEqual(@as(?bool, true), over_cap_seen);
    // Exactly at the cap: fine, and not "over".
    over_cap_seen = null;
    got = runStreamWith(.{ .max_body_bytes = 8 }, null, chunked ++ "8\r\n01234567\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
    try testing.expectEqual(@as(?bool, false), over_cap_seen);
    // A handler failure of its own on a within-cap body is 500, not over the cap.
    over_cap_seen = null;
    got = runStreamWith(.{ .max_body_bytes = 8 }, null, "POST /overcap?x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 "));
    try testing.expectEqual(@as(?bool, false), over_cap_seen);
    // A gzip body that inflates past the decompressed cap: 413, over the cap.
    const plain = strRepeat("gzipped-body!", 4);
    const compressed = try gzipAlloc(plain);
    defer testing.allocator.free(compressed);
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);
    var wire_buf: [1024]u8 = undefined;
    const over_path = try std.mem.print(&wire_buf, "POST /overcap{s}", .{wire["POST /echo".len..]});
    over_cap_seen = null;
    got = runStreamWith(.{ .max_decompressed_request_bytes = 16 }, null, over_path, &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 413 "));
    try testing.expectEqual(@as(?bool, true), over_cap_seen);
    // The same body under a roomy cap: 200, not over.
    over_cap_seen = null;
    got = runStreamWith(.{ .max_decompressed_request_bytes = 1 << 20 }, null, over_path, &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
    try testing.expectEqual(@as(?bool, false), over_cap_seen);
}

test "serveStream: a gzip request body cut short is refused, not a std flate panic" {
    // std 0.16 `flate.Decompress` reaches `unreachable` (`tossBitsShort`)
    // when its input ends inside a block -- here the end of a
    // Content-Length body. Every proper prefix, both container modes, is
    // refused -- a body missing only (part of) its trailer too, also with
    // `verify_inbound_trailer` off, where std reads the trailer unchecked.
    // 400 bytes: under /echo's 512-byte buffer, over the response buffer, so
    // the whole-member control below is answered chunked.
    var plain: [400]u8 = undefined;
    for (&plain, 0..) |*b, i| b.* = "gzipped-body!"[i % 13] ^ @as(u8, @truncate(i *% 2654435761 >> 13 & 1));
    const compressed = try gzipAlloc(&plain);
    defer testing.allocator.free(compressed);
    var out_buf: [4096]u8 = undefined;
    for ([_]bool{ false, true }) |verify| {
        for (1..compressed.len) |n| {
            const wire = try gzipRequest("gzip", compressed[0..n]);
            defer testing.allocator.free(wire);
            const got = runStreamWith(.{
                .max_decompressed_request_bytes = 1 << 20,
                .verify_inbound_trailer = verify,
            }, null, wire, &out_buf);
            if (!std.mem.startsWith(u8, got, "HTTP/1.1 500 ")) {
                std.debug.print("verify={} prefix {d}/{d}: {s}\n", .{ verify, n, compressed.len, got[0..@min(got.len, 40)] });
                return error.TestUnexpectedResult;
            }
        }
        // Negative control: the whole member is still served.
        const wire = try gzipRequest("gzip", compressed);
        defer testing.allocator.free(wire);
        const got = runStreamWith(.{
            .max_decompressed_request_bytes = 1 << 20,
            .verify_inbound_trailer = verify,
        }, null, wire, &out_buf);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
        var body: [plain.len]u8 = undefined;
        var have: usize = 0;
        var rest = got[(std.mem.find(u8, got, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4 ..];
        while (true) {
            const eol = std.mem.find(u8, rest, "\r\n") orelse return error.TestUnexpectedResult;
            const size = try std.fmt.parseInt(usize, rest[0..eol], 16);
            if (size == 0) break;
            if (have + size > body.len) return error.TestUnexpectedResult;
            @memcpy(body[have..][0..size], rest[eol + 2 ..][0..size]);
            have += size;
            rest = rest[eol + 2 + size + 2 ..];
        }
        try testing.expectEqualSlices(u8, &plain, body[0..have]);
    }
}

test "serveStream: identity request body unchanged while gzip decoding is enabled" {
    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{ .max_decompressed_request_bytes = 1 << 20 }, null, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello", &out_buf);
    try testing.expect(std.mem.find(u8, got, "Content-Length: 5\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nhello"));
}

test "serveStream: unsupported / disabled Content-Encoding → 415" {
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    // An unknown coding is refused even with decoding enabled.
    const br = runStreamWith(.{ .max_decompressed_request_bytes = 1 << 20 }, &hits, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Encoding: br\r\nContent-Length: 3\r\n\r\nabc", &out_buf);
    try testing.expect(std.mem.startsWith(u8, br, "HTTP/1.1 415 Unsupported Media Type\r\n"));
    // gzip while decoding is OFF (the default) is refused too — never hand
    // the handler compressed bytes.
    const off = runStream(&hits, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc", &out_buf);
    try testing.expect(std.mem.startsWith(u8, off, "HTTP/1.1 415 Unsupported Media Type\r\n"));
    // A coding list is not unwrapped → 415.
    const list = runStreamWith(.{ .max_decompressed_request_bytes = 1 << 20 }, &hits, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Encoding: gzip, br\r\nContent-Length: 3\r\n\r\nabc", &out_buf);
    try testing.expect(std.mem.startsWith(u8, list, "HTTP/1.1 415 Unsupported Media Type\r\n"));
    try testing.expectEqual(@as(u32, 0), hits.load(.monotonic)); // handler never ran
}

test "serveStream: the same coding list over two Content-Encoding lines → 415, as on h2 (O1-3)" {
    // RFC 9110 §5.3: two field lines are one list. Only the first line used
    // to be read, so `identity` + `br` handed the handler br-coded bytes and
    // `gzip` + `gzip` handed it a body still gzipped once.
    var hits: Hits = .init(0);
    var out_buf: [4096]u8 = undefined;
    const wires = [_][]const u8{
        "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Encoding: identity\r\nContent-Encoding: br\r\nContent-Length: 3\r\n\r\nabc",
        "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Encoding: gzip\r\ncontent-encoding: gzip\r\nContent-Length: 3\r\n\r\nabc",
    };
    for (wires) |wire| {
        const got = runStreamWith(.{ .max_decompressed_request_bytes = 1 << 20 }, &hits, wire, &out_buf);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 415 Unsupported Media Type\r\n"));
    }
    try testing.expectEqual(@as(u32, 0), hits.load(.monotonic)); // handler never ran
    // One line of each still decides as before.
    const one = runStreamWith(.{ .max_decompressed_request_bytes = 1 << 20 }, &hits, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Encoding: identity\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc", &out_buf);
    try testing.expect(std.mem.startsWith(u8, one, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.endsWith(u8, one, "abc"));
}

// ── tests (offline — inbound trailer verification, backlog 2026-09-28) ─────

/// Like `gzipAlloc`, but the member starts with a hand-written RFC 1952
/// `header` (already including any FEXTRA/FNAME/FCOMMENT/FHCRC bytes)
/// instead of the bare 10-byte form `gzipAlloc` produces, so
/// `gzip.skipGzipHeader`'s optional-field parsing gets exercised end to end
/// through the server, not just at the unit level in `gzip.zig`. The
/// trailer is the correct CRC-32/ISIZE for `plain` — a caller wanting a
/// corrupt one mutates the returned buffer's last 8 bytes afterward, same
/// as the plain `gzipAlloc` case below.
fn gzipMemberWithHeader(header: []const u8, plain: []const u8) ![]u8 {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    var aw: Writer.Allocating = try .initCapacity(testing.allocator, 64);
    defer aw.deinit();
    try aw.writer.writeAll(header);
    // `.raw`: `initCompress`'s own `container.header()` write is a no-op,
    // so nothing beyond `header` reaches the wire before the deflate data.
    try gzip.initCompress(&scratch.compress, &aw.writer, &scratch.window, .raw, gzip.levelOptions(6));
    try scratch.compress.writer.writeAll(plain);
    try scratch.compress.finish();
    try aw.writer.writeInt(u32, std.hash.Crc32.hash(plain), .little);
    try aw.writer.writeInt(u32, @as(u32, @truncate(plain.len)), .little);
    return testing.allocator.dupe(u8, aw.written());
}

test "serveStream: verify_inbound_trailer on — a valid member round-trips, plain bytes identical" {
    const plain = strRepeat("gzipped-body!", 4); // 52 decompressed bytes
    const compressed = try gzipAlloc(plain);
    defer testing.allocator.free(compressed);
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);

    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{
        .max_decompressed_request_bytes = 1 << 20,
        .verify_inbound_trailer = true,
    }, null, wire, &out_buf);
    var lenbuf: [32]u8 = undefined;
    const cl = try std.mem.print(&lenbuf, "Content-Length: {d}\r\n", .{plain.len});
    try testing.expect(std.mem.find(u8, got, cl) != null);
    try testing.expect(std.mem.endsWith(u8, got, plain));
}

test "serveStream: verify_inbound_trailer on — a flipped CRC bit is refused" {
    const plain = strRepeat("gzipped-body!", 4);
    const compressed = try gzipAlloc(plain);
    defer testing.allocator.free(compressed);
    compressed[compressed.len - 8] ^= 0x01; // one flipped bit in the stored CRC-32
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);

    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{
        .max_decompressed_request_bytes = 1 << 20,
        .verify_inbound_trailer = true,
    }, null, wire, &out_buf);
    // No dedicated status for this — same generic 500 any other undecodable
    // body already gets (the handler's read failed before it sent anything).
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 Internal Server Error\r\n"));
    try testing.expect(std.mem.find(u8, got, "Connection: close\r\n") != null);
}

test "serveStream: verify_inbound_trailer on — ISIZE off by one is refused" {
    const plain = strRepeat("gzipped-body!", 4);
    const compressed = try gzipAlloc(plain);
    defer testing.allocator.free(compressed);
    const isize_bytes = compressed[compressed.len - 4 ..][0..4];
    std.mem.writeInt(u32, isize_bytes, std.mem.readInt(u32, isize_bytes, .little) + 1, .little);
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);

    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{
        .max_decompressed_request_bytes = 1 << 20,
        .verify_inbound_trailer = true,
    }, null, wire, &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 Internal Server Error\r\n"));
}

test "serveStream: verify_inbound_trailer on — a truncated trailer is refused" {
    const plain = strRepeat("gzipped-body!", 4);
    const compressed = try gzipAlloc(plain);
    defer testing.allocator.free(compressed);
    const short = compressed[0 .. compressed.len - 1]; // drop the trailer's last byte
    const wire = try gzipRequest("gzip", short);
    defer testing.allocator.free(wire);

    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{
        .max_decompressed_request_bytes = 1 << 20,
        .verify_inbound_trailer = true,
    }, null, wire, &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 Internal Server Error\r\n"));
}

test "serveStream: verify_inbound_trailer on — FEXTRA/FNAME/FHCRC header variants still round-trip" {
    const plain = strRepeat("header-variant-body", 3);
    var header: std.ArrayList(u8) = .empty;
    defer header.deinit(testing.allocator);
    const flg: u8 = 0b0001_1110; // FHCRC | FEXTRA | FNAME | FCOMMENT
    try header.appendSlice(testing.allocator, &[_]u8{ 0x1f, 0x8b, 0x08, flg, 0, 0, 0, 0, 0, 0x03 });
    try header.appendSlice(testing.allocator, &[_]u8{ 3, 0, 'a', 'b', 'c' }); // FEXTRA: XLEN=3
    try header.appendSlice(testing.allocator, "note.txt");
    try header.append(testing.allocator, 0); // FNAME, NUL-terminated
    try header.appendSlice(testing.allocator, "a comment");
    try header.append(testing.allocator, 0); // FCOMMENT, NUL-terminated
    try header.appendSlice(testing.allocator, &[_]u8{ 0xab, 0xcd }); // FHCRC, unverified

    const compressed = try gzipMemberWithHeader(header.items, plain);
    defer testing.allocator.free(compressed);
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);

    var out_buf: [4096]u8 = undefined;
    const got = runStreamWith(.{
        .max_decompressed_request_bytes = 1 << 20,
        .verify_inbound_trailer = true,
    }, null, wire, &out_buf);
    try testing.expect(std.mem.endsWith(u8, got, plain));
}

test "serveStream: the same corrupt trailer is ACCEPTED when verify_inbound_trailer is off (today's default)" {
    const plain = strRepeat("gzipped-body!", 4);
    const compressed = try gzipAlloc(plain);
    defer testing.allocator.free(compressed);
    compressed[compressed.len - 8] ^= 0x01; // the same flipped CRC bit as above
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);

    var out_buf: [4096]u8 = undefined;
    // `verify_inbound_trailer` defaults to false: decoding still succeeds
    // and the handler sees the (correct) plaintext — std reads the trailer
    // but, without the option, nothing ever compares it.
    const got = runStreamWith(.{ .max_decompressed_request_bytes = 1 << 20 }, null, wire, &out_buf);
    try testing.expect(std.mem.endsWith(u8, got, plain));
}

// ── tests (in-process integration — Phase-1 client vs this server) ──────────

fn serveWrap(s: *Server) void {
    s.serve() catch {};
}

test "integration: Phase-1 client drives the server over loopback" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var hits: Hits = .init(0);
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .context = &hits,
        .server_name = "zl-test",
        // Small response buffer so /big streams chunked over the real wire.
        .response_buffer_size = 32,
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const port = server.boundAddress().getPort();
    var client = http.Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;

    { // GET with a query string
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/hello?x=1", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("text/plain", res.header("content-type").?);
        try testing.expectEqualStrings("x=1", res.header("x-query").?);
        try testing.expectEqualStrings("zl-test", res.header("server").?);
        try testing.expect(std.mem.endsWith(u8, res.header("date").?, "GMT"));
        const body = try res.readAllAlloc(testing.allocator, 1024);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello", body);
    }

    { // POST with a body → echoed back
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/echo", .{port});
        var res = try client.request(.post, url, .{ .body = "ping pong data" });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 1024);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("ping pong data", body);
    }

    { // Client reuse: server streams chunked, client decodes it
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/big", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expect(res.head.chunked);
        const body = try res.readAllAlloc(testing.allocator, 4096);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings(big_body, body);
    }

    try testing.expectEqual(@as(u32, 3), hits.load(.monotonic));
}

test "integration: multicore accept engine (SO_REUSEPORT) serves across N listeners" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const n_listeners = 4;
    var hits: Hits = .init(0);
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .context = &hits,
        .accept_threads = n_listeners, // bind 4 SO_REUSEPORT listeners
    });
    defer server.deinit();
    server.bind() catch |err| {
        // Not an environment problem: the group could not form (a listener
        // without SO_REUSEPORT), which a skip would hide.
        if (server.bindErrorName()) |name| if (std.mem.eql(u8, name, "AddressInUse")) return err;
        return testkit.loopbackSkip("multicore bind failed ({t})", .{err});
    };
    // All N listeners bound the same resolved port (SO_REUSEPORT group).
    try testing.expectEqual(@as(usize, n_listeners - 1), server.aux_listeners.len);
    const port = server.boundAddress().getPort();
    for (server.aux_listeners) |l|
        try testing.expectEqual(port, l.socket.address.getPort());

    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    var client = http.Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;

    // The kernel spreads these fresh connections across the N listen queues;
    // every one must be served regardless of which listener accepted it.
    const requests = 24;
    for (0..requests) |_| {
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/hello", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 64);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello", body);
    }
    try testing.expectEqual(@as(u32, requests), hits.load(.monotonic));
}

test "integration: keep-alive — two requests on one TCP connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var hits: Hits = .init(0);
    var server = init(io, testing.allocator, .{ .handler = testHandler, .context = &hits });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const addr = server.boundAddress();
    const stream = addr.connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [8192]u8 = undefined;
    var wbuf: [1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var head_buf: [2048]u8 = undefined;

    // Request 1 — server must keep the connection open.
    try sw.interface.writeAll("GET /hello HTTP/1.1\r\nHost: t\r\n\r\n");
    try sw.interface.flush();
    const res1 = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
    try testing.expectEqual(@as(u16, 200), res1.status);
    try testing.expect(!res1.connection_close);
    try testing.expectEqual(@as(?u64, 5), res1.content_length);
    try testing.expectEqualStrings("hello", try sr.interface.take(5));

    // Request 2 on the same connection — asks for close, server honors it.
    try sw.interface.writeAll("GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try sw.interface.flush();
    const res2 = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
    try testing.expectEqual(@as(u16, 200), res2.status);
    try testing.expect(res2.connection_close);
    try testing.expectEqualStrings("hello", try sr.interface.take(5));

    // …and the server actually closes.
    try testing.expectError(error.EndOfStream, sr.interface.take(1));
    try testing.expectEqual(@as(u32, 2), hits.load(.monotonic));
}

test "integration: Server.Options defaults emit Server and Date on the wire" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Default `Options` — no `server_name`/`emit_date` override.
    var server = init(io, testing.allocator, .{ .handler = testHandler });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var head_buf: [2048]u8 = undefined;

    try sw.interface.writeAll("GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try sw.interface.flush();
    const head = try h1.readHead(&sr.interface, &head_buf);

    // Byte-level: the literal default `Server` line is on the wire …
    try testing.expect(std.mem.find(u8, head, "\r\nServer: zig-libs-http/0.1\r\n") != null);
    // … and so is a `Date:` line (value is real wall-clock, so only the
    // literal field name + colon-space is asserted, not the timestamp).
    try testing.expect(std.mem.find(u8, head, "\r\nDate: ") != null);
}

test "integration: Server.Options suppression agrees byte-for-byte with StreamOptions suppression" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // The socket path expressing the same suppression `serveStream` already
    // could — this is the finding: before `server_name`/`emit_date`
    // existed on `Options`, `connMain` always built a non-null `Now` and a
    // non-optional name, so the socket path could NOT reach this string no
    // matter what a caller passed.
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .server_name = null,
        .emit_date = false,
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var head_buf: [2048]u8 = undefined;

    try sw.interface.writeAll("GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try sw.interface.flush();
    const head = try h1.readHead(&sr.interface, &head_buf);

    // Byte-identical to `both_suppressed_head_only`, produced offline by
    // `serveStream` with `server_name = null, now = null` — the two entry
    // points now agree exactly rather than one being structurally unable
    // to omit what the other always could.
    try testing.expectEqualStrings(both_suppressed_head_only, head);
}

test "integration: stalled client is dropped after the read timeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = init(io, testing.allocator, .{ .handler = testHandler, .read_timeout_ms = 150 });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [256]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    // Send half a request head, then stall — the server must drop us.
    try sw.interface.writeAll("GET /hel");
    try sw.interface.flush();
    try testing.expectError(error.EndOfStream, sr.interface.take(1));
}

/// The R2 deadline tests' handler: `/slow` sleeps 300 ms before answering,
/// `/slow-extended` first moves its write deadline out of the way. The
/// context is the test's `std.Io`.
fn deadlineHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const io: *const std.Io = @ptrCast(@alignCast(req.context.?));
    if (std.mem.eql(u8, req.path, "/slow-extended")) try req.setWriteDeadline(10_000);
    if (std.mem.startsWith(u8, req.path, "/slow")) try sleepMs(io.*, 300);
    try rw.writeAll("done");
}

/// Connect to `server`, send `wire`, and return how long until the server
/// closed (EOF) plus what it answered before that, into `buf`.
fn timedExchange(io: std.Io, server: *Server, wire: []const u8, buf: []u8) !struct { ms: u64, got: []const u8 } {
    const stream = try server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var rbuf: [512]u8 = undefined;
    var wbuf: [512]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll(wire);
    try sw.interface.flush();
    const started = nowNs(io);
    var w: Writer = .fixed(buf);
    _ = sr.interface.streamRemaining(&w) catch {};
    return .{ .ms = (nowNs(io) - started) / std.time.ns_per_ms, .got = w.buffered() };
}

test "integration: read_header_timeout_ms cuts a head that arrives a line at a time, inside every other budget" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .read_timeout_ms = 20_000,
        .request_timeout_ms = 20_000,
        .read_header_timeout_ms = 200,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [256]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    // A header line every 80 ms, never the blank line: only the head
    // deadline (200 ms) can end it; the others are 20 s away.
    for ([_][]const u8{ "GET /hello HTTP/1.1\r\n", "Host: t\r\n", "X-A: 1\r\n", "X-B: 2\r\n", "X-C: 3\r\n", "X-D: 4\r\n" }) |line| {
        sw.interface.writeAll(line) catch break;
        sw.interface.flush() catch break;
        try sleepMs(io, 80);
    }
    const started_ns = nowNs(io);
    try testing.expectError(error.EndOfStream, sr.interface.take(1));
    try testing.expect((nowNs(io) - started_ns) / std.time.ns_per_ms < 5_000);
}

test "integration: an HTTP/1.1 connection that ends with a request unread is closed after our FIN and a while of reading, not with a reset" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Case = struct {
        name: []const u8,
        max_body: ?u64,
        declared: usize,
        first: usize,
        status: []const u8,
        ends: bool = true,
        stops: bool = false,
        /// How the request says what follows its head.
        head: enum { length, chunked, bad_version, get_close } = .length,
        /// Nothing to lend to the request: 503.
        no_buffers: bool = false,
        /// A server without a timeout, and so without a clock for the wait.
        no_clock: bool = false,
        /// The client sends on, as fast as it can, and never ends.
        floods: bool = false,
        /// No wait for what the client still sends: the connection is gone
        /// with its answer.
        at_once: bool = false,
        /// The handler comes to the body after the request's time is over.
        late: bool = false,
    };
    const Late = struct {
        fn handle(req: *Request, _: *ResponseWriter) anyerror!void {
            const at: *const std.Io = @ptrCast(@alignCast(req.context.?));
            try sleepMs(at.*, 150);
            _ = try req.reader().discardRemaining();
        }
    };
    const Nothing = struct {
        fn acquire(_: ?*anyopaque) ?StreamBuffers {
            return null;
        }
        fn release(_: ?*anyopaque, _: StreamBuffers) void {}
    };
    for ([_]Case{
        // The handler reads nothing; more than the 256 KiB that are read for
        // it lie behind its answer.
        .{ .name = "unread body", .max_body = null, .declared = 400_000, .first = 300_000, .status = "HTTP/1.1 200 " },
        // Refused at its head: nothing of the body was looked at.
        .{ .name = "413", .max_body = 1000, .declared = 200_000, .first = 100_000, .status = "HTTP/1.1 413 " },
        // A client that neither sends the rest nor closes is waited for
        // about a second, not for the read timeout.
        .{ .name = "silent", .max_body = 1000, .declared = 200_000, .first = 100_000, .status = "HTTP/1.1 413 ", .ends = false },
        // A server that is asked to stop meanwhile does not wait for it.
        .{ .name = "silent, the server stops", .max_body = 1000, .declared = 200_000, .first = 100_000, .status = "HTTP/1.1 413 ", .ends = false, .stops = true },
        // A body in chunks counts as one with a length does.
        .{ .name = "unread body in chunks", .max_body = null, .declared = 400_000, .first = 300_000, .status = "HTTP/1.1 200 ", .head = .chunked },
        // A head that is refused: what lies behind it was not looked at.
        .{ .name = "505", .max_body = null, .declared = 200_000, .first = 100_000, .status = "HTTP/1.1 505 ", .head = .bad_version },
        // Refused before its head is read, for want of memory.
        .{ .name = "503", .max_body = null, .declared = 200_000, .first = 100_000, .status = "HTTP/1.1 503 ", .no_buffers = true },
        // Without a clock a silent client would be waited for without end.
        .{ .name = "silent, no clock", .max_body = 1000, .declared = 200_000, .first = 100_000, .status = "", .ends = false, .no_clock = true },
        // What is read and dropped has a limit, well before the second is over.
        .{ .name = "sends on", .max_body = 1000, .declared = 200_000, .first = 100_000, .status = "HTTP/1.1 413 ", .ends = false, .floods = true },
        // A request without a body leaves nothing unread: no wait for the
        // client's end, which does not come here.
        .{ .name = "no body, Connection: close", .max_body = null, .declared = 0, .first = 0, .status = "HTTP/1.1 200 ", .ends = false, .head = .get_close, .at_once = true },
        // A connection that its clock ended is not one that ends by our
        // choice: the client that was not heard in time is not waited for.
        // The clock is seen by the read itself here, with the socket whole.
        .{ .name = "out of time", .max_body = null, .declared = 200_000, .first = 100, .status = "", .ends = false, .at_once = true, .late = true },
    }) |c| {
        errdefer std.debug.print("case: {s}\n", .{c.name});
        var options: Options = .{
            .handler = testHandler,
            .read_timeout_ms = 20_000,
            .request_timeout_ms = 20_000,
            .max_body_bytes = c.max_body,
        };
        if (c.no_buffers) options.buffers_provider = .{ .acquire = Nothing.acquire, .release = Nothing.release };
        if (c.late) {
            options.handler = Late.handle;
            options.context = @ptrCast(@constCast(&io));
            options.request_timeout_ms = 100;
        }
        if (c.no_clock) {
            options.read_timeout_ms = 0;
            options.request_timeout_ms = 0;
            options.write_timeout_ms = 0;
            options.read_header_timeout_ms = 0;
            options.idle_timeout_ms = 0;
            options.response_timeout_ms = 0;
        }
        var server = init(io, testing.allocator, options);
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();

        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        defer stream.close(io);
        var rbuf: [256]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        const octets = try testing.allocator.alloc(u8, c.declared);
        defer testing.allocator.free(octets);
        @memset(octets, 'u');
        switch (c.head) {
            .length => try sw.interface.print("POST /hello HTTP/1.1\r\nHost: t\r\nContent-Length: {d}\r\n\r\n", .{c.declared}),
            .chunked => try sw.interface.print("POST /hello HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n{x}\r\n", .{c.declared}),
            .bad_version => try sw.interface.print("POST /hello HTTP/9.9\r\nHost: t\r\nContent-Length: {d}\r\n\r\n", .{c.declared}),
            .get_close => try sw.interface.writeAll("GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"),
        }
        try sw.interface.writeAll(octets[0..c.first]);
        try sw.interface.flush();
        const began_ns = nowNs(io);
        // The answer is out and the server is done with the request.
        try sleepMs(io, 100);
        if (c.floods) {
            try testing.expect(std.mem.startsWith(u8, try sr.interface.takeDelimiterInclusive('\n'), c.status));
            const flood_ns = nowNs(io);
            var cut = false;
            while (!cut and (nowNs(io) - flood_ns) / std.time.ns_per_ms < 3_000) {
                sw.interface.writeAll(octets[0 .. 64 * 1024]) catch {
                    cut = true;
                };
                sw.interface.flush() catch {
                    cut = true;
                };
            }
            // After `max_unread_linger` octets, not after `unread_linger_ms`.
            try testing.expect(cut);
            try testing.expect((nowNs(io) - flood_ns) / std.time.ns_per_ms < unread_linger_ms - 300);
            try waitNoConns(io, &server);
            continue;
        }
        if (c.no_clock) {
            // Closed at once, with octets unread: the answer may be lost to
            // the reset. What counts is that nobody is waited for.
            var lost: [1024]u8 = undefined;
            var lw: Writer = .fixed(&lost);
            _ = sr.interface.streamRemaining(&lw) catch {};
            try waitNoConns(io, &server);
            try testing.expect((nowNs(io) - began_ns) / std.time.ns_per_ms < unread_linger_ms - 300);
            continue;
        }
        if (c.ends) {
            // What a client that did not look yet still sends: all of it is
            // taken, where a reset would fail one of the writes or the read.
            const rest = octets[c.first..];
            try sw.interface.writeAll(rest[0 .. rest.len / 2]);
            try sw.interface.flush();
            try sleepMs(io, 30);
            try sw.interface.writeAll(rest[rest.len / 2 ..]);
            try sw.interface.flush();
            try stream.shutdown(io, .send);
        }
        // The connection reads for most of a second still: half of one is
        // enough only when the shutdown ends that.
        if (c.stops) try server.shutdownGraceful(500);
        var got: [1024]u8 = undefined;
        var w: Writer = .fixed(&got);
        // The whole answer, then an end: `error.ReadFailed` is a reset.
        _ = try sr.interface.streamRemaining(&w);
        try testing.expect(std.mem.startsWith(u8, w.buffered(), c.status));
        try waitNoConns(io, &server);
        if (c.at_once) {
            try testing.expect((nowNs(io) - began_ns) / std.time.ns_per_ms < unread_linger_ms - 300);
        } else if (!c.ends and !c.stops) {
            const ms = (nowNs(io) - began_ns) / std.time.ns_per_ms;
            // The wait began after the request's last octets left here.
            try testing.expect(ms >= unread_linger_ms - 100);
            try testing.expect(ms < 5_000);
        }
    }
}

/// Read one `testHandler` `/hello` answer: a 200 head, then its 5-byte body.
fn expectHelloResponse(r: *Reader) !void {
    try testing.expect(std.mem.startsWith(u8, try r.takeDelimiterInclusive('\n'), "HTTP/1.1 200 "));
    while (!std.mem.eql(u8, try r.takeDelimiterInclusive('\n'), "\r\n")) {}
    try testing.expectEqualStrings("hello", try r.take(5));
}

test "integration: idle_timeout_ms ends a keep-alive wait; request_timeout_ms no longer counts it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Idle 250 ms. The whole-request deadline (150 ms) is SHORTER than the
    // idle period below: if it still counted the wait, the second request
    // would find the connection gone.
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .read_timeout_ms = 20_000,
        .request_timeout_ms = 150,
        .idle_timeout_ms = 600,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [1024]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    const req = "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n";
    try sw.interface.writeAll(req);
    try sw.interface.flush();
    try expectHelloResponse(&sr.interface);
    try sleepMs(io, 300); // idle: past request_timeout_ms, inside idle_timeout_ms
    try sw.interface.writeAll(req);
    try sw.interface.flush();
    // The second answer arrives on the same connection…
    try expectHelloResponse(&sr.interface);
    // …and then the idle deadline closes it, long before the 20 s stall.
    const started_ns = nowNs(io);
    var drain: [256]u8 = undefined;
    var dw: Writer = .fixed(&drain);
    _ = sr.interface.streamRemaining(&dw) catch {};
    try testing.expect((nowNs(io) - started_ns) / std.time.ns_per_ms < 5_000);
}

test "integration: idle_timeout_ms does not bound the wait for the FIRST request; read_timeout_ms does" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A long idle timeout and a short stall: a client that connects and
    // sends nothing is cut off by the stall (Go: IdleTimeout starts after
    // the first response), not held for the idle period.
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .read_timeout_ms = 150,
        // Short enough that the old behaviour fails fast instead of hanging.
        .idle_timeout_ms = 3_000,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    const started_ns = nowNs(io);
    _ = sr.interface.discardRemaining() catch {};
    try testing.expect((nowNs(io) - started_ns) / std.time.ns_per_ms < 1_500);
}

/// One connection against a server with short timeouts; `send` is written
/// first (keep-alive requests, a partial head…), then the client waits for
/// the server to cut it off. Returns the `on_error` log once serving ended.
fn timeoutReportFor(send: []const u8, read_response: bool) !ErrorLogForTest {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: ErrorLogForTest = .{};
    {
        var server = init(io, testing.allocator, .{
            .handler = testHandler,
            .read_timeout_ms = 150,
            .idle_timeout_ms = 150,
            .request_timeout_ms = 20_000,
            .on_error = ErrorLogForTest.record,
            .on_error_ctx = &log,
        });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();

        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        defer stream.close(io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        try sw.interface.writeAll(send);
        try sw.interface.flush();
        if (read_response) try expectHelloResponse(&sr.interface);
        _ = sr.interface.discardRemaining() catch {};
        // The report fires after the reaper shut the socket down: let the
        // connection task finish before the server is stopped.
        while (server.active_conns.load(.monotonic) != 0) try sleepMs(io, 5);
    }
    return log;
}

test "on_error: a timed-out connection is reported once, with its phase" {
    const cases = [_]struct { send: []const u8, read_response: bool, want: anyerror }{
        .{ .send = "", .read_response = false, .want = error.NoRequestTimeout },
        .{ .send = "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", .read_response = true, .want = error.IdleTimeout },
        .{ .send = "GET /hello HTTP/1.1\r\nHo", .read_response = false, .want = error.HeadTimeout },
        .{ .send = "POST /hello HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\nabc", .read_response = false, .want = error.BodyTimeout },
    };
    for (cases) |c| {
        const log = try timeoutReportFor(c.send, c.read_response);
        var timed: usize = 0;
        for (log.events[0..log.n]) |e| if (e.kind == .timed_out) {
            timed += 1;
            testing.expectEqual(@as(?anyerror, c.want), e.err) catch |err| {
                std.debug.print("send {s}: got {?}\n", .{ c.send, e.err });
                return err;
            };
        };
        try testing.expectEqual(@as(usize, 1), timed);
    }
}

const ConnStateCount = struct {
    new: std.atomic.Value(u32) = .init(0),
    closed: std.atomic.Value(u32) = .init(0),

    fn record(ctx: ?*anyopaque, _: ?net.IpAddress, state: ConnState) void {
        const c: *ConnStateCount = @ptrCast(@alignCast(ctx.?));
        switch (state) {
            .new => _ = c.new.fetchAdd(1, .monotonic),
            .closed => _ = c.closed.fetchAdd(1, .monotonic),
            else => {},
        }
    }
};

/// Wait until every connection task of `server` has finished (the timeout
/// report fires before the count drops).
fn waitNoConns(io: std.Io, server: *Server) !void {
    var waited: u32 = 0;
    while (server.activeConnections() != 0) : (waited += 10) {
        if (waited > 5000) return error.ConnectionNeverDropped;
        try sleepMs(io, 10);
    }
}

/// Counts the connections a test's server took. It only grows, so waiting on
/// it cannot miss a connection that has already ended again, which waiting on
/// `activeConnections() != 0` could -- and then waited for ever.
const ConnSeen = struct {
    n: std.atomic.Value(u32) = .init(0),

    fn record(ctx: ?*anyopaque, _: ?net.IpAddress, state: ConnState) void {
        const c: *ConnSeen = @ptrCast(@alignCast(ctx.?));
        if (state == .new) _ = c.n.fetchAdd(1, .release);
    }

    fn wait(c: *ConnSeen, io: std.Io) !void {
        var waited: u32 = 0;
        while (c.n.load(.acquire) == 0) : (waited += 5) {
            if (waited > 5000) return error.ConnectionNeverSeen;
            try sleepMs(io, 5);
        }
    }
};

fn expectOneTimeout(log: *const ErrorLogForTest, want: anyerror) !void {
    var timed: usize = 0;
    for (log.events[0..log.n]) |e| if (e.kind == .timed_out) {
        timed += 1;
        try testing.expectEqual(@as(?anyerror, want), e.err);
    };
    try testing.expectEqual(@as(usize, 1), timed);
}

/// A keep-alive connection: one answered request, then `lines` of a second
/// one written `gap_ms` apart (none: silence). Returns how long after the
/// second request began the server cut the connection, and the phase it
/// reported.
fn secondRequestCut(read_ms: u32, header_ms: u32, idle_ms: u32, lines: []const []const u8, gap_ms: u32) !struct { ms: u64, err: ?anyerror } {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: ErrorLogForTest = .{};
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .read_timeout_ms = read_ms,
        .read_header_timeout_ms = header_ms,
        .idle_timeout_ms = idle_ms,
        .request_timeout_ms = 20_000,
        .on_error = ErrorLogForTest.record,
        .on_error_ctx = &log,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [512]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /hello HTTP/1.1\r\nHost: t\r\n\r\n");
    try sw.interface.flush();
    try expectHelloResponse(&sr.interface);
    const started_ns = nowNs(io);
    for (lines) |line| {
        sw.interface.writeAll(line) catch break;
        sw.interface.flush() catch break;
        if (gap_ms != 0) try sleepMs(io, gap_ms);
    }
    _ = sr.interface.discardRemaining() catch {};
    const ms = (nowNs(io) - started_ns) / std.time.ns_per_ms;
    try waitNoConns(io, &server);
    var err: ?anyerror = null;
    for (log.events[0..log.n]) |e| if (e.kind == .timed_out) {
        err = e.err;
    };
    return .{ .ms = ms, .err = err };
}

test "timeouts: the head deadline starts at the first byte of a LATER request too, whatever the idle deadline is" {
    // A head trickled a line at a time on the second request: only the head
    // deadline (200 ms) can end it; the stall, idle and request deadlines are seconds away.
    const r = try secondRequestCut(8_000, 200, 8_000, &.{ "GET /hello HTTP/1.1\r\n", "Host: t\r\n", "X-A: 1\r\n", "X-B: 2\r\n", "X-C: 3\r\n", "X-D: 4\r\n" }, 80);
    try testing.expect(r.ms < 4_000);
    try testing.expectEqual(@as(?anyerror, error.HeadTimeout), r.err);
}

test "timeouts: the stall timeout bounds a partial head on a later request even with an idle deadline" {
    // Only the stall timeout (200 ms) applies to the partial head: no head
    // deadline, an idle deadline of seconds (which must not replace the stall once the request began).
    const r = try secondRequestCut(200, 0, 8_000, &.{"GET /hello HTTP/1.1\r\nHo"}, 0);
    try testing.expect(r.ms < 4_000);
    try testing.expectEqual(@as(?anyerror, error.HeadTimeout), r.err);
}

test "timeouts: without an idle deadline the stall timeout ends a keep-alive wait" {
    const r = try secondRequestCut(200, 0, 0, &.{}, 0);
    try testing.expect(r.ms < 4_000);
    try testing.expectEqual(@as(?anyerror, error.IdleTimeout), r.err);
}

/// One answered request on a server with `on_error` set; the connection then
/// ends without any deadline (`close_header`: the server closes after the
/// response; otherwise the client closes first). Returns how many
/// `.timed_out` events `on_error` saw.
fn timedOutEventsAfterCleanEnd(close_header: bool) !usize {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: ErrorLogForTest = .{};
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .read_timeout_ms = 8_000,
        .on_error = ErrorLogForTest.record,
        .on_error_ctx = &log,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    {
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        defer stream.close(io);
        var rbuf: [512]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        try sw.interface.writeAll(if (close_header)
            "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
        else
            "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n");
        try sw.interface.flush();
        try expectHelloResponse(&sr.interface);
        if (close_header) _ = sr.interface.discardRemaining() catch {};
    }
    try waitNoConns(io, &server);
    var timed: usize = 0;
    for (log.events[0..log.n]) |e| if (e.kind == .timed_out) {
        timed += 1;
    };
    return timed;
}

test "on_error: a connection that ends without a deadline reports no timed_out (mutation 2026-11-15)" {
    try testing.expectEqual(@as(usize, 0), try timedOutEventsAfterCleanEnd(true));
    try testing.expectEqual(@as(usize, 0), try timedOutEventsAfterCleanEnd(false));
}

test "on_error: a response that outlives response_timeout_ms is reported as ResponseTimeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var io = threaded.io();
    var log: ErrorLogForTest = .{};
    var server = init(io, testing.allocator, .{
        .handler = deadlineHandler,
        .context = @ptrCast(&io),
        .read_timeout_ms = 20_000,
        .write_timeout_ms = 20_000,
        .response_timeout_ms = 100,
        .on_error = ErrorLogForTest.record,
        .on_error_ctx = &log,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    var buf: [1024]u8 = undefined;
    const slow = try timedExchange(io, &server, "GET /slow HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqual(@as(usize, 0), slow.got.len);
    try waitNoConns(io, &server);
    try expectOneTimeout(&log, error.ResponseTimeout);
}

test "on_error: a client that stops reading is reported as WriteTimeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: ErrorLogForTest = .{};
    var seen: ConnSeen = .{};
    var server = init(io, testing.allocator, .{
        .handler = bigHandler,
        .write_timeout_ms = 150,
        .on_conn_state = ConnSeen.record,
        .on_conn_state_ctx = &seen,
        .on_error = ErrorLogForTest.record,
        .on_error_ctx = &log,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    const small = std.mem.toBytes(@as(c_int, 2048));
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &small) catch {};
    var wbuf: [256]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
    try sw.interface.flush();
    try seen.wait(io);
    try waitNoConns(io, &server);
    try expectOneTimeout(&log, error.WriteTimeout);
}

/// Records `Options.on_conn_closed` for the tests: how often it fired, and the
/// last summary (written before the count, read after it).
const SummaryRec = struct {
    n: std.atomic.Value(u32) = .init(0),
    sum: ConnSummary = undefined,
    /// Filled in by the test after the connection ended: the monotonic time
    /// since the test began, an upper bound for any `sum.duration_ns`.
    bound_ns: u64 = 0,

    fn record(ctx: ?*anyopaque, summary: ConnSummary) void {
        const r: *SummaryRec = @ptrCast(@alignCast(ctx.?));
        r.sum = summary;
        _ = r.n.fetchAdd(1, .release);
    }
};

const CloseHow = enum { server_cuts, client_closes, client_resets };

/// One connection against a server with short timeouts and a summary hook:
/// `send` is written, `responses` answers are read back, then the connection
/// ends as `how` says. Returns the summary once the connection task finished.
fn summaryFor(send: []const u8, responses: usize, how: CloseHow) !SummaryRec {
    return summaryForOpts(send, responses, how, false);
}

fn summaryForOpts(send: []const u8, responses: usize, how: CloseHow, h2c: bool) !SummaryRec {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var rec: SummaryRec = .{};
    const began_ns = nowNs(io);
    {
        var server = init(io, testing.allocator, .{
            .handler = testHandler,
            .enable_h2c = h2c,
            .read_timeout_ms = 150,
            .idle_timeout_ms = 150,
            .request_timeout_ms = 20_000,
            .on_conn_closed = SummaryRec.record,
            .on_conn_closed_ctx = &rec,
        });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();

        {
            const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
                return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
            defer stream.close(io);
            var rbuf: [1024]u8 = undefined;
            var wbuf: [256]u8 = undefined;
            var sr = stream.reader(io, &rbuf);
            var sw = stream.writer(io, &wbuf);
            try sw.interface.writeAll(send);
            try sw.interface.flush();
            for (0..responses) |_| try expectHelloResponse(&sr.interface);
            switch (how) {
                .server_cuts => _ = sr.interface.discardRemaining() catch {},
                .client_closes => {},
                .client_resets => {
                    // Let the server accept and block in its read first: a reset
                    // that lands before the accept leaves nothing to summarize.
                    var waited: u32 = 0;
                    while (server.activeConnections() == 0) : (waited += 10) {
                        if (waited > 5000) return error.ConnectionNeverAccepted;
                        try sleepMs(io, 10);
                    }
                    try sleepMs(io, 50);
                    // SO_LINGER {on, 0}: the close below sends RST instead of FIN.
                    const linger: extern struct { onoff: c_int, secs: c_int } = .{ .onoff = 1, .secs = 0 };
                    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.LINGER, &std.mem.toBytes(linger)) catch
                        return testkit.loopbackSkip("SO_LINGER unavailable", .{});
                },
            }
        }
        try waitNoConns(io, &server);
    }
    rec.bound_ns = nowNs(io) - began_ns;
    return rec;
}

/// The summary of one `/big` response that the client never reads: it either
/// leaves the server's write to hit `write_timeout_ms`, or resets the socket
/// while the server is blocked in that write.
fn bigSummary(write_timeout_ms: u32, reset: bool) !SummaryRec {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var rec: SummaryRec = .{};
    var seen: ConnSeen = .{};
    const began_ns = nowNs(io);
    {
        var server = init(io, testing.allocator, .{
            .handler = bigHandler,
            .write_timeout_ms = write_timeout_ms,
            .on_conn_state = ConnSeen.record,
            .on_conn_state_ctx = &seen,
            .on_conn_closed = SummaryRec.record,
            .on_conn_closed_ctx = &rec,
        });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();
        {
            const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
                return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
            defer stream.close(io);
            const small = std.mem.toBytes(@as(c_int, 2048));
            std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &small) catch {};
            var wbuf: [256]u8 = undefined;
            var sw = stream.writer(io, &wbuf);
            try sw.interface.writeAll("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
            try sw.interface.flush();
            try seen.wait(io);
            if (reset) {
                // Let the server fill the socket buffers and block in its write.
                try sleepMs(io, 100);
                const linger: extern struct { onoff: c_int, secs: c_int } = .{ .onoff = 1, .secs = 0 };
                std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.LINGER, &std.mem.toBytes(linger)) catch
                    return testkit.loopbackSkip("SO_LINGER unavailable", .{});
            } else {
                try waitNoConns(io, &server);
            }
        }
        try waitNoConns(io, &server);
    }
    rec.bound_ns = nowNs(io) - began_ns;
    return rec;
}

test "on_conn_closed: keep-alive with 3 requests then a client close is normal, requests 3" {
    const get = "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n";
    const rec = try summaryFor(get ++ get ++ get, 3, .client_closes);
    try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
    try testing.expectEqual(ConnEnd.normal, rec.sum.end);
    try testing.expectEqual(@as(u64, 3), rec.sum.requests);
    try testing.expect(rec.sum.peer != null);
    try testing.expect(rec.sum.duration_ns > 0);
    try testing.expect(rec.sum.duration_ns <= rec.bound_ns);
}

test "on_conn_closed: Connection: close after one request is normal" {
    const rec = try summaryFor("GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", 1, .server_cuts);
    try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
    try testing.expectEqual(ConnEnd.normal, rec.sum.end);
    try testing.expectEqual(@as(?TimeoutPhase, null), rec.sum.timeout_phase);
    try testing.expectEqual(@as(u64, 1), rec.sum.requests);
}

test "on_conn_closed: a deadline that ends the connection is timed_out, in every phase" {
    const cases = [_]struct { send: []const u8, responses: usize, requests: u64, phase: TimeoutPhase }{
        .{ .send = "", .responses = 0, .requests = 0, .phase = .idle },
        .{ .send = "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", .responses = 1, .requests = 1, .phase = .idle },
        .{ .send = "GET /hello HTTP/1.1\r\nHo", .responses = 0, .requests = 1, .phase = .head },
        .{ .send = "POST /hello HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\nabc", .responses = 0, .requests = 1, .phase = .body },
    };
    for (cases) |c| {
        const rec = try summaryFor(c.send, c.responses, .server_cuts);
        try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
        try testing.expectEqual(ConnEnd.timed_out, rec.sum.end);
        try testing.expectEqual(c.requests, rec.sum.requests);
        try testing.expectEqual(@as(?TimeoutPhase, c.phase), rec.sum.timeout_phase);
        // The deadline (150 ms) is what ended it: the duration spans it, and
        // is measured from the start of serving, not from some epoch.
        try testing.expect(rec.sum.duration_ns >= 100 * std.time.ns_per_ms);
        try testing.expect(rec.sum.duration_ns <= rec.bound_ns);
    }
}

test "on_conn_closed: h2c enabled, a peer that sends nothing is timed_out, one that resets is errored (requests 0)" {
    const stalled = try summaryForOpts("", 0, .server_cuts, true);
    try testing.expectEqual(@as(u32, 1), stalled.n.load(.acquire));
    try testing.expectEqual(ConnEnd.timed_out, stalled.sum.end);
    try testing.expectEqual(@as(?TimeoutPhase, .idle), stalled.sum.timeout_phase);
    try testing.expectEqual(@as(u64, 0), stalled.sum.requests);
    const reset = try summaryForOpts("", 0, .client_resets, true);
    try testing.expectEqual(@as(u32, 1), reset.n.load(.acquire));
    try testing.expectEqual(ConnEnd.errored, reset.sum.end);
    try testing.expectEqual(@as(?TimeoutPhase, null), reset.sum.timeout_phase);
    try testing.expectEqual(@as(u64, 0), reset.sum.requests);
}

test "on_conn_closed: a write stall is timed_out; a reset during the write is errored" {
    const stalled = try bigSummary(150, false);
    try testing.expectEqual(@as(u32, 1), stalled.n.load(.acquire));
    try testing.expectEqual(ConnEnd.timed_out, stalled.sum.end);
    try testing.expectEqual(@as(?TimeoutPhase, .write), stalled.sum.timeout_phase);
    try testing.expectEqual(@as(u64, 1), stalled.sum.requests);
    const reset = try bigSummary(20_000, true);
    try testing.expectEqual(@as(u32, 1), reset.n.load(.acquire));
    try testing.expectEqual(ConnEnd.errored, reset.sum.end);
    try testing.expectEqual(@as(?TimeoutPhase, null), reset.sum.timeout_phase);
    try testing.expectEqual(@as(u64, 1), reset.sum.requests);
}

/// What `canceledSummary` observes instead of sleeping. Each field is a fact
/// the test waits for (with a deadline that fails loudly), never a guess.
const CancelProbe = struct {
    /// `.idle` states seen: the connection answered and is about to wait for
    /// its next request (`on_conn_state`).
    idle: std.atomic.Value(u32) = .init(0),
    /// 16 KiB chunks `slowBigHandler` has handed to the socket so far.
    var chunks: std.atomic.Value(u32) = .init(0);

    fn onState(ctx: ?*anyopaque, _: ?net.IpAddress, state: ConnState) void {
        const p: *CancelProbe = @ptrCast(@alignCast(ctx.?));
        if (state == .idle) _ = p.idle.fetchAdd(1, .release);
    }
};

/// `bigHandler` that counts the chunks it has written, so a test can see the
/// response stop advancing (the socket buffers are full and the write blocks).
fn countingBigHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    _ = req;
    const chunk: [16 * 1024]u8 = @splat('b');
    for (0..256) |_| {
        try rw.writeAll(&chunk);
        _ = CancelProbe.chunks.fetchAdd(1, .release);
    }
}

/// An `Io` that tells when `serve` waits for its connections, and
/// whose accept can fail for good.
const ServeIo = struct {
    inner: std.Io,
    vtable: std.Io.VTable,

    /// The word `serve` waits on for its connections.
    var draining_on: std.atomic.Value(?*const u32) = .init(null);
    var waits: std.atomic.Value(bool) = .init(false);
    var fail_accept: std.atomic.Value(bool) = .init(false);
    var base: *const std.Io.VTable = undefined;

    fn init(t: *ServeIo, inner: std.Io) void {
        t.* = .{ .inner = inner, .vtable = inner.vtable.* };
        base = inner.vtable;
        draining_on.store(null, .release);
        waits.store(false, .release);
        fail_accept.store(false, .release);
        t.vtable.futexWait = futexWait;
        t.vtable.netAccept = netAccept;
    }

    fn io(t: *ServeIo) std.Io {
        return .{ .userdata = t.inner.userdata, .vtable = &t.vtable };
    }

    fn futexWait(ud: ?*anyopaque, ptr: *const u32, expected: u32, timeout: std.Io.Timeout) std.Io.Cancelable!void {
        if (ptr == draining_on.load(.acquire)) waits.store(true, .release);
        return base.futexWait(ud, ptr, expected, timeout);
    }

    fn netAccept(ud: ?*anyopaque, handle: net.Socket.Handle, options: net.Server.AcceptOptions) net.Server.AcceptError!net.Socket {
        const socket = try base.netAccept(ud, handle, options);
        if (!fail_accept.load(.acquire)) return socket;
        base.netClose(ud, &.{socket});
        return error.NetworkDown;
    }

    fn draining(_: void) bool {
        return waits.load(.acquire);
    }
};

/// Poll `ready(ctx)` every 2 ms for at most 10 s; the test fails (printing
/// `what`) when it never holds. A generous deadline, so load only slows the
/// test and never decides its outcome.
fn awaitCondition(io: std.Io, what: []const u8, ctx: anytype, comptime ready: fn (@TypeOf(ctx)) bool) !void {
    var waited: u32 = 0;
    while (!ready(ctx)) : (waited += 2) {
        if (waited > 10_000) {
            std.debug.print("awaitCondition: never saw: {s}\n", .{what});
            return error.ConditionNeverHeld;
        }
        try sleepMs(io, 2);
    }
}

fn probeIdle(p: *CancelProbe) bool {
    return p.idle.load(.acquire) != 0;
}

/// True once the response has stopped advancing for 60 ms (the write is
/// blocked on a full socket) or has been written whole. Only the coverage of
/// the test rides on this: a cancelation delivered a moment early meets the
/// same write and ends the connection the same way.
fn probeWriteBlocked(last: *u32) bool {
    const now = CancelProbe.chunks.load(.acquire);
    if (now == 256) return true;
    defer last.* = now;
    return now != 0 and now == last.*;
}

/// A server whose `serve` task is canceled while one connection waits in a
/// read (`big` false: idle after one answer) or is stuck in a write (`big`
/// true: a `/big` response the client never reads). The summary it reports.
fn canceledSummary(big: bool) !SummaryRec {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var watched: ServeIo = undefined;
    watched.init(threaded.io());
    const io = watched.io();
    var rec: SummaryRec = .{};
    var probe: CancelProbe = .{};
    CancelProbe.chunks.store(0, .release);
    {
        var server = init(io, testing.allocator, .{
            .handler = if (big) countingBigHandler else testHandler,
            .read_timeout_ms = 20_000,
            .idle_timeout_ms = 20_000,
            .write_timeout_ms = 20_000,
            .on_conn_closed = SummaryRec.record,
            .on_conn_closed_ctx = &rec,
            .on_conn_state = CancelProbe.onState,
            .on_conn_state_ctx = &probe,
        });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        var serving = try io.concurrent(serve, .{&server});
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
            serving.cancel(io) catch {};
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        defer stream.close(io);
        const small = std.mem.toBytes(@as(c_int, 2048));
        std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &small) catch {};
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        sw.interface.writeAll(if (big) "GET /big HTTP/1.1\r\nHost: t\r\n\r\n" else "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n") catch |err| {
            serving.cancel(io) catch {};
            return err;
        };
        sw.interface.flush() catch |err| {
            serving.cancel(io) catch {};
            return err;
        };
        if (!big) expectHelloResponse(&sr.interface) catch |err| {
            serving.cancel(io) catch {};
            return err;
        };
        // The server is now blocked in its read (the `.idle` state fires right
        // before the wait for the next request) / in its write.
        const reached = if (big) blk: {
            var last: u32 = 0;
            break :blk awaitCondition(io, "the response write to block", &last, probeWriteBlocked);
        } else awaitCondition(io, "the connection to go idle", &probe, probeIdle);
        reached catch |err| {
            serving.cancel(io) catch {};
            return err;
        };
        // Stop the accept loop first: the cancelation is to meet the wait for
        // the connections, not the blocked `accept`.
        ServeIo.draining_on.store(&server.running.state.raw, .release);
        server.shutdown();
        awaitCondition(io, "serve to wait for its connections", {}, ServeIo.draining) catch |err| {
            serving.cancel(io) catch {};
            return err;
        };
        try testing.expectError(error.Canceled, serving.cancel(io));
    }
    return rec;
}

test "on_conn_closed: a server canceled under a blocked read or write ends the connection as normal, not errored" {
    for ([_]bool{ false, true }) |big| {
        const rec = try canceledSummary(big);
        try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
        try testing.expectEqual(ConnEnd.normal, rec.sum.end);
        try testing.expectEqual(@as(u64, 1), rec.sum.requests);
    }
}

/// Uses up a cancelation, then waits for a body that does not come.
const Deaf = struct {
    io: std.Io,
    in: std.atomic.Value(u32) = .init(0),

    fn run(req: *Request, _: *ResponseWriter) anyerror!void {
        const d: *Deaf = @ptrCast(@alignCast(req.context.?));
        _ = d.in.fetchAdd(1, .release);
        sleepMs(d.io, 8000) catch {};
        _ = try req.reader().discardRemaining();
    }

    fn both(d: *Deaf) bool {
        return d.in.load(.acquire) == 2;
    }
};

test "serve: whatever ends it, no connection that used up its cancelation keeps it waiting" {
    const Way = enum { canceled_accepting, canceled_draining, accept_failed };
    for ([_]u32{ 1, 3 }) |loops| for (std.enums.values(Way)) |way| {
        errdefer std.debug.print("{d} accept loops, {t}\n", .{ loops, way });
        var threaded = std.Io.Threaded.init(testing.allocator, .{});
        defer threaded.deinit();
        var watched: ServeIo = undefined;
        watched.init(threaded.io());
        const io = watched.io();
        var deaf: Deaf = .{ .io = io };
        const limit_ms = 4000;
        var server = init(io, testing.allocator, .{
            .handler = Deaf.run,
            .context = &deaf,
            .accept_threads = loops,
            // What ended such a connection before.
            .read_timeout_ms = limit_ms,
        });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        var serving = try io.concurrent(serve, .{&server});
        errdefer serving.cancel(io) catch {};
        var streams: [2]net.Stream = undefined;
        for (&streams, 0..) |*stream, i| {
            errdefer for (streams[0..i]) |x| x.close(io);
            stream.* = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
                return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
            var sw = stream.writer(io, &.{});
            try sw.interface.writeAll("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\n");
        }
        defer for (streams) |x| x.close(io);
        try awaitCondition(io, "both handlers to run", &deaf, Deaf.both);

        const began = nowNs(io);
        switch (way) {
            .canceled_accepting => try testing.expectError(error.Canceled, serving.cancel(io)),
            .canceled_draining => {
                // With several loops their threads wait for the connections, and
                // `serve` for the threads, from the start.
                if (loops == 1) ServeIo.draining_on.store(&server.running.state.raw, .release);
                server.shutdown();
                if (loops == 1) try awaitCondition(io, "serve to wait for its connections", {}, ServeIo.draining);
                try testing.expectError(error.Canceled, serving.cancel(io));
            },
            .accept_failed => {
                ServeIo.fail_accept.store(true, .release);
                const last = try server.boundAddress().connect(io, .{ .mode = .stream });
                defer last.close(io);
                try testing.expectError(error.AcceptFailed, serving.await(io));
            },
        }
        try testing.expect(nowNs(io) - began < limit_ms / 2 * std.time.ns_per_ms);
        try testing.expectEqual(@as(usize, 0), server.activeConnections());
    };
}

test "on_conn_closed: a connection the server cannot size working memory for is refused (requests 0)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var rec: SummaryRec = .{};
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .on_conn_closed = SummaryRec.record,
        .on_conn_closed_ctx = &rec,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    // `options` is a pub field: an overflowing layout is refused per connection
    // (`slabSize` null), not only by `init`.
    server.options.read_buffer_size = std.math.maxInt(usize);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    {
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        defer stream.close(io);
        var rbuf: [64]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        _ = sr.interface.discardRemaining() catch {};
    }
    try waitNoConns(io, &server);
    var waited: u32 = 0;
    while (rec.n.load(.acquire) == 0) : (waited += 10) {
        if (waited > 5000) return error.SummaryNeverFired;
        try sleepMs(io, 10);
    }
    try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
    try testing.expectEqual(ConnEnd.refused, rec.sum.end);
    try testing.expectEqual(@as(u64, 0), rec.sum.requests);
    try testing.expect(rec.sum.peer != null);
}

test "on_conn_closed: a reset socket is errored, not timed_out" {
    const rec = try summaryFor("GET /hello HTTP/1.1\r\nHo", 0, .client_resets);
    try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
    try testing.expectEqual(ConnEnd.errored, rec.sum.end);
    try testing.expectEqual(@as(?TimeoutPhase, null), rec.sum.timeout_phase);
    try testing.expectEqual(@as(u64, 1), rec.sum.requests);
}

test "on_conn_closed: a silent HTTP/2 connection is timed_out (h2c, requests 0)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var rec: SummaryRec = .{};
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .enable_h2c = true,
        .read_timeout_ms = 150,
        .on_conn_closed = SummaryRec.record,
        .on_conn_closed_ctx = &rec,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [512]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    try sw.interface.flush();
    _ = sr.interface.discardRemaining() catch {};
    try waitNoConns(io, &server);
    try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
    try testing.expectEqual(ConnEnd.timed_out, rec.sum.end);
    // h2 reports its read stall as `error.ReadTimeout`; the phase is `.idle`.
    try testing.expectEqual(@as(?TimeoutPhase, .idle), rec.sum.timeout_phase);
    try testing.expectEqual(@as(u64, 0), rec.sum.requests);
}

test "on_error: a silent HTTP/2 connection is reported as ReadTimeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: ErrorLogForTest = .{};
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .enable_h2c = true,
        .read_timeout_ms = 150,
        .on_error = ErrorLogForTest.record,
        .on_error_ctx = &log,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [512]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    // The client preface, then silence.
    try sw.interface.writeAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    try sw.interface.flush();
    _ = sr.interface.discardRemaining() catch {};
    try waitNoConns(io, &server);
    try expectOneTimeout(&log, error.ReadTimeout);
}

test "on_conn_closed, on_error: an HTTP/2 header block that stays open too long is timed_out in the head phase, once, as HeadTimeout" {
    const Heard = struct {
        heads: std.atomic.Value(u32) = .init(0),
        others: std.atomic.Value(u32) = .init(0),

        fn record(ctx: ?*anyopaque, kind: ErrorKind, err: ?anyerror, _: u16, _: ?net.IpAddress) void {
            const h: *@This() = @ptrCast(@alignCast(ctx.?));
            const head = kind == .timed_out and err != null and err.? == error.HeadTimeout;
            _ = (if (head) &h.heads else &h.others).fetchAdd(1, .release);
        }
    };
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var rec: SummaryRec = .{};
    var heard: Heard = .{};
    // The server's other clocks are far away.
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .enable_h2c = true,
        .read_timeout_ms = 20_000,
        .h2_limits = .{ .head_timeout = 200 * std.time.ns_per_ms },
        .on_conn_closed = SummaryRec.record,
        .on_conn_closed_ctx = &rec,
        .on_error = Heard.record,
        .on_error_ctx = &heard,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [512]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    // The preface, SETTINGS, and of a HEADERS frame of 1000 octets on stream 1
    // its nine of frame header and one more.
    try sw.interface.writeAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++ "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++
        "\x00\x03\xe8\x01\x05\x00\x00\x00\x01" ++ "\x82");
    try sw.interface.flush();
    // Then an octet of it each 300 ms: the time reads waited for the block is
    // added up, so the second of them is late at the latest, however slowly
    // the server came to its first wait.
    var sent: u32 = 0;
    while (heard.heads.load(.acquire) == 0) : (sent += 1) {
        if (sent > 40) return error.HeadNeverLate; // 12 s
        try sleepMs(io, 300);
        sw.interface.writeAll("\x82") catch break;
        sw.interface.flush() catch break;
    }
    stream.shutdown(io, .send) catch {};
    _ = sr.interface.discardRemaining() catch {};
    try waitNoConns(io, &server);
    try testing.expectEqual(@as(u32, 1), heard.heads.load(.acquire));
    try testing.expectEqual(@as(u32, 0), heard.others.load(.acquire));
    try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
    try testing.expectEqual(ConnEnd.timed_out, rec.sum.end);
    try testing.expectEqual(@as(?TimeoutPhase, .head), rec.sum.timeout_phase);
    try testing.expectEqual(@as(u64, 0), rec.sum.requests);
}

test "integration: a connection with no task to run on is dropped and reported, not served on the accept loop" {
    // One task slot, no timeouts (so no reaper takes it): the first client
    // holds it on a keep-alive connection, the second cannot get one.
    var threaded = std.Io.Threaded.init(testing.allocator, .{ .concurrent_limit = .limited(1) });
    defer threaded.deinit();
    const io = threaded.io();
    var log: ErrorLogForTest = .{};
    var states: ConnStateCount = .{};
    var rec: SummaryRec = .{};
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .read_timeout_ms = 0,
        .write_timeout_ms = 0,
        .request_timeout_ms = 0,
        .max_h2c_connection_ms = 0,
        .on_conn_closed = SummaryRec.record,
        .on_conn_closed_ctx = &rec,
        .on_error = ErrorLogForTest.record,
        .on_error_ctx = &log,
        .on_conn_state = ConnStateCount.record,
        .on_conn_state_ctx = &states,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const req = "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n";
    const first = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer first.close(io);
    var rbuf1: [1024]u8 = undefined;
    var wbuf1: [256]u8 = undefined;
    var r1 = first.reader(io, &rbuf1);
    var w1 = first.writer(io, &wbuf1);
    try w1.interface.writeAll(req);
    try w1.interface.flush();
    try expectHelloResponse(&r1.interface);

    // The second is closed without an answer (served inline, it would get one).
    const second = try server.boundAddress().connect(io, .{ .mode = .stream });
    defer second.close(io);
    var rbuf2: [256]u8 = undefined;
    var wbuf2: [256]u8 = undefined;
    var r2 = second.reader(io, &rbuf2);
    var w2 = second.writer(io, &wbuf2);
    w2.interface.writeAll(req) catch {};
    w2.interface.flush() catch {};
    var got: [256]u8 = undefined;
    var gw: Writer = .fixed(&got);
    _ = r2.interface.streamRemaining(&gw) catch {};
    try testing.expectEqual(@as(usize, 0), gw.buffered().len);
    try testing.expectEqual(@as(usize, 1), log.n);
    try testing.expectEqual(ErrorKind.server_failed, log.events[0].kind);
    try testing.expectEqual(@as(?anyerror, error.ConcurrencyUnavailable), log.events[0].err);
    // The dropped connection is still bracketed for the state hook (new, then
    // closed); the first connection is open, so it has only its `new`.
    try testing.expectEqual(@as(u32, 2), states.new.load(.monotonic));
    try testing.expectEqual(@as(u32, 1), states.closed.load(.monotonic));
    // The summary: once, for the dropped connection only (the first is open).
    try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
    try testing.expectEqual(ConnEnd.refused, rec.sum.end);
    try testing.expectEqual(@as(u64, 0), rec.sum.requests);
    try testing.expectEqual(@as(u64, 0), rec.sum.duration_ns);
    try testing.expect(rec.sum.peer != null);
    // And it no longer counts as active.
    try testing.expectEqual(@as(usize, 1), server.activeConnections());

    // The accept loop was never held: the first connection still answers.
    try w1.interface.writeAll(req);
    try w1.interface.flush();
    try expectHelloResponse(&r1.interface);
}

test "integration: read_header_timeout_ms bounds the first wait from the connection's start" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .read_timeout_ms = 20_000,
        .read_header_timeout_ms = 150,
        .idle_timeout_ms = 20_000,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    const started_ns = nowNs(io);
    _ = sr.interface.discardRemaining() catch {};
    try testing.expect((nowNs(io) - started_ns) / std.time.ns_per_ms < 5_000);
}

test "integration: response_timeout_ms ends a slow response; setWriteDeadline moves it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var io = threaded.io();
    var server = init(io, testing.allocator, .{
        .handler = deadlineHandler,
        .context = @ptrCast(&io),
        .read_timeout_ms = 20_000,
        .write_timeout_ms = 20_000,
        .response_timeout_ms = 100,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    var buf: [1024]u8 = undefined;
    // A quick answer fits the budget.
    const quick = try timedExchange(io, &server, "GET /fast HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.endsWith(u8, quick.got, "done"));
    // 300 ms of handler time against 100 ms: the write finds the deadline
    // passed and the connection is cut with nothing sent.
    var buf2: [1024]u8 = undefined;
    const slow = try timedExchange(io, &server, "GET /slow HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf2);
    try testing.expectEqual(@as(usize, 0), slow.got.len);
    // The handler moved its own deadline out: the answer arrives.
    var buf3: [1024]u8 = undefined;
    const ext = try timedExchange(io, &server, "GET /slow-extended HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf3);
    try testing.expect(std.mem.endsWith(u8, ext.got, "done"));
}

fn countHook(ctx: ?*anyopaque) void {
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
}

test "integration: shutdownGraceful closes an idle keep-alive connection, lets a slow request finish with Connection: close" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var io = threaded.io();
    var server = init(io, testing.allocator, .{
        .handler = deadlineHandler,
        .context = @ptrCast(&io),
        .read_timeout_ms = 20_000,
    });
    defer server.deinit();
    var hooks_run: usize = 0;
    try server.registerOnShutdown(&hooks_run, countHook);
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    // A: one request answered, then idle on keep-alive.
    const a = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer a.close(io);
    var a_rbuf: [512]u8 = undefined;
    var a_wbuf: [256]u8 = undefined;
    var a_r = a.reader(io, &a_rbuf);
    var a_w = a.writer(io, &a_wbuf);
    try a_w.interface.writeAll("GET /fast HTTP/1.1\r\nHost: t\r\n\r\n");
    try a_w.interface.flush();
    try testing.expect(std.mem.startsWith(u8, try a_r.interface.takeDelimiterInclusive('\n'), "HTTP/1.1 200 "));
    while (!std.mem.eql(u8, try a_r.interface.takeDelimiterInclusive('\n'), "\r\n")) {}
    try testing.expectEqualStrings("done", try a_r.interface.take(4));

    // B: a request whose handler is still sleeping when the shutdown starts.
    const b = try server.boundAddress().connect(io, .{ .mode = .stream });
    defer b.close(io);
    var b_rbuf: [512]u8 = undefined;
    var b_wbuf: [256]u8 = undefined;
    var b_r = b.reader(io, &b_rbuf);
    var b_w = b.writer(io, &b_wbuf);
    try b_w.interface.writeAll("GET /slow HTTP/1.1\r\nHost: t\r\n\r\n");
    try b_w.interface.flush();
    try sleepMs(io, 100);

    const started_ns = nowNs(io);
    try server.shutdownGraceful(5_000);
    const took_ms = (nowNs(io) - started_ns) / std.time.ns_per_ms;
    // Done when B's ~300 ms handler is; an idle A left open would have held
    // it to the deadline.
    try testing.expect(took_ms < 2_000);
    try testing.expectEqual(@as(usize, 1), hooks_run);
    try testing.expect(server.isDraining());

    var b_buf: [512]u8 = undefined;
    var b_out: Writer = .fixed(&b_buf);
    _ = b_r.interface.streamRemaining(&b_out) catch {};
    try testing.expect(std.mem.startsWith(u8, b_out.buffered(), "HTTP/1.1 200 "));
    try testing.expect(std.mem.find(u8, b_out.buffered(), "Connection: close\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, b_out.buffered(), "done"));
    try testing.expectError(error.EndOfStream, a_r.interface.take(1));
}

/// A handler that stays in its request until the test lets it go.
const HeldRequest = struct {
    io: std.Io,
    entered: std.Io.Event = .unset,
    release: std.Io.Event = .unset,

    fn handle(req: *Request, rw: *ResponseWriter) anyerror!void {
        const h: *HeldRequest = @ptrCast(@alignCast(req.context.?));
        h.entered.set(h.io);
        h.release.waitUncancelable(h.io);
        try rw.writeAll("done");
    }
};

test "integration: shutdownGraceful reports DeadlineExceeded; close then ends what is left" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var held: HeldRequest = .{ .io = io };
    var server = init(io, testing.allocator, .{
        .handler = HeldRequest.handle,
        .context = @ptrCast(&held),
        .read_timeout_ms = 20_000,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    defer held.release.set(io); // before the join, also when the test fails

    const b = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer b.close(io);
    var b_rbuf: [512]u8 = undefined;
    var b_wbuf: [256]u8 = undefined;
    var b_r = b.reader(io, &b_rbuf);
    var b_w = b.writer(io, &b_wbuf);
    try b_w.interface.writeAll("GET /slow HTTP/1.1\r\nHost: t\r\n\r\n");
    try b_w.interface.flush();
    // The request is in the handler: before that the connection may not even
    // be accepted, and a shutdown has nothing to wait for.
    try held.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(20), .clock = .awake } });
    try testing.expectError(error.DeadlineExceeded, server.shutdownGraceful(20));
    server.close();
    held.release.set(io); // an answer now would find the connection gone
    var buf: [512]u8 = undefined;
    var out: Writer = .fixed(&buf);
    _ = b_r.interface.streamRemaining(&out) catch {};
    try testing.expectEqual(@as(usize, 0), out.buffered().len);
}

test "integration: setKeepAlivesEnabled(false) answers Connection: close and serves one request per connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{ .handler = testHandler, .read_timeout_ms = 20_000 });
    defer server.deinit();
    server.setKeepAlivesEnabled(false);
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    var buf: [2048]u8 = undefined;
    const got = timedExchange(io, &server, "GET /hello HTTP/1.1\r\nHost: t\r\n\r\nGET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &buf) catch |err|
        return testkit.loopbackSkip("loopback exchange failed ({t})", .{err});
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got.got, "HTTP/1.1 200 "));
    try testing.expect(std.mem.find(u8, got.got, "Connection: close\r\n") != null);
}

test "integration: shutdownGraceful sends an idle h2c connection GOAWAY (NO_ERROR) before closing it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{ .handler = testHandler, .enable_h2c = true, .read_timeout_ms = 20_000 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [1024]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(testing.allocator);
    try wire.appendSlice(testing.allocator, h2.preface);
    try h2.encodeSettings(testing.allocator, &wire, .{});
    try sw.interface.writeAll(wire.items);
    try sw.interface.flush();
    try sleepMs(io, 100); // the session is up and waiting

    try server.shutdownGraceful(5_000);

    // Walk the frames the server sent until the close: one must be GOAWAY
    // with error code NO_ERROR.
    var saw_goaway = false;
    while (true) {
        const hdr = sr.interface.takeArray(9) catch break;
        const len = (@as(usize, hdr[0]) << 16) | (@as(usize, hdr[1]) << 8) | hdr[2];
        const payload = sr.interface.take(len) catch break;
        if (hdr[3] == 0x7) {
            saw_goaway = true;
            try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, payload[4..8], .big));
        }
    }
    try testing.expect(saw_goaway);
}

test "setReadDeadline/setWriteDeadline: Unsupported when served socket-free" {
    const H = struct {
        fn handle(req: *Request, rw: *ResponseWriter) anyerror!void {
            try testing.expectError(error.Unsupported, req.setReadDeadline(1));
            try testing.expectError(error.Unsupported, req.setWriteDeadline(1));
            try rw.writeAll("ok");
        }
    };
    var in: Reader = .fixed("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var head: [512]u8 = undefined;
    var rbody: [64]u8 = undefined;
    var resp: [64]u8 = undefined;
    var chunk: [64]u8 = undefined;
    serveStream(.{ .handler = H.handle }, &in, &out, .{ .head = &head, .request_body = &rbody, .response_body = &resp, .chunk = &chunk });
    try testing.expect(std.mem.endsWith(u8, out.buffered(), "\r\n\r\nok"));
}

test "draining: the next head to go out says Connection: close and ends the connection" {
    const H = struct {
        fn handle(req: *Request, rw: *ResponseWriter) anyerror!void {
            const flag: *std.atomic.Value(bool) = @ptrCast(@alignCast(req.context.?));
            if (std.mem.startsWith(u8, req.path, "/during")) flag.store(true, .monotonic);
            try rw.writeAll("ok");
            if (std.mem.eql(u8, req.path, "/during-streamed")) try rw.flush();
            if (std.mem.eql(u8, req.path, "/head-out")) {
                try rw.flush();
                flag.store(true, .monotonic);
            }
        }
    };
    const Case = struct { set_before: bool, first: []const u8, answers: usize, closes: usize };
    for ([_]Case{
        // Not draining at all: everything that was sent is answered.
        .{ .set_before = false, .first = "/plain", .answers = 3, .closes = 0 },
        .{ .set_before = true, .first = "/plain", .answers = 1, .closes = 1 },
        .{ .set_before = false, .first = "/during", .answers = 1, .closes = 1 },
        // The head leaves from inside the handler, after the stop began.
        .{ .set_before = false, .first = "/during-streamed", .answers = 1, .closes = 1 },
        // Too late for the first answer; the second carries it.
        .{ .set_before = false, .first = "/head-out", .answers = 2, .closes = 1 },
    }) |c| {
        errdefer std.debug.print("case {s} set_before={}\n", .{ c.first, c.set_before });
        var flag: std.atomic.Value(bool) = .init(c.set_before);
        var req_buf: [256]u8 = undefined;
        const next = "GET /n HTTP/1.1\r\nHost: t\r\n\r\n";
        var in: Reader = .fixed(try std.mem.print(&req_buf, "GET {s} HTTP/1.1\r\nHost: t\r\n\r\n" ++ next ++ next, .{c.first}));
        var out_buf: [2048]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var head: [512]u8 = undefined;
        var rbody: [64]u8 = undefined;
        var resp: [64]u8 = undefined;
        var chunk: [64]u8 = undefined;
        serveStream(.{ .handler = H.handle, .context = &flag, .draining = &flag }, &in, &out, .{ .head = &head, .request_body = &rbody, .response_body = &resp, .chunk = &chunk });
        try testing.expectEqual(c.answers, std.mem.count(u8, out.buffered(), "HTTP/1.1 200 "));
        try testing.expectEqual(c.closes, std.mem.count(u8, out.buffered(), "Connection: close\r\n"));
    }
}

test "integration: request_timeout_ms bounds the WHOLE request even when no single stall does (F6)" {
    // The per-read stall budget (`read_timeout_ms`) resets on every byte, so
    // a "dribbling" client that stays just inside it can hold a connection
    // open indefinitely -- exactly the slowloris shape `request_timeout_ms`
    // exists to close (`ConnControl.leaveIdle` arms it at the first byte). This
    // was the one guard in the module with zero coverage (A1 audit F6,
    // mutation M20 -- deleting the `armRequest()` call left 479/479 green).
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // read_timeout_ms is generous -- no individual gap below is anywhere
    // near it -- so only the whole-request deadline can be what cuts this
    // off. It is also the UNARMED path's close time (see the bound below),
    // so it is set far above that bound on purpose.
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .read_timeout_ms = 20_000,
        .request_timeout_ms = 200,
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [256]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    // One byte of the head every 80 ms: each gap is 250x under
    // read_timeout_ms, but six of them is 480 ms of wall clock -- over the
    // 200 ms whole-request deadline. If only the per-read timer were live,
    // this loop would run to completion and the server would still be
    // waiting for the rest of the head (never sent: no blank line ends it).
    const head = "GET /hello HTTP/1.1\r\n";
    for (head) |c| {
        sw.interface.writeAll(&.{c}) catch break; // server may have hung up already
        sw.interface.flush() catch break;
        try sleepMs(io, 80);
    }
    // Outcome alone does not discriminate the guard: with NO deadline armed
    // at all, `read_timeout_ms` eventually drops this connection too, just
    // ~20 s later than the request deadline would. Time the close instead.
    // Armed, the server hung up at ~200 ms, before or during the dribble
    // loop, so this read finds the close already there (~0 ms). Unarmed, the
    // loop ran to completion and this read waits out the stall fallback,
    // ~20 s minus the last 80 ms gap. The bound was 800 ms against a 5 s
    // fallback -- tight enough that a server thread descheduled on a loaded
    // CI shard could miss it; 5 s now sits 4x under the unarmed path and
    // leaves the armed path seconds of scheduling slack.
    const started_ns = nowNs(io);
    try testing.expectError(error.EndOfStream, sr.interface.take(1));
    const elapsed_ms = (nowNs(io) - started_ns) / std.time.ns_per_ms;
    try testing.expect(elapsed_ms < 5_000);
}

test "integration: an enable_h2c connection kept 'productive' forever still ends at max_h2c_connection_ms (A1 http F7)" {
    // `request_timeout_ms` is h1-only by design; before `max_h2c_connection_ms`
    // existed, NOTHING bounded an h2c connection's total lifetime. The audit's
    // shape: a peer that periodically does something the protocol layer counts
    // as progress (any PING resets `noteUnproductive`'s budget same as a real
    // stream would) keeps every existing guard from firing while paying for
    // server resources indefinitely. PINGs here are individually 40 ms apart —
    // 500x under `read_timeout_ms` — so only the new absolute cap can be what
    // ends this.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .enable_h2c = true,
        .read_timeout_ms = 20_000,
        .max_h2c_connection_ms = 150,
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [256]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(testing.allocator);
    try wire.appendSlice(testing.allocator, h2.preface);
    try h2.encodeSettings(testing.allocator, &wire, .{});
    try sw.interface.writeAll(wire.items);
    try sw.interface.flush();

    const started_ns = nowNs(io);
    var rounds: usize = 0;
    while (rounds < 20) : (rounds += 1) {
        try sleepMs(io, 40);
        wire.clearRetainingCapacity();
        h2.encodePing(testing.allocator, &wire, @splat(0), false) catch break;
        sw.interface.writeAll(wire.items) catch break; // server may have hung up
        sw.interface.flush() catch break;
    }
    // Whatever the server sent back (SETTINGS ack, PING acks, a final
    // GOAWAY) does not matter -- what matters is that reading eventually
    // hits EndOfStream, and roughly when. 20 rounds at 40 ms is 800 ms of
    // wire time; if only `read_timeout_ms` (20 s) bounded this, the loop
    // above would run to completion having sent every PING and the read
    // below would then wait out the stall fallback: ~20.8 s from
    // `started_ns`. Capped, the server hangs up at ~150 ms. The bound was
    // 1 s -- only 1.25x the loop's own 800 ms, so a loaded CI shard that
    // stretched the 40 ms sleeps could fail the armed path; 5 s is 4x under
    // the uncapped path and leaves the capped one seconds of slack.
    while (true) {
        _ = sr.interface.take(1) catch break; // EndOfStream or ReadFailed: connection is down
    }
    const elapsed_ms = (nowNs(io) - started_ns) / std.time.ns_per_ms;
    try testing.expect(elapsed_ms < 5_000);
}

// ── tests (in-process integration — Phase 2.1 hardening) ────────────────────

/// Poll `activeConnections` until it reaches `want` (bounded ≈ 10 s).
fn waitForActive(server: *Server, io: std.Io, want: usize) !void {
    var tries: usize = 0;
    while (server.activeConnections() != want) : (tries += 1) {
        if (tries > 1000) return error.TestTimeout;
        try sleepMs(io, 10);
    }
}

fn acceptCounting(ctx: ?*anyopaque, peer: net.IpAddress) ConnDecision {
    _ = peer;
    const n: *Hits = @ptrCast(@alignCast(ctx.?));
    _ = n.fetchAdd(1, .monotonic);
    return .accept;
}

fn rejectLoopback(_: ?*anyopaque, peer: net.IpAddress) ConnDecision {
    return switch (peer) {
        .ip4 => |a| if (std.mem.eql(u8, &a.bytes, &.{ 127, 0, 0, 1 })) .reject else .accept,
        .ip6 => .accept,
    };
}

test "integration: handler sees the loopback peer + rising request index; on_connect fires per connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var conns: Hits = .init(0);
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .on_connect = acceptCounting,
        .on_connect_ctx = &conns,
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var head_buf: [2048]u8 = undefined;

    // Request 1: peer = loopback, index 0.
    try sw.interface.writeAll("GET /connmeta HTTP/1.1\r\nHost: t\r\n\r\n");
    try sw.interface.flush();
    const res1 = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
    try testing.expectEqual(@as(u16, 200), res1.status);
    // `content_length` is `?u64` (RFC 9110 allows values past `usize` on a
    // 32-bit host; `ContentLengthReader` streams it rather than materializing
    // the whole thing). This test reads a tiny literal body straight into
    // memory via `take`, which is inherently `usize`-bounded, so casting down
    // here -- not narrowing the wire-protocol field -- is the safe direction.
    const body1 = try sr.interface.take(@intCast(res1.content_length.?));
    try testing.expect(std.mem.startsWith(u8, body1, "127.0.0.1:"));
    try testing.expect(std.mem.endsWith(u8, body1, " #0"));

    // Request 2 on the same connection: index rose to 1.
    try sw.interface.writeAll("GET /connmeta HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try sw.interface.flush();
    const res2 = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
    try testing.expectEqual(@as(u16, 200), res2.status);
    const body2 = try sr.interface.take(@intCast(res2.content_length.?)); // see body1 above
    try testing.expect(std.mem.startsWith(u8, body2, "127.0.0.1:"));
    try testing.expect(std.mem.endsWith(u8, body2, " #1"));

    // One connection, two requests → the accept hook fired exactly once.
    try testing.expectEqual(@as(u32, 1), conns.load(.monotonic));
}

test "integration: on_connect rejecting the peer refuses the connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .on_connect = rejectLoopback, // we connect from 127.0.0.1 → rejected
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    // The TCP handshake completes (kernel backlog), then the server closes
    // without writing a byte: the first read fails.
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [64]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    if (sr.interface.take(1)) |_| {
        return error.TestUnexpectedResult; // the server must not serve us
    } else |err| {
        try testing.expect(err == error.EndOfStream or err == error.ReadFailed);
    }
    // A rejected connection is never admitted.
    try testing.expectEqual(@as(usize, 0), server.activeConnections());
}

/// Send `preamble` then (when it reads one back) one `/connmeta` request to a
/// server started with `opts`; the body of the 200, or null when the server
/// dropped the connection without answering.
fn proxyProtocolProbe(opts: Options, preamble: []const u8, buf: []u8) !?[]const u8 {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var o = opts;
    o.handler = testHandler;
    var server = init(io, testing.allocator, o);
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll(preamble);
    try sw.interface.writeAll("GET /connmeta HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try sw.interface.flush();
    var head_buf: [2048]u8 = undefined;
    const head = h1.readHead(&sr.interface, &head_buf) catch return null;
    const res = try h1.ResponseHead.parse(head);
    if (res.status != 200) return null;
    const body = try sr.interface.take(@intCast(res.content_length.?));
    @memcpy(buf[0..body.len], body);
    return buf[0..body.len];
}

test "integration: PROXY protocol v1 and v2 from a trusted peer set the request's peer" {
    const trusted = [_]netaddr.Prefix{netaddr.parsePrefix("127.0.0.0/8").?};
    var buf: [128]u8 = undefined;
    const opts: Options = .{ .handler = testHandler, .proxy_protocol = .{ .trusted = &trusted } };

    const v1 = (try proxyProtocolProbe(opts, "PROXY TCP4 203.0.113.9 10.0.0.1 4321 80\r\n", &buf)) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("203.0.113.9:4321 #0", v1);

    var hdr: [128]u8 = undefined;
    var hw: Writer = .fixed(&hdr);
    try proxyproto.writeV2(&hw, .{
        .family = .tcp6,
        .source = .{ .inet = .{ .ip = netaddr.parseIp("2001:db8::7").?, .port = 5555 } },
        .destination = .{ .inet = .{ .ip = netaddr.parseIp("2001:db8::1").?, .port = 443 } },
    }, "");
    const v2 = (try proxyProtocolProbe(opts, hw.buffered(), &buf)) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("[2001:db8::7]:5555 #0", v2);

    // LOCAL (a balancer health check): the socket peer stays.
    const local = (try proxyProtocolProbe(opts, "PROXY UNKNOWN\r\n", &buf)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.startsWith(u8, local, "127.0.0.1:"));
}

test "integration: PROXY protocol refuses an untrusted peer, a missing header and a bad one" {
    const trusted = [_]netaddr.Prefix{netaddr.parsePrefix("127.0.0.0/8").?};
    var buf: [128]u8 = undefined;
    const line = "PROXY TCP4 203.0.113.9 10.0.0.1 4321 80\r\n";
    // Nobody trusted: the claimed address is never believed, nothing is served.
    try testing.expect((try proxyProtocolProbe(.{ .handler = testHandler, .proxy_protocol = .{ .trusted = &.{} } }, line, &buf)) == null);
    // Trusted but required, and none sent.
    try testing.expect((try proxyProtocolProbe(.{ .handler = testHandler, .proxy_protocol = .{ .trusted = &trusted } }, "", &buf)) == null);
    // Malformed.
    try testing.expect((try proxyProtocolProbe(.{ .handler = testHandler, .proxy_protocol = .{ .trusted = &trusted } }, "PROXY TCP4 not-an-ip x 1 2\r\n", &buf)) == null);
    // Off by default: the bytes are just a bad request, and the peer is the socket's.
    try testing.expect((try proxyProtocolProbe(.{ .handler = testHandler }, line, &buf)) == null);
}

test "mutation 2026-11-28: PROXY protocol: a refused header is reported to on_error as request_refused with the proxyproto error and status 0" {
    const trusted = [_]netaddr.Prefix{netaddr.parsePrefix("127.0.0.0/8").?};
    const line = "PROXY TCP4 203.0.113.9 10.0.0.1 4321 80\r\n";
    var buf: [128]u8 = undefined;
    const Case = struct { opts: Options, wire: []const u8, want: anyerror };
    const cases = [_]Case{
        // Nobody trusted: the claimed address is never believed.
        .{ .opts = .{ .handler = testHandler, .proxy_protocol = .{ .trusted = &.{} } }, .wire = line, .want = error.UntrustedPeer },
        // Trusted and required, none sent.
        .{ .opts = .{ .handler = testHandler, .proxy_protocol = .{ .trusted = &trusted } }, .wire = "", .want = error.Missing },
    };
    for (cases) |case| {
        var log: ErrorLogForTest = .{};
        var o = case.opts;
        o.on_error = ErrorLogForTest.record;
        o.on_error_ctx = &log;
        try testing.expect((try proxyProtocolProbe(o, case.wire, &buf)) == null);
        try testing.expectEqual(@as(usize, 1), log.n);
        try testing.expectEqual(ErrorKind.request_refused, log.events[0].kind);
        try testing.expectEqual(@as(?anyerror, case.want), log.events[0].err);
        try testing.expectEqual(@as(u16, 0), log.events[0].status);
    }
}

test "mutation 2026-11-28: PROXY protocol: a header for a non-TCP family leaves the socket peer, a trusted TCP one replaces it" {
    const trusted = [_]netaddr.Prefix{netaddr.parsePrefix("127.0.0.0/8").?};
    var buf: [128]u8 = undefined;
    const opts: Options = .{ .handler = testHandler, .proxy_protocol = .{ .trusted = &trusted } };
    // UDP over IPv4: an address, but not a TCP connection's.
    var hdr: [128]u8 = undefined;
    var hw: Writer = .fixed(&hdr);
    try proxyproto.writeV2(&hw, .{
        .family = .udp4,
        .source = .{ .inet = .{ .ip = netaddr.parseIp("203.0.113.9").?, .port = 4321 } },
        .destination = .{ .inet = .{ .ip = netaddr.parseIp("10.0.0.1").?, .port = 53 } },
    }, "");
    const udp = (try proxyProtocolProbe(opts, hw.buffered(), &buf)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.startsWith(u8, udp, "127.0.0.1:"));
    var hw6: Writer = .fixed(&hdr);
    try proxyproto.writeV2(&hw6, .{
        .family = .udp6,
        .source = .{ .inet = .{ .ip = netaddr.parseIp("2001:db8::7").?, .port = 5555 } },
        .destination = .{ .inet = .{ .ip = netaddr.parseIp("2001:db8::1").?, .port = 53 } },
    }, "");
    const udp6 = (try proxyProtocolProbe(opts, hw6.buffered(), &buf)) orelse return error.TestUnexpectedResult;
    try testing.expect(std.mem.startsWith(u8, udp6, "127.0.0.1:"));
    // And TCP over IPv4 in the binary form replaces it.
    var hw4: Writer = .fixed(&hdr);
    try proxyproto.writeV2(&hw4, .{
        .family = .tcp4,
        .source = .{ .inet = .{ .ip = netaddr.parseIp("203.0.113.9").?, .port = 4321 } },
        .destination = .{ .inet = .{ .ip = netaddr.parseIp("10.0.0.1").?, .port = 80 } },
    }, "");
    const tcp4 = (try proxyProtocolProbe(opts, hw4.buffered(), &buf)) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("203.0.113.9:4321 #0", tcp4);
}

test "mutation 2026-11-28: a server draining or closing ends held responses at once and wakes the ones held" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var s = Server.init(threaded.io(), testing.allocator, .{ .handler = testHandler });
    defer s.deinit();
    var h: Hold = .{};
    h.node = .{};
    try s.registerHold(&h);
    try testing.expectEqual(@as(usize, 1), s.heldResponses());
    try testing.expect(!h.shutdown.load(.acquire));
    s.close();
    try testing.expect(h.shutdown.load(.acquire)); // woken by close
    s.unregisterHold(&h);
    try testing.expectEqual(@as(usize, 0), s.heldResponses());
    // Begun while draining: admitted, and already told to end.
    var late: Hold = .{};
    try s.registerHold(&late);
    try testing.expect(late.shutdown.load(.acquire));
    s.unregisterHold(&late);
}

fn connectOrMetaHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (req.method == .connect) {
        rw.setStatus(200);
        try rw.flush();
        return;
    }
    return testHandler(req, rw);
}

/// One h2c request on a fresh connection to a server started with `opts`
/// (`preamble` first: a PROXY header): the status and the body of the answer.
fn h2cProbe(opts: Options, preamble: []const u8, connect: bool, body_buf: []u8) !struct { status: u16, body: []const u8 } {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var o = opts;
    o.handler = connectOrMetaHandler;
    o.enable_h2c = true;
    var server = init(io, testing.allocator, o);
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var conn: h2.Connection = .init(testing.allocator, .client, .{});
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(testing.allocator);
    try conn.sendPreface(&wire);
    const sid = if (connect)
        try conn.startStream(&wire, &.{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":authority", .value = "backend.example:443" },
        }, true)
    else
        try conn.startStream(&wire, &.{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":path", .value = "/connmeta" },
            .{ .name = ":authority", .value = "t" },
        }, true);
    try sw.interface.writeAll(preamble);
    try sw.interface.writeAll(wire.items);
    try sw.interface.flush();
    wire.clearRetainingCapacity();

    var events: std.ArrayList(h2.Event) = .empty;
    defer {
        for (events.items) |*ev| ev.deinit(testing.allocator);
        events.deinit(testing.allocator);
    }
    var status: u16 = 0;
    var n: usize = 0;
    var done = false;
    while (!done) {
        _ = sr.interface.peekGreedy(1) catch break;
        const bytes = sr.interface.buffered();
        try conn.recv(bytes, &wire, &events);
        sr.interface.toss(bytes.len);
        for (events.items) |*ev| {
            switch (ev.*) {
                .headers => |hd| if (hd.stream_id == sid) {
                    for (hd.headers.fields) |f| if (std.mem.eql(u8, f.name, ":status")) {
                        status = std.fmt.parseInt(u16, f.value, 10) catch 0;
                    };
                    if (hd.end_stream) done = true;
                },
                .data => |d| if (d.stream_id == sid) {
                    @memcpy(body_buf[n..][0..d.data.len], d.data);
                    n += d.data.len;
                    if (d.end_stream) done = true;
                },
                .stream_reset => done = true,
                else => {},
            }
            ev.deinit(testing.allocator);
        }
        events.clearRetainingCapacity();
        if (wire.items.len != 0) {
            try sw.interface.writeAll(wire.items);
            try sw.interface.flush();
            wire.clearRetainingCapacity();
        }
    }
    return .{ .status = status, .body = body_buf[0..n] };
}

test "mutation 2026-11-28: h2c behind a PROXY header: the h2 request's peer is the header's address" {
    const trusted = [_]netaddr.Prefix{netaddr.parsePrefix("127.0.0.0/8").?};
    var buf: [128]u8 = undefined;
    const r = try h2cProbe(.{ .handler = testHandler, .proxy_protocol = .{ .trusted = &trusted } }, "PROXY TCP4 203.0.113.9 10.0.0.1 4321 80\r\n", false, &buf);
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqualStrings("203.0.113.9:4321 #0", r.body);
}

test "mutation 2026-11-28: Options.h2_allow_connect hands an h2 CONNECT to the handler, off it is 501" {
    var buf: [128]u8 = undefined;
    const on = try h2cProbe(.{ .handler = testHandler, .h2_allow_connect = true }, "", true, &buf);
    try testing.expectEqual(@as(u16, 200), on.status);
    const off = try h2cProbe(.{ .handler = testHandler }, "", true, &buf);
    try testing.expectEqual(@as(u16, 501), off.status);
}

test "integration: activeConnections reflects an in-flight request" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = init(io, testing.allocator, .{ .handler = testHandler });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    try testing.expectEqual(@as(usize, 0), server.activeConnections());

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var head_buf: [2048]u8 = undefined;

    // Head only — the handler blocks reading the body, keeping the
    // connection in flight while we observe the counter.
    try sw.interface.writeAll("POST /echo HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 4\r\n\r\n");
    try sw.interface.flush();
    try waitForActive(&server, io, 1);

    // Release the request; the response completes and the connection ends.
    try sw.interface.writeAll("ping");
    try sw.interface.flush();
    const res = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqualStrings("ping", try sr.interface.take(4));
    try waitForActive(&server, io, 0);
}

// ── tests (in-process integration — Phase 2.2 gzip compression) ─────────────

test "integration: negotiated gzip compression over loopback" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .compression = .{}, // defaults: min 1 KiB, level 6, text/JSON/XML/JS
        // Small response buffer so /jsonbig (~1.8 KiB) exercises the real
        // streaming (chunked) gzip encoder over the wire.
        .response_buffer_size = 256,
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const port = server.boundAddress().getPort();
    var client = http.Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;

    { // Accept-Encoding: gzip → compressed; decompresses to the exact JSON.
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/jsonbig", .{port});
        var res = try client.request(.get, url, .{
            .headers = &.{.{ .name = "Accept-Encoding", .value = "gzip" }},
        });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("gzip", res.header("content-encoding").?);
        try testing.expectEqualStrings("Accept-Encoding", res.header("vary").?);
        try testing.expect(res.head.chunked); // compressed = streamed, no length

        // The Phase-1 client leaves gzip decode to the caller — do it here.
        const compressed = try res.readAllAlloc(testing.allocator, 1 << 16);
        defer testing.allocator.free(compressed);
        try testing.expect(compressed.len < json_body.len);
        var zin: Reader = .fixed(compressed);
        var dc: flate.Decompress = .init(&zin, .gzip, &.{});
        var plain: Writer.Allocating = .init(testing.allocator);
        defer plain.deinit();
        _ = try dc.reader.streamRemaining(&plain.writer);
        try testing.expectEqualStrings(json_body, plain.written());
    }

    { // No gzip opt-in (client default = identity) → plain body, no
        // Content-Encoding, but Vary still marks the negotiation point.
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/jsonbig", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expect(res.header("content-encoding") == null);
        try testing.expectEqualStrings("Accept-Encoding", res.header("vary").?);
        const body = try res.readAllAlloc(testing.allocator, 1 << 16);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings(json_body, body);
    }

    { // Tiny body under min_size → identity even though gzip was accepted.
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/hello", .{port});
        var res = try client.request(.get, url, .{
            .headers = &.{.{ .name = "Accept-Encoding", .value = "gzip" }},
        });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expect(res.header("content-encoding") == null);
        const body = try res.readAllAlloc(testing.allocator, 1024);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello", body);
    }
}

// ── tests (cancelation) ─────────────────────────────────────────────────────
//
// `Future.cancel` does release a thread parked in a socket read, but nothing
// in `std.Io.Reader`/`Writer`'s error sets can carry the reason out — so the
// four tests below assert on `TimeoutReader`/`TimeoutWriter`'s out-of-band
// `canceled`, which is where std's own `Stream.Reader.err` idiom is
// continued. Each covers one blind spot, and each was proven by reverting
// its fix and watching it go red:
//
//   * parked in the stall-timeout `poll` — the raw `poll` is not a `std.Io`
//     cancelation point at all, and without `checkCanceled` the abandoned
//     connection files itself as `timed_out`, a stalled peer;
//   * parked in the socket read itself — the cancelation is on `src.err`
//     and is otherwise flattened into an anonymous `ReadFailed`;
//   * and the two writer-side mirrors of both.
//
// The peer accepts and then neither reads nor writes, so the operation under
// test really is parked when the cancelation arrives.

fn acceptOne(server: *net.Server, io: std.Io) net.Server.AcceptError!net.Stream {
    return server.accept(io);
}

/// A loopback listener on an ephemeral port — a fixed one collides as soon
/// as several modules' tests run at the same time.
fn cancelListener(io: std.Io) !net.Server {
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    return addr.listen(io, .{ .reuse_address = true }) catch |err| {
        return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    };
}

/// A connected pair whose accepted end never reads and never writes: `conn`
/// is the side the wrapper under test owns.
const SilentPeer = struct {
    conn: net.Stream,
    peer: net.Stream,

    /// `error.SkipZigTest` when loopback is unusable, which is how the rest
    /// of this file's socket tests behave on a sandboxed runner.
    fn open(io: std.Io, server: *net.Server) !SilentPeer {
        var accept_fut = try io.concurrent(acceptOne, .{ server, io });
        const conn = server.socket.address.connect(io, .{ .mode = .stream }) catch |err| {
            if (accept_fut.cancel(io)) |s| s.close(io) else |_| {}
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        return .{ .conn = conn, .peer = try accept_fut.await(io) };
    }

    fn close(self: *SilentPeer, io: std.Io) void {
        self.peer.close(io);
        self.conn.close(io);
    }

    /// Shrink both halves of the pipe, best effort. A write only parks once
    /// our send buffer AND the peer's receive buffer are full; at loopback
    /// defaults that is megabytes of pointless memcpy before the writer
    /// tests reach the state they are about.
    fn shrink(self: *SilentPeer) void {
        const small = std.mem.toBytes(@as(c_int, 2048));
        std.posix.setsockopt(self.conn.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, &small) catch {};
        std.posix.setsockopt(self.peer.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &small) catch {};
    }
};

/// The blocking read under test, on its own task so it can be canceled.
fn cancelReadOnce(t: *TimeoutReader) Reader.Error!u8 {
    return t.reader.takeByte();
}

/// Push until the write parks. Bounded, so a kernel that somehow never
/// blocks cannot spin the suite instead of failing it.
fn cancelWriteUntilBlocked(t: *TimeoutWriter) Writer.Error!void {
    const chunk: [4096]u8 = @splat('x');
    var left: usize = 8 << 20;
    while (left != 0) : (left -= chunk.len) try t.writer.writeAll(&chunk);
}

test "cancel: a cancelation while a read stall deadline is armed is not filed as a stalled peer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);

    var buf: [64]u8 = undefined;
    var sr = pair.conn.reader(io, buf[0..0]);
    // The deadline is armed (a `Watch` and a stall timeout) but no reaper
    // runs: only the cancelation can end this read.
    var watch: Watch = .{ .stream = pair.conn };
    var tr: TimeoutReader = .init(&sr, io, &watch, 600, 0, &buf);

    var fut = try io.concurrent(cancelReadOnce, .{&tr});
    try io.sleep(.fromMilliseconds(100), .awake);
    // `Reader.Error` cannot say more than this — which is the whole problem.
    try testing.expectError(error.ReadFailed, fut.cancel(io));
    try testing.expect(tr.canceled);
    try testing.expect(!tr.timed_out);
}

test "cancel: a canceled socket read is recovered from the reader's err field" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);

    var buf: [64]u8 = undefined;
    var sr = pair.conn.reader(io, buf[0..0]);
    // No stall timeout, no request deadline, no `Watch`: the read parks
    // inside `std.Io`, where the cancelation lands on `sr.err`.
    var tr: TimeoutReader = .init(&sr, io, null, 0, 0, &buf);

    var fut = try io.concurrent(cancelReadOnce, .{&tr});
    try io.sleep(.fromMilliseconds(200), .awake);
    try testing.expectError(error.ReadFailed, fut.cancel(io));
    try testing.expect(tr.canceled);
    try testing.expect(!tr.timed_out);
}

test "cancel: a connection that goes on after a canceled read and then dies has died, and was not canceled" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);

    var buf: [64]u8 = undefined;
    var sr = pair.conn.reader(io, buf[0..0]);
    var tr: TimeoutReader = .init(&sr, io, null, 0, 0, &buf);
    var fut = try io.concurrent(cancelReadOnce, .{&tr});
    try io.sleep(.fromMilliseconds(50), .awake);
    try testing.expectError(error.ReadFailed, fut.cancel(io));
    try testing.expect(tr.canceled);
    // As the socket reader does on a reset.
    sr.err = error.ConnectionResetByPeer;
    try testing.expectEqual(error.ReadFailed, tr.readFailure());
    try testing.expect(!tr.canceled);
}

test "cancel: a cancelation while a write stall deadline is armed is not filed as a stalled peer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);
    pair.shrink();

    var buf: [1024]u8 = undefined;
    var sw = pair.conn.writer(io, buf[0..0]);
    var watch: Watch = .{ .stream = pair.conn };
    var tw: TimeoutWriter = .init(&sw, io, &watch, 600, &buf);

    var fut = try io.concurrent(cancelWriteUntilBlocked, .{&tw});
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.WriteFailed, fut.cancel(io));
    try testing.expect(tw.canceled);
    try testing.expect(!tw.timed_out);
}

test "cancel: a canceled socket write is recovered from the writer's err field" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);
    pair.shrink();

    var buf: [1024]u8 = undefined;
    var sw = pair.conn.writer(io, buf[0..0]);
    // No write stall timeout: the write parks in `std.Io`, where the
    // cancelation lands on `sw.err`.
    var tw: TimeoutWriter = .init(&sw, io, null, 0, &buf);

    var fut = try io.concurrent(cancelWriteUntilBlocked, .{&tw});
    try io.sleep(.fromMilliseconds(200), .awake);
    try testing.expectError(error.WriteFailed, fut.cancel(io));
    try testing.expect(tw.canceled);
    try testing.expect(!tw.timed_out);
}

test "reaper: a read past its deadline is filed as timed out, not as a dead peer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);

    var buf: [64]u8 = undefined;
    var sr = pair.conn.reader(io, buf[0..0]);
    var watch: Watch = .{ .stream = pair.conn };
    var reaper: Reaper = .{};
    reaper.add(io, &watch);
    defer reaper.remove(io, &watch);
    var tr: TimeoutReader = .init(&sr, io, &watch, 100, 0, &buf);

    var fut = try io.concurrent(cancelReadOnce, .{&tr});
    // Wait until the read has armed its deadline, then sweep as if it passed.
    while (watch.read_deadline_ns.load(.acquire) == 0) try io.sleep(.fromMilliseconds(1), .awake);
    reaper.sweep(io, watch.read_deadline_ns.load(.acquire));
    try testing.expectError(error.ReadFailed, fut.await(io));
    try testing.expect(tr.timed_out);
    try testing.expect(!tr.canceled);
}

test "reaper: a sweep before the deadline leaves the read alone" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);

    var buf: [64]u8 = undefined;
    var sr = pair.conn.reader(io, buf[0..0]);
    var watch: Watch = .{ .stream = pair.conn };
    var reaper: Reaper = .{};
    reaper.add(io, &watch);
    defer reaper.remove(io, &watch);
    var tr: TimeoutReader = .init(&sr, io, &watch, 100, 0, &buf);

    var fut = try io.concurrent(cancelReadOnce, .{&tr});
    while (watch.read_deadline_ns.load(.acquire) == 0) try io.sleep(.fromMilliseconds(1), .awake);
    reaper.sweep(io, watch.read_deadline_ns.load(.acquire) - 1);
    // Still parked: a byte from the peer completes it normally.
    var pw = pair.peer.writer(io, &.{});
    try pw.interface.writeAll("x");
    try testing.expectEqual(@as(u8, 'x'), try fut.await(io));
    try testing.expect(!tr.timed_out);
}

test "reaper: a write stalled past its deadline is filed as timed out" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);
    pair.shrink();

    var buf: [1024]u8 = undefined;
    var sw = pair.conn.writer(io, buf[0..0]);
    var watch: Watch = .{ .stream = pair.conn };
    var reaper: Reaper = .{ .tick_ms = 5 };
    reaper.add(io, &watch);
    defer reaper.remove(io, &watch);
    var tw: TimeoutWriter = .init(&sw, io, &watch, 50, &buf);

    var reaper_task = try io.concurrent(Reaper.run, .{ &reaper, io });
    defer reaper_task.cancel(io) catch {};
    try testing.expectError(error.WriteFailed, cancelWriteUntilBlocked(&tw));
    try testing.expect(tw.timed_out);
    try testing.expect(!tw.canceled);
}

test "integration: a client that stops reading is dropped after the write timeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var seen: ConnSeen = .{};
    var server = init(io, testing.allocator, .{
        .handler = bigHandler,
        .write_timeout_ms = 150,
        .on_conn_state = ConnSeen.record,
        .on_conn_state_ctx = &seen,
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    const small = std.mem.toBytes(@as(c_int, 2048));
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &small) catch {};
    var wbuf: [256]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
    try sw.interface.flush();
    // Never read: the response (far larger than both socket buffers) stalls,
    // and the server must give up on the connection.
    try seen.wait(io);
    var waited: u32 = 0;
    while (server.activeConnections() != 0) : (waited += 10) {
        if (waited > 5000) return error.ConnectionNeverDropped;
        try sleepMs(io, 10);
    }
}

fn bigHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    _ = req;
    const chunk: [16 * 1024]u8 = @splat('b');
    for (0..256) |_| try rw.writeAll(&chunk);
}

// ── buffers_provider ────────────────────────────────────────────────────────

/// A provider that counts, so a test can say *when* the codec borrows rather
/// than only that it works.
const CountingProvider = struct {
    acquires: usize = 0,
    releases: usize = 0,
    fail_at: usize = 0, // acquire number that returns null; 0 = never
    head: [1024]u8 = undefined,
    request_body: [256]u8 = undefined,
    response_body: [64]u8 = undefined,
    chunk: [128]u8 = undefined,

    fn provider(self: *CountingProvider) BuffersProvider {
        return .{ .ctx = self, .acquire = acq, .release = rel };
    }
    fn acq(ctx: ?*anyopaque) ?StreamBuffers {
        const self: *CountingProvider = @ptrCast(@alignCast(ctx.?));
        self.acquires += 1;
        if (self.fail_at != 0 and self.acquires == self.fail_at) return null;
        return .{
            .head = &self.head,
            .request_body = &self.request_body,
            .response_body = &self.response_body,
            .chunk = &self.chunk,
        };
    }
    fn rel(ctx: ?*anyopaque, _: StreamBuffers) void {
        const self: *CountingProvider = @ptrCast(@alignCast(ctx.?));
        self.releases += 1;
    }
};

fn runWithProvider(p: BuffersProvider, wire: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(wire);
    var out: Writer = .fixed(out_buf);
    // Deliberately unusable: a provider that is consulted leaves these
    // untouched, so a zero-length fallback proves the borrow happened rather
    // than merely permitting it.
    var none: [0]u8 = undefined;
    serveStream(.{
        .handler = testHandler,
        .server_name = "test",
        .now = null,
        .buffers_provider = p,
    }, &in, &out, .{
        .head = &none,
        .request_body = &none,
        .response_body = &none,
        .chunk = &none,
    });
    return out.buffered();
}

test "buffers_provider: borrowed once per request and given back each time" {
    var cp: CountingProvider = .{};
    var out_buf: [4096]u8 = undefined;
    const got = runWithProvider(cp.provider(), "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);

    // Two requests answered from buffers the caller never owned: the fallback
    // passed to `serveStream` is zero length and could not have served either.
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "hello"));
    try testing.expectEqual(@as(usize, 2), cp.acquires);
    // Balanced -- a leak here is a pool that drains under load, which is the
    // failure this whole mechanism would otherwise introduce.
    try testing.expectEqual(cp.acquires, cp.releases);
}

test "buffers_provider: nothing to lend is 503 and a closed connection, not a dropped one" {
    var cp: CountingProvider = .{ .fail_at = 2 };
    var out_buf: [4096]u8 = undefined;
    const got = runWithProvider(cp.provider(), "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);

    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "hello"));
    try testing.expect(std.mem.find(u8, got, "503") != null);
    // Refused before any request was read, so nobody knows its method: the
    // text goes out.
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nService Unavailable\n"));
    // The one that was lent came back; the one that was refused was never
    // handed out, so it must not be released either.
    try testing.expectEqual(@as(usize, 1), cp.releases);
}

test "PooledBuffers: successive requests reuse one slab" {
    var layout: PooledBuffers = .{
        .pool = undefined,
        .head_len = 1024,
        .request_body_len = 256,
        .response_body_len = 64,
        .chunk_len = 128,
    };
    var pool: bufpool.BufferPool = try .init(testing.allocator, layout.slabSize(), 4);
    defer pool.deinit();
    layout.pool = &pool;

    var out_buf: [4096]u8 = undefined;
    const got = runWithProvider(try layout.provider(), "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);

    try testing.expectEqual(@as(usize, 3), std.mem.count(u8, got, "hello"));
    // ⭐ The point of the exercise: three requests, ONE slab. Without the
    // return half of the contract this would be three.
    try testing.expectEqual(@as(usize, 1), pool.allocCount());
    try testing.expectEqual(@as(usize, 2), pool.reuseCount());
    try testing.expectEqual(@as(usize, 1), pool.idleCount());
}

test "serveStep: one turn of the loop, wait owned by the caller" {
    // The contract a fiber-per-connection engine relies on: the caller does
    // the wait in ITS frame, `serveStep` serves exactly one request that is
    // already arriving, and the request cap still binds through `req_index`.
    var in: Reader = .fixed("GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n");
    var out_buf: [4096]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    const bufs: StreamBuffers = .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    };
    const opts: StreamOptions = .{ .handler = testHandler, .server_name = "test", .now = null };

    var served: u32 = 0;
    while (true) {
        _ = in.peekByte() catch break;
        if (serveStep(opts, &in, &out, bufs, served) == .close) break;
        served += 1;
    }
    try testing.expectEqual(@as(u32, 2), served);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, out.buffered(), "hello"));

    // And the cap: with max_requests_per_conn = 1, the first step already
    // answers `Connection: close`.
    var in2: Reader = .fixed("GET /hello HTTP/1.1\r\nHost: t\r\n\r\n");
    var out2_buf: [4096]u8 = undefined;
    var out2: Writer = .fixed(&out2_buf);
    var capped = opts;
    capped.max_requests_per_conn = 1;
    try testing.expectEqual(ConnDisposition.close, serveStep(capped, &in2, &out2, bufs, 0));
    try testing.expect(std.mem.find(u8, out2.buffered(), "connection: close") != null or
        std.mem.find(u8, out2.buffered(), "Connection: close") != null);
}

/// Wire for the S4 wipe tests: every request-borne secret carries a marker
/// that `containsAnyMarker` looks for.
const s4_markers = [_][]const u8{ "Bearer S4SECRETTOKEN", "S4COOKIEVALUE", "S4BODYBYTES", "S4TRAILERVAL", "/s4-path-marker" };
const s4_wire = "POST /s4-path-marker HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer S4SECRETTOKEN\r\n" ++
    "Cookie: sid=S4COOKIEVALUE\r\nContent-Length: 11\r\n\r\nS4BODYBYTES" ++
    "POST /s4-path-marker HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer S4SECRETTOKEN\r\n" ++
    "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n" ++
    "B\r\nS4BODYBYTES\r\n0\r\nX-T: S4TRAILERVAL\r\n\r\n";

fn containsAnyMarker(hay: []const u8) bool {
    for (s4_markers) |m| if (std.mem.find(u8, hay, m) != null) return true;
    return false;
}

fn s4Handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    // Read the body (and, for the chunked request, its trailers) like a real
    // handler would, so the scratch buffers really are filled.
    var sink: [64]u8 = undefined;
    const r = req.reader();
    while (true) {
        const n = r.readSliceShort(&sink) catch break;
        if (n < sink.len) break;
    }
    try rw.writeAll("ok");
}

test "S4: a pooled slab is wiped of request bytes before it is released" {
    var layout: PooledBuffers = .{
        .pool = undefined,
        .head_len = 1024,
        .request_body_len = 256,
        .response_body_len = 64,
        .chunk_len = 128,
        .trailers_len = 64,
    };
    var pool: bufpool.BufferPool = try .init(testing.allocator, layout.slabSize(), 4);
    defer pool.deinit();
    layout.pool = &pool;

    var in: Reader = .fixed(s4_wire);
    var out_buf: [4096]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var none: [0]u8 = undefined;
    serveStream(.{
        .handler = s4Handler,
        .server_name = "test",
        .now = null,
        .buffers_provider = try layout.provider(),
    }, &in, &out, .{ .head = &none, .request_body = &none, .response_body = &none, .chunk = &none });
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, out.buffered(), "ok"));

    // The next connection to acquire sees the same slab.
    try testing.expectEqual(@as(usize, 1), pool.allocCount());
    const slab = try pool.acquire();
    defer pool.release(slab);
    try testing.expect(!containsAnyMarker(slab));
}

test "S4: caller-owned buffers are wiped of request bytes when serveStep returns" {
    var in: Reader = .fixed(s4_wire);
    var out_buf: [4096]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    var trailer_buf: [64]u8 = undefined;
    // Poison first: a wipe of `used` bytes must not be satisfied by buffers
    // that never held anything.
    @memset(&head_buf, 0);
    @memset(&request_body_buf, 0);
    @memset(&trailer_buf, 0);
    const bufs: StreamBuffers = .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
        .trailers = &trailer_buf,
    };
    const opts: StreamOptions = .{ .handler = s4Handler, .server_name = "test", .now = null };

    var served: u32 = 0;
    while (true) {
        _ = in.peekByte() catch break;
        const d = serveStep(opts, &in, &out, bufs, served);
        try testing.expect(!containsAnyMarker(&head_buf));
        try testing.expect(!containsAnyMarker(&request_body_buf));
        try testing.expect(!containsAnyMarker(&trailer_buf));
        served += 1;
        if (d == .close) break;
    }
    try testing.expectEqual(@as(u32, 2), served);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, out.buffered(), "ok"));
}

test "S4: an early 4xx answer wipes the head too" {
    var in: Reader = .fixed("GET /s4-path-marker HTTP/1.1\r\nAuthorization: Bearer S4SECRETTOKEN\r\n\r\n");
    var out_buf: [4096]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    @memset(&head_buf, 0);
    const d = serveStep(.{ .handler = s4Handler, .server_name = "test", .now = null }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    }, 0);
    try testing.expectEqual(ConnDisposition.close, d); // no Host: 400
    try testing.expect(std.mem.find(u8, out.buffered(), "400") != null);
    try testing.expect(!containsAnyMarker(&head_buf));
}

test "buffers_provider: nothing is borrowed while the connection waits" {
    // ⭐ The regression this pins is the one that made the whole mechanism
    // pointless: if the borrow window covers the wait for the next request,
    // a set is held for as long as a per-connection one would be. The wire
    // here ends after two requests with no `Connection: close`, so the loop
    // takes a third turn and finds end-of-stream. Borrowing before the wait
    // costs a third acquire; borrowing after it does not.
    var cp: CountingProvider = .{};
    var out_buf: [4096]u8 = undefined;
    const got = runWithProvider(cp.provider(), "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);

    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "hello"));
    try testing.expectEqual(@as(usize, 2), cp.acquires);
    try testing.expectEqual(@as(usize, 2), cp.releases);
}

// ── the Date stamp is formatted once a second, not once a response ──────────

/// A clock the test drives, counting how often it was asked.
const CountingClock = struct {
    second: i64 = 1_756_468_938, // 2026-08-29T13:22:18Z
    reads: usize = 0,

    fn epochSeconds(ctx: ?*anyopaque) i64 {
        const self: *CountingClock = @ptrCast(@alignCast(ctx.?));
        self.reads += 1;
        return self.second;
    }

    fn now(self: *CountingClock) StreamOptions.Now {
        return .{ .ctx = self, .epochSeconds = CountingClock.epochSeconds };
    }
};

test "the stamp is reformatted only when the second changes" {
    // The whole point of the cache. A server answering thousands of responses
    // per second formats the same 29 bytes for all of them, and in a consumer
    // measurement that formatting was most of what the `Date` header cost.
    var clock: CountingClock = .{};
    date_cache_second = std.math.minInt(i64); // this thread may have served already

    var buf: [http_date_len]u8 = undefined;
    var expected: [http_date_len]u8 = undefined;
    const want = formatHttpDate(clock.second, &expected);

    try testing.expectEqualStrings(want, httpDateInto(clock.now(), &buf));

    // ⭐ Asserted by poisoning the cache rather than by counting calls: a
    // version that reformatted every time returns the right answer too, so a
    // test that only compares stamps passes with the cache deleted. Overwrite
    // what the first call stored, ask again inside the same second, and the
    // poison has to come back -- which it can only do if nothing reformatted.
    @memset(&date_cache, 'X');
    try testing.expectEqualStrings(strRepeat("X", http_date_len), httpDateInto(clock.now(), &buf));

    // The clock is still read every time -- what is saved is the formatting,
    // and a cache that stopped reading the clock could not notice the second
    // turning over.
    try testing.expectEqual(@as(usize, 2), clock.reads);

    // And the turnover itself: a new second reformats, poison and all.
    clock.second += 1;
    var next: [http_date_len]u8 = undefined;
    const got = httpDateInto(clock.now(), &buf);
    try testing.expectEqualStrings(formatHttpDate(clock.second, &next), got);
}

test "the stamp lands in the caller's buffer, not in the cache" {
    // ⭐ The safety property, and the reason this returns into a buffer rather
    // than handing back `&date_cache`: a caller may yield between taking the
    // stamp and writing it out, and the next tick of the clock must not edit a
    // head that is half on the wire.
    var clock: CountingClock = .{};
    date_cache_second = std.math.minInt(i64);

    var buf: [http_date_len]u8 = undefined;
    const got = httpDateInto(clock.now(), &buf);
    try testing.expectEqual(@as([*]const u8, &buf), got.ptr);

    // Prove it by doing exactly what a second connection on this thread would:
    // move the clock on, take another stamp, and check the first one did not
    // change under it.
    var held: [http_date_len]u8 = undefined;
    @memcpy(&held, got);
    clock.second += 60;
    var other: [http_date_len]u8 = undefined;
    _ = httpDateInto(clock.now(), &other);
    try testing.expectEqualStrings(&held, got);
}

test "formatHttpDate: the calendar, and the year that used to panic" {
    var buf: [http_date_len]u8 = undefined;

    // RFC 9110 §5.6.7's own example, and the epoch.
    try testing.expectEqualStrings("Sun, 06 Nov 1994 08:49:37 GMT", formatHttpDate(784111777, &buf));
    try testing.expectEqualStrings("Thu, 01 Jan 1970 00:00:00 GMT", formatHttpDate(0, &buf));

    // A leap day and the two year boundaries around it -- where a hand-written
    // calendar goes wrong, and where the leading zeroes are load-bearing.
    try testing.expectEqualStrings("Thu, 29 Feb 2024 00:00:00 GMT", formatHttpDate(1709164800, &buf));
    try testing.expectEqualStrings("Wed, 01 Jan 2025 00:00:00 GMT", formatHttpDate(1735689600, &buf));
    try testing.expectEqualStrings("Wed, 31 Dec 2025 23:59:59 GMT", formatHttpDate(1767225599, &buf));

    // Every weekday name, seven consecutive days from a known Sunday.
    const sunday = 784111777 - 8 * 3600; // same day, safely inside it
    for ([_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" }, 0..) |name, i| {
        const out = formatHttpDate(sunday + @as(i64, @intCast(i)) * std.time.s_per_day, &buf);
        try testing.expectEqualStrings(name, out[0..3]);
    }

    // ⚠ Before the rewrite the year went out through `{d}`, so a five-digit
    // year overran the 29-byte buffer and `catch unreachable` turned it into a
    // panic. A caller cannot be trusted not to hand over a wild `i64`.
    try testing.expectEqualStrings("Fri, 31 Dec 9999 23:59:59 GMT", formatHttpDate(253402300799, &buf));
    // Both ends saturate rather than wrapping or faulting.
    try testing.expectEqualStrings("Fri, 31 Dec 9999 23:59:59 GMT", formatHttpDate(std.math.maxInt(i64), &buf));
    try testing.expectEqualStrings("Thu, 01 Jan 1970 00:00:00 GMT", formatHttpDate(std.math.minInt(i64), &buf));

    // Negative seconds are floored to the epoch rather than wrapping into a
    // plausible-looking wrong date.
    try testing.expectEqualStrings("Thu, 01 Jan 1970 00:00:00 GMT", formatHttpDate(-1, &buf));
}

/// ⛔ The per-connection memory of any server that gives a connection its own
/// stack -- a thread, a fiber, a coroutine -- is this number, and it is paid
/// once per IN-FLIGHT REQUEST. It grows silently: a local added to the serving
/// path costs every connection on the box, and no other test in this file
/// would move.
///
/// The ceiling is deliberately loose. It is here to catch a frame that
/// DOUBLES, not to police a hundred bytes, and a change that needs more room
/// should raise it in the same commit that spends it -- with the number it
/// measured. Measured 2026-08-30: 12,496 B at ReleaseFast, down from 18,640
/// when `max_normalized_path` was 8 KiB. Measured 2026-09-27 in ReleaseSafe:
/// 16,384 B -- exactly on the old 16 KiB line, so no longer loose -- and
/// 16,400 B with the lazy `100 Continue` (`Request.continue_rw`); raised to
/// 20 KiB, which still catches a doubling. (That change first measured
/// 22,592 B: `ResponseWriter.init`'s result copied through a temporary --
/// see `initAt`.)
const codec_frame_budget = 20 * 1024;

test "the serving frame stays inside its budget" {
    var out_buf: [4096]u8 = undefined;
    _ = runStream(null, "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(frame_probe.measured != 0);

    // ⚠ Debug allocates a slot per temporary and reaches ~35 KiB where
    // ReleaseFast reaches 16.5; asserting one number against both would either
    // pass everything or fail honestly-built code. The optimized modes are the
    // ones a server ships, and they are the ones held to the budget.
    const optimized = builtin.mode == .fast or builtin.mode == .safe or
        builtin.mode == .small;
    if (!optimized) return;
    if (frame_probe.measured > codec_frame_budget) {
        std.debug.print(
            "the serving frame is {d} B, over the {d} B budget -- see `frame_probe`\n",
            .{ frame_probe.measured, codec_frame_budget },
        );
        return error.ServingFrameTooLarge;
    }
}

/// Counts the lifecycle states an admitted connection reports.
const ConnStateTally = struct {
    new: std.atomic.Value(u32) = .init(0),
    closed: std.atomic.Value(u32) = .init(0),

    fn hook(ctx: ?*anyopaque, _: ?net.IpAddress, state: ConnState) void {
        const t: *ConnStateTally = @ptrCast(@alignCast(ctx.?));
        switch (state) {
            .new => _ = t.new.fetchAdd(1, .monotonic),
            .closed => _ = t.closed.fetchAdd(1, .monotonic),
            else => {},
        }
    }
};

test "integration: an h2c session ends in FIN, not RST, while the peer is still sending (lingering close)" {
    // Found by h2spec 3.8/1 and 7/1 (tools/interop.zig): the client sent
    // GOAWAY, then a PING; the session ended at the GOAWAY and the socket was
    // closed with the PING unread. The kernel answers a close with unread
    // input by RST instead of FIN, and the RST can throw away what the peer
    // had not read yet -- our GOAWAY, the frame that explains the close.
    //
    // Deterministic shape: GOAWAY followed at once by ~32 KiB of PINGs. The
    // session ends (the GOAWAY, or the PING-flood guard) long before it has
    // read them all, so without the lingering close the socket closes with
    // input pending: RST, and the client's read fails. With it the write side
    // shuts first, the rest (under `max_linger_drain`) is read and dropped,
    // and the client sees the server's frames and then EOF.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = init(io, testing.allocator, .{ .handler = testHandler, .enable_h2c = true });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var wbuf: [4096]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    const settings = [_]u8{ 0, 0, 0, 4, 0, 0, 0, 0, 0 };
    const goaway = [_]u8{ 0, 0, 8, 7, 0, 0, 0, 0, 0 } ++ @as([8]u8, @splat(0));
    const ping = [_]u8{ 0, 0, 8, 6, 0, 0, 0, 0, 0 } ++ "lingerok".*;
    try sw.interface.writeAll(h2.preface ++ settings ++ goaway);
    for (0..32 * 1024 / ping.len) |_| try sw.interface.writeAll(&ping);
    try sw.interface.flush();
    stream.shutdown(io, .send) catch {};

    var rbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(testing.allocator);
    sr.interface.appendRemainingUnlimited(testing.allocator, &got) catch |err| {
        std.debug.print("read ended in {t} ({?t}), not EOF\n", .{ err, sr.err });
        return err;
    };
    // The server's GOAWAY made it across.
    try testing.expect(std.mem.find(u8, got.items, &[_]u8{ 0, 0, 8, 7, 0 }) != null);
}

test "integration: an h2c session that has ended still reads what its client sends after it, and ends in FIN" {
    // The test above has all its octets on the way when the session ends,
    // and one read may have taken them all. Here they come after it: the
    // session ended at the GOAWAY, our FIN is out, and only the lingering
    // close reads on.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = init(io, testing.allocator, .{ .handler = testHandler, .enable_h2c = true });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var wbuf: [4096]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    const settings = [_]u8{ 0, 0, 0, 4, 0, 0, 0, 0, 0 };
    const goaway = [_]u8{ 0, 0, 8, 7, 0, 0, 0, 0, 0 } ++ @as([8]u8, @splat(0));
    const ping = [_]u8{ 0, 0, 8, 6, 0, 0, 0, 0, 0 } ++ "lingerok".*;
    try sw.interface.writeAll(h2.preface ++ settings ++ goaway);
    try sw.interface.flush();
    try sleepMs(io, 100);
    // What a client that did not look yet still sends: a reset would fail
    // the second of these writes, or the read.
    for (0..2) |_| {
        for (0..8 * 1024 / ping.len) |_| try sw.interface.writeAll(&ping);
        try sw.interface.flush();
        try sleepMs(io, 30);
    }
    try stream.shutdown(io, .send);

    var rbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(testing.allocator);
    sr.interface.appendRemainingUnlimited(testing.allocator, &got) catch |err| {
        std.debug.print("read ended in {t} ({?t}), not EOF\n", .{ err, sr.err });
        return err;
    };
    try testing.expect(std.mem.find(u8, got.items, &[_]u8{ 0, 0, 8, 7, 0 }) != null);
}

test "integration: a connection dropped before serving still reports .new/.closed" {
    // Regression for a connection-slot leak. `on_connect` admits up in the
    // accept loop, but `.new`/`.closed` are fired by the serving functions --
    // so an exit before one of them ran reported nothing, and a consumer that
    // decrements on `.closed` (abuseguard's per-IP and global caps) leaked the
    // slot forever. With h2c on, `detectH2Preface` turns a peer that sends
    // nothing into exactly that exit: client-triggered, one idle socket per
    // leaked slot.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tally: ConnStateTally = .{};
    var server = init(io, testing.allocator, .{
        .handler = testHandler,
        .enable_h2c = true, // the path that made this client-triggered
        .on_conn_state = ConnStateTally.hook,
        .on_conn_state_ctx = &tally,
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    { // Connect, let the server accept, then RESET without sending a byte.
        //
        // ⚠ A graceful close does NOT reach the path this test exists for, and
        // the first version of this test used one. `detectH2Preface` maps
        // `error.EndOfStream` to `return false` deliberately ("the h1 path
        // answers"), so a FIN proceeds into `serveStream`, which fires its own
        // `.new`/`.closed` pair — and the test then passed whether or not the
        // fallback in `connMain` existed at all. Only `error.ReadFailed` takes
        // the early return, and that needs a peer that RESETS. `SO_LINGER`
        // with a zero timeout is what turns `close()` into an RST.
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        const Linger = extern struct { onoff: i32, timeout: i32 };
        const l: Linger = .{ .onoff = 1, .timeout = 0 };
        std.posix.setsockopt(
            stream.socket.handle,
            std.posix.SOL.SOCKET,
            std.posix.SO.LINGER,
            std.mem.asBytes(&l),
        ) catch |err| {
            stream.close(io);
            std.debug.print("SO_LINGER unavailable ({s}), skipping\n", .{@errorName(err)});
            return error.SkipZigTest;
        };
        // Wait for the RISE before resetting. An RST that arrives while the
        // connection is still in the accept queue can take it out of the queue
        // instead, so `connMain` would never run and the reset would prove
        // nothing. `active_conns` is incremented by `serve()` at accept time,
        // ahead of `connMain`, so this is the point at which the peek is what
        // the reset will land on.
        try waitForActive(&server, io, 1);
        stream.close(io);
    }

    // Wait for the connection's whole life to be REPORTED, not for the server
    // to look idle. `activeConnections()` is the wrong predicate here: it reads
    // 0 both BEFORE the accept and after the close, so the wait is satisfied by
    // the initial state and returns immediately. That is exactly how this test
    // passed in Debug and failed in ReleaseSafe and ReleaseFast on CI, on both
    // amd64 and arm64 -- there the test thread wins the race to the first check
    // and reads the tally before the accept loop has touched it.
    //
    // `waitForActive` above gets this right by waiting for the RISE (1) before
    // the fall (0). A connection that may already be gone has no rise anyone
    // can be sure of observing, so wait on the tally instead: `.closed` is
    // written once, and only after the serving function is finished with the
    // socket, so it cannot be satisfied early.
    //
    // Both loops fail LOUDLY on timeout. The version being replaced fell
    // through into the assertions after its bound, so a server that genuinely
    // never reported would have been indistinguishable from this race.
    var spins: usize = 0;
    while (tally.closed.load(.monotonic) == 0) : (spins += 1) {
        if (spins > 2000) return error.TestTimeout;
        try sleepMs(io, 1);
    }
    try waitForActive(&server, io, 0);

    try testing.expectEqual(@as(usize, 0), server.activeConnections());
    // The whole life is reported, and reported in balance -- an admission
    // counter that pairs these two must come back to zero.
    try testing.expectEqual(@as(u32, 1), tally.new.load(.monotonic));
    try testing.expectEqual(@as(u32, 1), tally.closed.load(.monotonic));
}

// ── upgrade (101 Switching Protocols) ────────────────────────────────────

/// What the upgrade handler below saw from `upgrade`, per test.
const UpgradeProbe = struct {
    protocol: []const u8 = "websocket",
    /// Write a body byte first, so the head is on the wire before `upgrade`.
    send_first: bool = false,
    draining: ?*const std.atomic.Value(bool) = null,
    result: ?ResponseWriter.UpgradeError!void = null,
};

fn upgradeHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const probe: *UpgradeProbe = @ptrCast(@alignCast(req.context.?));
    if (probe.send_first) {
        try rw.writeAll("x");
        try rw.flush();
    }
    rw.setHeader("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") catch |err|
        if (!probe.send_first) return err;
    probe.result = rw.upgrade(probe.protocol);
    // A refused upgrade leaves the writer usable: answer normally.
    probe.result.? catch |err| if (err == error.Unsupported or err == error.InvalidHeader) {
        rw.setStatus(400);
        try rw.writeAll("no\n");
    };
}

fn runUpgrade(probe: *UpgradeProbe, wire: []const u8, out_buf: []u8, residue: *[]const u8) struct { []const u8, ConnDisposition } {
    var in: Reader = .fixed(wire);
    var out: Writer = .fixed(out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    const d = serveStep(.{ .handler = upgradeHandler, .context = probe, .draining = probe.draining }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    }, 0);
    residue.* = in.buffered();
    return .{ out.buffered(), d };
}

const ws_request = "GET /chat HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

test "upgrade: 101 on the wire, the loop stops, and bytes behind the head stay in the reader" {
    var probe: UpgradeProbe = .{};
    var out_buf: [512]u8 = undefined;
    var residue: []const u8 = undefined;
    // A client may pipeline its first frame right behind the handshake.
    const got, const d = runUpgrade(&probe, ws_request ++ "\x81\x85FRAME", &out_buf, &residue);
    try probe.result.?;
    try testing.expectEqual(ConnDisposition.close, d);
    try testing.expectEqualStrings("HTTP/1.1 101 Switching Protocols\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Server: zig-libs-http/0.1\r\n\r\n", got);
    try testing.expectEqualStrings("\x81\x85FRAME", residue);
}

test "upgrade: a client that asked to close still gets a 101 without Connection: close" {
    // Nor does a server that is stopping (`StreamOptions.draining`) say it.
    const draining: std.atomic.Value(bool) = .init(true);
    var probe: UpgradeProbe = .{ .protocol = "foo/2", .draining = &draining };
    var out_buf: [512]u8 = undefined;
    var residue: []const u8 = undefined;
    const got, _ = runUpgrade(&probe, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf, &residue);
    try probe.result.?;
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 101 Switching Protocols\r\n"));
    try testing.expect(std.mem.find(u8, got, "Connection: close") == null);
    try testing.expect(std.mem.find(u8, got, "Upgrade: foo/2\r\n") != null);
}

test "upgrade: refused where a 101 cannot be right, and the handler still answers" {
    const cases = [_][]const u8{
        // HTTP/1.0 has no 1xx.
        "GET /chat HTTP/1.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        // HEAD.
        "HEAD /chat HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        // A body: its bytes would sit in front of the new protocol's first.
        "GET /chat HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhi",
        "GET /chat HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n0\r\n\r\n",
    };
    for (cases) |wire| {
        var probe: UpgradeProbe = .{};
        var out_buf: [512]u8 = undefined;
        var residue: []const u8 = undefined;
        const got, _ = runUpgrade(&probe, wire, &out_buf, &residue);
        try testing.expectError(error.Unsupported, probe.result.?);
        try testing.expect(std.mem.find(u8, got, "101") == null);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 Bad Request\r\n"));
    }
}

test "upgrade: one that fails leaves the response as it was" {
    const T = struct {
        fn handler(_: *Request, rw: *ResponseWriter) anyerror!void {
            for (1..max_response_headers) |_| try rw.addHeader("X-A", "1");
            // Room for `Connection`, not for `Upgrade`.
            try testing.expectError(error.TooManyHeaders, rw.upgrade("foo"));
            try rw.setHeader("X-B", "2");
            rw.setStatus(400);
            try rw.writeAll("no");
        }
    };
    var out_buf: [1024]u8 = undefined;
    const got = maServe(T.handler, "GET / HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 Bad Request\r\n"));
    try testing.expect(std.mem.find(u8, got, "X-B: 2\r\n") != null);
    try testing.expect(std.mem.find(u8, got, "Connection") == null);
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nno"));
}

test "upgrade: a malformed protocol and a head already sent are refused" {
    for ([_][]const u8{ "", "web socket", "a/b/c", "/1", "ws/", "ws\r\nX: y" }) |bad| {
        var probe: UpgradeProbe = .{ .protocol = bad };
        var out_buf: [512]u8 = undefined;
        var residue: []const u8 = undefined;
        const got, _ = runUpgrade(&probe, ws_request, &out_buf, &residue);
        try testing.expectError(error.InvalidHeader, probe.result.?);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 Bad Request\r\n"));
    }
    var probe: UpgradeProbe = .{ .send_first = true };
    var out_buf: [512]u8 = undefined;
    var residue: []const u8 = undefined;
    const got, _ = runUpgrade(&probe, ws_request, &out_buf, &residue);
    try testing.expectError(error.HeadersSent, probe.result.?);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
}

// ── methods outside the standard set (R9) ──────────────────────────────────

test "serveStream: every method token reaches the handler (Go), CONNECT in authority-form" {
    const cases = [_]struct { wire: []const u8, body: []const u8 }{
        .{ .wire = "GET /method HTTP/1.1\r\nHost: t\r\n\r\n", .body = "get|GET|/method" },
        .{ .wire = "TRACE /method HTTP/1.1\r\nHost: t\r\n\r\n", .body = "trace|TRACE|/method" },
        .{ .wire = "PURGE /method HTTP/1.1\r\nHost: t\r\n\r\n", .body = "other|PURGE|/method" },
        // Methods are case-sensitive: `get` is not GET.
        .{ .wire = "get /method HTTP/1.1\r\nHost: t\r\n\r\n", .body = "other|get|/method" },
        .{ .wire = "PURGE http://t/method?q HTTP/1.1\r\nHost: t\r\n\r\n", .body = "other|PURGE|http://t/method?q" },
        // CONNECT needs no Host, on 1.1 or 1.0 (Go).
        .{ .wire = "CONNECT x:443 HTTP/1.1\r\n\r\n", .body = "connect|CONNECT|x:443" },
        .{ .wire = "CONNECT [::1]:8443 HTTP/1.0\r\n\r\n", .body = "connect|CONNECT|[::1]:8443" },
        // Origin-form CONNECT is an ordinary request (Go).
        .{ .wire = "CONNECT /method HTTP/1.1\r\nHost: t\r\n\r\n", .body = "connect|CONNECT|/method" },
    };
    for (cases) |c| {
        var out_buf: [1024]u8 = undefined;
        const got = runStream(null, c.wire, &out_buf);
        errdefer std.debug.print("wire {s}\ngot {s}\n", .{ c.wire, got });
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
        try testing.expect(std.mem.endsWith(u8, got, c.body));
    }
}

test "serveStream: authority-form is CONNECT's alone, and a bare authority" {
    for ([_][]const u8{
        "GET x:443 HTTP/1.1\r\nHost: x\r\n\r\n",
        "PURGE x:443 HTTP/1.1\r\nHost: x\r\n\r\n",
        "PURGE * HTTP/1.1\r\nHost: x\r\n\r\n",
        "CONNECT * HTTP/1.1\r\nHost: x\r\n\r\n",
        "CONNECT x:443/p HTTP/1.1\r\nHost: x\r\n\r\n",
        "CONNECT u@x:443 HTTP/1.1\r\nHost: x\r\n\r\n",
        "CONNECT x:443?q HTTP/1.1\r\nHost: x\r\n\r\n",
        // Host is still required for every other method.
        "PURGE / HTTP/1.1\r\n\r\n",
    }) |wire| {
        var out_buf: [1024]u8 = undefined;
        const got = runStream(null, wire, &out_buf);
        errdefer std.debug.print("wire {s}\ngot {s}\n", .{ wire, got });
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 Bad Request\r\n"));
    }
}

const TunnelProbe = struct {
    status: u16 = 200,
    draining: ?*const std.atomic.Value(bool) = null,
    result: ?ResponseWriter.TunnelError!void = null,
    /// What the tunnel read from the client, and whether `upgraded` gave it.
    read_buf: [16]u8 = undefined,
    read: []const u8 = "",
    handed_over: bool = false,
};

fn tunnelHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const probe: *TunnelProbe = @ptrCast(@alignCast(req.context.?));
    try testing.expect(req.upgraded(rw) == null);
    try rw.setHeader("X-Tunnel", "1");
    probe.result = rw.tunnel(probe.status);
    probe.result.? catch {
        rw.setStatus(405);
        return rw.writeAll("no\n");
    };
    const conn = req.upgraded(rw) orelse return;
    probe.handed_over = true;
    const n = try conn.reader.readSliceShort(&probe.read_buf);
    probe.read = probe.read_buf[0..n];
    try conn.writer.writeAll("pong");
    try conn.writer.flush();
}

fn runTunnel(probe: *TunnelProbe, wire: []const u8, out_buf: []u8) struct { []const u8, ConnDisposition } {
    var in: Reader = .fixed(wire);
    var out: Writer = .fixed(out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    const d = serveStep(.{ .handler = tunnelHandler, .context = probe, .draining = probe.draining }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    }, 0);
    return .{ out.buffered(), d };
}

test "tunnel: a 2xx to CONNECT without framing, then the connection is the tunnel" {
    const draining: std.atomic.Value(bool) = .init(true);
    for ([_][]const u8{ "HTTP/1.1", "HTTP/1.0" }) |version| {
        var probe: TunnelProbe = .{ .draining = &draining };
        var out_buf: [512]u8 = undefined;
        var wire_buf: [128]u8 = undefined;
        // The client may send tunnel bytes right behind its request.
        const wire = try std.mem.print(&wire_buf, "CONNECT x:443 {s}\r\nConnection: close\r\n\r\nping", .{version});
        const got, const d = runTunnel(&probe, wire, &out_buf);
        try probe.result.?;
        try testing.expect(probe.handed_over);
        try testing.expectEqual(ConnDisposition.close, d);
        try testing.expectEqualStrings("ping", probe.read);
        // RFC 9110 §9.3.6: no Content-Length / Transfer-Encoding; no
        // Connection either way — the tunnel, not HTTP, owns the socket.
        try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nX-Tunnel: 1\r\n" ++
            "Server: zig-libs-http/0.1\r\n\r\npong", got);
    }
}

test "tunnel: refused off CONNECT, with a body, or a non-2xx status; the writer still answers" {
    const cases = [_]struct { wire: []const u8, status: u16, err: anyerror }{
        .{ .wire = "GET / HTTP/1.1\r\nHost: t\r\n\r\n", .status = 200, .err = error.Unsupported },
        .{ .wire = "PURGE / HTTP/1.1\r\nHost: t\r\n\r\n", .status = 200, .err = error.Unsupported },
        .{ .wire = "CONNECT x:443 HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi", .status = 200, .err = error.Unsupported },
        .{ .wire = "CONNECT x:443 HTTP/1.1\r\n\r\n", .status = 101, .err = error.BadStatus },
        .{ .wire = "CONNECT x:443 HTTP/1.1\r\n\r\n", .status = 300, .err = error.BadStatus },
    };
    for (cases) |c| {
        var probe: TunnelProbe = .{ .status = c.status };
        var out_buf: [512]u8 = undefined;
        const got, _ = runTunnel(&probe, c.wire, &out_buf);
        try testing.expectError(c.err, probe.result.?);
        try testing.expect(!probe.handed_over);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 405 Method Not Allowed\r\n"));
    }
    // h2 and hand-built writers: not the h1 loop's CONNECT.
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try testing.expectError(error.Unsupported, rw.tunnel(200));
    try testing.expectEqual(@as(usize, 0), out.buffered().len);
}

const ConnectProbe = struct {
    requests: u32 = 0,
    status: u16 = 200,
    /// Bytes to write; more than the response buffer streams the body.
    body: []const u8 = "ok",
    declare: ?[]const u8 = null,
};

fn connectProbeHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const probe: *ConnectProbe = @ptrCast(@alignCast(req.context.?));
    probe.requests += 1;
    rw.setStatus(probe.status);
    if (probe.declare) |d| try rw.setHeader("Content-Length", d);
    try rw.writeAll(probe.body);
}

test "CONNECT not taken over: the connection closes and the bytes behind it are no request" {
    const long = "x" ++ @as([100]u8, @splat('y'));
    const cases = [_]struct { probe: ConnectProbe, head: []const u8 = "CONNECT x:443 HTTP/1.1\r\n\r\n", framed: bool = false }{
        .{ .probe = .{} },
        .{ .probe = .{ .body = long } },
        .{ .probe = .{ .declare = "2" } },
        .{ .probe = .{ .status = 204, .body = "", .declare = "0" } },
        .{ .probe = .{ .status = 299 } },
        // Origin-form and a framed request body change nothing.
        .{ .probe = .{}, .head = "CONNECT /m HTTP/1.1\r\nHost: t\r\n\r\n" },
        .{ .probe = .{}, .head = "CONNECT x:443 HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi" },
        // A refusal is framed as usual, and closes too: the client may have
        // sent tunnel bytes without waiting for the answer.
        .{ .probe = .{ .status = 405 }, .framed = true },
    };
    for (cases) |c| {
        var probe = c.probe;
        var wire_buf: [256]u8 = undefined;
        const wire = try std.mem.print(&wire_buf, "{s}GET /smuggled HTTP/1.1\r\nHost: t\r\n\r\n", .{c.head});
        var in: Reader = .fixed(wire);
        var out_buf: [1024]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var head_buf: [512]u8 = undefined;
        var request_body_buf: [64]u8 = undefined;
        var response_body_buf: [16]u8 = undefined;
        var chunk_buf: [32]u8 = undefined;
        serveStream(.{ .handler = connectProbeHandler, .context = &probe }, &in, &out, .{
            .head = &head_buf,
            .request_body = &request_body_buf,
            .response_body = &response_body_buf,
            .chunk = &chunk_buf,
        });
        const got = out.buffered();
        errdefer std.debug.print("status {d} got {s}\n", .{ c.probe.status, got });
        try testing.expectEqual(@as(u32, 1), probe.requests);
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "HTTP/1.1 "));
        try testing.expect(std.mem.find(u8, got, "\r\nConnection: close\r\n") != null);
        if (c.framed) {
            try testing.expect(std.mem.find(u8, got, "\r\nContent-Length: 2\r\n") != null);
        } else {
            try testing.expect(std.ascii.findIgnoreCase(got, "content-length") == null);
            try testing.expect(std.ascii.findIgnoreCase(got, "transfer-encoding") == null);
            // The body octets, if any, follow the head unframed.
            const end = std.mem.find(u8, got, "\r\n\r\n").?;
            const want = if (c.probe.status == 204) "" else c.probe.body;
            try testing.expectEqualStrings(want, got[end + 4 ..]);
        }
    }
}

// ── fuzz: the h1 request dispatch (methods, target forms, tunnels) ─────────

const fz = @import("fuzz_test.zig");
const DispatchMark = fz.Marker(enum { refused, served, other_method, authority_form, tunneled });

/// Whole request streams, pipelining included, for `serveStream`.
const dispatch_seeds = [_][]const u8{
    testkit.fuzz.seed("GET /a/../b?q=1 HTTP/1.1\r\nHost: t\r\n\r\n"),
    testkit.fuzz.seed("PURGE /x HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc"),
    testkit.fuzz.seed("CONNECT x:443 HTTP/1.1\r\n\r\nping"),
    testkit.fuzz.seed("CONNECT [::1]:8443 HTTP/1.0\r\nHost: h\r\n\r\n"),
    testkit.fuzz.seed("OPTIONS * HTTP/1.1\r\nHost: t\r\n\r\n"),
    testkit.fuzz.seed("get http://t/p?q HTTP/1.1\r\nHost: t\r\n\r\n"),
    testkit.fuzz.seed("PROPFIND /d HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"),
    testkit.fuzz.seed("TRACE / HTTP/1.1\r\nHost: t\r\n\r\nCONNECT /rpc HTTP/1.1\r\nHost: t\r\n\r\n"),
};

/// The handler checks what the dispatch promised it, and drives a tunnel
/// when the request asks for one.
fn dispatchHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const name = req.methodName();
    if (!h1.isToken(name) or http.Method.fromToken(name) != req.method) return error.MethodMismatch;
    if (req.method == .other) DispatchMark.mark(.other_method);
    if (req.path.len == 0 and !std.mem.eql(u8, req.target, "*")) {
        // Authority-form: CONNECT's alone, a bare authority.
        if (req.method != .connect or !h1.isValidHost(req.target) or req.query.len != 0)
            return error.AuthorityFormLeaked;
        DispatchMark.mark(.authority_form);
        rw.tunnel(200) catch return rw.writeAll("no");
        const conn = req.upgraded(rw) orelse return error.TunnelLost;
        DispatchMark.mark(.tunneled);
        var sink: [64]u8 = undefined;
        _ = conn.reader.readSliceShort(&sink) catch {};
        return;
    }
    if (std.mem.eql(u8, req.target, "*")) {
        if (req.method != .options) return error.AsteriskLeaked;
    } else {
        errdefer std.debug.print("dispatch: target {f} path {f}\n", .{ std.ascii.hexEscape(req.target, .lower), std.ascii.hexEscape(req.path, .lower) });
        checkOriginPath(req.path) catch return error.PathLeaked;
        // Whole segments: `pathHasDotSegments` is only a pre-filter (it
        // also flags `/..x`, which is no dot segment — fuzz seed 3930).
        var segs = std.mem.splitScalar(u8, req.path, '/');
        while (segs.next()) |seg| if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, ".."))
            return error.DotSegmentLeaked;
    }
    var w: Writer.Discarding = .init(&.{});
    _ = req.reader().streamRemaining(&w.writer) catch {};
    try rw.writeAll("ok");
}

fn fuzzDispatch(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var wire: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &wire, &dispatch_seeds);
    var in: Reader = .fixed(wire[0..len]);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var head_buf: [512]u8 = undefined;
    var request_body_buf: [128]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var failed = false;
    serveStream(.{ .handler = dispatchHandler, .on_error = noteDispatchError, .on_error_ctx = &failed }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    // A handler that saw a broken promise failed: that is the finding.
    if (failed) return error.DispatchBrokePromise;
    const got = out.buffered();
    if (got.len == 0) return;
    if (!std.mem.startsWith(u8, got, "HTTP/1.1 ")) return error.NotAResponse;
    if (got.len >= 10 and (got[9] == '4' or got[9] == '5')) DispatchMark.mark(.refused) else DispatchMark.mark(.served);
}

fn noteDispatchError(ctx: ?*anyopaque, kind: ErrorKind, err: ?anyerror, _: u16, _: ?net.IpAddress) void {
    if (kind != .handler_failed) return;
    // Only the handler's own verdicts; a read of a cut-short body is not one.
    switch (err orelse return) {
        error.MethodMismatch, error.AuthorityFormLeaked, error.TunnelLost, error.AsteriskLeaked, error.PathLeaked, error.DotSegmentLeaked => {
            std.debug.print("dispatch: {t}\n", .{err.?});
            const failed: *bool = @ptrCast(@alignCast(ctx.?));
            failed.* = true;
        },
        else => {},
    }
}

fn fuzzDispatchSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzDispatch, smith, script[0..n]);
}

test "fuzz: the h1 dispatch keeps its promises to the handler (method, target form, tunnel)" {
    try testing.fuzz({}, fuzzDispatchSmith, .{ .corpus = &dispatch_seeds });
}

test "fuzz driver: HTTP_FUZZ (server dispatch)" {
    try fz.fuzz_driver.run(fuzzDispatch, .{ .prefix = "HTTP_FUZZ", .name = "http-server-dispatch" });
}

test "fuzz harness: server dispatch, 300 seeds, reaches every outcome" {
    try DispatchMark.reach(fuzzDispatch, "http-server-dispatch", 300);
}

// ── fuzz: a gzip request body through the decoder and the serving loop ─────

const GunzipMark = fz.Marker(enum { intact_served, damaged_refused });

/// Compress a plaintext drawn from the source, damage the stream (flipped
/// octets, a cut), and send it as a gzip request body with the trailer check
/// on and off. Whatever std's flate does with a crafted stream, the loop must
/// answer (never crash or hang), and with the check on a 200 must have handed
/// the handler exactly the plaintext: the CRC-32 and ISIZE leave no other way
/// for a damaged stream to be accepted.
fn fuzzGzipBody(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var plain: [300]u8 = undefined;
    const plen: usize = fz.drawInput(S, src, &plain, &.{});
    // 0: as drawn (stored / fixed blocks); 1: a small alphabet (dynamic
    // Huffman blocks); 2: the first 16 octets repeated (long matches).
    switch (src.valueRangeAtMost(u8, 0, 2)) {
        0 => {},
        1 => for (plain[0..plen]) |*b| {
            b.* = 'a' + (b.* & 3);
        },
        else => if (plen > 16) for (plain[16..plen], 0..) |*b, i| {
            b.* = plain[i % 16];
        },
    }
    const compressed = try gzipAlloc(plain[0..plen]);
    defer testing.allocator.free(compressed); // `gzipAlloc`'s allocator, not the harness's
    var damaged = false;
    var n = compressed.len;
    for (0..src.valueRangeAtMost(u8, 0, 3)) |_| {
        const at = src.index(n);
        const v = src.value(u8);
        if (compressed[at] != v) damaged = true;
        compressed[at] = v;
    }
    if (src.valueRangeAtMost(u8, 0, 3) == 0) {
        const cut = src.index(n + 1);
        if (cut != n) damaged = true;
        n = cut;
    }
    const wire = try gpa.print("POST /gzhash HTTP/1.1\r\nHost: t\r\n" ++
        "Content-Encoding: gzip\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ n, compressed[0..n] });
    defer gpa.free(wire);
    var hash_buf: [24]u8 = undefined;
    const want = try std.mem.print(&hash_buf, "h={x:0>16}", .{std.hash.Wyhash.hash(0, plain[0..plen])});

    for ([_]bool{ true, false }) |verify| {
        var out_buf: [1024]u8 = undefined;
        const got = runStreamWith(.{ .max_decompressed_request_bytes = 400, .verify_inbound_trailer = verify }, null, wire, &out_buf);
        if (!std.mem.startsWith(u8, got, "HTTP/1.1 ")) return error.NotAResponse;
        const ok = std.mem.startsWith(u8, got, "HTTP/1.1 200 ");
        if (!ok and !std.mem.startsWith(u8, got, "HTTP/1.1 413 ") and !std.mem.startsWith(u8, got, "HTTP/1.1 500 "))
            return error.UnexpectedStatus;
        if (ok and verify and !std.mem.endsWith(u8, got, want)) return error.CorruptBodyAccepted;
        if (verify and !damaged and !ok) {
            std.debug.print("intact gzip body of {d} octets refused: {s}\n", .{ plen, got[0..@min(got.len, 40)] });
            return error.IntactBodyRefused;
        }
        if (verify and damaged and !ok) GunzipMark.mark(.damaged_refused);
        if (verify and ok) GunzipMark.mark(.intact_served);
    }
}

fn fuzzGzipBodySmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzGzipBody, smith, script[0..n]);
}

test "GunzipBody: the end state is latched, both ways, over repeated polls" {
    const good = try gzipAlloc("hello gzip");
    defer testing.allocator.free(good);
    const bad = try testing.allocator.dupe(u8, good);
    defer testing.allocator.free(bad);
    bad[bad.len - 1] ^= 0xff; // ISIZE
    for ([_]struct { body: []const u8, end: Reader.StreamError }{
        .{ .body = good, .end = error.EndOfStream },
        .{ .body = bad, .end = error.ReadFailed },
    }) |c| {
        var src: Reader = .fixed(c.body);
        const sc = try testing.allocator.create(GunzipScratch);
        defer testing.allocator.destroy(sc);
        const padded = sc.start(&src, .raw);
        var gb: GunzipBody = .init(&sc.decompress.reader, 400, &sc.out);
        gb.scratch = sc;
        gb.trailer_check = .{ .source = padded };
        var buf: [64]u8 = undefined;
        var polls_after_end: usize = 0;
        var polls: usize = 0;
        while (polls < 12) : (polls += 1) {
            var w: Writer = .fixed(&buf);
            if (gb.reader.stream(&w, .unlimited)) |_| {
                try testing.expectEqual(@as(usize, 0), polls_after_end);
            } else |e| {
                // Every poll from the first end on answers the same, and
                // never decodes another byte.
                try testing.expectEqual(c.end, e);
                polls_after_end += 1;
                try testing.expectEqual(@as(usize, 0), w.end);
            }
        }
        try testing.expect(polls_after_end >= 5);
    }
}

test "GunzipBody: a reader polled again after EndOfStream stays ended; readSliceShort reads a valid body at any size (verify_inbound_trailer on and off)" {
    // std's `readVec` swallows the first EndOfStream when it already copied
    // bytes and `readSliceShort` asks again: the second end check used to
    // re-read the consumed trailer and fail a VALID body with ReadFailed.
    var fails: usize = 0;
    for ([_]bool{ true, false }) |verify| for ([_]u8{ 0, 1, 2 }) |mode| for (0..120) |len| {
        var plain: [120]u8 = undefined;
        var prng: std.Random.DefaultPrng = .init(len * 3 + mode);
        prng.random().bytes(&plain);
        switch (mode) {
            0 => {},
            1 => for (plain[0..len]) |*b| {
                b.* = 'a' + (b.* & 3);
            },
            else => if (len > 16) for (plain[16..len], 0..) |*b, i| {
                b.* = plain[i % 16];
            },
        }
        const compressed = try gzipAlloc(plain[0..len]);
        defer testing.allocator.free(compressed);
        const wire = try testing.allocator.print("POST /gzhash HTTP/1.1\r\nHost: t\r\n" ++
            "Content-Encoding: gzip\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ compressed.len, compressed });
        defer testing.allocator.free(wire);
        var out_buf: [1024]u8 = undefined;
        const got = runStreamWith(.{ .max_decompressed_request_bytes = 400, .verify_inbound_trailer = verify }, null, wire, &out_buf);
        var want_buf: [24]u8 = undefined;
        const want = try std.mem.print(&want_buf, "h={x:0>16}", .{std.hash.Wyhash.hash(0, plain[0..len])});
        if (!std.mem.startsWith(u8, got, "HTTP/1.1 200 ") or !std.mem.endsWith(u8, got, want)) fails += 1;
    };
    try testing.expectEqual(@as(usize, 0), fails);
    // A body whose trailer is wrong stays refused on every later poll.
    const compressed = try gzipAlloc("hello gzip");
    defer testing.allocator.free(compressed);
    compressed[compressed.len - 1] ^= 0xff; // ISIZE
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);
    var out_buf: [1024]u8 = undefined;
    const got = runStreamWith(.{ .max_decompressed_request_bytes = 400, .verify_inbound_trailer = true }, null, wire, &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 "));
}

test "fuzz: a damaged gzip request body is refused or decodes to exactly the plaintext" {
    try testing.fuzz({}, fuzzGzipBodySmith, .{});
}

test "fuzz driver: HTTP_FUZZ (gzip request body)" {
    try fz.fuzz_driver.run(fuzzGzipBody, .{ .prefix = "HTTP_FUZZ", .name = "http-gzip-body" });
}

test "fuzz harness: gzip request body, 300 seeds, reaches every outcome" {
    try GunzipMark.reach(fuzzGzipBody, "http-gzip-body", 300);
}

test "upgrade: a writer the h1 loop did not build refuses (h2, hand-built)" {
    var out_buf: [256]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try testing.expectError(error.Unsupported, rw.upgrade("websocket"));
    try testing.expectEqual(@as(usize, 0), out.buffered().len);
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

test "re-audit 2026-10-28: slabSize is null on usize overflow, never a wrapped small size" {
    const ok: Options = .{ .handler = testHandler };
    try testing.expect(slabSize(&ok) != null);
    var big = ok;
    big.read_buffer_size = std.math.maxInt(usize);
    big.write_buffer_size = 1;
    try testing.expectEqual(@as(?usize, null), slabSize(&big));
}

test "re-audit 2026-10-28: serveStep with req_index = maxInt(u32) saturates and closes at the cap" {
    var in: Reader = .fixed("GET /hello HTTP/1.1\r\nHost: t\r\n\r\n");
    var out_buf: [4096]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    const bufs: StreamBuffers = .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    };
    const opts: StreamOptions = .{ .handler = testHandler, .server_name = "test", .now = null, .max_requests_per_conn = 5 };
    try testing.expectEqual(ConnDisposition.close, serveStep(opts, &in, &out, bufs, std.math.maxInt(u32)));
}

test "re-audit 2026-10-28: a failed Encoder begin leaves the body discarding, not draining into an unset writer" {
    var t: TestEncoder = .{ .fail_begin = true };
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [256]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
        .compression = .{ .min_size = 4 },
        .encoder = t.encoder(),
    });
    try rw.setHeader("Content-Type", "text/plain");
    try rw.interface.writeAll("hello, encoder");
    try testing.expectError(error.WriteFailed, rw.end());
    // A handler that swallowed the error keeps writing: the bytes go nowhere.
    try rw.interface.writeAll(&@as([300]u8, @splat(0x7a)));
    try rw.interface.flush();
    try testing.expect(rw.connectionMustClose());
}

test "re-audit 2026-10-28: a failed gzip begin leaves the body discarding, not draining into an unset writer" {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    const payload = "hello, gzip body";
    // Sizing run: where the head ends.
    var head_len: usize = 0;
    {
        var out_buf: [1024]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [256]u8 = undefined;
        var chunk_buf: [9]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
            .compression = .{ .min_size = 4 },
            .gzip_scratch = scratch,
            .accept_gzip = true,
        });
        try rw.setHeader("Content-Type", "text/plain");
        try rw.interface.writeAll(payload);
        try rw.end();
        head_len = std.mem.find(u8, out.buffered(), "\r\n\r\n").? + 4;
    }
    // Room for the head only: the 10-byte gzip header cannot be written.
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(out_buf[0..head_len]);
    var body_buf: [256]u8 = undefined;
    var chunk_buf: [9]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
        .compression = .{ .min_size = 4 },
        .gzip_scratch = scratch,
        .accept_gzip = true,
    });
    try rw.setHeader("Content-Type", "text/plain");
    try rw.interface.writeAll(payload);
    try testing.expectError(error.WriteFailed, rw.end());
    try rw.interface.writeAll(&@as([300]u8, @splat(0x7a)));
    try rw.interface.flush();
    try testing.expect(rw.connectionMustClose());
}

const TapLog = struct {
    seen: [1024]u8 = undefined,
    len: usize = 0,
    fn observe(ctx: *anyopaque, bytes: []const u8) void {
        const t: *TapLog = @ptrCast(@alignCast(ctx));
        @memcpy(t.seen[t.len..][0..bytes.len], bytes);
        t.len += bytes.len;
    }
};

test "body_tap: a streamed body is observed in order, splats included; tapped ++ bufferedBody is everything written" {
    var out_buf: [2048]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [16]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    var log: TapLog = .{};
    const tap: ResponseWriter.BodyTap = .{ .ctx = &log, .observe = TapLog.observe };
    rw.body_tap = &tap;
    try rw.writeAll("hello ");
    // Still buffered: nothing drained, so nothing shown to the tap yet.
    try testing.expectEqual(@as(usize, 0), log.len);
    try testing.expectEqualStrings("hello ", rw.bufferedBody());
    try rw.writeAll("a body that outgrows sixteen bytes, ");
    try rw.writer().splatByteAll('z', 40);
    try rw.writeAll(" end");
    var whole: [256]u8 = undefined;
    const tapped = log.seen[0..log.len];
    @memcpy(whole[0..tapped.len], tapped);
    @memcpy(whole[tapped.len..][0..rw.bufferedBody().len], rw.bufferedBody());
    const zs: [40]u8 = @splat('z');
    const expect = "hello a body that outgrows sixteen bytes, " ++ zs ++ " end";
    try testing.expectEqualStrings(expect, whole[0 .. tapped.len + rw.bufferedBody().len]);
    try testing.expect(rw.headSent());
    try rw.end();
    // The tail drains at `end`, so the tap ends up with the whole body.
    try testing.expectEqualStrings(expect, log.seen[0..log.len]);
}

test "body_tap: a compressed streamed body is observed as the plain bytes the handler wrote" {
    const gz = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(gz);
    var out_buf: [4096]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [32]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
        .compression = .{ .min_size = 16 },
        .gzip_scratch = gz,
        .accept_gzip = true,
    });
    try rw.setHeader("Content-Type", "application/json");
    var log: TapLog = .{};
    const tap: ResponseWriter.BodyTap = .{ .ctx = &log, .observe = TapLog.observe };
    rw.body_tap = &tap;
    const as: [200]u8 = @splat('a');
    const plain = "{\"items\":\"" ++ as ++ "\"}";
    try rw.writeAll(plain);
    try rw.end();
    try testing.expect(rw.content_encoding != null); // it did compress
    try testing.expectEqualStrings(plain, log.seen[0..log.len]);
}

test "body_tap: multi-slice and zero-splat drains are observed exactly (audit 2026-11-06 G)" {
    var out_buf: [2048]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [16]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    var log: TapLog = .{};
    const tap: ResponseWriter.BodyTap = .{ .ctx = &log, .observe = TapLog.observe };
    rw.body_tap = &tap;
    const a: [20]u8 = @splat('A');
    const b: [20]u8 = @splat('B');
    const c: [20]u8 = @splat('C');
    const d: [20]u8 = @splat('D');
    try rw.writeAll("0123456789abcdef"); // the buffer is full: every write below drains
    var v1 = [_][]const u8{ &a, &b }; // two slices in one drain
    try rw.writer().writeVecAll(&v1);
    var v2 = [_][]const u8{ &c, "never" }; // splat 0: the last slice is not written
    try rw.writer().writeSplatAll(&v2, 0);
    var v3 = [_][]const u8{ &d, "xy" }; // splat 3
    try rw.writer().writeSplatAll(&v3, 3);
    const expect = "0123456789abcdef" ++ a ++ b ++ c ++ d ++ "xyxyxy";
    var whole: [256]u8 = undefined;
    const tapped = log.seen[0..log.len];
    @memcpy(whole[0..tapped.len], tapped);
    @memcpy(whole[tapped.len..][0..rw.bufferedBody().len], rw.bufferedBody());
    try testing.expectEqualStrings(expect, whole[0 .. tapped.len + rw.bufferedBody().len]);
    try rw.end();
    try testing.expectEqualStrings(expect, log.seen[0..log.len]);
}

test "body_tap: a drain whose sink fails part-way marks the writer failed (audit G finding 2)" {
    var out_buf: [64]u8 = undefined; // the "socket" takes 64 bytes, then fails
    var out: Writer = .fixed(&out_buf);
    var body_buf: [16]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    var log: TapLog = .{};
    const tap: ResponseWriter.BodyTap = .{ .ctx = &log, .observe = TapLog.observe };
    rw.body_tap = &tap;
    const big: [300]u8 = @splat('b');
    try testing.expectError(error.WriteFailed, rw.writeAll(&big));
    try testing.expect(rw.failed);
    try testing.expect(rw.connectionMustClose());
}

// ── whole-module mutation run 2026-11-06: tests the schemata asked for ──────

fn pqHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    try rw.writer().print("{s}|{s}|{s}|{s}", .{ req.path, req.query, req.target, req.header("host") orelse "" });
}

fn runPq(wire: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(wire);
    var out: Writer = .fixed(out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [256]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    var trailer_buf: [256]u8 = undefined;
    serveStream(.{ .handler = pqHandler, .now = null, .server_name = null }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
        .trailers = &trailer_buf,
    });
    return out.buffered();
}

test "serveStream: absolute-form targets give path, query and Host from the authority (RFC 9112 3.2.2)" {
    const cases = [_]struct { target: []const u8, body: []const u8 }{
        .{ .target = "http://t/a/b?x=1", .body = "/a/b|x=1|http://t/a/b?x=1|t" },
        .{ .target = "http://t", .body = "/||http://t|t" },
        .{ .target = "http://t?q=1", .body = "/|q=1|http://t?q=1|t" },
        .{ .target = "http://t/?q=1", .body = "/|q=1|http://t/?q=1|t" },
        .{ .target = "HTTPS://t/p", .body = "/p||HTTPS://t/p|t" },
    };
    for (cases) |c| {
        var wire_buf: [256]u8 = undefined;
        const wire = try std.fmt.bufPrint(&wire_buf, "GET {s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{c.target});
        var out_buf: [1024]u8 = undefined;
        const got = runPq(wire, &out_buf);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
        testing.expect(std.mem.endsWith(u8, got, c.body)) catch |e| {
            std.debug.print("target {s}: got {s}\n", .{ c.target, got });
            return e;
        };
    }
    // A Host that disagrees with the authority, or a scheme that is not http(s), is a 400.
    for ([_][]const u8{ "GET http://t/p HTTP/1.1\r\nHost: u\r\n\r\n", "GET ftp://t/p HTTP/1.1\r\nHost: t\r\n\r\n", "GET http:///p HTTP/1.1\r\nHost: t\r\n\r\n" }) |wire| {
        var out_buf: [1024]u8 = undefined;
        try testing.expect(std.mem.startsWith(u8, runPq(wire, &out_buf), "HTTP/1.1 400 "));
    }
}

test "serveStream: a fragment in the target is a 400 in every form, an escaped one is data" {
    const cases = [_]struct { line: []const u8, body: ?[]const u8 = null }{
        .{ .line = "GET /public#/../admin" },
        .{ .line = "GET /a?q=1#f" },
        .{ .line = "GET /#" },
        .{ .line = "GET http://t/a#f" },
        .{ .line = "GET http://t#/a" },
        .{ .line = "OPTIONS *#" },
        .{ .line = "CONNECT t:443#f" },
        .{ .line = "GET /a%23/b?q=%23", .body = "/a%23/b|q=%23|/a%23/b?q=%23|t" },
    };
    for (cases) |c| {
        errdefer std.debug.print("{s}\n", .{c.line});
        var wire_buf: [256]u8 = undefined;
        const wire = try std.mem.print(&wire_buf, "{s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{c.line});
        var out_buf: [1024]u8 = undefined;
        const got = runPq(wire, &out_buf);
        if (c.body) |body| {
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
            try testing.expect(std.mem.endsWith(u8, got, body));
        } else try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400 "));
    }
}

test "normalizePathInto refuses a short buffer (2026-11-07)" {
    var buf: [4]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, normalizePathInto(&buf, "/a/./b"));
    try testing.expectEqualStrings("/a/b", try normalizePathInto(&buf, "/a/b"));
}

test "built without TLS (-Dhttp-tls=false), Options.tls set is refused by bind" {
    if (comptime tls_enabled) return error.SkipZigTest; // the listener has its own tests
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var s = Server.init(threaded.io(), testing.allocator, .{ .handler = testHandler, .tls = {} });
    defer s.deinit();
    try testing.expectError(error.InvalidOptions, s.bind());
    try testing.expectEqual(@as(?[]const u8, null), s.bindErrorName());
}

test "Server: bad options, double bind, serve before bind are errors, not panics (2026-11-07)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var s = Server.init(io, testing.allocator, .{ .handler = testHandler, .read_buffer_size = 0 });
        defer s.deinit();
        try testing.expectError(error.InvalidOptions, s.bind());
        try testing.expectError(error.NotBound, s.serve());
        try testing.expectEqual(@as(u16, 0), s.boundAddress().getPort());
    }
    {
        var s = Server.init(io, testing.allocator, .{ .handler = testHandler, .read_buffer_size = std.math.maxInt(usize) });
        defer s.deinit();
        try testing.expectError(error.InvalidOptions, s.bind());
    }
    {
        var s = Server.init(io, testing.allocator, .{ .handler = testHandler });
        defer s.deinit();
        s.bind() catch |err| return testkit.loopbackSkip("bind failed ({t})", .{err});
        try testing.expectError(error.AlreadyBound, s.bind());
    }
}

test "serveStream/serveStep with unusable buffers answer 500 and close (2026-11-07)" {
    var head_buf: [1024]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [16]u8 = undefined;
    const wire = "GET / HTTP/1.1\r\nHost: t\r\n\r\n";
    for ([_]StreamBuffers{
        .{ .head = &head_buf, .request_body = &.{}, .response_body = &body_buf, .chunk = &chunk_buf },
        .{ .head = &head_buf, .request_body = &body_buf, .response_body = &body_buf, .chunk = &.{} },
    }) |bufs| {
        var in: Reader = .fixed(wire);
        var out_buf: [512]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        try testing.expectEqual(ConnDisposition.close, serveStep(.{ .handler = testHandler }, &in, &out, bufs, 0));
        try testing.expect(std.mem.startsWith(u8, out.buffered(), "HTTP/1.1 500 "));
    }
    // A reader without a buffer: serveStream closes without reading.
    var empty_in: Reader = .{ .vtable = &.{ .stream = struct {
        fn f(_: *Reader, _: *Writer, _: std.Io.Limit) Reader.StreamError!usize {
            return error.EndOfStream;
        }
    }.f }, .buffer = &.{}, .seek = 0, .end = 0 };
    var out_buf: [64]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serveStream(.{ .handler = testHandler }, &empty_in, &out, .{ .head = &head_buf, .request_body = &body_buf, .response_body = &body_buf, .chunk = &chunk_buf });
    try testing.expectEqual(@as(usize, 0), out.end);
}

test "PooledBuffers.provider refuses a pool of another slab size (2026-11-07)" {
    var pool: bufpool.BufferPool = try .init(testing.allocator, 100, 0);
    defer pool.deinit();
    var layout: PooledBuffers = .{ .pool = &pool, .head_len = 64, .request_body_len = 16, .response_body_len = 16, .chunk_len = 8 };
    try testing.expectError(error.SlabSizeMismatch, layout.provider());
    var big: PooledBuffers = .{ .pool = &pool, .head_len = std.math.maxInt(usize), .request_body_len = 16, .response_body_len = 16, .chunk_len = 8 };
    try testing.expectEqual(@as(usize, std.math.maxInt(usize)), big.slabSize());
    try testing.expectError(error.SlabSizeMismatch, big.provider());
}

test "ResponseWriter: accept_gzip without gzip_scratch never compresses (2026-11-07)" {
    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [16]u8 = undefined;
    const rw = ResponseWriter.init(&out, &body_buf, &chunk_buf, .{ .accept_gzip = true });
    try testing.expect(!rw.accept_gzip);
}

// ── whole-module mutation run, wave 2 (REST): response-writer limits, the
//    drain cap, the redirect status range ────────────────────────────────────

fn wave2Handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const p = req.path;
    if (std.mem.startsWith(u8, p, "/redir/")) {
        const status = std.fmt.parseInt(u16, p[7..], 10) catch 0;
        return rw.redirect(req, "/x", status) catch |e| rw.writeAll(@errorName(e));
    }
    if (std.mem.eql(u8, p, "/redir-sent")) {
        try rw.writeAll("x");
        try rw.flush();
        return rw.redirect(req, "/x", 302) catch |e| rw.writeAll(@errorName(e));
    }
    if (std.mem.eql(u8, p, "/many")) {
        var count: usize = 0;
        var name: []const u8 = "none";
        while (count < 100) : (count += 1) rw.addSetCookie("a=b") catch |e| {
            name = @errorName(e);
            break;
        };
        var out: [64]u8 = undefined;
        return rw.writeAll(try std.mem.print(&out, "count={d} err={s}", .{ count, name }));
    }
    if (std.mem.eql(u8, p, "/trailer")) {
        var out: [256]u8 = undefined;
        var w: Writer = .fixed(&out);
        const r1 = rw.setHeader("Trailer", "X-A, , X-B");
        try w.print("1:{s}:{s};", .{ if (r1) |_| "ok" else |e| @errorName(e), rw.getHeader("Trailer") orelse "null" });
        try rw.delHeader("Trailer");
        const r2 = rw.setHeader("Trailer", "X-Ok, Content-Length");
        try w.print("2:{s}:{s};", .{ if (r2) |_| "ok" else |e| @errorName(e), rw.getHeader("Trailer") orelse "null" });
        try rw.setHeader("Trailer", "X-First");
        const r3 = rw.setHeader("Trailer", "X-Ok, Content-Length");
        try w.print("3:{s}:{s};", .{ if (r3) |_| "ok" else |e| @errorName(e), rw.getHeader("Trailer") orelse "null" });
        return rw.writeAll(w.buffered());
    }
    if (std.mem.eql(u8, p, "/fail-sent")) {
        try rw.writeAll("x");
        try rw.flush();
        return error.TestHandlerFailed;
    }
    if (std.mem.eql(u8, p, "/fail-early")) return error.TestHandlerFailed;
    return rw.writeAll("ok");
}

fn wave2One(wire: []const u8) !httptest.Recording {
    return httptest.record(testing.allocator, .{ .handler = wave2Handler, .server_name = null }, wire, .{});
}

const httptest = @import("httptest.zig");

test "ResponseWriter.redirect: only 3xx, never after the head; addSetCookie stops at the header table; Trailer lists skip empty names and are all-or-nothing" {
    for ([_]struct { status: []const u8, want: []const u8 }{
        .{ .status = "299", .want = "BadStatus" },
        .{ .status = "400", .want = "BadStatus" },
        .{ .status = "0", .want = "BadStatus" },
    }) |c| {
        var buf: [96]u8 = undefined;
        var rec = try wave2One(try std.mem.print(&buf, "GET /redir/{s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{c.status}));
        defer rec.deinit();
        try testing.expectEqual(@as(u16, 200), (try rec.only()).status);
        try testing.expectEqualStrings(c.want, (try rec.only()).body);
    }
    for ([_]u16{ 300, 301, 399 }) |status| {
        var buf: [96]u8 = undefined;
        var rec = try wave2One(try std.mem.print(&buf, "GET /redir/{d} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{status}));
        defer rec.deinit();
        try testing.expectEqual(status, (try rec.only()).status);
        try testing.expectEqualStrings("/x", (try rec.only()).header("location").?);
    }
    {
        var rec = try wave2One("GET /redir-sent HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        defer rec.deinit();
        try testing.expectEqualStrings("xHeadersSent", (try rec.only()).body);
    }
    {
        var rec = try wave2One("GET /many HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        defer rec.deinit();
        var want: [64]u8 = undefined;
        try testing.expectEqualStrings(
            try std.mem.print(&want, "count={d} err=TooManyHeaders", .{max_response_headers}),
            (try rec.only()).body,
        );
    }
    {
        var rec = try wave2One("GET /trailer HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        defer rec.deinit();
        const body = (try rec.only()).body;
        try testing.expect(std.mem.startsWith(u8, body, "1:ok:"));
        try testing.expect(std.mem.find(u8, body, "X-A") != null and std.mem.find(u8, body, "X-B") != null);
        try testing.expect(std.mem.find(u8, body, ";2:InvalidHeader:null;") != null);
        try testing.expect(std.mem.endsWith(u8, body, ";3:InvalidHeader:X-First;"));
    }
}

test "serveOne: a handler failing after the head is sent cuts the connection (no 500 behind it); before it, a clean 500" {
    {
        var rec = try wave2One("GET /fail-sent HTTP/1.1\r\nHost: t\r\n\r\n");
        defer rec.deinit();
        try testing.expectEqual(@as(?usize, null), std.mem.find(u8, rec.raw, "HTTP/1.1 500"));
        try testing.expect(std.mem.startsWith(u8, rec.raw, "HTTP/1.1 200"));
    }
    {
        var rec = try wave2One("GET /fail-early HTTP/1.1\r\nHost: t\r\n\r\n");
        defer rec.deinit();
        try testing.expectEqual(@as(u16, 500), (try rec.only()).status);
    }
}

test "serveOne: an unread request body is drained up to 256 KiB for the next request, beyond that the connection closes" {
    const gpa = testing.allocator;
    for ([_]struct { n: usize, responses: usize }{
        .{ .n = max_unread_body_drain, .responses = 2 },
        .{ .n = max_unread_body_drain + 1, .responses = 1 },
    }) |c| {
        var head_buf: [128]u8 = undefined;
        const head = try std.mem.print(&head_buf, "POST /drain HTTP/1.1\r\nHost: t\r\nContent-Length: {d}\r\n\r\n", .{c.n});
        const tail = "GET /drain HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        const wire = try gpa.alloc(u8, head.len + c.n + tail.len);
        defer gpa.free(wire);
        @memcpy(wire[0..head.len], head);
        @memset(wire[head.len..][0..c.n], 'b');
        @memcpy(wire[head.len + c.n ..], tail);
        var rec = try wave2One(wire);
        defer rec.deinit();
        try testing.expectEqual(c.responses, rec.responses.len);
    }
}

test "forbiddenTrailerName: empty, pseudo and framing names are refused" {
    try testing.expect(forbiddenTrailerName(""));
    try testing.expect(forbiddenTrailerName(":path"));
    try testing.expect(forbiddenTrailerName("Content-Length"));
    try testing.expect(!forbiddenTrailerName("X-Checksum"));
}

fn wave2Tunnel(req: *Request, rw: *ResponseWriter) anyerror!void {
    const colon = std.mem.findScalarLast(u8, req.target, ':') orelse return error.TestBadTarget;
    const status = try std.fmt.parseInt(u16, req.target[colon + 1 ..], 10);
    rw.tunnel(status) catch |e| return rw.writeAll(@errorName(e));
}

test "ResponseWriter.tunnel: only a 2xx opens it; anything else is BadStatus and the handler can still answer" {
    for ([_]struct { port: []const u8, bad: bool }{
        .{ .port = "199", .bad = true },
        .{ .port = "200", .bad = false },
        .{ .port = "299", .bad = false },
        .{ .port = "300", .bad = true },
        .{ .port = "404", .bad = true },
    }) |c| {
        var buf: [96]u8 = undefined;
        const wire = try std.mem.print(&buf, "CONNECT h:{s} HTTP/1.1\r\nHost: h:{s}\r\n\r\n", .{ c.port, c.port });
        var rec = try httptest.record(testing.allocator, .{ .handler = wave2Tunnel, .server_name = null }, wire, .{});
        defer rec.deinit();
        const res = try rec.only();
        if (c.bad) {
            // A 2xx answer to CONNECT is read as the tunnel's start, so the
            // handler's text is in the raw bytes, not in a body.
            try testing.expectEqual(@as(u16, 200), res.status);
            try testing.expect(std.mem.find(u8, rec.raw, "BadStatus") != null);
        } else {
            try testing.expectEqual(try std.fmt.parseInt(u16, c.port, 10), res.status);
            try testing.expectEqual(@as(?usize, null), std.mem.find(u8, rec.raw, "BadStatus"));
        }
    }
}

// ── whole-module mutation run, wave 3 (SERVER): timeouts and deadlines, the
//    accept path, trailer limits, head writing, preface sniffing ──────────────

const w3_hpack = @import("hpack.zig");

/// A `Server` on loopback with its serve thread, heap-held so `io` never
/// moves under it. Close every client stream before `stop`.
const W3Live = struct {
    threaded: std.Io.Threaded,
    server: Server,
    thread: std.Thread,

    fn start(opts: Options) !*W3Live {
        const l = try testing.allocator.create(W3Live);
        errdefer testing.allocator.destroy(l);
        l.threaded = std.Io.Threaded.init(testing.allocator, .{});
        errdefer l.threaded.deinit();
        l.server = init(l.threaded.io(), testing.allocator, opts);
        errdefer l.server.deinit();
        l.server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        l.thread = try std.Thread.spawn(.{}, serveWrap, .{&l.server});
        return l;
    }

    fn io(l: *W3Live) std.Io {
        return l.threaded.io();
    }

    fn connect(l: *W3Live) !net.Stream {
        return l.server.boundAddress().connect(l.io(), .{ .mode = .stream }) catch |err|
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    }

    fn stop(l: *W3Live) void {
        l.server.shutdown();
        l.thread.join();
        l.server.deinit();
        l.threaded.deinit();
        testing.allocator.destroy(l);
    }
};

/// Options with every timeout off; a test turns on what it needs.
fn w3NoTimeouts(handler: Handler) Options {
    return .{
        .handler = handler,
        .read_timeout_ms = 0,
        .request_timeout_ms = 0,
        .write_timeout_ms = 0,
        .read_header_timeout_ms = 0,
        .idle_timeout_ms = 0,
        .response_timeout_ms = 0,
    };
}

fn w3Handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const p = req.path;
    var out: [128]u8 = undefined;
    if (std.mem.eql(u8, p, "/deadlines")) {
        const r = if (req.setReadDeadline(60_000)) |_| "ok" else |e| @errorName(e);
        const w = if (req.setWriteDeadline(60_000)) |_| "ok" else |e| @errorName(e);
        return rw.writeAll(try std.mem.print(&out, "r={s} w={s}", .{ r, w }));
    }
    if (std.mem.eql(u8, p, "/limit-twice")) {
        // A BodyLimit that tripped stays tripped: a handler that reads again
        // must not be told the body ended cleanly.
        var limit: BodyLimit = undefined;
        const r = limit.init(req, rw, 4);
        var buf: [64]u8 = undefined;
        var w: Writer = .fixed(&buf);
        const first = if (r.streamRemaining(&w)) |_| "ok" else |e| @errorName(e);
        const again = if (r.streamRemaining(&w)) |_| "ok" else |e| @errorName(e);
        return rw.writeAll(try std.mem.print(&out, "{s} {s}", .{ first, again }));
    }
    return testHandler(req, rw);
}

test "wave3: registerOnShutdown refuses a hook past max_shutdown_hooks" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var server = init(threaded.io(), testing.allocator, .{ .handler = testHandler });
    defer server.deinit();
    const Hook = struct {
        fn f(_: ?*anyopaque) void {}
    };
    for (0..max_shutdown_hooks) |_| try server.registerOnShutdown(null, Hook.f);
    try testing.expectError(error.TooManyHooks, server.registerOnShutdown(null, Hook.f));
}

test "wave3: shutdownGraceful(0) waits for an active request instead of timing out at once" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var io = threaded.io();
    var server = init(io, testing.allocator, .{ .handler = deadlineHandler, .context = @ptrCast(&io) });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var wbuf: [256]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /slow HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try sw.interface.flush();
    var waited: u32 = 0;
    while (server.activeConnections() == 0) : (waited += 5) {
        if (waited > 5000) return error.NeverAccepted;
        try sleepMs(io, 5);
    }
    // 0 = no deadline: it returns once the slow request (300 ms) is done.
    try server.shutdownGraceful(0);
    var rbuf: [512]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var got: Writer.Allocating = .init(testing.allocator);
    defer got.deinit();
    _ = sr.interface.streamRemaining(&got.writer) catch {};
    try testing.expect(std.mem.endsWith(u8, got.written(), "done"));
}

test "shutdownGraceful serves the first request of a connection younger than 5 s, and closes an older silent one" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const loopback = [_]netaddr.Prefix{netaddr.parsePrefix("127.0.0.0/8").?};
    // `old_in_preamble`: silent before its PROXY header, so the request loop has not started.
    for ([_]enum { young, old, old_in_preamble }{ .young, .old, .old_in_preamble }) |case| {
        const old = case != .young;
        var server = init(io, testing.allocator, .{
            .handler = testHandler,
            .read_timeout_ms = 0,
            .request_timeout_ms = 0,
            .proxy_protocol = if (case == .old_in_preamble) .{ .trusted = &loopback } else null,
        });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.close();

        const stream = try server.boundAddress().connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var fresh = false;
        var tries: u32 = 0;
        while (!fresh) : (tries += 1) {
            if (tries > 1000) return error.NeverAccepted;
            try sleepMs(io, 5);
            server.registry.mutex.lockUncancelable(io);
            defer server.registry.mutex.unlock(io);
            const n = server.registry.list.first orelse continue;
            const c: *ConnControl = @fieldParentPtr("node", n);
            fresh = c.state.load(.seq_cst) == .fresh;
            if (old) c.accepted_ns -|= fresh_grace_ns;
        }
        var rbuf: [1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var got: Writer.Allocating = .init(testing.allocator);
        defer got.deinit();
        if (old) {
            try server.shutdownGraceful(5000);
            _ = sr.interface.streamRemaining(&got.writer) catch {};
            try testing.expectEqualStrings("", got.written());
            continue;
        }
        // The shutdown runs while the request is still on its way.
        try testing.expectError(error.DeadlineExceeded, server.shutdownGraceful(50));
        var wbuf: [256]u8 = undefined;
        var sw = stream.writer(io, &wbuf);
        try sw.interface.writeAll("GET /hello HTTP/1.1\r\nHost: t\r\n\r\n");
        try sw.interface.flush();
        _ = sr.interface.streamRemaining(&got.writer) catch {};
        try testing.expect(std.mem.startsWith(u8, got.written(), "HTTP/1.1 200 "));
        try testing.expect(std.mem.indexOf(u8, got.written(), "Connection: close\r\n") != null);
        try server.shutdownGraceful(5000);
    }
}

test "wave3: pinToCpu pins the calling thread to exactly the chosen CPU" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    const T = struct {
        fn run(before: *linux.cpu_set_t, after: *linux.cpu_set_t) void {
            _ = linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), before);
            pinToCpu(1);
            _ = linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), after);
        }
    };
    var before = std.mem.zeroes(linux.cpu_set_t);
    var after = std.mem.zeroes(linux.cpu_set_t);
    const th = try std.Thread.spawn(.{}, T.run, .{ &before, &after });
    th.join();
    // A runner confined to one CPU proves nothing.
    if (linux.CPU_COUNT(before) < 2) return error.SkipZigTest;
    const want = nthAllowedCpu(before, 1).?;
    try testing.expectEqualSlices(usize, &want, &after);
}

test "nthAllowedCpu counts only the allowed CPUs, wraps, and refuses an empty set" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var allowed = std.mem.zeroes(std.os.linux.cpu_set_t);
    try testing.expect(nthAllowedCpu(allowed, 0) == null);
    allowed[0] = 0b0100_0100; // CPUs 2 and 6: a cpuset without CPU 0
    allowed[1] = 0b1000; // and the fourth CPU of the next word
    const want = [_]struct { word: usize, bits: usize }{
        .{ .word = 0, .bits = 0b0000_0100 },
        .{ .word = 0, .bits = 0b0100_0000 },
        .{ .word = 1, .bits = 0b1000 },
        .{ .word = 0, .bits = 0b0000_0100 }, // wraps
    };
    for (want, 0..) |w, n| {
        var set = std.mem.zeroes(std.os.linux.cpu_set_t);
        set[w.word] = w.bits;
        try testing.expectEqualSlices(usize, &set, &nthAllowedCpu(allowed, n).?);
    }
}

test "wave3: reaperTickMs is a tenth of the shortest timeout; the h2c lifetime counts only with h2c on" {
    var o = w3NoTimeouts(testHandler);
    o.max_h2c_connection_ms = 0;
    o.read_timeout_ms = 50;
    o.write_timeout_ms = 400;
    try testing.expectEqual(@as(u32, 5), reaperTickMs(&o));

    o = w3NoTimeouts(testHandler);
    o.enable_h2c = true;
    o.max_h2c_connection_ms = 200;
    try testing.expectEqual(@as(u32, 20), reaperTickMs(&o));

    o.enable_h2c = false; // no HTTP/2 without it or TLS, so no cap either
    try testing.expectEqual(@as(u32, 100), reaperTickMs(&o));
    try testing.expect(!wantsReaper(&o));
    o.enable_h2c = true;
    try testing.expect(wantsReaper(&o));
    o.enable_h2c = false;

    // Over TLS a connection can be HTTP/2 as well: the cap alone asks for the
    // clock, and not a cap of 0.
    if (comptime tls_enabled) {
        o.tls = .{ .config = undefined };
        try testing.expectEqual(@as(u32, 20), reaperTickMs(&o));
        try testing.expect(wantsReaper(&o));
        o.max_h2c_connection_ms = 0;
        try testing.expectEqual(@as(u32, 100), reaperTickMs(&o));
        try testing.expect(!wantsReaper(&o));
        o.tls = null;
    }

    o = w3NoTimeouts(testHandler);
    o.enable_h2c = true;
    o.max_h2c_connection_ms = 0; // 0 = no cap, not a 0 ms one
    o.read_timeout_ms = 600;
    try testing.expectEqual(@as(u32, 60), reaperTickMs(&o));
}

test "wave3: detectH2Preface matches across partial reads, peeks without consuming, never past a short buffer" {
    var buf24: [24]u8 = undefined;
    var full = std.testing.Reader.init(&buf24, &.{.{ .buffer = h2.preface }});
    try testing.expect(try detectH2Preface(&full.interface));
    try testing.expectEqual(@as(usize, 0), full.interface.seek);

    var split = std.testing.Reader.init(&buf24, &.{
        .{ .buffer = h2.preface[0..5] },
        .{ .buffer = h2.preface[5..17] },
        .{ .buffer = h2.preface[17..] },
    });
    try testing.expect(try detectH2Preface(&split.interface));

    // A buffer too small to hold the preface cannot peek it: h1, never an assert.
    var buf16: [16]u8 = undefined;
    var short = std.testing.Reader.init(&buf16, &.{.{ .buffer = h2.preface }});
    try testing.expect(!try detectH2Preface(&short.interface));

    var h1_like = std.testing.Reader.init(&buf24, &.{ .{ .buffer = "PRI * HTTP/1.1\r\n" }, .{ .buffer = "\r\n" } });
    try testing.expect(!try detectH2Preface(&h1_like.interface));

    var cut = std.testing.Reader.init(&buf24, &.{.{ .buffer = h2.preface[0..20] }});
    try testing.expect(!try detectH2Preface(&cut.interface));
}

/// `serveStream` with buffers the test sizes: a `chunk_len`-byte chunk
/// buffer, a gzip scratch or not.
fn w3ServeBufs(opts: StreamOptions, in: *Reader, chunk_len: usize, with_gzip: bool, out_buf: []u8) ![]const u8 {
    var out: Writer = .fixed(out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    const gz: ?*GzipScratch = if (with_gzip) try testing.allocator.create(GzipScratch) else null;
    defer if (gz) |p| testing.allocator.destroy(p);
    serveStream(opts, in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = chunk_buf[0..chunk_len],
        .gzip = gz,
    });
    return out.buffered();
}

test "wave3: serveStream refuses a chunk buffer under 9 bytes only when gzip can run, as a server failure" {
    const wire = "GET /hello HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n";
    const Case = struct { compression: bool, gzip: bool, chunk: usize, refused: bool };
    for ([_]Case{
        .{ .compression = true, .gzip = true, .chunk = 8, .refused = true },
        .{ .compression = true, .gzip = true, .chunk = 9, .refused = false },
        .{ .compression = false, .gzip = true, .chunk = 8, .refused = false },
        .{ .compression = true, .gzip = false, .chunk = 8, .refused = false },
    }) |c| {
        var log: ErrorLogForTest = .{};
        var in: Reader = .fixed(wire);
        var out_buf: [1024]u8 = undefined;
        const got = try w3ServeBufs(.{
            .handler = testHandler,
            .compression = if (c.compression) .{} else null,
            .on_error = ErrorLogForTest.record,
            .on_error_ctx = &log,
        }, &in, c.chunk, c.gzip, &out_buf);
        if (c.refused) {
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 "));
            try testing.expectEqual(@as(usize, 1), log.n);
            try testing.expectEqual(ErrorKind.server_failed, log.events[0].kind);
        } else {
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
            try testing.expect(std.mem.endsWith(u8, got, "hello"));
        }
    }
}

test "wave3: setReadDeadline/setWriteDeadline are Unsupported on a server with no timeouts, and work with one" {
    for ([_]struct { read_ms: u32, want: []const u8 }{
        .{ .read_ms = 0, .want = "r=Unsupported w=Unsupported" },
        .{ .read_ms = 20_000, .want = "r=ok w=ok" },
    }) |c| {
        var o = w3NoTimeouts(w3Handler);
        o.read_timeout_ms = c.read_ms;
        const l = try W3Live.start(o);
        defer l.stop();
        var buf: [1024]u8 = undefined;
        const r = try timedExchange(l.io(), &l.server, "GET /deadlines HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
        try testing.expect(std.mem.endsWith(u8, r.got, c.want));
    }
}

/// Send `parts` on one connection `gap_ms` apart; return what came back
/// before the server closed.
fn w3Trickle(l: *W3Live, parts: []const []const u8, gap_ms: u32, buf: []u8) ![]const u8 {
    const io = l.io();
    const stream = try l.connect();
    defer stream.close(io);
    var wbuf: [256]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    for (parts, 0..) |p, i| {
        if (i != 0) try sleepMs(io, gap_ms);
        sw.interface.writeAll(p) catch break;
        sw.interface.flush() catch break;
    }
    var rbuf: [512]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var w: Writer = .fixed(buf);
    _ = sr.interface.streamRemaining(&w) catch {};
    return w.buffered();
}

test "wave3: request_timeout_ms = 0 arms no request deadline: a head split across reads is served" {
    var o = w3NoTimeouts(testHandler);
    o.read_timeout_ms = 20_000; // a reaper and a watch, but no request deadline
    const l = try W3Live.start(o);
    defer l.stop();
    var buf: [1024]u8 = undefined;
    const got = try w3Trickle(l, &.{ "GET /hello HTTP/1.1\r\n", "Host: t\r\nConnection: close\r\n\r\n" }, 100, &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
    try testing.expect(std.mem.endsWith(u8, got, "hello"));
}

test "wave3: the idle deadline replaces the stall timeout between requests" {
    var o = w3NoTimeouts(testHandler);
    o.read_timeout_ms = 150;
    o.idle_timeout_ms = 20_000;
    const l = try W3Live.start(o);
    defer l.stop();
    var buf: [2048]u8 = undefined;
    // The second request comes 450 ms after the first answer: three stall
    // windows, well inside the idle deadline.
    const got = try w3Trickle(l, &.{
        "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    }, 450, &buf);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 200 "));
}

test "wave3: the first request's head deadline runs from the connection's start, not from its first byte" {
    var o = w3NoTimeouts(testHandler);
    o.read_timeout_ms = 20_000;
    o.request_timeout_ms = 20_000;
    o.read_header_timeout_ms = 400;
    const l = try W3Live.start(o);
    defer l.stop();
    const io = l.io();
    const stream = try l.connect();
    defer stream.close(io);
    var wbuf: [256]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    try sleepMs(io, 250);
    try sw.interface.writeAll("GET /hello HTTP/1.1\r\n");
    try sw.interface.flush();
    try sleepMs(io, 250); // 500 ms since connect: past the head deadline
    sw.interface.writeAll("Host: t\r\nConnection: close\r\n\r\n") catch {};
    sw.interface.flush() catch {};
    var rbuf: [512]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var buf: [512]u8 = undefined;
    var w: Writer = .fixed(&buf);
    _ = sr.interface.streamRemaining(&w) catch {};
    try testing.expectEqual(@as(?usize, null), std.mem.find(u8, w.buffered(), "200"));
}

test "wave3: response_timeout_ms bounds a write blocked under a longer write_timeout_ms" {
    var o = w3NoTimeouts(bigHandler);
    o.write_timeout_ms = 4_000;
    o.response_timeout_ms = 200;
    var log: ErrorLogForTest = .{};
    o.on_error = ErrorLogForTest.record;
    o.on_error_ctx = &log;
    var seen: ConnSeen = .{};
    o.on_conn_state = ConnSeen.record;
    o.on_conn_state_ctx = &seen;
    const l = try W3Live.start(o);
    defer l.stop();
    const io = l.io();
    const stream = try l.connect();
    defer stream.close(io);
    const small = std.mem.toBytes(@as(c_int, 2048));
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &small) catch {};
    var wbuf: [256]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
    try sw.interface.flush();
    const started = nowNs(io);
    try seen.wait(io);
    try waitNoConns(io, &l.server);
    // Not the 4 s write stall: the response deadline cut the blocked write.
    try testing.expect((nowNs(io) - started) / std.time.ns_per_ms < 2_000);
    try expectOneTimeout(&log, error.ResponseTimeout);
}

test "wave3: a gzip request body is decoded on the socket path when request decoding is on" {
    const plain = strRepeat("gzipped-body!", 4);
    const compressed = try gzipAlloc(plain);
    defer testing.allocator.free(compressed);
    const wire = try gzipRequest("gzip", compressed);
    defer testing.allocator.free(wire);
    var o = w3NoTimeouts(testHandler);
    o.max_decompressed_request_bytes = 1 << 20;
    const l = try W3Live.start(o);
    defer l.stop();
    var buf: [1024]u8 = undefined;
    const r = try timedExchange(l.io(), &l.server, wire, &buf);
    try testing.expect(std.mem.startsWith(u8, r.got, "HTTP/1.1 200 "));
    try testing.expect(std.mem.endsWith(u8, r.got, plain));
}

/// One h2c GET over a socket, read with the module's own client-role
/// codec; `delay_ms` of silence after the preface first. Null: the
/// connection ended before the response head came.
fn w3H2cHello(opts_in: Options, delay_ms: u32) !?struct { status: []const u8, date: bool } {
    var opts = opts_in;
    opts.enable_h2c = true;
    const l = try W3Live.start(opts);
    defer l.stop();
    const io = l.io();
    const gpa = testing.allocator;
    const stream = try l.connect();
    defer stream.close(io);
    var conn: h2.Connection = .init(gpa, .client, .{});
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var wbuf: [512]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    try conn.sendPreface(&wire);
    try sw.interface.writeAll(wire.items);
    try sw.interface.flush();
    if (delay_ms != 0) try sleepMs(io, delay_ms);
    wire.clearRetainingCapacity();
    const fields = [_]w3_hpack.Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/hello" },
        .{ .name = ":authority", .value = "t" },
    };
    const sid = try conn.startStream(&wire, &fields, true);
    sw.interface.writeAll(wire.items) catch return null;
    sw.interface.flush() catch return null;

    var rbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var events: std.ArrayList(h2.Event) = .empty;
    defer {
        for (events.items) |*e| e.deinit(gpa);
        events.deinit(gpa);
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    while (true) {
        const chunk = sr.interface.peekGreedy(1) catch return null;
        try conn.recv(chunk, &out, &events);
        sr.interface.toss(chunk.len);
        for (events.items) |e| switch (e) {
            .headers => |hd| if (hd.stream_id == sid) {
                var date = false;
                var status: []const u8 = "";
                for (hd.headers.fields) |f| {
                    if (std.mem.eql(u8, f.name, "date")) date = true;
                    if (std.mem.eql(u8, f.name, ":status")) status = if (std.mem.eql(u8, f.value, "200")) "200" else "other";
                }
                return .{ .status = status, .date = date };
            },
            else => {},
        };
    }
}

test "wave3: an h2c response over a socket carries Date (emit_date)" {
    const r = (try w3H2cHello(w3NoTimeouts(testHandler), 0)) orelse return error.NoResponse;
    try testing.expectEqualStrings("200", r.status);
    try testing.expect(r.date);
}

test "wave3: max_h2c_connection_ms = 0 means no lifetime cap, not an expired one" {
    var o = w3NoTimeouts(testHandler);
    o.read_timeout_ms = 20_000; // a reaper and a watch
    o.max_h2c_connection_ms = 0;
    const r = (try w3H2cHello(o, 200)) orelse return error.ConnectionCut;
    try testing.expectEqualStrings("200", r.status);
}

test "wave3: a BodyLimit that tripped keeps refusing; a second read is not a clean end" {
    var rec = try httptest.record(testing.allocator, .{ .handler = w3Handler, .server_name = null }, "POST /limit-twice HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n12345\r\n0\r\n\r\n", .{});
    defer rec.deinit();
    const res = try rec.only();
    try testing.expectEqualStrings("ReadFailed ReadFailed", res.body);
}

test "wave3: declareTrailer/setTrailer: a bad name, replace-by-name, no declaration after the head" {
    var out_buf: [2048]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try testing.expectError(error.InvalidHeader, rw.declareTrailer("a b"));
    try rw.declareTrailer("X-A");
    try rw.setTrailer("X-A", "1");
    try rw.setTrailer("X-A", "2");
    try testing.expectEqual(@as(usize, 1), rw.trailers_len);
    try rw.writeAll("body");
    try rw.flush();
    // Even an already-declared name: the head (and its Trailer advert) is gone.
    try testing.expectError(error.HeadersSent, rw.declareTrailer("X-A"));
    try rw.end();
    const wire = out.buffered();
    try testing.expect(std.mem.find(u8, wire, "\r\nX-A: 2\r\n") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.find(u8, wire, "X-A: 1"));
}

test "wave3: the Trailer advert takes names up to exactly its 256-byte store" {
    var out_buf: [2048]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    const a: [127]u8 = @splat('A');
    const b: [127]u8 = @splat('B');
    try rw.declareTrailer(&a);
    try rw.declareTrailer(&b); // 127 + ", " + 127 = 256: fits exactly
    try testing.expectEqual(@as(usize, trailer_decl_bytes), rw.trailer_decl_len);
    try testing.expectError(error.TooManyTrailers, rw.declareTrailer("C"));
}

test "wave3: setTrailer is TrailersUnsupported once the status became one without a body" {
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    try rw.declareTrailer("X-A");
    rw.setStatus(204); // a 204 has no body, so no trailer section
    try testing.expectError(error.TrailersUnsupported, rw.setTrailer("X-A", "v"));
}

test "wave3: a full trailer table still replaces a set trailer by name" {
    var out_buf: [2048]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    const names = [max_response_trailers][]const u8{ "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7" };
    for (names) |n| try rw.declareTrailer(n);
    for (names) |n| try rw.setTrailer(n, "a");
    try rw.setTrailer("T3", "b");
    try testing.expectEqual(@as(usize, max_response_trailers), rw.trailers_len);
    try rw.writeAll("x");
    try rw.end();
    try testing.expect(std.mem.find(u8, out.buffered(), "\r\nT3: b\r\n") != null);
}

test "wave3: upgrade refuses a HEAD request; tunnel refuses a writer with no connection reader" {
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .head_request = true, .upgradable = true });
    try testing.expectError(error.Unsupported, rw.upgrade("websocket"));
    try testing.expectEqual(@as(usize, 0), out.buffered().len);

    var rw2: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .tunnelable = true });
    try testing.expectError(error.Unsupported, rw2.tunnel(200));
    try testing.expectEqual(@as(usize, 0), out.buffered().len);
}

test "wave3: writeHead: a handler's Date/Server replace the automatic ones; a 204 gets no Content-Length or body" {
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .date = "Thu, 01 Jan 1970 00:00:00 GMT", .server_name = "auto" });
    try rw.setHeader("Date", "mine");
    try rw.setHeader("Server", "mine");
    try rw.writeAll("x");
    try rw.end();
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out.buffered(), "Date: "));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out.buffered(), "Server: "));

    var out2: Writer = .fixed(&out_buf);
    var rw2: ResponseWriter = .init(&out2, &body_buf, &chunk_buf, .{});
    rw2.setStatus(204);
    try rw2.writeAll("x");
    try rw2.end();
    try testing.expectEqual(@as(?usize, null), std.ascii.findIgnoreCase(out2.buffered(), "content-length"));
    try testing.expect(std.mem.endsWith(u8, out2.buffered(), "\r\n\r\n"));
}

test "wave3: a HEAD response whose body outgrows the buffer puts no body bytes on the wire" {
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .head_request = true });
    const body: [200]u8 = @splat('b');
    try rw.writeAll(&body);
    try rw.end();
    try testing.expectEqual(@as(?usize, null), std.mem.find(u8, out.buffered(), "bbbb"));
    try testing.expect(std.mem.endsWith(u8, out.buffered(), "\r\n\r\n"));
}

test "wave3: identity and gzip bodies are held to the declared Content-Length; min_size is inclusive" {
    const gz = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(gz);
    var out_buf: [4096]u8 = undefined;
    var body_buf: [16]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    const text: [64]u8 = @splat('t');

    // Identity: 24 of a declared 32 is short; 24 of 24 is exact.
    for ([_]struct { cl: []const u8, ok: bool }{ .{ .cl = "32", .ok = false }, .{ .cl = "24", .ok = true } }) |c| {
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        try rw.setHeader("Content-Length", c.cl);
        try rw.writeAll(text[0..24]);
        if (c.ok) try rw.end() else try testing.expectError(error.WriteFailed, rw.end());
    }

    const gzip_opts: ResponseWriter.InitOptions = .{ .compression = .{ .min_size = 16 }, .gzip_scratch = gz, .accept_gzip = true };
    // Exactly min_size: compressed.
    {
        var out: Writer = .fixed(&out_buf);
        var wide_body: [64]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &wide_body, &chunk_buf, gzip_opts);
        try rw.setHeader("Content-Type", "text/plain");
        try rw.writeAll(text[0..16]);
        try rw.end();
        try testing.expect(std.mem.find(u8, out.buffered(), "Content-Encoding: gzip\r\n") != null);
    }
    // Buffered and eligible, but shorter than the declared length.
    {
        var out: Writer = .fixed(&out_buf);
        var wide_body: [64]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &wide_body, &chunk_buf, gzip_opts);
        try rw.setHeader("Content-Type", "text/plain");
        try rw.setHeader("Content-Length", "48");
        try rw.writeAll(text[0..40]);
        try testing.expectError(error.WriteFailed, rw.end());
    }
    // Streaming gzip: more than the declared length.
    {
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, gzip_opts);
        try rw.setHeader("Content-Type", "text/plain");
        try rw.setHeader("Content-Length", "40");
        const r: Writer.Error!void = blk: {
            rw.interface.writeAll(&text) catch |e| break :blk e;
            break :blk rw.end();
        };
        try testing.expectError(error.WriteFailed, r);
    }
}

/// Records what a `FieldSink` is handed, one "name=value" line per field.
const W3Sink = struct {
    buf: [8192]u8 = undefined,
    len: usize = 0,

    fn put(ctx: *anyopaque, name: []const u8, value: []const u8) Writer.Error!void {
        const s: *W3Sink = @ptrCast(@alignCast(ctx));
        const line = std.mem.print(s.buf[s.len..], "{s}={s}\n", .{ name, value }) catch return error.WriteFailed;
        s.len += line.len;
    }
    fn headDone(_: *anyopaque, _: u16, _: bool, _: ?u64) Writer.Error!void {}
    fn fieldSink(s: *W3Sink) ResponseWriter.FieldSink {
        return .{ .ctx = s, .put = put, .head_done = headDone };
    }
    fn got(s: *const W3Sink) []const u8 {
        return s.buf[0..s.len];
    }
};

/// Fill `rw.header_buf` so exactly `room` bytes stay free, with one
/// copied `X-F` header.
fn w3FillHeaderBuf(rw: *ResponseWriter, room: usize) !void {
    const fill: [header_copy_bytes]u8 = @splat('f');
    const free_now = rw.header_buf.len - rw.header_buf_len;
    try rw.setHeader("X-F", fill[0 .. free_now - 3 - room]);
    try testing.expectEqual(room, rw.header_buf.len - rw.header_buf_len);
}

test "wave3: h2 field sink: Date/Server once, Vary once and only with compression" {
    var out_buf: [512]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    const date = "Thu, 01 Jan 1970 00:00:00 GMT";
    // Automatic Date, a handler Server, compression on, no Vary of the handler.
    {
        var sink: W3Sink = .{};
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .date = date, .server_name = "auto", .compression = .{}, .field_sink = sink.fieldSink() });
        try rw.setHeader("Server", "mine");
        try rw.writeAll("x");
        try rw.end();
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, sink.got(), "date="));
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, sink.got(), "server="));
        try testing.expect(std.mem.find(u8, sink.got(), "server=mine\n") != null);
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, sink.got(), "vary="));
    }
    // A handler Date and a Vary that covers Accept-Encoding.
    {
        var sink: W3Sink = .{};
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .date = date, .compression = .{}, .field_sink = sink.fieldSink() });
        try rw.setHeader("Date", "mine");
        try rw.setHeader("Vary", "Accept-Encoding");
        try rw.writeAll("x");
        try rw.end();
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, sink.got(), "date="));
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, sink.got(), "vary="));
    }
    // No compression: no Vary.
    {
        var sink: W3Sink = .{};
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .field_sink = sink.fieldSink() });
        try rw.writeAll("x");
        try rw.end();
        try testing.expectEqual(@as(usize, 0), std.mem.count(u8, sink.got(), "vary="));
    }
}

test "wave3: h2 field sink: the encoded response's weak ETag needs exactly value + 2 bytes of header store" {
    var out_buf: [1024]u8 = undefined;
    var body_buf: [256]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    const etag = "\"abc\"";
    for ([_]struct { room: usize, ok: bool }{
        .{ .room = 1024, .ok = true },
        .{ .room = etag.len + 2, .ok = true },
        .{ .room = etag.len + 1, .ok = false },
    }) |c| {
        var sink: W3Sink = .{};
        var t: TestEncoder = .{};
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
            .compression = .{ .min_size = 4 },
            .encoder = t.encoder(),
            .field_sink = sink.fieldSink(),
        });
        try rw.setHeader("ETag", etag);
        try rw.setHeader("Content-Type", "text/plain");
        try w3FillHeaderBuf(&rw, c.room);
        try rw.writeAll("hello, encoder");
        if (c.ok) {
            try rw.end();
            try testing.expect(std.mem.find(u8, sink.got(), "etag=W/\"abc\"\n") != null);
        } else {
            try testing.expectError(error.WriteFailed, rw.end());
        }
    }
}

test "wave3: h2 field sink: names are lowered in place or into the store's free bytes, never past them" {
    var out_buf: [512]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    // A full store: copied uppercase names (the first at the store's start,
    // the last ending at its end) lower in place; a lowercase literal needs nothing.
    {
        var sink: W3Sink = .{};
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .field_sink = sink.fieldSink() });
        const fill: [header_copy_bytes]u8 = @splat('f');
        try rw.setHeader("X-Fill", fill[0 .. header_copy_bytes - "X-Fill".len - "X-End".len]);
        try rw.setHeader("X-End", "");
        try testing.expectEqual(rw.header_buf.len, rw.header_buf_len);
        try rw.setHeaderStatic("x-s", "v");
        try rw.writeAll("x");
        try rw.end();
        try testing.expect(std.mem.find(u8, sink.got(), "x-fill=fff") != null);
        try testing.expect(std.mem.find(u8, sink.got(), "x-end=\n") != null);
        try testing.expect(std.mem.find(u8, sink.got(), "x-s=v\n") != null);
    }
    // An uppercase literal is lowered into a copy: exactly its length fits, one less does not.
    for ([_]struct { room: usize, ok: bool }{ .{ .room = 4, .ok = true }, .{ .room = 3, .ok = false } }) |c| {
        var sink: W3Sink = .{};
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .field_sink = sink.fieldSink() });
        try rw.setHeaderStatic("X-Up", "v");
        try w3FillHeaderBuf(&rw, c.room);
        try rw.writeAll("x");
        if (c.ok) {
            try rw.end();
            try testing.expect(std.mem.find(u8, sink.got(), "x-up=v\n") != null);
        } else {
            try testing.expectError(error.WriteFailed, rw.end());
        }
    }
}

test "delHeader(\"Trailer\") withdraws the trailer values already set too (2026-11-07, wave-3 F1)" {
    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw = ResponseWriter.init(&out, &body_buf, &chunk_buf, .{});
    try rw.declareTrailer("X-Secret");
    try rw.setTrailer("X-Secret", "v");
    try rw.delHeader("Trailer");
    // Room for a full table of new declarations and values afterwards.
    for (0..max_response_trailers) |i| {
        var name_buf: [8]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "X-T{d}", .{i});
        try rw.declareTrailer(name);
        try rw.setTrailer(name, "w");
    }
    try rw.delHeader("Trailer");
    try rw.writer().writeAll("body");
    try rw.flush();
    try rw.end();
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "X-Secret") == null);
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "X-T0") == null);
    try testing.expect(std.mem.endsWith(u8, out.buffered(), "0\r\n\r\n"));
}

// 9526 (the `TooManyTrailers` guard in `setTrailer`): a full table of values
// can only meet a new name through a stale table, and `delHeader("Trailer")`
// no longer leaves one. Every set value has a declared name and a name is
// declared once (`declaredTrailer`, case-insensitive), so values <= names <= 8
// and a value for a name not in the table is never the ninth. The test pins
// the pieces of that argument: the ninth name is refused where it is declared,
// a name that was not declared is refused before the table is looked at, and
// the withdrawal empties names and values together.
test "wave4: trailers: a ninth name is refused at the declaration; delHeader(Trailer) empties names and values (9526)" {
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    const names = [_][]const u8{ "X-A", "X-B", "X-C", "X-D", "X-E", "X-F", "X-G", "X-H" };
    for (names) |n| {
        try rw.declareTrailer(n);
        try rw.setTrailer(n, "1");
    }
    try testing.expectError(error.TooManyTrailers, rw.declareTrailer("X-I"));
    try testing.expectError(error.TrailerNotDeclared, rw.setTrailer("X-I", "1"));
    try rw.setTrailer("x-a", "2"); // the same name again replaces
    try rw.delHeader("Trailer");
    for (names) |n| {
        try rw.declareTrailer(n);
        try rw.setTrailer(n, "3");
    }
    try testing.expectError(error.TooManyTrailers, rw.declareTrailer("X-I"));
    try testing.expectError(error.TrailerNotDeclared, rw.setTrailer("X-I", "3"));
}

// ── mutation run 2026-11-12 (server half): tests for survivors ──────────────

fn maServe(handler: Handler, wire: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(wire);
    var out: Writer = .fixed(out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    var trailer_buf: [256]u8 = undefined;
    serveStream(.{
        .handler = handler,
        .server_name = "test",
        .now = .{ .epochSeconds = fixedEpoch },
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
        .trailers = &trailer_buf,
    });
    return out.buffered();
}

fn interimHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/hint")) try rw.sendInterim(103, &.{.{ .name = "Link", .value = " </a.css> " }});
    if (std.mem.eql(u8, req.path, "/invite")) try rw.sendInterim(100, &.{});
    if (std.mem.eql(u8, req.path, "/unread")) return rw.sendInterim(100, &.{});
    try rw.setHeader("Content-Length", "2");
    var buf: [2]u8 = "ok".*;
    if (req.method == .post) try req.reader().readSliceAll(&buf);
    try rw.writeAll(&buf);
}

const interim_final = "HTTP/1.1 200 OK\r\nDate: " ++ test_date ++ "\r\nServer: test\r\nContent-Length: 2\r\n";

test "sendInterim: the head on the wire, and none for HTTP/1.0" {
    var out_buf: [4096]u8 = undefined;
    try testing.expectEqualStrings(
        "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n" ++ interim_final ++ "\r\nok",
        maServe(interimHandler, "GET /hint HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf),
    );
    for ([_][]const u8{ "/hint", "/invite" }) |path| {
        var wire: [64]u8 = undefined;
        const got = maServe(interimHandler, try std.mem.print(&wire, "GET {s} HTTP/1.0\r\n\r\n", .{path}), &out_buf);
        try testing.expectEqual(1, maCount(got, "HTTP/1."));
        try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nok"));
    }
}

test "sendInterim: the 100 a client waits for goes out once, and the connection stays" {
    const next = "GET / HTTP/1.1\r\nHost: t\r\n\r\n";
    const go_on = "HTTP/1.1 100 Continue\r\n\r\n";
    const both = interim_final ++ "\r\nhi" ++ interim_final ++ "\r\nok";
    for ([_][2][]const u8{
        .{ "/invite", go_on ++ both },
        // Hints do not invite: the first read does.
        .{ "/hint", "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n" ++ go_on ++ both },
        // Invited and not read: drained, so the next request is read where it begins.
        .{ "/unread", go_on ++ "HTTP/1.1 200 OK\r\nDate: " ++ test_date ++ "\r\nServer: test\r\nContent-Length: 0\r\n\r\n" ++ interim_final ++ "\r\nok" },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        var wire: [256]u8 = undefined;
        var out_buf: [4096]u8 = undefined;
        const sent = try std.mem.print(&wire, "POST {s} HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi" ++ next, .{c[0]});
        try testing.expectEqualStrings(c[1], maServe(interimHandler, sent, &out_buf));
    }
}

test "sendInterim: a client that is gone fails the response" {
    const T = struct {
        fn handler(_: *Request, rw: *ResponseWriter) anyerror!void {
            // The rest of the buffer has no room for the head.
            try testing.expectError(error.WriteFailed, rw.sendInterim(103, &.{.{ .name = "Link", .value = "</a.css>" }}));
            try testing.expect(rw.failed);
        }
    };
    var out_buf: [16]u8 = undefined;
    const got = maServe(T.handler, "GET / HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expect(got.len <= out_buf.len and maCount(got, "200") == 0);
}

fn maCount(hay: []const u8, needle: []const u8) usize {
    return std.mem.count(u8, hay, needle);
}

fn maFirstLine(got: []const u8) []const u8 {
    return got[0 .. std.mem.indexOf(u8, got, "\r\n") orelse got.len];
}

fn maEchoPath(req: *Request, rw: *ResponseWriter) anyerror!void {
    try rw.writer().print("path={s}", .{req.path});
}

fn maCloseHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    _ = req;
    rw.close_connection = true;
    try rw.writeAll("bye");
}

fn maFailAfterHead(req: *Request, rw: *ResponseWriter) anyerror!void {
    _ = req;
    // More than the 64-byte response buffer: the head goes out chunked.
    var big: [120]u8 = undefined;
    @memset(&big, 'x');
    try rw.writeAll(&big);
    return error.Boom;
}

fn maUpgradeProbe(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (req.method == .connect) {
        rw.tunnel(200) catch |e| return rw.setHeader("X-R", @errorName(e));
        return;
    }
    rw.upgrade("foo") catch |e| return rw.setHeader("X-R", @errorName(e));
}

test "mutation-a: an absolute-form target whose authority is not a host is a 400" {
    var out_buf: [1024]u8 = undefined;
    for ([_][]const u8{ "http:///x", "http://a<b/x", "ftp://h/x" }) |target| {
        var wire_buf: [128]u8 = undefined;
        const wire = try std.fmt.bufPrint(&wire_buf, "GET {s} HTTP/1.0\r\n\r\n", .{target});
        const got = maServe(maEchoPath, wire, &out_buf);
        try testing.expectEqualStrings("HTTP/1.1 400 Bad Request", maFirstLine(got));
    }
    // Each answer is checked before the next serve reuses `out_buf`.
    const ok = maServe(maEchoPath, "GET http://x/x HTTP/1.1\r\nHost: x\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 200 OK", maFirstLine(ok));
    try testing.expect(std.mem.endsWith(u8, ok, "path=/x"));
    // A Host that disagrees with the authority is refused (RFC 9112 section 3.3).
    const clash = maServe(maEchoPath, "GET http://h/x HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqualStrings("HTTP/1.1 400 Bad Request", maFirstLine(clash));
}

test "mutation-a: the asterisk-form target reaches the handler untouched" {
    var out_buf: [1024]u8 = undefined;
    const got = maServe(maEchoPath, "OPTIONS * HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
    try testing.expect(std.mem.endsWith(u8, got, "path=*"));
}

test "mutation-a: a handler that closes the connection ends the exchange" {
    var out_buf: [2048]u8 = undefined;
    const got = maServe(maCloseHandler, "GET /a HTTP/1.1\r\nHost: t\r\n\r\nGET /b HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(usize, 1), maCount(got, "HTTP/1.1 200 "));
    try testing.expect(std.mem.indexOf(u8, got, "Connection: close\r\n") != null);
}

test "mutation-a: a handler failing after the head went out gets no 500 and no further request" {
    var out_buf: [4096]u8 = undefined;
    const got = maServe(maFailAfterHead, "GET /a HTTP/1.1\r\nHost: t\r\n\r\nGET /b HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(usize, 1), maCount(got, "HTTP/1.1 "));
    try testing.expectEqual(@as(usize, 0), maCount(got, " 500 "));
}

test "mutation-a: upgrade and tunnel are refused when the request carries a body, on HTTP/1.0 and on HEAD" {
    var out_buf: [1024]u8 = undefined;
    const want = "X-R: Unsupported\r\n";
    const post = maServe(maUpgradeProbe, "POST /a HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\nConnection: close\r\n\r\nab", &out_buf);
    try testing.expect(std.mem.indexOf(u8, post, want) != null);
    const h10 = maServe(maUpgradeProbe, "GET /a HTTP/1.0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.indexOf(u8, h10, want) != null);
    const head = maServe(maUpgradeProbe, "HEAD /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.indexOf(u8, head, want) != null);
    const con_body = maServe(maUpgradeProbe, "CONNECT h:1 HTTP/1.1\r\nHost: h:1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nab", &out_buf);
    try testing.expect(std.mem.indexOf(u8, con_body, want) != null);
    // A plain GET upgrades: 101 on the wire.
    const ok = maServe(maUpgradeProbe, "GET /a HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, ok, "HTTP/1.1 101 "));
}

fn maApi(req: *Request, rw: *ResponseWriter) anyerror!void {
    _ = req;
    var line: [256]u8 = undefined;
    var lw: Writer = .fixed(&line);
    // A Trailer header naming more fields than the table holds is TooManyHeaders;
    // a list with a forbidden member declares nothing at all.
    rw.setHeader("Trailer", "A,B,C,D,E,F,G,H,I") catch |e| try lw.print("t9={s};", .{@errorName(e)});
    rw.setHeader("Trailer", "X-Ok, Content-Length") catch |e| try lw.print("bad={s};", .{@errorName(e)});
    rw.setTrailer("X-Ok", "v") catch |e| try lw.print("undeclared={s};", .{@errorName(e)});
    try rw.setHeader("X-A", "1");
    rw.status = 404;
    try rw.declareTrailers(&.{"X-T"});
    try rw.reset();
    // reset() restored the table: eight trailers fit again, none of the old state is left.
    try rw.declareTrailers(&.{ "A", "B", "C", "D", "E", "F", "G", "H" });
    try rw.writeAll(lw.buffered());
}

test "mutation-a: ResponseWriter.setHeader(Trailer) error mapping and reset() restoring every field" {
    var out_buf: [2048]u8 = undefined;
    const got = maServe(maApi, "GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
    try testing.expect(std.mem.indexOf(u8, got, "X-A:") == null);
    try testing.expect(std.mem.indexOf(u8, got, "t9=TooManyHeaders;bad=InvalidHeader;undeclared=TrailerNotDeclared;") != null);
    try testing.expect(std.mem.indexOf(u8, got, "Trailer: A, B, C, D, E, F, G, H\r\n") != null);
}

// ── mutation run 2026-11-12, round 2 (server half): ResponseWriter ──────────

const MaSink = struct {
    names: [32][]const u8 = undefined,
    values: [32][]const u8 = undefined,
    n: usize = 0,
    head_done: u32 = 0,
    fail_head_done: bool = false,

    fn put(ctx: *anyopaque, name: []const u8, value: []const u8) Writer.Error!void {
        const s: *MaSink = @ptrCast(@alignCast(ctx));
        s.names[s.n] = name;
        s.values[s.n] = value;
        s.n += 1;
    }

    fn done(ctx: *anyopaque, _: u16, _: bool, _: ?u64) Writer.Error!void {
        const s: *MaSink = @ptrCast(@alignCast(ctx));
        s.head_done += 1;
        if (s.fail_head_done) {
            s.fail_head_done = false;
            return error.WriteFailed;
        }
    }

    fn fieldSink(s: *MaSink) ResponseWriter.FieldSink {
        return .{ .ctx = s, .put = put, .head_done = done };
    }

    fn count(s: *const MaSink, name: []const u8) usize {
        var c: usize = 0;
        for (s.names[0..s.n]) |nm| {
            if (std.mem.eql(u8, nm, name)) c += 1;
        }
        return c;
    }

    fn find(s: *const MaSink, name: []const u8) ?[]const u8 {
        for (s.names[0..s.n], s.values[0..s.n]) |nm, v| {
            if (std.mem.eql(u8, nm, name)) return v;
        }
        return null;
    }
};

/// A connection writer that remembers what reached its sink (a flush).
const MaDrainRec = struct {
    buf: [256]u8 = undefined,
    w: Writer = undefined,
    drained: usize = 0,

    fn init(r: *MaDrainRec) void {
        r.w = .{ .buffer = &r.buf, .vtable = &.{ .drain = drain } };
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const r: *MaDrainRec = @alignCast(@fieldParentPtr("w", w));
        r.drained += w.end;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| n += d.len;
        n += data[data.len - 1].len * splat;
        r.drained += n;
        return n;
    }
};

const MaVaryCase = struct { name: []const u8, value: []const u8, varies: usize };
const ma_vary_cases = [_]MaVaryCase{
    .{ .name = "", .value = "", .varies = 1 },
    .{ .name = "Vary", .value = "Accept-Encoding", .varies = 1 },
    .{ .name = "Vary", .value = "*", .varies = 1 },
    .{ .name = "VARY", .value = "Cookie, accept-ENCODING", .varies = 1 },
    .{ .name = "Vary", .value = "Cookie", .varies = 2 },
    .{ .name = "X-Hint", .value = "accept-encoding", .varies = 1 },
    .{ .name = "X-Hint", .value = "*", .varies = 1 },
};

test "mutation-a: Vary: Accept-Encoding is added unless a Vary header already covers it, on both head writers" {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    for (ma_vary_cases) |c| {
        for ([_]bool{ false, true }) |sinked| {
            var sink: MaSink = .{};
            var out_buf: [2048]u8 = undefined;
            var out: Writer = .fixed(&out_buf);
            var body_buf: [256]u8 = undefined;
            var chunk_buf: [64]u8 = undefined;
            var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
                .compression = .{ .min_size = 4 },
                .gzip_scratch = scratch,
                .accept_gzip = true,
                .field_sink = if (sinked) sink.fieldSink() else null,
            });
            try rw.setHeader("Content-Type", "application/json");
            if (c.name.len != 0) try rw.setHeader(c.name, c.value);
            try rw.interface.writeAll("{\"a\":\"bcdefghijk\"}");
            try rw.end();
            try testing.expect(rw.headSent());
            var lower: [2048]u8 = undefined;
            const lo = std.ascii.lowerString(&lower, out.buffered());
            const got = if (sinked) sink.count("vary") else std.mem.count(u8, lo, "\r\nvary: ");
            try testing.expectEqual(c.varies, got);
        }
    }
    // No compression configured: no Vary at all, whatever the handler set.
    for ([_]bool{ false, true }) |sinked| {
        var sink: MaSink = .{};
        var out_buf: [512]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [64]u8 = undefined;
        var chunk_buf: [64]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .field_sink = if (sinked) sink.fieldSink() else null });
        try rw.writeAll("hi");
        try rw.end();
        var lower: [512]u8 = undefined;
        const lo = std.ascii.lowerString(&lower, out.buffered());
        try testing.expectEqual(@as(usize, 0), if (sinked) sink.count("vary") else std.mem.count(u8, lo, "vary:"));
    }
}

test "mutation-a: only a response that is really encoded gets its ETag weakened, and a weak tag is left alone" {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    const Case = struct { etag: []const u8, body: []const u8, want: []const u8 };
    const cases = [_]Case{
        .{ .etag = "\"s\"", .body = "{\"a\":\"bcdefghijk\"}", .want = "W/\"s\"" },
        .{ .etag = "W/\"w\"", .body = "{\"a\":\"bcdefghijk\"}", .want = "W/\"w\"" },
        .{ .etag = "\"s\"", .body = "{}", .want = "\"s\"" }, // below min_size: identity
    };
    for (cases) |c| {
        for ([_]bool{ false, true }) |sinked| {
            var sink: MaSink = .{};
            var out_buf: [2048]u8 = undefined;
            var out: Writer = .fixed(&out_buf);
            var body_buf: [256]u8 = undefined;
            var chunk_buf: [64]u8 = undefined;
            var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
                .compression = .{ .min_size = 4 },
                .gzip_scratch = scratch,
                .accept_gzip = true,
                .field_sink = if (sinked) sink.fieldSink() else null,
            });
            try rw.setHeader("Content-Type", "application/json");
            try rw.setHeader("ETag", c.etag);
            try rw.interface.writeAll(c.body);
            try rw.end();
            if (sinked) {
                try testing.expectEqualStrings(c.want, sink.find("etag").?);
            } else {
                var r: Reader = .fixed(out.buffered());
                var head_buf: [1024]u8 = undefined;
                const res = try h1.ResponseHead.parse(try h1.readHead(&r, &head_buf));
                try testing.expectEqualStrings(c.want, res.header("etag").?);
            }
        }
    }
}

test "mutation-a: the h2 head keeps every name and weak tag it copied, and never lowercases a caller's own bytes" {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    const rw = try testing.allocator.create(ResponseWriter);
    defer testing.allocator.destroy(rw);
    var sink: MaSink = .{};
    var out_buf: [2048]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [256]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    rw.initAt(&out, &body_buf, &chunk_buf, .{
        .compression = .{ .min_size = 4 },
        .gzip_scratch = scratch,
        .accept_gzip = true,
        .field_sink = sink.fieldSink(),
    });
    try rw.setHeader("Content-Type", "application/json");
    try rw.setHeader("ETag", "\"strong\"");
    try rw.setHeaderStatic("X-Static-One", "1");
    try rw.setHeaderStatic("X-Static-Two", "2");
    // A name outside the writer's store (here on the stack, above the heap
    // object), never touched: it is copied, not lowered in place.
    var caller_name = "X-Caller-Owned".*;
    if (@intFromPtr(&caller_name) < @intFromPtr(rw) + @sizeOf(ResponseWriter)) return error.SkipZigTest;
    rw.headers[rw.headers_len] = .{ .name = &caller_name, .value = "c" };
    rw.headers_len += 1;
    try rw.interface.writeAll("{\"a\":\"bcdefghijk\"}");
    try rw.end();
    try testing.expectEqualStrings("X-Caller-Owned", &caller_name);
    try testing.expectEqualStrings("W/\"strong\"", sink.find("etag").?);
    try testing.expectEqualStrings("1", sink.find("x-static-one").?);
    try testing.expectEqualStrings("2", sink.find("x-static-two").?);
    try testing.expectEqualStrings("c", sink.find("x-caller-owned").?);
    // Each lowered copy is still intact after every later one was made.
    try testing.expectEqual(@as(usize, 1), sink.count("x-static-one"));
    try testing.expectEqual(@as(usize, 1), sink.count("x-static-two"));
    try testing.expectEqual(@as(usize, 1), sink.count("x-caller-owned"));
}

test "mutation-a: upgrade and tunnel refuse a field sink, HTTP/1.0, HEAD and a missing reader, and hand over completely" {
    var in: Reader = .fixed("");
    var sink: MaSink = .{};
    var out_buf: [512]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    const Case = struct { opts: ResponseWriter.InitOptions, want_upgrade: anyerror, want_tunnel: anyerror };
    const cases = [_]Case{
        .{ .opts = .{ .upgradable = true, .tunnelable = true, .upgrade_in = &in, .field_sink = sink.fieldSink() }, .want_upgrade = error.Unsupported, .want_tunnel = error.Unsupported },
        .{ .opts = .{ .upgradable = true, .tunnelable = true, .upgrade_in = &in, .http1_0 = true }, .want_upgrade = error.Unsupported, .want_tunnel = error.BadStatus },
        .{ .opts = .{ .upgradable = true, .tunnelable = true, .upgrade_in = &in, .head_request = true }, .want_upgrade = error.Unsupported, .want_tunnel = error.BadStatus },
        .{ .opts = .{ .upgradable = false, .tunnelable = true, .upgrade_in = &in }, .want_upgrade = error.Unsupported, .want_tunnel = error.BadStatus },
        .{ .opts = .{ .upgradable = true, .tunnelable = false, .upgrade_in = &in }, .want_upgrade = error.BadStatus, .want_tunnel = error.Unsupported },
        .{ .opts = .{ .upgradable = true, .tunnelable = true, .upgrade_in = null }, .want_upgrade = error.BadStatus, .want_tunnel = error.Unsupported },
    };
    for (cases) |c| {
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, c.opts);
        // `error.BadStatus` marks "gets past the gate": upgrade has no such error,
        // so for it the want is checked only where it is Unsupported.
        const up = rw.upgrade("foo");
        if (c.want_upgrade == error.Unsupported) {
            try testing.expectError(error.Unsupported, up);
            try testing.expect(!rw.headSent());
        }
        var out2: Writer = .fixed(&out_buf);
        var rw2: ResponseWriter = .init(&out2, &body_buf, &chunk_buf, c.opts);
        const tu = rw2.tunnel(404);
        try testing.expectError(c.want_tunnel, tu);
    }
    // The gate's own status range: 199 and 300 are refused, 200 and 299 pass.
    for ([_]struct { status: u16, ok: bool }{ .{ .status = 199, .ok = false }, .{ .status = 200, .ok = true }, .{ .status = 299, .ok = true }, .{ .status = 300, .ok = false } }) |s| {
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .tunnelable = true, .upgrade_in = &in });
        if (s.ok) try rw.tunnel(s.status) else try testing.expectError(error.BadStatus, rw.tunnel(s.status));
    }
    // A successful hand-over: every flag set, the head flushed to the connection.
    {
        var rec: MaDrainRec = .{};
        rec.init();
        var rw: ResponseWriter = .init(&rec.w, &body_buf, &chunk_buf, .{ .upgradable = true, .upgrade_in = &in });
        try rw.upgrade("foo");
        try testing.expect(rw.ended and rw.detached and rw.handed_over and rw.headSent());
        try testing.expect(rw.body == .discard);
        try testing.expect(!rw.close_connection);
        try testing.expect(rec.drained > 0 and rec.w.end == 0);
    }
    {
        var rec: MaDrainRec = .{};
        rec.init();
        var rw: ResponseWriter = .init(&rec.w, &body_buf, &chunk_buf, .{ .tunnelable = true, .upgrade_in = &in, .http1_0 = true, .close_connection = true });
        try rw.tunnel(200);
        try testing.expect(rw.ended and rw.detached and rw.handed_over and rw.headSent());
        try testing.expect(rw.body == .discard);
        try testing.expect(!rw.close_connection and !rw.http1_0);
        try testing.expect(rec.drained > 0 and rec.w.end == 0);
    }
}

test "mutation-a: HEAD and bodiless statuses frame by what is declared, never by an invented length" {
    var out_buf: [512]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    // HEAD, nothing written, nothing declared: no length at all.
    {
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .head_request = true });
        try rw.end();
        try testing.expect(std.mem.find(u8, out.buffered(), "Content-Length") == null);
    }
    // HEAD with a buffered body mirrors GET's length.
    {
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .head_request = true });
        try rw.writeAll("abc");
        try rw.end();
        try testing.expect(std.mem.find(u8, out.buffered(), "Content-Length: 3\r\n") != null);
        try testing.expect(std.mem.endsWith(u8, out.buffered(), "\r\n\r\n"));
    }
    // 204 that was handed bytes: no length, no body.
    {
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        rw.setStatus(204);
        try rw.writeAll("abc");
        try rw.end();
        try testing.expect(std.mem.find(u8, out.buffered(), "Content-Length") == null);
        try testing.expect(std.mem.endsWith(u8, out.buffered(), "\r\n\r\n"));
    }
}

test "mutation-a: a provider's coding is used when it is the only one the client accepts, and acquired once across a reset" {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    // The client refuses gzip but names the provider's coding.
    {
        var t: TestProvider = .{};
        const p = t.provider();
        var out_buf: [1024]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [256]u8 = undefined;
        var chunk_buf: [32]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
            .compression = .{ .min_size = 4 },
            .gzip_scratch = scratch,
            .accept_gzip = false,
            .encoder_provider = &p,
            .accept_encoding = "x-test",
        });
        try rw.setHeader("Content-Type", "application/json");
        try rw.interface.writeAll("{\"a\":\"bcdefghijk\"}");
        try rw.end();
        rw.releaseEncoder();
        var head_buf: [1024]u8 = undefined;
        var body_out: [256]u8 = undefined;
        var bw: Writer = .fixed(&body_out);
        try testing.expectEqualStrings("x-test", (try encodedAnswer(out.buffered(), &bw)).?);
        try testing.expectEqual(@as(u32, 1), t.acquired);
        _ = &head_buf;
    }
    // An encoder acquired for an end() that then failed is reused after reset(), not borrowed twice.
    {
        var t: TestProvider = .{};
        const p = t.provider();
        var out_buf: [1024]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [256]u8 = undefined;
        var chunk_buf: [32]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
            .compression = .{ .min_size = 4 },
            .gzip_scratch = scratch,
            .accept_gzip = false,
            .encoder_provider = &p,
            .accept_encoding = "x-test",
        });
        try rw.setHeader("Content-Type", "application/json");
        try rw.setHeader("Content-Length", "99");
        try rw.interface.writeAll("{\"a\":\"bcdefghijk\"}");
        try testing.expectError(error.WriteFailed, rw.end());
        try testing.expectEqual(@as(u32, 1), t.acquired);
        try rw.reset();
        try rw.setHeader("Content-Type", "application/json");
        try rw.interface.writeAll("{\"a\":\"bcdefghijk\"}");
        try rw.end();
        rw.releaseEncoder();
        var body_out: [256]u8 = undefined;
        var bw: Writer = .fixed(&body_out);
        try testing.expectEqualStrings("x-test", (try encodedAnswer(out.buffered(), &bw)).?);
        try testing.expectEqual(@as(u32, 1), t.acquired);
        try testing.expectEqual(@as(u32, 1), t.released);
    }
}

test "mutation-a: reset() restores the header store, the framing flags, the trailers and the body mode" {
    var out_buf: [8192]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    // The copied-header store is whole again.
    {
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        var big: [3000]u8 = undefined;
        @memset(&big, 'v');
        try rw.setHeader("X-Big", &big);
        try rw.reset();
        try rw.setHeader("X-Big", &big);
    }
    // A failed end() leaves `ended` and `failed` set; reset() clears both.
    {
        var out: Writer = .fixed(&out_buf);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        try rw.setHeader("Content-Length", "5");
        try rw.interface.writeAll("abc");
        try testing.expectError(error.WriteFailed, rw.end());
        try testing.expect(rw.failed and rw.ended and rw.connectionMustClose());
        try rw.reset();
        try testing.expect(!rw.failed and !rw.ended and !rw.connectionMustClose());
        try rw.writeAll("ok");
        try rw.end();
        try testing.expect(std.mem.endsWith(u8, out.buffered(), "\r\n\r\nok"));
    }
    // A trailer set before reset() does not ride on the chunked body after it.
    {
        var out: Writer = .fixed(&out_buf);
        var small: [8]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &small, &chunk_buf, .{});
        try rw.declareTrailer("X-Sum");
        try rw.setTrailer("X-Sum", "1");
        try rw.reset();
        try rw.writeAll("0123456789abcdef");
        try rw.end();
        try testing.expect(std.mem.find(u8, out.buffered(), "X-Sum") == null);
        try testing.expect(std.mem.find(u8, out.buffered(), "Transfer-Encoding: chunked") != null);
    }
    // A coding named by a head that then failed to go out is not left on the next one.
    {
        var sink: MaSink = .{ .fail_head_done = true };
        var t: TestEncoder = .{};
        var out: Writer = .fixed(&out_buf);
        var wide_body: [256]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &wide_body, &chunk_buf, .{
            .compression = .{ .min_size = 4 },
            .encoder = t.encoder(),
            .field_sink = sink.fieldSink(),
        });
        try rw.setHeader("Content-Type", "text/plain");
        try rw.interface.writeAll("hello, encoder");
        try testing.expectError(error.WriteFailed, rw.end());
        try testing.expect(!rw.headSent());
        try rw.reset();
        try rw.setHeader("Content-Type", "image/png");
        try rw.interface.writeAll("raw");
        try rw.end();
        try testing.expectEqual(@as(usize, 1), sink.count("content-encoding"));
    }
    // An upgrade whose head did not fit leaves the body mode `discard`; reset() takes it back.
    {
        var in: Reader = .fixed("");
        var tiny: [8]u8 = undefined;
        var out: Writer = .fixed(&tiny);
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .upgradable = true, .upgrade_in = &in });
        try testing.expectError(error.WriteFailed, rw.upgrade("foo"));
        try testing.expect(!rw.headSent());
        try rw.reset();
        var out2: Writer = .fixed(&out_buf);
        rw.out = &out2;
        try rw.writeAll("hi");
        try rw.end();
        try testing.expect(std.mem.startsWith(u8, out2.buffered(), "HTTP/1.1 200 OK\r\n"));
        try testing.expect(std.mem.endsWith(u8, out2.buffered(), "hi"));
    }
}

test "mutation-a: a response that breaks its own framing is marked failed on every path that detects it" {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    var out_buf: [4096]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    // Trailers declared, then a status that has no body to carry them.
    {
        var out: Writer = .fixed(&out_buf);
        var body_buf: [64]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        try rw.declareTrailer("X-Sum");
        rw.setStatus(204);
        try testing.expectError(error.WriteFailed, rw.end());
        try testing.expect(rw.failed);
    }
    // Buffered compressed body that disagrees with its declared length.
    {
        var out: Writer = .fixed(&out_buf);
        var body_buf: [256]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .compression = .{ .min_size = 4 }, .gzip_scratch = scratch, .accept_gzip = true });
        try rw.setHeader("Content-Type", "application/json");
        try rw.setHeader("Content-Length", "99");
        try rw.interface.writeAll("{\"a\":\"bcdefghijk\"}");
        try testing.expectError(error.WriteFailed, rw.end());
        try testing.expect(rw.failed and !rw.headSent());
    }
    // Streamed identity body: under- and over-delivery of a declared length.
    for ([_]usize{ 10, 30 }) |n| {
        var out: Writer = .fixed(&out_buf);
        var body_buf: [8]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        try rw.setHeader("Content-Length", "20");
        var data: [30]u8 = undefined;
        @memset(&data, 'x');
        if (n > 20) {
            try testing.expectError(error.WriteFailed, rw.interface.writeAll(data[0..n]));
        } else {
            try rw.interface.writeAll(data[0..n]);
            try testing.expectError(error.WriteFailed, rw.end());
        }
        try testing.expect(rw.failed and rw.connectionMustClose());
    }
    // The same two for a compressed streamed body.
    for ([_]usize{ 10, 30 }) |n| {
        var out: Writer = .fixed(&out_buf);
        var body_buf: [8]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .compression = .{ .min_size = 4 }, .gzip_scratch = scratch, .accept_gzip = true });
        try rw.setHeader("Content-Type", "application/json");
        try rw.setHeader("Content-Length", "20");
        var data: [30]u8 = undefined;
        @memset(&data, 'x');
        if (n > 20) {
            try testing.expectError(error.WriteFailed, rw.interface.writeAll(data[0..n]));
        } else {
            try rw.interface.writeAll(data[0..n]);
            try testing.expectError(error.WriteFailed, rw.end());
        }
        try testing.expect(rw.failed and rw.connectionMustClose());
    }
    // An encoder whose finish fails.
    {
        const Fin = struct {
            fn begin(_: *anyopaque, dst: *Writer, _: ?u64) Writer.Error!*Writer {
                return dst;
            }
            fn finish(_: *anyopaque) Writer.Error!void {
                return error.WriteFailed;
            }
        };
        var dummy: u8 = 0;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [256]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{
            .compression = .{ .min_size = 4 },
            .encoder = .{ .name = "x-fin", .ctx = &dummy, .begin = Fin.begin, .finish = Fin.finish },
        });
        try rw.setHeader("Content-Type", "application/json");
        try rw.interface.writeAll("{\"a\":\"bcdefghijk\"}");
        try testing.expectError(error.WriteFailed, rw.end());
        try testing.expect(rw.failed);
    }
}

test "mutation-a: a vectored write reaches the body in order through every sink" {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    var out_buf: [4096]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    const part_texts = [_][]const u8{ "aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc" };
    // Identity (declared length), chunked, and HTTP/1.0 until-close bodies.
    const Mode = enum { identity, chunked, until_close };
    for ([_]Mode{ .identity, .chunked, .until_close }) |mode| {
        var out: Writer = .fixed(&out_buf);
        var body_buf: [8]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .http1_0 = mode == .until_close });
        if (mode == .identity) try rw.setHeader("Content-Length", "30");
        var parts = part_texts;
        try rw.interface.writeVecAll(&parts);
        try rw.end();
        try testing.expect(std.mem.find(u8, out.buffered(), "aaaaaaaaaabbbbbbbbbbcccccccccc") != null or mode == .chunked);
        if (mode == .chunked) {
            for (part_texts) |p| try testing.expect(std.mem.find(u8, out.buffered(), p) != null);
        }
    }
    // The compressed sink: the decoded stream holds all three parts.
    {
        var out: Writer = .fixed(&out_buf);
        var body_buf: [8]u8 = undefined;
        var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .compression = .{ .min_size = 4 }, .gzip_scratch = scratch, .accept_gzip = true });
        try rw.setHeader("Content-Type", "application/json");
        var parts = part_texts;
        try rw.interface.writeVecAll(&parts);
        try rw.end();
        try expectGzipResponse(out.buffered(), "aaaaaaaaaabbbbbbbbbbcccccccccc");
    }
}

// ── mutation run 2026-11-12, round 2 (server half): serving loop ────────────

test "mutation-a: PooledBuffers lays the five buffers one after another in the slab" {
    var pool = try bufpool.BufferPool.init(testing.allocator, 15, 1);
    defer pool.deinit();
    var layout: PooledBuffers = .{ .pool = &pool, .head_len = 1, .request_body_len = 2, .response_body_len = 3, .chunk_len = 4, .trailers_len = 5 };
    const p = try layout.provider();
    const b = p.acquire(p.ctx).?;
    defer p.release(p.ctx, b);
    try testing.expectEqual(@as(usize, 1), b.head.len);
    try testing.expectEqual(@as(usize, 2), b.request_body.len);
    try testing.expectEqual(@as(usize, 3), b.response_body.len);
    try testing.expectEqual(@as(usize, 4), b.chunk.len);
    try testing.expectEqual(@as(usize, 5), b.trailers.len);
    const base = @intFromPtr(b.head.ptr);
    try testing.expectEqual(base + 1, @intFromPtr(b.request_body.ptr));
    try testing.expectEqual(base + 3, @intFromPtr(b.response_body.ptr));
    try testing.expectEqual(base + 6, @intFromPtr(b.chunk.ptr));
    try testing.expectEqual(base + 10, @intFromPtr(b.trailers.ptr));
}

const MaErrRec = struct {
    n: u32 = 0,
    kind: ErrorKind = .handler_failed,
    status: u16 = 0,

    fn hook(ctx: ?*anyopaque, kind: ErrorKind, _: ?anyerror, status: u16, _: ?net.IpAddress) void {
        const r: *MaErrRec = @ptrCast(@alignCast(ctx.?));
        r.n += 1;
        r.kind = kind;
        r.status = status;
    }
};

test "mutation-a: a 503 for want of buffers and a 500 are the server's failure; a 400 is the request's" {
    var rec: MaErrRec = .{};
    var cp: CountingProvider = .{ .fail_at = 1 };
    var in: Reader = .fixed("GET /hello HTTP/1.1\r\nHost: t\r\n\r\n");
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var none: [0]u8 = undefined;
    serveStream(.{
        .handler = testHandler,
        .buffers_provider = cp.provider(),
        .on_error = MaErrRec.hook,
        .on_error_ctx = &rec,
    }, &in, &out, .{ .head = &none, .request_body = &none, .response_body = &none, .chunk = &none });
    try testing.expectEqual(@as(u32, 1), rec.n);
    try testing.expectEqual(@as(u16, 503), rec.status);
    try testing.expectEqual(ErrorKind.server_failed, rec.kind);

    rec = .{};
    _ = maServeHooked(maEchoPath, "GET /a HTTP/1.1\r\nHost: t\r\nContent-Encoding: br\r\nConnection: close\r\n\r\n", &out_buf, &rec);
    try testing.expectEqual(@as(u16, 415), rec.status);
    try testing.expectEqual(ErrorKind.request_refused, rec.kind);
}

fn maServeHooked(handler: Handler, wire: []const u8, out_buf: []u8, rec: *MaErrRec) []const u8 {
    var in: Reader = .fixed(wire);
    var out: Writer = .fixed(out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    var trailer_buf: [256]u8 = undefined;
    serveStream(.{
        .handler = handler,
        .on_error = MaErrRec.hook,
        .on_error_ctx = rec,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
        .trailers = &trailer_buf,
    });
    return out.buffered();
}

fn maKeepHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    _ = req;
    // A handler may not talk the connection into staying open past a Connection: close.
    rw.close_connection = false;
    try rw.writeAll("x");
}

fn maHostEcho(req: *Request, rw: *ResponseWriter) anyerror!void {
    try rw.writer().print("host={s};path={s}", .{ req.head.host orelse "none", req.path });
}

fn maDetachHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    _ = req;
    rw.detach();
    try rw.writeAll("first");
}

test "mutation-a: serveStream keeps a request's Connection: close over the handler, reads the absolute-form authority as Host, and flushes a detached head" {
    var out_buf: [2048]u8 = undefined;
    const got = maServe(maKeepHandler, "GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\nGET /b HTTP/1.1\r\nHost: t\r\n\r\n", &out_buf);
    try testing.expectEqual(@as(usize, 1), maCount(got, "HTTP/1.1 200 "));

    const h10 = maServe(maHostEcho, "GET http://auth.example/x HTTP/1.0\r\n\r\n", &out_buf);
    try testing.expect(std.mem.endsWith(u8, h10, "host=auth.example;path=/x"));

    var rec: MaDrainRec = .{};
    rec.init();
    var in: Reader = .fixed("GET /a HTTP/1.1\r\nHost: t\r\n\r\n");
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [64]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var trailer_buf: [64]u8 = undefined;
    serveStream(.{ .handler = maDetachHandler }, &in, &rec.w, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
        .trailers = &trailer_buf,
    });
    try testing.expect(rec.drained >= "HTTP/1.1 200 OK\r\n".len);
    try testing.expectEqual(@as(usize, 0), rec.w.end);
}

fn maKaHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/early")) {
        // The head is on the wire, promising a kept-alive connection, before keep-alives go off.
        try rw.writeAll("head-goes-out");
        try rw.flush();
        req.control.?.server.setKeepAlivesEnabled(false);
        try rw.writeAll("tail");
        return;
    }
    if (std.mem.eql(u8, req.path, "/late")) req.control.?.server.setKeepAlivesEnabled(false);
    try rw.writeAll("late");
}

test "integration: keep-alives turned off while a handler runs end the connection only if the head has not gone out yet" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]struct { path: []const u8, served: usize, closes: usize }{
        .{ .path = "/early", .served = 2, .closes = 1 },
        .{ .path = "/late", .served = 1, .closes = 1 },
    }) |c| {
        var server = init(io, testing.allocator, .{ .handler = maKaHandler, .read_timeout_ms = 20_000 });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();
        var wire_buf: [256]u8 = undefined;
        const wire = try std.fmt.bufPrint(&wire_buf, "GET {s} HTTP/1.1\r\nHost: t\r\n\r\nGET /next HTTP/1.1\r\nHost: t\r\n\r\n", .{c.path});
        var buf: [2048]u8 = undefined;
        const got = timedExchange(io, &server, wire, &buf) catch |err|
            return testkit.loopbackSkip("loopback exchange failed ({t})", .{err});
        try testing.expectEqual(c.served, std.mem.count(u8, got.got, "HTTP/1.1 200 "));
        try testing.expectEqual(c.closes, std.mem.count(u8, got.got, "Connection: close\r\n"));
    }
}

// ── mutation run 2026-11-12, round 2 (server half): deadlines ───────────────

test "mutation-a: earliestDeadlineNs is the smallest armed deadline, and 0 only when none is armed" {
    var t: TimeoutReader = undefined;
    const cases = [_]struct { d: u64, c: u64, p: u64, want: u64 }{
        .{ .d = 0, .c = 0, .p = 0, .want = 0 },
        .{ .d = 100, .c = 0, .p = 0, .want = 100 },
        .{ .d = 0, .c = 100, .p = 0, .want = 100 },
        .{ .d = 0, .c = 0, .p = 100, .want = 100 },
        .{ .d = 300, .c = 200, .p = 100, .want = 100 },
        .{ .d = 0, .c = 50, .p = 70, .want = 50 },
        .{ .d = 70, .c = 0, .p = 50, .want = 50 },
        .{ .d = 70, .c = 50, .p = 0, .want = 50 },
    };
    for (cases) |c| {
        t.deadline_ns = c.d;
        t.conn_deadline_ns = c.c;
        t.phase_deadline_ns = c.p;
        try testing.expectEqual(c.want, t.earliestDeadlineNs());
    }
}

test "TimeoutWriter.earliestNs: the earlier of a response's deadline and the connection's, 0 being none" {
    const cases = [_]struct { a: u64, b: u64, want: u64 }{
        .{ .a = 0, .b = 0, .want = 0 },
        .{ .a = 100, .b = 0, .want = 100 },
        .{ .a = 0, .b = 100, .want = 100 },
        .{ .a = 100, .b = 200, .want = 100 },
        .{ .a = 200, .b = 100, .want = 100 },
        .{ .a = 100, .b = 100, .want = 100 },
    };
    for (cases) |c| try testing.expectEqual(c.want, TimeoutWriter.earliestNs(c.a, c.b));
}

test "body_limits over HTTP/1.1: what a route's timeout and rate set on the connection's reader, and the end of its handler takes back" {
    const ms = std.time.ns_per_ms;
    var watch: Watch = .{ .stream = undefined };
    var t: TimeoutReader = undefined;
    t.watch = &watch;
    const Want = struct { stall: ?u32, need: u64 = 0, window_ms: u64 = 0, deadline: u64 };
    const cases = [_]struct { read_ms: u32 = 200, limits: BodyLimits, want: Want }{
        // Nothing said: the server's clocks, the request's deadline among them.
        .{ .limits = .{}, .want = .{ .stall = null, .deadline = 7 } },
        // A timeout alone is one read's, up to the next millisecond.
        .{ .limits = .{ .timeout = 900 * ms }, .want = .{ .stall = 900, .deadline = 7 } },
        .{ .limits = .{ .timeout = 1 }, .want = .{ .stall = 1, .deadline = 7 } },
        .{ .limits = .{ .timeout = ms + 1 }, .want = .{ .stall = 2, .deadline = 7 } },
        .{ .limits = .{ .timeout = std.math.maxInt(u64) }, .want = .{ .stall = std.math.maxInt(u32), .deadline = 7 } },
        // 0: no clock at all, whatever the rate.
        .{ .limits = .{ .timeout = 0, .rate = 500 }, .want = .{ .stall = 0, .deadline = 0 } },
        // A rate of 0 takes the deadline off and puts nothing in its place.
        .{ .limits = .{ .rate = 0 }, .want = .{ .stall = null, .deadline = 0 } },
        .{ .read_ms = 0, .limits = .{ .rate = 0 }, .want = .{ .stall = null, .deadline = 0 } },
        .{ .limits = .{ .timeout = 900 * ms, .rate = 0 }, .want = .{ .stall = 900, .deadline = 0 } },
        // A rate is judged over the route's timeout, else the server's.
        .{ .limits = .{ .timeout = 300 * ms, .rate = 500 }, .want = .{ .stall = 300, .need = 150, .window_ms = 300, .deadline = 0 } },
        .{ .limits = .{ .rate = 500 }, .want = .{ .stall = null, .need = 100, .window_ms = 200, .deadline = 0 } },
        // Less than an octet a window asks for one.
        .{ .limits = .{ .rate = 1 }, .want = .{ .stall = null, .need = 1, .window_ms = 200, .deadline = 0 } },
        // Nothing to judge it by: no rate, and the deadline stays.
        .{ .read_ms = 0, .limits = .{ .rate = 500 }, .want = .{ .stall = null, .deadline = 7 } },
    };
    for (cases, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        t.timeout_ms = c.read_ms;
        t.deadline_ns = 7;
        // What the request before it left is not this one's.
        t.body = .{ .stall_ms = 5, .need = 5, .window_ns = 5, .waited_ns = 5, .octets = 5 };
        t.bodyClocks(c.limits);
        try testing.expectEqual(c.want.stall, t.body.stall_ms);
        try testing.expectEqual(c.want.need, t.body.need);
        try testing.expectEqual(c.want.window_ms * ms, t.body.window_ns);
        try testing.expectEqual(0, t.body.waited_ns);
        try testing.expectEqual(0, t.body.octets);
        try testing.expectEqual(c.want.deadline, t.deadline_ns);
        // Its handler is done: the server's clocks again, the deadline back.
        t.bodyOver();
        try testing.expectEqual(TimeoutReader.BodyClock{}, t.body);
        try testing.expectEqual(7, t.deadline_ns);
    }
    // A deadline the handler set (`Request.setReadDeadline`) is not replaced.
    t.timeout_ms = 200;
    t.deadline_ns = 7;
    t.bodyClocks(.{ .timeout = 0 });
    t.deadline_ns = 99;
    t.bodyOver();
    try testing.expectEqual(99, t.deadline_ns);
}

test "body_limits over HTTP/1.1: a rate is judged over windows of the time its reads waited" {
    const Clock = TimeoutReader.BodyClock;
    const fresh: Clock = .{ .need = 150, .window_ns = 300 };

    // Nothing yet: the read may wait to the window's end, and no longer.
    var b = fresh;
    try testing.expectEqual(300, b.left());
    b.count(299, 0);
    try testing.expectEqual(1, b.left());

    // The window ends with one octet too few: late.
    b = fresh;
    b.count(300, 149);
    try testing.expectEqual(null, b.left());

    // It ends with exactly enough: the next window, with nothing in it yet.
    b = fresh;
    b.count(300, 150);
    try testing.expectEqual(300, b.left());
    b.count(100, 0);
    try testing.expectEqual(200, b.left());

    // Enough before its end: the window that can end a wait is the next one.
    b = fresh;
    b.count(100, 150);
    try testing.expectEqual(200 + 300, b.left());
    // A wait that ends in the next window: the time past the end and what
    // the wait brought are the next window's, which 10 octets do not fill.
    b.count(450, 10);
    try testing.expectEqual(50, b.left());
    b.count(50, 139);
    try testing.expectEqual(null, b.left());

    // A wait that ends with the window, with enough: the octets it brought
    // are the next one's too.
    b = fresh;
    b.count(100, 150);
    b.count(200, 5);
    b.count(10, 145);
    try testing.expectEqual(290 + 300, b.left());
}

test "body_limits over HTTP/1.1: the linger before a close is not under a route's clocks" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);

    var buf: [64]u8 = undefined;
    var sr = pair.conn.reader(io, buf[0..0]);
    var watch: Watch = .{ .stream = pair.conn };
    var tr: TimeoutReader = .init(&sr, io, &watch, 600, 0, &buf);
    // A route's rate whose window is spent with too few octets (a chunked
    // body that ran into its limit, say): a read under it is late at once.
    tr.body = .{ .need = 1, .window_ns = 1, .waited_ns = 1 };
    // The client sends what it still had and ends.
    var pw = pair.peer.writer(io, &.{});
    try pw.interface.writeAll("the rest of the body");
    try pw.interface.flush();
    try pair.peer.shutdown(io, .send);
    // Read and dropped to the client's end, by the linger's own clock.
    lingerUnread(io, pair.conn, &tr);
    try testing.expect(!tr.timed_out);
    try testing.expectEqual(TimeoutReader.BodyClock{}, tr.body);
}

fn maStalledReaderTimeout(opts: Options, want: anyerror) !void {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: ErrorLogForTest = .{};
    var o = opts;
    o.handler = bigHandler;
    o.on_error = ErrorLogForTest.record;
    o.on_error_ctx = &log;
    var seen: ConnSeen = .{};
    o.on_conn_state = ConnSeen.record;
    o.on_conn_state_ctx = &seen;
    var server = init(io, testing.allocator, o);
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    const small = std.mem.toBytes(@as(c_int, 2048));
    std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &small) catch {};
    var wbuf: [256]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
    try sw.interface.flush();
    try seen.wait(io);
    try waitNoConns(io, &server);
    try expectOneTimeout(&log, want);
}

test "mutation-a: a stalled reader is a ResponseTimeout under a response deadline alone, a WriteTimeout when the stall bound fires first" {
    try maStalledReaderTimeout(.{ .handler = bigHandler, .write_timeout_ms = 0, .response_timeout_ms = 150 }, error.ResponseTimeout);
    try maStalledReaderTimeout(.{ .handler = bigHandler, .write_timeout_ms = 150, .response_timeout_ms = 60_000 }, error.WriteTimeout);
}

test "integration: a finished write leaves no deadline behind to kill the idle connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{ .handler = testHandler, .write_timeout_ms = 100, .read_timeout_ms = 20_000 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [512]u8 = undefined;
    var wbuf: [512]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /hello HTTP/1.1\r\nHost: t\r\n\r\n");
    try sw.interface.flush();
    // Idle for three write timeouts, then ask again on the same connection.
    try sleepMs(io, 350);
    try sw.interface.writeAll("GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    try sw.interface.flush();
    var got_buf: [1024]u8 = undefined;
    var w: Writer = .fixed(&got_buf);
    _ = sr.interface.streamRemaining(&w) catch {};
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, w.buffered(), "HTTP/1.1 200 "));
}

fn maUpgradeIdleHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const io: *const std.Io = @ptrCast(@alignCast(req.context.?));
    try rw.upgrade("foo");
    const conn = req.upgraded(rw) orelse return error.UpgradeLost;
    // Well past every HTTP deadline of the connection, then read and write on it.
    try sleepMs(io.*, 450);
    const b = try conn.reader.takeByte();
    try conn.writer.writeByte(b);
    try conn.writer.flush();
}

test "integration: an upgraded connection is out of reach of the request and response deadlines" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var io_copy = io;
    var server = init(io, testing.allocator, .{
        .handler = maUpgradeIdleHandler,
        .context = &io_copy,
        .read_timeout_ms = 0,
        .request_timeout_ms = 150,
        .response_timeout_ms = 150,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [512]u8 = undefined;
    var wbuf: [64]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /up HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n");
    try sw.interface.flush();
    // The 101 head, then one byte behind it that the handler reads long after the deadlines.
    while (true) {
        const line = try sr.interface.takeDelimiterInclusive('\n');
        if (line.len <= 2) break;
    }
    try sw.interface.writeAll("x");
    try sw.interface.flush();
    try testing.expectEqual(@as(u8, 'x'), try sr.interface.takeByte());
}

test "integration: shutdownGraceful and close both stop the accept loop, so serve returns without a further shutdown" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ true, false }) |graceful| {
        var server = init(io, testing.allocator, .{ .handler = testHandler, .read_timeout_ms = 20_000 });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        var buf: [1024]u8 = undefined;
        const got = timedExchange(io, &server, "GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf) catch |err| {
            server.shutdown();
            thread.join();
            return testkit.loopbackSkip("loopback exchange failed ({t})", .{err});
        };
        try testing.expect(std.mem.startsWith(u8, got.got, "HTTP/1.1 200 "));
        if (graceful) try server.shutdownGraceful(5_000) else server.close();
        thread.join();
    }
}

test "mutation-a: reason phrases of the 2xx tail, and a refused Trailer advert when the header table is full" {
    try testing.expectEqualStrings("Multi-Status", reasonPhrase(207));
    try testing.expectEqualStrings("Already Reported", reasonPhrase(208));
    try testing.expectEqualStrings("IM Used", reasonPhrase(226));

    var out_buf: [512]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    var i: usize = 0;
    while (i < 64) : (i += 1) {
        var nb: [8]u8 = undefined;
        const nm = std.fmt.bufPrint(&nb, "X-{d}", .{i}) catch unreachable;
        rw.setHeader(nm, "v") catch break;
    }
    try testing.expect(i < 64);
    try testing.expectError(error.TooManyTrailers, rw.declareTrailer("A"));
    try testing.expectEqual(@as(usize, 0), rw.declared_trailers_len);
    try testing.expect(!rw.declaredTrailer("A"));
}

/// A reader that hands over `src` and then fails (not ends) at `fail_at`.
const MaFailAt = struct {
    src: []const u8,
    pos: usize = 0,
    fail_at: usize,
    interface: Reader,

    fn init(src: []const u8, fail_at: usize, buffer: []u8) MaFailAt {
        return .{ .src = src, .fail_at = fail_at, .interface = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 } };
    }

    fn stream(io_r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const c: *MaFailAt = @alignCast(@fieldParentPtr("interface", io_r));
        if (c.pos >= c.fail_at) return error.ReadFailed;
        if (c.pos >= c.src.len) return error.EndOfStream;
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const n = @min(dest.len, c.fail_at - c.pos, c.src.len - c.pos);
        @memcpy(dest[0..n], c.src[c.pos..][0..n]);
        w.advance(n);
        c.pos += n;
        return n;
    }
};

fn maGzHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    var buf: [32]u8 = undefined;
    const n = req.reader().readSliceShort(&buf) catch |e| return rw.writeAll(@errorName(e));
    try rw.writer().print("n={d}", .{n});
}

fn maServeGzIn(in: *Reader, out_buf: []u8) ![]const u8 {
    var out: Writer = .fixed(out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    var trailer_buf: [256]u8 = undefined;
    const gunzip = try testing.allocator.create(GunzipScratch);
    defer testing.allocator.destroy(gunzip);
    serveStream(.{
        .handler = maGzHandler,
        .max_decompressed_request_bytes = 1 << 20,
        .verify_inbound_trailer = true,
    }, in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
        .trailers = &trailer_buf,
        .gunzip = gunzip,
    });
    return out.buffered();
}

test "mutation-a: a gzip request body whose transport fails inside its header reads as failed" {
    const head = "POST /g HTTP/1.1\r\nHost: t\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\nConnection: close\r\n\r\n";
    const wire = head ++ "\x1f\x8b\x08\x00\x00";
    var out_buf: [1024]u8 = undefined;
    var in_buf: [512]u8 = undefined;
    {
        var src = MaFailAt.init(wire, head.len + 3, &in_buf);
        const got = try maServeGzIn(&src.interface, &out_buf);
        try testing.expect(std.mem.endsWith(u8, got, "ReadFailed"));
    }
}

test "mutation-a: a response with no Content-Type is never compressed, and never crashes the gate" {
    const scratch = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(scratch);
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [256]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .compression = .{ .min_size = 4 }, .gzip_scratch = scratch, .accept_gzip = true });
    try rw.interface.writeAll("{\"a\":\"bcdefghijk\"}");
    try rw.end();
    try testing.expect(std.mem.find(u8, out.buffered(), "Content-Encoding") == null);
    try testing.expect(std.mem.endsWith(u8, out.buffered(), "{\"a\":\"bcdefghijk\"}"));
}

fn maBodyEchoHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    var buf: [16]u8 = undefined;
    const n = try req.reader().readSliceShort(&buf);
    try rw.writeAll(buf[0..n]);
}

fn maBufferHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    // Write far more than one buffer, then read the request head again: nothing the
    // response wrote may have landed on the head's bytes.
    const chunk: [1000]u8 = @splat('r');
    for (0..24) |_| try rw.writeAll(&chunk);
    var want: [1000]u8 = undefined;
    for (&want, 0..) |*ch, i| ch.* = 'a' + @as(u8, @intCast(i % 26));
    const got = req.header("x-big") orelse "";
    try rw.writeAll(if (std.mem.eql(u8, got, &want)) "<<OK>>" else "<<BAD>>");
}

fn maVecHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    _ = req;
    const a: [60_000]u8 = @splat('A');
    const b: [60_000]u8 = @splat('B');
    const c: [60_000]u8 = @splat('C');
    try rw.setHeader("Content-Length", "180000");
    var parts = [_][]const u8{ &a, &b, &c };
    try rw.interface.writeVecAll(&parts);
}

fn maShutdownHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const io: *const std.Io = @ptrCast(@alignCast(req.context.?));
    try rw.upgrade("foo");
    const conn = req.upgraded(rw) orelse return error.UpgradeLost;
    conn.shutdown();
    try sleepMs(io.*, 2000);
}

test "integration: the head deadline ends with the head" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{
        .handler = maBodyEchoHandler,
        .read_timeout_ms = 20_000,
        .read_header_timeout_ms = 100,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [512]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nConnection: close\r\n\r\n");
    try sw.interface.flush();
    try sleepMs(io, 350);
    try sw.interface.writeAll("abcd");
    try sw.interface.flush();
    var got_buf: [512]u8 = undefined;
    var w: Writer = .fixed(&got_buf);
    _ = sr.interface.streamRemaining(&w) catch {};
    try testing.expectEqualStrings("HTTP/1.1 200 OK", w.buffered()[0..@min(15, w.buffered().len)]);
    try testing.expect(std.mem.endsWith(u8, w.buffered(), "abcd"));
}

test "integration: response writes do not land on the request head's buffer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{ .handler = maBufferHandler, .read_timeout_ms = 20_000 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    var wire_buf: [1400]u8 = undefined;
    var xbig: [1000]u8 = undefined;
    for (&xbig, 0..) |*ch, i| ch.* = 'a' + @as(u8, @intCast(i % 26));
    const wire = try std.fmt.bufPrint(&wire_buf, "GET /x HTTP/1.1\r\nHost: t\r\nConnection: close\r\nX-Big: {s}\r\n\r\n", .{xbig});
    var buf: [32 * 1024]u8 = undefined;
    const got = timedExchange(io, &server, wire, &buf) catch |err| return testkit.loopbackSkip("loopback exchange failed ({t})", .{err});
    try testing.expectEqualStrings("HTTP/1.1 200 OK", got.got[0..@min(15, got.got.len)]);
    try testing.expect(std.mem.find(u8, got.got, "<<OK>>") != null);
}

test "integration: a vectored body of three large parts arrives whole and in order" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{ .handler = maVecHandler, .read_timeout_ms = 20_000 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    const big = try testing.allocator.alloc(u8, 200_000);
    defer testing.allocator.free(big);
    const got = timedExchange(io, &server, "GET /v HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", big) catch |err|
        return testkit.loopbackSkip("loopback exchange failed ({t})", .{err});
    const body_at = std.mem.find(u8, got.got, "\r\n\r\n").? + 4;
    try testing.expectEqual(@as(usize, 180_000), got.got.len - body_at);
    try testing.expectEqual(@as(usize, 60_000), std.mem.count(u8, got.got[body_at..], "A"));
    try testing.expectEqual(@as(usize, 60_000), std.mem.count(u8, got.got[body_at..], "B"));
    try testing.expectEqual(@as(usize, 60_000), std.mem.count(u8, got.got[body_at..], "C"));
}

test "integration: Upgraded.shutdown ends the socket at once, not when the handler returns" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var io_copy = io;
    var server = init(io, testing.allocator, .{ .handler = maShutdownHandler, .context = &io_copy, .read_timeout_ms = 20_000 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    var buf: [1024]u8 = undefined;
    const got = timedExchange(io, &server, "GET /s HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n", &buf) catch |err|
        return testkit.loopbackSkip("loopback exchange failed ({t})", .{err});
    try testing.expectEqualStrings("HTTP/1.1 101 ", got.got[0..@min(13, got.got.len)]);
    if (got.ms >= 1500) {
        std.debug.print("EOF came after {d} ms\n", .{got.ms});
        return error.ShutdownTooLate;
    }
}

fn maFlushHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    _ = req;
    try rw.writeAll("x");
    try rw.flush(); // the head goes out now
}

fn maConnRec(ctx: ?*anyopaque, _: ?net.IpAddress, state: ConnState) void {
    const c: *[4]std.atomic.Value(u32) = @ptrCast(@alignCast(ctx.?));
    _ = c[@backingInt(state)].fetchAdd(1, .monotonic);
}

test "mutation-a: keep-alives off puts Connection: close on a head the handler flushes early, and a request is one new/closed pair" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var counts: [4]std.atomic.Value(u32) = .{ .init(0), .init(0), .init(0), .init(0) };
    var server = init(io, testing.allocator, .{
        .handler = maFlushHandler,
        .read_timeout_ms = 20_000,
        .on_conn_state = maConnRec,
        .on_conn_state_ctx = &counts,
    });
    defer server.deinit();
    server.setKeepAlivesEnabled(false);
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    var buf: [1024]u8 = undefined;
    const got = timedExchange(io, &server, "GET /f HTTP/1.1\r\nHost: t\r\n\r\n", &buf) catch |err|
        return testkit.loopbackSkip("loopback exchange failed ({t})", .{err});
    try testing.expect(std.mem.find(u8, got.got, "Connection: close\r\n") != null);
    try waitNoConns(io, &server);
    try testing.expectEqual(@as(u32, 1), counts[@backingInt(ConnState.new)].load(.monotonic));
    try testing.expectEqual(@as(u32, 1), counts[@backingInt(ConnState.closed)].load(.monotonic));
}

test "mutation-a: a handler failing after its head went out is reported with status 0; writeError and tunnel refuse a sent head untouched" {
    var rec: MaErrRec = .{};
    var out_buf: [4096]u8 = undefined;
    _ = maServeHooked(maFailAfterHead, "GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &out_buf, &rec);
    try testing.expectEqual(@as(u32, 1), rec.n);
    try testing.expectEqual(ErrorKind.handler_failed, rec.kind);
    try testing.expectEqual(@as(u16, 0), rec.status);

    var in: Reader = .fixed("");
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .tunnelable = true, .upgrade_in = &in });
    try rw.setHeader("Content-Length", "10");
    try rw.writeAll("abc");
    try rw.flush();
    try testing.expect(rw.headSent());
    const before = out.buffered().len;
    try testing.expectError(error.HeadersSent, rw.tunnel(200));
    try testing.expectEqual(before, out.buffered().len);
    try testing.expectError(error.HeadersSent, rw.writeError(400, "no"));
    try testing.expectEqual(@as(?u64, 10), rw.declared_len);

    // HEAD with a declared length that streams: the head carries it.
    var out2: Writer = .fixed(&out_buf);
    var rw2: ResponseWriter = .init(&out2, &body_buf, &chunk_buf, .{ .head_request = true });
    try rw2.setHeader("Content-Length", "100");
    try rw2.writeAll("abc");
    try rw2.flush();
    try testing.expect(std.mem.find(u8, out2.buffered(), "Content-Length: 100\r\n") != null);
}

test "mutation-a: bind clears a stale bind error" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var server = init(threaded.io(), testing.allocator, .{ .handler = testHandler });
    defer server.deinit();
    server.last_bind_error = "stale";
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    try testing.expect(server.last_bind_error == null);
}

fn maContinueHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    var buf: [16]u8 = undefined;
    const n = try req.reader().readSliceShort(&buf);
    try rw.writeAll(buf[0..n]);
}

fn maUpWriteHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    try rw.upgrade("foo");
    const conn = req.upgraded(rw) orelse return error.UpgradeLost;
    const chunk: [64 * 1024]u8 = @splat('w');
    for (0..128) |_| try conn.writer.writeAll(&chunk);
    try conn.writer.flush();
}

const relayed_long: [6000]u8 = @splat('d');

fn relayedTrailersHandler(req: *Request, rw: *ResponseWriter) anyerror!void {
    const fields = [_]http.Header{
        .{ .name = "x-sum", .value = "0" },
        .{ .name = "Content-Length", .value = "3" }, // may not be there
        .{ .name = "x-sum", .value = " 1 " },
        .{ .name = "x-long", .value = &relayed_long }, // over `header_copy_bytes`
    } ++ @as([max_response_trailers]http.Header, @splat(.{ .name = "m", .value = "v" }));
    if (std.mem.eql(u8, req.path, "/length")) {
        try rw.setHeader("Content-Length", "2");
        try rw.writeAll("ok");
        return testing.expectError(error.TrailersUnsupported, rw.endWithTrailers(&fields));
    }
    if (std.mem.eql(u8, req.path, "/announced")) try rw.declareTrailer("X-First");
    try rw.writeAll("ok");
    if (std.mem.eql(u8, req.path, "/late")) try rw.flush();
    for ([_]http.Header{ .{ .name = "x-sum", .value = "a\nb" }, .{ .name = "x sum", .value = "1" } }) |bad|
        try testing.expectError(error.InvalidHeader, rw.endWithTrailers(&.{ fields[0], bad }));
    if (std.mem.eql(u8, req.path, "/announced")) try rw.setTrailer("X-First", "f");
    try rw.endWithTrailers(&fields);
    try testing.expectError(error.TrailersUnsupported, rw.endWithTrailers(&fields));
}

test "endWithTrailers: any number of fields, each as often as it comes, without a `Trailer` line, where there is a trailer section" {
    const all = "x-sum: 0\r\nx-sum: 1\r\nx-long: " ++ relayed_long ++ "\r\n" ++ comptime strRepeat("m: v\r\n", max_response_trailers) ++ "\r\n";
    for ([_]struct { path: []const u8, head: []const u8, tail: []const u8 }{
        .{ .path = "/", .head = "", .tail = "\r\nok\r\n0\r\n" ++ all },
        .{ .path = "/late", .head = "", .tail = "\r\nok\r\n0\r\n" ++ all },
        .{ .path = "/announced", .head = "Trailer: X-First\r\n", .tail = "0\r\nX-First: f\r\n" ++ all },
        .{ .path = "/length", .head = "Content-Length: 2\r\n", .tail = "\r\n\r\nok" },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c.path});
        var wire_buf: [128]u8 = undefined;
        const wire = try std.fmt.bufPrint(&wire_buf, "GET {s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{c.path});
        var handler_failed = false;
        const Note = struct {
            fn failed(ctx: ?*anyopaque, _: ErrorKind, _: ?anyerror, _: u16, _: ?net.IpAddress) void {
                @as(*bool, @ptrCast(@alignCast(ctx.?))).* = true;
            }
        };
        var rec = try httptest.record(testing.allocator, .{ .handler = relayedTrailersHandler, .on_error = Note.failed, .on_error_ctx = &handler_failed }, wire, .{});
        defer rec.deinit();
        const got = rec.raw;
        errdefer std.debug.print("{s}\n", .{got});
        try testing.expect(!handler_failed);
        try testing.expect(std.mem.endsWith(u8, got, c.tail));
        try testing.expect(std.mem.find(u8, got, c.head) != null);
        try testing.expectEqual(std.mem.startsWith(u8, c.head, "Trailer"), std.mem.find(u8, got, "\r\nTrailer:") != null);
    }
}

test "integration: 100 Continue reaches the client before it sends the body" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{ .handler = maContinueHandler, .read_timeout_ms = 1500 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [512]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n");
    try sw.interface.flush();
    const first = try sr.interface.take(25);
    try testing.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", first);
    try sw.interface.writeAll("abcd");
    try sw.interface.flush();
}

test "integration: an upgraded connection is exempt from the write stall timeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = init(io, testing.allocator, .{ .handler = maUpWriteHandler, .read_timeout_ms = 20_000, .write_timeout_ms = 100 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /u HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n");
    try sw.interface.flush();
    try sleepMs(io, 600); // the server's 8 MiB write stalls well past 100 ms
    var total: usize = 0;
    var sink_buf: [64 * 1024]u8 = undefined;
    var sink: Writer = .fixed(&sink_buf);
    while (true) {
        sink.end = 0;
        const n = sr.interface.stream(&sink, .limited(sink_buf.len)) catch break;
        total += n;
    }
    try testing.expect(total > 8 * 1024 * 1024);
}

const UpStall = struct {
    failed: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const state: *UpStall = @ptrCast(@alignCast(req.context.?));
        defer state.done.store(true, .release);
        try rw.upgrade("foo");
        const conn = req.upgraded(rw) orelse return error.UpgradeLost;
        conn.setWriteTimeout(150);
        // More than the two socket buffers of a loopback connection take.
        const chunk: [64 * 1024]u8 = @splat('w');
        for (0..512) |_| conn.writer.writeAll(&chunk) catch {
            state.failed.store(true, .release);
            return;
        };
    }
};

test "integration: an upgraded connection has a write stall timeout once its handler sets one" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var state: UpStall = .{};
    // The server's own bound is far away: the one that ends the write is the handler's.
    var server = init(io, testing.allocator, .{ .handler = UpStall.handler, .context = &state, .read_timeout_ms = 20_000, .write_timeout_ms = 60_000 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll("GET /u HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n");
    try sw.interface.flush();
    // Nothing is read: the handler's write stands, and is given up.
    var waited_ms: u32 = 0;
    while (!state.done.load(.acquire)) : (waited_ms += 10) {
        if (waited_ms > 10_000) return error.WriteNeverGivenUp;
        try sleepMs(io, 10);
    }
    try testing.expect(state.failed.load(.acquire));
    // What the buffers held is still there to read, and then the connection has ended: less than was to come.
    var total: usize = 0;
    var sink_buf: [64 * 1024]u8 = undefined;
    var sink: Writer = .fixed(&sink_buf);
    while (true) {
        sink.end = 0;
        const n = sr.interface.stream(&sink, .limited(sink_buf.len)) catch break;
        total += n;
    }
    try testing.expect(total < 512 * 64 * 1024);
}

/// A handler that upgrades, sets one of the two read clocks and reads an octet
/// at a time until a read fails.
const UpRead = struct {
    idle_ms: u32 = 0,
    deadline_ms: u32 = 0,
    /// Set the deadline, then take it away again before the first read.
    deadline_off: bool = false,
    octets: std.atomic.Value(u32) = .init(0),
    /// `nowNs` when the read failed; 0 until then.
    ended_ns: std.atomic.Value(u64) = .init(0),
    /// The deadline that was set is `deadline_ms` from a moment inside the call.
    deadline_exact: std.atomic.Value(bool) = .init(false),
    /// Of `run`: the client was so late with an octet that the idle bound may
    /// have passed meanwhile, and the run says nothing about its renewal.
    late: bool = false,
    /// What `on_error` heard: `.timed_out` with `error.ReadTimeout`, and
    /// anything else.
    read_timeouts: std.atomic.Value(u32) = .init(0),
    other_errors: std.atomic.Value(u32) = .init(0),
    /// The connection's summary says `.timed_out` in the phase `.idle`.
    summed_idle: std.atomic.Value(bool) = .init(false),

    fn heard(ctx: ?*anyopaque, kind: ErrorKind, err: ?anyerror, _: u16, _: ?net.IpAddress) void {
        const state: *UpRead = @ptrCast(@alignCast(ctx.?));
        const read = kind == .timed_out and err != null and err.? == error.ReadTimeout;
        _ = (if (read) &state.read_timeouts else &state.other_errors).fetchAdd(1, .release);
    }

    fn closed(ctx: ?*anyopaque, summary: ConnSummary) void {
        const state: *UpRead = @ptrCast(@alignCast(ctx.?));
        const phase = summary.timeout_phase orelse return;
        if (summary.end == .timed_out and phase == .idle) state.summed_idle.store(true, .release);
    }

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const state: *UpRead = @ptrCast(@alignCast(req.context.?));
        const io = req.control.?.server.io;
        defer state.ended_ns.store(nowNs(io), .release);
        try rw.upgrade("foo");
        const conn = req.upgraded(rw) orelse return error.UpgradeLost;
        try conn.writer.flush();
        if (state.idle_ms != 0) conn.setReadTimeout(state.idle_ms);
        if (state.deadline_ms != 0) {
            const before = nowNs(io);
            conn.setReadDeadline(state.deadline_ms);
            const set = req.control.?.tr.?.deadline_ns;
            const span = @as(u64, state.deadline_ms) * std.time.ns_per_ms;
            state.deadline_exact.store(set >= before + span and set <= nowNs(io) + span, .release);
        }
        if (state.deadline_off) conn.setReadDeadline(0);
        while (true) {
            _ = conn.reader.takeByte() catch return;
            _ = state.octets.fetchAdd(1, .monotonic);
        }
    }

    /// Upgrades over a new connection, sends `octets` octets `gap_ms` apart
    /// and then nothing. Returns how long after the last octet (the request
    /// when there was none) the handler's read failed, in ms, or null when it
    /// had not failed `wait_ms` after it.
    fn run(state: *UpRead, octets: u32, gap_ms: u32, wait_ms: u32) !?u64 {
        var threaded = std.Io.Threaded.init(testing.allocator, .{});
        defer threaded.deinit();
        const io = threaded.io();
        // The server's own bounds are far away: what ends the read is the handler's.
        var server = init(io, testing.allocator, .{
            .handler = UpRead.handler,
            .context = state,
            .read_timeout_ms = 20_000,
            .request_timeout_ms = 20_000,
            .write_timeout_ms = 20_000,
            .on_error = UpRead.heard,
            .on_error_ctx = state,
            .on_conn_closed = UpRead.closed,
            .on_conn_closed_ctx = state,
        });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        defer stream.close(io);
        var rbuf: [512]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        // Each time is taken before the octets go out, so what is measured is
        // never shorter than what the server's clock saw, however late this
        // thread runs.
        var last_ns = nowNs(io);
        try sw.interface.writeAll("GET /u HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n");
        try sw.interface.flush();
        _ = try sr.interface.takeDelimiterInclusive('\n'); // the 101 is out
        for (0..octets) |_| {
            try sleepMs(io, gap_ms);
            const now = nowNs(io);
            // Two thirds of the bound between two octets (the first: since
            // before the request) is a machine too busy for this measure.
            if (state.idle_ms != 0 and (now - last_ns) / std.time.ns_per_ms >= state.idle_ms * 2 / 3) state.late = true;
            last_ns = now;
            sw.interface.writeAll("x") catch break;
            sw.interface.flush() catch break;
        }
        var waited_ms: u32 = 0;
        while (state.ended_ns.load(.acquire) == 0) : (waited_ms += 5) {
            if (waited_ms > wait_ms) return null;
            try sleepMs(io, 5);
        }
        if (!state.late) try testing.expectEqual(octets, state.octets.load(.acquire));
        return (state.ended_ns.load(.acquire) -| last_ns) / std.time.ns_per_ms;
    }
};

test "integration: an upgraded connection has an idle bound once its handler sets one, and every octet renews it" {
    // Five octets 120 ms apart: 600 ms of a connection whose bound is 300 ms.
    // It ends 300 ms after the last of them (the reaper's tick is 100 ms here).
    var state: UpRead = .{ .idle_ms = 300 };
    const after_ms = (try state.run(5, 120, 10_000)) orelse return error.ReadNeverGivenUp;
    // What ended it is told as a read that timed out on a connection with no
    // request in hand: not as a request's body, which is long over.
    try testing.expectEqual(@as(u32, 1), state.read_timeouts.load(.acquire));
    try testing.expectEqual(@as(u32, 0), state.other_errors.load(.acquire));
    try testing.expect(state.summed_idle.load(.acquire));
    if (state.late) return;
    try testing.expect(after_ms >= 250);
}

test "integration: an upgraded connection's read deadline ends it whatever the client sends, and 0 takes it away" {
    // Octets 60 ms apart would renew any idle bound; the deadline of 300 ms
    // from the upgrade is not renewed. The client's sixth octet or so is
    // never read, so the count is not looked at here.
    {
        var state: UpRead = .{ .deadline_ms = 300 };
        var threaded = std.Io.Threaded.init(testing.allocator, .{});
        defer threaded.deinit();
        const io = threaded.io();
        var server = init(io, testing.allocator, .{ .handler = UpRead.handler, .context = &state, .read_timeout_ms = 20_000, .request_timeout_ms = 20_000, .write_timeout_ms = 20_000 });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        defer stream.close(io);
        var rbuf: [512]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        // Taken before the request goes out: the deadline was set later.
        const from_ns = nowNs(io);
        try sw.interface.writeAll("GET /u HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n");
        try sw.interface.flush();
        _ = try sr.interface.takeDelimiterInclusive('\n');
        var sent: u32 = 0;
        while (state.ended_ns.load(.acquire) == 0) : (sent += 1) {
            if (sent > 100) return error.ReadNeverGivenUp; // 6 s
            sw.interface.writeAll("x") catch break;
            sw.interface.flush() catch break;
            try sleepMs(io, 60);
        }
        var waited_ms: u32 = 0;
        while (state.ended_ns.load(.acquire) == 0) : (waited_ms += 5) {
            if (waited_ms > 5_000) return error.ReadNeverGivenUp;
            try sleepMs(io, 5);
        }
        const after_ms = (state.ended_ns.load(.acquire) -| from_ns) / std.time.ns_per_ms;
        try testing.expect(after_ms >= 250);
        // The deadline is 300 ms from the call, to the nanosecond of a moment
        // inside it: no elapsed time is asked to have stayed short.
        try testing.expect(state.deadline_exact.load(.acquire));
    }
    // Set and taken away again: nothing ends the read of a silent client.
    {
        var state: UpRead = .{ .deadline_ms = 100, .deadline_off = true };
        try testing.expectEqual(@as(?u64, null), try state.run(1, 50, 600));
        try testing.expectEqual(@as(u32, 0), state.read_timeouts.load(.acquire));
        try testing.expect(!state.summed_idle.load(.acquire));
    }
    // And no clock at all is how an upgraded connection begins.
    {
        var state: UpRead = .{};
        try testing.expectEqual(@as(?u64, null), try state.run(1, 50, 600));
    }
}

// ── a response that lost something, and what it keeps (mutation 2026-12-28) ──

/// A transport that takes what it is given until `broken`, unbuffered.
const Switchable = struct {
    broken: bool = false,
    got: [4096]u8 = undefined,
    len: usize = 0,
    interface: Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const s: *Switchable = @alignCast(@fieldParentPtr("interface", w));
        if (s.broken) return error.WriteFailed;
        var n: usize = 0;
        for (data, 1..) |bytes, i| for (0..if (i == data.len) splat else 1) |_| {
            if (s.len + bytes.len > s.got.len) return error.WriteFailed;
            @memcpy(s.got[s.len..][0..bytes.len], bytes);
            s.len += bytes.len;
            n += bytes.len;
        };
        return n;
    }

    fn wire(s: *const Switchable) []const u8 {
        return s.got[0..s.len];
    }
};

test "a chunked response that lost octets never gets its last chunk, though the transport takes octets again" {
    var out: Switchable = .{};
    var body_buf: [16]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out.interface, &body_buf, &chunk_buf, .{});
    try rw.writeAll("a");
    rw.detach();
    try rw.flush();
    try testing.expect(rw.staysOpen());
    out.broken = true;
    const lost: [64]u8 = @splat('b');
    try testing.expectError(error.WriteFailed, rw.writeAll(&lost));
    // Nothing can be pushed behind a gap.
    try testing.expect(!rw.staysOpen());
    out.broken = false;
    try testing.expectError(error.WriteFailed, rw.end());
    try testing.expect(std.mem.find(u8, out.wire(), "0\r\n\r\n") == null);
}

test "a detached response that the handler ended does not stay open" {
    var out: Switchable = .{};
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out.interface, &body_buf, &chunk_buf, .{});
    try rw.writeAll("a");
    rw.detach();
    try testing.expect(rw.staysOpen());
    try rw.end();
    try testing.expect(!rw.staysOpen());
}

test "an interim head that did not go out whole ends the connection with its response" {
    var out: Switchable = .{ .broken = true };
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out.interface, &body_buf, &chunk_buf, .{});
    try testing.expect(!rw.connectionMustClose());
    try testing.expectError(error.WriteFailed, rw.sendInterim(103, &.{}));
    try testing.expect(rw.connectionMustClose());
}

test "an upgrade refused for want of header room leaves the room as it was" {
    var out: Switchable = .{};
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out.interface, &body_buf, &chunk_buf, .{ .upgradable = true });
    // 20 octets of the copy store are left: `Connection: Upgrade` fits,
    // `Upgrade: websocket` behind it does not.
    const fill: [header_copy_bytes - 6 - 20]u8 = @splat('f');
    try rw.setHeader("X-Fill", &fill);
    try testing.expectError(error.HeaderBytesExhausted, rw.upgrade("websocket"));
    try rw.setHeader("X-Abcdefg", "123456789");
}

test "a 101 that did not go out whole leaves no response to answer with" {
    var out_buf: [10]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .upgradable = true });
    try testing.expectError(error.WriteFailed, rw.upgrade("websocket"));
    try testing.expect(rw.connectionMustClose());
}

test "a tunnel head the stream refused leaves the response for another answer" {
    const Sink = struct {
        heads: u32 = 0,
        status: u16 = 0,

        fn put(_: *anyopaque, _: []const u8, _: []const u8) Writer.Error!void {}
        fn head(ctx: *anyopaque, status: u16, _: bool, _: ?u64) Writer.Error!void {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            s.heads += 1;
            if (s.heads == 1) return error.WriteFailed;
            s.status = status;
        }
        fn tunnel(_: *anyopaque) void {}
    };
    var sink: Sink = .{};
    var out: Switchable = .{};
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out.interface, &body_buf, &chunk_buf, .{
        .upgradable = true,
        .field_sink = .{ .ctx = &sink, .put = Sink.put, .head_done = Sink.head, .tunnel = Sink.tunnel },
    });
    try rw.setHeader("X-Kept", "1");
    try testing.expectError(error.WriteFailed, rw.upgrade("websocket"));
    rw.setStatus(400);
    try rw.writeAll("no");
    try rw.end();
    try testing.expectEqual(@as(u16, 400), sink.status);
    try testing.expectEqualStrings("no", out.wire());
}

test "a response that failed at its end and was reset takes a body again" {
    var out: Switchable = .{};
    var body_buf: [16]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out.interface, &body_buf, &chunk_buf, .{});
    try rw.declareTrailer("x-sum");
    rw.setStatus(204); // no trailer section: `end` cannot keep the promise
    try testing.expect(std.meta.isError(rw.end()));
    try rw.reset();
    const body: [64]u8 = @splat('r');
    try rw.writeAll(&body);
    try rw.end();
    try testing.expect(std.mem.find(u8, out.wire(), &body) != null);
}

test "a 2xx to CONNECT is not compressed: what follows its head is no representation" {
    const gz = try testing.allocator.create(GzipScratch);
    defer testing.allocator.destroy(gz);
    var out: Switchable = .{};
    var body_buf: [2048]u8 = undefined;
    var chunk_buf: [32]u8 = undefined;
    var rw: ResponseWriter = .init(&out.interface, &body_buf, &chunk_buf, .{
        .tunnelable = true,
        .compression = .{},
        .gzip_scratch = gz,
        .accept_gzip = true,
    });
    try rw.setHeader("Content-Type", "text/plain");
    const body: [1500]u8 = @splat('c');
    try rw.writeAll(&body);
    try rw.end();
    try testing.expect(std.mem.find(u8, out.wire(), "Content-Encoding") == null);
    try testing.expect(std.mem.endsWith(u8, out.wire(), &body));
}

test "a socket `endServing` shut ended its connection in order" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s = Server.init(io, testing.allocator, .{ .handler = testHandler });
    defer s.deinit();
    var listener = try cancelListener(io);
    defer listener.deinit(io);
    var pair = try SilentPeer.open(io, &listener);
    defer pair.close(io);
    var buf: [64]u8 = undefined;
    var sr = pair.conn.reader(io, buf[0..0]);
    var sw = pair.conn.writer(io, &.{});
    var tr: TimeoutReader = .init(&sr, io, null, 0, 0, &buf);
    var tw: TimeoutWriter = .init(&sw, io, null, 0, &.{});
    sr.err = error.ConnectionResetByPeer;
    try testing.expectEqual(ConnEnd.errored, s.connEnd(&tr, &tw));
    s.endServing();
    try testing.expectEqual(ConnEnd.normal, s.connEnd(&tr, &tw));
}

fn askForMore(t: *TimeoutReader, w: *Writer, asked: *u32) Reader.StreamError!?usize {
    return t.readOrAsk(w, .unlimited, .{ .ctx = asked, .wanted = probeWanted, .ask = probeAsk });
}

fn probeWanted(_: *anyopaque) bool {
    return true;
}

fn probeAsk(ctx: *anyopaque) bool {
    const n: *u32 = @ptrCast(@alignCast(ctx));
    n.* += 1;
    return true;
}

test "cancel: a canceled wait that would have asked the peer asks nobody" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try cancelListener(io);
    defer server.deinit(io);
    var pair = try SilentPeer.open(io, &server);
    defer pair.close(io);

    var buf: [64]u8 = undefined;
    var sr = pair.conn.reader(io, buf[0..0]);
    var tr: TimeoutReader = .init(&sr, io, null, 5000, 0, &buf);
    var dest: [64]u8 = undefined;
    var w: Writer = .fixed(&dest);
    var asked: u32 = 0;

    var fut = try io.concurrent(askForMore, .{ &tr, &w, &asked });
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.ReadFailed, fut.cancel(io));
    try testing.expect(tr.canceled);
    try testing.expectEqual(@as(u32, 0), asked);
}

test "a deadline that is here asks the peer nothing and waits for nothing more" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var listener = try cancelListener(io);
    defer listener.deinit(io);
    var pair = try SilentPeer.open(io, &listener);
    defer pair.close(io);
    var buf: [64]u8 = undefined;
    var sr = pair.conn.reader(io, buf[0..0]);
    var tr: TimeoutReader = .init(&sr, io, null, 50, 0, &buf);
    tr.deadline_ns = 1;
    var dest: [64]u8 = undefined;
    var w: Writer = .fixed(&dest);
    var asked: u32 = 0;
    try testing.expectEqual(@as(?usize, null), try askForMore(&tr, &w, &asked));
    try testing.expectEqual(@as(u32, 0), asked);
}

test "on_conn_closed: a client that never sends its PROXY header or its ClientHello timed out" {
    if (!tls_enabled) return error.SkipZigTest;
    const tlsserver = @import("tlsserver");
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const trusted = [_]netaddr.Prefix{netaddr.parsePrefix("127.0.0.0/8").?};
    var pair: tlsserver.keys.CertKeyPair = undefined;
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(3);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    for ([_]bool{ false, true }) |tls| {
        var rec: SummaryRec = .{};
        var server = init(io, testing.allocator, .{
            .handler = testHandler,
            .proxy_protocol = if (tls) null else .{ .trusted = &trusted },
            .tls = if (tls) .{ .config = &cfg } else null,
            .read_timeout_ms = 100,
            .on_conn_closed = SummaryRec.record,
            .on_conn_closed_ctx = &rec,
        });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        defer stream.close(io);
        var rbuf: [64]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        _ = sr.interface.discardRemaining() catch {};
        try waitNoConns(io, &server);
        try testing.expectEqual(ConnEnd.timed_out, rec.sum.end);
    }
}
