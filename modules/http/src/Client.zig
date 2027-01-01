// SPDX-License-Identifier: MIT

//! HTTP/1.1 client over TCP + TLS.
//!
//! One `Client` is a lightweight config + lazily-loaded CA bundle + a
//! keyed idle-connection `Pool` (`Options.pool`, on by default). A request
//! first asks the pool for a warm connection to the target origin
//! (`scheme`/`host`/`port`); on a miss it dials fresh. A connection returns
//! to the pool on `Response.deinit`/`Upload.finish` *only* when the
//! response left it in a clean, fully-drained, keep-alive-eligible state
//! (see `Conn.keep_alive_eligible` / `isBodyDrained`) — anything else
//! (`Connection: close`, an HTTP/1.0 response without an explicit
//! `keep-alive`, a `101` upgrade, a body that was not read to completion, or
//! any read/write error) is closed instead, never pooled. Set
//! `Options.pool.enabled = false` for the old one-shot-per-request
//! behavior (`Connection: close` on every request, exactly as before).
//! Streaming both directions: response bodies are exposed as a
//! `std.Io.Reader` (chunked and Content-Length framing decoded on the fly),
//! request bodies can be streamed via `requestStreaming` (fixed length or
//! chunked), so bodies larger than memory never get buffered.
//!
//! ⚠ Sandboxes. The blocking phases of a request — name resolution +
//! `connect`, the TLS handshake, the response-head read — run on a task of
//! the `Io` (`runBounded`: the only way std 0.16 can put a deadline on
//! them), i.e. on one of `std.Io.Threaded`'s pool threads, not on the
//! thread that called `request`. A per-thread confinement (Landlock,
//! `setuid`, seccomp) applied after that pool started does not cover it.
//! Make the `Io` after the sandbox, or set `Options.inline_blocking` (which
//! also bypasses `std.Io.net.HostName.connect`: that one starts the lookup
//! and every connect as tasks of its own). The
//! CA bundle is read from the filesystem on the first HTTPS request; load it
//! before confining with `loadCaBundle` or a shared `CaBundle`.
//!
//! Implementation notes: TLS via `std.crypto.tls` (never `std.http.Client`),
//! hostname resolution via `std.Io.net.HostName` (to be swapped for the
//! `dns` module when it lands), URL/host splitting via `netaddr`.
//!
//! Timeout model. Neither timeout is enforced by the socket layer — std
//! 0.16.0 has no per-read deadline and panics on `ConnectOptions.timeout`
//! (see `runBounded`). Both are enforced the only way std allows: the
//! blocking phase runs on a concurrent task, and blowing the deadline
//! *cancels* it, which interrupts the syscall it is parked in.
//!
//!   * `connect_timeout_ms` bounds name resolution + `connect`
//!     (`connectStream`).
//!   * `total_timeout_ms` bounds a whole `request` — every redirect hop, the
//!     TLS handshake and the response-head read included — and, separately,
//!     an `Upload.finish`.
//!
//!   * `body_read_timeout_ms` (client and per request, off by default) is a
//!     stall limit on the socket reads of a streamed response body; every
//!     read that returns restarts it. No task: the read is an `std.Io` batch
//!     with a timeout.
//!
//! What is NOT bounded, deliberately and not for want of a mechanism:
//!   * the total time of reading a response body through `Response.reader`.
//!     The caller drives those reads and decides how long a slow trickle is
//!     acceptable — `Response.readAllAllocTimeout` reads a whole body under a
//!     deadline; `body_read_timeout_ms` only bounds a silent peer.
//!   * `H2Session` (`connectH2c`/`connectH2Over`) past the dial. Its dial
//!     gets `connect_timeout_ms` like any other, but the multiplexed session
//!     that follows has no single "the request" to bound — `h2_client` pumps
//!     one socket on behalf of every in-flight stream.
//!   * anything at all when the `Io` cannot supply a unit of concurrency
//!     (a single-threaded build; a `Threaded` at its `concurrent_limit`).
//!     There is then nothing to cancel, so the phase runs on the caller's
//!     thread exactly as it did before and only the between-phase deadline
//!     checks apply. Both option doc comments say so.
//!
//! HTTP/2 (Phase 3.2, opt-in): `connectH2c` opens a **cleartext h2c**
//! connection via prior knowledge (RFC 9113 §3.3) and returns an
//! `H2Session` that multiplexes any number of requests over that one
//! connection (the `h2_client` engine over this client's socket plumbing).
//! The h1 `request` path is byte-for-byte unchanged — h2 is strictly
//! opt-in. For h2 over TLS, `connectH2Over` (Phase 3.3) is the
//! bring-your-own-TLS seam: establish the TLS connection with your own
//! library offering `http.alpn_offer`, and when ALPN negotiated "h2"
//! (`http.protocolFromAlpn`, RFC 7301; RFC 9113 §3.3) hand the plaintext
//! reader/writer over — the same `H2Session` drives it, transport owned by
//! the caller.
//!
//! h2 pooling seam (`connectH2c`/`connectH2Over`; the ALPN path,
//! `Options.http2`, shares its pooled connections between concurrent
//! requests — see there): an `H2Session` already multiplexes every request over
//! its ONE connection — that IS h2's pooling, so the h1 idle `Pool` below
//! does not apply to it and never touches `H2Session`/`connectH2c`/
//! `connectH2Over` (checking an h2 connection in/out exclusively per
//! request the way h1 does would defeat multiplexing). What is missing is
//! *reuse across calls to `connectH2c`* (each call dials a fresh h2c
//! connection); a caller that wants that today just keeps its own
//! `*H2Session` around and issues many `request`s on it — which is the
//! natural h2 usage pattern anyway. Pooling *many* h2 sessions per origin
//! (for parallelism beyond one connection's flow-control window) is a
//! documented non-goal of this pass, not a half-implementation: it would
//! need its own checkout policy (least-loaded session, not idle/warm), which
//! is different enough from the h1 `Pool` to deserve its own design rather
//! than a bolt-on.

const std = @import("std");
const dl = @import("deadline");
const testkit = @import("testkit");
const netaddr = @import("netaddr");
const http = @import("root.zig");
const h1 = @import("h1.zig");
const h2_client = @import("h2_client.zig");
const hpack = @import("hpack.zig");
const bufpool = @import("bufpool.zig");
const wiping = @import("zeroize.zig");
const zeroize = wiping.zeroize;
const gzip = @import("gzip.zig");
const crc32 = @import("crc32");
const net = std.Io.net;
// std's TLS client, with the server chain verified by RFC 5280: std checks
// no basicConstraints (ziglang/zig #35877), so any certificate holder could
// impersonate any host to it. Same API as `std.crypto.tls`.
const tls = @import("tlsclient");

/// Shared, bounded slab pool for client connection buffers (see
/// `bufpool.BufferPool` and `Options.buffer_pool`).
pub const BufferPool = bufpool.BufferPool;

const client_proxy = @import("client_proxy.zig");
/// Outbound proxy settings (`Options.proxy`); see `client_proxy.zig`.
pub const Proxy = client_proxy.Proxy;

/// A client-side cookie store (Go's `http.CookieJar`), `Options.cookie_jar`:
/// asked for the cookies of every request this client writes, redirect hops
/// included, and handed the head of every response it reads, so it can take
/// the `Set-Cookie` fields. `cookies.Jar.cookieJar()` is one. Both calls may
/// come from several threads at once.
pub const CookieJar = struct {
    ctx: *anyopaque,
    /// Write `prefix` and then the `Cookie` value for a request to `url`
    /// (`a=1; b=2`); write nothing at all and return false when no cookie
    /// applies.
    write_cookies: *const fn (ctx: *anyopaque, url: http.Url, w: *std.Io.Writer, prefix: []const u8) std.Io.Writer.Error!bool,
    /// Take what a response to `url` says (its `Set-Cookie` fields).
    store: *const fn (ctx: *anyopaque, url: http.Url, head: *const h1.ResponseHead) void,
};

const Client = @This();

io: std.Io,
gpa: std.mem.Allocator,
options: Options,
ca_bundle: std.crypto.Certificate.Bundle,
ca_lock: std.Io.RwLock,
ca_scanned: bool,
pool: Pool,
/// Lifetime count of fresh dials (pool misses + pooling disabled +
/// stale-connection retries). Diagnostics/metrics and the main reuse proof
/// in tests — a steady count across repeated same-origin requests means
/// the pool is doing its job.
dial_count: std.atomic.Value(usize) = .init(0),

/// A CA bundle with its own lock, loadable once and shareable between
/// clients (`Options.shared_ca`). All methods are thread-safe.
pub const CaBundle = struct {
    bundle: std.crypto.Certificate.Bundle = .empty,
    lock: std.Io.RwLock = .init,
    scanned: bool = false,

    /// Scan the system CA store, once; later calls return at once. Call it
    /// before confining the process if the store will be unreadable after.
    pub fn load(ca: *CaBundle, gpa: std.mem.Allocator, io: std.Io) Error!void {
        return loadCa(gpa, io, &ca.lock, &ca.bundle, &ca.scanned);
    }

    pub fn deinit(ca: *CaBundle, gpa: std.mem.Allocator) void {
        ca.bundle.deinit(gpa);
        ca.* = undefined;
    }
};

pub const Options = struct {
    /// Budget for one dial — name resolution plus `connect` — after which
    /// the dial fails with `error.Timeout`; 0 = unbounded. Applies to every
    /// fresh dial (a pool hit does not dial, so it does not spend this).
    ///
    /// Enforced by canceling the task the connect is blocked in, NOT by
    /// `ConnectOptions.timeout`, which std 0.16.0 panics on — see
    /// `connectStream`. The one hole: when the `Io` has no unit of
    /// concurrency to give (single-threaded build, or a `Threaded` already at
    /// its `concurrent_limit`), the dial runs on the calling thread with
    /// nothing able to interrupt it, and this budget does not apply.
    connect_timeout_ms: u32 = 5000,
    /// Whole-exchange budget for a `request` (all redirect hops) or an
    /// `Upload.finish`, after which it fails with `error.Timeout`; 0 =
    /// unbounded. Covers the dial, the TLS handshake and the response-head
    /// read — everything up to the point the `Response` is handed back.
    ///
    /// It does NOT cover reading the response body: `Response.reader` is
    /// pulled by the caller, so a budget there would be a budget on the
    /// caller (a silent peer is `body_read_timeout_ms`). Enforced by cancelation, with the same
    /// no-concurrency-available hole as `connect_timeout_ms`.
    total_timeout_ms: u32 = 30000,
    /// Stall limit for a STREAMED response body: every read of the socket
    /// after the head (the body, a chunked body's trailer section, the wait
    /// for the close of an until-close body) may block at most this long;
    /// each read that returns restarts the clock (reqwest's `read_timeout`),
    /// so a peer that trickles is not cut off, one that goes silent is. A
    /// stalled read ends in `error.ReadFailed` from `Response.reader()` and
    /// `Response.readFailure` names it `error.Timeout`; the connection is
    /// closed, never pooled. 0 (default) = no limit. Overridden per request
    /// by `RequestOptions.body_read_timeout_ms`. Over h2 (`Options.http2`)
    /// the limit is the STREAM's own: nothing at all (a head, DATA or
    /// trailer frame) arriving on that stream for the limit cancels it
    /// (RST_STREAM CANCEL); the other streams and the connection carry on,
    /// and other streams' traffic does not keep a stalled one alive. The
    /// head is bounded by
    /// `total_timeout_ms` and is not covered; neither is an upgraded (101)
    /// connection. Needs no task: the read is a `std.Io` batch with a
    /// timeout (a poll), so it also works with `inline_blocking`; an `Io`
    /// that cannot do that reads unbounded.
    body_read_timeout_ms: u32 = 0,
    /// Redirect-following cap (`error.TooManyRedirects` beyond it).
    max_redirects: u8 = 10,
    tls: TlsOptions = .{},
    /// Plaintext read buffer; also bounds a single response head line.
    /// Must be >= 1: `Client.init` panics with a message on 0 (std's
    /// `Reader.fillMore`/`peekGreedy` assert a non-empty buffer).
    read_buffer_size: usize = 16 * 1024,
    /// Plaintext write buffer.
    write_buffer_size: usize = 4 * 1024,
    /// Upper bound for a whole response head (status line + headers).
    max_head_bytes: usize = 16 * 1024,
    /// Client-wide `User-Agent`, sent on every request **on both protocols**:
    /// the h1 head writer emits it, and `connectH2c` hands it to the h2
    /// session as its connection-wide default (`h2_client.Options.user_agent`)
    /// so the same option means the same thing over h2c. A per-request
    /// `user-agent` in `RequestOptions.headers` overrides it — on h1 the name
    /// is matched case-insensitively, and on h2 likewise, even though the name
    /// goes on that wire lowercased (RFC 9113 §8.2.1). Borrowed, not copied:
    /// it must outlive the `Client`. On the BYO-TLS h2 path
    /// (`connectH2Over`) there is no `Client` to read this from, so set
    /// `h2_client.Options.user_agent` on that call yourself.
    user_agent: []const u8 = "zig-libs-http/0.1",
    /// Application interceptors (OkHttp's `Interceptor`, Go's
    /// `http.RoundTripper` wrapping) around every `request` and
    /// `requestPlain`: authentication, retry, tracing, metrics. The FIRST
    /// entry is the outermost. See `Interceptor` and `Chain`.
    ///
    /// Borrowed, not copied: the slice and every `ctx` it holds must outlive
    /// the `Client`. Not applied to `requestStreaming`/`requestStreamingPlain`
    /// (and so not to `putFile`/`putFilePlain`) nor to `H2Session`: a
    /// streamed body cannot be replayed, and replaying is what an
    /// interceptor that retries does.
    interceptors: []const Interceptor = &.{},
    /// Replace the network: every hop of `request` / `requestPlain` (the first
    /// request and each redirect it follows, as Go's `Client.Do` calls
    /// `Transport.RoundTrip`) is answered by this instead of a connection, so
    /// a test or an in-process backend serves requests with no socket. Build
    /// the `Response` with `synthetic`. Interceptors still wrap the whole call;
    /// the pool, proxies, TLS, `http2` and `decompress` are not involved (the
    /// response is returned as the round tripper made it; it may ask for
    /// decoding with `SyntheticOptions.decompress`). `putFile*` go to it as well,
    /// one hop, with the file as `RoundTripRequest.stream`. `cookie_jar` is asked
    /// and told on every hop, and credentials are taken off a redirect to
    /// another origin, as over the network.
    ///
    /// **`requestStreaming` and `requestStreamingPlain` go to the network even
    /// when a round tripper is set**: their body is pushed by the caller, which
    /// a round tripper cannot take. A streamed body it can take is
    /// `RequestOptions.body_stream`. Null (default) = the real exchange.
    round_tripper: ?RoundTripper = null,
    /// A CA bundle shared by several clients, loaded once (`CaBundle.load`)
    /// — e.g. before a process confines itself (Landlock), for clients made
    /// later on other threads. Borrowed: it must outlive the client, which
    /// never frees it. Null (default): the client loads its own on the first
    /// HTTPS request.
    shared_ca: ?*CaBundle = null,
    /// Run every blocking phase (resolve + connect, TLS handshake, head read)
    /// on the calling thread instead of on a task of the `Io`'s pool.
    ///
    /// ⚠ Why it matters: with `std.Io.Threaded`, those phases run on the
    /// pool's threads (`runBounded`, the only way std 0.16 can bound them),
    /// whichever thread called `request`. A per-thread sandbox — Landlock,
    /// `setuid`, seccomp applied to the calling thread — does NOT confine a
    /// pool thread spawned before it, so that work runs unconfined. Either
    /// make the `Io` after the sandbox, or set this. The price:
    /// `connect_timeout_ms` and `total_timeout_ms` no longer interrupt a
    /// blocked phase (nothing can cancel a syscall on the caller's own
    /// thread); only the checks between phases remain. Name resolution goes
    /// around `std.Io.net.HostName.connect` too, which would otherwise start
    /// the lookup and the connects as tasks of the `Io` by itself; the
    /// resolved addresses are then tried one at a time, not in parallel.
    inline_blocking: bool = false,
    /// h1 keep-alive connection pooling (see the module doc). Defaults on;
    /// set `.enabled = false` for the old one-connection-per-request
    /// behavior (every request explicitly sends `Connection: close`).
    pool: PoolOptions = .{},
    /// Optional shared slab pool backing the **h2 client** read/write
    /// buffers (`connectH2c`). Null (the default) = each h2c dial
    /// `gpa.alloc`s its own `read_buffer_size + write_buffer_size` slab and
    /// frees it on `H2Session.close`, exactly as before. When set, that slab
    /// is checked out of / returned to the pool instead, so a gateway that
    /// churns h2 upstream connections reuses slabs across dials instead of
    /// allocating a fresh one every time. ⚠ "Bounded" describes the IDLE
    /// reserve (`bufpool.Options.max_idle_slabs`), not slabs currently
    /// checked out: those are never counted against that cap (see
    /// `bufpool.zig`'s own doc), so peak memory is still
    /// `slab_size × concurrent dials`, same as the unpooled default — the
    /// pool buys reuse, not a memory ceiling (A1 audit G11, 2026-09-04).
    /// **The pool's `slab_size` MUST equal
    /// `read_buffer_size + write_buffer_size`** (`connectH2c` returns
    /// `error.BufferPoolSizeMismatch` otherwise) — it serves exactly that
    /// one size class. The h1 path deliberately does
    /// NOT use it: h1's idle `Pool` already recycles whole warm connections
    /// (buffers included), so h1 never churns per-request buffers the way a
    /// fresh h2c dial does. Shared across threads (the pool is internally
    /// synchronized); the allocator behind it must be thread-safe.
    buffer_pool: ?*BufferPool = null,
    /// Wipe what an exchange leaves in memory: credentials this client sent
    /// (`Authorization`, `Cookie`, a login body) and what came back (a token,
    /// `Set-Cookie`). Off by default, as in Go and reqwest, which have no such
    /// switch. On:
    ///
    ///   * every block this client frees is zeroed first: the buffers of a
    ///     closed connection, its TLS keys, the gzip decoder, redirect URLs,
    ///     an h2 session's bodies and header blocks (what `H2Session.
    ///     awaitResponse` returned is the caller's, as below);
    ///   * a connection that goes back to the idle pool keeps no byte of the
    ///     finished exchange in its buffers (h1 and h2, plain and TLS). An h2
    ///     connection shared by several exchanges is wiped when one ends and
    ///     no other is reading from it, so at the latest with the last one;
    ///   * a slab goes back to `buffer_pool` zeroed.
    ///
    /// Not covered: memory of the caller (the header values and body it
    /// passed, what `readAllAlloc` returned -- and, while that buffer grew,
    /// what the caller's allocator freed), the stack, the kernel's socket
    /// buffers, what is kept on purpose (`cookie_jar`, the TLS session tickets),
    /// and an open h2 connection's HPACK tables, which are protocol
    /// state: ours never indexes `Authorization`, the server decides about
    /// its own fields. `connectH2Over` has no `Client`: give it a wiping
    /// allocator. Set before the first request and do not change it.
    ///
    /// Cost: one pass of zeroing over the connection's buffers per exchange,
    /// with the default sizes about 90 KB for `https` and 40 KB for `http`.
    wipe_buffers: bool = false,
    /// Outbound proxy, Go's `ProxyFromEnvironment` rules (`client_proxy.zig`):
    /// `http://` requests go to the `http` proxy in absolute form
    /// (`GET http://host/path`), `https://` requests open a `CONNECT` tunnel
    /// through the `https` proxy and run TLS to the origin inside it.
    /// Credentials in the proxy URL become `Proxy-Authorization: Basic`.
    /// Default: no proxy. `Proxy.fromEnviron` reads `HTTP_PROXY`,
    /// `HTTPS_PROXY` and `NO_PROXY` -- this client never reads the
    /// environment by itself. h2c (`connectH2c`) does not use it.
    proxy: Proxy = .{},
    /// Cookie store, consulted on every request and response, redirect
    /// hops included (`CookieJar`). A caller's own `Cookie` header is kept
    /// and the jar's cookies are appended to it. Null (default): no cookies
    /// beyond the caller's. Borrowed: must outlive the client.
    cookie_jar: ?CookieJar = null,
    /// Transparent gzip decoding of response bodies — Go's default
    /// `Transport` behavior (`DisableCompression: false`), switched on with
    /// `.decompress = .gzip(max_bytes)`. Null (default) = off: every request
    /// sends `Accept-Encoding: identity`, as before, and the decoder is not
    /// even linked in (`Decompress`). On: a request that carries no caller
    /// `Accept-Encoding` and no
    /// `Range`, and is not a HEAD, asks for `Accept-Encoding: gzip`; when the
    /// response then says `Content-Encoding: gzip`, `Response.reader` hands
    /// out the decoded bytes, `Response.header` no longer reports
    /// `Content-Encoding`/`Content-Length`, and `Response.uncompressed` is
    /// set. A caller that sets its own `Accept-Encoding` gets the body as
    /// sent, exactly as in Go (only the layer that asked decodes).
    ///
    /// `max_bytes` caps the decoded bytes of one response: beyond it the
    /// read fails with `error.BodyTooLarge` (a zip bomb; Go has no such cap
    /// — `maxInt(u64)` is Go's behavior). Every member's CRC-32/ISIZE trailer
    /// is checked, as Go does: a corrupt, truncated or trailing-garbage body
    /// fails with `error.CorruptGzip`. (The header's optional CRC-16, FHCRC,
    /// is skipped unchecked where Go checks it — a judged divergence, see
    /// `gzip.skipGzipHeader`.) Concatenated members are decoded one
    /// after another (RFC 1952 §2.2, Go's multistream default). The decoder's
    /// ~70 KiB of working memory is allocated per decoded response, only when
    /// the server actually answered gzip.
    decompress: ?Decompress = null,
    /// HTTP/2 over TLS, negotiated by ALPN — Go's `Transport` with
    /// `ForceAttemptHTTP2`, switched on with `.http2 = .alpn()`. Null
    /// (default) = off: the TLS handshake offers no ALPN and every request is
    /// HTTP/1.1, as before, and no h2 code is linked in (`Http2`). On: every
    /// `https://` dial offers `h2` and `http/1.1`; when the server picks `h2`
    /// the exchange runs as one stream on that connection and
    /// `Response.proto` says `.http2`. Headers, cookies, redirects,
    /// `decompress`, `max_conns_per_host` and the timeouts mean the same on
    /// both protocols; `Response.trailer` reads an h2 trailer section.
    ///
    /// Concurrent requests to one origin share its h2 connection as streams,
    /// as Go's `Transport` does: the connection stays in the pool while
    /// exchanges run on it, each on a `Conn` of its own, up to the server's
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` (past it, or once the session saw
    /// GOAWAY or failed, a request dials another connection). The tasks
    /// drive the one session together (`h2_client.Session.Sync`): whichever
    /// waits for the server reads for all. A request that asks for a
    /// protocol upgrade (`Connection: Upgrade` + `Upgrade`, e.g. WebSocket)
    /// never goes over h2, which has no upgrade: its dial offers only
    /// `http/1.1`, as Go's does for a WebSocket request. `http://` origins
    /// stay HTTP/1.1 (h2c is `connectH2c`).
    http2: ?Http2 = null,
};

/// How `Options.http2` speaks h2; made only by `alpn`. Function pointers
/// rather than a flag for the same reason as `Decompress`: the h2 engine
/// (framing, HPACK, flow control) is linked into a binary only when
/// something calls `alpn`.
pub const Http2 = struct {
    vt: *const VTable,

    /// Offer `h2` by ALPN on every `https://` dial and use it when chosen.
    pub fn alpn() Http2 {
        return .{ .vt = &h2glue.vtable };
    }

    const VTable = struct {
        start: *const fn (conn: *Conn) Error!void,
        /// `start` during the handshake, with the request `conn` is made for
        /// on the session, all of it written to `w`.
        start_early: *const fn (conn: *Conn, w: *std.Io.Writer, req: *const EarlyRequest) Error!void,
        /// `pooled`: the connection comes out of the pool, and is looked at
        /// first if nothing runs on it (`h2glue.lookIdle`).
        open_stream: *const fn (phys: *Conn, pooled: bool) Error!?*Conn,
        exchange: *const fn (conn: *Conn, method: http.Method, method_token: []const u8, url: http.Url, headers: []const http.Header, plan: BodyPlan, body: ?[]const u8, strip_sensitive: bool, ask_gzip: bool) Error!h1.ResponseHead,
        /// Whether the server takes an extended CONNECT; waits for its first
        /// SETTINGS until `until`.
        offers_connect: *const fn (conn: *Conn, until: ?std.Io.Clock.Timestamp) Error!bool,
        /// The extended CONNECT and its answer; `Conn.tunnel` is set by a 2xx.
        connect: *const fn (conn: *Conn, url: http.Url, headers: []const http.Header, protocol: []const u8, strip_sensitive: bool) Error!h1.ResponseHead,
        open_upload: *const fn (conn: *Conn, method: http.Method, method_token: []const u8, url: http.Url, headers: []const http.Header, plan: BodyPlan, ask_gzip: bool) Error!void,
        upload_writer: *const fn (conn: *Conn) *std.Io.Writer,
        finish_upload: *const fn (conn: *Conn) Error!h1.ResponseHead,
        /// The three of `Upload.beside`.
        split_upload: *const fn (conn: *Conn, buffer: []u8) void,
        end_upload: *const fn (conn: *Conn) Error!void,
        upload_answer: *const fn (conn: *Conn) Error!h1.ResponseHead,
        setup_body: *const fn (conn: *Conn, method: http.Method) void,
        /// `Options.body_read_timeout_ms` for an h2 exchange: the stream's
        /// own stall limit (`h2_client.Session.setStallLimit`).
        arm_stall: *const fn (conn: *Conn, ms: u32) void,
        drained: *const fn (conn: *const Conn) bool,
        read_failure: *const fn (conn: *const Conn) ?Error,
        /// End the request side of a tunnel: END_STREAM.
        end_tunnel: *const fn (conn: *Conn) Error!void,
        /// Reset the stream of a tunnel; a reader waiting on it in another
        /// task fails at the server's next octet, which this asks for.
        reset_tunnel: *const fn (conn: *Conn) void,
        trailer: *const fn (conn: *const Conn, name: []const u8) ?[]const u8,
        trailers: *const fn (conn: *const Conn, arena: std.mem.Allocator) Error![]const http.Header,
        release: *const fn (conn: *Conn) bool,
        destroy: *const fn (conn: *Conn) bool,
        destroy_stream: *const fn (conn: *Conn) bool,
    };
};

/// Which HTTP version a response came over (`Response.proto`).
pub const Proto = enum {
    http1_0,
    http1_1,
    http2,
    /// Only from a `RoundTripper` (`SyntheticOptions.proto`).
    http3,

    /// Go's `Response.Proto` spelling: `HTTP/1.0`, `HTTP/1.1`, `HTTP/2.0`,
    /// `HTTP/3.0`.
    pub fn text(p: Proto) []const u8 {
        return switch (p) {
            .http1_0 => "HTTP/1.0",
            .http1_1 => "HTTP/1.1",
            .http2 => "HTTP/2.0",
            .http3 => "HTTP/3.0",
        };
    }
};

/// How `Options.decompress` decodes; made only by `gzip`. A function
/// pointer rather than a flag on purpose: the decoder (std's flate plus the
/// gzip framing, ~23 KB on x86_64 ReleaseSmall) is linked into a binary only
/// when something calls `gzip` — a client that never decodes does not pay
/// for it (the plaintext size probe, `sizeprobe/`, measures exactly that).
pub const Decompress = struct {
    max_bytes: u64,
    start: *const fn (g: *Gunzip, raw: *std.Io.Reader, max_bytes: u64) void,

    /// gzip, as Go's `Transport` decodes it; `max_bytes` (decoded, per
    /// response) is the zip-bomb cap, `maxInt(u64)` = Go's none.
    pub fn gzip(max_bytes: u64) Decompress {
        return .{ .max_bytes = max_bytes, .start = Gunzip.init };
    }
};

/// Tunables for the idle-connection pool (`Options.pool`).
pub const PoolOptions = struct {
    /// Master switch. When false, `Client` behaves exactly as a
    /// non-pooling client always has: every request dials fresh and sends
    /// `Connection: close`.
    enabled: bool = true,
    /// Idle connections kept per `(scheme, host, port)` origin. Default 4:
    /// a reverse proxy typically fans a modest number of concurrent
    /// requests out to any one backend, so 4 warm sockets absorbs normal
    /// burst concurrency without pinning FDs a backend never asked for;
    /// callers fronting a hotter single backend can raise it.
    max_idle_per_host: u16 = 4,
    /// Idle connections kept across ALL origins combined. Default 64:
    /// bounds the client's total idle-FD/memory footprint when it talks to
    /// many distinct backends (a gateway in front of a large fleet), while
    /// still comfortably covering the common "few backends" case. Must be
    /// <= 4096: `Client.init` panics with a message above that.
    max_idle_total: u16 = 64,
    /// An idle connection older than this is reaped — checked
    /// opportunistically whenever `acquire` scans the pool, and fully via
    /// an explicit `Client.poolSweep` call (no background thread anywhere
    /// in this module). Default 30s: comfortably under most reverse-proxy
    /// and origin-server default keep-alive timeouts (nginx/Apache
    /// commonly default to 60-75s), so a pooled connection is usually
    /// reaped by *us* before the peer would have closed it — the
    /// look at a connection before it is handed out and the one-shot retry
    /// (see `request`) are the backstop for the remainder.
    idle_timeout_ms: u32 = 30_000,
    /// Cap on connections to one `(scheme, host, port)` origin — dialing,
    /// in use and idle together — Go's `Transport.MaxConnsPerHost`. 0
    /// (default, Go's too) = unlimited. A request that finds its origin at
    /// the cap first takes an idle connection if one is pooled; otherwise
    /// it waits until a connection is released to the pool (it then takes
    /// that one) or closed (it then dials), bounded by `total_timeout_ms`
    /// (`error.Timeout`; 0 = waits without bound, as Go without a context
    /// deadline). Applies with pooling off too: there every connection is
    /// closed after its response, so the cap is on concurrent exchanges.
    /// Counts the h1 connections of `request`/`requestStreaming`/`putFile`
    /// and their `*Plain` twins, an upgraded (`101`) connection until its
    /// `Response.deinit`; an h2 session (`connectH2c`) is not counted.
    ///
    /// Not kept in one case: a request at the cap that an HTTP/2 connection in
    /// the pool cannot serve, because it needs HTTP/1.1 or because that one was
    /// made to an address that is not among its `RequestOptions.addresses`,
    /// closes it for its slot and dials. The streams on it finish first, so
    /// until then its socket is open beside the new one, uncounted. A wait
    /// instead could be one for a stream of the caller's own. Requests that
    /// alternate between such needs dial each time.
    max_conns_per_host: u16 = 0,
};

pub const TlsOptions = struct {
    verify: Verify = .strict,
    /// Trust anchors of the caller's, for `strict`: DER certificates trusted
    /// beside the CA bundle, for a server behind a private CA. A chain that
    /// ends at one of them, or a server certificate that is one of them,
    /// verifies; the name is checked as always. At most sixteen
    /// (`tlsclient`'s bound): with more every dial is `error.TlsFailed`.
    /// Borrowed for as long as the Client lives.
    anchors: []const []const u8 = &.{},
    /// False: this Client reads no system CA store and looks at no
    /// `Options.shared_ca`, so `anchors` are all it trusts (none: every
    /// strict dial fails). `loadCaBundle` then loads nothing.
    system_roots: bool = true,
    /// Where the sessions of `https://` servers are kept, so that the next
    /// connection to one resumes: no certificates, no signature, and the same
    /// round trips. Null, the default: every connection makes a full
    /// handshake. Borrowed for as long as the Client lives; give the cache its
    /// lock when requests run on several tasks or other clients share it.
    /// One entry (some 20 KB) per host name; a cache kept between TLS clients
    /// that trust different roots is safe, each judges the kept chain by its
    /// own. Nothing is kept with `insecure_no_verify`.
    sessions: ?*SessionCache = null,
    /// Send a request with the ClientHello of a resumed connection (TLS 1.3
    /// early data, 0-RTT; RFC 8470), which saves it a round trip. **Whoever
    /// records it can send it to the server again**, so it is off unless asked
    /// for, and only for a request of a safe method (GET, HEAD, OPTIONS,
    /// TRACE, QUERY) without a body and without an upgrade, for which a new
    /// connection is made; `RequestOptions.no_early_data` takes one out. Needs
    /// `sessions` (`error.InvalidOptions` without).
    ///
    /// The server decides. When it does not take the early data the request
    /// goes after the handshake on the same connection; when it answers 425
    /// (Too Early), or ends the connection, the request is made once more
    /// without; when the handshake fails, the connection is made once more
    /// without. A ticket is used for early data once. `Response.sentEarly`
    /// tells what happened.
    early_data: bool = false,

    pub const Verify = enum {
        /// Verify the certificate chain against the system CA bundle (loaded
        /// lazily, once per Client; not with `system_roots` off) and
        /// `anchors`, and the certificate against the request host.
        strict,
        /// No certificate or host verification. Testing/diagnostics only.
        insecure_no_verify,
    };
};

/// The sessions of TLS servers (`TlsOptions.sessions`): `SessionCache.init`
/// takes the storage, an array of `TlsSession`, and a lock.
pub const SessionCache = tls.Client.SessionCache;
pub const TlsSession = tls.Client.ClientSession;

/// A request body read from a `std.Io.Reader` while it is sent
/// (`RequestOptions.body_stream`), Go's `Request.Body` with `ContentLength`.
pub const RequestBody = struct {
    /// Borrowed until the call that sends it returns.
    reader: *std.Io.Reader,
    /// Exactly this many octets are sent, with `Content-Length`; what the
    /// reader has beyond them stays in it, and one that ends sooner is
    /// `error.RequestBodyFailed`. Null: the body ends when the reader ends
    /// (HTTP/1.1: chunked). 0 is an empty body in memory: nothing is read, so
    /// redirects and retries repeat it as they do `RequestOptions.body`.
    length: ?u64 = null,

    /// Send the body to `w`: `error.RequestBodyFailed` when the reader fails
    /// or ends before `length`, `error.WriteFailed` when `w` fails. Does not
    /// flush. For a `RoundTripper`.
    pub fn streamTo(b: RequestBody, w: *std.Io.Writer) error{ RequestBodyFailed, WriteFailed }!void {
        if (b.length) |n| return b.reader.streamExact64(w, n) catch |err| switch (err) {
            error.WriteFailed => error.WriteFailed,
            error.ReadFailed, error.EndOfStream => error.RequestBodyFailed,
        };
        _ = b.reader.streamRemaining(w) catch |err| return switch (err) {
            error.WriteFailed => error.WriteFailed,
            error.ReadFailed => error.RequestBodyFailed,
        };
    }
};

pub const RequestOptions = struct {
    /// Extra request headers. `Host`, `User-Agent` and `Accept-Encoding`
    /// override the defaults; `Connection`, `Content-Length` and
    /// `Transfer-Encoding` are managed by the client and ignored here.
    headers: []const http.Header = &.{},
    /// In-memory request body (sent with Content-Length; replayed on 307/308
    /// redirects). For a streamed one use `body_stream` or `requestStreaming`.
    body: ?[]const u8 = null,
    /// A request body read from a reader as it is sent, never held whole.
    /// Setting `body` too is `error.BodyNotAllowed`.
    ///
    /// It can be sent once, so nothing that was read is sent again:
    ///   * a 307/308 (and a 301/302 to a QUERY) is not followed, the response
    ///     is returned; a redirect that becomes a GET is followed without the
    ///     body, and the reader stays where the sending left it;
    ///   * a dead pooled connection is not retried once the reader was read;
    ///   * an `Interceptor` that calls `proceed` again must give it another
    ///     reader (`error.RequestBodyFailed` otherwise).
    ///
    /// `error.RequestBodyFailed` is the caller's reader; a failure of the
    /// network is what it is for `body` (`WriteFailed`, `StreamReset`, ...).
    /// Either way the connection is closed (h2: the stream is reset), so the
    /// server never sees a short body as a complete one. A response that comes
    /// before the body is over is returned once the body is sent; a server
    /// that stops reading fails the write, as in `requestStreaming`.
    ///
    /// The body goes out as the write buffer fills, and at its end. The reader
    /// is read inside the exchange, on another task when `total_timeout_ms` is
    /// set, and the time it takes counts in that budget.
    body_stream: ?RequestBody = null,
    follow_redirects: bool = true,
    /// The destination gate, consulted before any dial (A1 G5; extended
    /// 2026-09-11 to cover the FIRST dial too — see `RedirectFilter.allow`).
    /// `false` ends the request with `error.RedirectRefused` (nothing was
    /// sent to the refused host). This is where a consumer that lets a user
    /// supply a URL keeps it — or a 3xx it answers with — from walking onto
    /// a loopback, link-local or RFC 1918 address, or off an allow-list of
    /// hosts — without turning `follow_redirects` off and re-implementing
    /// the chain. `null` = every destination, first hop and every redirect
    /// within `Options.max_redirects`, is dialed unexamined, as before:
    /// **a consumer that does not set this has no destination gate at all**
    /// (a recorded default, see SPEC.md — credentials are stripped on a
    /// cross-origin redirect hop, destinations are not judged).
    redirect_filter: ?RedirectFilter = null,
    /// Follow a redirect from an `https://` URL to an `http://` one. Off by
    /// default (2026-10-20): such a hop ends the request with
    /// `error.RedirectRefused` before anything is sent to the `http://`
    /// target, because the rest of the exchange — the response body, and
    /// the request (method, query, a replayed 307/308 body) — would cross
    /// the network in clear and be replaceable by anyone on the path, after
    /// the caller asked for TLS. Credentials are stripped on that hop either
    /// way (`crossOrigin`), but the body is not protected by that. Go
    /// `net/http`, curl `-L` and Python `requests` follow it by default;
    /// this client is stricter on purpose, and `true` restores their
    /// behavior. Judged on every hop, before `redirect_filter`.
    allow_https_to_http_redirect: bool = false,
    /// The token sent for `Method.other` — an extension method such as
    /// "PURGE" or "PROPFIND" (Go: any `Request.Method`). Required with
    /// `.other`, refused (`InvalidHeader`) with any other method; it must
    /// be an RFC 9110 token. A 301/302/303 rewrites it to GET, as Go does.
    method_token: []const u8 = "",
    /// This request's `Options.body_read_timeout_ms`; null = the client's,
    /// 0 = no limit for this request.
    body_read_timeout_ms: ?u32 = null,
    /// Ask for another protocol on this request's connection or stream (a
    /// WebSocket), whatever HTTP version it goes over; see `Upgrade`. Only with
    /// `.get` (`error.InvalidHeader`) and without a body
    /// (`error.BodyNotAllowed`), and not with `requestStreaming`.
    upgrade: ?Upgrade = null,
    /// Told of every interim response (RFC 9110 §15.2) before the final one:
    /// 103 Early Hints, 102, a 100. Without it they are read past. Of a
    /// redirect hop's too.
    interim: ?Interim = null,
    /// Ask the server as a whole: the target is `*` (RFC 9110 §9.3.7), and the
    /// URL says only which server, so it has no path but `/` and no query
    /// (`error.BadUrl`). Only with `.options` (`error.InvalidHeader`). A
    /// redirect is returned, not followed: it has no resource to lead from.
    whole_server: bool = false,
    /// Keep this request out of `TlsOptions.early_data`: for one that must not
    /// be replayed though its method is safe, and for an intermediary, which
    /// must not send early what its own client did not (RFC 8470 §5.2).
    no_early_data: bool = false,
    /// When not empty, the connection is made to these addresses in place of a
    /// lookup of the URL's host: for a caller that resolved the name itself, or
    /// that pins addresses it has checked (SSRF, DNS rebinding). Borrowed until
    /// the call returns.
    ///
    ///   * Tried in this order, one at a time, the next when a TCP connect
    ///     fails; at most `max_addresses` (16), the rest are not looked at.
    ///     `Options.connect_timeout_ms` bounds all of them together. A TLS
    ///     handshake that fails does not go on to the next.
    ///   * The port is the address's; 0 means the URL's.
    ///   * `Host`, `:authority`, SNI, the certificate check and the pool key
    ///     are the URL's, as without it.
    ///   * The pool: the request takes an idle or shared (HTTP/2) connection
    ///     only if that one was made by such a list and its peer is in this
    ///     one. A request without `addresses` takes none made with them.
    ///   * A redirect to the same origin, a retry and a redial use them; a
    ///     redirect to another origin is looked up as ever (gate it with
    ///     `redirect_filter`).
    ///   * With a proxy for the URL (`Options.proxy`): `error.InvalidOptions`,
    ///     nothing is sent; the proxy would do its own lookup.
    ///   * With `Options.round_tripper`: it gets them
    ///     (`RoundTripRequest.addresses`); one without
    ///     `RoundTripper.takes_addresses` makes this `error.InvalidOptions`.
    addresses: []const net.IpAddress = &.{},
    /// What a lookup of the URL's host gave, brought by a caller that has
    /// looked it up already (at most `max_addresses`; the port as in
    /// `addresses`). No pin: only where a connection has to be made for this
    /// request, it is made to these in place of a lookup of the name, all
    /// tried at once and the first that answers taken, as a lookup's are (one
    /// after another with `Options.inline_blocking`). Everything else is as
    /// without it: a pooled connection of the origin is taken first, the one
    /// made here serves later requests like any other, and a redirect to
    /// another origin is looked up. Ignored beside `addresses`, with a proxy
    /// for the URL (the proxy does the lookup) and by a round tripper.
    address_hint: []const net.IpAddress = &.{},
};

/// How many of `RequestOptions.addresses` are tried.
pub const max_addresses = 16;

/// Who is told of interim responses (`RequestOptions.interim`).
pub const Interim = struct {
    ctx: ?*anyopaque = null,
    /// `head`, valid for the call only, has the status and the fields. Called
    /// inside the exchange, on another task when `total_timeout_ms` is set, and
    /// at most 8 times for a response: a server that sends more is refused
    /// (`error.MalformedResponse`).
    received: *const fn (ctx: ?*anyopaque, head: *const h1.ResponseHead) void,
};

/// `RequestOptions.whole_server`: `url` with the target it stands for.
fn wholeServer(method: http.Method, url: http.Url) Error!http.Url {
    if (method != .options) return error.InvalidHeader;
    if (!std.mem.eql(u8, url.path, "/") or url.query.len != 0) return error.BadUrl;
    var out = url;
    out.path = "*";
    return out;
}

/// `RequestOptions.upgrade`: one request for a protocol change, in the form the
/// connection's HTTP version has for it.
///   * HTTP/1.1: `Connection: Upgrade` and `Upgrade: <protocol>` (RFC 9110
///     §7.8), accepted by a 101.
///   * HTTP/2: an extended CONNECT (RFC 8441), accepted by any 2xx. Only the
///     one stream changes its protocol; the connection goes on.
///   * HTTP/3, through `http3.Client`: the same (RFC 9220).
///
/// `Response.upgraded` hands over the accepted one, over either. An h2 server
/// that does not offer the extended CONNECT is asked over HTTP/1.1 instead, on
/// another connection. Its answer is known with its first SETTINGS, which a new
/// connection waits for, `Options.connect_timeout_ms` at the longest
/// (`error.Timeout`).
pub const Upgrade = struct {
    /// The name in the `Upgrade` field and in `:protocol`, e.g. "websocket"; a
    /// token.
    protocol: []const u8,
    /// Fields sent over HTTP/1.1 only, e.g. `Sec-WebSocket-Key`. What
    /// `RequestOptions.headers` holds is sent over every version; `Connection`
    /// and `Upgrade` are written by the client, and either of them here or there
    /// is `error.InvalidHeader`.
    h1_headers: []const http.Header = &.{},

    /// The rules above, before anything is dialed.
    fn check(u: Upgrade, method: http.Method, o: *const RequestOptions) error{ InvalidHeader, BodyNotAllowed }!void {
        if (method != .get or !h1.isToken(u.protocol)) return error.InvalidHeader;
        if (o.body != null or o.body_stream != null) return error.BodyNotAllowed;
        try validateHeaders(u.h1_headers);
        for ([_][]const http.Header{ o.headers, u.h1_headers }) |list| for (list) |hd| {
            if (std.ascii.eqlIgnoreCase(hd.name, "connection") or std.ascii.eqlIgnoreCase(hd.name, "upgrade")) return error.InvalidHeader;
        };
    }
};

pub const RedirectFilter = struct {
    ctx: ?*anyopaque = null,
    /// Consulted before every dial this request makes. `from` is the URL
    /// that produced `to`: the URL that answered 3xx for a redirect hop, or
    /// — for the very first dial, no redirect involved — `to` itself
    /// (`from == to` is how a filter distinguishes "this is the caller's
    /// own destination" from "this is where a redirect wants to send you").
    /// A filter that only cares about judging redirects, matching this
    /// seam's original shape, can open by checking whether `from` and `to`
    /// are the same value (a plain field-by-field comparison, or comparing
    /// whatever request-scoped identity the caller already tracks) and
    /// returning `true` early when they are — on the first-dial call they
    /// are always identical, never merely equal-looking.
    allow: *const fn (ctx: ?*anyopaque, from: http.Url, to: http.Url) bool,
};

pub const Error = error{
    UnsupportedScheme,
    BadUrl,
    UnknownHostName,
    ConnectFailed,
    TlsFailed,
    CertificateBundleLoadFailure,
    WriteFailed,
    ReadFailed,
    ConnectionClosed,
    /// The connection was lost with the request on it: all or part of it was
    /// sent, no answer came, and it may not be repeated (`Method.isRepeatable`:
    /// a POST without an `Idempotency-Key`, say). The server may have acted on
    /// it, so it is not sent again here; whether to is for the caller to say.
    /// Over HTTP/1.1 only a connection from the pool ends so, since a request on
    /// a new one is never sent again: it fails with what the connection did
    /// (`ConnectionClosed`, `ReadFailed`, `WriteFailed`). So does a body from a
    /// reader (`body_stream`, `Upload`) once some of it was taken.
    RequestLost,
    MalformedResponse,
    UnsupportedHttpVersion,
    HeadTooLarge,
    TooManyRedirects,
    BadRedirect,
    RedirectTooLong,
    BodyTooLarge,
    UnexpectedStatus,
    Timeout,
    Canceled,
    OutOfMemory,
    /// `io.randomSecure` could not obtain entropy for TLS key material
    /// (`dialConn`'s `tls.Client.Options.entropy`); unlike `io.random` it
    /// does not fall back to a weaker source, so this is fail-closed rather
    /// than silently-degraded randomness.
    EntropyUnavailable,
    /// `connectH2c`: `Options.buffer_pool` is set, but its `slab_size` does
    /// not equal `read_buffer_size + write_buffer_size` — the pool serves
    /// one size class and this dial needs a different one. Checked before
    /// any allocation or I/O.
    BufferPoolSizeMismatch,
    /// A `RequestOptions.headers` entry cannot be put on the wire as the
    /// one field it claims to be: the name is not an RFC 9110 token, or the
    /// value carries a CR, LF, NUL or other control byte. Written into a
    /// `name: value\r\n` line such a value would become a second header (or
    /// a second request) the caller never made — the header-injection
    /// primitive — so it is refused here, before any dial. Same rule for
    /// the URL's path/query: whitespace or a control byte there fails
    /// `Url.parse` as `BadUrl`. Also a method this client cannot send:
    /// `.other` without a valid `RequestOptions.method_token` (or one given
    /// with another method), and `.connect` — tunnels are what
    /// `Options.proxy` builds, a caller cannot ask for one.
    InvalidHeader,
    /// `RequestOptions.redirect_filter` said no to a redirect target, or a
    /// redirect went from `https://` to `http://` without
    /// `RequestOptions.allow_https_to_http_redirect`; the refused host was
    /// never dialed.
    RedirectRefused,
    /// `Options.proxy` names a proxy this client cannot use: it does not
    /// parse, it is not `http://`, or it is an `http` proxy for an `http://`
    /// request under CGI (see `Proxy`). Never a silent direct connection.
    BadProxy,
    /// The proxy answered `CONNECT` with something other than 2xx (a 407
    /// wanting credentials, a 403 policy refusal, a 502 it could not reach
    /// the origin with). Nothing was sent to the origin.
    ProxyRefused,
    /// A body this client decodes (`Options.decompress`)
    /// is not valid gzip: bad header, corrupt deflate data, a CRC-32/ISIZE
    /// mismatch, a stream cut short, or bytes after the last member that
    /// are not another member (Go: `gzip.ErrHeader` / `ErrChecksum`).
    CorruptGzip,
    /// HTTP/2 (`Options.http2`): the server reset this request's stream
    /// (RST_STREAM) — Go's `http2.StreamError`. The connection stays usable.
    StreamReset,
    /// `Options` no request can be served with: a zero `read_buffer_size`
    /// or `pool.max_idle_total` over 4096. Checked before any dial.
    InvalidOptions,
    /// `requestStreaming`/`requestStreamingPlain` with a non-null
    /// `options.body` or `options.body_stream`: a streamed request's body comes
    /// from its `Upload`. Any other request with both of them set. Checked
    /// before any dial.
    BodyNotAllowed,
    /// `RequestOptions.body_stream` could not deliver the body: its reader
    /// failed, ended before `length`, or had been read by an earlier attempt.
    /// The reader itself knows why, a cancelation included (`File.Reader.err`).
    /// Never a failure of the network.
    RequestBodyFailed,
    /// Free for an `Interceptor` to refuse a request with (a policy veto, a
    /// failed token refresh): the client itself never returns it. Any other
    /// member of this set is just as valid for an interceptor to return.
    Intercepted,
};

/// The outbound half of the header-injection defence: every caller-supplied
/// field is held to the rule the inbound h1 parser enforces on the wire
/// (`h1.isToken` / `h1.isValidFieldValue`), so no request this client
/// writes can contain a line it did not mean to. Called before a connection
/// is acquired — a refused request costs no dial.
fn validateHeaders(headers: []const http.Header) error{InvalidHeader}!void {
    for (headers) |hd| {
        if (!h1.isToken(hd.name) or !h1.isValidFieldValue(hd.value)) return error.InvalidHeader;
    }
}

/// The method half of the same rule (see `Error.InvalidHeader`).
fn validateMethod(method: http.Method, method_token: []const u8) error{InvalidHeader}!void {
    if (method == .connect) return error.InvalidHeader;
    if (method == .other) {
        if (!h1.isToken(method_token)) return error.InvalidHeader;
    } else if (method_token.len != 0) return error.InvalidHeader;
}

/// `http.redirectMethodFor`, for a `QUERY` given as an extension method too. A
/// result of `.other` means the same method again.
fn redirectMethod(status: u16, method: http.Method, method_token: []const u8) ?http.Method {
    if ((status == 301 or status == 302) and method == .other and std.mem.eql(u8, method_token, "QUERY"))
        return .other;
    return http.redirectMethodFor(status, method);
}

/// Whether the request a redirect leads to has the body of this one:
/// `redirectMethod` said `next`, which is what it was or GET.
fn redirectKeepsBody(status: u16, next: http.Method) bool {
    return status == 307 or status == 308 or next == .other or next == .query;
}

/// The token `method` goes on the wire as.
fn methodWire(method: http.Method, method_token: []const u8) []const u8 {
    return if (method == .other) method_token else method.token();
}

/// `io` must support the net + async vtable operations (e.g.
/// `std.Io.Threaded`). The allocator is used for per-request connection
/// buffers and the CA bundle.
/// `options` are checked on the first request, not here: one no request
/// can be served with (`read_buffer_size` 0, `pool.max_idle_total` over
/// 4096) makes every request fail with `error.InvalidOptions` before a dial.
pub fn init(io: std.Io, gpa: std.mem.Allocator, options: Options) Client {
    return .{
        .io = io,
        .gpa = gpa,
        .options = options,
        .ca_bundle = .empty,
        .ca_lock = .init,
        .ca_scanned = false,
        .pool = Pool.init(gpa, io, options.pool),
    };
}

/// The allocator of everything this client holds for an exchange: `gpa`, or
/// `gpa` behind a wipe on every free (`Options.wipe_buffers`). It points into
/// `c`, which a connection does anyway (`Conn.client`).
fn mem(c: *Client) std.mem.Allocator {
    return if (c.options.wipe_buffers) wiping.wipingAllocator(&c.gpa) else c.gpa;
}

pub fn deinit(c: *Client) void {
    c.pool.deinit();
    c.ca_bundle.deinit(c.gpa);
    c.* = undefined;
}

/// Lifetime count of fresh dials (see `dial_count`'s doc). Mainly for tests
/// and metrics.
pub fn dialCount(c: *Client) usize {
    return c.dial_count.load(.monotonic);
}

/// Total idle pooled connections currently held (all origins). Mainly for
/// tests and metrics.
pub fn poolIdleCount(c: *Client) usize {
    return c.pool.idleCount();
}

/// Reap idle connections older than `Options.pool.idle_timeout_ms` right
/// now (this also happens opportunistically whenever `acquire` scans the
/// pool). There is no background thread anywhere in this module — call
/// this from your own timer/loop if you want proactive housekeeping instead
/// of relying on next-acquire reaping.
pub fn poolSweep(c: *Client) void {
    c.pool.sweep(c.nowMs());
}

// ── the request/response exchange ───────────────────────────────────────────

/// `Options.round_tripper`: Go's `http.RoundTripper`.
pub const RoundTripper = struct {
    ctx: ?*anyopaque = null,
    /// One hop: answer `req` or fail. The returned `Response` is the caller's
    /// to `deinit` (make it with `Client.synthetic`). Called on the request's
    /// task, concurrently for concurrent requests: `ctx` must be thread-safe.
    round_trip: *const fn (ctx: ?*anyopaque, c: *Client, req: RoundTripRequest) Error!Response,
    /// It connects to `RoundTripRequest.addresses` when that is not empty.
    /// Without this, a request with `RequestOptions.addresses` is refused
    /// (`error.InvalidOptions`) rather than sent wherever a lookup says.
    takes_addresses: bool = false,
};

/// One hop as the round tripper sees it. Slices are borrowed for the call.
pub const RoundTripRequest = struct {
    method: http.Method,
    method_token: []const u8,
    url: http.Url,
    /// The caller's headers, with the cookies of `Options.cookie_jar` and, on a
    /// redirect to another origin, without `Authorization`, `Cookie`,
    /// `Proxy-Authorization` and `Host` (`User-Agent` and the framing headers
    /// are not added: there is no wire).
    headers: []const http.Header,
    body: ?[]const u8,
    /// The body when it is streamed; `body` is null then. Send exactly what it
    /// holds (`RequestBody.streamTo` does) and return its
    /// `error.RequestBodyFailed` as it is, after ending the exchange so that
    /// the peer sees no complete body. A round tripper that ignores this field
    /// sends the request without its body.
    stream: ?RequestBody = null,
    /// `RequestOptions.redirect_filter`. `url` has passed it. A round tripper
    /// that connects to another host or port than `url` names (an alternative
    /// service, RFC 7838) asks it before it resolves or dials that one.
    redirect_filter: ?RedirectFilter = null,
    /// `body_read_timeout_ms` of this request, or the client's; 0: none. For the
    /// reader of `SyntheticBody`, which bounds its own waits.
    body_read_timeout_ms: u32 = 0,
    /// `RequestOptions.upgrade`, checked, with `method` `.get` and no body: the
    /// caller wants a tunnel. A round tripper that cannot give one sends the
    /// request as it is or fails it; it does not ignore a server that accepted.
    upgrade: ?Upgrade = null,
    /// `RequestOptions.interim`. A round tripper that ignores it drops them.
    interim: ?Interim = null,
    /// `RequestOptions.no_early_data`. A round tripper that sends early data
    /// (0-RTT) leaves this request out of it.
    no_early_data: bool = false,
    /// `RequestOptions.addresses` for this hop: empty on another origin than
    /// the first, at most `max_addresses`. Only a round tripper with
    /// `RoundTripper.takes_addresses` sees a non-empty one.
    addresses: []const net.IpAddress = &.{},
};

/// What `Client.synthetic` builds a `Response` from.
pub const SyntheticOptions = struct {
    status: u16 = 200,
    /// Empty = the standard reason phrase.
    reason: []const u8 = "",
    headers: []const http.Header = &.{},
    body: []const u8 = "",
    /// A body read as the caller reads the `Response`, not copied up front;
    /// `body` is then ignored.
    stream: ?SyntheticBody = null,
    /// Decode as a real response does: with `Options.decompress` set, a
    /// `Content-Encoding: gzip` body comes out of `Response.reader` decoded,
    /// under `max_bytes`, and `uncompressed` is set. For a transport that
    /// asked for gzip itself (the client adds no `Accept-Encoding` to what a
    /// `RoundTripper` sees). False: the body passes as given.
    decompress: bool = false,
    /// What `Response.proto` says.
    proto: Proto = .http1_1,
    /// The answer accepts `RoundTripRequest.upgrade`: `Response.upgraded` hands
    /// this over, and the response has no body. With `stream`, of which only
    /// `ctx`, `close` and `failure` are used then.
    tunnel: ?SyntheticTunnel = null,
};

/// `SyntheticOptions.tunnel`: the two directions of a tunnel, borrowed until
/// `SyntheticBody.close`. One task may be in `reader` while another is in
/// `writer`.
pub const SyntheticTunnel = struct {
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    ctx: ?*anyopaque = null,
    /// `Upgraded.setReadTimeout`.
    set_read_timeout: *const fn (ctx: ?*anyopaque, ms: u32) void,
    /// The server is to be told that nothing more comes; all of it was flushed.
    end: *const fn (ctx: ?*anyopaque) void,
    /// `Upgraded.shutdown`: whoever reads or writes returns.
    shutdown: *const fn (ctx: ?*anyopaque) void,
};

/// `SyntheticOptions.stream`. Everything here belongs to the `Response` from
/// the call to `synthetic` on, whether that call succeeds or not: `close` runs
/// exactly once -- in `Response.deinit` (body read to its end or not, a
/// redirect that was followed, after a read error), or before `synthetic`
/// returns its error.
pub const SyntheticBody = struct {
    /// The body's octets, read on demand. Borrowed until `close`. Its
    /// `error.ReadFailed` reaches the caller as a broken connection does
    /// (`error.ReadFailed` from `Response.readFailure` and `readAllAlloc`,
    /// unless `failure` names another error).
    /// `body_read_timeout_ms` does not apply: the reader bounds its own waits.
    reader: *std.Io.Reader,
    /// The body's length: exactly this many octets are read, and the reader
    /// ending sooner is a truncated body (`error.ReadFailed`). Also sent as
    /// `Content-Length` when `headers` has none. Null: the length is that of a
    /// `Content-Length` in `headers`, and without one the body ends when the
    /// reader ends. The two disagreeing is `error.InvalidHeader`. The octets
    /// counted are the encoded ones (`SyntheticOptions.decompress`). For the
    /// answer to a HEAD leave it null; over a `RoundTripper` the client gives
    /// such a response no body.
    length: ?u64 = null,
    ctx: ?*anyopaque = null,
    close: ?*const fn (ctx: ?*anyopaque) void = null,
    /// Why `reader` failed, asked by `Response.readFailure` (and so by
    /// `readAllAlloc`) after it did, possibly more than once: `error.Canceled`
    /// or `error.Timeout`, say, which a reader cannot report itself. Null, or
    /// no function: `error.ReadFailed`. Not asked for a body that only ended
    /// before its length.
    failure: ?*const fn (ctx: ?*anyopaque) ?Error = null,
    /// The trailer fields in the order they came, for `Response.trailer` and
    /// `trailersAlloc`: the one at `index`, null past the last. Asked only once
    /// the body has been read to its end.
    trailer_at: ?*const fn (ctx: ?*anyopaque, index: usize) ?http.Header = null,
};

/// The framing over a `SyntheticBody`, with the client's buffer in front.
const StreamedBody = struct {
    source: *std.Io.Reader,
    left: ?u64,
    ended: bool,
    /// The source failed or ended short: every later read fails too.
    failed: bool = false,
    /// It ended short: nothing to ask it about.
    short: bool = false,
    reader: std.Io.Reader,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const b: *StreamedBody = @alignCast(@fieldParentPtr("reader", r));
        if (b.failed) return error.ReadFailed;
        if (b.drained()) return error.EndOfStream;
        const bounded = if (b.left) |n| limit.min(.limited64(n)) else limit;
        const n = b.source.stream(w, bounded) catch |err| switch (err) {
            error.EndOfStream => {
                if (b.left != null) { // short of `length`
                    b.failed = true;
                    b.short = true;
                    return error.ReadFailed;
                }
                b.ended = true;
                return error.EndOfStream;
            },
            error.ReadFailed => {
                b.failed = true;
                return error.ReadFailed;
            },
            error.WriteFailed => return error.WriteFailed,
        };
        if (b.left) |*left| left.* -= n;
        return n;
    }

    fn drained(b: *const StreamedBody) bool {
        return b.ended or (b.left != null and b.left.? == 0);
    }
};

/// Buffer in front of a `SyntheticBody.reader`.
/// The size a response framed by `Content-Length` or chunks has too, so `peek`
/// and `take` reach as far on either.
const synthetic_stream_buffer = body_scratch_len;

/// A `Response` that owns no connection: status, headers and body as given
/// (copied), `Content-Length` added unless `headers` carries it or a
/// `Transfer-Encoding`, no body for 204/304. For a `RoundTripper`, or an
/// interceptor that answers by itself. `deinit` it like any other.
pub fn synthetic(c: *Client, o: SyntheticOptions) Error!Response {
    // The one place that closes a stream on failure: the `errdefer`s below
    // only free memory.
    errdefer if (o.stream) |s| if (s.close) |close| close(s.ctx);
    const gpa = c.mem();
    const reason = if (o.reason.len != 0) o.reason else Server.reasonPhrase(o.status);
    var has_len = false;
    for (o.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "content-length") or std.ascii.eqlIgnoreCase(h.name, "transfer-encoding")) has_len = true;
    }
    std.debug.assert(o.tunnel == null or o.stream != null);
    const no_body = o.tunnel != null or o.status == 204 or o.status == 304 or (o.status >= 100 and o.status < 200);
    const body: []const u8 = if (no_body or o.stream != null) "" else o.body;
    const length: ?u64 = if (o.stream) |s| s.length else body.len;
    var head_len: usize = "HTTP/1.1 ".len + 3 + 1 + reason.len + 2 + 2;
    for (o.headers) |h| head_len += h.name.len + 2 + h.value.len + 2;
    if (!has_len and !no_body) head_len += "Content-Length: ".len + 20 + 2;
    const tail_len = if (o.stream != null) synthetic_stream_buffer else body.len;
    const slab = try gpa.alloc(u8, head_len + tail_len);
    errdefer gpa.free(slab);
    var w: std.Io.Writer = .fixed(slab[0..head_len]);
    w.print("HTTP/1.1 {d} {s}\r\n", .{ o.status, reason }) catch return error.InvalidHeader;
    for (o.headers) |h| {
        if (h.name.len == 0 or std.mem.findAny(u8, h.name, ":\r\n ") != null or std.mem.findAny(u8, h.value, "\r\n") != null) return error.InvalidHeader;
        w.print("{s}: {s}\r\n", .{ h.name, h.value }) catch return error.InvalidHeader;
    }
    if (!has_len and !no_body) if (length) |n| w.print("Content-Length: {d}\r\n", .{n}) catch return error.InvalidHeader;
    w.writeAll("\r\n") catch return error.InvalidHeader;
    const head_text = w.buffered();
    @memcpy(slab[head_text.len..][0..body.len], body);
    // Also refuses two different `Content-Length` fields and one that is not
    // a number.
    const head = h1.ResponseHead.parse(head_text) catch return error.InvalidHeader;
    // A stream is held to the length the head announces, as a socket is. A 204
    // or 304 header describes no body, nor does one beside `Transfer-Encoding`
    // (the parser drops it for `chunked`).
    var stream_length: ?u64 = null;
    if (o.stream) |s| {
        stream_length = s.length;
        if (!no_body) if (head.content_length) |n| {
            if (s.length) |l| if (l != n) return error.InvalidHeader;
            stream_length = n;
        };
    }
    const conn = try gpa.create(Conn);
    errdefer gpa.destroy(conn);
    conn.* = .{
        .client = c,
        .stream = undefined,
        .sr = undefined,
        .sw = undefined,
        .tls_client = null,
        .slab = slab,
        .head_buf = slab[0..head_text.len],
        .head_len = head_text.len,
        .body_buf = &.{},
        .body = .{ .none = .fixed(slab[head_text.len..][0..body.len]) },
        .origin = undefined,
        .synthetic = true,
        .synthetic_proto = o.proto,
        .tunnel = o.tunnel != null,
        .synthetic_tunnel = o.tunnel,
    };
    // No socket behind `sr`, but `Conn.readFailure` asks it for the reason.
    conn.sr.err = null;
    if (o.stream) |s| {
        conn.synthetic_body = s;
        if (!no_body) conn.body = .{ .streamed = .{
            .source = s.reader,
            .left = stream_length,
            .ended = false,
            .reader = .{
                .vtable = &.{ .stream = StreamedBody.stream },
                .buffer = slab[head_text.len..][0..synthetic_stream_buffer],
                .seek = 0,
                .end = 0,
            },
        } };
    }
    var res: Response = .{ .status = head.status, .reason = head.reason, .head = head, .conn = conn };
    const body_length = if (o.stream != null) stream_length else length;
    const has_body = !no_body and (body_length == null or body_length.? != 0);
    if (o.decompress and has_body) if (c.options.decompress) |d| if (head.header("content-encoding")) |ce| {
        if (std.ascii.eqlIgnoreCase(ce, "gzip")) {
            const g = try gpa.create(Gunzip);
            d.start(g, res.rawReader(), d.max_bytes);
            res.gunzip = g;
            res.uncompressed = true;
        }
    };
    return res;
}

/// `request` / `requestPlain` over `Options.round_tripper`: the redirect chain
/// of the real exchange, with the round tripper as every hop's transport.
fn requestViaRoundTripper(c: *Client, rt: RoundTripper, method: http.Method, url_text: []const u8, options: RequestOptions, plain: bool) Error!Response {
    var url = try http.Url.parse(url_text);
    if (plain and url.scheme != .http) return error.UnsupportedScheme;
    try validateHeaders(options.headers);
    try validateMethod(method, options.method_token);
    if (options.upgrade) |up| try up.check(method, &options);
    if (options.addresses.len != 0 and !rt.takes_addresses) return error.InvalidOptions;
    try c.checkAddresses(url, &options);
    var payload: Payload = try .init(&options);
    if (options.redirect_filter) |f| {
        if (!f.allow(f.ctx, url, url)) return error.RedirectRefused;
    }
    if (options.whole_server) url = try wholeServer(method, url);
    // Points into `url_text`, as in `requestInner`.
    const original_url = url;
    var current_method = method;
    var url_owned: ?[]u8 = null;
    defer if (url_owned) |s| c.mem().free(s);
    var redirects: u8 = 0;
    while (true) {
        var arena: std.heap.ArenaAllocator = .init(c.mem());
        defer arena.deinit();
        var res = try rt.round_trip(rt.ctx, c, .{
            .method = current_method,
            .method_token = if (current_method == .other) options.method_token else "",
            .url = url,
            .headers = try c.hopHeaders(arena.allocator(), url, options.headers, crossOrigin(original_url, url)),
            .body = payload.bytes(),
            .stream = if (payload == .stream) payload.stream.body else null,
            .redirect_filter = options.redirect_filter,
            .body_read_timeout_ms = options.body_read_timeout_ms orelse c.options.body_read_timeout_ms,
            .upgrade = options.upgrade,
            .interim = options.interim,
            .no_early_data = options.no_early_data,
            .addresses = hopWhere(&options, original_url, url).pin,
        });
        errdefer res.deinit();
        if (c.options.cookie_jar) |jar| jar.store(jar.ctx, url, &res.head);
        // A HEAD answer has no body whatever its head announces, and a stream
        // given for it is only closed.
        if (current_method == .head and res.conn.synthetic) {
            res.conn.body = .{ .none = .fixed("") };
            // A decoder set up over the stream has nothing to decode.
            if (res.gunzip) |g| {
                c.mem().destroy(g);
                res.gunzip = null;
                res.uncompressed = false;
            }
        }
        const status = res.status;
        if (!options.follow_redirects or options.whole_server) return res;
        const next_method = redirectMethod(res.status, current_method, options.method_token) orelse return res;
        if (payload == .stream and redirectKeepsBody(status, next_method)) return res;
        const location = res.head.header("location") orelse {
            if (res.status == 307 or res.status == 308) return res;
            return error.BadRedirect;
        };
        if (redirects >= c.options.max_redirects) return error.TooManyRedirects;
        redirects += 1;
        const cap = "https://".len + url.host.len + ":65535[]".len + url.path.len + url.query.len + location.len + http.max_merged_path;
        const buf = try c.mem().alloc(u8, cap);
        errdefer c.mem().free(buf);
        const resolved = try http.resolveLocation(url, location, buf);
        const next_url = http.Url.parse(resolved) catch return error.BadRedirect;
        if (plain and next_url.scheme != .http) return error.UnsupportedScheme;
        if (refusesSchemeDowngrade(options, url, next_url)) return error.RedirectRefused;
        if (options.redirect_filter) |f| {
            if (!f.allow(f.ctx, url, next_url)) return error.RedirectRefused;
        }
        res.deinit();
        if (url_owned) |s| c.mem().free(s);
        url_owned = buf;
        url = next_url;
        if (!redirectKeepsBody(status, next_method)) payload = .none;
        current_method = next_method;
    }
}

/// The headers of one hop over a round tripper: what `writeHead` does with
/// credentials and cookies on a wire.
fn hopHeaders(c: *Client, arena: std.mem.Allocator, url: http.Url, headers: []const http.Header, strip_sensitive: bool) Error![]const http.Header {
    const jar = c.options.cookie_jar;
    if (!strip_sensitive and jar == null) return headers;
    var out: std.ArrayList(http.Header) = try .initCapacity(arena, headers.len + 1);
    var cookie: std.Io.Writer.Allocating = .init(arena);
    var cookie_at: ?usize = null;
    for (headers) |hd| {
        const is_cookie = std.ascii.eqlIgnoreCase(hd.name, "cookie");
        if (strip_sensitive and (is_cookie or std.ascii.eqlIgnoreCase(hd.name, "authorization") or
            std.ascii.eqlIgnoreCase(hd.name, "proxy-authorization") or std.ascii.eqlIgnoreCase(hd.name, "host"))) continue;
        if (is_cookie and cookie_at == null) {
            cookie_at = out.items.len;
            cookie.writer.writeAll(hd.value) catch return error.OutOfMemory;
        }
        out.appendAssumeCapacity(hd);
    }
    if (jar) |j| {
        const wrote = j.write_cookies(j.ctx, url, &cookie.writer, if (cookie_at != null) "; " else "") catch return error.OutOfMemory;
        if (cookie_at) |i| {
            out.items[i].value = cookie.written();
        } else if (wrote) out.appendAssumeCapacity(.{ .name = "Cookie", .value = cookie.written() });
    }
    return out.items;
}

/// One application interceptor (`Options.interceptors`). Shape after OkHttp's
/// application `Interceptor` and Go's `http.RoundTripper` middleware idiom:
/// it sees the request as a `Chain`, may change it, and calls
/// `chain.proceed()` for the rest of the interceptors and, last, the real
/// exchange.
///
/// Rules:
///   * `proceed` may be called 0..n times. 0 = short-circuit (return an
///     error such as `error.Intercepted`, or answer with `Client.synthetic`);
///     n > 1 = retry. Each `proceed`
///     is a whole `request`: redirects and the client's stale-connection
///     retry run inside it, so the interceptor sees ONE call per request,
///     not one per hop.
///   * It must `deinit` every `Response` it got from `proceed` and does not
///     return, e.g. the 503 it retries after; the one it returns passes to
///     the caller.
///   * `chain.options` and the other request fields may be replaced before
///     `proceed`; the change reaches the downstream interceptors and the
///     exchange only. Slices set there (headers, body, url) must stay valid
///     until the interceptor returns.
///   * A retry of a request with `body_stream` needs a new body: the reader
///     of the attempt before is refused with `error.RequestBodyFailed`.
///   * The interceptor runs on a task of the `Io` when `total_timeout_ms` is
///     set (see `Options.total_timeout_ms`), possibly another thread than
///     the caller's, and concurrent requests run it concurrently: its `ctx`
///     must be thread-safe.
///   * Do not call `request` on the same `Client` from inside an
///     interceptor: it would run the chain again, without bound. Use
///     another client (one without interceptors) for a side request such as
///     a token refresh.
pub const Interceptor = struct {
    ctx: ?*anyopaque = null,
    intercept: *const fn (ctx: ?*anyopaque, chain: *Chain) Error!Response,
};

/// What an `Interceptor` sees: the request it may change before `proceed`.
/// Each interceptor gets its OWN `Chain`; `proceed` makes the next one from a
/// copy of this one, so a chain can neither run past the end of the list nor
/// recurse deeper than it. Leave `exchange`, `index`, `deadline` and
/// `sent_stream` alone.
pub const Chain = struct {
    client: *Client,
    method: http.Method,
    url: []const u8,
    /// A copy: replacing `headers`, `body`, ... changes the downstream call
    /// only.
    options: RequestOptions,
    /// The real exchange (TLS-capable for `request`, `http://`-only for
    /// `requestPlain`, so the plain call graph stays TLS-free).
    exchange: *const fn (*Client, http.Method, []const u8, RequestOptions) Error!Response,
    /// Index of the next interceptor.
    index: usize = 0,
    /// The `total_timeout_ms` budget of the whole chain, retries included.
    deadline: ?std.Io.Clock.Timestamp = null,
    /// The `body_stream` reader the last exchange was given: what is left in
    /// it is not the body any more, and could pass for one.
    sent_stream: ?*?*std.Io.Reader = null,

    /// Run the next interceptor, or the real exchange after the last one.
    /// `error.Timeout` when the chain's whole budget is spent (checked
    /// before each call, so a retry loop cannot start fresh work on it).
    /// The `Response` is the caller's to `deinit`.
    pub fn proceed(self: *Chain) Error!Response {
        try self.client.checkDeadline(self.deadline);
        const list = self.client.options.interceptors;
        if (self.index >= list.len) {
            if (self.sent_stream) |sent| if (self.options.body_stream) |b| {
                if (sent.* == b.reader) return error.RequestBodyFailed;
                sent.* = b.reader;
            };
            return self.exchange(self.client, self.method, self.url, self.options);
        }
        const it = list[self.index];
        var next = self.*;
        next.index = self.index + 1;
        return it.intercept(it.ctx, &next);
    }
};

/// `request`/`requestPlain` with `Options.interceptors` set. `total_timeout_ms`
/// bounds the whole chain (Go: `Client.Timeout` covers the whole exchange,
/// retries by a `RoundTripper` included): the chain runs on one bounded task,
/// and the real exchange inside it is called without a second bound.
fn requestIntercepted(
    c: *Client,
    method: http.Method,
    url_text: []const u8,
    options: RequestOptions,
    exchange: *const fn (*Client, http.Method, []const u8, RequestOptions) Error!Response,
) Error!Response {
    const deadline = c.totalDeadline();
    var sent_stream: ?*std.Io.Reader = null;
    var chain: Chain = .{ .client = c, .method = method, .url = url_text, .options = options, .exchange = exchange, .deadline = deadline, .sent_stream = &sent_stream };
    if (deadline == null) return chain.proceed();
    return runBounded(c.io, c.options.inline_blocking, deadline, Chain.proceed, .{&chain}) catch |err| switch (err) {
        // As in `request`: nothing to cancel without a spare unit of
        // concurrency; `proceed` still checks the deadline between calls.
        error.ConcurrencyUnavailable => chain.proceed(),
        else => |e| e,
    };
}

/// Perform a request, following redirects per `RequestOptions`. The returned
/// `Response` owns a connection — read the body via `Response.reader` and
/// always call `Response.deinit`.
///
/// A connection from the pool, or any over HTTP/2, that fails before a response
/// head is replaced by a new one, once, and the request sent again when nothing
/// of it was written, the server refused it (HTTP/2), or it may be repeated
/// (`Method.isRepeatable`); else `error.RequestLost`.
///
/// `error.InvalidOptions` when `init` got options no request can use: std's
/// buffered reader asserts a non-empty buffer, and the idle reaper's batch is
/// a fixed array of `Pool.max_reap_batch`.
fn checkOptions(c: *const Client) Error!void {
    if (c.options.read_buffer_size == 0) return error.InvalidOptions;
    if (c.options.pool.max_idle_total > Pool.max_reap_batch) return error.InvalidOptions;
    if (c.options.tls.early_data and c.options.tls.sessions == null) return error.InvalidOptions;
}

pub fn request(c: *Client, method: http.Method, url_text: []const u8, options: RequestOptions) Error!Response {
    try c.checkOptions();
    if (c.options.interceptors.len != 0) return c.requestIntercepted(method, url_text, options, requestInner);
    const deadline = c.totalDeadline() orelse return c.requestInner(method, url_text, options);
    return runBounded(c.io, c.options.inline_blocking, deadline, requestInner, .{ c, method, url_text, options }) catch |err| switch (err) {
        // See `connectStream` for the same fallback: without a spare unit of
        // concurrency there is nothing to cancel, so the exchange runs on
        // this thread with only the between-phase deadline checks below.
        error.ConcurrencyUnavailable => c.requestInner(method, url_text, options),
        else => |e| e,
    };
}

/// What `warm` found.
pub const Warmed = enum {
    /// A connection was there: an idle one, or one of HTTP/2 that takes
    /// another request.
    stood,
    /// One was made, and waits in the pool.
    made,
};

/// Has a connection to the origin of `url_text` stand ready, so that the next
/// request to it need not wait for one: nothing is sent to the server but
/// what making the connection takes (TCP, for `https://` the TLS handshake,
/// and what HTTP/2 says first). Where the pool has one that a request would
/// take, that is all; else one is made as a request's would be (the proxy,
/// `connect_timeout_ms`, `PoolOptions.max_conns_per_host`, for whose slot it
/// waits no longer than `total_timeout_ms`) and put into the pool, where it
/// ages like any idle one. `address_hint` as `RequestOptions.address_hint`.
///
/// For a caller that knows a request is coming, or that has two ways to a
/// server and takes the one that stands first. It blocks; a caller that
/// wants it beside other work runs it as a task, and canceling that task ends
/// it with `error.Canceled` and without a connection. Nothing says that the
/// connection is still there when the request comes: another request may
/// have taken it, and the server may have closed it.
///
/// `error.InvalidOptions`: without a pool (`PoolOptions.enabled`), where a
/// connection made would have nowhere to wait, and with a round tripper.
pub fn warm(c: *Client, url_text: []const u8, address_hint: []const net.IpAddress) Error!Warmed {
    try c.checkOptions();
    if (c.options.round_tripper != null or !c.options.pool.enabled) return error.InvalidOptions;
    const url = try http.Url.parse(url_text);
    const to: Where = .{ .hint = address_hint[0..@min(address_hint.len, max_addresses)] };
    var reused = false;
    const conn = try c.acquireConn(url, &reused, c.totalDeadline(), false, &to);
    // An exchange of HTTP/2 on which nothing was sent: its connection is in
    // the pool already, and only the place in it is given back.
    if (conn.parent != null) c.retire(conn) else c.pool.release(conn, c.nowMs());
    return if (reused) .stood else .made;
}

/// `request`'s body, run either on the caller's thread or on the concurrent
/// task `request` bounds. The `checkDeadline` calls here are NOT the timeout
/// mechanism (they cannot interrupt a blocking read — that is what
/// `runBounded` is for); they are what still holds when no unit of
/// concurrency was available, and they stop a redirect chain or a stale-conn
/// retry from starting fresh work on a budget that is already spent.
fn requestInner(c: *Client, method: http.Method, url_text: []const u8, options: RequestOptions) Error!Response {
    if (c.options.round_tripper) |rt| return c.requestViaRoundTripper(rt, method, url_text, options, false);
    const deadline = c.totalDeadline();

    var url = try http.Url.parse(url_text);
    try validateHeaders(options.headers);
    try validateMethod(method, options.method_token);
    if (options.upgrade) |up| try up.check(method, &options);
    try c.checkAddresses(url, &options);
    var payload: Payload = try .init(&options);
    // A1 G5 (extended 2026-09-11): the caller's OWN destination is gated
    // too, not just a redirect target — before this, `redirect_filter`
    // covered only hop-to-hop, so a consumer that lets a user supply the
    // request URL directly (no redirect involved at all) had no gate on it.
    // `from == to` here is how a filter tells the first dial apart from an
    // actual redirect hop (see `RedirectFilter.allow`'s doc).
    if (options.redirect_filter) |f| {
        if (!f.allow(f.ctx, url, url)) return error.RedirectRefused;
    }
    if (options.whole_server) url = try wholeServer(method, url);
    // Slices in `original_url` point into `url_text` (caller-owned, valid for
    // the whole call), so keeping this copy around stays valid even after
    // `url` itself gets reassigned to a redirect target below.
    const original_url = url;
    var current_method = method;
    var url_owned: ?[]u8 = null;
    defer if (url_owned) |s| c.mem().free(s);
    const h1_only = needsHttp1(options.headers);
    var no_early = !c.options.tls.early_data or options.no_early_data or options.upgrade != null or h1_only;

    var redirects: u8 = 0;
    while (true) {
        try c.checkDeadline(deadline);

        // Strip credential-bearing headers unless this hop's target is the
        // *exact same origin* (scheme + host + port) as the original request
        // — a host-only check would keep sending Authorization/Cookie across
        // a same-host https→http downgrade or a same-host port change
        // (CVE-2018-18074 class: cleartext credential / cross-service leak).
        const strip_sensitive = crossOrigin(original_url, url);
        const plan = payload.plan();
        const ask_gzip = options.upgrade == null and c.requestsGzip(current_method, options.headers);
        var where = hopWhere(&options, original_url, url);
        const early: EarlyRequest = .{
            .method = current_method,
            .url = url,
            .headers = options.headers,
            .strip_sensitive = strip_sensitive,
            .ask_gzip = ask_gzip,
            .interim = options.interim != null,
            .deadline = deadline,
        };
        if (!no_early and plan == .none and current_method.isSafe()) where.early = &early;
        const to = &where;

        var reused = false;
        var conn = if (options.upgrade != null)
            try c.acquireUpgradable(url, &reused, deadline, true, to)
        else
            try c.acquireConn(url, &reused, deadline, h1_only, to);
        // `owned` guards the errdefer below across the two places later in
        // this same iteration that explicitly `conn.destroy()` and then may
        // still return an error (the stale-connection retry's redial, and
        // the redirect path a few lines down): a bare `errdefer
        // conn.destroy()` would fire AGAIN on the already-freed `conn` in
        // either case — a real double-free, reproduced by the
        // "stale-conn retry whose redial ALSO fails" test below (it used to
        // segfault inside `destroy`, called from this very `errdefer`). Same
        // idiom as `requestInnerPlain`'s `owned` flag; see its doc comment.
        var owned = true;
        errdefer if (owned) conn.destroy();
        conn.interim = options.interim;

        const head = c.sendAndReadHead(conn, current_method, options.method_token, url, options.headers, plan, &payload, strip_sensitive, ask_gzip, options.upgrade) catch |err| retry: {
            // Exactly once, and only when `judgeRetry` allows it. We still
            // hold the full request (method/url/headers and, on this
            // in-memory-body path, `payload` itself) and can resend it
            // byte-for-byte on a fresh connection.
            //
            // `requestStreaming`/`Upload` deliberately get a narrower version
            // of this (only before any caller body byte is touched) — see
            // its doc comment for why a blanket retry is not safe there.
            try judgeRetry(conn, reused, err, &payload, current_method, options.headers);
            // A retry is fresh work: it must not start on a budget that is
            // already spent. Without this, a `runBounded` deadline that fires
            // during the first attempt would be *absorbed* by the retry —
            // cancelation is delivered to one cancelation point only, so the
            // second attempt would block with nothing left to interrupt it
            // and `Future.cancel` would wait on it forever. (`Canceled` is
            // deliberately absent from `isStaleConnError`, which is the other
            // half of that guard.)
            try c.checkDeadline(deadline);
            conn.destroy();
            owned = false;
            where.early = null; // the second attempt takes no chances
            conn = if (options.upgrade != null)
                try c.acquireUpgradable(url, &reused, deadline, false, to)
            else
                try c.checkoutConn(url, &reused, deadline, false, h1_only, to, dialConn);
            owned = true;
            conn.interim = options.interim;
            break :retry try c.sendAndReadHead(conn, current_method, options.method_token, url, options.headers, plan, &payload, strip_sensitive, ask_gzip, options.upgrade);
        };

        // Too Early (RFC 8470 §5.2): the server wants it after the handshake.
        // A 425 to a request that was not early is the caller's.
        if (head.status == 425 and conn.went_early) {
            if (conn.h2 != null) c.retire(conn) else conn.destroy();
            owned = false;
            no_early = true;
            continue;
        }

        redirect: {
            if (!options.follow_redirects or options.whole_server) break :redirect;
            const next_method = redirectMethod(head.status, current_method, options.method_token) orelse break :redirect;
            if (payload == .stream and redirectKeepsBody(head.status, next_method)) break :redirect;
            const location = head.header("location") orelse {
                // Like Go: 307/308 without Location is returned to the
                // caller; on 301–303 it is a protocol error.
                if (head.status == 307 or head.status == 308) break :redirect;
                return error.BadRedirect;
            };
            if (redirects >= c.options.max_redirects) return error.TooManyRedirects;
            redirects += 1;

            const cap = "https://".len + url.host.len + ":65535[]".len +
                url.path.len + url.query.len + location.len + http.max_merged_path;
            const buf = try c.mem().alloc(u8, cap);
            errdefer c.mem().free(buf);
            const resolved = try http.resolveLocation(url, location, buf);
            // Parsed BEFORE `conn.destroy()` below (same "check-before-destroy"
            // ordering as `requestInnerPlain`'s redirect branch — see its
            // `owned` doc comment): `resolveLocation` copies an absolute
            // `http(s)://` Location header through unchecked, so a peer can
            // send one that fails `Url.parse` — that used to be checked
            // AFTER `conn.destroy()`, another `errdefer if (owned) …`-class
            // double-free, just gated on a malformed redirect target instead
            // of a failed redial.
            const next_url = http.Url.parse(resolved) catch return error.BadRedirect;
            // The destination gates, before `conn.destroy()` for the same
            // reason as the parse above, and before any dial: a refused
            // host receives nothing.
            if (refusesSchemeDowngrade(options, url, next_url)) return error.RedirectRefused;
            if (options.redirect_filter) |f| {
                if (!f.allow(f.ctx, url, next_url)) return error.RedirectRefused;
            }

            // h1: closed, the redirect's body is not read. h2: the stream is
            // reset and the connection pooled for the next hop.
            if (conn.h2 != null) c.retire(conn) else conn.destroy();
            owned = false;
            if (url_owned) |s| c.mem().free(s);
            url_owned = buf;
            url = next_url;
            if (!redirectKeepsBody(head.status, next_method)) payload = .none;
            current_method = next_method;
            continue;
        }

        return c.makeResponse(conn, current_method, head, ask_gzip, options.body_read_timeout_ms orelse c.options.body_read_timeout_ms);
    }
}

/// `RequestOptions.addresses`, cut to `max_addresses`.
fn firstAddresses(options: *const RequestOptions) []const net.IpAddress {
    return options.addresses[0..@min(options.addresses.len, max_addresses)];
}

/// Where a connection of a request is made, when one has to be: nowhere but
/// at `pin` (`RequestOptions.addresses`), else at `hint` in place of a lookup
/// (`RequestOptions.address_hint`), else where a lookup of the name says.
/// Only `pin` decides which pooled connection may be taken.
const Where = struct {
    pin: []const net.IpAddress = &.{},
    hint: []const net.IpAddress = &.{},
    /// The request the connection is made for, when it may go with the
    /// ClientHello (`TlsOptions.early_data`).
    early: ?*const EarlyRequest = null,
};

/// A request without a body, before there is a connection for it. Names
/// nothing of TLS (`dialPlain`'s contract).
const EarlyRequest = struct {
    method: http.Method,
    url: http.Url,
    headers: []const http.Header,
    strip_sensitive: bool,
    ask_gzip: bool,
    interim: bool,
    /// The request's own: no second dial after it.
    deadline: ?std.Io.Clock.Timestamp,
};

/// `RequestOptions.addresses` and `address_hint`, each cut to
/// `max_addresses`: of the first URL's origin.
fn firstWhere(options: *const RequestOptions) Where {
    return .{
        .pin = firstAddresses(options),
        .hint = options.address_hint[0..@min(options.address_hint.len, max_addresses)],
    };
}

/// Where the hop to `url` is made: as the request says while it stays on the
/// first URL's origin.
fn hopWhere(options: *const RequestOptions, first: http.Url, url: http.Url) Where {
    return if (crossOrigin(first, url)) .{} else firstWhere(options);
}

/// `RequestOptions.addresses` and a proxy exclude each other. The proxy choice
/// is the origin's, so judging the first URL covers every hop that takes them.
fn checkAddresses(c: *Client, url: http.Url, options: *const RequestOptions) Error!void {
    if (options.addresses.len != 0 and try c.proxyFor(url) != null) return error.InvalidOptions;
}

/// `a` as dialed for a URL with `port` (0 in `a` means that one).
fn dialAddress(a: net.IpAddress, port: u16) net.IpAddress {
    var out = a;
    if (out.getPort() == 0) out.setPort(port);
    return out;
}

/// Whether a pooled connection made to `peer` (null: by a lookup of the name,
/// or through a proxy) may serve a request with the address list `to`. With a
/// list, the peer has to be in it; without one, the connection must not have
/// been made by one.
fn peerAllowed(peer: ?net.IpAddress, to: []const net.IpAddress, port: u16) bool {
    const p = peer orelse return to.len == 0;
    for (to) |a| {
        const d = dialAddress(a, port);
        if (!p.eql(&d)) continue;
        // `eql` leaves the zone out; fe80::1 on two links is two hosts.
        if (p == .ip6 and p.ip6.interface.index != d.ip6.interface.index) continue;
        return true;
    }
    return false;
}

/// A redirect hop from `https://` to `http://` the caller did not allow
/// (`RequestOptions.allow_https_to_http_redirect`). `requestPlain` never
/// needs it: it refuses `https://` on every hop already.
fn refusesSchemeDowngrade(options: RequestOptions, from: http.Url, to: http.Url) bool {
    return from.scheme == .https and to.scheme == .http and !options.allow_https_to_http_redirect;
}

/// `request`'s plaintext-only twin: identical redirect/retry/pooling
/// behavior, but every dial goes through `acquireConnPlain`/`dialPlain`
/// instead of `acquireConn`/`dialConn` — so this function's own text, and
/// everything it calls, must never name `dialConn`/`dialTls`/`ensureCaBundle`
/// either (see `dialPlain`'s doc comment). `http://` only: an `https://`
/// URL, whether passed in directly or reached via a redirect hop, fails with
/// `error.UnsupportedScheme` rather than silently downgrading or upgrading —
/// this client speaks TLS to nothing, ever.
///
/// This and `requestInnerPlain`/`acquireConnPlain` are intentionally a
/// separate copy of `request`/`requestInner`/`acquireConn` rather than a
/// shared implementation parameterized on which dialer to use: a shared
/// implementation would have to name both dialers from one place, which is
/// exactly the reachability trap `dialConn`'s dispatcher already
/// demonstrates (see its doc comment) — the duplication here is what keeps
/// this call graph provably TLS-free rather than merely usually-TLS-free.
pub fn requestPlain(c: *Client, method: http.Method, url_text: []const u8, options: RequestOptions) Error!Response {
    try c.checkOptions();
    if (c.options.interceptors.len != 0) return c.requestIntercepted(method, url_text, options, requestInnerPlain);
    const deadline = c.totalDeadline() orelse return c.requestInnerPlain(method, url_text, options);
    return runBounded(c.io, c.options.inline_blocking, deadline, requestInnerPlain, .{ c, method, url_text, options }) catch |err| switch (err) {
        error.ConcurrencyUnavailable => c.requestInnerPlain(method, url_text, options),
        else => |e| e,
    };
}

fn requestInnerPlain(c: *Client, method: http.Method, url_text: []const u8, options: RequestOptions) Error!Response {
    if (c.options.round_tripper) |rt| return c.requestViaRoundTripper(rt, method, url_text, options, true);
    const deadline = c.totalDeadline();

    var url = try http.Url.parse(url_text);
    if (url.scheme != .http) return error.UnsupportedScheme;
    try validateHeaders(options.headers);
    try validateMethod(method, options.method_token);
    if (options.upgrade) |up| try up.check(method, &options);
    try c.checkAddresses(url, &options);
    var payload: Payload = try .init(&options);
    // A1 G5 (extended 2026-09-11) — see `requestInner`'s identical gate.
    if (options.redirect_filter) |f| {
        if (!f.allow(f.ctx, url, url)) return error.RedirectRefused;
    }
    if (options.whole_server) url = try wholeServer(method, url);
    const original_url = url;
    var current_method = method;
    var url_owned: ?[]u8 = null;
    defer if (url_owned) |s| c.mem().free(s);

    var redirects: u8 = 0;
    while (true) {
        try c.checkDeadline(deadline);

        const strip_sensitive = crossOrigin(original_url, url);
        const plan = payload.plan();
        const ask_gzip = options.upgrade == null and c.requestsGzip(current_method, options.headers);
        const to = &hopWhere(&options, original_url, url);

        var reused = false;
        var conn = try c.acquireConnPlain(url, &reused, deadline, to);
        // `owned` guards the errdefer below across the two places later in
        // this same iteration that explicitly `conn.destroy()` and then may
        // still return an error (the stale-connection retry's redial, and
        // the redirect-scheme check): a bare `errdefer conn.destroy()` would
        // fire AGAIN on the already-freed `conn` in either case — this is a
        // real double-free this function hit during development (see the
        // "a redirect to https:// fails closed" test, which forces the
        // redirect-branch case) — so ownership is tracked explicitly instead
        // of assumed from scope alone.
        var owned = true;
        errdefer if (owned) conn.destroy();
        conn.interim = options.interim;

        const head = c.sendAndReadHead(conn, current_method, options.method_token, url, options.headers, plan, &payload, strip_sensitive, ask_gzip, options.upgrade) catch |err| retry: {
            try judgeRetry(conn, reused, err, &payload, current_method, options.headers);
            try c.checkDeadline(deadline);
            conn.destroy();
            owned = false;
            conn = try c.checkoutConn(url, &reused, deadline, false, false, to, dialPlain);
            owned = true;
            conn.interim = options.interim;
            break :retry try c.sendAndReadHead(conn, current_method, options.method_token, url, options.headers, plan, &payload, strip_sensitive, ask_gzip, options.upgrade);
        };

        redirect: {
            if (!options.follow_redirects or options.whole_server) break :redirect;
            const next_method = redirectMethod(head.status, current_method, options.method_token) orelse break :redirect;
            if (payload == .stream and redirectKeepsBody(head.status, next_method)) break :redirect;
            const location = head.header("location") orelse {
                if (head.status == 307 or head.status == 308) break :redirect;
                return error.BadRedirect;
            };
            if (redirects >= c.options.max_redirects) return error.TooManyRedirects;
            redirects += 1;

            const cap = "https://".len + url.host.len + ":65535[]".len +
                url.path.len + url.query.len + location.len + http.max_merged_path;
            const buf = try c.mem().alloc(u8, cap);
            errdefer c.mem().free(buf);
            const resolved = try http.resolveLocation(url, location, buf);
            const next_url = http.Url.parse(resolved) catch return error.BadRedirect;
            // A redirect can point anywhere, including `https://`; this
            // client never dials TLS, so that is a clean typed error here
            // rather than a silent scheme change. Checked BEFORE
            // `conn.destroy()` below (see `owned`'s doc comment) so this
            // return can never double-free it.
            if (next_url.scheme != .http) return error.UnsupportedScheme;
            if (options.redirect_filter) |f| {
                if (!f.allow(f.ctx, url, next_url)) return error.RedirectRefused;
            }

            conn.destroy();
            owned = false;
            if (url_owned) |s| c.mem().free(s);
            url_owned = buf;
            url = next_url;
            if (!redirectKeepsBody(head.status, next_method)) payload = .none;
            current_method = next_method;
            continue;
        }

        return c.makeResponse(conn, current_method, head, ask_gzip, options.body_read_timeout_ms orelse c.options.body_read_timeout_ms);
    }
}

/// A response with its (single-use) connection. Slices in `head`/`reason`
/// stay valid until `deinit`.
pub const Response = struct {
    status: u16,
    reason: []const u8,
    /// The head as received — `Content-Encoding`/`Content-Length` included
    /// even when `uncompressed` (use `header` for Go's view).
    head: h1.ResponseHead,
    conn: *Conn,
    /// Set when this client asked for gzip and is decoding the body
    /// (`Options.decompress`): `reader` yields the
    /// decoded bytes. Go's `Response.Uncompressed`.
    uncompressed: bool = false,
    gunzip: ?*Gunzip = null,

    /// First value of a response header (case-insensitive), or null. When
    /// `uncompressed`, `Content-Encoding` and `Content-Length` read as
    /// absent: they describe the bytes on the wire, not the ones `reader`
    /// hands out (Go deletes both).
    pub fn header(res: *const Response, name: []const u8) ?[]const u8 {
        if (res.uncompressed and (std.ascii.eqlIgnoreCase(name, "content-encoding") or
            std.ascii.eqlIgnoreCase(name, "content-length"))) return null;
        return res.head.header(name);
    }

    /// Streaming body reader (chunked / Content-Length framing already
    /// decoded, and gzip when `uncompressed`; reads to end-of-body). Valid
    /// until `deinit`.
    pub fn reader(res: *Response) *std.Io.Reader {
        if (res.gunzip) |g| return &g.reader;
        return res.rawReader();
    }

    fn rawReader(res: *Response) *std.Io.Reader {
        return switch (res.conn.body) {
            .none => |*r| r,
            .chunked => |*cr| &cr.reader,
            .limited => |*lr| &lr.reader,
            .until_close => res.conn.plainReader(),
            .h2 => |r| r,
            .streamed => |*b| &b.reader,
            .unset => unreachable,
        };
    }

    /// The HTTP version the response came over: `.http2` when the request
    /// went over an h2 connection (`Options.http2`); for a response made with
    /// `synthetic`, what it was given.
    pub fn proto(res: *const Response) Proto {
        if (res.conn.synthetic) return res.conn.synthetic_proto;
        if (res.conn.h2 != null) return .http2;
        return if (res.head.http1_0) .http1_0 else .http1_1;
    }

    /// First value of a trailer field (case-insensitive) — the h2 trailer
    /// section or a chunked HTTP/1.1 body's, Go's `Response.Trailer`. Known
    /// only once the body has been read to its end; null before and when
    /// there is none. An HTTP/1.1 trailer section shares `max_head_bytes`
    /// with the head: lines past it are dropped (`trailersTruncated`).
    /// Valid until `deinit`. Over HTTP/3 the call may wait for the end of the
    /// stream, at most as long as one read of the body may.
    pub fn trailer(res: *const Response, name: []const u8) ?[]const u8 {
        if (res.conn.h2 != null) return res.conn.client.options.http2.?.vt.trailer(res.conn, name);
        if (res.conn.synthetic_body) |s| {
            var i: usize = 0;
            while (res.syntheticTrailer(s, i)) |f| : (i += 1) if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
            return null;
        }
        return switch (res.conn.body) {
            .chunked => |*cr| if (cr.state == .done) cr.trailer(name) else null,
            else => null,
        };
    }

    fn syntheticTrailer(res: *const Response, s: SyntheticBody, index: usize) ?http.Header {
        const at = s.trailer_at orelse return null;
        return switch (res.conn.body) {
            .streamed => |*b| if (b.drained()) at(s.ctx, index) else null,
            else => null,
        };
    }

    /// Every trailer field, in the order they came and a repeated name as often
    /// as it came, for a relay that knows none of the names; under the same
    /// conditions as `trailer`, empty when that would answer null for all. A copy
    /// in `arena`: names and values live as long as that, and nothing else frees
    /// them. Fails when the server's trailers are lost, which `trailer` cannot
    /// say: over HTTP/2 a body still on its way (`Upload.beside`) may have ended
    /// the stream. Not over HTTP/3 or another `SyntheticBody`, which has no way
    /// to tell: the list is short then, or empty.
    pub fn trailersAlloc(res: *const Response, arena: std.mem.Allocator) Error![]const http.Header {
        if (res.conn.h2 != null) return res.conn.client.options.http2.?.vt.trailers(res.conn, arena);
        var list: std.ArrayList(http.Header) = .empty;
        if (res.conn.synthetic_body) |s| {
            var i: usize = 0;
            while (res.syntheticTrailer(s, i)) |f| : (i += 1) try list.append(arena, try dupeHeader(arena, f));
        } else switch (res.conn.body) {
            .chunked => |*cr| if (cr.state == .done) {
                var it = cr.iterateTrailers();
                while (it.next()) |f| try list.append(arena, try dupeHeader(arena, .{ .name = f.name, .value = f.value }));
            },
            else => {},
        }
        return list.items;
    }

    fn dupeHeader(arena: std.mem.Allocator, f: http.Header) error{OutOfMemory}!http.Header {
        return .{ .name = try arena.dupe(u8, f.name), .value = try arena.dupe(u8, f.value) };
    }

    /// The HTTP/1.1 trailer section did not fit what `max_head_bytes` left
    /// after the head, so `trailer` may answer null for a field that was
    /// sent (the dropped lines were still read off the wire).
    pub fn trailersTruncated(res: *const Response) bool {
        if (res.conn.h2 != null) return false;
        return switch (res.conn.body) {
            // A head that filled `head_buf` leaves no capture buffer, and
            // `ChunkedReader` then discards without flagging: anything past
            // the closing CRLF was a dropped trailer line.
            .chunked => |*cr| cr.trailers_overflow or (cr.trailer_buf.len == 0 and cr.trailer_bytes_seen > 2),
            else => false,
        };
    }

    /// Recover the real cause behind an `error.ReadFailed` reported by
    /// `reader()` (or anything built on it — a line/SSE parser, a manual
    /// `readSliceShort`, …). `*std.Io.Reader`'s own error set is exactly
    /// `{ReadFailed, EndOfStream}` (CONVENTIONS.md §2) and cannot carry
    /// `error.Canceled`, so a caller driving `reader()` directly — unlike
    /// `readAllAlloc`, which already does this internally — has no way to
    /// tell a `std.Io` cancelation from a dead connection. This is that
    /// missing seam: it asks the same question `Conn.readFailure` answers
    /// for `readAllAlloc`, without making `Conn` itself public. Call it
    /// right after `reader()` (or a parser over it) reports
    /// `error.ReadFailed` — it describes that failure, not a future one.
    pub fn readFailure(res: *Response) Error {
        if (res.gunzip) |g| if (g.failure) |f| return f;
        if (res.conn.h2 != null) if (res.conn.client.options.http2.?.vt.read_failure(res.conn)) |f| return f;
        if (res.conn.synthetic_tunnel != null) return res.conn.tunnelFailure() orelse error.ReadFailed;
        if (res.conn.body == .streamed) {
            const b = &res.conn.body.streamed;
            const s = res.conn.synthetic_body.?;
            if (b.failed and !b.short) if (s.failure) |why| if (why(s.ctx)) |f| return f;
        }
        return res.conn.readFailure();
    }

    /// Read the whole remaining body into an allocated buffer
    /// (`error.BodyTooLarge` beyond `max_len`).
    pub fn readAllAlloc(res: *Response, gpa: std.mem.Allocator, max_len: usize) Error![]u8 {
        // `std.Io.Reader.LimitedAllocError` is exactly `{OutOfMemory,
        // ReadFailed, StreamTooLong}` — an `else` arm here used to fold
        // `ReadFailed` in blind, discarding the same `error.Canceled` that
        // `Conn.readFailure` already recovers one call away in `sendAndReadHead`
        // (see its doc comment: both TLS and plaintext funnel through the same
        // socket reader, so this one check covers a chunked, Content-Length,
        // or until-close body alike).
        return res.reader().allocRemaining(gpa, .limited(max_len)) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.StreamTooLong => error.BodyTooLarge,
            error.ReadFailed => res.readFailure(),
        };
    }

    /// `readAllAlloc` with a deadline: `error.Timeout` when the whole body
    /// has not arrived `timeout_ms` from now (0 = unbounded). For a caller
    /// that wants the body in one piece and cannot let a peer that sent its
    /// head and then stalls (or trickles) park the thread — the gap
    /// `total_timeout_ms` leaves by design. Enforced like the client's other
    /// budgets (a concurrent task, canceled at the deadline); with no
    /// concurrency to give (`Options.inline_blocking`, a full `Threaded`) it
    /// reads unbounded. A timed-out connection is not reused.
    pub fn readAllAllocTimeout(res: *Response, gpa: std.mem.Allocator, max_len: usize, timeout_ms: u32) Error![]u8 {
        if (timeout_ms == 0) return res.readAllAlloc(gpa, max_len);
        const c = res.conn.client;
        const deadline: std.Io.Clock.Timestamp = .fromNow(c.io, .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake });
        return runBounded(c.io, c.options.inline_blocking, deadline, readAllAlloc, .{ res, gpa, max_len }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => res.readAllAlloc(gpa, max_len),
            else => |e| e,
        };
    }

    /// After `101 Switching Protocols` to a request that asked for an
    /// upgrade (`Connection: Upgrade` + `Upgrade` in its headers): the
    /// connection itself, to speak the new protocol on — Go's 101 response
    /// body as an `io.ReadWriteCloser`. Its reader may already hold bytes
    /// the server sent behind the 101. Valid until `deinit`, which closes the
    /// connection (a 101 is never pooled). Null for any other status, and for
    /// a response `Client.synthetic` built without a `tunnel`: it has no
    /// connection.
    ///
    /// With `RequestOptions.upgrade` also after the 2xx of an h2 or h3 server: the
    /// stream, which `deinit` resets unless both sides ended it
    /// (`Upgraded.finish`), leaving its connection in the pool.
    pub fn upgraded(res: *Response) ?Upgraded {
        if (res.conn.tunnel) return .{ .conn = res.conn };
        // A synthetic 101 has no connection to hand over, and an exchange that
        // shares its connection must not: other exchanges are on it.
        if (res.status != 101 or res.conn.synthetic or res.conn.parent != null) return null;
        return .{ .conn = res.conn };
    }

    /// Whether the request that this answers went with the ClientHello and the
    /// server took it there (`TlsOptions.early_data`). False also for one that
    /// was sent early, refused and sent again.
    pub fn sentEarly(res: *const Response) bool {
        return res.conn.went_early;
    }

    /// Return the connection to the pool when it left the exchange in a
    /// clean, fully-drained, keep-alive-eligible state (see
    /// `Conn.keep_alive_eligible` / `isBodyDrained`); otherwise close it.
    /// Over h2 a body not read to its end resets the stream (RST_STREAM
    /// CANCEL) and the connection is pooled anyway, as in Go. Either way,
    /// frees this response's per-request buffers.
    pub fn deinit(res: *Response) void {
        const conn = res.conn;
        const c = conn.client;
        if (res.gunzip) |g| c.mem().destroy(g);
        c.retire(conn);
        res.* = undefined;
    }
};

/// Done with `conn` after a response: back to the pool when the exchange
/// left it reusable (h1: keep-alive and the body read to its end; h2: the
/// session healthy, the stream released or reset), else closed.
fn retire(c: *Client, conn: *Conn) void {
    if (conn.parent != null) {
        // An h2 exchange: the stream ends; its connection stays pooled.
        _ = c.options.http2.?.vt.release(conn);
        conn.destroy();
        return;
    }
    // An h2 connection itself carries no exchange (its exchanges retire on
    // their own `Conn`s): a checkout that finds it dead passes it by.
    const reusable = if (conn.h2 != null)
        true
    else
        conn.keep_alive_eligible and !conn.upload_open and isBodyDrained(conn) and !hasUnsolicited(conn);
    // A pooled connection reads its next head untimed again.
    if (conn.h2 == null) conn.disarmBodyTimeout();
    conn.went_early = false;
    if (c.options.pool.enabled and reusable) {
        if (c.options.wipe_buffers and conn.h2 == null) conn.wipeUsed();
        c.pool.release(conn, c.nowMs());
    } else {
        conn.destroy();
    }
}

/// Whether a request must go over HTTP/1.1: it asks for a protocol upgrade
/// (`Connection: Upgrade` + `Upgrade`), which h2 has no way to carry (RFC
/// 9113 §8.6). Go asks the same of a WebSocket request (`requiresHTTP1`);
/// any upgrade counts here, as the h1 head writer passes any upgrade on.
fn needsHttp1(headers: []const http.Header) bool {
    var asks_upgrade = false;
    var has_upgrade = false;
    for (headers) |hd| {
        if (std.ascii.eqlIgnoreCase(hd.name, "connection") and h1.tokenListContains(hd.value, "upgrade")) asks_upgrade = true;
        if (std.ascii.eqlIgnoreCase(hd.name, "upgrade")) has_upgrade = true;
    }
    return asks_upgrade and has_upgrade;
}

/// An upgraded connection, or the one stream of an h2 or h3 connection that an
/// extended CONNECT turned into a tunnel (see `Response.upgraded`).
///
/// One task may read while another writes.
pub const Upgraded = struct {
    conn: *Conn,

    /// Bytes from the server. `error.EndOfStream` when it closed the
    /// connection, or ended the stream; `Response.readFailure` says why a read
    /// failed.
    pub fn reader(u: Upgraded) *std.Io.Reader {
        if (u.conn.synthetic_tunnel) |t| return t.reader;
        if (u.conn.tunnel) switch (u.conn.body) {
            .h2 => |r| return r,
            .none => |*r| return r,
            else => unreachable,
        };
        return u.conn.plainReader();
    }

    /// Bytes to the server; `flush`, or the writer's own, sends them. Over h2 and h3 a flush waits
    /// while the server takes no more, as a full socket makes it wait.
    pub fn writer(u: Upgraded) *std.Io.Writer {
        if (u.conn.synthetic_tunnel) |t| return t.writer;
        if (u.conn.tunnel) return u.conn.client.options.http2.?.vt.upload_writer(u.conn);
        // A flush of the TLS writer alone leaves the records in the socket's.
        if (u.conn.tls_client != null or u.conn.parent != null) return &u.conn.through;
        return u.conn.plainWriter();
    }

    /// Push what was written onto the socket (through TLS on `https`).
    pub fn flush(u: Upgraded) Error!void {
        if (!u.conn.tunnel) return u.conn.flushAll();
        u.writer().flush() catch return u.conn.tunnelFailure() orelse error.WriteFailed;
    }

    /// Let every later read of `reader` wait this long at most (0: no limit,
    /// the default whatever `body_read_timeout_ms` says): `error.ReadFailed`
    /// then, with `error.Timeout` from `Response.readFailure`, and the
    /// connection or stream is of no use any more. Not while another task
    /// reads.
    pub fn setReadTimeout(u: Upgraded, ms: u32) void {
        if (u.conn.synthetic_tunnel) |t| return t.set_read_timeout(t.ctx, ms);
        if (u.conn.tunnel) return u.conn.client.options.http2.?.vt.arm_stall(u.conn, ms);
        if (ms == 0) u.conn.disarmBodyTimeout() else u.conn.armBodyTimeout(ms);
    }

    /// End in good order: flush, tell the server nothing more comes (the end of
    /// the stream over h2 and h3, the end of the sending half of the socket otherwise), then read
    /// and drop what it still sends until it ends too, `timeout_ms` at the
    /// longest. True when it did. A stream that ended this way is no reset
    /// to the server, and the connection goes on; without `finish`,
    /// `Response.deinit` resets it. Not while another task reads or writes.
    pub fn finish(u: Upgraded, timeout_ms: u32) bool {
        const c = u.conn.client;
        u.flush() catch return false;
        // Under TLS the end of the sending half would be a cut connection to the
        // server, not a closed one, unless a close_notify went out before it.
        if (u.conn.synthetic_tunnel) |t| {
            t.end(t.ctx);
        } else if (u.conn.tunnel) {
            c.options.http2.?.vt.end_tunnel(u.conn) catch return false;
        } else if (u.conn.tls_client) |*t| {
            t.end() catch return false;
            u.conn.sw.interface.flush() catch return false;
        } else u.conn.stream.shutdown(c.io, .send) catch return false;
        const deadline: std.Io.Clock.Timestamp = .fromNow(c.io, .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake });
        const r = u.reader();
        while (true) {
            r.tossBuffered();
            const left = deadline.durationFromNow(c.io).raw.toMilliseconds();
            if (left <= 0) return false;
            u.setReadTimeout(@intCast(@min(left, std.math.maxInt(u32))));
            r.fillMore() catch |err| return err == error.EndOfStream;
        }
    }

    /// Cut it off: a read blocked in another task returns, over h2 as soon as
    /// the server sends anything on the connection (a PING asks it to), and the
    /// server sees a reset stream. The connection is still closed, or the
    /// stream released, by `Response.deinit`.
    pub fn shutdown(u: Upgraded) void {
        if (u.conn.synthetic_tunnel) |t| return t.shutdown(t.ctx);
        if (u.conn.tunnel) return u.conn.client.options.http2.?.vt.reset_tunnel(u.conn);
        u.conn.stream.shutdown(u.conn.client.io, .both) catch {};
    }
};

// ── streaming uploads ───────────────────────────────────────────────────────

/// Whether this request asks for gzip (`Options.decompress`),
/// by Go's rule (transport.go, `requestedGzip`): not when the caller set its
/// own `Accept-Encoding` — the body is then the caller's to decode — nor
/// with a `Range` (a decoded slice of a gzip stream cannot be decoded), nor
/// on HEAD (nginx ticket 358). Go also treats an empty caller value as
/// unset; here any caller `Accept-Encoding` counts (a judged divergence: an
/// empty one is still a field the caller wrote, and goes on the wire).
fn requestsGzip(c: *const Client, method: http.Method, headers: []const http.Header) bool {
    if (c.options.decompress == null or method == .head) return false;
    for (headers) |hd| {
        if (std.ascii.eqlIgnoreCase(hd.name, "accept-encoding") or
            std.ascii.eqlIgnoreCase(hd.name, "range")) return false;
    }
    return true;
}

/// Frame the body of a response whose head was just read, and wrap it in
/// the gzip decoder when this client asked for gzip (`asked_gzip`, from
/// `requestsGzip`) and got it — `Content-Encoding: gzip` exactly
/// (case-insensitive), the only coding Go decodes; `x-gzip` or a coding
/// list are handed over as sent. Only a response that may have a body is
/// decoded: as in Go (whose `readLoop` wraps only when `hasBody`), a 204, a
/// 304 or a `Content-Length: 0` keeps its `Content-Encoding` and is not
/// `uncompressed`; a 101 hands the connection itself over. On error `conn`
/// is still the caller's.
fn makeResponse(c: *Client, conn: *Conn, method: http.Method, head: h1.ResponseHead, asked_gzip: bool, read_timeout_ms: u32) Error!Response {
    // h2 (Go's `http2Transport`): a body exists unless the HEADERS frame
    // ended the stream or the request was a HEAD; `Content-Length` frames
    // nothing there, so it does not decide this either.
    const has_body = if (conn.h2 != null) b: {
        c.options.http2.?.vt.setup_body(conn, method);
        break :b conn.body != .none;
    } else b: {
        setupBody(conn, method, head);
        break :b conn.body != .none and head.content_length != 0 and head.status != 101;
    };
    // Stall limit on the body's socket reads (h1; see `armBodyTimeout`). Not
    // for an upgraded connection: it is not a body, and a client-wide limit
    // must not time the protocol that follows a 101.
    if (read_timeout_ms != 0 and head.status != 101 and !conn.tunnel and conn.body != .none and !conn.synthetic) {
        if (conn.h2 == null) conn.armBodyTimeout(read_timeout_ms) else c.options.http2.?.vt.arm_stall(conn, read_timeout_ms);
    }
    var res: Response = .{ .status = head.status, .reason = head.reason, .head = head, .conn = conn };
    if (asked_gzip and has_body) if (head.header("content-encoding")) |ce| {
        if (std.ascii.eqlIgnoreCase(ce, "gzip")) {
            const d = c.options.decompress.?;
            const g = try c.mem().create(Gunzip);
            d.start(g, res.rawReader(), d.max_bytes);
            res.gunzip = g;
            res.uncompressed = true;
        }
    };
    return res;
}

/// The response-body gzip decoder (`Options.decompress`),
/// Go's `gzipReader` over a `gzip.Reader` in multistream mode: members back
/// to back, each with its CRC-32/ISIZE trailer checked; an empty body
/// decodes to nothing; anything after a member that is not another member
/// is corrupt. Decodes raw deflate itself (`gzip.DecodeScratch`, `.raw`) so
/// the header and trailer are parsed here — std's `.gzip` container reads
/// the trailer but checks nothing. The source is `DecodeScratch`'s padded
/// one, so a body cut short never reaches std's truncation abort (see
/// `gzip.PaddedSource`) and is refused instead.
///
/// The decoder only ever reads the framed body, so once it reports the end,
/// the framing reader is at the end of the body too and the connection can
/// go back to the pool (`isBodyDrained`). Not movable after `init`.
const Gunzip = struct {
    scratch: gzip.DecodeScratch,
    /// `scratch`'s padded reader: headers and trailers come off it.
    src: *std.Io.Reader,
    /// Decoded bytes still allowed.
    remaining: u64,
    state: enum { member_start, body, done },
    /// CRC-32 / byte count (mod 2^32) of the current member so far.
    crc: u32,
    size: u32,
    /// Why the last read failed, when it was the body and not the
    /// transport (`Response.readFailure`). Sticky.
    failure: ?Error,
    /// A read failed, for whatever reason, and the decoder may have lost its
    /// place: the header and the trailer of a member are read in pieces. Final.
    broken: bool,
    reader: std.Io.Reader,

    fn init(g: *Gunzip, raw: *std.Io.Reader, max_bytes: u64) void {
        g.src = g.scratch.start(raw, .raw);
        g.remaining = max_bytes;
        g.state = .member_start;
        g.crc = 0;
        g.size = 0;
        g.failure = null;
        g.broken = false;
        g.reader = .{ .vtable = &.{ .stream = stream }, .buffer = &g.scratch.out, .seek = 0, .end = 0 };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const g: *Gunzip = @alignCast(@fieldParentPtr("reader", r));
        if (g.broken) return error.ReadFailed;
        return g.decode(w, limit) catch |err| {
            if (err == error.ReadFailed) g.broken = true;
            return err;
        };
    }

    fn decode(g: *Gunzip, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        while (true) switch (g.state) {
            .done => return error.EndOfStream,
            .member_start => {
                if (try g.rawAtEnd()) {
                    g.state = .done;
                    return error.EndOfStream;
                }
                gzip.skipGzipHeader(g.src) catch |err| switch (err) {
                    error.ReadFailed => return error.ReadFailed,
                    error.EndOfStream, error.BadHeader => return g.fail(error.CorruptGzip),
                };
                g.scratch.decompress = .init(g.src, .raw, &g.scratch.window);
                if (g.scratch.paddingConsumed()) return g.fail(error.CorruptGzip);
                g.crc = 0;
                g.size = 0;
                g.state = .body;
            },
            .body => {
                const inner = &g.scratch.decompress.reader;
                if (g.remaining == 0) {
                    // At the cap: the member must end exactly here.
                    const n = inner.discard(.limited(1)) catch |err| switch (err) {
                        error.EndOfStream => {
                            try g.endMember();
                            continue;
                        },
                        error.ReadFailed => return g.decodeFailure(),
                    };
                    if (g.scratch.paddingConsumed()) return g.fail(error.CorruptGzip);
                    if (n != 0) return g.fail(error.BodyTooLarge);
                    continue;
                }
                // Decode into `w`'s free space without committing it: a read
                // that ate into the padding is refused whole.
                const dest = limit.min(.limited64(g.remaining)).slice(try w.writableSliceGreedy(1));
                if (dest.len == 0) return 0;
                var fw: std.Io.Writer = .fixed(dest);
                const n = inner.stream(&fw, .limited(dest.len)) catch |err| switch (err) {
                    error.EndOfStream => {
                        try g.endMember();
                        continue;
                    },
                    error.ReadFailed => return g.decodeFailure(),
                    // `fw` holds exactly the limit; a decoder writing past
                    // it would be a std bug — refuse, never crash.
                    error.WriteFailed => return g.fail(error.CorruptGzip),
                };
                if (g.scratch.paddingConsumed()) return g.fail(error.CorruptGzip);
                g.crc = crc32.extend(g.crc, dest[0..n]);
                g.size +%= @as(u32, @truncate(n));
                w.advance(n);
                g.remaining -= n;
                return n;
            },
        };
    }

    /// The current member's deflate stream ended: its trailer must follow.
    fn endMember(g: *Gunzip) error{ReadFailed}!void {
        gzip.checkTrailer(g.src, g.crc, g.size) catch |err| switch (err) {
            error.ReadFailed => return error.ReadFailed,
            error.EndOfStream, error.CrcMismatch, error.SizeMismatch => return g.fail(error.CorruptGzip),
        };
        if (g.scratch.paddingConsumed()) return g.fail(error.CorruptGzip);
        g.state = .member_start;
    }

    /// Whether the framed body has no byte left: none of the source's bytes
    /// still sit unread in the padded reader's buffer, and the source itself
    /// reports its end. Asked through the padded reader, not the source: a
    /// source need not have a buffer to peek into (std asserts one), and the
    /// padded reader never ends — what it pulls in is real bytes, or padding
    /// once the source is done.
    fn rawAtEnd(g: *Gunzip) error{ReadFailed}!bool {
        const p = &g.scratch.padded;
        if (g.realBuffered()) return false;
        if (p.source_done) return true;
        _ = p.reader.peekByte() catch |err| switch (err) {
            error.ReadFailed => return error.ReadFailed,
            error.EndOfStream => unreachable, // padding never ends
        };
        return !g.realBuffered();
    }

    /// Whether some of the source's bytes sit unread in the padded buffer.
    fn realBuffered(g: *const Gunzip) bool {
        const p = &g.scratch.padded;
        return p.delivered - (p.reader.end - p.reader.seek) < p.real;
    }

    /// std's decoder says `ReadFailed` both for its input failing (the
    /// transport — left to `Conn.readFailure`) and for bad data, and parks
    /// which one in `err`.
    fn decodeFailure(g: *Gunzip) error{ReadFailed} {
        if (g.scratch.decompress.err) |e| if (e != error.ReadFailed) return g.fail(error.CorruptGzip);
        return error.ReadFailed;
    }

    fn fail(g: *Gunzip, why: Error) error{ReadFailed} {
        g.failure = why;
        return error.ReadFailed;
    }
};

/// An in-flight streaming request body. Write via `writer`, then call
/// `finish` (or `abort`). Do not copy after calling `writer`.
pub const Upload = struct {
    conn: *Conn,
    method: http.Method,
    chunked: ?h1.ChunkedWriter,
    /// Whether the head asked for gzip (`requestsGzip`).
    ask_gzip: bool,
    /// The response body's stall limit (`Options.body_read_timeout_ms`,
    /// overridden by the request's).
    read_timeout_ms: u32 = 0,
    /// The request URL, copied, when `Options.cookie_jar` is set: the jar
    /// takes the response's cookies in `finish`, long after the caller's
    /// URL text may be gone.
    jar_url: ?[]u8 = null,
    /// h1 with a declared `Content-Length`: counts what the caller writes.
    /// (h2 counts in its stream.)
    declared: ?Declared = null,

    const Declared = struct {
        out: *std.Io.Writer,
        left: u64,
        interface: std.Io.Writer,

        const vtable: std.Io.Writer.VTable = .{ .drain = drain, .flush = flushOut, .sendFile = sendFile };

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const d: *Declared = @alignCast(@fieldParentPtr("interface", w));
            const last = data[data.len - 1];
            var total: u64 = w.end + last.len * splat;
            for (data[0 .. data.len - 1]) |bytes| total += bytes.len;
            // Nothing past the declared length reaches the wire.
            if (total > d.left) return error.WriteFailed;
            try d.out.writeAll(w.buffered());
            for (data[0 .. data.len - 1]) |bytes| try d.out.writeAll(bytes);
            for (0..splat) |_| try d.out.writeAll(last);
            d.left -= total;
            return w.consume(@intCast(total));
        }

        fn flushOut(w: *std.Io.Writer) std.Io.Writer.Error!void {
            const d: *Declared = @alignCast(@fieldParentPtr("interface", w));
            while (w.end != 0) _ = try drain(w, &.{""}, 1);
            try d.out.flush();
        }

        fn sendFile(w: *std.Io.Writer, file: *std.Io.File.Reader, limit: std.Io.Limit) std.Io.Writer.FileError!usize {
            const d: *Declared = @alignCast(@fieldParentPtr("interface", w));
            while (w.end != 0) _ = try drain(w, &.{""}, 1);
            const room = limit.min(.limited64(d.left));
            // Full: let `drain` decide whether the file has more to give.
            if (room == .nothing) return error.Unimplemented;
            const n = try d.out.sendFile(file, room);
            d.left -= n;
            return n;
        }
    };

    /// The request-body writer: plaintext bytes in, wire framing out (h2:
    /// DATA frames).
    pub fn writer(u: *Upload) *std.Io.Writer {
        if (u.conn.h2 != null) return u.conn.client.options.http2.?.vt.upload_writer(u.conn);
        if (u.chunked) |*cw| return &cw.writer;
        if (u.declared) |*d| return &d.interface;
        return u.conn.plainWriter();
    }

    /// Terminate the body (0-chunk when chunked), flush, and read the
    /// response. Consumes the Upload — on error the connection is closed.
    ///
    /// Also after the writer failed: a server may answer before it has the whole
    /// body and take no more of it (413, 401). That answer is the result, if it is
    /// here; else the error is the one of the write.
    ///
    /// With a declared `content_length`, a body short of it fails here with
    /// `error.WriteFailed`, and writing past it fails the writer (at the
    /// latest when flushed); neither connection is used again.
    ///
    /// Bounded by `Options.total_timeout_ms`, measured from *this call*, not
    /// from `requestStreaming`: the caller owns the pacing of the body it
    /// streams, so a budget spanning that would be a budget on the caller.
    /// What this bounds is the part the peer owns — the final flush and the
    /// wait for the response head.
    pub fn finish(u: *Upload) Error!Response {
        const c = u.conn.client;
        const deadline = c.totalDeadline() orelse return u.finishInner();
        return runBounded(c.io, c.options.inline_blocking, deadline, finishInner, .{u}) catch |err| switch (err) {
            // Same fallback as `Client.request`; see `connectStream`.
            error.ConcurrencyUnavailable => u.finishInner(),
            else => |e| e,
        };
    }

    fn finishInner(u: *Upload) Error!Response {
        const c = u.conn.client;
        defer if (u.jar_url) |t| c.mem().free(t);
        errdefer u.conn.destroy();
        const head = try u.finishHead();
        if (u.jar_url) |t| if (c.options.cookie_jar) |jar| jar.store(jar.ctx, http.Url.parse(t) catch unreachable, &head);
        return c.makeResponse(u.conn, u.method, head, u.ask_gzip, u.read_timeout_ms);
    }

    /// End the body and wait for the response head.
    fn finishHead(u: *Upload) Error!h1.ResponseHead {
        if (u.conn.h2 != null) return u.conn.client.options.http2.?.vt.finish_upload(u.conn);
        // The writer failed before.
        if (u.conn.sw.err != null) return u.conn.answerAhead();
        u.endBody() catch |err| return if (u.conn.sw.err != null) u.conn.answerAhead() else err;
        return readResponseHead(u.conn);
    }

    /// The writer failed: the answer that the server gave all the same, or what
    /// the writer failed with.
    fn answerAhead(u: *Upload) Error!h1.ResponseHead {
        if (u.conn.h2 == null) return if (u.conn.sw.err != null) u.conn.answerAhead() else error.WriteFailed;
        const vt = u.conn.client.options.http2.?.vt;
        // Without a failure of the stream it was the caller's: too long a body.
        return if (vt.read_failure(u.conn) == null) error.WriteFailed else vt.finish_upload(u.conn);
    }

    /// The end of the body over HTTP/1.1.
    fn endBody(u: *Upload) Error!void {
        if (u.chunked) |*cw| cw.finish() catch return u.conn.writeFailure();
        if (u.declared) |*d| {
            d.interface.flush() catch return u.conn.writeFailure();
            if (d.left != 0) return error.WriteFailed;
        }
        try u.conn.flushAll();
        u.conn.upload_open = false;
    }

    /// The body and the response side by side, in place of `finish`: a server may
    /// answer while the body is still on its way (RFC 9113 §8.1, RFC 9112 §9.3).
    /// Call it before the first octet is written, and leave the `Upload` where it
    /// is from then on. `buffer`, not empty, is the body writer's own; the
    /// response has the connection's.
    ///
    /// Then one task writes the body: `writer`, `flush` when it is to leave, and
    /// `end`. Another one waits in `answer` and reads the response. `shutdown` is
    /// free to every task, whatever the other two do at the time.
    ///
    /// The writing task has to have ended before `Response.deinit`, or `abort`
    /// where there was no response. An HTTP/1.1 connection whose body did not come
    /// to its `end` is closed then, never used again.
    pub fn beside(u: *Upload, buffer: []u8) void {
        std.debug.assert(buffer.len != 0);
        u.conn.upload_open = true;
        if (u.conn.h2 != null) return u.conn.client.options.http2.?.vt.split_upload(u.conn, buffer);
        if (u.chunked) |*cw| cw.writer.buffer = buffer;
        if (u.declared) |*d| d.interface.buffer = buffer;
    }

    /// After `beside`, by the writing task: the body is whole; tell the server so.
    /// Fails as `finish` does for a body short of its declared length. A failure
    /// here, or of the writer, says nothing about the response: a server that has
    /// answered may take no more.
    pub fn end(u: *Upload) Error!void {
        if (u.conn.h2 != null) return u.conn.client.options.http2.?.vt.end_upload(u.conn);
        return u.endBody();
    }

    /// Send what was written so far, by the writing task.
    pub fn flush(u: *Upload) Error!void {
        u.writer().flush() catch return if (u.conn.h2 != null) error.WriteFailed else u.conn.writeFailure();
        // The writer of a framed body leaves its octets in the connection's.
        if (u.conn.h2 == null) try u.conn.flushAll();
    }

    /// After `beside`, by the other task: wait for the response head, however far
    /// the body is. No `total_timeout_ms` here: how long the body takes is the
    /// caller's affair, so the caller bounds the wait (`shutdown`). On an error the
    /// `Upload` is still there, to be ended by `abort`.
    pub fn answer(u: *Upload) Error!Response {
        const c = u.conn.client;
        const head = if (u.conn.h2 != null) try c.options.http2.?.vt.upload_answer(u.conn) else try readResponseHead(u.conn);
        if (u.jar_url) |t| {
            if (c.options.cookie_jar) |jar| jar.store(jar.ctx, http.Url.parse(t) catch unreachable, &head);
            c.mem().free(t);
            u.jar_url = null;
        }
        return c.makeResponse(u.conn, u.method, head, u.ask_gzip, u.read_timeout_ms);
    }

    /// After `beside`, from any task: give the exchange up. Whoever waits in the
    /// writer, `end`, `answer` or a read of the response returns, with an error or,
    /// over HTTP/1.1, the end of the connection. Also after `answer`, until
    /// `Response.deinit`; the calls of that and of `abort` are not to race with it.
    pub fn shutdown(u: *Upload) void {
        if (u.conn.h2 != null) return u.conn.client.options.http2.?.vt.reset_tunnel(u.conn);
        u.conn.stream.shutdown(u.conn.client.io, .both) catch {};
    }

    /// Drop the request without reading a response.
    pub fn abort(u: *Upload) void {
        if (u.jar_url) |t| u.conn.client.mem().free(t);
        u.conn.destroy();
        u.* = undefined;
    }
};

/// Open a request whose body is streamed by the caller. `content_length`
/// null selects chunked transfer-encoding. Redirects are NOT followed
/// (a streamed body cannot be replayed); `options.body` and
/// `options.body_stream` must be null (`error.BodyNotAllowed` otherwise).
///
/// Goes to the network even when `Options.round_tripper` is set, and past
/// `Options.interceptors`; `request` with `RequestOptions.body_stream` does not.
pub fn requestStreaming(c: *Client, method: http.Method, url_text: []const u8, options: RequestOptions, content_length: ?u64) Error!Upload {
    try c.checkOptions();
    if (options.body != null or options.body_stream != null) return error.BodyNotAllowed;
    if (options.upgrade != null) return error.InvalidHeader;
    var url = try http.Url.parse(url_text);
    try validateHeaders(options.headers);
    try validateMethod(method, options.method_token);
    try c.checkAddresses(url, &options);
    if (options.redirect_filter) |rf| {
        if (!rf.allow(rf.ctx, url, url)) return error.RedirectRefused;
    }
    if (options.whole_server) url = try wholeServer(method, url);
    const plan: BodyPlan = if (content_length) |n| .{ .content_length = n } else .chunked;
    const ask_gzip = c.requestsGzip(method, options.headers);

    // No exchange budget here (the caller paces the body); a wait for a
    // `max_conns_per_host` slot still gets `total_timeout_ms`.
    const deadline = c.totalDeadline();
    const h1_only = needsHttp1(options.headers);
    var reused = false;
    const to = &firstWhere(&options);
    var conn = try c.acquireConn(url, &reused, deadline, h1_only, to);
    // See `requestInner`/`requestInnerPlain`'s `owned` doc comment: a bare
    // `errdefer conn.destroy()` would double-free if the redial below fails
    // (reproduced by the `requestInner` regression test — this site has the
    // identical shape, and its own regression test below reproduces it too).
    var owned = true;
    errdefer if (owned) conn.destroy();
    conn.interim = options.interim;

    c.writeUploadHead(conn, method, options.method_token, url, options.headers, plan, ask_gzip) catch |err| {
        // Recover the real cause the same way `sendAndReadHead` does, and
        // BEFORE `isStaleConnError` looks at it: `writeRequestHead` itself
        // can only ever hand back `error.WriteFailed`, so without this a
        // cancelation would masquerade as a dead pooled connection and get
        // retried below with the cancelation already spent.
        const mapped = if (err == error.WriteFailed) conn.writeFailure() else err;
        // Narrower than `request`'s retry: safe here ONLY because nothing
        // of the caller-driven body has been touched yet — just the fixed
        // request head, which we can regenerate byte-for-byte on a fresh
        // connection. `judgeRetry`'s rule about what the server may have does
        // not come up, whatever the method: over h1 the write that failed is
        // one of the head, so its end never left and the server has no request
        // (h2 has judged it, `h2glue.failSent`). Once this function returns the `Upload` and the
        // caller starts writing/streaming the body through it, no further
        // retry is attempted anywhere in `Upload` (`writer`/`finish`): that
        // body may come from a non-seekable source (a pipe, a generator)
        // that cannot be replayed, so a stale connection discovered mid- or
        // post-body surfaces as a normal request failure instead — the
        // same class of failure any other backend outage already produces.
        if ((!reused and conn.h2 == null) or !isStaleConnError(mapped)) return mapped;
        conn.destroy();
        owned = false;
        conn = try c.checkoutConn(url, &reused, deadline, false, h1_only, to, dialConn);
        owned = true;
        conn.interim = options.interim;
        c.writeUploadHead(conn, method, options.method_token, url, options.headers, plan, ask_gzip) catch |e|
            return if (e == error.WriteFailed) conn.writeFailure() else e;
    };
    return .{
        .conn = conn,
        .method = method,
        .ask_gzip = ask_gzip,
        .read_timeout_ms = options.body_read_timeout_ms orelse c.options.body_read_timeout_ms,
        .chunked = if (content_length == null and conn.h2 == null) (h1.ChunkedWriter.init(conn.plainWriter(), conn.body_buf) catch return conn.writeFailure()) else null,
        .declared = if (content_length != null and conn.h2 == null) declaredWriter(conn, content_length.?) else null,
        .jar_url = if (c.options.cookie_jar != null) try c.mem().dupe(u8, url_text) else null,
    };
}

fn declaredWriter(conn: *Conn, content_length: u64) Upload.Declared {
    return .{
        .out = conn.plainWriter(),
        .left = content_length,
        .interface = .{ .vtable = &Upload.Declared.vtable, .buffer = conn.body_buf },
    };
}

/// `requestStreaming`'s request head: h1 bytes on the wire, or the HEADERS
/// of a new h2 stream (`Options.http2`) whose DATA the `Upload` sends.
fn writeUploadHead(c: *Client, conn: *Conn, method: http.Method, method_token: []const u8, url: http.Url, headers: []const http.Header, plan: BodyPlan, ask_gzip: bool) Error!void {
    if (conn.h2 != null) return c.options.http2.?.vt.open_upload(conn, method, method_token, url, headers, plan, ask_gzip);
    writeRequestHeadVia(conn.plainWriter(), conn.forward_proxy, c.options.cookie_jar, method, method_token, url, headers, c.options.user_agent, plan, false, !c.options.pool.enabled, ask_gzip) catch
        return error.WriteFailed;
}

/// `requestStreaming`'s plaintext-only twin — see `requestPlain`'s doc
/// comment for why this is a separate decl rather than a shared
/// implementation. `http://` only: `error.UnsupportedScheme` on `https://`,
/// checked before any dial. No redirect support either way (unchanged from
/// `requestStreaming`): a streamed body cannot be replayed. Goes to the
/// network even when `Options.round_tripper` is set, as `requestStreaming` does.
pub fn requestStreamingPlain(c: *Client, method: http.Method, url_text: []const u8, options: RequestOptions, content_length: ?u64) Error!Upload {
    try c.checkOptions();
    if (options.body != null or options.body_stream != null) return error.BodyNotAllowed;
    if (options.upgrade != null) return error.InvalidHeader;
    var url = try http.Url.parse(url_text);
    if (url.scheme != .http) return error.UnsupportedScheme;
    try validateHeaders(options.headers);
    try validateMethod(method, options.method_token);
    try c.checkAddresses(url, &options);
    if (options.redirect_filter) |rf| {
        if (!rf.allow(rf.ctx, url, url)) return error.RedirectRefused;
    }
    if (options.whole_server) url = try wholeServer(method, url);
    const plan: BodyPlan = if (content_length) |n| .{ .content_length = n } else .chunked;
    const ask_gzip = c.requestsGzip(method, options.headers);

    const deadline = c.totalDeadline();
    var reused = false;
    const to = &firstWhere(&options);
    var conn = try c.acquireConnPlain(url, &reused, deadline, to);
    // See `requestInnerPlain`'s `owned` doc comment: a bare
    // `errdefer conn.destroy()` would double-free if the redial below fails.
    var owned = true;
    errdefer if (owned) conn.destroy();
    conn.interim = options.interim;

    writeRequestHeadVia(conn.plainWriter(), conn.forward_proxy, c.options.cookie_jar, method, options.method_token, url, options.headers, c.options.user_agent, plan, false, !c.options.pool.enabled, ask_gzip) catch {
        // See `requestStreaming`'s identical catch for why this must consult
        // `conn.writeFailure()` before `isStaleConnError` rather than trust
        // `writeRequestHead`'s own always-`WriteFailed` result.
        const mapped = conn.writeFailure();
        if (!reused or !isStaleConnError(mapped)) return mapped;
        conn.destroy();
        owned = false;
        conn = try c.checkoutConn(url, &reused, deadline, false, false, to, dialPlain);
        owned = true;
        conn.interim = options.interim;
        writeRequestHeadVia(conn.plainWriter(), conn.forward_proxy, c.options.cookie_jar, method, options.method_token, url, options.headers, c.options.user_agent, plan, false, !c.options.pool.enabled, ask_gzip) catch return conn.writeFailure();
    };
    return .{
        .conn = conn,
        .method = method,
        .ask_gzip = ask_gzip,
        .read_timeout_ms = options.body_read_timeout_ms orelse c.options.body_read_timeout_ms,
        .chunked = if (content_length == null) (h1.ChunkedWriter.init(conn.plainWriter(), conn.body_buf) catch return conn.writeFailure()) else null,
        .declared = if (content_length) |n| declaredWriter(conn, n) else null,
        .jar_url = if (c.options.cookie_jar != null) try c.mem().dupe(u8, url_text) else null,
    };
}

// ── convenience helpers ─────────────────────────────────────────────────────

/// GET `url` and return the body (caller owns), requiring a 2xx status
/// (`error.UnexpectedStatus` otherwise).
pub fn getAlloc(c: *Client, gpa: std.mem.Allocator, url: []const u8, max_len: usize) Error![]u8 {
    var res = try c.request(.get, url, .{});
    defer res.deinit();
    if (res.status < 200 or res.status >= 300) return error.UnexpectedStatus;
    return res.readAllAlloc(gpa, max_len);
}

/// GET `url` streaming the body straight to `dir/sub_path` (no full-body
/// buffering). Returns bytes written; requires a 2xx status. File-system
/// failures map to `error.WriteFailed`; a cancelation that lands in one of
/// them stays `error.Canceled`.
pub fn getToFile(c: *Client, url: []const u8, dir: std.Io.Dir, sub_path: []const u8) Error!u64 {
    var res = try c.request(.get, url, .{});
    defer res.deinit();
    if (res.status < 200 or res.status >= 300) return error.UnexpectedStatus;

    var file = dir.createFile(c.io, sub_path, .{ .truncate = true }) catch |err|
        return fsFailure(err, error.WriteFailed);
    defer file.close(c.io);
    var fbuf: [64 * 1024]u8 = undefined;
    var fw = file.writer(c.io, &fbuf);
    // `Reader.StreamRemainingError` is exactly `{ReadFailed, WriteFailed}`.
    // `ReadFailed` is the network body read, and `Conn.readFailure` is what
    // recovers a cancelation from it instead of reporting a dead peer — see
    // `readAllAlloc` right above, the same collapse this one had.
    // `WriteFailed` is the local file write (`fw`), and `fileWriteFailure`
    // recovers a cancelation parked on `fw.err` the same way. Until
    // 2026-09-15 this arm, the `flush` below and `createFile` above all
    // reported a cancelation as a file-system failure (A1 G13).
    const n = res.reader().streamRemaining(&fw.interface) catch |err| switch (err) {
        error.WriteFailed => return fileWriteFailure(&fw),
        error.ReadFailed => return res.readFailure(),
    };
    fw.interface.flush() catch return fileWriteFailure(&fw);
    return n;
}

/// PUT the contents of `dir/sub_path` to `url`, streamed with a
/// Content-Length (never buffered whole). Returns the response status; the
/// response body is discarded. File-system failures map to
/// `error.ReadFailed`; a cancelation that lands in one of them stays
/// `error.Canceled`. No redirect is followed and no interceptor runs. With
/// `Options.round_tripper` set the file goes to it, not to the network.
pub fn putFile(c: *Client, url: []const u8, dir: std.Io.Dir, sub_path: []const u8, options: RequestOptions) Error!u16 {
    var file = dir.openFile(c.io, sub_path, .{}) catch |err| return fsFailure(err, error.ReadFailed);
    defer file.close(c.io);
    const size = (file.stat(c.io) catch |err| return fsFailure(err, error.ReadFailed)).size;

    var fbuf: [64 * 1024]u8 = undefined;
    var fr = file.reader(c.io, &fbuf);
    if (c.options.round_tripper) |rt| return c.putFileRoundTrip(rt, url, options, &fr, size, false);
    var up = try c.requestStreaming(.put, url, options, size);
    fr.interface.streamExact64(up.writer(), size) catch |err| {
        // `Reader.StreamError` is exactly `{ReadFailed, WriteFailed,
        // EndOfStream}`. `WriteFailed` is the network body write
        // (`up.writer()`, draining into `up.conn`), and `Conn.writeFailure`
        // is what recovers a cancelation from it instead of reporting a dead
        // peer — the same collapse `readAllAlloc`/`getToFile` had on the read
        // side. `finish` asks it, and looks for an answer first.
        //
        // `ReadFailed` is the local file read (`fr`), and it can be a
        // cancelation too: the upload alternates file reads with socket
        // writes, so a cancel lands in either. `fr.err` carries it exactly as
        // `conn.sw.err` does. Until 2026-09-15 this arm mapped it to plain
        // `ReadFailed` — a canceled upload reported as a file-system failure;
        // measured 5/25 under CPU load once the cancel test stopped relying
        // on a sleep, every one with `fr.err = Canceled` and `sw.err = null`.
        // `EndOfStream` (the file shrank under us) stays a read failure.
        const mapped: Error = switch (err) {
            // The server may have answered without the whole file.
            error.WriteFailed => {
                var res = try up.finish();
                defer res.deinit();
                return res.status;
            },
            error.ReadFailed => fileReadFailure(&fr),
            error.EndOfStream => error.ReadFailed,
        };
        up.abort();
        return mapped;
    };
    var res = try up.finish();
    defer res.deinit();
    return res.status;
}

/// `putFile` / `putFilePlain` over `Options.round_tripper`: one hop, as over
/// the network.
fn putFileRoundTrip(c: *Client, rt: RoundTripper, url: []const u8, options: RequestOptions, fr: *std.Io.File.Reader, size: u64, plain: bool) Error!u16 {
    try c.checkOptions();
    if (options.body != null or options.body_stream != null) return error.BodyNotAllowed;
    if (options.upgrade != null) return error.InvalidHeader;
    var opts = options;
    opts.body_stream = .{ .reader = &fr.interface, .length = size };
    opts.follow_redirects = false;
    var res = c.requestViaRoundTripper(rt, .put, url, opts, plain) catch |err|
        return if (err == error.RequestBodyFailed) fileReadFailure(fr) else err;
    defer res.deinit();
    return res.status;
}

/// The local-file counterpart of `Conn.readFailure`: `std.Io.Reader` reports
/// every failure of an upload's source file as bare `error.ReadFailed`, and
/// the real error — including `error.Canceled` — is parked on the
/// `File.Reader`. Shared by `putFile` and `putFilePlain` so the two copies
/// cannot drift apart.
fn fileReadFailure(fr: *const std.Io.File.Reader) Error {
    if (fr.err) |e| if (e == error.Canceled) return error.Canceled;
    return error.ReadFailed;
}

/// `fileReadFailure`'s write-side twin, for `getToFile`'s download target:
/// `std.Io.Writer` reports every failure of the file write as bare
/// `error.WriteFailed`, and the real error is parked on the `File.Writer`.
fn fileWriteFailure(fw: *const std.Io.File.Writer) Error {
    if (fw.err) |e| if (e == error.Canceled) return error.Canceled;
    return error.WriteFailed;
}

/// For a local file-system call that returns its error directly (open,
/// create, stat): every one of those error sets carries `Io.Cancelable`, and
/// a cancelation is not a file-system failure, so it stays `error.Canceled`;
/// anything else becomes `fallback`.
fn fsFailure(err: anyerror, fallback: Error) Error {
    return if (err == error.Canceled) error.Canceled else fallback;
}

/// `putFile`'s plaintext-only twin (see `requestPlain`'s doc comment for why
/// this is a separate decl): PUT `dir/sub_path` to `url` streamed with a
/// Content-Length, `http://` only. `Upload.finish`/`Upload.abort` are shared
/// with `putFile` — they operate on the already-dialed `*Conn` and name
/// nothing from `tls`.
pub fn putFilePlain(c: *Client, url: []const u8, dir: std.Io.Dir, sub_path: []const u8, options: RequestOptions) Error!u16 {
    var file = dir.openFile(c.io, sub_path, .{}) catch |err| return fsFailure(err, error.ReadFailed);
    defer file.close(c.io);
    const size = (file.stat(c.io) catch |err| return fsFailure(err, error.ReadFailed)).size;

    var fbuf: [64 * 1024]u8 = undefined;
    var fr = file.reader(c.io, &fbuf);
    if (c.options.round_tripper) |rt| return c.putFileRoundTrip(rt, url, options, &fr, size, true);
    var up = try c.requestStreamingPlain(.put, url, options, size);
    // See `putFile`'s identical catch for why `WriteFailed` goes to `finish`
    // and `ReadFailed` through `fileReadFailure`.
    fr.interface.streamExact64(up.writer(), size) catch |err| {
        const mapped: Error = switch (err) {
            error.WriteFailed => {
                var res = try up.finish();
                defer res.deinit();
                return res.status;
            },
            error.ReadFailed => fileReadFailure(&fr),
            error.EndOfStream => error.ReadFailed,
        };
        up.abort();
        return mapped;
    };
    var res = try up.finish();
    defer res.deinit();
    return res.status;
}

// ── HTTP/2 cleartext (h2c, prior knowledge) ─────────────────────────────────

/// One HTTP/2 connection, multiplexing any number of requests: call
/// `request` N times, then `awaitResponse` each returned stream id in any
/// order. Created by `connectH2c` (cleartext h2c over an owned TCP socket,
/// RFC 9113 §3.3 prior knowledge — the peer must speak h2c, e.g. `Server`
/// with `enable_h2c`) or `connectH2Over` (caller-provided stream, e.g.
/// after a TLS handshake negotiated ALPN "h2"); released with `close`.
/// Single-owner like the h1 client: one task drives a session.
pub const H2Session = struct {
    gpa: std.mem.Allocator,
    /// The socket transport when this client opened it (`connectH2c`);
    /// null when the session runs over a caller-provided stream
    /// (`connectH2Over`) — then the caller owns the transport and closes
    /// it after `close`.
    owned: ?Owned,
    session: h2_client.Session,
    authority: []u8,
    /// For a session over a caller-provided stream that several tasks share, as
    /// those of an `h2_upstream.Pool`: ends that stream, so that a read of it
    /// returns (`h2_client.Session.Sync.write_failed`, which also says when it is
    /// called). Without it the task that reads hears of a write that failed only
    /// when the server sends or closes.
    end_transport: ?h2_client.Session.Sync.Hook = null,
    /// For the same: whether the write that failed last did so because its task
    /// was canceled. Without it such a call fails with `error.WriteFailed`, and
    /// an `h2_upstream.Pool` may make a request again that nobody waits for.
    write_canceled: ?struct { ctx: *anyopaque, func: *const fn (ctx: *anyopaque) bool } = null,
    /// For the same: whether the read that failed last did so because its task
    /// was canceled, and the next read goes on where that one stopped, with
    /// nothing lost. The task that reads does it for all calls of the session.
    /// If so only its own call ends, with `error.Canceled`; without this hook, or
    /// if it says no, all of them fail as on a connection that was lost. A stream
    /// that decrypts says no when the cancelation cost it a part of a record. Set
    /// it only for a stream whose read does end when its task is canceled: after a
    /// write that failed the call that wrote reads what is there, for 100 ms.
    /// Without the hook it does not, and an answer the server gave before it
    /// closed is lost.
    read_canceled: ?struct { ctx: *anyopaque, func: *const fn (ctx: *anyopaque) bool } = null,
    /// For the same: whether the write that failed last did so because its task
    /// was canceled, and took nothing, so that the next one goes on where it
    /// stopped; the failure is cleared then (`h2_client.Session.Sync.resume_write`).
    /// If so only that call ends; without this hook, or if it says no, the
    /// connection does, and all calls on it.
    resume_write: ?struct { ctx: *anyopaque, func: *const fn (ctx: *anyopaque) bool } = null,
    /// For the same: how many octets the peer has not taken yet
    /// (`h2_client.Session.Sync.unsent`, `h2_client.unsentOctets` for a socket).
    /// Without it the connection may be ended under a canceled call although the
    /// peer still takes some, slowly.
    unsent: ?struct { ctx: *anyopaque, func: *const fn (ctx: *anyopaque) ?usize } = null,

    const Owned = struct {
        client: *Client,
        stream: net.Stream,
        sr: net.Stream.Reader,
        sw: net.Stream.Writer,
        slab: []u8,
        /// When set, `slab` was checked out of this pool and is returned to
        /// it on `close` instead of freed (`Options.buffer_pool`).
        buffer_pool: ?*BufferPool,
    };

    /// Start a request on its own stream (many may be in flight at once).
    /// `:authority` defaults to the connected host[:port].
    pub fn request(
        hs: *H2Session,
        method: http.Method,
        path: []const u8,
        options: h2_client.RequestOptions,
    ) h2_client.Error!u31 {
        var opts = options;
        if (opts.authority == null) opts.authority = hs.authority;
        return hs.session.request(method, path, opts);
    }

    /// Block until the response for `stream_id` is complete (pumping the
    /// connection, which advances every in-flight stream) and hand it over.
    pub fn awaitResponse(hs: *H2Session, stream_id: u31) h2_client.Error!h2_client.Response {
        return hs.session.awaitResponse(stream_id);
    }

    /// Start a request whose body is fed **incrementally**: only the HEADERS
    /// go out here, then `hs.session.sendData`/`closeSend` push the body over
    /// time while `hs.session.awaitHead`/`readBody` consume the response as
    /// it arrives — both directions live on the one stream. `:authority`
    /// defaults to the connected host[:port], as for `request`.
    ///
    /// Only the opening needs a wrapper (for that default); the rest of the
    /// incremental surface is called on `hs.session` directly — see
    /// `h2_client`'s module doc for the whole shape.
    pub fn openStream(
        hs: *H2Session,
        method: http.Method,
        path: []const u8,
        options: h2_client.StreamOptions,
    ) h2_client.Error!u31 {
        var opts = options;
        if (opts.authority == null) opts.authority = hs.authority;
        return hs.session.openStream(method, path, opts);
    }

    /// The `Sync.write_failed` of a shared session: `hs` is the context.
    pub fn writeFailed(ctx: *anyopaque) void {
        const hs: *H2Session = @ptrCast(@alignCast(ctx));
        if (hs.owned) |*o| {
            o.stream.shutdown(o.client.io, .both) catch {};
        } else if (hs.end_transport) |h| h.func(h.ctx);
    }

    /// Whether the write that failed did so for its task's cancelation: by the
    /// socket of ours, or `write_canceled`.
    pub fn writeCanceled(hs: *const H2Session) bool {
        if (hs.session.clock_ended) return false;
        const o = if (hs.owned) |*o| o else return if (hs.write_canceled) |h| h.func(h.ctx) else false;
        return if (o.sw.err) |e| e == error.Canceled else false;
    }

    /// The `Sync.read_canceled` of a shared session: `hs` is the context.
    ///
    /// A socket of ours is usable after it, also in the middle of a frame: a
    /// read that is canceled took nothing from the socket, and the part of a
    /// frame that came before is kept (`h2.Connection`). Except on Windows, where
    /// it may have ended before the cancelation came, and std does not tell.
    pub fn readCanceled(ctx: *anyopaque) bool {
        const hs: *H2Session = @ptrCast(@alignCast(ctx));
        const o = if (hs.owned) |*o| o else return if (hs.read_canceled) |h| h.func(h.ctx) else false;
        if (@import("builtin").os.tag == .windows) return false;
        if ((o.sr.err orelse return false) != error.Canceled) return false;
        o.sr.err = null;
        return true;
    }

    /// The `Sync.resume_write` of a shared session: `hs` is the context. A write
    /// to a socket of ours that is canceled took nothing. Except on Windows, where
    /// it may have ended before the cancelation came, and std does not tell.
    pub fn resumeWrite(ctx: *anyopaque) bool {
        const hs: *H2Session = @ptrCast(@alignCast(ctx));
        if (hs.owned == null) return if (hs.resume_write) |h| h.func(h.ctx) else false;
        if (@import("builtin").os.tag == .windows) return false;
        if (!hs.writeCanceled()) return false;
        hs.owned.?.sw.err = null;
        return true;
    }

    /// The `Sync.unsent` of a shared session: `hs` is the context.
    pub fn unsentOctets(ctx: *anyopaque) ?usize {
        const hs: *H2Session = @ptrCast(@alignCast(ctx));
        const o = if (hs.owned) |*o| o else return if (hs.unsent) |h| h.func(h.ctx) else null;
        return h2_client.unsentOctets(o.stream.socket);
    }

    /// Graceful GOAWAY (best effort), close the socket when this client
    /// owns it (`connectH2c`), free everything. Over a caller-provided
    /// stream (`connectH2Over`) the transport is left open — close it
    /// yourself afterwards (e.g. the TLS close_notify + socket close).
    pub fn close(hs: *H2Session) void {
        {
            // Shared or not, nobody else is in it any more.
            if (hs.session.sync) |sy| sy.lock();
            defer if (hs.session.sync) |sy| sy.unlock();
            hs.session.shutdown();
        }
        hs.session.deinit();
        const gpa = hs.gpa;
        if (hs.owned) |*o| {
            o.stream.close(o.client.io);
            if (o.buffer_pool) |bp| {
                // The slab lives on in the pool, for another connection.
                if (o.client.options.wipe_buffers) zeroize(o.slab);
                bp.release(o.slab);
            } else gpa.free(o.slab);
        }
        gpa.free(hs.authority);
        gpa.destroy(hs);
    }
};

/// Open an HTTP/2 cleartext connection to `host:port` via prior knowledge
/// (RFC 9113 §3.3): the client preface + SETTINGS are sent immediately.
/// Reuses the client's connect plumbing, so the dial is bounded by
/// `connect_timeout_ms` (buffer sizing is shared too). The multiplexed
/// session that follows is NOT bounded by `total_timeout_ms` — see the
/// module doc's timeout model for why an h2 session has no single exchange
/// to put a budget on.
///
/// `Options.user_agent` carries over: it becomes the session's default
/// `user-agent` unless `options.user_agent` is set here (and either is still
/// overridden per request by a `user-agent` in that request's `headers`).
pub fn connectH2c(c: *Client, host: []const u8, port: u16, options: h2_client.Options) Error!*H2Session {
    try c.checkOptions();
    const url: http.Url = .{ .scheme = .http, .host = host, .port = port, .path = "/", .query = "" };

    // Default `:authority` — the wire form of the authority, brackets and
    // non-default port included (same shape as the h1 Host header).
    var auth_buf: [280]u8 = undefined;
    var auth_w: std.Io.Writer = .fixed(&auth_buf);
    url.writeHostHeaderValue(&auth_w) catch return error.BadUrl;

    const slab_len = c.options.read_buffer_size + c.options.write_buffer_size;
    // Slab from the shared pool when one is configured (its size class must
    // match this layout), else a fresh allocation freed on close. Checked
    // BEFORE any allocation: `Options.buffer_pool` and
    // `read_buffer_size`/`write_buffer_size` are two independently
    // caller-supplied config points with no type-level link between them, so
    // a mismatch is an ordinary caller-config mistake, not something the
    // type system can rule out. This used to be `std.debug.assert`, which
    // compiles to nothing in ReleaseFast/ReleaseSmall; the very next lines
    // slice the acquired slab by fixed offset (`slab[0..read_buffer_size]`,
    // `slab[read_buffer_size..]`) with no length check of their own, so a
    // mismatched pool meant an unchecked out-of-bounds slice — or a silently
    // undersized write buffer — in exactly the modes people deploy.
    if (c.options.buffer_pool) |bp| {
        if (bp.slab_size != slab_len) return error.BufferPoolSizeMismatch;
    }
    // A client-wide `Options.user_agent` reaches h2 the same way it reaches
    // h1: as the session's connection-wide default, overridable per request.
    // An explicit `h2_client.Options.user_agent` on this call still wins — a
    // caller who says something here meant it.
    var h2_options = options;
    if (h2_options.user_agent == null) h2_options.user_agent = c.options.user_agent;

    const hs = try c.mem().create(H2Session);
    errdefer c.mem().destroy(hs);
    const slab = if (c.options.buffer_pool) |bp| try bp.acquire() else try c.mem().alloc(u8, slab_len);
    errdefer if (c.options.buffer_pool) |bp| bp.release(slab) else c.mem().free(slab);
    const authority = try c.mem().dupe(u8, auth_w.buffered());
    errdefer c.mem().free(authority);

    const stream = try c.connectStream(url);
    errdefer stream.close(c.io);

    hs.* = .{
        .gpa = c.mem(),
        .owned = .{
            .client = c,
            .stream = stream,
            .sr = undefined,
            .sw = undefined,
            .slab = slab,
            .buffer_pool = c.options.buffer_pool,
        },
        .session = undefined,
        .authority = authority,
    };
    // Reader/writer (and the session pointing at them) must be initialized
    // at the connection's final heap address.
    const o = &hs.owned.?;
    o.sr = stream.reader(c.io, slab[0..c.options.read_buffer_size]);
    o.sw = stream.writer(c.io, slab[c.options.read_buffer_size..]);
    hs.session = h2_client.Session.init(c.mem(), &o.sr.interface, &o.sw.interface, h2_options) catch |err|
        switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.WriteFailed,
        };
    hs.session.io = c.io;
    return hs;
}

/// BYO-TLS entry point: run the multiplexing HTTP/2 client over an
/// **already-established** byte stream the caller owns — typically a TLS
/// connection whose handshake (offering `http.alpn_offer`) negotiated the
/// ALPN protocol "h2" (`http.protocolFromAlpn`; RFC 7301, RFC 9113 §3.3 —
/// over TLS h2 is selected only via ALPN, never an upgrade). The client
/// connection preface + SETTINGS are sent immediately (RFC 9113 §3.4),
/// exactly as on h2c — the wire is identical from here on.
///
/// `in`/`out` must outlive the session and stay untouched by the caller
/// while it lives; `close` releases the session but leaves the transport
/// open (closing it — TLS close_notify, socket — stays the caller's job).
/// `authority` is copied and becomes the default `:authority` pseudo-header
/// (host[:port] — what was presented as the TLS server name). Over TLS,
/// pass `.scheme = "https"` in each request's `RequestOptions`
/// (RFC 9113 §8.3.1).
///
/// Intended flow (no TLS library required or referenced here):
///
///     // caller's TLS layer: connect, handshake offering http.alpn_offer
///     // negotiated = the ALPN protocol the handshake selected
///     if (http.protocolFromAlpn(negotiated) == .h2) {
///         const hs = try Client.connectH2Over(gpa, tls_reader, tls_writer,
///             "example.com", .{});
///         defer hs.close();
///         const sid = try hs.request(.get, "/", .{ .scheme = "https" });
///         ...
///     } // else: the HTTP/1.1 client path over the same stream
pub fn connectH2Over(
    gpa: std.mem.Allocator,
    in: *std.Io.Reader,
    out: *std.Io.Writer,
    authority: []const u8,
    options: h2_client.Options,
) Error!*H2Session {
    const hs = try gpa.create(H2Session);
    errdefer gpa.destroy(hs);
    const auth = try gpa.dupe(u8, authority);
    errdefer gpa.free(auth);
    hs.* = .{
        .gpa = gpa,
        .owned = null,
        .session = undefined,
        .authority = auth,
    };
    hs.session = h2_client.Session.init(gpa, in, out, options) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.WriteFailed,
    };
    return hs;
}

// ── connection internals ────────────────────────────────────────────────────

/// Extra interface buffer for the body-framing readers / chunked writer.
const body_scratch_len = 4096;

const Conn = struct {
    client: *Client,
    stream: net.Stream,
    sr: net.Stream.Reader,
    sw: net.Stream.Writer,
    tls_client: ?tls.Client,
    slab: []u8,
    head_buf: []u8,
    /// Bytes of `head_buf` the current response head occupies (set by
    /// `readResponseHead`); the rest captures a chunked body's trailer
    /// section (`setupBody`), so trailers cost no memory of their own.
    head_len: usize = 0,
    body_buf: []u8,
    body: BodyState,
    /// The origin this connection is dialed to — set once at dial time,
    /// read back when a completed response decides whether to return the
    /// connection to the pool (`Pool.release`'s key).
    origin: Origin,
    /// The address of `RequestOptions.addresses` this connection was made to;
    /// null when it was not made from such a list (`peerAllowed`).
    peer: ?net.IpAddress = null,
    /// Whether the last response read on this connection left it eligible
    /// for reuse (no `Connection: close`, not an HTTP/1.0 response without
    /// explicit `keep-alive`, not a `101` upgrade) — set by `setupBody`.
    /// Still requires `isBodyDrained` before actually pooling: an eligible
    /// framing with an only-partially-read body cannot be reused either.
    keep_alive_eligible: bool = false,
    /// `Options.body_read_timeout_ms` of the response in progress, once
    /// `armBodyTimeout` put the timed vtable on `sr.interface`; the std
    /// vtable it replaced is kept in `sr_vtable` to put back.
    body_read_timeout_ms: u32 = 0,
    sr_vtable: ?*const std.Io.Reader.VTable = null,
    /// A body read ran past `body_read_timeout_ms` (`readFailure` says
    /// `Timeout`). Sticky: the connection is never pooled after it.
    read_timed_out: bool = false,
    /// The socket took nothing of the request that this pooled h1 connection
    /// was handed out for: set by `watchSend`, whose vtable on `sw.interface`
    /// takes it back with the first write that succeeds, and itself off.
    nothing_sent: bool = false,
    /// It came from the pool, over HTTP/1.1.
    pooled: bool = false,
    /// The server has the request this connection was made for: it took it as
    /// early data (`dialTls`; over HTTP/2 said of the exchange). The next
    /// `sendAndReadHead`, which is that request's, only reads.
    request_sent: bool = false,
    /// The same of the exchange in progress (`Response.sentEarly`).
    went_early: bool = false,
    sw_vtable: *const std.Io.Writer.VTable = undefined,
    /// Set when this plaintext connection goes to a forwarding proxy rather
    /// than the origin: requests on it carry an absolute-form target and
    /// the proxy's credentials. (A `CONNECT` tunnel leaves it null: inside
    /// the tunnel the origin is spoken to directly.)
    forward_proxy: ?client_proxy.Endpoint = null,
    /// Counted against `PoolOptions.max_conns_per_host`: `destroy` gives
    /// the origin's slot back. Set by `checkoutConn` after a dial it
    /// reserved a slot for; a connection dialed any other way (tests) is
    /// not counted.
    holds_slot: bool = false,
    /// Set when ALPN chose h2 (`Options.http2`): requests on this
    /// connection run as streams of this session, each on an exchange
    /// `Conn` of its own (`parent`, `h2_stream`) — concurrently.
    h2: ?*H2Conn = null,
    /// An exchange on a shared h2 connection: the connection (whose socket
    /// and TLS this one speaks through), and the stream's state.
    parent: ?*Conn = null,
    h2_stream: ?*H2Stream = null,
    /// `RequestOptions.interim` of the exchange; set by each one.
    interim: ?Interim = null,
    /// `Upload.beside`: the request body has not come to its end.
    upload_open: bool = false,
    /// The exchange is an accepted extended CONNECT (`Upgrade`): its body and
    /// its upload are the two directions of a tunnel.
    tunnel: bool = false,
    /// Built by `Client.synthetic`: no socket, no pool slot, `slab` holds the
    /// head text and the body.
    synthetic: bool = false,
    synthetic_proto: Proto = .http1_1,
    /// `SyntheticOptions.stream`, to be closed with this `Conn`.
    synthetic_body: ?SyntheticBody = null,
    /// `SyntheticOptions.tunnel`; `tunnel` is set with it.
    synthetic_tunnel: ?SyntheticTunnel = null,
    /// `Upgraded.writer` over TLS: `plainWriter`, with a flush that reaches the
    /// socket.
    through: std.Io.Writer = .{ .vtable = &.{ .drain = throughDrain, .flush = throughFlush }, .buffer = &.{} },

    const BodyState = union(enum) {
        unset,
        none: std.Io.Reader,
        chunked: h1.ChunkedReader,
        limited: h1.ContentLengthReader,
        until_close,
        /// The h2 stream's DATA (`H2Conn.body`).
        h2: *std.Io.Reader,
        /// A `SyntheticBody` (no socket).
        streamed: StreamedBody,
    };

    /// Why a direction of a tunnel failed, when it is known.
    fn tunnelFailure(conn: *Conn) ?Error {
        if (conn.synthetic_tunnel == null) return conn.client.options.http2.?.vt.read_failure(conn);
        const s = conn.synthetic_body.?;
        return if (s.failure) |why| why(s.ctx) else null;
    }

    /// Decrypted (or plain) byte stream from the server.
    fn plainReader(conn: *Conn) *std.Io.Reader {
        if (conn.parent) |p| return p.plainReader();
        if (conn.tls_client) |*t| return &t.reader;
        return &conn.sr.interface;
    }

    /// Plaintext writer towards the server (encrypting when TLS).
    fn plainWriter(conn: *Conn) *std.Io.Writer {
        if (conn.parent) |p| return p.plainWriter();
        if (conn.tls_client) |*t| return &t.writer;
        return &conn.sw.interface;
    }

    fn throughDrain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const conn: *Conn = @alignCast(@fieldParentPtr("through", w));
        return conn.plainWriter().writeSplat(data, splat);
    }

    fn throughFlush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        const conn: *Conn = @alignCast(@fieldParentPtr("through", w));
        conn.flushAll() catch return error.WriteFailed;
    }

    fn flushAll(conn: *Conn) Error!void {
        if (conn.parent) |p| return p.flushAll();
        conn.plainWriter().flush() catch return conn.writeFailure();
        // The TLS writer drains ciphertext into the socket writer — flush
        // that too.
        if (conn.tls_client != null)
            conn.sw.interface.flush() catch return conn.writeFailure();
    }

    /// `std.Io.Reader`/`Writer` collapse every transport failure into the
    /// single `error.ReadFailed`/`error.WriteFailed`; the real errno-level
    /// error is parked on the socket reader/writer. Only one distinction
    /// matters to this client, and it matters a lot: `error.Canceled` — the
    /// task was interrupted (a `runBounded` deadline, or the caller canceling
    /// the whole request) — must NOT be laundered into a transport failure,
    /// because `isStaleConnError` would then treat it as a dead pooled
    /// connection and transparently retry the exchange, blocking a second
    /// time with the cancelation already consumed. Both TLS and plaintext
    /// funnel through the same socket reader/writer, so one check covers
    /// both.
    fn readFailure(conn: *Conn) Error {
        if (conn.parent) |p| return p.readFailure();
        if (conn.read_timed_out) return error.Timeout;
        if (conn.sr.err) |err| if (err == error.Canceled) return error.Canceled;
        return error.ReadFailed;
    }

    fn watchSend(conn: *Conn) void {
        if (conn.nothing_sent) return;
        conn.nothing_sent = true;
        conn.pooled = true;
        conn.sw_vtable = conn.sw.interface.vtable;
        conn.sw.interface.vtable = &watched_sw_vtable;
    }

    const watched_sw_vtable: std.Io.Writer.VTable = .{ .drain = watchedDrain, .sendFile = watchedSendFile };

    /// A failed write took nothing (one `sendmsg`), so what counts is whether
    /// one succeeded. `flush` may call this again after that.
    fn watchedDrain(io_w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const conn = ofWriter(io_w);
        const n = try conn.sw_vtable.drain(io_w, data, splat);
        conn.sendSeen();
        return n;
    }

    /// Only a body goes this way. A transport that takes no files says so before
    /// it writes (`error.Unimplemented`, what std's sockets answer today): the
    /// caller then reads the file and drains, and that write is the one that
    /// counts. Any other end counts as sent: a failure in the middle may have
    /// left octets on the wire, and what a transport that takes files did with
    /// the buffered head when the file had no more to give is not known here.
    fn watchedSendFile(io_w: *std.Io.Writer, file: *std.Io.File.Reader, limit: std.Io.Limit) std.Io.Writer.FileError!usize {
        const conn = ofWriter(io_w);
        const n = conn.sw_vtable.sendFile(io_w, file, limit) catch |err| {
            if (err != error.Unimplemented) conn.sendSeen();
            return err;
        };
        conn.sendSeen();
        return n;
    }

    fn ofWriter(io_w: *std.Io.Writer) *Conn {
        const w: *net.Stream.Writer = @alignCast(@fieldParentPtr("interface", io_w));
        return @alignCast(@fieldParentPtr("sw", w));
    }

    fn sendSeen(conn: *Conn) void {
        conn.nothing_sent = false;
        conn.sw.interface.vtable = conn.sw_vtable;
    }

    /// Put the stall limit on every socket read of this connection until
    /// `disarmBodyTimeout` (the response body, TLS records included: the
    /// TLS reader pulls its ciphertext through `sr.interface`).
    fn armBodyTimeout(conn: *Conn, ms: u32) void {
        conn.body_read_timeout_ms = ms;
        if (conn.sr_vtable == null) conn.sr_vtable = conn.sr.interface.vtable;
        conn.sr.interface.vtable = &timed_sr_vtable;
    }

    fn disarmBodyTimeout(conn: *Conn) void {
        const vt = conn.sr_vtable orelse return;
        conn.sr.interface.vtable = vt;
        conn.sr_vtable = null;
        conn.body_read_timeout_ms = 0;
    }

    const timed_sr_vtable: std.Io.Reader.VTable = .{ .stream = timedStream, .readVec = timedReadVec };

    fn timedStream(io_r: *std.Io.Reader, io_w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const r: *net.Stream.Reader = @alignCast(@fieldParentPtr("interface", io_r));
        const conn: *Conn = @alignCast(@fieldParentPtr("sr", r));
        if (conn.h2 != null and conn.h2.?.sync.read_deadline == null) return conn.sr_vtable.?.stream(io_r, io_w, limit);
        const dest = limit.slice(try io_w.writableSliceGreedy(1));
        var data: [1][]u8 = .{dest};
        const n = try timedReadVec(io_r, &data);
        io_w.advance(n);
        return n;
    }

    /// `net.Stream.Reader`'s `readVec` with the socket read under
    /// `body_read_timeout_ms` (a one-operation `Io.Batch` with a timeout: a
    /// poll, no task). A timeout sets `read_timed_out`; a cancelation is
    /// parked in `sr.err` exactly as std does, so `readFailure` can tell the
    /// two apart. An `Io` that cannot run the batch reads unbounded.
    fn timedReadVec(io_r: *std.Io.Reader, data: [][]u8) std.Io.Reader.Error!usize {
        const r: *net.Stream.Reader = @alignCast(@fieldParentPtr("interface", io_r));
        const conn: *Conn = @alignCast(@fieldParentPtr("sr", r));
        const io = r.io;
        // An h2 connection is shared: the timeout is the leader's own
        // stream's (`Session.Sync.read_deadline`); no deadline = the std read.
        const timeout: std.Io.Timeout = if (conn.h2) |h| t: {
            const d = h.sync.read_deadline orelse return conn.sr_vtable.?.readVec(io_r, data);
            break :t .{ .deadline = d };
        } else .{ .duration = .{ .raw = .fromMilliseconds(conn.body_read_timeout_ms), .clock = .awake } };
        var iovecs: [8][]u8 = undefined;
        const dest_n, const data_size = try io_r.writableVector(&iovecs, data);
        const dest = iovecs[0..dest_n];
        std.debug.assert(dest[0].len > 0);
        const op: std.Io.Operation = .{ .net_read = .{
            .socket_handle = r.stream.socket.handle,
            .data = dest,
            .control = r.control_buffer[r.control_len..],
        } };
        var storage: [1]std.Io.Operation.Storage = undefined;
        var batch: std.Io.Batch = .init(&storage);
        defer batch.cancel(io);
        batch.addAt(0, op);
        const result = res: {
            var gave_up: enum { no, timeout, canceled } = .no;
            batch.awaitConcurrent(io, timeout) catch |err| switch (err) {
                error.Timeout => gave_up = .timeout,
                error.Canceled => gave_up = .canceled,
                // No poll-based batch in this `Io`: the std read, unbounded.
                error.ConcurrencyUnavailable => break :res r.stream.readWithControl(io, dest, r.control_buffer[r.control_len..]) catch |e| {
                    r.err = e;
                    return error.ReadFailed;
                },
            };
            if (gave_up != .no) {
                // The operation may have completed all the same (std.Io.Batch:
                // it is then found by `next` after `cancel`). Those bytes are
                // consumed from the socket: dropping them would corrupt a
                // shared h2 connection, so a completed read counts as a read
                // that did not stall; for a cancelation it is returned and the
                // cancel request re-armed for the next cancelation point.
                batch.cancel(io);
                if (batch.next()) |done| {
                    if (gave_up == .canceled) io.recancel();
                    break :res done.result.net_read catch |e| {
                        r.err = e;
                        return error.ReadFailed;
                    };
                }
                if (gave_up == .canceled) {
                    r.err = error.Canceled;
                    return error.ReadFailed;
                }
                if (conn.h2) |h| {
                    // Only the leader's stream is out of time: the
                    // session is intact (`Session.pumpUntil`).
                    h.sync.read_timed_out = true;
                } else {
                    conn.read_timed_out = true;
                    conn.keep_alive_eligible = false;
                }
                return error.ReadFailed;
            }
            const completion = batch.next().?;
            break :res completion.result.net_read catch |e| {
                r.err = e;
                return error.ReadFailed;
            };
        };
        r.control_len += result.control_len;
        r.control_truncated = r.control_truncated or result.control_truncated;
        if (result.data_len == 0) return error.EndOfStream;
        if (result.data_len > data_size) {
            r.interface.end += result.data_len - data_size;
            return data_size;
        }
        return result.data_len;
    }

    /// `Options.wipe_buffers` for a connection that lives on: zero what the
    /// finished exchange left in its buffers. Bytes read ahead and not yet
    /// consumed stay (a TLS record cut in the middle, a session ticket), and
    /// so do bytes not yet sent. No exchange may be using the connection; on
    /// h2 that means under the session lock with no read running.
    fn wipeUsed(conn: *Conn) void {
        wipeReader(&conn.sr.interface);
        wipeWriter(&conn.sw.interface);
        if (conn.tls_client) |*t| {
            wipeReader(&t.reader);
            wipeWriter(&t.writer);
        }
        zeroize(conn.head_buf);
        zeroize(conn.body_buf);
    }

    fn wipeReader(r: *std.Io.Reader) void {
        zeroize(r.buffer[0..r.seek]);
        zeroize(r.buffer[r.end..]);
    }

    fn wipeWriter(w: *std.Io.Writer) void {
        zeroize(w.buffer[w.end..]);
    }

    /// How long each read of `answerAhead` waits. What a server sent before its
    /// connection ended the write is here already; nothing more will come.
    const answer_ahead_ms = 100;

    /// For a request over HTTP/1.1 whose write failed: the head of the answer that
    /// the server gave without waiting for the end of it, a 413 say, or the error
    /// of that write. The connection is not used again.
    ///
    /// None is looked for when nothing of the request left on a pooled connection:
    /// what is there then is not its answer. Nor after a cancelation, which is
    /// used up.
    fn answerAhead(conn: *Conn) Error!h1.ResponseHead {
        const err = conn.writeFailure();
        if (err != error.WriteFailed or conn.nothing_sent) return err;
        conn.upload_open = true;
        conn.armBodyTimeout(answer_ahead_ms);
        const head = readResponseHead(conn) catch |e| return if (e == error.Canceled) e else err;
        conn.disarmBodyTimeout();
        // Half a request switches no protocol.
        return if (head.status == 101) err else head;
    }

    fn writeFailure(conn: *Conn) Error {
        if (conn.parent) |p| return p.writeFailure();
        if (conn.sw.err) |err| if (err == error.Canceled) return error.Canceled;
        return error.WriteFailed;
    }

    fn destroy(conn: *Conn) void {
        const gpa = conn.client.mem();
        if (conn.synthetic) {
            if (conn.synthetic_body) |s| {
                if (s.close) |close| close(s.ctx);
            }
            gpa.free(conn.slab);
            gpa.destroy(conn);
            return;
        }
        if (conn.parent) |phys| {
            // An exchange: its stream state goes; the connection with it
            // when this was the last user and the pool had let go.
            const last = conn.client.options.http2.?.vt.destroy_stream(conn);
            gpa.free(conn.slab);
            gpa.destroy(conn);
            if (last) phys.destroyNow();
            return;
        }
        // An h2 connection still carrying exchanges stays open until the
        // last one ends (`destroy_stream`).
        if (conn.h2 != null and !conn.client.options.http2.?.vt.destroy(conn)) return;
        conn.destroyNow();
    }

    /// Close the socket and free the connection (no h2 session left).
    fn destroyNow(conn: *Conn) void {
        const gpa = conn.client.mem();
        conn.stream.close(conn.client.io);
        // After the close: a waiter woken here dials at once, and the cap
        // is on sockets the peer sees, not on our bookkeeping.
        if (conn.holds_slot) conn.client.pool.freeSlot(&conn.origin);
        gpa.free(conn.slab);
        gpa.destroy(conn);
    }
};

/// An h2 connection's session (`Options.http2`), on the heap beside its
/// `Conn`, whose plaintext reader and writer it speaks through; shared by
/// every exchange running on it (each a `Conn` of its own whose `parent` is
/// this one, with an `H2Stream`), Go's `http2.ClientConn`. The pool holds
/// the connection like an h1 one while it is idle or busy.
const H2Conn = struct {
    conn: *Conn,
    session: h2_client.Session,
    /// Every call on `session` holds its mutex; a call that waits for the
    /// server reads for all with it released (`h2_client.Session.Sync`).
    sync: h2_client.Session.Sync,
    /// The session's writer: bytes go to the TLS writer, and `flush` pushes
    /// them on to the socket (`Conn.flushAll`) — the TLS writer's own flush
    /// only seals records into the socket writer's buffer.
    out: std.Io.Writer,
    /// One for the connection itself (dropped by its `destroy`: the pool
    /// let go of it), one per exchange `Conn`; the socket closes at 0.
    refs: std.atomic.Value(usize) = .init(1),
    /// Exchanges in flight (`refs` but the connection's own), against the
    /// server's `SETTINGS_MAX_CONCURRENT_STREAMS`.
    streams: std.atomic.Value(u32) = .init(0),
    /// The session as last seen under its lock (`h2glue.note`), for the
    /// pool to read without it: no failure and no GOAWAY yet, and the
    /// server's concurrent-stream limit.
    accepting: std.atomic.Value(bool) = .init(true),
    limit: std.atomic.Value(u32) = .init(std.math.maxInt(u32)),
    /// Where `out` goes while the handshake runs (`h2glue.startEarly`).
    early: ?*std.Io.Writer = null,
    /// The stream of the request the server took as early data, until the
    /// first exchange takes it over (`h2glue.openStream`).
    early_sid: ?u31 = null,
};

/// One exchange on a shared h2 connection (`H2Conn`), beside the `Conn`
/// that carries it through the client (its head and body buffers).
const H2Stream = struct {
    conn: *Conn,
    shared: *H2Conn,
    /// The stream of the exchange in progress, until `release`.
    sid: ?u31 = null,
    /// `Options.wipe_buffers` was done for this exchange.
    wiped: bool = false,
    /// The response body was read to END_STREAM.
    done: bool = false,
    /// Why the stream's last read or write failed (`Response.readFailure`).
    /// Atomic: one task reads a tunnel while another writes it.
    failure: Failure = .{},
    /// The response body (`Conn.BodyState.h2`), buffered in `Conn.body_buf`.
    body: std.Io.Reader,
    /// An `Upload`'s request body as DATA frames, buffered in
    /// `Conn.body_buf` (free until the response body uses it).
    upload: std.Io.Writer,
    /// What the declared `Content-Length` still allows; null without one.
    upload_left: ?u64 = null,
    /// The buffers of `body` and `upload` when the exchange is a tunnel, where
    /// both are in use at once.
    tunnel_buf: []u8 = &.{},
    /// `Upload.beside`: a body that cannot go on does not fail the response.
    beside: bool = false,

    const Failure = struct {
        /// `@intFromError`; 0 is no error's number.
        code: std.atomic.Value(u16) = .init(0),

        fn set(f: *Failure, why: ?Error) void {
            f.code.store(if (why) |e| @intCast(@intFromError(e)) else 0, .release);
        }

        fn get(f: *const Failure) ?Error {
            const code = f.code.load(.acquire);
            return if (code == 0) null else @errorCast(@errorFromInt(code));
        }
    };
};

/// The h2 half of `Client`, reached only through `Http2.alpn`'s function
/// pointers. The request head is rendered by the h1 head writer and split
/// back into fields, so every rule about which fields go out — cookies,
/// credentials dropped on a cross-origin hop, `User-Agent`,
/// `Accept-Encoding`, `Content-Length`, a caller's `Host` — is one rule on
/// both protocols; the session drops the connection-specific ones (RFC 9113
/// §8.2.2) and a caller's `Host` becomes `:authority`, as in Go. The response
/// head comes back as an `h1.ResponseHead` over the same fields, so cookies,
/// redirects and `decompress` read it unchanged.
///
/// Multiplexing (Go's `Transport`): a checkout that finds an h2 connection
/// (idle in the pool, or just dialed) opens an exchange `Conn` on it
/// (`openStream`) and puts the connection straight back, so concurrent
/// requests to one origin share it as streams, up to the server's
/// `SETTINGS_MAX_CONCURRENT_STREAMS`; past that a checkout passes it by.
const h2glue = struct {
    const vtable: Http2.VTable = .{
        .start = start,
        .start_early = startEarly,
        .open_stream = openStream,
        .exchange = exchange,
        .offers_connect = offersConnect,
        .connect = connect,
        .open_upload = openUpload,
        .upload_writer = uploadWriter,
        .finish_upload = finishUpload,
        .split_upload = splitUpload,
        .end_upload = endUpload,
        .upload_answer = uploadAnswer,
        .setup_body = setupBodyH2,
        .arm_stall = armStall,
        .drained = drained,
        .read_failure = readFailure,
        .end_tunnel = endTunnel,
        .reset_tunnel = resetTunnel,
        .trailer = trailer,
        .trailers = trailers,
        .release = release,
        .destroy = destroy,
        .destroy_stream = destroyStream,
    };

    /// ALPN chose h2 on a fresh `conn`: send the connection preface.
    fn start(conn: *Conn) Error!void {
        return begun(conn, null);
    }

    /// The session keeps nothing of `w` once `H2Conn.early` is null again. If
    /// the server does not take the early data, `destroy` ends the session: for
    /// it none of this was said.
    fn startEarly(conn: *Conn, w: *std.Io.Writer, req: *const EarlyRequest) Error!void {
        try begun(conn, w);
        const h = conn.h2.?;
        var head: Rendered = try .init(conn, req.method, "", req.url, req.headers, .none, req.strip_sensitive, req.ask_gzip);
        defer head.deinit();
        h.sync.lock();
        defer unlock(h);
        h.early_sid = h.session.request(req.method, head.target, .{
            .scheme = @tagName(req.url.scheme),
            .authority = head.authority,
            .headers = head.fields,
            .interim = req.interim,
        }) catch |err| return mapError(conn, err);
    }

    fn begun(conn: *Conn, early: ?*std.Io.Writer) Error!void {
        const gpa = conn.client.mem();
        const h = try gpa.create(H2Conn);
        errdefer gpa.destroy(h);
        h.* = .{
            .conn = conn,
            .session = undefined,
            .sync = .init(conn.client.io),
            .out = .{ .vtable = &.{ .drain = outDrain, .flush = outFlush }, .buffer = &.{} },
            .early = early,
        };
        // No session `user_agent`: the rendered head carries it.
        h.session = h2_client.Session.init(gpa, conn.plainReader(), &h.out, .{}) catch |err|
            return mapError(conn, err);
        h.session.share(&h.sync);
        h.sync.read_canceled = .{ .ctx = conn, .func = readCanceled };
        h.sync.read_arm = .{ .ctx = conn, .func = armRead };
        h.sync.write_failed = .{ .ctx = conn, .func = endTransport };
        h.sync.write_canceled = .{ .ctx = conn, .func = writeCanceled };
        h.sync.resume_write = .{ .ctx = conn, .func = resumeWrite };
        h.sync.unsent = .{ .ctx = conn, .func = unsent };
        conn.h2 = h;
    }

    /// A leader with a stall deadline is about to read the socket (under the
    /// session lock, no read running): put the timed reader in place. It
    /// stays; without a deadline it hands every read to std's.
    fn armRead(ctx: *anyopaque) void {
        const conn: *Conn = @ptrCast(@alignCast(ctx));
        if (conn.sr_vtable == null) conn.armBodyTimeout(0);
    }

    /// A write failed: whoever reads the socket for all hears of it now.
    fn endTransport(ctx: *anyopaque) void {
        const conn: *Conn = @ptrCast(@alignCast(ctx));
        conn.stream.shutdown(conn.client.io, .both) catch {};
    }

    /// Give the exchange's stream its stall limit.
    fn armStall(conn: *Conn, ms: u32) void {
        const st = conn.h2_stream.?;
        st.shared.sync.lock();
        defer unlock(st.shared);
        st.shared.session.setStallLimit(st.sid.?, ms);
    }

    /// The reader's failure was its task's cancelation, not the socket's:
    /// the session lives on for the other exchanges. Not on Windows
    /// (`H2Session.readCanceled`).
    fn readCanceled(ctx: *anyopaque) bool {
        if (@import("builtin").os.tag == .windows) return false;
        const conn: *Conn = @ptrCast(@alignCast(ctx));
        const e = conn.sr.err orelse return false;
        if (e != error.Canceled) return false;
        conn.sr.err = null;
        return true;
    }

    /// The same of a writer.
    fn writeCanceled(ctx: *anyopaque) bool {
        const conn: *Conn = @ptrCast(@alignCast(ctx));
        return conn.writeFailure() == error.Canceled;
    }

    /// The canceled write took nothing, and the TLS writer keeps what it has
    /// sealed in the socket writer's buffer: the next one goes on. Not on Windows
    /// (`H2Session.resumeWrite`).
    fn resumeWrite(ctx: *anyopaque) bool {
        if (@import("builtin").os.tag == .windows) return false;
        if (!writeCanceled(ctx)) return false;
        const conn: *Conn = @ptrCast(@alignCast(ctx));
        conn.sw.err = null;
        return true;
    }

    fn unsent(ctx: *anyopaque) ?usize {
        const conn: *Conn = @ptrCast(@alignCast(ctx));
        return h2_client.unsentOctets(conn.stream.socket);
    }

    /// Whether the session takes a new stream: alive, no GOAWAY, under the
    /// server's concurrent-stream limit.
    fn takesStream(h: *H2Conn) bool {
        h.sync.lock();
        note(h);
        h.sync.unlock();
        return h2Accepts(h);
    }

    /// Copy what the pool reads of the session (`H2Conn.accepting`,
    /// `limit`); under the session lock.
    fn note(h: *H2Conn) void {
        const s = &h.session;
        h.accepting.store(s.broken == null and s.goaway == null, .release);
        h.limit.store(s.conn.remote_settings.max_concurrent_streams orelse std.math.maxInt(u32), .release);
    }

    /// Release the session lock, after `note`.
    fn unlock(h: *H2Conn) void {
        note(h);
        h.sync.unlock();
    }

    /// How long the look at a pooled connection takes at the most, all its
    /// rounds together: the wait for the rest of what has begun to arrive
    /// (a frame, a TLS record).
    const idle_look_ms = 50;
    /// How many times the look reads: a server that ends a connection says
    /// little before that (SETTINGS, a PING, the GOAWAY, the alert of TLS).
    const idle_look_rounds = 8;

    /// A pooled connection that carries nothing is looked at before a
    /// request goes to it, as an HTTP/1.1 one is (`stillIdle`): its socket is
    /// read without waiting until it has nothing more. A server that closed
    /// it meanwhile, with a GOAWAY or without one, is found here and not by
    /// the request, which would be made again if it may be and lost if not
    /// (`error.RequestLost`). What arrives after the look still meets the
    /// request, as on HTTP/1.1. A connection with requests on it is left to
    /// them: one of them reads.
    ///
    /// More than one read, because one takes one TLS record, or what the
    /// socket had at that moment: a GOAWAY behind a PING is in the next
    /// record, and the end of a cleartext connection is behind its last
    /// octets. A round may also do nothing but send what was left staged.
    fn lookIdle(phys: *Conn) std.Io.Cancelable!void {
        const h = phys.h2.?;
        const io = phys.sr.io;
        h.sync.lock();
        defer unlock(h);
        const until: std.Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromMilliseconds(idle_look_ms), .clock = .awake });
        var rounds: usize = 0;
        while (rounds < idle_look_rounds and h.session.isQuiet()) : (rounds += 1) {
            // Nothing in the socket's reader: over TLS a record may have come
            // behind the last one that was opened, and waits there.
            if (phys.sr.interface.bufferedLen() == 0) switch (try lookAtSocket(phys)) {
                .unknown, .nothing => return,
                .ended => return h.session.lost(),
                .octets => {},
            };
            const left_ms = @divTrunc(until.durationFromNow(io).raw.nanoseconds, std.time.ns_per_ms);
            if (left_ms <= 0) return;
            // SETTINGS, a PING, a GOAWAY, or housekeeping of TLS: the session
            // takes it.
            try h.session.pollFor(@intCast(left_ms));
        }
    }

    /// A new exchange `Conn` on the h2 connection `phys`, or null when the
    /// session takes no new stream (dead, GOAWAY, at its limit).
    fn openStream(phys: *Conn, pooled: bool) Error!?*Conn {
        const c = phys.client;
        const h = phys.h2.?;
        if (pooled) try lookIdle(phys);
        if (!takesStream(h)) return null;
        const o = &c.options;
        const gpa = c.mem();
        const conn = try gpa.create(Conn);
        errdefer gpa.destroy(conn);
        const slab = try gpa.alloc(u8, o.max_head_bytes + body_scratch_len);
        errdefer gpa.free(slab);
        const st = try gpa.create(H2Stream);
        conn.* = .{
            .client = c,
            .stream = phys.stream,
            .sr = undefined,
            .sw = undefined,
            .tls_client = null,
            .slab = slab,
            .head_buf = slab[0..o.max_head_bytes],
            .body_buf = slab[o.max_head_bytes..],
            .body = .unset,
            .origin = phys.origin,
            .h2 = h,
            .parent = phys,
            .h2_stream = st,
        };
        st.* = .{
            .conn = conn,
            .shared = h,
            .body = .{ .vtable = &.{ .stream = bodyStream }, .buffer = conn.body_buf, .seek = 0, .end = 0 },
            .upload = .{ .vtable = &.{ .drain = uploadDrain, .flush = uploadFlush }, .buffer = conn.body_buf },
        };
        // Right after the dial, so nobody else has the connection yet.
        if (!pooled) if (h.early_sid) |sid| {
            h.early_sid = null;
            st.sid = sid;
            conn.request_sent = true;
        };
        _ = h.refs.fetchAdd(1, .monotonic);
        _ = h.streams.fetchAdd(1, .monotonic);
        return conn;
    }

    /// Drop one reference to the shared connection; true at the last one
    /// (the caller tears the connection down).
    fn unref(h: *H2Conn) bool {
        return h.refs.fetchSub(1, .acq_rel) == 1;
    }

    /// The connection `conn` (no exchange) let go of by the pool: torn
    /// down once no exchange runs on it. False: still in use.
    fn destroy(conn: *Conn) bool {
        const h = conn.h2.?;
        if (!unref(h)) return false;
        h.session.deinit();
        conn.client.mem().destroy(h);
        conn.h2 = null;
        return true;
    }

    /// An exchange `Conn` is done: its stream ended (`release`) or not,
    /// its references dropped. Frees the stream state; the caller frees the
    /// `Conn`, and tears the connection down when this returns true.
    fn destroyStream(conn: *Conn) bool {
        const st = conn.h2_stream.?;
        const h = st.shared;
        if (st.sid != null or (conn.client.options.wipe_buffers and !st.wiped)) _ = release(conn);
        conn.client.mem().free(st.tunnel_buf);
        conn.client.mem().destroy(st);
        conn.h2_stream = null;
        _ = h.streams.fetchSub(1, .monotonic);
        if (!unref(h)) return false;
        h.session.deinit();
        conn.client.mem().destroy(h);
        conn.parent.?.h2 = null;
        return true;
    }

    fn exchange(conn: *Conn, method: http.Method, method_token: []const u8, url: http.Url, headers: []const http.Header, plan: BodyPlan, body: ?[]const u8, strip_sensitive: bool, ask_gzip: bool) Error!h1.ResponseHead {
        const st = conn.h2_stream.?;
        const twice = method.isRepeatable(headers);
        if (conn.went_early) { // `st.sid` has it
            begin(st);
            return awaitHead(st, twice);
        }
        var head: Rendered = try .init(conn, method, method_token, url, headers, plan, strip_sensitive, ask_gzip);
        defer head.deinit();
        begin(st);
        // An empty or absent body: END_STREAM on the HEADERS frame.
        {
            var written = true;
            st.shared.sync.lock();
            defer unlock(st.shared);
            st.sid = st.shared.session.request(method, head.target, .{
                .method_token = if (method == .other) method_token else "",
                .scheme = @tagName(url.scheme),
                .authority = head.authority,
                .headers = head.fields,
                .body = body,
                .interim = conn.interim != null,
                .written = &written,
            }) catch |err| return failSent(st, err, twice or !written);
        }
        return awaitHead(st, twice);
    }

    fn offersConnect(conn: *Conn, until: ?std.Io.Clock.Timestamp) Error!bool {
        const st = conn.h2_stream.?;
        st.shared.sync.lock();
        defer unlock(st.shared);
        return st.shared.session.offersConnect(until) catch |err| return fail(st, err);
    }

    fn connect(conn: *Conn, url: http.Url, headers: []const http.Header, protocol: []const u8, strip_sensitive: bool) Error!h1.ResponseHead {
        const st = conn.h2_stream.?;
        const o = &conn.client.options;
        // Both directions run at once: a buffer for each, as large as those of
        // an HTTP/1.1 connection.
        st.tunnel_buf = try conn.client.mem().alloc(u8, o.read_buffer_size + o.write_buffer_size);
        st.body.buffer = st.tunnel_buf[0..o.read_buffer_size];
        st.upload.buffer = st.tunnel_buf[o.read_buffer_size..];
        var head: Rendered = try .init(conn, .get, "", url, headers, .none, strip_sensitive, false);
        defer head.deinit();
        begin(st);
        {
            st.shared.sync.lock();
            defer unlock(st.shared);
            var written = true;
            st.sid = st.shared.session.openStream(.connect, head.target, .{
                .scheme = @tagName(url.scheme),
                .authority = head.authority,
                .headers = head.fields,
                .protocol = protocol,
                .interim = conn.interim != null,
                .written = &written,
            }) catch |err| return failSent(st, err, !written);
        }
        const answer = try awaitHead(st, false);
        conn.tunnel = answer.status >= 200 and answer.status < 300;
        // Refused: an ordinary answer, with nothing more to say to it.
        if (!conn.tunnel) try endTunnel(conn);
        return answer;
    }

    fn endTunnel(conn: *Conn) Error!void {
        const st = conn.h2_stream.?;
        const sid = st.sid orelse return;
        st.shared.sync.lock();
        defer unlock(st.shared);
        const s = &st.shared.session;
        if (s.sendEnded(sid)) return;
        s.closeSend(sid) catch |err| switch (err) {
            // The server is done with the stream: nobody is left to tell.
            error.StreamReset, error.UnknownStream => {},
            else => return fail(st, err),
        };
    }

    fn resetTunnel(conn: *Conn) void {
        const st = conn.h2_stream.?;
        st.shared.sync.lock();
        defer unlock(st.shared);
        const s = &st.shared.session;
        const sid = st.sid orelse return;
        s.cancel(sid, .cancel);
        // The reader that waits may be the one that reads the socket for all:
        // the answer to this PING returns that read.
        s.ping();
        st.shared.sync.progress.broadcast(st.shared.sync.io);
    }

    /// A new exchange: forget the last one's outcome.
    fn begin(st: *H2Stream) void {
        st.done = false;
        st.wiped = false;
        st.failure.set(null);
        st.upload.end = 0;
        st.upload_left = null;
    }

    fn openUpload(conn: *Conn, method: http.Method, method_token: []const u8, url: http.Url, headers: []const http.Header, plan: BodyPlan, ask_gzip: bool) Error!void {
        const st = conn.h2_stream.?;
        var head: Rendered = try .init(conn, method, method_token, url, headers, plan, false, ask_gzip);
        defer head.deinit();
        begin(st);
        st.upload_left = switch (plan) {
            .content_length => |n| n,
            else => null,
        };
        st.shared.sync.lock();
        defer unlock(st.shared);
        var written = true;
        st.sid = st.shared.session.openStream(method, head.target, .{
            .method_token = if (method == .other) method_token else "",
            .scheme = @tagName(url.scheme),
            .authority = head.authority,
            .headers = head.fields,
            .interim = conn.interim != null,
            // Nothing of the body is taken yet: a head that never left is made
            // again (`requestStreaming`), later that is no longer possible.
            .wait_sent = true,
            .written = &written,
        }) catch |err| return failSent(st, err, method.isRepeatable(headers) or !written);
    }

    fn uploadWriter(conn: *Conn) *std.Io.Writer {
        return &conn.h2_stream.?.upload;
    }

    fn finishUpload(conn: *Conn) Error!h1.ResponseHead {
        const st = conn.h2_stream.?;
        if (st.failure.get()) |f| return answerAhead(st, f);
        st.upload.flush() catch return if (st.failure.get()) |f| answerAhead(st, f) else error.WriteFailed;
        if ((st.upload_left orelse 0) != 0) return error.WriteFailed; // short body
        const failed: ?Error = failed: {
            st.shared.sync.lock();
            defer unlock(st.shared);
            st.shared.session.closeSend(st.sid.?) catch |err| break :failed fail(st, err);
            break :failed null;
        };
        return if (failed) |f| answerAhead(st, f) else awaitHead(st, null);
    }

    /// `Conn.answerAhead` for an upload: sending failed with `err`.
    fn answerAhead(st: *H2Stream, err: Error) Error!h1.ResponseHead {
        if (err != error.StreamReset and err != error.ConnectionClosed and err != error.WriteFailed) return err;
        {
            st.shared.sync.lock();
            defer unlock(st.shared);
            if (!st.shared.session.isAnswered(st.sid.?)) return err;
        }
        st.failure.set(null);
        return awaitHead(st, null);
    }

    fn splitUpload(conn: *Conn, buffer: []u8) void {
        const st = conn.h2_stream.?;
        st.upload.buffer = buffer;
        st.beside = true;
    }

    fn endUpload(conn: *Conn) Error!void {
        const st = conn.h2_stream.?;
        try send(st, st.upload.buffered());
        st.upload.end = 0;
        if ((st.upload_left orelse 0) != 0) return error.WriteFailed; // short body
        st.shared.sync.lock();
        defer unlock(st.shared);
        st.shared.session.closeSend(st.sid.?) catch |err| return mapError(st.shared.conn, err);
    }

    fn uploadAnswer(conn: *Conn) Error!h1.ResponseHead {
        return awaitHead(conn.h2_stream.?, null);
    }

    /// Frame the response body: none after a HEAD or when the HEADERS frame
    /// ended the stream, else the stream's DATA.
    fn setupBodyH2(conn: *Conn, method: http.Method) void {
        const st = conn.h2_stream.?;
        const sid = st.sid.?;
        st.body.seek = 0;
        st.body.end = 0;
        const s = &st.shared.session;
        st.shared.sync.lock();
        const empty = s.ended(sid) and s.unreadLen(sid) == 0;
        unlock(st.shared);
        if (method == .head or empty) {
            conn.body = .{ .none = .fixed("") };
            st.done = true;
        } else {
            conn.body = .{ .h2 = &st.body };
        }
    }

    fn drained(conn: *const Conn) bool {
        const st = conn.h2_stream.?;
        return st.done and st.failure.get() == null;
    }

    fn readFailure(conn: *const Conn) ?Error {
        return conn.h2_stream.?.failure.get();
    }

    fn trailer(conn: *const Conn, name: []const u8) ?[]const u8 {
        const st = conn.h2_stream.?;
        // Like Go: the values are there after the body's EOF, not before,
        // even when the trailer section arrived with the first frames.
        if (!st.done) return null;
        st.shared.sync.lock();
        defer unlock(st.shared);
        const hl = st.shared.session.trailers(st.sid orelse return null) orelse return null;
        for (hl.fields) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
        }
        return null;
    }

    fn trailers(conn: *const Conn, arena: std.mem.Allocator) Error![]const http.Header {
        const st = conn.h2_stream.?;
        if (!st.done) return &.{};
        st.shared.sync.lock();
        defer unlock(st.shared);
        const s = &st.shared.session;
        const sid = st.sid orelse return error.ConnectionClosed;
        if (!s.streams.contains(sid)) return error.ConnectionClosed;
        const hl = s.trailers(sid) orelse return &.{};
        const list = try arena.alloc(http.Header, hl.fields.len);
        for (list, hl.fields) |*to, f| to.* = try Response.dupeHeader(arena, .{ .name = f.name, .value = f.value });
        return list;
    }

    /// End the exchange: a stream finished both ways is released, any other
    /// is reset (RST_STREAM CANCEL, as Go does for a body closed early).
    /// Whether the connection can take another request.
    fn release(conn: *Conn) bool {
        const st = conn.h2_stream.?;
        const h = st.shared;
        h.sync.lock();
        defer unlock(h);
        const s = &h.session;
        if (st.sid) |sid| {
            // The server ended a tunnel: so do we, that is no failure.
            const over = s.ended(sid) and s.unreadLen(sid) == 0;
            if (over and s.sendEnded(sid))
                s.release(sid)
            else if (over and conn.tunnel)
                s.releaseEnding(sid)
            else
                s.cancel(sid, .cancel);
            st.sid = null;
        }
        // Also without a stream: the header block of a request that failed was
        // encoded. While another exchange reads the socket, or writes to it, its
        // buffers are in use: that one wipes when it ends.
        if (conn.client.options.wipe_buffers and !st.wiped) {
            s.wipeUsed();
            if (!h.sync.reading and !h.sync.sending) h.conn.wipeUsed();
            st.wiped = true;
        }
        return s.broken == null and s.goaway == null;
    }

    /// Whether the session of the h2 connection `conn` is still usable.
    fn usable(conn: *Conn) bool {
        const h = conn.h2.?;
        h.sync.lock();
        defer h.sync.unlock();
        return h.session.broken == null and h.session.goaway == null;
    }

    /// `twice`: whether the server may have the request twice. Null: nobody makes
    /// it again, an upload, and its caller hears what the connection did.
    fn awaitHead(st: *H2Stream, twice: ?bool) Error!h1.ResponseHead {
        const h = st.shared;
        if (st.conn.interim) |hook| while (true) {
            const next = next: {
                h.sync.lock();
                defer unlock(h);
                break :next h.session.nextInterim(st.sid.?) catch |err| return failHead(st, err, twice);
            };
            var list = next orelse break;
            defer list.deinit(h.session.gpa);
            const status = std.fmt.parseInt(u16, list.fields[0].value, 10) catch 0;
            const head = headFromFields(status, list.fields, st.conn.head_buf) catch |err| {
                st.failure.set(err);
                return err;
            };
            // Without the lock: the caller may take its time.
            hook.received(hook.ctx, &head);
        };
        h.sync.lock();
        defer unlock(h);
        const head = h.session.awaitHead(st.sid.?) catch |err| return failHead(st, err, twice);
        return headFromFields(head.status, head.headers.fields, st.conn.head_buf) catch |err| {
            st.failure.set(err);
            return err;
        };
    }

    /// An h2 response head as the `h1.ResponseHead` the rest of the client
    /// reads, its block written into `buf`. Pseudo-header fields are left
    /// out (`status` is `:status`).
    fn headFromFields(status: u16, fields: []const hpack.Field, buf: []u8) error{ MalformedResponse, HeadTooLarge }!h1.ResponseHead {
        var w: std.Io.Writer = .fixed(buf);
        var content_length: ?u64 = null;
        var lengths: usize = 0;
        for (fields) |f| {
            if (f.name.len != 0 and f.name[0] == ':') continue;
            // RFC 9113 §8.2.1: a name with an uppercase letter, or a value
            // h1 could not carry, makes the response malformed — and would
            // break the h1 block it is copied into. Go refuses both.
            if (!isLowerToken(f.name) or !h1.isValidFieldValue(f.value)) return error.MalformedResponse;
            w.print("{s}: {s}\r\n", .{ f.name, f.value }) catch return error.HeadTooLarge;
            if (std.mem.eql(u8, f.name, "content-length")) {
                lengths += 1;
                content_length = std.fmt.parseUnsigned(u64, f.value, 10) catch null;
            }
        }
        return .{
            .status = status,
            // h2 has no reason phrase; Go's `Status` uses `StatusText`.
            .reason = Server.reasonPhrase(status),
            .http1_0 = false,
            .header_block = w.buffered(),
            // Informational only: END_STREAM frames an h2 body, and the session
            // checks that it comes after this many octets.
            .content_length = if (lengths == 1) content_length else null,
        };
    }

    fn isLowerToken(name: []const u8) bool {
        if (!h1.isToken(name)) return false;
        for (name) |b| if (std.ascii.isUpper(b)) return false;
        return true;
    }

    fn fail(st: *H2Stream, err: h2_client.Error) Error {
        const e = mapError(st.shared.conn, err);
        st.failure.set(e);
        return e;
    }

    /// `fail` for a request without an answer. `again`: it may be made once more,
    /// since nothing of it was sent or it may be repeated
    /// (`Method.isRepeatable`). If not, a connection that is gone must not look like one that was
    /// dead before the request, which `isStaleConnError` has made again.
    ///
    /// Under the session's lock, still held since `err`: the next reset of
    /// another stream replaces `last_reset_code`.
    fn failSent(st: *H2Stream, err: h2_client.Error, again: bool) Error {
        const e = fail(st, err);
        // Refused: the server says itself that it did nothing with it. So does
        // this reset (RFC 9113 §8.7), and it leaves the connection to the others.
        // The second attempt dials all the same: most often the server has as
        // many streams there as it takes.
        if (err == error.StreamReset and st.shared.session.last_reset_code == .refused_stream) {
            st.failure.set(error.ConnectionClosed);
            return error.ConnectionClosed;
        }
        if (again or err == error.StreamRefused or err == error.GoawayReceived or !isStaleConnError(e)) return e;
        st.failure.set(error.RequestLost);
        return error.RequestLost;
    }

    fn failHead(st: *H2Stream, err: h2_client.Error, twice: ?bool) Error {
        return if (twice) |t| failSent(st, err, t or st.shared.session.neverSent(st.sid.?)) else fail(st, err);
    }

    fn mapError(conn: *Conn, err: h2_client.Error) Error {
        return switch (err) {
            error.StreamReset => error.StreamReset,
            // Not processed by the server (RFC 9113 §6.8): safe to send
            // again on a fresh connection, like a stale pooled h1 one.
            error.StreamRefused, error.GoawayReceived => error.ConnectionClosed,
            // The session folds a failed read into this; a cancelation must
            // stay one (see `Conn.readFailure`).
            error.ConnectionClosed => if (conn.readFailure() == error.Canceled) error.Canceled else error.ConnectionClosed,
            error.WriteFailed => conn.writeFailure(),
            error.ProtocolError, error.MalformedResponse, error.UnknownStream, error.SendClosed => error.MalformedResponse,
            error.InvalidHeader => error.InvalidHeader,
            error.BodyTooLarge => error.BodyTooLarge,
            // A task canceled while it waited on the shared session.
            error.Canceled => error.Canceled,
            // This stream's `body_read_timeout_ms` (`Session.setStallLimit`).
            error.Timeout => error.Timeout,
            error.OutOfMemory => error.OutOfMemory,
            // `readBody` with an empty buffer; the body reader never passes one.
            error.EmptyBuffer => error.ReadFailed,
        };
    }

    fn outDrain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const h: *H2Conn = @alignCast(@fieldParentPtr("out", w));
        return (h.early orelse h.conn.plainWriter()).writeSplat(data, splat);
    }

    fn outFlush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        const h: *H2Conn = @alignCast(@fieldParentPtr("out", w));
        if (h.early != null) return;
        h.conn.flushAll() catch return error.WriteFailed;
    }

    fn bodyStream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const h: *H2Stream = @alignCast(@fieldParentPtr("body", r));
        if (h.failure.get() != null) return error.ReadFailed;
        if (h.done) return error.EndOfStream;
        const dest = limit.slice(try w.writableSliceGreedy(1));
        if (dest.len == 0) return 0;
        h.shared.sync.lock();
        const got = h.shared.session.readBody(h.sid.?, dest);
        unlock(h.shared);
        const n = got catch |err| {
            h.failure.set(mapError(h.shared.conn, err));
            return error.ReadFailed;
        };
        if (n == 0) {
            h.done = true;
            return error.EndOfStream;
        }
        w.advance(n);
        return n;
    }

    fn uploadDrain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const h: *H2Stream = @alignCast(@fieldParentPtr("upload", w));
        var total = w.end;
        try send(h, w.buffered());
        for (data[0 .. data.len - 1]) |d| {
            try send(h, d);
            total += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            try send(h, last);
            total += last.len;
        }
        return w.consume(total);
    }

    fn uploadFlush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        const h: *H2Stream = @alignCast(@fieldParentPtr("upload", w));
        try send(h, w.buffered());
        w.end = 0;
    }

    fn send(h: *H2Stream, bytes: []const u8) std.Io.Writer.Error!void {
        if (bytes.len == 0) return;
        if (h.upload_left) |left| {
            if (bytes.len > left) return error.WriteFailed; // past the declared length
            h.upload_left = left - bytes.len;
        }
        h.shared.sync.lock();
        defer unlock(h.shared);
        h.shared.session.sendData(h.sid.?, bytes, false) catch |err| {
            // What ended the stream stays: after it the session only says that
            // it does not know the stream.
            if (!h.beside and h.failure.get() == null) h.failure.set(mapError(h.shared.conn, err));
            return error.WriteFailed;
        };
    }

    /// The request head as h2 fields (see the struct doc).
    const Rendered = struct {
        arena: std.heap.ArenaAllocator,
        target: []const u8,
        authority: []const u8,
        fields: []const http.Header,

        fn init(conn: *Conn, method: http.Method, method_token: []const u8, url: http.Url, headers: []const http.Header, plan: BodyPlan, strip_sensitive: bool, ask_gzip: bool) Error!Rendered {
            const c = conn.client;
            var r: Rendered = .{ .arena = .init(c.mem()), .target = "", .authority = "", .fields = &.{} };
            errdefer r.arena.deinit();
            const arena = r.arena.allocator();
            var aw: std.Io.Writer.Allocating = .init(arena);
            // No proxy (an https origin is reached through a tunnel, if at
            // all) and no `Connection: close` (h2 has no such field).
            writeRequestHeadVia(&aw.writer, null, c.options.cookie_jar, method, method_token, url, headers, c.options.user_agent, plan, strip_sensitive, false, ask_gzip) catch
                return error.OutOfMemory;
            var lines = std.mem.splitSequence(u8, aw.written(), "\r\n");
            // "METHOD target HTTP/1.1"
            const request_line = lines.next().?;
            const sp = std.mem.findScalar(u8, request_line, ' ').?;
            r.target = request_line[sp + 1 .. request_line.len - " HTTP/1.1".len];
            var fields: std.ArrayList(http.Header) = .empty;
            while (lines.next()) |line| {
                if (line.len == 0) continue;
                const colon = std.mem.findScalar(u8, line, ':').?;
                const name = line[0..colon];
                const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (std.ascii.eqlIgnoreCase(name, "host")) {
                    r.authority = value;
                    continue;
                }
                try fields.append(arena, .{ .name = name, .value = value });
            }
            r.fields = fields.items;
            return r;
        }

        fn deinit(r: *Rendered) void {
            r.arena.deinit();
        }
    };
};

/// A connection's origin (`scheme`, `host`, `port`) — the pool's key.
/// `host` is copied into a fixed inline buffer at dial time: the URL text
/// it was parsed from is caller-owned and, for a redirect hop, sometimes
/// freed before the connection this key describes is ever released back to
/// the pool (see `request`'s `url_owned`), so the key cannot merely borrow
/// it.
const Origin = struct {
    scheme: http.Url.Scheme,
    port: u16,
    host_buf: [max_origin_host]u8 = undefined,
    host_len: u8 = 0,

    /// DNS names top out at 253 octets; IP literals (with brackets) are
    /// shorter still. A host longer than this (never in practice) is
    /// truncated — worst case two such hosts sharing a 255-byte prefix
    /// collide in the pool key, which only costs a redial, never a
    /// correctness problem.
    const max_origin_host = 255;

    fn set(o: *Origin, scheme: http.Url.Scheme, port: u16, host_text: []const u8) void {
        const n: u8 = @intCast(@min(host_text.len, max_origin_host));
        o.* = .{ .scheme = scheme, .port = port, .host_len = n };
        @memcpy(o.host_buf[0..n], host_text[0..n]);
    }

    fn host(o: *const Origin) []const u8 {
        return o.host_buf[0..o.host_len];
    }

    fn eql(a: *const Origin, scheme: http.Url.Scheme, host_text: []const u8, port: u16) bool {
        return a.scheme == scheme and a.port == port and std.ascii.eqlIgnoreCase(a.host(), host_text);
    }
};

/// Keyed idle-connection pool (h1 only — see the module doc for the h2
/// seam). Bounded (`max_idle_per_host`/`max_idle_total`), reaps entries
/// older than `idle_timeout_ms`, internally synchronized (a tight
/// `std.atomic.Mutex` spinlock — this repo's era of `std` has no
/// `std.Thread.Mutex`/`Condition`; see `lockSpin`, the same idiom
/// `sessions`/`abuseguard`/`acme` already use for shared state touched from
/// every `http.Server` connection thread). No I/O ever happens while the
/// lock is held: `acquire`/`release`/`sweep` only mutate the idle list
/// under the lock, collecting anything to close into a stack buffer, and
/// only call `Conn.destroy` (a socket close + a free) after unlocking.
/// Takes `now_ms` as a plain parameter everywhere — it never reads a clock
/// itself (`Client` is the one real clock reader, via `nowMs`), so the pool
/// alone is fully deterministic to test.
const Pool = struct {
    gpa: std.mem.Allocator,
    /// Only for the futex wake that tells a `max_conns_per_host` waiter a
    /// slot or an idle connection may have appeared.
    io: std.Io,
    options: PoolOptions,
    mutex: std.atomic.Mutex = .unlocked,
    idle: std.ArrayList(Idle) = .empty,
    /// Connections held per origin under `max_conns_per_host` (dialing, in
    /// use or idle); an origin at 0 has no entry. Empty while the cap is 0.
    slots: std.ArrayList(Slot) = .empty,
    /// Bumped after anything a slot waiter could use appears (a slot freed,
    /// a connection pooled); the futex word waiters park on.
    epoch: std.atomic.Value(u32) = .init(0),
    /// Parked waiters — a release wakes nobody (no syscall) while 0.
    waiters: std.atomic.Value(u32) = .init(0),

    const Idle = struct {
        conn: *Conn,
        idle_since_ms: i64,
    };

    const Slot = struct {
        origin: Origin,
        n: u16,
    };

    /// What `checkout` found for an origin.
    const Checkout = union(enum) {
        /// A warm pooled connection — use it.
        idle: *Conn,
        /// Dial; a slot is reserved when the cap is on (`freeSlot` it if
        /// the dial fails). `evicted`, when set, is an idle connection of
        /// the same origin whose slot this dial took over: close it (its
        /// `holds_slot` is already cleared).
        dial: ?*Conn,
        /// The origin is at its cap; park on `epoch` while it still reads
        /// this value (`waiters` already counts the caller).
        wait: u32,
    };

    /// Hard upper bound on how many connections one call closes in a
    /// single pass — sized to cover any sane `max_idle_total` without
    /// needing an allocation on the reap path. `Client.checkOptions` refuses
    /// a configured cap that does not fit before any connection is pooled.
    const max_reap_batch = 4096;

    fn init(gpa: std.mem.Allocator, io: std.Io, options: PoolOptions) Pool {
        return .{ .gpa = gpa, .io = io, .options = options };
    }

    /// Close every idle connection and free the pool's own bookkeeping.
    /// Not synchronized — call only once nothing else can touch the pool
    /// (this mirrors `Client.deinit`'s own contract).
    fn deinit(p: *Pool) void {
        // Detach first: `destroy` gives a counted connection's slot back
        // through `freeSlot`, which must not see a list being walked.
        var idle = p.idle;
        p.idle = .empty;
        for (idle.items) |it| it.conn.destroy();
        idle.deinit(p.gpa);
        p.slots.deinit(p.gpa);
    }

    /// The `max_conns_per_host` gate, one decision under the lock. With
    /// `take_idle` a pooled connection of the origin is handed out first
    /// (an ordinary checkout); without it (a stale-connection retry, which
    /// wants a fresh dial) an idle one at the cap is evicted instead, so
    /// the retry never waits on a connection only it could have used.
    fn checkout(p: *Pool, scheme: http.Url.Scheme, host: []const u8, port: u16, now_ms: i64, take_idle: bool, h1_only: bool, to: []const net.IpAddress) error{OutOfMemory}!Checkout {
        if (take_idle and p.options.enabled) {
            if (p.acquire(scheme, host, port, now_ms, h1_only, to)) |conn| return .{ .idle = conn };
        }
        const cap = p.options.max_conns_per_host;
        if (cap == 0) return .{ .dial = null };
        // The key as `Origin.set` stores it (an over-long host truncated),
        // so `freeSlot`, which has only the stored key, finds this entry.
        const key = host[0..@min(host.len, Origin.max_origin_host)];

        lockSpin(&p.mutex);
        defer p.mutex.unlock();
        const slot: *Slot = for (p.slots.items) |*s| {
            if (s.origin.eql(scheme, key, port)) break s;
        } else s: {
            const s = try p.slots.addOne(p.gpa);
            s.n = 0;
            s.origin.set(scheme, port, key);
            break :s s;
        };
        if (slot.n < cap) {
            slot.n += 1;
            return .{ .dial = null };
        }
        // At the cap. An idle connection of this origin can only be here
        // without `take_idle` (or because it was pooled after `acquire`
        // above looked): evict the oldest, inherit its slot.
        var oldest: ?usize = null;
        for (p.idle.items, 0..) |it, idx| {
            if (!it.conn.origin.eql(scheme, key, port)) continue;
            if (oldest == null or it.idle_since_ms < p.idle.items[oldest.?].idle_since_ms) oldest = idx;
        }
        if (oldest) |idx| {
            const conn = p.idle.orderedRemove(idx).conn;
            // An h2 connection is no use to a request that needs HTTP/1.1,
            // and one made to another address none to this request.
            if (take_idle and !(h1_only and conn.h2 != null) and peerAllowed(conn.peer, to, port)) return .{ .idle = conn };
            conn.holds_slot = false;
            return .{ .dial = conn };
        }
        _ = p.waiters.fetchAdd(1, .monotonic);
        return .{ .wait = p.epoch.load(.acquire) };
    }

    /// Give an origin's slot back (`Conn.destroy`, a failed dial) and wake
    /// the waiters.
    fn freeSlot(p: *Pool, origin: *const Origin) void {
        {
            lockSpin(&p.mutex);
            defer p.mutex.unlock();
            for (p.slots.items, 0..) |*s, idx| {
                if (!s.origin.eql(origin.scheme, origin.host(), origin.port)) continue;
                s.n -= 1;
                if (s.n == 0) _ = p.slots.swapRemove(idx);
                break;
            } else unreachable; // a held slot has an entry
        }
        p.wake();
    }

    /// After the state a waiter checks has changed (outside the lock — a
    /// waiter that read `epoch` before the change sees it moved).
    fn wake(p: *Pool) void {
        _ = p.epoch.fetchAdd(1, .release);
        if (p.waiters.load(.acquire) > 0) p.io.futexWake(u32, &p.epoch.raw, std.math.maxInt(u32));
    }

    fn idleCount(p: *Pool) usize {
        lockSpin(&p.mutex);
        defer p.mutex.unlock();
        return p.idle.items.len;
    }

    /// Pop a warm idle connection matching `(scheme, host, port)`, or null
    /// (dial fresh). Opportunistically reaps any idle connection already
    /// older than `idle_timeout_ms` encountered along the way. When several
    /// idle connections match the key, the most recently released one wins
    /// (keeps the warmest socket in play; older same-key idle connections
    /// simply age out via the timeout or a later cap eviction).
    fn acquire(p: *Pool, scheme: http.Url.Scheme, host: []const u8, port: u16, now_ms: i64, h1_only: bool, to: []const net.IpAddress) ?*Conn {
        var reap_buf: [max_reap_batch]*Conn = undefined;
        var reap_n: usize = 0;
        var found: ?*Conn = null;
        {
            lockSpin(&p.mutex);
            defer p.mutex.unlock();

            var i: usize = 0;
            while (i < p.idle.items.len) {
                if (now_ms -| p.idle.items[i].idle_since_ms > p.options.idle_timeout_ms and reap_n < max_reap_batch) {
                    reap_buf[reap_n] = p.idle.swapRemove(i).conn;
                    reap_n += 1;
                    continue; // swapRemove moved the tail into i — recheck it
                }
                i += 1;
            }
            var match_idx: ?usize = null;
            for (p.idle.items, 0..) |it, idx| {
                if (h1_only and it.conn.h2 != null) continue;
                if (!peerAllowed(it.conn.peer, to, port)) continue;
                // An h2 connection that takes no new stream (dead, GOAWAY,
                // at the server's limit) is passed by: the caller dials.
                if (it.conn.h2) |h| if (!h2Accepts(h)) continue;
                if (it.conn.origin.eql(scheme, host, port)) match_idx = idx;
            }
            if (match_idx) |idx| {
                const it = &p.idle.items[idx];
                if (it.conn.h2) |h| {
                    // Shared: it stays in the pool for the next request,
                    // pinned for this one (`Conn.destroy` drops the pin).
                    _ = h.refs.fetchAdd(1, .monotonic);
                    it.idle_since_ms = now_ms;
                    found = it.conn;
                } else found = p.idle.orderedRemove(idx).conn;
            }
        }
        for (reap_buf[0..reap_n]) |c| c.destroy();
        return found;
    }

    /// Return `conn` to the idle pool, evicting the oldest same-origin
    /// entry if `max_idle_per_host` would be exceeded and the oldest entry
    /// overall if `max_idle_total` would be exceeded (both closed after the
    /// lock is released). Fails closed under allocation pressure: if the
    /// pool's own bookkeeping cannot grow, `conn` is simply closed instead
    /// of pooled — a missed reuse opportunity, never a leak or a
    /// correctness problem (mirrors `ramcache.put`'s silent-no-op-on-OOM
    /// shape).
    fn release(p: *Pool, conn: *Conn, now_ms: i64) void {
        var evict_buf: [2]*Conn = undefined;
        var evict_n: usize = 0;
        var kept = true;
        {
            lockSpin(&p.mutex);
            defer p.mutex.unlock();

            var per_host: usize = 0;
            var oldest_host_idx: ?usize = null;
            var oldest_host_ms: i64 = std.math.maxInt(i64);
            for (p.idle.items, 0..) |it, idx| {
                if (!it.conn.origin.eql(conn.origin.scheme, conn.origin.host(), conn.origin.port)) continue;
                per_host += 1;
                if (it.idle_since_ms < oldest_host_ms) {
                    oldest_host_ms = it.idle_since_ms;
                    oldest_host_idx = idx;
                }
            }
            if (per_host >= p.options.max_idle_per_host) {
                if (oldest_host_idx) |idx| {
                    evict_buf[evict_n] = p.idle.orderedRemove(idx).conn;
                    evict_n += 1;
                }
            }
            if (p.idle.items.len >= p.options.max_idle_total) {
                var oldest_idx: ?usize = null;
                var oldest_ms: i64 = std.math.maxInt(i64);
                for (p.idle.items, 0..) |it, idx| {
                    if (it.idle_since_ms < oldest_ms) {
                        oldest_ms = it.idle_since_ms;
                        oldest_idx = idx;
                    }
                }
                if (oldest_idx) |idx| {
                    evict_buf[evict_n] = p.idle.orderedRemove(idx).conn;
                    evict_n += 1;
                }
            }
            p.idle.append(p.gpa, .{ .conn = conn, .idle_since_ms = now_ms }) catch {
                kept = false;
            };
        }
        for (evict_buf[0..evict_n]) |c| c.destroy();
        if (!kept) conn.destroy();
        // A `max_conns_per_host` waiter can take the pooled connection.
        if (kept and p.options.max_conns_per_host != 0) p.wake();
    }

    /// Reap every idle connection older than `idle_timeout_ms` right now
    /// (closed after the lock is released). `acquire` also reaps
    /// opportunistically, but only entries it happens to scan past —
    /// `sweep` is the thorough, explicit version for a caller-driven
    /// housekeeping tick (see `Client.poolSweep`).
    fn sweep(p: *Pool, now_ms: i64) void {
        var reap_buf: [max_reap_batch]*Conn = undefined;
        var reap_n: usize = 0;
        {
            lockSpin(&p.mutex);
            defer p.mutex.unlock();
            var i: usize = 0;
            while (i < p.idle.items.len) {
                if (now_ms -| p.idle.items[i].idle_since_ms > p.options.idle_timeout_ms and reap_n < max_reap_batch) {
                    reap_buf[reap_n] = p.idle.swapRemove(i).conn;
                    reap_n += 1;
                    continue;
                }
                i += 1;
            }
        }
        for (reap_buf[0..reap_n]) |c| c.destroy();
    }
};

/// Spin until `m` is acquired (this repo's era of `std` has no
/// `std.Thread.Mutex`; see the `Pool` doc comment).
fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.atomic.spinLoopHint();
}

/// Acquire a connection to `url`'s origin: a warm pooled one when pooling is
/// enabled and one is idle for that exact `(scheme, host, port)`, else a
/// freshly dialed one. `reused.*` reports which — callers use it to decide
/// whether a subsequent write/read failure is eligible for the transparent
/// one-shot retry (see `request`'s doc comment on that retry's safety
/// boundary).
fn acquireConn(c: *Client, url: http.Url, reused: *bool, deadline: ?std.Io.Clock.Timestamp, h1_only: bool, to: *const Where) Error!*Conn {
    return c.checkoutConn(url, reused, deadline, true, h1_only, to, dialConn);
}

/// `acquireConn` for a request with `RequestOptions.upgrade`: an h2 connection
/// (an exchange on it) whose server takes an extended CONNECT, else an HTTP/1.1
/// one. `take_idle` as `checkoutConn` has it.
fn acquireUpgradable(c: *Client, url: http.Url, reused: *bool, deadline: ?std.Io.Clock.Timestamp, take_idle: bool, to: *const Where) Error!*Conn {
    const until = until: {
        const connecting = c.connectDeadline() orelse break :until deadline;
        const whole = deadline orelse break :until connecting;
        break :until if (whole.compare(.lt, connecting)) whole else connecting;
    };
    var idle = take_idle;
    while (true) {
        const conn = try c.checkoutConn(url, reused, deadline, idle, false, to, dialConn);
        if (conn.h2 == null) return conn;
        const offered = c.options.http2.?.vt.offers_connect(conn, until) catch |err| {
            conn.destroy();
            // A pooled connection found dead: once more on a new one.
            if (!reused.* or !isStaleConnError(err)) return err;
            idle = false;
            continue;
        };
        if (offered) return conn;
        // No stream was opened: the connection stays as it was.
        c.retire(conn);
        return c.checkoutConn(url, reused, deadline, take_idle, true, to, dialConn);
    }
}

/// Get a connection to `url`'s origin within `PoolOptions.max_conns_per_host`
/// (when 0, exactly the old pool-then-dial): `take_idle` = an ordinary
/// checkout (`acquireConn`), false = a fresh dial for a stale-connection
/// retry. `dial` is passed in, never named here, so the plaintext entry
/// points stay TLS-free (`dialPlain`'s reachability contract). A wait for a
/// slot ends at `deadline` with `error.Timeout`, or with `error.Canceled`
/// when the task is canceled (`runBounded`'s deadline).
fn checkoutConn(
    c: *Client,
    url: http.Url,
    reused: *bool,
    deadline: ?std.Io.Clock.Timestamp,
    take_idle: bool,
    h1_only: bool,
    to: *const Where,
    comptime dial: fn (*Client, http.Url, bool, *const Where) Error!*Conn,
) Error!*Conn {
    const p = &c.pool;
    while (true) {
        switch (try p.checkout(url.scheme, url.host, url.port, c.nowMs(), take_idle, h1_only, to.pin)) {
            .idle => |conn| {
                if (conn.h2 != null) {
                    // A shared h2 connection, still in the pool and pinned
                    // for us: an exchange of its own on it, then the pin
                    // goes (the exchange holds its own reference).
                    defer conn.destroy();
                    const ex = (try c.options.http2.?.vt.open_stream(conn, true)) orelse continue;
                    reused.* = true;
                    return ex;
                }
                if (!(stillIdle(conn) catch |err| {
                    conn.destroy();
                    return err;
                })) {
                    // Closed, or answered unasked, while it was pooled: the
                    // next one, or a dial.
                    conn.destroy();
                    continue;
                }
                reused.* = true;
                conn.watchSend();
                return conn;
            },
            .dial => |evicted| {
                if (evicted) |e| e.destroy();
                reused.* = false;
                const counted = p.options.max_conns_per_host != 0;
                const conn = dial(c, url, h1_only, to) catch |err| {
                    if (counted) {
                        var o: Origin = undefined;
                        o.set(url.scheme, url.port, url.host);
                        p.freeSlot(&o);
                    }
                    return err;
                };
                conn.holds_slot = counted;
                if (conn.h2 != null) {
                    const ex = c.h2Exchange(conn) catch |err| {
                        conn.destroy();
                        return err;
                    } orelse {
                        conn.destroy();
                        return error.ConnectionClosed;
                    };
                    return ex;
                }
                return conn;
            },
            .wait => |epoch| {
                defer _ = p.waiters.fetchSub(1, .monotonic);
                const timeout: std.Io.Timeout = if (deadline) |d| t: {
                    if (d.durationFromNow(c.io).raw.nanoseconds <= 0) return error.Timeout;
                    break :t .{ .deadline = d };
                } else .none;
                // A timeout or a spurious wake just loops: the next
                // `checkout` decides, and the check above ends a spent budget.
                try c.io.futexWaitTimeout(u32, &p.epoch.raw, epoch, timeout);
            },
        }
    }
}

/// Whether the h2 connection `h` takes a new stream, as last seen
/// (`h2glue.note`): read under the pool's lock, so no session lock here.
fn h2Accepts(h: *const H2Conn) bool {
    return h.accepting.load(.acquire) and h.streams.load(.acquire) < h.limit.load(.acquire);
}

/// An exchange `Conn` on the freshly dialed h2 connection `phys`
/// (`h2glue.openStream`), `phys` handed to the pool (or let go of, without
/// one); null when the session takes no new stream.
fn h2Exchange(c: *Client, phys: *Conn) Error!?*Conn {
    const ex = (try c.options.http2.?.vt.open_stream(phys, false)) orelse return null;
    if (c.options.pool.enabled) c.pool.release(phys, c.nowMs()) else phys.destroy();
    return ex;
}

/// `acquireConn`'s plaintext-only twin: same pool checkout, but a miss dials
/// through `dialPlain` directly, never `dialConn` (see `dialPlain`'s doc
/// comment for why that indirection is the whole point). Rejects a
/// non-`http` scheme itself, before touching the pool or the network, so a
/// caller that got here via a redirect to `https://` fails the same way a
/// caller that started there does. The pool is shared with `acquireConn`'s
/// callers: it is keyed by `(scheme, host, port)`, so an entry a plaintext
/// caller can ever match was necessarily dialed with `scheme = .http` — by
/// `dialPlain` (this path) or by `dialConn`'s dispatch (the TLS-capable
/// path, which also plaintext-dials `.http` origins) — either way a
/// plaintext connection, safe to hand back here.
fn acquireConnPlain(c: *Client, url: http.Url, reused: *bool, deadline: ?std.Io.Clock.Timestamp, to: *const Where) Error!*Conn {
    if (url.scheme != .http) return error.UnsupportedScheme;
    return c.checkoutConn(url, reused, deadline, true, false, to, dialPlain);
}

/// The body the current hop carries (`RequestOptions.body` / `body_stream`).
const Payload = union(enum) {
    none,
    memory: []const u8,
    stream: struct {
        body: RequestBody,
        /// Set before the first read: from then on no other attempt or hop
        /// can send it.
        started: bool = false,
    },

    fn init(options: *const RequestOptions) Error!Payload {
        const s = options.body_stream orelse return if (options.body) |b| .{ .memory = b } else .none;
        if (options.body != null) return error.BodyNotAllowed;
        // Nothing to read, so nothing that could be read twice.
        if (s.length == 0) return .{ .memory = "" };
        return .{ .stream = .{ .body = s } };
    }

    fn plan(p: *const Payload) BodyPlan {
        return switch (p.*) {
            .none => .none,
            .memory => |b| .{ .content_length = b.len },
            .stream => |s| if (s.body.length) |n| .{ .content_length = n } else .chunked,
        };
    }

    fn bytes(p: *const Payload) ?[]const u8 {
        return if (p.* == .memory) p.memory else null;
    }

    fn started(p: *const Payload) bool {
        return p.* == .stream and p.stream.started;
    }
};

/// `sendAndReadHead` for `RequestOptions.body_stream`: what the caller of
/// `requestStreaming` does with its `Upload`. On the first hop only (a
/// redirect takes no stream along), so there are no credentials to strip.
fn sendStreamed(
    c: *Client,
    conn: *Conn,
    method: http.Method,
    method_token: []const u8,
    url: http.Url,
    headers: []const http.Header,
    payload: *Payload,
    ask_gzip: bool,
) Error!h1.ResponseHead {
    const plan = payload.plan();
    c.writeUploadHead(conn, method, method_token, url, headers, plan, ask_gzip) catch |err|
        return if (err == error.WriteFailed) conn.writeFailure() else err;
    var up: Upload = .{ .conn = conn, .method = method, .chunked = null, .ask_gzip = ask_gzip };
    if (conn.h2 == null) switch (plan) {
        .none => unreachable,
        .chunked => up.chunked = h1.ChunkedWriter.init(conn.plainWriter(), conn.body_buf) catch return conn.writeFailure(),
        .content_length => |n| up.declared = declaredWriter(conn, n),
    };
    payload.stream.started = true;
    payload.stream.body.streamTo(up.writer()) catch |err| switch (err) {
        error.RequestBodyFailed => return error.RequestBodyFailed,
        error.WriteFailed => return up.answerAhead(),
    };
    return up.finishHead();
}

/// Write the request head and the body, flush, and read back the response head:
/// one full exchange on an already-acquired `conn`.
/// Factored out of `request`'s hop loop so the stale-pooled-connection retry
/// there can attempt it twice against two different connections without
/// duplicating the write/flush/read sequence.
fn sendAndReadHead(
    c: *Client,
    conn: *Conn,
    method: http.Method,
    method_token: []const u8,
    url: http.Url,
    headers: []const http.Header,
    plan: BodyPlan,
    payload: *Payload,
    strip_sensitive: bool,
    ask_gzip: bool,
    upgrade: ?Upgrade,
) Error!h1.ResponseHead {
    const body = payload.bytes();
    conn.went_early = conn.request_sent;
    conn.request_sent = false;
    // `writeRequestHead`'s own `w: *std.Io.Writer` parameter has nowhere to
    // carry `Canceled` — like every other `std.Io.Writer` call, it can only
    // ever report the bare `error.WriteFailed` — so a cancelation reaching
    // the head write must be recovered from `conn`'s own writer here,
    // exactly as the body write two lines down already does. Skipping this
    // would let a genuine cancelation surface as `WriteFailed`, which
    // `isStaleConnError` (see `requestInner`'s retry) treats as a dead
    // pooled connection worth retrying — with the cancelation already
    // spent, the retry then blocks a second time with nothing left to
    // interrupt it.
    const head = if (payload.* == .stream)
        try c.sendStreamed(conn, method, method_token, url, headers, payload, ask_gzip)
    else if (conn.h2 != null and upgrade != null)
        try c.options.http2.?.vt.connect(conn, url, headers, upgrade.?.protocol, strip_sensitive)
    else if (conn.h2 != null)
        try c.options.http2.?.vt.exchange(conn, method, method_token, url, headers, plan, body, strip_sensitive, ask_gzip)
    else if (conn.went_early)
        try readResponseHead(conn)
    else h: {
        const fields = if (upgrade) |up| try upgradeFields(c.mem(), up, headers) else headers;
        defer if (upgrade != null) c.mem().free(fields);
        writeRequestHeadVia(conn.plainWriter(), conn.forward_proxy, c.options.cookie_jar, method, method_token, url, fields, c.options.user_agent, plan, strip_sensitive, !c.options.pool.enabled, ask_gzip) catch break :h try conn.answerAhead();
        if (body) |b| conn.plainWriter().writeAll(b) catch break :h try conn.answerAhead();
        conn.flushAll() catch break :h try conn.answerAhead();
        break :h try readResponseHead(conn);
    };
    // An answer from before the request was sent: that the connection was idle for
    // too long (as in Go), if it came from the pool.
    if (head.status == 408 and conn.pooled and conn.upload_open and !payload.started() and method.isRepeatable(headers)) return error.WriteFailed;
    // Every hop's answer, a redirect's included: a login that sets its
    // session cookie on the 302 is the common case.
    if (c.options.cookie_jar) |jar| jar.store(jar.ctx, url, &head);
    return head;
}

/// The fields of an HTTP/1.1 upgrade request: `headers`, what only HTTP/1.1
/// carries, and the two of the upgrade itself. The caller frees the list.
fn upgradeFields(gpa: std.mem.Allocator, up: Upgrade, headers: []const http.Header) error{OutOfMemory}![]const http.Header {
    const out = try gpa.alloc(http.Header, headers.len + up.h1_headers.len + 2);
    @memcpy(out[0..headers.len], headers);
    @memcpy(out[headers.len..][0..up.h1_headers.len], up.h1_headers);
    out[out.len - 2] = .{ .name = "Connection", .value = "Upgrade" };
    out[out.len - 1] = .{ .name = "Upgrade", .value = up.protocol };
    return out;
}

/// The narrow set of failures that mean *this* connection was already dead
/// before the exchange even produced a usable response — never bytes a live
/// peer actually sent back. See `request`'s retry-site doc comment for the
/// full reasoning. All three are purely transport-level and can only occur
/// while `sendAndReadHead` is still writing the request or waiting for the
/// response head:
///   * `error.WriteFailed` — the write/flush itself bounced off an
///     already-dead socket (e.g. `ECONNRESET`/`EPIPE` from a peer that
///     already tore the connection down).
///   * `error.ConnectionClosed` — the peer's FIN arrived with zero response
///     bytes behind it (a clean idle-timeout close raced our checkout).
///   * `error.ReadFailed` — the response-head read syscall itself failed
///     (most commonly `ECONNRESET`: on a fast loopback the peer's reset can
///     arrive *after* our write already succeeded locally, so the failure
///     surfaces on the read instead of the write — same dead-connection
///     cause, just discovered one step later).
/// `error.HeadTooLarge`/`MalformedResponse`/`UnsupportedHttpVersion` are
/// deliberately NOT included: those mean the peer *did* send real response
/// bytes back (just broken/oversized ones) — a live peer misbehaving, not a
/// stale connection, and redialing would not fix it. Nor is `RequestLost`: the
/// server may have that request.
fn isStaleConnError(err: anyerror) bool {
    return switch (err) {
        error.WriteFailed, error.ConnectionClosed, error.ReadFailed => true,
        else => false,
    };
}

/// Whether a request that failed with `err` on `conn` goes out once more on a
/// new connection; an error, the one for the caller, when not. It does when
/// `conn` came from the pool or speaks HTTP/2 (an HTTP/1.1 connection that fails
/// when it is new is a problem of the server; over HTTP/2 the server can say
/// that it did not look at the request) or took the request as early data (which
/// rests on what an earlier connection left, as a pooled one does), its transport
/// failed before a response head (`isStaleConnError`), no streamed body was read,
/// and the server cannot have the request or may get it twice (RFC 9110 §9.2.2).
fn judgeRetry(conn: *const Conn, reused: bool, err: Error, payload: *const Payload, method: http.Method, headers: []const http.Header) Error!void {
    // h2 has judged it (`h2glue.failSent`): another error than `RequestLost`
    // allows it, on a new connection, too.
    if ((!reused and conn.h2 == null and !conn.went_early) or !isStaleConnError(err) or payload.started()) return err;
    if (conn.h2 != null or conn.nothing_sent or method.isRepeatable(headers)) return;
    return error.RequestLost;
}

/// Milliseconds on the `awake` (monotonic) clock — the pool's only time
/// source. Never called by `Pool` itself (it takes `now_ms` as a plain
/// parameter, per this repo's no-hidden-clock rule), only by `Client` at the
/// call sites that hand the pool its clock.
fn nowMs(c: *Client) i64 {
    const ts = std.Io.Clock.Timestamp.now(c.io, .awake);
    return @intCast(@divTrunc(ts.raw.nanoseconds, std.time.ns_per_ms));
}

/// Dial fresh, dispatching on `url.scheme`. Thin on purpose: this decl
/// (and `acquireConn`, its only caller) is what `request`/`requestStreaming`/
/// `putFile` still go through, so it must keep naming BOTH halves to keep
/// TLS support for those callers unchanged. That is also exactly why
/// `requestPlain`/`requestStreamingPlain`/`putFilePlain` do NOT call this —
/// see `dialPlain`'s doc comment for the reachability argument.
/// `h1_only` (`needsHttp1`): offer no h2 by ALPN.
fn dialConn(c: *Client, url: http.Url, h1_only: bool, to: *const Where) Error!*Conn {
    if (url.scheme == .https) return c.dialTls(url, h1_only, to);
    return c.dialPlain(url, h1_only, to);
}

/// Dial a fresh plaintext (`http://`) connection: allocate the buffer slab,
/// connect the socket, done — no CA bundle, no TLS record layer.
///
/// **Reachability contract:** this function's own body must never name
/// `tls`, `ensureCaBundle`, or `Certificate` — that is the entire mechanism
/// behind the plaintext client's size saving (see `README.md`'s
/// "Plaintext-only client" section and `sizeprobe/`). Sema only has to
/// analyse a textually-referenced call; a plaintext-only entry point
/// (`requestPlain` et al.) reaches this decl directly and never reaches
/// `dialConn`/`dialTls`, so the TLS handshake state machine, X.509
/// parse/verify and every hash/curve/AEAD it pulls in are never part of that
/// binary's call graph. Splitting the branches *inside* one shared `dialConn`
/// was tried first and does not work: a dispatcher that still names both
/// `dialPlain` and `dialTls` keeps both reachable from every caller that
/// goes through it, TLS-only or not — only a caller that never mentions the
/// TLS-side decl at all drops the reference. Mirrors `dialTls` structurally;
/// keep the two in sync by hand if the shared parts (buffer accounting,
/// `Conn` init, dial bookkeeping) change.
fn dialPlain(c: *Client, url: http.Url, h1_only: bool, to: *const Where) Error!*Conn {
    _ = h1_only; // plaintext is always HTTP/1.1 (h2c is `connectH2c`)
    const o = &c.options;
    const io = c.io;

    const total = o.read_buffer_size + o.write_buffer_size + o.max_head_bytes + body_scratch_len;

    const conn = try c.mem().create(Conn);
    errdefer c.mem().destroy(conn);
    const slab = try c.mem().alloc(u8, total);
    errdefer c.mem().free(slab);

    var off: usize = 0;
    const sock_r = slab[off..][0..o.read_buffer_size];
    off += o.read_buffer_size;
    const sock_w = slab[off..][0..o.write_buffer_size];
    off += o.write_buffer_size;
    const head_buf = slab[off..][0..o.max_head_bytes];
    off += o.max_head_bytes;
    const body_buf = slab[off..][0..body_scratch_len];

    const proxy = try c.proxyFor(url);
    // A list and a proxy never come together (`checkAddresses`).
    var peer: ?net.IpAddress = null;
    const stream = if (to.pin.len != 0)
        try c.connectAddresses(to.pin, url.port, &peer)
    else if (proxy == null and to.hint.len != 0)
        try c.connectHinted(to.hint, url.port)
    else
        try c.connectStream(if (proxy) |ep| proxyUrl(ep) else url);
    errdefer stream.close(io);
    _ = c.dial_count.fetchAdd(1, .monotonic);

    conn.* = .{
        .client = c,
        .stream = stream,
        .sr = undefined,
        .sw = undefined,
        .tls_client = null,
        .slab = slab,
        .head_buf = head_buf,
        .body_buf = body_buf,
        .body = .unset,
        .origin = undefined,
        .keep_alive_eligible = false,
        .forward_proxy = proxy,
        .peer = peer,
    };
    // Keyed by the origin even when it goes through a proxy: the proxy
    // choice is a pure function of the URL and the client's fixed options,
    // so one origin is always reached the same way.
    conn.origin.set(url.scheme, url.port, url.host);
    // The stream reader/writer must be initialized at the connection's final
    // heap address.
    conn.sr = stream.reader(io, sock_r);
    conn.sw = stream.writer(io, sock_w);
    return conn;
}

/// The proxy `url` goes through, if any (`Options.proxy`).
fn proxyFor(c: *Client, url: http.Url) Error!?client_proxy.Endpoint {
    return c.options.proxy.forUrl(url) catch error.BadProxy;
}

/// A proxy as a URL to dial.
fn proxyUrl(ep: client_proxy.Endpoint) http.Url {
    return .{ .scheme = .http, .host = ep.host, .port = ep.port, .path = "/", .query = "" };
}

/// Open a `CONNECT` tunnel to `url`'s origin through the proxy `conn` is
/// dialed to (RFC 9110 §9.3.6): on a 2xx the connection is the origin's
/// from the next byte on. A 2xx to CONNECT has no body, so whatever the
/// proxy sends after the head already belongs to the origin and is left
/// in the reader for the TLS handshake.
fn connectTunnel(conn: *Conn, url: http.Url, ep: client_proxy.Endpoint) Error!void {
    const w = &conn.sw.interface;
    writeConnect(w, url, ep) catch return conn.writeFailure();
    w.flush() catch return conn.writeFailure();
    const block = h1.readHead(&conn.sr.interface, conn.head_buf) catch |err| switch (err) {
        error.ReadFailed => return conn.readFailure(),
        error.ConnectionClosed => return error.ConnectionClosed,
        error.HeadTooLarge => return error.HeadTooLarge,
        error.MalformedHead => return error.MalformedResponse,
    };
    const head = h1.ResponseHead.parse(block) catch |err| switch (err) {
        error.MalformedHead => return error.MalformedResponse,
        error.UnsupportedVersion => return error.UnsupportedHttpVersion,
    };
    if (head.status < 200 or head.status > 299) return error.ProxyRefused;
}

fn writeConnect(w: *std.Io.Writer, url: http.Url, ep: client_proxy.Endpoint) std.Io.Writer.Error!void {
    // authority-form, the port always explicit (RFC 9112 §3.2.3).
    const open, const close = if (url.hostIsV6()) .{ "[", "]" } else .{ "", "" };
    try w.print("CONNECT {s}{s}{s}:{d} HTTP/1.1\r\nHost: {s}{s}{s}:{d}\r\n", .{ open, url.host, close, url.port, open, url.host, close, url.port });
    try writeProxyAuthorization(w, ep);
    try w.writeAll("\r\n");
}

/// `Endpoint.writeAuthorization` for an endpoint this client resolved with
/// `client_proxy` (always via `parse`, so its credentials decode); a
/// malformed one still fails the write instead of sending a bad field.
fn writeProxyAuthorization(w: *std.Io.Writer, ep: client_proxy.Endpoint) std.Io.Writer.Error!void {
    ep.writeAuthorization(w) catch |e| return switch (e) {
        error.WriteFailed, error.InvalidCredentials => error.WriteFailed,
    };
}

/// Dial a fresh `https://` connection: same buffer-slab/`Conn`/dial-count
/// bookkeeping as `dialPlain`, plus the CA bundle load and the TLS handshake.
/// Never called except through `dialConn`'s dispatch — see that decl and
/// `dialPlain`'s doc comment for why that indirection matters for the
/// plaintext-only entry points.
///
/// `Where.early` goes with the ClientHello when there is a session for it
/// (`Conn.request_sent`, `H2Conn.early_sid`). If the connection then cannot be
/// made, it is made once more without: the server may be another one by now,
/// or one that fails at early data (RFC 8446 appendix D.3).
fn dialTls(c: *Client, url: http.Url, h1_only: bool, to: *const Where) Error!*Conn {
    var early: ?EarlySend = if (to.early) |req| .{ .request = req, .octets = .init(c.mem()) } else null;
    defer if (early) |*y| y.octets.deinit();
    return c.dialTlsOnce(url, h1_only, to, if (early) |*y| y else null) catch |err| {
        if (err == error.Canceled or early == null or !early.?.given) return err;
        try c.checkDeadline(early.?.request.deadline);
        return c.dialTlsOnce(url, h1_only, to, null);
    };
}

/// `tls.Client.EarlyData` for one dial: the request, in the octets of the
/// protocol the session was for.
const EarlySend = struct {
    request: *const EarlyRequest,
    conn: *Conn = undefined,
    octets: std.Io.Writer.Allocating,
    /// It was handed to the TLS client.
    given: bool = false,

    fn give(ctx: ?*anyopaque, offer: tls.Client.EarlyData.Offer) []const u8 {
        const y: *EarlySend = @ptrCast(@alignCast(ctx.?));
        y.render(offer.alpn_protocol) catch return "";
        const octets = y.octets.written();
        if (octets.len > offer.max_len) return "";
        y.given = true;
        return octets;
    }

    fn render(y: *EarlySend, alpn_protocol: ?[]const u8) Error!void {
        const conn = y.conn;
        const o = &conn.client.options;
        const w = &y.octets.writer;
        const q = y.request;
        if (alpn_protocol) |p| if (http.protocolFromAlpn(p) == .h2) return o.http2.?.vt.start_early(conn, w, q);
        // As `sendAndReadHead` writes it; an https origin has no forwarding proxy.
        return writeRequestHeadVia(w, null, o.cookie_jar, q.method, "", q.url, q.headers, o.user_agent, .none, q.strip_sensitive, !o.pool.enabled, q.ask_gzip) catch error.OutOfMemory;
    }
};

fn dialTlsOnce(c: *Client, url: http.Url, h1_only: bool, to: *const Where, early: ?*EarlySend) Error!*Conn {
    const o = &c.options;
    const io = c.io;
    if (o.tls.verify == .strict) try c.ensureCaBundle();

    // Buffer slab layout. The socket-facing buffers must hold a full
    // ciphertext record; the plaintext read buffer additionally holds the
    // decoded response head (mirrors std.http.Client's sizing).
    const record_len = tls.Client.min_buffer_len;
    const sock_r_len = record_len;
    const sock_w_len = record_len;
    const tls_r_len = record_len + o.read_buffer_size;
    const tls_w_len = o.write_buffer_size;
    const total = sock_r_len + sock_w_len + tls_r_len + tls_w_len + o.max_head_bytes + body_scratch_len;

    const conn = try c.mem().create(Conn);
    errdefer c.mem().destroy(conn);
    const slab = try c.mem().alloc(u8, total);
    errdefer c.mem().free(slab);

    var off: usize = 0;
    const sock_r = slab[off..][0..sock_r_len];
    off += sock_r_len;
    const sock_w = slab[off..][0..sock_w_len];
    off += sock_w_len;
    const tls_r = slab[off..][0..tls_r_len];
    off += tls_r_len;
    const tls_w = slab[off..][0..tls_w_len];
    off += tls_w_len;
    const head_buf = slab[off..][0..o.max_head_bytes];
    off += o.max_head_bytes;
    const body_buf = slab[off..][0..body_scratch_len];

    const proxy = try c.proxyFor(url);
    // A list and a proxy never come together (`checkAddresses`).
    var peer: ?net.IpAddress = null;
    const stream = if (to.pin.len != 0)
        try c.connectAddresses(to.pin, url.port, &peer)
    else if (proxy == null and to.hint.len != 0)
        try c.connectHinted(to.hint, url.port)
    else
        try c.connectStream(if (proxy) |ep| proxyUrl(ep) else url);
    errdefer stream.close(io);
    _ = c.dial_count.fetchAdd(1, .monotonic);

    conn.* = .{
        .client = c,
        .stream = stream,
        .sr = undefined,
        .sw = undefined,
        .tls_client = null,
        .slab = slab,
        .head_buf = head_buf,
        .body_buf = body_buf,
        .body = .unset,
        .origin = undefined,
        .keep_alive_eligible = false,
        .peer = peer,
    };
    conn.origin.set(url.scheme, url.port, url.host);
    // The stream reader/writer (and the TLS client pointing at them) must be
    // initialized at the connection's final heap address.
    conn.sr = stream.reader(io, sock_r);
    conn.sw = stream.writer(io, sock_w);
    if (proxy) |ep| try connectTunnel(conn, url, ep);

    var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
    // The caller handed us `io` for sockets; `random`'s silent fallback
    // on `EntropyUnavailable` would spend that same capability on TLS key
    // material too — this seeds the ClientHello random and key share for
    // every HTTPS request, so fail closed instead.
    try io.randomSecure(&entropy);
    // `initInto`, not `init`: the session (application traffic keys) is
    // written in place, with no by-value copy left on the dead stack.
    conn.tls_client = @as(tls.Client, undefined);
    // `EarlySend.render` makes the session before the handshake is over.
    errdefer if (conn.h2 != null) {
        _ = o.http2.?.vt.destroy(conn);
    };
    if (early) |y| y.conn = conn;
    tls.Client.initInto(&conn.tls_client.?, &conn.sr.interface, &conn.sw.interface, .{
        .host = switch (o.tls.verify) {
            .strict => .{ .explicit = url.host },
            .insecure_no_verify => .no_verification,
        },
        .ca = switch (o.tls.verify) {
            // Without the system's roots the bundle is the client's own,
            // which `ensureCaBundle` then never fills: a shared one may
            // have been loaded by somebody else.
            .strict => .{ .bundle = if (c.sharedCa()) |ca| .{
                .gpa = c.gpa,
                .io = io,
                .lock = &ca.lock,
                .bundle = &ca.bundle,
            } else .{
                .gpa = c.gpa,
                .io = io,
                .lock = &c.ca_lock,
                .bundle = &c.ca_bundle,
            } },
            .insecure_no_verify => .no_verification,
        },
        .anchors = if (o.tls.verify == .strict) o.tls.anchors else &.{},
        .read_buffer = tls_r,
        .write_buffer = tls_w,
        .entropy = &entropy,
        .realtime_now = std.Io.Clock.real.now(io),
        // Fine for HTTP: framing (Content-Length/chunked) detects
        // truncation at the layer above.
        .allow_truncation_attacks = true,
        .alpn_protocols = if (o.http2 != null and !h1_only) &http.alpn_offer else &.{},
        .session_cache = o.tls.sessions,
        .early_data = if (early) |y| .{ .context = y, .give = EarlySend.give } else null,
    }) catch |err| {
        conn.tls_client = null;
        return switch (err) {
            // A cancelation is parked in the stream; the error does not say so,
            // and `dialTls` must not dial again on it: it came once.
            error.ReadFailed => if (conn.readFailure() == error.Canceled) error.Canceled else error.ConnectFailed,
            error.WriteFailed => if (conn.writeFailure() == error.Canceled) error.Canceled else error.ConnectFailed,
            error.Canceled => error.Canceled,
            else => error.TlsFailed,
        };
    };
    if (conn.tls_client.?.early_data == .accepted) {
        // Taken, so in the protocol it was written for.
        if (conn.h2) |h| h.early = null else conn.request_sent = true;
        return conn;
    }
    if (conn.h2 != null) _ = o.http2.?.vt.destroy(conn);
    // Only what we offered can come back (tlsclient refuses anything else).
    if (conn.tls_client.?.alpn_protocol) |chosen| {
        if (http.protocolFromAlpn(chosen) == .h2) try o.http2.?.vt.start(conn);
    }
    return conn;
}

/// Resolve + connect, bounded by `Options.connect_timeout_ms`.
///
/// The bound is imposed by `runBounded`, NOT by `ConnectOptions.timeout`:
/// std 0.16.0's `Io.Threaded` panics outright ("TODO implement
/// netConnectIpPosix with timeout") the moment that field is anything but
/// `.none`, on POSIX and Windows alike. So the field stays `.none` forever
/// here and the deadline is enforced one level up, by canceling the task the
/// `connect` syscall is blocked in. `std.Io.net`'s own resolver is inside
/// this bound too (name lookup is ordinary cancelable socket I/O), so a
/// nameserver black hole is bounded by `connect_timeout_ms` as well.
fn connectStream(c: *Client, url: http.Url) Error!net.Stream {
    const deadline = c.connectDeadline() orelse return c.connectStreamBlocking(url);
    return runBounded(c.io, c.options.inline_blocking, deadline, connectStreamBlocking, .{ c, url }) catch |err| switch (err) {
        // No spare unit of concurrency (single-threaded build, or a
        // `Threaded` whose `concurrent_limit` is exhausted). Connecting
        // anyway on this thread is the pre-existing behavior and keeps such
        // a caller working; it is unbounded, which `Options.connect_timeout_ms`
        // says out loud.
        error.ConcurrencyUnavailable => c.connectStreamBlocking(url),
        else => |e| e,
    };
}

/// `connectStream` for `RequestOptions.addresses`: the same bound over all of
/// them. `peer` gets the address that answered.
fn connectAddresses(c: *Client, to: []const net.IpAddress, port: u16, peer: *?net.IpAddress) Error!net.Stream {
    const deadline = c.connectDeadline() orelse return c.connectAddressesBlocking(to, port, peer);
    return runBounded(c.io, c.options.inline_blocking, deadline, connectAddressesBlocking, .{ c, to, port, peer }) catch |err| switch (err) {
        error.ConcurrencyUnavailable => c.connectAddressesBlocking(to, port, peer),
        else => |e| e,
    };
}

fn connectAddressesBlocking(c: *Client, to: []const net.IpAddress, port: u16, peer: *?net.IpAddress) Error!net.Stream {
    var last: Error = error.ConnectFailed;
    for (to) |a| {
        const d = dialAddress(a, port);
        if (d.connect(c.io, .{ .mode = .stream, .timeout = .none })) |stream| {
            peer.* = d;
            return stream;
        } else |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => last = mapConnectError(err),
        }
    }
    return last;
}

/// `connectStream` for `RequestOptions.address_hint`: the same bound, and the
/// addresses tried as a lookup's are.
fn connectHinted(c: *Client, hint: []const net.IpAddress, port: u16) Error!net.Stream {
    const deadline = c.connectDeadline() orelse return c.connectHintedBlocking(hint, port);
    return runBounded(c.io, c.options.inline_blocking, deadline, connectHintedBlocking, .{ c, hint, port }) catch |err| switch (err) {
        error.ConcurrencyUnavailable => c.connectHintedBlocking(hint, port),
        else => |e| e,
    };
}

const Connected = net.IpAddress.ConnectError!net.Stream;

/// All at once, and the first that answers is taken, as std's
/// `HostName.connect` does with what its lookup brings. With
/// `Options.inline_blocking`, or a single address, one after another on this
/// thread, as `connectHostInline` does.
///
/// Each connect asks for a task of its own (`Group.concurrent`). `Group.async`
/// may run its function on the caller's thread, and does where the `Io` has
/// no thread to spare (a `Threaded` on two processors, under one task of the
/// caller's): the first address was then tried alone, and one that never
/// answers held up the rest for the kernel's own patience. An address that
/// gets no task is tried on this thread, after those that got one.
fn connectHintedBlocking(c: *Client, hint: []const net.IpAddress, port: u16) Error!net.Stream {
    const io = c.io;
    var peer: ?net.IpAddress = null;
    if (c.options.inline_blocking or hint.len == 1) return c.connectAddressesBlocking(hint, port, &peer);
    // Room for every result: nobody waits to put one.
    var buf: [max_addresses]Connected = undefined;
    var results: std.Io.Queue(Connected) = .init(&buf);
    var group: std.Io.Group = .init;
    defer {
        group.cancel(io);
        results.close(io);
        while (results.getOneUncancelable(io)) |loser| {
            if (loser) |s| s.close(io) else |_| {}
        } else |_| {}
    }
    var started: usize = 0;
    for (hint) |a| {
        group.concurrent(io, connectInto, .{ dialAddress(a, port), io, &results }) catch break;
        started += 1;
    }
    var last: Error = error.ConnectFailed;
    for (0..started) |_| {
        const result = results.getOne(io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Closed => unreachable, // closed only above
        };
        if (result) |stream| return stream else |err| last = mapConnectError(err);
    }
    if (started == hint.len) return last;
    return c.connectAddressesBlocking(hint[started..], port, &peer);
}

fn connectInto(a: net.IpAddress, io: std.Io, results: *std.Io.Queue(Connected)) std.Io.Cancelable!void {
    const result = a.connect(io, .{ .mode = .stream, .timeout = .none }) catch |err| switch (err) {
        error.Canceled => |e| return e,
        else => |e| e,
    };
    errdefer if (result) |s| s.close(io) else |_| {};
    results.putOne(io, result) catch |err| switch (err) {
        error.Canceled => |e| return e,
        error.Closed => unreachable, // closed after the group has ended
    };
}

fn connectStreamBlocking(c: *Client, url: http.Url) Error!net.Stream {
    const copts: net.IpAddress.ConnectOptions = .{
        .mode = .stream,
        // Deliberately `.none` — see `connectStream`'s doc comment.
        .timeout = .none,
    };
    if (netaddr.parseIp(url.host) != null) {
        const addr = net.IpAddress.parse(url.host, url.port) catch return error.BadUrl;
        return addr.connect(c.io, copts) catch |err| mapConnectError(err);
    }
    const host_name = net.HostName.init(url.host) catch return error.BadUrl;
    if (c.options.inline_blocking) return c.connectHostInline(host_name, url.port, copts);
    return host_name.connect(c.io, url.port, copts) catch |err| mapConnectError(err);
}

/// `HostName.connect` for `Options.inline_blocking`, on the calling thread.
///
/// std's `HostName.connect` does not run where it is called: it starts the
/// lookup and one connect per address as tasks (`io.async` + an `Io.Group`),
/// so with `std.Io.Threaded` they run on the pool -- outside a sandbox the
/// calling thread is in, whatever `runBounded` does (found by the web-server consumer's jwks
/// probe: a Landlocked refresh thread still read `/etc/hosts`). Here the
/// lookup is called directly (`Threaded`'s resolver is synchronous: hosts
/// file, then DNS over a socket) into a local queue, and the addresses are
/// tried one after another. What is lost is std's parallel connect (the first
/// address to answer wins); what an unreachable first address costs is its
/// connect error, or its SYN timeout -- the price `inline_blocking` already
/// names.
///
/// The queue holds 256 results. `lookup` is documented not to block with 16,
/// but std 0.16's hosts-file reader puts one result per matching line with no
/// cap, and nothing drains the queue while `lookup` runs on this thread: a
/// name listed on more than 255 hosts-file lines would block here for good.
fn connectHostInline(c: *Client, host_name: net.HostName, port: u16, copts: net.IpAddress.ConnectOptions) Error!net.Stream {
    var results_buf: [256]net.HostName.LookupResult = undefined;
    var results: std.Io.Queue(net.HostName.LookupResult) = .init(&results_buf);
    host_name.lookup(c.io, &results, .{ .port = port }) catch |err| return mapConnectError(err);
    var last_err: ?Error = null;
    while (results.getOne(c.io)) |r| switch (r) {
        .address => |addr| {
            if (addr.connect(c.io, copts)) |stream| return stream else |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => last_err = mapConnectError(err),
            }
        },
        .canonical_name => {},
    } else |err| switch (err) {
        error.Closed => {},
        error.Canceled => return error.Canceled,
    }
    return last_err orelse error.UnknownHostName;
}

fn mapConnectError(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.Timeout => error.Timeout,
        error.UnknownHostName, error.NoAddressReturned => error.UnknownHostName,
        error.OutOfMemory => error.OutOfMemory,
        else => error.ConnectFailed,
    };
}

/// Load the system CA bundle once (lazily, like std.http.Client): the
/// shared one when `Options.shared_ca` is set, else the client's own.
fn ensureCaBundle(c: *Client) Error!void {
    if (!c.options.tls.system_roots) return;
    if (c.options.shared_ca) |ca| return ca.load(c.gpa, c.io);
    return loadCa(c.gpa, c.io, &c.ca_lock, &c.ca_bundle, &c.ca_scanned);
}

/// `Options.shared_ca`, for a client that trusts the system's roots at all
/// (`TlsOptions.system_roots`).
fn sharedCa(c: *const Client) ?*CaBundle {
    return if (c.options.tls.system_roots) c.options.shared_ca else null;
}

/// Load the CA bundle now instead of on the first HTTPS request — for a
/// process that confines itself after startup and would then be unable to
/// read the system store. Idempotent. With `Options.shared_ca`, loads that;
/// with `TlsOptions.system_roots` off, nothing.
pub fn loadCaBundle(c: *Client) Error!void {
    return c.ensureCaBundle();
}

fn loadCa(
    gpa: std.mem.Allocator,
    io: std.Io,
    lock: *std.Io.RwLock,
    target: *std.crypto.Certificate.Bundle,
    scanned: *bool,
) Error!void {
    {
        lock.lockShared(io) catch return error.Canceled;
        defer lock.unlockShared(io);
        if (scanned.*) return;
    }
    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(gpa);
    bundle.rescan(gpa, io, std.Io.Clock.real.now(io)) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.CertificateBundleLoadFailure,
    };
    lock.lock(io) catch return error.Canceled;
    defer lock.unlock(io);
    if (!scanned.*) {
        scanned.* = true;
        std.mem.swap(std.crypto.Certificate.Bundle, target, &bundle);
    }
}

// ── timeouts ────────────────────────────────────────────────────────────────

/// `deadline.run`: `func(args)` on its own concurrent task, canceled at
/// `at` — the client's only way to bound a blocking phase, since std's
/// `Io.Threaded` puts no timeout on a connect or a read. With
/// `inline_only` (`Options.inline_blocking`) no task is started:
/// `error.ConcurrencyUnavailable` at once, and every call site takes its
/// documented no-concurrency path (the caller's thread, unbounded).
fn runBounded(io: std.Io, inline_only: bool, at: ?std.Io.Clock.Timestamp, comptime func: anytype, args: std.meta.ArgsTuple(@TypeOf(func))) dl.Result(func) {
    if (inline_only) return error.ConcurrencyUnavailable;
    return dl.run(io, at, func, args);
}

fn connectDeadline(c: *Client) ?std.Io.Clock.Timestamp {
    return dl.fromMillis(c.io, c.options.connect_timeout_ms);
}

fn totalDeadline(c: *Client) ?std.Io.Clock.Timestamp {
    return dl.fromMillis(c.io, c.options.total_timeout_ms);
}

fn checkDeadline(c: *Client, deadline: ?std.Io.Clock.Timestamp) Error!void {
    const d = deadline orelse return;
    if (d.durationFromNow(c.io).raw.nanoseconds <= 0) return error.Timeout;
}

// ── wire helpers (pure, offline-testable) ───────────────────────────────────

const BodyPlan = union(enum) {
    none,
    content_length: u64,
    chunked,
};

/// True when `a` and `b` are different origins (RFC 6454): scheme, host
/// (case-insensitive — DNS names) and port must ALL match. `Url.parse`
/// already fills in the scheme's default port when the URL omits one, so a
/// bare port comparison here correctly treats an explicit `:443` and an
/// implicit `https://` origin as the same. Used to decide whether a redirect
/// hop must strip credential-bearing headers (`Authorization`, `Cookie`) —
/// a host-only check would keep sending them across a same-host scheme
/// downgrade (https→http) or a same-host port change.
fn crossOrigin(a: http.Url, b: http.Url) bool {
    return !(a.scheme == b.scheme and a.port == b.port and std.ascii.eqlIgnoreCase(a.host, b.host));
}

/// Emit a full request head. Pure writer logic so tests can assert exact
/// bytes. Managed headers: `Connection: close` when `send_close` (else
/// omitted — HTTP/1.1 defaults to persistent, which is what makes the
/// connection eligible for the pool afterwards); `Content-Length` /
/// `Transfer-Encoding` from `plan`; `Host`, `User-Agent`, `Accept-Encoding`
/// defaulted unless the caller supplies them. When `strip_sensitive` (a
/// cross-origin redirect hop — see `crossOrigin`): `Authorization`, `Cookie`
/// and `Proxy-Authorization` are dropped, since each carries credentials
/// that must not leak to a different scheme/host/port (the last is by
/// definition for the nearest proxy only, RFC 9110 §11.7.1 — A1 G4), and a
/// caller-supplied `Host` is replaced by the hop's own authority: it named
/// the ORIGINAL origin, and sending it to another host routes the request
/// as a vhost that host is not (A1 G3 — the client-side twin of the
/// absolute-form host confusion the server fixed). Same-origin hops keep all
/// four.
fn writeRequestHead(
    w: *std.Io.Writer,
    method: http.Method,
    url: http.Url,
    headers: []const http.Header,
    user_agent: []const u8,
    plan: BodyPlan,
    strip_sensitive: bool,
    send_close: bool,
) error{WriteFailed}!void {
    return writeRequestHeadVia(w, null, null, method, "", url, headers, user_agent, plan, strip_sensitive, send_close, false);
}

/// `writeRequestHead` for a connection that may be to a forwarding proxy:
/// with `proxy` set the target is absolute (`http://host[:port]/path`,
/// RFC 9112 §3.2.2) and the proxy's credentials ride along.
fn writeRequestHeadVia(
    w: *std.Io.Writer,
    proxy: ?client_proxy.Endpoint,
    jar: ?CookieJar,
    method: http.Method,
    method_token: []const u8,
    url: http.Url,
    headers: []const http.Header,
    user_agent: []const u8,
    plan: BodyPlan,
    strip_sensitive: bool,
    send_close: bool,
    ask_gzip: bool,
) error{WriteFailed}!void {
    var custom_host: ?[]const u8 = null;
    var custom_ua = false;
    var custom_ae = false;
    var asks_upgrade = false;
    var has_upgrade = false;
    for (headers) |hd| {
        if (std.ascii.eqlIgnoreCase(hd.name, "host")) custom_host = hd.value;
        if (std.ascii.eqlIgnoreCase(hd.name, "user-agent")) custom_ua = true;
        if (std.ascii.eqlIgnoreCase(hd.name, "accept-encoding")) custom_ae = true;
        if (std.ascii.eqlIgnoreCase(hd.name, "connection") and h1.tokenListContains(hd.value, "upgrade")) asks_upgrade = true;
        if (std.ascii.eqlIgnoreCase(hd.name, "upgrade")) has_upgrade = true;
    }
    // `Connection` is managed, except for the one token a caller must be
    // able to send: an upgrade request (RFC 9110 §7.8), as Go's Transport
    // passes it on. Its `Connection: Upgrade` replaces `close`.
    const connection: ConnectionHeader = if (asks_upgrade and has_upgrade) .upgrade else if (send_close) .close else .none;

    writeHead(w, proxy, jar, method, method_token, url, headers, user_agent, plan, strip_sensitive, connection, if (strip_sensitive) null else custom_host, custom_ua, custom_ae, ask_gzip) catch
        return error.WriteFailed;
}

const ConnectionHeader = enum { none, close, upgrade };

fn writeHead(
    w: *std.Io.Writer,
    proxy: ?client_proxy.Endpoint,
    jar: ?CookieJar,
    method: http.Method,
    method_token: []const u8,
    url: http.Url,
    headers: []const http.Header,
    user_agent: []const u8,
    plan: BodyPlan,
    strip_sensitive: bool,
    connection: ConnectionHeader,
    custom_host: ?[]const u8,
    custom_ua: bool,
    custom_ae: bool,
    ask_gzip: bool,
) std.Io.Writer.Error!void {
    try w.print("{s} ", .{methodWire(method, method_token)});
    if (proxy != null) {
        try w.writeAll("http://");
        try url.writeHostHeaderValue(w);
    }
    const whole_server = std.mem.eql(u8, url.path, "*"); // `RequestOptions.whole_server`
    // To a proxy it is the URL without a path (RFC 9112 §3.2.4).
    if (!whole_server or proxy == null) try w.writeAll(url.path);
    if (url.query.len != 0) try w.print("?{s}", .{url.query});
    try w.writeAll(" HTTP/1.1\r\nHost: ");
    if (custom_host) |hv| {
        try w.writeAll(hv);
    } else {
        try url.writeHostHeaderValue(w);
    }
    try w.writeAll("\r\n");
    const own_proxy_auth = if (proxy) |ep| ep.userinfo != null else false;
    var cookie_written = false;
    if (proxy) |ep| try writeProxyAuthorization(w, ep);

    for (headers) |hd| {
        if (std.ascii.eqlIgnoreCase(hd.name, "host") or
            std.ascii.eqlIgnoreCase(hd.name, "connection") or
            std.ascii.eqlIgnoreCase(hd.name, "content-length") or
            std.ascii.eqlIgnoreCase(hd.name, "transfer-encoding")) continue;
        if (strip_sensitive and (std.ascii.eqlIgnoreCase(hd.name, "authorization") or
            std.ascii.eqlIgnoreCase(hd.name, "cookie") or
            std.ascii.eqlIgnoreCase(hd.name, "proxy-authorization"))) continue;
        // The configured proxy's own credentials win over a caller's.
        if (own_proxy_auth and std.ascii.eqlIgnoreCase(hd.name, "proxy-authorization")) continue;
        if (!cookie_written and std.ascii.eqlIgnoreCase(hd.name, "cookie")) {
            // One `Cookie` field (RFC 6265 §5.4): the jar's after the caller's.
            try w.print("{s}: {s}", .{ hd.name, hd.value });
            if (jar) |j| _ = try j.write_cookies(j.ctx, url, w, "; ");
            try w.writeAll("\r\n");
            cookie_written = true;
            continue;
        }
        try w.print("{s}: {s}\r\n", .{ hd.name, hd.value });
    }
    if (!cookie_written) if (jar) |j| {
        if (try j.write_cookies(j.ctx, url, w, "Cookie: ")) try w.writeAll("\r\n");
    };

    if (!custom_ua) try w.print("User-Agent: {s}\r\n", .{user_agent});
    // `identity` also when decoding is on but `requestsGzip` said no (HEAD,
    // a `Range`), where Go sends no field at all: same meaning, explicit.
    if (!custom_ae) try w.writeAll(if (ask_gzip) "Accept-Encoding: gzip\r\n" else "Accept-Encoding: identity\r\n");
    switch (connection) {
        .none => {},
        .close => try w.writeAll("Connection: close\r\n"),
        .upgrade => try w.writeAll("Connection: Upgrade\r\n"),
    }
    switch (plan) {
        .none => {},
        .content_length => |n| try w.print("Content-Length: {d}\r\n", .{n}),
        .chunked => try w.writeAll("Transfer-Encoding: chunked\r\n"),
    }
    try w.writeAll("\r\n");
}

/// Most interim (1xx, not 101) response heads accepted before the final one.
const max_interim_heads = h2_client.max_interim_heads;

/// Read + parse the response head, skipping interim 1xx responses
/// (100-continue etc.; 101 is returned as-is). More than `max_interim_heads`
/// interim heads in a row is `error.MalformedResponse`.
fn readResponseHead(conn: *Conn) Error!h1.ResponseHead {
    var interim: usize = 0;
    while (true) {
        const block = h1.readHead(conn.plainReader(), conn.head_buf) catch |err| switch (err) {
            error.ReadFailed => return conn.readFailure(),
            error.ConnectionClosed => return error.ConnectionClosed,
            error.HeadTooLarge => return error.HeadTooLarge,
            error.MalformedHead => return error.MalformedResponse,
        };
        // `block` is the front of `conn.head_buf`, which is ours to rewrite.
        h1.unfoldObsFold(conn.head_buf[0..block.len]);
        conn.head_len = block.len;
        const head = h1.ResponseHead.parse(block) catch |err| switch (err) {
            error.MalformedHead => return error.MalformedResponse,
            error.UnsupportedVersion => return error.UnsupportedHttpVersion,
        };
        // A transfer coding other than the sole `chunked` would hand the
        // caller a body still coded; and an HTTP/1.0 message with
        // Transfer-Encoding has faulty framing (RFC 9112 §6.1), which a user
        // agent must discard (§6.3).
        if (head.has_transfer_encoding and (!head.chunked or head.http1_0))
            return error.MalformedResponse;
        if (head.status >= 100 and head.status < 200 and head.status != 101) {
            interim += 1;
            if (interim > max_interim_heads) return error.MalformedResponse;
            if (conn.interim) |hook| hook.received(hook.ctx, &head);
            continue;
        }
        return head;
    }
}

/// Select the body framing per RFC 7230 §3.3.3 (client side), and latch
/// whether this exchange leaves the connection eligible for the pool
/// (`conn.keep_alive_eligible`) — still gated on `isBodyDrained` once the
/// caller has actually read the body (or not) before it decides.
fn setupBody(conn: *Conn, method: http.Method, head: h1.ResponseHead) void {
    if (method == .head or head.status == 204 or head.status == 304) {
        conn.body = .{ .none = .fixed("") };
    } else if (head.chunked) {
        // Trailers land behind the head in `head_buf` (Go fills
        // `Response.Trailer` on HTTP/1.1 too).
        conn.body = .{ .chunked = h1.ChunkedReader.initCapturingTrailers(conn.plainReader(), conn.body_buf, conn.head_buf[conn.head_len..]) };
    } else if (head.content_length) |n| {
        conn.body = .{ .limited = h1.ContentLengthReader.init(conn.plainReader(), n, conn.body_buf) };
    } else {
        conn.body = .until_close; // read to connection close
    }
    conn.keep_alive_eligible = keepAliveEligible(head) and conn.body != .until_close;
}

/// Header-level poolability (RFC 7230 §6.3 client side): never on an
/// explicit `Connection: close`, never on a `101` (the connection's
/// semantics changed entirely — e.g. WebSocket upgrade — so h1 request/
/// response framing no longer applies), never on an HTTP/1.0 response
/// unless it opted into `keep-alive` (1.0 defaults to closing). Body-length
/// framing (`until_close` can never be pooled — see the caller) is handled
/// separately since it depends on the body union, not just the head.
fn keepAliveEligible(head: h1.ResponseHead) bool {
    if (head.status == 101) return false;
    if (head.connection_close) return false;
    if (head.http1_0 and !head.connection_keep_alive) return false;
    return true;
}

/// Whether `conn`'s response body was read to completion with no framing
/// error — the other half (with `Conn.keep_alive_eligible`) of "may this
/// connection go back to the pool". A caller that `deinit`s a `Response`
/// without reading the whole body (or that hit a body read error) leaves
/// the connection in an indeterminate wire state, so it is closed instead,
/// never pooled — silently draining the rest for them here would be
/// surprise I/O in a `deinit` call, so this module does not attempt it.
fn isBodyDrained(conn: *const Conn) bool {
    return switch (conn.body) {
        .none => true,
        .limited => |r| r.remaining == 0 and !r.truncated,
        .chunked => |r| r.state == .done and r.fail_reason == null,
        .h2 => conn.client.options.http2.?.vt.drained(conn),
        .until_close, .unset, .streamed => false,
    };
}

/// Whether the server already sent more than the response it owed. Nobody
/// asked for those bytes, and pooled they would be read as the answer to the
/// NEXT request on the connection (a desynchronised or hostile server hands one
/// caller's response to another), so the connection is closed, as Go
/// ("Unsolicited response received on idle HTTP channel") and hyper do.
///
/// Only what has been read from the socket is seen, without waiting for more;
/// `stillIdle` looks at what arrived later.
fn hasUnsolicited(conn: *Conn) bool {
    if (conn.plainReader().bufferedLen() != 0) return true;
    const t = if (conn.tls_client) |*t| t else return false;
    // The TLS client decrypts one record per read, so a second response waits
    // as ciphertext. So may a session ticket: decrypting tells them apart, and
    // a record that is here whole takes no read from the socket.
    while (conn.sr.interface.bufferedLen() != 0) {
        const raw = conn.sr.interface.buffered();
        const record_header_len = 5; // type, version, length
        if (raw.len < record_header_len) return true;
        if (raw.len - record_header_len < std.mem.readInt(u16, raw[3..5], .big)) return true;
        // An alert or a record that does not open: nothing to keep either.
        t.reader.fillMore() catch return true;
        if (t.eof() or t.reader.bufferedLen() != 0) return true;
    }
    return false;
}

/// Whether the pooled h1 connection `conn` can carry another request: nothing
/// but TLS housekeeping (a session ticket, a KeyUpdate) came since the last
/// exchange. A response nobody asked for would be read as the answer to the
/// next request (see `hasUnsolicited`), and a closed connection would fail it.
/// Go's and hyper's connections read all the time they are idle; here the
/// socket is read once, without waiting, when the connection leaves the pool.
/// What arrives between this look and the request still meets the request, as
/// it can with them. An `Io` that cannot bound a read answers true: a
/// closed connection is then found by the request, and `judgeRetry` decides.
fn stillIdle(conn: *Conn) std.Io.Cancelable!bool {
    // `hasUnsolicited` lets no connection with unread bytes into the pool.
    if (conn.sr.interface.bufferedLen() != 0) return false;
    return switch (try lookAtSocket(conn)) {
        .unknown, .nothing => true,
        .ended => false,
        .octets => !hasUnsolicited(conn),
    };
}

/// What one read of the socket without waiting found, for a pooled connection
/// whose socket reader holds nothing (the caller's to see to). `octets`: they
/// are in that reader's buffer now. `unknown`: this `Io` cannot bound a read.
fn lookAtSocket(conn: *Conn) std.Io.Cancelable!enum { unknown, nothing, ended, octets } {
    const io = conn.sr.io;
    const r = &conn.sr.interface;
    r.seek = 0;
    r.end = 0;
    var dest: [1][]u8 = .{r.buffer};
    var storage: [1]std.Io.Operation.Storage = undefined;
    var batch: std.Io.Batch = .init(&storage);
    defer batch.cancel(io);
    batch.addAt(0, .{ .net_read = .{
        .socket_handle = conn.sr.stream.socket.handle,
        .data = &dest,
        .control = &.{},
    } });
    var canceled = false;
    batch.awaitConcurrent(io, .{ .duration = .{ .raw = .zero, .clock = .awake } }) catch |err| switch (err) {
        error.ConcurrencyUnavailable => return .unknown,
        // The read may have completed all the same: `next` finds it then.
        error.Canceled => {
            canceled = true;
            batch.cancel(io);
        },
        error.Timeout => batch.cancel(io),
    };
    const done = batch.next() orelse return if (canceled) error.Canceled else .nothing;
    // What a completed read took has left the socket: dropped, a shared
    // HTTP/2 connection would be corrupt (`timedReadVec`). It is kept, and
    // the cancelation is there again at the next place that can be canceled.
    if (canceled) io.recancel();
    const got = done.result.net_read catch return .ended;
    if (got.data_len == 0) return .ended;
    r.end = got.data_len;
    return .octets;
}

// ── tests (offline) ─────────────────────────────────────────────────────────

const testing = std.testing;

test "wipe_buffers: wipeReader and wipeWriter zero the used parts and keep what is still to be read or sent" {
    var rb = "usedUNREADtail".*;
    var r: std.Io.Reader = .fixed(&rb);
    r.seek = 4;
    r.end = 10;
    Conn.wipeReader(&r);
    try testing.expectEqualStrings("\x00\x00\x00\x00UNREAD\x00\x00\x00\x00", &rb);
    try testing.expectEqualStrings("UNREAD", r.buffered());
    var wb = "UNSENTold".*;
    var w: std.Io.Writer = .fixed(&wb);
    w.end = 6;
    Conn.wipeWriter(&w);
    try testing.expectEqualStrings("UNSENT\x00\x00\x00", &wb);
}

test "writeRequestHead: defaults" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const url = try http.Url.parse("http://example.com/x/y?q=1");
    try writeRequestHead(&w, .get, url, &.{}, "test-agent/1.0", .none, false, true);
    try testing.expectEqualStrings(
        "GET /x/y?q=1 HTTP/1.1\r\n" ++
            "Host: example.com\r\n" ++
            "User-Agent: test-agent/1.0\r\n" ++
            "Accept-Encoding: identity\r\n" ++
            "Connection: close\r\n" ++
            "\r\n",
        w.buffered(),
    );
}

test "writeRequestHead: body plans, custom + managed headers" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const url = try http.Url.parse("https://[2001:db8::1]:8443/upload");
    try writeRequestHead(&w, .post, url, &.{
        .{ .name = "User-Agent", .value = "custom/2" },
        .{ .name = "X-Extra", .value = "1" },
        .{ .name = "Connection", .value = "keep-alive" }, // managed → ignored
        .{ .name = "Content-Length", .value = "999" }, // managed → ignored
    }, "default-agent", .{ .content_length = 11 }, false, true);
    try testing.expectEqualStrings(
        "POST /upload HTTP/1.1\r\n" ++
            "Host: [2001:db8::1]:8443\r\n" ++
            "User-Agent: custom/2\r\n" ++
            "X-Extra: 1\r\n" ++
            "Accept-Encoding: identity\r\n" ++
            "Connection: close\r\n" ++
            "Content-Length: 11\r\n" ++
            "\r\n",
        w.buffered(),
    );

    w = .fixed(&buf);
    try writeRequestHead(&w, .put, url, &.{}, "a", .chunked, false, true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Transfer-Encoding: chunked\r\n") != null);
    try testing.expect(std.mem.find(u8, w.buffered(), "Content-Length") == null);
}

test "writeRequestHead: Authorization stripped on cross-host redirect" {
    var buf: [512]u8 = undefined;
    const url = try http.Url.parse("http://other.example/");
    const hdrs = [_]http.Header{.{ .name = "Authorization", .value = "Bearer secret" }};

    var w: std.Io.Writer = .fixed(&buf);
    try writeRequestHead(&w, .get, url, &hdrs, "a", .none, false, true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Authorization: Bearer secret") != null);

    w = .fixed(&buf);
    try writeRequestHead(&w, .get, url, &hdrs, "a", .none, true, true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Authorization") == null);
}

test "crossOrigin: scheme, host and port must ALL match (CVE-2018-18074 class)" {
    const base = try http.Url.parse("https://example.com/a");

    // Same origin, different path/query — not cross-origin.
    try testing.expect(!crossOrigin(base, try http.Url.parse("https://example.com/b?x=1")));
    // Host comparison is case-insensitive (DNS names).
    try testing.expect(!crossOrigin(base, try http.Url.parse("https://EXAMPLE.com/a")));
    // Explicit default port == implicit default port (both normalized by Url.parse).
    try testing.expect(!crossOrigin(base, try http.Url.parse("https://example.com:443/a")));

    // Same host, scheme downgrade https→http — cross-origin (must strip).
    try testing.expect(crossOrigin(base, try http.Url.parse("http://example.com/a")));
    // Same host+scheme, different (non-default) port — cross-origin.
    try testing.expect(crossOrigin(base, try http.Url.parse("https://example.com:8443/a")));
    // Different host entirely — cross-origin.
    try testing.expect(crossOrigin(base, try http.Url.parse("https://other.example/a")));
}

test "writeRequestHead: Authorization and Cookie both stripped on cross-origin redirect, both kept on same-origin" {
    var buf: [512]u8 = undefined;
    const url = try http.Url.parse("http://other.example/");
    const hdrs = [_]http.Header{
        .{ .name = "Authorization", .value = "Bearer secret" },
        .{ .name = "Cookie", .value = "session=abc123" },
    };

    // Same-origin hop: both credential headers are forwarded.
    var w: std.Io.Writer = .fixed(&buf);
    try writeRequestHead(&w, .get, url, &hdrs, "a", .none, false, true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Authorization: Bearer secret") != null);
    try testing.expect(std.mem.find(u8, w.buffered(), "Cookie: session=abc123") != null);

    // Cross-origin hop: both are dropped (session-cookie / API-key leak
    // otherwise — Cookie is just as sensitive as Authorization here).
    w = .fixed(&buf);
    try writeRequestHead(&w, .get, url, &hdrs, "a", .none, true, true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Authorization") == null);
    try testing.expect(std.mem.find(u8, w.buffered(), "Cookie") == null);
}

test "writeRequestHead: a caller's Host and Proxy-Authorization do not survive a cross-origin hop either (A1 G3/G4)" {
    // Measured before the fix over two loopback hops: `Host: vhost.internal`
    // and `Proxy-Authorization: Basic SECRET` both arrived at the second
    // origin, while Authorization/Cookie were correctly gone — the strip
    // list had two names and `custom_host` was computed once for every hop.
    const url = try http.Url.parse("http://second.example:8081/final");
    const hdrs = [_]http.Header{
        .{ .name = "Host", .value = "vhost.internal" },
        .{ .name = "Proxy-Authorization", .value = "Basic SECRET" },
        .{ .name = "X-Keep", .value = "kept" },
    };
    var buf: [512]u8 = undefined;

    // Same-origin hop: the caller's Host is the vhost they asked for, and
    // the proxy credential is for the proxy in front of that origin.
    var w: std.Io.Writer = .fixed(&buf);
    try writeRequestHead(&w, .get, url, &hdrs, "a", .none, false, true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Host: vhost.internal\r\n") != null);
    try testing.expect(std.mem.find(u8, w.buffered(), "Proxy-Authorization: Basic SECRET\r\n") != null);

    // Cross-origin hop: the hop's own authority as Host, no proxy credential,
    // the innocent header still there.
    w = .fixed(&buf);
    try writeRequestHead(&w, .get, url, &hdrs, "a", .none, true, true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Host: second.example:8081\r\n") != null);
    try testing.expect(std.mem.find(u8, w.buffered(), "vhost.internal") == null);
    try testing.expect(std.mem.find(u8, w.buffered(), "Proxy-Authorization") == null);
    try testing.expect(std.mem.find(u8, w.buffered(), "X-Keep: kept\r\n") != null);
}

test "request(): same-host scheme downgrade and same-host port change both strip Authorization+Cookie" {
    // Exercises the same origin computation `request()` uses
    // (`crossOrigin(original_url, url)`), offline: no network needed since
    // the decision only depends on the two parsed URLs.
    const original = try http.Url.parse("https://api.example/v1");
    const hdrs = [_]http.Header{
        .{ .name = "Authorization", .value = "Bearer secret" },
        .{ .name = "Cookie", .value = "session=abc123" },
    };
    var buf: [512]u8 = undefined;

    // Same host, https → http downgrade: must strip.
    const downgraded = try http.Url.parse("http://api.example/v1");
    try testing.expect(crossOrigin(original, downgraded));
    var w: std.Io.Writer = .fixed(&buf);
    try writeRequestHead(&w, .get, downgraded, &hdrs, "a", .none, crossOrigin(original, downgraded), true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Authorization") == null);
    try testing.expect(std.mem.find(u8, w.buffered(), "Cookie") == null);

    // Same host+scheme, different port: must strip.
    const reported = try http.Url.parse("https://api.example:8443/v1");
    try testing.expect(crossOrigin(original, reported));
    w = .fixed(&buf);
    try writeRequestHead(&w, .get, reported, &hdrs, "a", .none, crossOrigin(original, reported), true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Authorization") == null);
    try testing.expect(std.mem.find(u8, w.buffered(), "Cookie") == null);

    // Truly same-origin hop (path-only change): both preserved.
    const same_origin = try http.Url.parse("https://api.example/v2");
    try testing.expect(!crossOrigin(original, same_origin));
    w = .fixed(&buf);
    try writeRequestHead(&w, .get, same_origin, &hdrs, "a", .none, crossOrigin(original, same_origin), true);
    try testing.expect(std.mem.find(u8, w.buffered(), "Authorization: Bearer secret") != null);
    try testing.expect(std.mem.find(u8, w.buffered(), "Cookie: session=abc123") != null);
}

test "request(): an https -> http redirect hop is refused unless allow_https_to_http_redirect" {
    const https_a = try http.Url.parse("https://api.example/v1");
    const https_b = try http.Url.parse("https://other.example/v2");
    const http_same = try http.Url.parse("http://api.example/v1");
    const http_other = try http.Url.parse("http://other.example/v2");
    const strict: RequestOptions = .{};
    const lax: RequestOptions = .{ .allow_https_to_http_redirect = true };
    // The default refuses a downgrade, to the same host or another one.
    try testing.expect(!strict.allow_https_to_http_redirect);
    try testing.expect(refusesSchemeDowngrade(strict, https_a, http_same));
    try testing.expect(refusesSchemeDowngrade(strict, https_a, http_other));
    // Every other hop shape is untouched: https -> https, http -> http,
    // http -> https (an upgrade).
    try testing.expect(!refusesSchemeDowngrade(strict, https_a, https_b));
    try testing.expect(!refusesSchemeDowngrade(strict, http_same, http_other));
    try testing.expect(!refusesSchemeDowngrade(strict, http_same, https_a));
    // Opted in: the downgrade is followed (credentials are still stripped,
    // see the crossOrigin test above).
    try testing.expect(!refusesSchemeDowngrade(lax, https_a, http_same));
    try testing.expect(!refusesSchemeDowngrade(lax, https_a, http_other));
}

test "redirect chain on fabricated responses" {
    // Hop 1: parse a fabricated 301 and compute the follow-up request.
    var hop1: std.Io.Reader = .fixed("HTTP/1.1 301 Moved Permanently\r\n" ++
        "Location: /v2/data\r\n" ++
        "Content-Length: 0\r\n" ++
        "\r\n");
    var head_buf: [1024]u8 = undefined;
    const head1 = try h1.ResponseHead.parse(try h1.readHead(&hop1, &head_buf));
    try testing.expectEqual(@as(u16, 301), head1.status);

    const base = try http.Url.parse("http://api.example:8080/v1/data?x=1");
    const method1 = http.redirectMethodFor(head1.status, .post).?;
    try testing.expectEqual(http.Method.get, method1); // POST → GET on 301

    var url_buf: [256]u8 = undefined;
    const next_url = try http.resolveLocation(base, head1.header("location").?, &url_buf);
    try testing.expectEqualStrings("http://api.example:8080/v2/data", next_url);

    // Hop 2: cross-host 307 — method preserved, host changes.
    var hop2: std.Io.Reader = .fixed("HTTP/1.1 307 Temporary Redirect\r\n" ++
        "Location: https://elsewhere.example/final\r\n" ++
        "\r\n");
    const head2 = try h1.ResponseHead.parse(try h1.readHead(&hop2, &head_buf));
    const method2 = http.redirectMethodFor(head2.status, .post).?;
    try testing.expectEqual(http.Method.post, method2);
    const hop2_url = try http.Url.parse(try http.resolveLocation(
        try http.Url.parse(next_url),
        head2.header("location").?,
        &url_buf,
    ));
    try testing.expectEqual(http.Url.Scheme.https, hop2_url.scheme);
    try testing.expectEqualStrings("elsewhere.example", hop2_url.host);

    // Hop 3: a 200 terminates the chain.
    var hop3: std.Io.Reader = .fixed("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    const head3 = try h1.ResponseHead.parse(try h1.readHead(&hop3, &head_buf));
    try testing.expectEqual(@as(?http.Method, null), http.redirectMethodFor(head3.status, method2));
}

fn fakeInterimResponse(buf: []u8, n: usize) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    for (0..n) |_| try w.writeAll("HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n");
    try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    return w.buffered();
}

test "readResponseHead: a bounded run of interim 1xx heads is skipped, an endless one is MalformedResponse" {
    var head_buf: [512]u8 = undefined;
    var conn: Conn = undefined;
    conn.tls_client = null;
    conn.parent = null;
    conn.head_buf = &head_buf;
    conn.sr = undefined;

    var wire: [1024]u8 = undefined;
    conn.interim = null;
    conn.sr.interface = .fixed(try fakeInterimResponse(&wire, max_interim_heads));
    const head = try readResponseHead(&conn);
    try testing.expectEqual(@as(u16, 200), head.status);

    // One more interim head than allowed: refused, not looped over.
    conn.sr.interface = .fixed(try fakeInterimResponse(&wire, max_interim_heads + 1));
    try testing.expectError(error.MalformedResponse, readResponseHead(&conn));
}

test "Options.max_redirects default is 10 (G8) — the cap-on-the-chain mechanism was verified, not this value" {
    // A1 audit G8 (2026-09-04): mutating this literal 10 -> 255 left the
    // suite green — the existing coverage (`redirects` counted outside the
    // hop loop, `TooManyRedirects` at `Client.zig:448`/`:561`) exercises the
    // MECHANISM with its own small `redirects`/cap values, never this
    // shipped default.
    try testing.expectEqual(@as(u8, 10), (Options{}).max_redirects);
}

test "setupBody framing decisions on fabricated heads" {
    // Fabricate a Conn without a socket — only the fields setupBody and the
    // body readers touch.
    var src: std.Io.Reader = .fixed("5\r\nhello\r\n0\r\n\r\n");
    var body_buf: [64]u8 = undefined;
    var conn: Conn = undefined;
    conn.tls_client = null;
    conn.parent = null;
    conn.body_buf = &body_buf;
    // plainReader() would hand out conn.sr; give it a fixed reader instead.
    conn.sr = undefined;

    const chunked_head = try h1.ResponseHead.parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n");
    // Control: setupBody must SELECT chunked framing for this head. Without
    // this call the chunked branch of setupBody is never exercised here — the
    // body below was hand-built, so the decision under test was skipped.
    // The reader it installs points at conn.sr (not streamable in this
    // socket-free fixture), so only the selection is asserted.
    setupBody(&conn, .get, chunked_head);
    try testing.expect(conn.body == .chunked);
    // Re-point at a fixed reader to exercise the decode itself.
    conn.body = .{ .chunked = h1.ChunkedReader.init(&src, conn.body_buf) };
    var out: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    _ = try conn.body.chunked.reader.streamRemaining(&w);
    try testing.expectEqualStrings("hello", w.buffered());

    // HEAD → empty body regardless of headers.
    const cl_head = try h1.ResponseHead.parse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n");
    setupBody(&conn, .head, cl_head);
    try testing.expect(conn.body == .none);
    setupBody(&conn, .get, try h1.ResponseHead.parse("HTTP/1.1 204 No Content\r\n"));
    try testing.expect(conn.body == .none);
    // Content-Length → limited.
    setupBody(&conn, .get, cl_head);
    try testing.expect(conn.body == .limited);
    // Neither → read-until-close.
    setupBody(&conn, .get, try h1.ResponseHead.parse("HTTP/1.1 200 OK\r\n"));
    try testing.expect(conn.body == .until_close);
}

test "connectH2c: buffer pool size mismatch is a checked error, not UB" {
    // The fail-open regression this guards: `std.debug.assert(bp.slab_size
    // == slab_len)` used to be the only thing standing between this
    // caller-config mistake and the very next lines, which slice the
    // acquired slab by fixed offset (`slab[0..read_buffer_size]`,
    // `slab[read_buffer_size..]`) with no length check of their own —
    // compiled to nothing in ReleaseFast/ReleaseSmall. This test is
    // meaningful in every optimize mode: the check now runs before any
    // allocation or I/O, so no live server is needed to exercise it.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var bp = try BufferPool.init(gpa, 128, 0); // deliberately not read+write_buffer_size
    defer bp.deinit();
    var client = Client.init(io, gpa, .{
        .buffer_pool = &bp,
        .read_buffer_size = 4096,
        .write_buffer_size = 4096,
    });
    defer client.deinit();

    try testing.expectError(
        error.BufferPoolSizeMismatch,
        client.connectH2c("127.0.0.1", 1, .{}),
    );
    // The mismatch was caught before the pool (or the allocator) was ever
    // touched for this dial.
    try testing.expectEqual(@as(usize, 0), bp.checkoutCount());
}

// ── tests (h2c dogfood: our h2 client against our h2c server, loopback) ─────

const Server = @import("Server.zig");
const h2 = @import("h2.zig");

/// 200 KiB — far past the 65 535-octet initial flow-control window, so the
/// response only completes if the client keeps granting WINDOW_UPDATEs.
const huge_blocks = 200;

fn h2LoopbackHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/hello")) {
        try rw.setHeader("Content-Type", "text/plain");
        try rw.writeAll("hello h2");
    } else if (std.mem.eql(u8, req.path, "/echo")) {
        var buf: [4096]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        _ = try req.reader().streamRemaining(&w);
        try rw.writeAll(w.buffered());
    } else if (std.mem.eql(u8, req.path, "/ua")) {
        // Echoes what actually arrived on the wire, so the assertion is about
        // the request the peer received and not about the option we set.
        try rw.writeAll(req.header("user-agent") orelse "(none)");
    } else if (std.mem.eql(u8, req.path, "/huge")) {
        var block: [1024]u8 = undefined;
        for (0..huge_blocks) |i| {
            @memset(&block, 'A' + @as(u8, @intCast(i % 26)));
            try rw.writeAll(&block);
        }
    } else {
        rw.setStatus(404);
        try rw.writeAll("nope");
    }
}

fn h2ServeWrap(s: *Server) void {
    s.serve() catch {};
}

fn h2LoopbackServer(io: std.Io) !*Server {
    const server = try testing.allocator.create(Server);
    errdefer testing.allocator.destroy(server);
    server.* = Server.init(io, testing.allocator, .{
        .handler = h2LoopbackHandler,
        .enable_h2c = true,
    });
    server.bind() catch |err| {
        server.deinit();
        testing.allocator.destroy(server);
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    return server;
}

test "h2c dogfood: GET, POST and multiplexed requests on one connection (loopback)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try h2LoopbackServer(io);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, h2ServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    const hs = client.connectH2c("127.0.0.1", port, .{}) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer hs.close();

    { // GET: status + headers + body.
        const sid = try hs.request(.get, "/hello", .{});
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("text/plain", res.header("content-type").?);
        try testing.expectEqualStrings("hello h2", res.body);
    }
    { // POST: the body crosses and comes back through the shared handler.
        const sid = try hs.request(.post, "/echo", .{ .body = "h2 upload body" });
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("h2 upload body", res.body);
    }
    { // Multiplexing: two requests in flight on the same connection before
        // either response is read; collected in reverse order, each response
        // must match its own request.
        const sid_a = try hs.request(.post, "/echo", .{ .body = "first stream" });
        const sid_b = try hs.request(.post, "/echo", .{ .body = "second stream" });
        var res_b = try hs.awaitResponse(sid_b);
        defer res_b.deinit(gpa);
        var res_a = try hs.awaitResponse(sid_a);
        defer res_a.deinit(gpa);
        try testing.expectEqualStrings("second stream", res_b.body);
        try testing.expectEqualStrings("first stream", res_a.body);
    }
    { // 404 still carries a full response (not an error).
        const sid = try hs.request(.get, "/missing", .{});
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expectEqual(@as(u16, 404), res.status);
    }
}

test "h2c dogfood: a client-wide `user_agent` reaches HTTP/2, and a per-request one still wins (loopback)" {
    // The regression this pins: `Options.user_agent` was written by the h1
    // head writer and by nothing else, so the SAME client sent it over h1 and
    // dropped it silently over h2c — `/hello` reported `user-agent: null` for
    // us and `curl/8.x` for curl on the same route. Asserted against what the
    // server received, over a real socket, on both protocols in one test so
    // the two cannot drift apart again.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try h2LoopbackServer(io);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, h2ServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{ .user_agent = "ua-dogfood/9.9" });
    defer client.deinit();
    const hs = client.connectH2c("127.0.0.1", port, .{}) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer hs.close();

    { // The client-wide option, with no per-request header at all.
        const sid = try hs.request(.get, "/ua", .{});
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expectEqualStrings("ua-dogfood/9.9", res.body);
    }
    { // A per-request header wins — and its NAME is matched case-insensitively,
        // even though §8.2.1 puts it on the wire lowercased, because a caller
        // writing `User-Agent` means the same thing.
        const headers = [_]http.Header{.{ .name = "User-Agent", .value = "per-request/1.0" }};
        const sid = try hs.request(.get, "/ua", .{ .headers = &headers });
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expectEqualStrings("per-request/1.0", res.body);
    }
    { // The same client over HTTP/1.1: identical answer, which is the point.
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/ua", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 4096);
        defer gpa.free(body);
        try testing.expectEqualStrings("ua-dogfood/9.9", body);
    }
}

test "h2c dogfood: large response streams past the initial window (flow control, loopback)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try h2LoopbackServer(io);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, h2ServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    const hs = client.connectH2c("127.0.0.1", port, .{}) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer hs.close();

    const sid = try hs.request(.get, "/huge", .{});
    var res = try hs.awaitResponse(sid);
    defer res.deinit(gpa);
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqual(@as(usize, huge_blocks * 1024), res.body.len);
    for (0..huge_blocks) |i| {
        const expected: u8 = 'A' + @as(u8, @intCast(i % 26));
        try testing.expectEqual(expected, res.body[i * 1024]);
        try testing.expectEqual(expected, res.body[i * 1024 + 1023]);
    }
    // §6.9 reconciliation: every received octet was granted back, so the
    // connection receive window is back at its initial value — proof the
    // WINDOW_UPDATE path actually ran (the server could not have finished
    // a 200 KiB body inside a 64 KiB window otherwise).
    try testing.expectEqual(
        @as(i64, (h2_client.Options{}).connection_window),
        hs.session.conn.conn_recv_window,
    );
}

test "h2c dogfood: the same body read INCREMENTALLY over a real socket (loopback)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try h2LoopbackServer(io);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, h2ServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    const hs = client.connectH2c("127.0.0.1", port, .{}) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer hs.close();

    // The condition the socket-free tests structurally cannot reach: a real
    // transport where one pump sees a partial frame, and a 200 KiB body that
    // only fits through a 64 KiB window if the consumption-driven
    // WINDOW_UPDATEs really leave the socket while the reader is mid-body.
    // A 4 KiB sink means the server is genuinely throttled by our reading.
    const sid = try hs.request(.get, "/huge", .{});
    const head = try hs.session.awaitHead(sid);
    try testing.expectEqual(@as(u16, 200), head.status);

    var buf: [4096]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = try hs.session.readBody(sid, &buf);
        if (n == 0) break;
        // Verify against the generator as we go, rather than buffering the
        // body — the point of reading it this way.
        for (buf[0..n], total..) |b, off| {
            try testing.expectEqual(@as(u8, 'A' + @as(u8, @intCast((off / 1024) % 26))), b);
        }
        total += n;
    }
    try testing.expectEqual(@as(usize, huge_blocks * 1024), total);
    try testing.expect(hs.session.ended(sid));
    try testing.expect(hs.session.trailers(sid) == null);
    // Every consumed octet was granted back (§6.9 reconciliation).
    try testing.expectEqual(
        @as(i64, (h2_client.Options{}).connection_window),
        hs.session.conn.conn_recv_window,
    );
    hs.session.release(sid);
}

// ── tests (BYO-TLS seam dogfood: in-memory duplex pipe, no TLS, no sockets) ──

const h2s = @import("h2_server.zig");

/// One direction of the in-memory duplex "TLS stream" stand-in: a blocking
/// byte queue with a `Reader` and a `Writer` endpoint — exactly the
/// plaintext reader/writer shape a TLS library hands out after its
/// handshake. One reader task + one writer task; `shutdown` is the
/// writer-side close (readers drain what is buffered, then EOF). Not
/// movable after the endpoints have been handed out.
const TestPipe = struct {
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    data: std.array_list.Managed(u8),
    closed: bool = false,
    reader: std.Io.Reader,
    writer: std.Io.Writer,

    fn init(io: std.Io, rbuf: []u8, wbuf: []u8) TestPipe {
        return .{
            .io = io,
            .data = .init(testing.allocator),
            .reader = .{
                .vtable = &.{ .stream = streamFn },
                .buffer = rbuf,
                .seek = 0,
                .end = 0,
            },
            .writer = .{
                .vtable = &.{ .drain = drainFn },
                .buffer = wbuf,
            },
        };
    }

    fn deinit(p: *TestPipe) void {
        p.data.deinit();
    }

    /// Writer side done: pending and future reads see EOF once drained.
    fn shutdown(p: *TestPipe) void {
        p.mutex.lockUncancelable(p.io);
        p.closed = true;
        p.cond.broadcast(p.io);
        p.mutex.unlock(p.io);
    }

    fn streamFn(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const p: *TestPipe = @alignCast(@fieldParentPtr("reader", r));
        p.mutex.lockUncancelable(p.io);
        defer p.mutex.unlock(p.io);
        while (p.data.items.len == 0) {
            if (p.closed) return error.EndOfStream;
            p.cond.waitUncancelable(p.io, &p.mutex);
        }
        const n = limit.minInt(p.data.items.len);
        const sent = w.write(p.data.items[0..n]) catch return error.WriteFailed;
        const remaining = p.data.items.len - sent;
        std.mem.copyForwards(u8, p.data.items[0..remaining], p.data.items[sent..]);
        p.data.shrinkRetainingCapacity(remaining);
        return sent;
    }

    fn drainFn(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const p: *TestPipe = @alignCast(@fieldParentPtr("writer", w));
        p.mutex.lockUncancelable(p.io);
        defer p.mutex.unlock(p.io);
        p.data.appendSlice(w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            p.data.appendSlice(d) catch return error.WriteFailed;
            consumed += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| p.data.appendSlice(last) catch return error.WriteFailed;
        consumed += last.len * splat;
        p.cond.signal(p.io);
        return consumed;
    }
};

/// The server side of the seam: HTTP/2 on one already-established stream,
/// exactly what a TLS accept loop calls when ALPN selected "h2".
fn tlsStandInServe(c2s: *TestPipe, s2c: *TestPipe) void {
    h2s.serveStream(testing.allocator, &c2s.reader, &s2c.writer, null, .{
        .handler = h2LoopbackHandler,
        .server_name = "h2tls",
    });
    s2c.shutdown(); // transport close after the h2 connection ended
}

test "BYO-TLS dogfood: connectH2Over ↔ serveStream over an in-memory duplex pipe" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // The "TLS connection": one blocking in-memory byte queue per direction.
    // No TLS and no sockets anywhere — the seam only ever sees the plaintext
    // reader/writer pair, which is all a real TLS stream would present.
    var c2s_rbuf: [4096]u8 = undefined;
    var c2s_wbuf: [4096]u8 = undefined;
    var s2c_rbuf: [4096]u8 = undefined;
    var s2c_wbuf: [4096]u8 = undefined;
    var c2s: TestPipe = .init(io, &c2s_rbuf, &c2s_wbuf); // client → server
    defer c2s.deinit();
    var s2c: TestPipe = .init(io, &s2c_rbuf, &s2c_wbuf); // server → client
    defer s2c.deinit();

    // The caller's TLS layer negotiated ALPN (RFC 7301); dispatch on it.
    const negotiated = "h2"; // ← what the handshake would hand back
    try testing.expectEqual(http.AlpnProtocol.h2, http.protocolFromAlpn(negotiated));

    const thread = try std.Thread.spawn(.{}, tlsStandInServe, .{ &c2s, &s2c });
    defer thread.join();
    defer c2s.shutdown(); // client-side transport close (unblocks the server)

    const hs = try connectH2Over(gpa, &s2c.reader, &c2s.writer, "tls.test", .{});
    defer hs.close();

    { // GET round-trip.
        const sid = try hs.request(.get, "/hello", .{ .scheme = "https" });
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("text/plain", res.header("content-type").?);
        try testing.expectEqualStrings("hello h2", res.body);
        try testing.expectEqualStrings("h2tls", res.header("server").?);
    }
    { // POST round-trip: the request body crosses the pipe and comes back.
        const sid = try hs.request(.post, "/echo", .{
            .scheme = "https",
            .body = "over the TLS stand-in",
        });
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("over the TLS stand-in", res.body);
    }
    { // Two concurrent streams in flight before either response is read;
        // collected in reverse order — demux by stream id must hold.
        const sid_a = try hs.request(.post, "/echo", .{ .scheme = "https", .body = "stream A" });
        const sid_b = try hs.request(.post, "/echo", .{ .scheme = "https", .body = "stream B" });
        var res_b = try hs.awaitResponse(sid_b);
        defer res_b.deinit(gpa);
        var res_a = try hs.awaitResponse(sid_a);
        defer res_a.deinit(gpa);
        try testing.expectEqualStrings("stream B", res_b.body);
        try testing.expectEqualStrings("stream A", res_a.body);
    }
}

// ── tests (live network — skipped when unavailable) ─────────────────────────

/// A `std.Io` that behaves exactly like `inner` except that `randomSecure`
/// reports no entropy.
///
/// **The shape is the point.** The obvious double — copy the vtable and rebind
/// `userdata` to a probe struct — is unsound: `std.Io.VTable` has 109 slots at
/// Zig 0.16, and every slot left unoverridden then holds the inner
/// implementation's function pointer bound to a FOREIGN `userdata`. Nothing
/// crashes, so it survives review (see the `CountingIo` doc in `entropy`,
/// which records that hazard being hit for real). The rule it states — every
/// reachable `std.Io` function needs its own override — is unaffordable here:
/// a `Client` dial reaches most of the net, clock and async surface.
///
/// So this double inverts it. It keeps the **inner** `userdata` and replaces
/// exactly one function pointer with `std.Io.failingRandomSecure`, std's own
/// stateless implementation, whose body is `_ = userdata; return
/// error.EntropyUnavailable;`. Every other slot keeps the inner function AND
/// the inner `userdata` that function expects, so the binding is correct
/// everywhere rather than merely quiet — and the one overridden slot cannot
/// misread the pointer it is handed because it never looks at it.
/// Accepts one connection and closes it without saying anything.
const HangUpPeer = struct {
    io: std.Io,
    listener: *net.Server,

    fn run(p: *HangUpPeer) void {
        const s = p.listener.accept(p.io) catch return;
        s.close(p.io);
    }
};

const NoEntropyIo = struct {
    vtable: std.Io.VTable,
    userdata: ?*anyopaque,

    fn init(inner: std.Io) NoEntropyIo {
        var vt = inner.vtable.*;
        vt.randomSecure = std.Io.failingRandomSecure;
        return .{ .vtable = vt, .userdata = inner.userdata };
    }

    fn io(self: *const NoEntropyIo) std.Io {
        return .{ .userdata = self.userdata, .vtable = &self.vtable };
    }
};

test "dialConn: TLS key material fails CLOSED when randomSecure has no entropy" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const real_io = threaded.io();

    // A peer that accepts one connection and immediately closes it. `dialConn`
    // draws the entropy AFTER the socket is up (`:1070` connect, `:1099` draw)
    // and BEFORE a single TLS byte is written, so the passing run never needs
    // the peer to say anything — but the MUTATION does, and this is where the
    // shape was decided by measurement rather than by design:
    //
    // The first spelling used a listener that never accepted at all. With
    // `try io.randomSecure` replaced by the `io.random` this code rejects, the
    // dial walked on into the TLS handshake and blocked there **past ten
    // minutes** — and it did so with `.connect_timeout_ms` and
    // `.total_timeout_ms` both set, so those options did not bound the
    // handshake read. A mutation that hangs is not a red. Closing the
    // connection from the peer ends the handshake instead: the mutation then
    // reports `expected error.EntropyUnavailable, found error.TlsFailed`, in
    // Debug, ReleaseSafe and ReleaseFast alike.
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(real_io, .{}) catch |err| {
        return testkit.loopbackSkip("no-entropy listen failed ({t})", .{err});
    };
    defer listener.deinit(real_io);
    const port = listener.socket.address.getPort();

    // Exactly one connection is made whichever way this goes — `dialConn`
    // connects before it draws — so the peer thread always terminates.
    var peer: HangUpPeer = .{ .io = real_io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, HangUpPeer.run, .{&peer});
    defer peer_thread.join();

    var no_entropy: NoEntropyIo = .init(real_io);
    // Check what the double actually does before trusting a test built on it.
    // A double that silently kept working would make everything below pass for
    // the wrong reason, and the failure mode of the unsound shape above is
    // precisely "passes quietly".
    var probe: [4]u8 = undefined;
    try testing.expectError(error.EntropyUnavailable, no_entropy.io().randomSecure(&probe));
    // The slots that were NOT overridden still work through it — and that is
    // proven by the final assertion rather than asserted here: reaching the
    // entropy draw at all means the socket, the DNS path and the clock all ran
    // through this `Io` first. A broken one answers `ConnectFailed`, which is
    // what distinguishes this double from `std.Io.failing` (whose network is
    // down, so the dial never reaches the draw).

    // `insecure_no_verify` keeps the CA bundle out of it: the claim under test
    // is the entropy draw, not certificate verification. The timeouts are a
    // belt-and-braces bound only — measured NOT to bound the handshake read
    // (see the peer comment above); the peer's hang-up is what does.
    var client = Client.init(no_entropy.io(), gpa, .{
        .tls = .{ .verify = .insecure_no_verify },
        .connect_timeout_ms = 2000,
        .total_timeout_ms = 3000,
    });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{port});

    // Fail-closed: the documented contract of `Error.EntropyUnavailable`. The
    // alternative the code rejects is `io.random`, which "is seeded by
    // `randomSecure`, or a less secure mechanism upon failure" — it returns
    // void, so a client that used it would hand the ClientHello random and key
    // share a degraded seed with nothing to check.
    try testing.expectError(error.EntropyUnavailable, client.request(.get, url, .{}));
}

// ── tests (cancellation) ─────────────────────────────────────────────────────
//
// `Response.readAllAlloc` used to fold every body-read failure into
// `error.ReadFailed` via a bare `else` arm — a call after `Conn.readFailure`
// had already recovered `error.Canceled` from `conn.sr.err`/`.sw.err`, and
// erasing it a second time here made an `std.Io` cancelation indistinguishable
// from a dead peer. This peer answers the response head immediately
// (`Content-Length: 5`) and then sends none of the declared body, so the
// caller's body read really is parked in the kernel when the cancel arrives.

const HeadThenSilentPeer = struct {
    io: std.Io,
    listener: *net.Server,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),

    fn run(p: *HeadThenSilentPeer) void {
        const s = p.listener.accept(p.io) catch return;
        p.accepted.store(1, .release);
        defer s.close(p.io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        var head_buf: [1024]u8 = undefined;
        _ = h1.readHead(&sr.interface, &head_buf) catch {};
        sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n") catch {};
        sw.interface.flush() catch {};
        // Hold the connection open with no body bytes ever sent, until the
        // test is done with it — closing early would hand the client a clean
        // `EndOfStream` instead of leaving the read genuinely parked.
        while (p.stop.load(.acquire) == 0)
            p.io.sleep(.fromMilliseconds(5), .awake) catch return;
    }

    fn release(p: *HeadThenSilentPeer, port: u16) void {
        releaseCancelPeer(p.io, &p.stop, &p.accepted, port);
    }
};

/// Stop a cancel-test peer thread so it can be joined. A test that cancels a
/// concurrent client call can cancel it BEFORE it dials: `Syscall.start`
/// returns `error.Canceled` ahead of `connect`, so the client never reaches
/// the listener, the peer stays blocked in `accept` — a plain thread no
/// `stop` flag and no `std.Io` cancelation can reach — and the test's
/// `defer peer_thread.join()` waits forever. Measured 2026-09-15: the full
/// gate reported `request: a canceled request-head write …` as a 3-minute
/// timeout, and a probe that moved the cancel ahead of the dial hung 4/4 with
/// the peer thread in `inet_csk_accept`, the listener's accept queue empty
/// and `fut.cancel` having already returned `Canceled`. So poke `accept` with
/// one throwaway connection whenever it has not returned yet (the same fix
/// `StallPeer.release` carries).
fn releaseCancelPeer(io: std.Io, stop: *std.atomic.Value(u32), accepted: *std.atomic.Value(u32), port: u16) void {
    stop.store(1, .release);
    if (accepted.load(.acquire) != 0) return;
    const addr = net.IpAddress.parse("127.0.0.1", port) catch return;
    const s = addr.connect(io, .{ .mode = .stream }) catch return;
    s.close(io);
}

/// Poll for a flag a peer thread sets. The deadline is a watchdog, never the
/// synchronization: it turns a client that never reaches the peer into a red
/// instead of a hang. Returns whether the flag was seen.
fn awaitPeerFlag(io: std.Io, flag: *const std.atomic.Value(u32), watchdog_ms: i64) bool {
    const start = testNowMs(io);
    while (flag.load(.acquire) == 0) {
        if (testNowMs(io) - start > watchdog_ms) return false;
        io.sleep(.fromMilliseconds(1), .awake) catch return flag.load(.acquire) != 0;
    }
    return true;
}

test "readAllAllocTimeout: a peer that sends its head and stalls ends in Timeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("readAllAllocTimeout test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: HeadThenSilentPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, HeadThenSilentPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var res = try client.request(.get, url, .{});
    defer res.deinit();
    const t0 = testNowMs(io);
    try testing.expectError(error.Timeout, res.readAllAllocTimeout(testing.allocator, 64, 200));
    // Enforced, not eventual: well under the 30 s request budget.
    try testing.expect(testNowMs(io) - t0 < 5000);
}

fn readAllAllocOnce(res: *Response, gpa: std.mem.Allocator) Error![]u8 {
    return res.readAllAlloc(gpa, 64);
}

test "readAllAlloc: a canceled body read surfaces Canceled, not ReadFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("readAllAlloc cancel test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: HeadThenSilentPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, HeadThenSilentPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    // Pooling off: a canceled connection must be destroyed, not recycled, and
    // that path is exercised elsewhere — keeping it out here isolates the one
    // property under test.
    var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var res = try client.request(.get, url, .{});
    defer res.deinit();

    var fut = try io.concurrent(readAllAllocOnce, .{ &res, testing.allocator });
    // Long enough that the body read is certainly parked in the kernel.
    try io.sleep(.fromMilliseconds(200), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
}

fn getToFileOnce(c: *Client, url: []const u8, dir: std.Io.Dir, sub_path: []const u8) Error!u64 {
    return c.getToFile(url, dir, sub_path);
}

// `getToFile` had the identical `else`-arm collapse `readAllAlloc` had (both
// catch the same `Reader.StreamRemainingError`) — same peer shape reused.
test "getToFile: a canceled body read surfaces Canceled, not ReadFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("getToFile cancel test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: HeadThenSilentPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, HeadThenSilentPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var fut = try io.concurrent(getToFileOnce, .{ &client, url, tmp.dir, "out.bin" });
    try io.sleep(.fromMilliseconds(200), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
}

// The write-side counterpart: a peer that accepts and never reads a single
// byte, so a client body (or, with padded headers, a request head) big
// enough to overrun the kernel's send/receive buffers genuinely parks in a
// `write`, not merely in a wait for a response that never comes. RCVBUF is
// shrunk so a modest payload is enough to fill the pipe quickly.
const SilentReadPeer = struct {
    io: std.Io,
    listener: *net.Server,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),
    /// Set once the first request byte has arrived (or the client hung up
    /// before sending one). THIS, not a sleep, is when the tests below cancel.
    /// A fixed sleep assumed the client dials and starts writing inside it;
    /// under the full gate's load the 16 MiB header validation that precedes
    /// the dial alone (~85 ms of CPU in Debug) can outlast a 300 ms window,
    /// and a cancel that lands before the dial both hung the test (see
    /// `releaseCancelPeer`) and would have passed by the wrong route —
    /// `Canceled` from `connect`, with the head-write recovery under test
    /// never reached. With a byte already here the client is past its dial
    /// and inside the request write, which the payload is too big to finish
    /// against this starved receiver.
    receiving: std.atomic.Value(u32) = .init(0),

    fn run(p: *SilentReadPeer) void {
        const s = p.listener.accept(p.io) catch return;
        p.accepted.store(1, .release);
        defer s.close(p.io);
        const small = std.mem.toBytes(@as(c_int, 2048));
        std.posix.setsockopt(s.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &small) catch {};
        var one: [1]u8 = undefined;
        var sr = s.reader(p.io, &one);
        _ = sr.interface.takeByte() catch {};
        p.receiving.store(1, .release);
        while (p.stop.load(.acquire) == 0)
            p.io.sleep(.fromMilliseconds(5), .awake) catch return;
    }

    fn release(p: *SilentReadPeer, port: u16) void {
        releaseCancelPeer(p.io, &p.stop, &p.accepted, port);
    }
};

/// How long a cancel test waits for its peer before giving up with a red.
/// Only a watchdog — see `awaitPeerFlag`; well under the gate's 3-minute
/// per-test limit so a regression reports as a failure, not a timeout.
const cancel_peer_watchdog_ms = 60_000;

fn putFileOnce(c: *Client, url: []const u8, dir: std.Io.Dir, sub_path: []const u8) Error!u16 {
    return c.putFile(url, dir, sub_path, .{});
}

test "putFile: a canceled body write surfaces Canceled, not WriteFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("putFile cancel test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: SilentReadPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, SilentReadPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // Large enough to overrun the shrunk receive window plus the OS's
    // default send buffer and genuinely block, without needing several
    // seconds to write on loopback.
    {
        var f = try tmp.dir.createFile(io, "upload.bin", .{});
        defer f.close(io);
        var wbuf: [64 * 1024]u8 = undefined;
        var fw = f.writer(io, &wbuf);
        const chunk: [64 * 1024]u8 = @splat('x');
        var left: usize = 4 << 20; // 4 MiB
        while (left != 0) : (left -= chunk.len) try fw.interface.writeAll(&chunk);
        try fw.interface.flush();
    }

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var fut = try io.concurrent(putFileOnce, .{ &client, url, tmp.dir, "upload.bin" });
    // Cancel once the peer holds a request byte (see `SilentReadPeer.receiving`):
    // the client is then past its dial and inside the upload.
    const reached = awaitPeerFlag(io, &peer.receiving, cancel_peer_watchdog_ms);
    const result = fut.cancel(io);
    try testing.expect(reached);
    try testing.expectError(error.Canceled, result);
}

/// The local file operation `CancelInFileIo` turns into a pure cancelation
/// point.
const FileOp = enum { open, create, stat, read, write };

/// An `Io` in which ONE local file operation is nothing but a cancelation
/// point that waits for its cancel — so a test can put the cancel INSIDE that
/// operation deterministically, instead of hoping the scheduler lands it
/// there (under load it did, 5/25, which is how `putFile`'s collapse of a
/// canceled file read into `ReadFailed` was found, A1 G12; G13 is the same
/// collapse in open/create/stat/write). Same shape as `NoEntropyIo`: the
/// inner `userdata` is kept and exactly one slot is replaced, so every other
/// slot stays correctly bound. The replacement calls the INNER `checkCancel`
/// with that same `userdata`, which is precisely what the real call's
/// `Syscall.start` would have consulted.
fn CancelInFileIo(comptime op: FileOp) type {
    return struct {
        vtable: std.Io.VTable,
        userdata: ?*anyopaque,

        const Self = @This();
        var inner_vtable: *const std.Io.VTable = undefined;
        var entered: std.atomic.Value(u32) = .init(0);

        fn init(inner: std.Io) Self {
            inner_vtable = inner.vtable;
            entered.store(0, .release);
            var vt = inner.vtable.*;
            switch (op) {
                .open => vt.dirOpenFile = dirOpenFile,
                .create => vt.dirCreateFile = dirCreateFile,
                .stat => vt.fileStat = fileStat,
                .read => vt.fileReadPositional = fileReadPositional,
                .write => vt.fileWritePositional = fileWritePositional,
            }
            return .{ .vtable = vt, .userdata = inner.userdata };
        }

        fn io(self: *const Self) std.Io {
            return .{ .userdata = self.userdata, .vtable = &self.vtable };
        }

        fn park(userdata: ?*anyopaque) std.Io.Cancelable!noreturn {
            entered.store(1, .release);
            while (true) {
                try inner_vtable.checkCancel(userdata);
                std.atomic.spinLoopHint();
            }
        }

        fn dirOpenFile(userdata: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
            try park(userdata);
        }

        fn dirCreateFile(userdata: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.CreateFileOptions) std.Io.File.OpenError!std.Io.File {
            try park(userdata);
        }

        fn fileStat(userdata: ?*anyopaque, _: std.Io.File) std.Io.File.StatError!std.Io.File.Stat {
            try park(userdata);
        }

        fn fileReadPositional(userdata: ?*anyopaque, _: std.Io.File, _: []const []u8, _: u64) std.Io.File.ReadPositionalError!usize {
            try park(userdata);
        }

        fn fileWritePositional(userdata: ?*anyopaque, _: std.Io.File, _: []const u8, _: []const []const u8, _: usize, _: u64) std.Io.File.WritePositionalError!usize {
            try park(userdata);
        }
    };
}

fn putFileVia(comptime plain: bool) fn (*Client, []const u8, std.Io.Dir, []const u8) Error!u16 {
    return struct {
        fn call(c: *Client, url: []const u8, dir: std.Io.Dir, sub_path: []const u8) Error!u16 {
            return if (plain) c.putFilePlain(url, dir, sub_path, .{}) else c.putFile(url, dir, sub_path, .{});
        }
    }.call;
}

test "putFile + putFilePlain: a cancel inside the local file read surfaces Canceled, not ReadFailed" {
    inline for (.{ false, true }) |plain| {
        var threaded = std.Io.Threaded.init(testing.allocator, .{});
        defer threaded.deinit();
        const real_io = threaded.io();

        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(real_io, .{}) catch |err| {
            return testkit.loopbackSkip("file-read cancel test listen failed ({t})", .{err});
        };
        defer listener.deinit(real_io);
        const port = listener.socket.address.getPort();

        var peer: SilentReadPeer = .{ .io = real_io, .listener = &listener };
        const peer_thread = try std.Thread.spawn(.{}, SilentReadPeer.run, .{&peer});
        defer peer_thread.join();
        defer peer.release(port);

        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var f = try tmp.dir.createFile(real_io, "upload.bin", .{});
            defer f.close(real_io);
            try f.writeStreamingAll(real_io, "0123456789abcdef");
        }

        const Double = CancelInFileIo(.read);
        var double: Double = .init(real_io);
        var client = Client.init(double.io(), testing.allocator, .{ .pool = .{ .enabled = false } });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

        var fut = try real_io.concurrent(putFileVia(plain), .{ &client, url, tmp.dir, "upload.bin" });
        const reached = awaitPeerFlag(real_io, &Double.entered, cancel_peer_watchdog_ms);
        const result = fut.cancel(real_io);
        if (!reached) std.debug.print("file-read cancel test (plain={}): the upload never reached its file read\n", .{plain});
        try testing.expect(reached);
        testing.expectError(error.Canceled, result) catch |e| {
            std.debug.print("file-read cancel test (plain={}) failed\n", .{plain});
            return e;
        };
    }
}

// A1 G13: `putFile*` opens and stats the source file BEFORE dialing, so the
// cancel lands before any request exists and no peer is needed. The URL's
// port is never reached.
test "putFile + putFilePlain: a cancel inside opening or stat-ing the local file surfaces Canceled, not ReadFailed" {
    inline for (.{ FileOp.open, FileOp.stat }) |op| {
        inline for (.{ false, true }) |plain| {
            var threaded = std.Io.Threaded.init(testing.allocator, .{});
            defer threaded.deinit();
            const real_io = threaded.io();

            var tmp = testing.tmpDir(.{});
            defer tmp.cleanup();
            {
                var f = try tmp.dir.createFile(real_io, "upload.bin", .{});
                defer f.close(real_io);
                try f.writeStreamingAll(real_io, "0123456789abcdef");
            }

            const Double = CancelInFileIo(op);
            var double: Double = .init(real_io);
            var client = Client.init(double.io(), testing.allocator, .{ .pool = .{ .enabled = false } });
            defer client.deinit();

            var fut = try real_io.concurrent(putFileVia(plain), .{ &client, "http://127.0.0.1:9/", tmp.dir, "upload.bin" });
            const reached = awaitPeerFlag(real_io, &Double.entered, cancel_peer_watchdog_ms);
            const result = fut.cancel(real_io);
            if (!reached) std.debug.print("local file {t} cancel test (plain={}): the upload never reached it\n", .{ op, plain });
            try testing.expect(reached);
            testing.expectError(error.Canceled, result) catch |e| {
                std.debug.print("local file {t} cancel test (plain={}) failed\n", .{ op, plain });
                return e;
            };
        }
    }
}

/// Answers one request with a 200 whose whole `Content-Length` body it sends,
/// then holds the connection until released — so `getToFile` gets past its
/// status check into its local file create and write.
const HeadAndBodyPeer = struct {
    io: std.Io,
    listener: *net.Server,
    body_len: usize,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),

    fn run(p: *HeadAndBodyPeer) void {
        const s = p.listener.accept(p.io) catch return;
        p.accepted.store(1, .release);
        defer s.close(p.io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        var head_buf: [1024]u8 = undefined;
        _ = h1.readHead(&sr.interface, &head_buf) catch {};
        sw.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{p.body_len}) catch {};
        const chunk: [4096]u8 = @splat('x');
        var left = p.body_len;
        while (left != 0) {
            const k = @min(left, chunk.len);
            sw.interface.writeAll(chunk[0..k]) catch break;
            left -= k;
        }
        sw.interface.flush() catch {};
        while (p.stop.load(.acquire) == 0)
            p.io.sleep(.fromMilliseconds(5), .awake) catch return;
    }

    fn release(p: *HeadAndBodyPeer, port: u16) void {
        releaseCancelPeer(p.io, &p.stop, &p.accepted, port);
    }
};

// A1 G13. `body_len` picks which `getToFile` site the parked write is in: 5
// bytes fit its 64 KiB file buffer, so the write happens in the final
// `flush`; 100 KiB overruns it, so the write happens inside
// `streamRemaining`.
test "getToFile: a cancel inside creating, writing or flushing the local file surfaces Canceled, not WriteFailed" {
    const cases = .{
        .{ .op = FileOp.create, .body_len = 5, .site = "createFile" },
        .{ .op = FileOp.write, .body_len = 100 * 1024, .site = "streamRemaining" },
        .{ .op = FileOp.write, .body_len = 5, .site = "flush" },
    };
    inline for (cases) |case| {
        var threaded = std.Io.Threaded.init(testing.allocator, .{});
        defer threaded.deinit();
        const real_io = threaded.io();

        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(real_io, .{}) catch |err| {
            return testkit.loopbackSkip("local file cancel test listen failed ({t})", .{err});
        };
        defer listener.deinit(real_io);
        const port = listener.socket.address.getPort();

        var peer: HeadAndBodyPeer = .{ .io = real_io, .listener = &listener, .body_len = case.body_len };
        const peer_thread = try std.Thread.spawn(.{}, HeadAndBodyPeer.run, .{&peer});
        defer peer_thread.join();
        defer peer.release(port);

        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();

        const Double = CancelInFileIo(case.op);
        var double: Double = .init(real_io);
        var client = Client.init(double.io(), testing.allocator, .{ .pool = .{ .enabled = false } });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

        var fut = try real_io.concurrent(getToFileOnce, .{ &client, url, tmp.dir, "out.bin" });
        const reached = awaitPeerFlag(real_io, &Double.entered, cancel_peer_watchdog_ms);
        const result = fut.cancel(real_io);
        if (!reached) std.debug.print("local file cancel test ({s}): the download never reached it\n", .{case.site});
        try testing.expect(reached);
        testing.expectError(error.Canceled, result) catch |e| {
            std.debug.print("local file cancel test ({s}) failed\n", .{case.site});
            return e;
        };
    }
}

fn requestOnce(c: *Client, url: []const u8, options: RequestOptions) Error!Response {
    return c.request(.get, url, options);
}

// The defect this guards is upstream of the body: `sendAndReadHead`'s call
// to `writeRequestHead` used a bare `try`, so a cancelation during the
// *head* write (before any body byte) surfaced as plain `WriteFailed` no
// matter how deliberately `Conn.writeFailure` recovered `Canceled` two
// lines below it. Worse than the read-side collapses above: `WriteFailed`
// is exactly what `isStaleConnError` treats as a dead pooled connection
// worth silently retrying — see `requestInner`'s retry comment on why a
// spent cancelation must never reach that check. A padded header, not a
// body, is what fills the pipe here, to isolate the head-write path
// specifically from the (already-correct) body-write line beside it.
test "request: a canceled request-head write surfaces Canceled, not WriteFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("request head-write cancel test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: SilentReadPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, SilentReadPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    // Well past the kernel's `tcp_wmem` autotuning ceiling (4 MiB on this
    // host, which a smaller padding was observed to fit under entirely
    // without ever blocking) — heap-allocated, not stack: too big for a
    // test thread's stack.
    const padding = try testing.allocator.alloc(u8, 16 << 20);
    defer testing.allocator.free(padding);
    @memset(padding, 'x');

    // `total_timeout_ms = 0`: with the (30 s) default, `request` routes
    // through `runBounded`, whose OWN cancelation handling — already
    // correct, unrelated to this fix — would report `error.Canceled`
    // regardless of what `sendAndReadHead` does. Zeroing it makes `request`
    // call `requestInner` directly on *this* task, so the cancelation this
    // test issues is the one that has to reach the blocked write itself.
    var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false }, .total_timeout_ms = 0 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    const headers = [_]http.Header{.{ .name = "X-Pad", .value = padding }};

    var fut = try io.concurrent(requestOnce, .{ &client, url, RequestOptions{ .headers = &headers } });
    // Cancel once the peer holds a head byte (see `SilentReadPeer.receiving`),
    // never after a fixed sleep: the cancel has to land in the head write,
    // not ahead of the dial where it would pass without exercising it.
    const reached = awaitPeerFlag(io, &peer.receiving, cancel_peer_watchdog_ms);
    const result = fut.cancel(io);
    try testing.expect(reached);
    try testing.expectError(error.Canceled, result);
}

fn requestStreamingOnce(c: *Client, url: []const u8, options: RequestOptions) Error!Upload {
    return c.requestStreaming(.put, url, options, 5);
}

// `requestStreaming`'s own head-write catch had the identical bug
// `sendAndReadHead` did, with a sharper consequence: since
// `writeRequestHead` can only ever report `error.WriteFailed`, a canceled
// head write on a fresh (non-reused) connection used to be indistinguishable
// from any other write failure — harmless here only because `!reused` short
// circuits the retry. `requestStreaming` doesn't route through `runBounded`
// (unlike `request`), so no `total_timeout_ms` override is needed for this
// task's own cancelation to reach the blocked write directly.
test "requestStreaming: a canceled request-head write surfaces Canceled, not WriteFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("requestStreaming head-write cancel test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: SilentReadPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, SilentReadPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    const padding = try testing.allocator.alloc(u8, 16 << 20);
    defer testing.allocator.free(padding);
    @memset(padding, 'x');

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    const headers = [_]http.Header{.{ .name = "X-Pad", .value = padding }};

    var fut = try io.concurrent(requestStreamingOnce, .{ &client, url, RequestOptions{ .headers = &headers } });
    const reached = awaitPeerFlag(io, &peer.receiving, cancel_peer_watchdog_ms);
    const result = fut.cancel(io);
    try testing.expect(reached);
    try testing.expectError(error.Canceled, result);
}

// ── tests (timeout enforcement) ─────────────────────────────────────────────
//
// Every test here asserts the SAME property from a different blocking phase:
// an unresponsive peer must produce `error.Timeout` inside the configured
// budget. Each one runs the client call on its own task under a hard
// watchdog several times that budget, so a client that enforces nothing makes
// these RED rather than making the suite hang — a hung test is worse than a
// failing one, and every scenario below was measured hanging past 25 s (and
// once past ten minutes, see the `NoEntropyIo` test's comment) before the
// enforcement existed.

fn testNowMs(io: std.Io) i64 {
    const ts = std.Io.Clock.Timestamp.now(io, .awake);
    return @intCast(@divTrunc(ts.raw.nanoseconds, std.time.ns_per_ms));
}

/// A peer that completes the TCP handshake and then says nothing at all.
/// It holds the accepted connection OPEN until released: closing it would
/// hand the client an end-of-stream and end the wait for the wrong reason
/// (which is precisely the shape the `NoEntropyIo` test above relies on, from
/// the other side).
const StallPeer = struct {
    io: std.Io,
    listener: *net.Server,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),

    fn run(p: *StallPeer) void {
        const s = p.listener.accept(p.io) catch return;
        _ = p.accepted.fetchAdd(1, .monotonic);
        defer s.close(p.io);
        while (p.stop.load(.acquire) == 0)
            p.io.sleep(.fromMilliseconds(5), .awake) catch return;
    }

    /// Release the peer thread before joining it. If the client never
    /// connected at all — a regression that fails before the dial — `accept`
    /// is still blocked and the join would hang, so poke it with one
    /// throwaway connection.
    fn release(p: *StallPeer, port: u16) void {
        p.stop.store(1, .release);
        if (p.accepted.load(.acquire) != 0) return;
        const addr = net.IpAddress.parse("127.0.0.1", port) catch return;
        const s = addr.connect(p.io, .{ .mode = .stream }) catch return;
        s.close(p.io);
    }
};

fn watchdogGet(c: *Client, url: []const u8) anyerror!void {
    var res = try c.request(.get, url, .{});
    res.deinit();
}

fn watchdogUploadFinish(c: *Client, url: []const u8) anyerror!void {
    var up = try c.requestStreaming(.post, url, .{}, "ping".len);
    up.writer().writeAll("ping") catch {
        up.abort();
        return error.WriteFailed;
    };
    var res = try up.finish();
    res.deinit();
}

/// One client call, run on its own task with a HARD outer bound.
///
/// The watchdog is many times the client budget under test, so `hung ==
/// false` is a statement about the client's enforcement rather than about the
/// watchdog's generosity. Note the watchdog cannot be built out of the thing
/// it is watching: it races the call from *outside* the client, on the test's
/// own `Io`, and its verdict (`hung`) is written by the waiter before the
/// canceled task gets to overwrite `outcome`.
const Watchdog = struct {
    io: std.Io,
    client: *Client,
    url: []const u8,
    call: *const fn (*Client, []const u8) anyerror!void,

    /// Written by the task, read only after it has been joined.
    outcome: ?anyerror = null,
    elapsed_ms: i64 = 0,
    state: std.atomic.Value(u32) = .init(0),
    /// Written by the WAITER, never by the task: the call did not return
    /// inside the watchdog budget.
    hung: bool = false,

    fn run(w: *Watchdog) void {
        const t0 = testNowMs(w.io);
        w.call(w.client, w.url) catch |err| {
            w.outcome = err;
        };
        w.elapsed_ms = testNowMs(w.io) - t0;
        w.state.store(1, .release);
        w.io.futexWake(u32, &w.state.raw, 1);
    }

    fn go(w: *Watchdog, watchdog_ms: u32) !void {
        const io = w.io;
        // Not a skip: the client documents its budgets as unenforceable
        // without a unit of concurrency, so a host that cannot give the TEST
        // one has not verified anything and must say so out loud.
        var future = try io.concurrent(Watchdog.run, .{w});
        const deadline: std.Io.Clock.Timestamp =
            .fromNow(io, .{ .raw = .fromMilliseconds(watchdog_ms), .clock = .awake });
        while (w.state.load(.acquire) == 0) {
            if (deadline.durationFromNow(io).raw.nanoseconds <= 0) break;
            io.futexWaitTimeout(u32, &w.state.raw, 0, .{ .deadline = deadline }) catch break;
        }
        if (w.state.load(.acquire) != 0) {
            future.await(io);
            return;
        }
        w.hung = true;
        // Interrupt the wedged call so the test binary can still finish and
        // report. The task will go on to write `outcome`; `hung` is what the
        // assertions read.
        future.cancel(io);
    }
};

/// Assert the shared property: not hung, and `error.Timeout` well inside the
/// watchdog.
fn expectTimedOut(w: *const Watchdog, budget_ms: i64) !void {
    try testing.expect(!w.hung);
    try testing.expectEqual(@as(?anyerror, error.Timeout), w.outcome);
    // Enforced, not merely eventual. Ten times the budget is loose enough for
    // a loaded CI box and still an order of magnitude under the watchdog.
    try testing.expect(w.elapsed_ms < budget_ms * 10);
}

test "timeout: total_timeout_ms bounds a stalling peer (plain http)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: StallPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, StallPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    // `connect_timeout_ms = 0` removes the alternative explanation: the dial
    // to a listening loopback socket completes instantly and has no budget of
    // its own, so the only thing that can end this request is the total one.
    // Plain http also keeps TLS out of it — this is a bare response-head read.
    var client = Client.init(io, gpa, .{ .connect_timeout_ms = 0, .total_timeout_ms = 300 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var w: Watchdog = .{ .io = io, .client = &client, .url = url, .call = watchdogGet };
    try w.go(8000);
    try expectTimedOut(&w, 300);
}

test "timeout: total_timeout_ms bounds a stalling peer during the TLS handshake" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: StallPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, StallPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    // The peer never answers the ClientHello, so this blocks inside
    // `tls.Client.init` — a phase with no deadline parameter anywhere in std,
    // reached before a single byte of HTTP exists. `insecure_no_verify` keeps
    // the CA bundle out of the measurement.
    var client = Client.init(io, gpa, .{
        .tls = .{ .verify = .insecure_no_verify },
        .connect_timeout_ms = 0,
        .total_timeout_ms = 300,
    });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{port});

    var w: Watchdog = .{ .io = io, .client = &client, .url = url, .call = watchdogGet };
    try w.go(8000);
    try expectTimedOut(&w, 300);
}

test "timeout: total_timeout_ms bounds Upload.finish against a stalling peer" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: StallPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, StallPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    // The streaming path never goes through `request`, so it needed its own
    // bound: the dial and the head write succeed, and `finish` then waits on
    // a response head that never comes.
    var client = Client.init(io, gpa, .{ .connect_timeout_ms = 0, .total_timeout_ms = 300 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var w: Watchdog = .{ .io = io, .client = &client, .url = url, .call = watchdogUploadFinish };
    try w.go(8000);
    try expectTimedOut(&w, 300);
}

fn testConnectOnce(io: std.Io, target: net.IpAddress) Error!net.Stream {
    return target.connect(io, .{ .mode = .stream }) catch |err| mapConnectError(err);
}

/// Connect to `target` until a further connect genuinely BLOCKS — i.e. until
/// the listener's accept queue is full and the kernel starts dropping the
/// SYN. Returns how many sockets the caller must close.
///
/// The exact queue depth is a kernel property, not a constant worth
/// hard-coding: measured here as 2 for `kernel_backlog = 1` on Linux
/// loopback, but a kernel that behaves differently must make the caller RED,
/// not quietly test a connect that in fact completed. Hence the error at the
/// end rather than a `return n`.
fn fillAcceptQueue(io: std.Io, target: net.IpAddress, held: []net.Stream) !usize {
    for (held, 0..) |*slot, n| {
        const d: std.Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromMilliseconds(250), .clock = .awake });
        slot.* = runBounded(io, false, d, testConnectOnce, .{ io, target }) catch |err| switch (err) {
            error.Timeout => return n,
            else => |e| return e,
        };
    }
    return error.AcceptQueueNeverFilled;
}

test "address_hint: an address that never answers does not hold up one that does" {
    const gpa = testing.allocator;
    // An `Io` on which `async` always runs its function on the caller's thread, as a `Threaded` does on a
    // machine with two processors once one task of the caller's runs: what has to go on beside the caller must
    // ask for a task. With the default limit this test said so only on such a machine (the CI's runners).
    var threaded = std.Io.Threaded.init(gpa, .{ .async_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var deaf = try addr.listen(io, .{ .kernel_backlog = 1 });
    defer deaf.deinit(io);
    const deaf_at = try net.IpAddress.parse("127.0.0.1", deaf.socket.address.getPort());
    var held: [16]net.Stream = undefined;
    const held_n = try fillAcceptQueue(io, deaf_at, &held);
    defer {
        for (held[0..held_n]) |*s| s.close(io);
    }
    var answering, const url = try capTestListener(io);
    defer answering.deinit(io);
    const answers = try net.IpAddress.parse("127.0.0.1", url.port);

    // Without a bound of its own: tried one after the other, the connect to the first would never end, and the
    // call would be cut off by the watchdog.
    var client = Client.init(io, gpa, .{ .connect_timeout_ms = 0, .total_timeout_ms = 0 });
    defer client.deinit();
    var w: Watchdog = .{ .io = io, .client = &client, .url = "http://hinted.invalid/", .call = watchdogWarmHinted };
    hinted = &.{ deaf_at, answers };
    defer hinted = &.{};
    try w.go(8000);
    try testing.expect(!w.hung);
    try testing.expectEqual(@as(?anyerror, null), w.outcome);
    try testing.expectEqual(1, client.poolIdleCount());
    // The connection is one to the address that answered: the listener there has it in its queue.
    var reused = false;
    const conn = try client.acquireConn(try http.Url.parse("http://hinted.invalid/"), &reused, null, false, &.{});
    defer conn.destroy();
    try testing.expect(reused);

    // With `connect_timeout_ms`, addresses that never answer end in it: one on the caller's task, two at once.
    var bounded = Client.init(io, gpa, .{ .connect_timeout_ms = 200, .total_timeout_ms = 0 });
    defer bounded.deinit();
    for ([_][]const net.IpAddress{ &.{deaf_at}, &.{ deaf_at, deaf_at } }) |list| {
        var late: Watchdog = .{ .io = io, .client = &bounded, .url = "http://hinted.invalid/", .call = watchdogWarmHinted };
        hinted = list;
        try late.go(8000);
        try testing.expect(!late.hung);
        try testing.expectEqual(@as(?anyerror, error.Timeout), late.outcome);
        try testing.expectEqual(0, bounded.poolIdleCount());
    }

    // Where nothing may run beside the caller they are tried one after the other, and the first never answers.
    var alone = Client.init(io, gpa, .{ .connect_timeout_ms = 0, .total_timeout_ms = 0, .inline_blocking = true });
    defer alone.deinit();
    var stuck: Watchdog = .{ .io = io, .client = &alone, .url = "http://hinted.invalid/", .call = watchdogWarmHinted };
    hinted = &.{ deaf_at, answers };
    try stuck.go(300);
    try testing.expect(stuck.hung);
    try testing.expectEqual(0, alone.poolIdleCount());

    // An `Io` that has no task to give: the addresses are tried on the caller's thread, one after the other, and
    // one that refuses is followed by the next.
    var taskless = std.Io.Threaded.init(gpa, .{ .concurrent_limit = .nothing });
    defer taskless.deinit();
    var serial = Client.init(taskless.io(), gpa, .{ .connect_timeout_ms = 0, .total_timeout_ms = 0 });
    defer serial.deinit();
    // Port 1 of the loopback has no listener: the kernel refuses.
    const refuses = try net.IpAddress.parse("127.0.0.1", 1);
    try testing.expectEqual(Warmed.made, try serial.warm("http://hinted.invalid/", &.{ refuses, answers }));
    try testing.expectEqual(1, serial.poolIdleCount());
    try testing.expectError(error.ConnectFailed, serial.warm("http://other.invalid/", &.{ refuses, refuses }));
}

/// The hint of `watchdogWarmHinted`: the call of a `Watchdog` takes a client and a URL.
var hinted: []const net.IpAddress = &.{};

fn watchdogWarmHinted(c: *Client, url_text: []const u8) anyerror!void {
    _ = try c.warm(url_text, hinted);
}

test "warm: canceled while its connect waits, it ends without a connection and without a place taken" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var deaf = try addr.listen(io, .{ .kernel_backlog = 1 });
    defer deaf.deinit(io);
    const deaf_at = try net.IpAddress.parse("127.0.0.1", deaf.socket.address.getPort());
    var held: [16]net.Stream = undefined;
    const held_n = try fillAcceptQueue(io, deaf_at, &held);
    defer {
        for (held[0..held_n]) |*s| s.close(io);
    }

    // With a bound on the connect, which is a task of its own, and without: both end when the caller is canceled.
    for ([_]u32{ 60_000, 0 }) |connect_ms| {
        var client = Client.init(io, gpa, .{ .connect_timeout_ms = connect_ms, .total_timeout_ms = 0, .pool = .{ .max_conns_per_host = 1 } });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{deaf_at.getPort()});
        var w: Watchdog = .{ .io = io, .client = &client, .url = url, .call = watchdogWarmHinted };
        // The watchdog is who cancels: the call is in its connect until then.
        try w.go(150);
        try testing.expect(w.hung);
        try testing.expectEqual(@as(?anyerror, error.Canceled), w.outcome);
        try testing.expectEqual(0, client.poolIdleCount());
        try testing.expectEqual(@as(usize, 0), client.pool.slots.items.len);
    }
}

test "timeout: connect_timeout_ms bounds a connect the peer never accepts" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{ .kernel_backlog = 1 });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    const target = try net.IpAddress.parse("127.0.0.1", port);

    // Nothing ever calls `accept` on this listener. Once its queue is full
    // the next `connect` sits in SYN_SENT — measured blocking past 60 s
    // against std's own `connect`, with no client involved.
    var held: [16]net.Stream = undefined;
    const held_n = try fillAcceptQueue(io, target, &held);
    defer {
        for (held[0..held_n]) |*s| s.close(io);
    }

    // `total_timeout_ms = 0` is the whole point: the only budget in play is
    // the connect one, so `error.Timeout` here cannot come from anywhere
    // else. If the dial were to complete after all, this peer never speaks
    // and the request would wedge with nothing left to bound it — the
    // watchdog would report `hung`, i.e. RED.
    var client = Client.init(io, gpa, .{ .connect_timeout_ms = 300, .total_timeout_ms = 0 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var w: Watchdog = .{ .io = io, .client = &client, .url = url, .call = watchdogGet };
    try w.go(8000);
    try expectTimedOut(&w, 300);
}

test "timeout: an Io with no concurrency to give degrades to unbounded, not to broken" {
    // The documented hole, exercised rather than asserted. With
    // `concurrent_limit = .nothing` every `io.concurrent` fails, so NOTHING
    // here can be bounded — and nothing may be broken either: a request
    // against a responsive peer must still behave exactly as it did before
    // any of this existed. A peer that stalls *would* wedge this
    // configuration, which is why both option doc comments name it.
    //
    // The loopback server serves under that limit only because it asks for
    // inline serving (`Server.Options.serve_inline_without_concurrency`;
    // by default a connection with no task is dropped).
    var threaded = std.Io.Threaded.init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();

    const server = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    server.options.serve_inline_without_concurrency = true;
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, testing.allocator, .{
        .connect_timeout_ms = 5000,
        .total_timeout_ms = 5000,
    });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    const body = try client.getAlloc(testing.allocator, url, 1 << 16);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("ok", body);
}

// ── tests (plaintext-only client: requestPlain / requestStreamingPlain / putFilePlain) ──

// What this test guarantees and what it does not: it proves requestPlain/
// requestStreamingPlain/putFilePlain reject https:// BEHAVIORALLY —
// error.UnsupportedScheme, and dialCount() stays 0 (the scheme check runs
// before acquireConnPlain, so no socket is ever opened, TLS or otherwise).
// It does NOT prove the compiled binary excludes TLS code — a Zig test only
// observes runtime behavior of one already-linked binary (the whole test
// suite, TLS included), so a symbol vanishing from the executable is not a
// thing this test, or any Zig test, can see. THAT property — the actual
// size/reachability saving this split exists for — is proved separately in
// sizeprobe/ (build two minimal executables, one importing only the
// plaintext entry points, and nm it for zero tls.Client/Certificate/curve/
// hash symbols; see its README and CHANGELOG.md's entry for the measured
// numbers). What THIS test catches is a different, real regression: someone
// routing requestPlain through acquireConn/dialConn again (e.g. "simplify
// away the duplication") — dial count would then jump on the https:// case,
// and if the target happened to be a real host it would dial TLS
// successfully instead of failing closed.
test "request/requestPlain/requestStreaming/requestStreamingPlain: a header that cannot be one line, or a URL with a byte a URI cannot hold, is refused before any dial" {
    // The outbound half of the header-injection defence (A1 G1): the
    // proxy forwards `req.iterateHeaders()` and `req.path` into this
    // client, so the client is the last place a CR/LF can be stopped
    // before it becomes a second header — or a second request — on the
    // backend's wire. Refused before `acquireConn`, so `dialCount` stays 0
    // and TEST-NET-1 is never contacted.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    const url = "http://192.0.2.1/";

    const bad_headers = [_][]const http.Header{
        &.{.{ .name = "X-Benign", .value = "v\r\nX-Injected: yes" }},
        &.{.{ .name = "X-Benign", .value = "v\nX-Injected: yes" }},
        &.{.{ .name = "X-Benign", .value = "v\x00" }},
        &.{.{ .name = "X-Benign", .value = "v\x7f" }},
        &.{.{ .name = "X-Benign\r\nX-Injected", .value = "yes" }},
        &.{.{ .name = "X Benign", .value = "v" }},
        &.{.{ .name = "X:Benign", .value = "v" }},
        &.{.{ .name = "", .value = "v" }},
        &.{ .{ .name = "X-Fine", .value = "v" }, .{ .name = "X-Bad", .value = "\r" } },
    };
    for (bad_headers) |headers| {
        try testing.expectError(error.InvalidHeader, client.request(.get, url, .{ .headers = headers }));
        try testing.expectError(error.InvalidHeader, client.requestPlain(.get, url, .{ .headers = headers }));
        try testing.expectError(error.InvalidHeader, client.requestStreaming(.put, url, .{ .headers = headers }, 0));
        try testing.expectError(error.InvalidHeader, client.requestStreamingPlain(.put, url, .{ .headers = headers }, 0));
    }
    // The URL side of the same rule is `Url.parse`'s, and it runs first.
    const bad_url = "http://192.0.2.1/a\r\nX-Path-Injected: yes\r\n\r\nGET /admin HTTP/1.1";
    try testing.expectError(error.BadUrl, client.request(.get, bad_url, .{}));
    try testing.expectError(error.BadUrl, client.requestPlain(.get, bad_url, .{}));
    try testing.expectError(error.BadUrl, client.requestStreaming(.put, bad_url, .{}, 0));
    try testing.expectError(error.BadUrl, client.requestStreamingPlain(.put, bad_url, .{}, 0));
    try testing.expectError(error.BadUrl, client.request(.get, "http://192.0.2.1/a HTTP/1.1", .{}));
    try testing.expectEqual(@as(usize, 0), client.dialCount());
}

test "requestPlain/requestStreamingPlain/putFilePlain: https:// is rejected before any dial" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();

    // Never resolved/dialed if the guard holds — RFC 5737 TEST-NET-1 would
    // hang or refuse if a real connect were attempted, which `dialCount()`
    // catches deterministically (no reliance on wall-clock timing).
    const https_url = "https://192.0.2.1/";

    try testing.expectError(error.UnsupportedScheme, client.requestPlain(.get, https_url, .{}));
    try testing.expectEqual(@as(usize, 0), client.dialCount());

    try testing.expectError(error.UnsupportedScheme, client.requestStreamingPlain(.put, https_url, .{}, 0));
    try testing.expectEqual(@as(usize, 0), client.dialCount());

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "f.txt", .data = "x" });
    try testing.expectError(error.UnsupportedScheme, client.putFilePlain(https_url, tmp.dir, "f.txt", .{}));
    try testing.expectEqual(@as(usize, 0), client.dialCount());

    // Also unsupported schemes entirely (never reaches the client at all —
    // `Url.parse` itself rejects it) behave the same way.
    try testing.expectError(error.UnsupportedScheme, client.requestPlain(.get, "ftp://192.0.2.1/", .{}));
    try testing.expectEqual(@as(usize, 0), client.dialCount());
}

test "requestPlain: a redirect to https:// fails closed instead of silently upgrading" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try testing.allocator.create(Server);
    defer testing.allocator.destroy(server);
    server.* = Server.init(io, testing.allocator, .{ .handler = plainRedirectToHttpsHandler });
    server.bind() catch |err| {
        server.deinit();
        return testkit.loopbackSkip("plaintext redirect test loopback bind failed ({t})", .{err});
    };
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    try testing.expectError(error.UnsupportedScheme, client.requestPlain(.get, url, .{}));
    // The redirect hop itself dialed nothing new (this test's only dial is
    // the plaintext request that received the 302); the point under test is
    // that following it into `https://` never happens.
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

fn plainRedirectToHttpsHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = req;
    rw.status = 302;
    try rw.setHeader("Location", "https://elsewhere.example/final");
    try rw.writeAll("");
}

fn refuseAllRedirects(_: ?*anyopaque, _: http.Url, _: http.Url) bool {
    return false;
}

const RecordingFilter = struct {
    calls: usize = 0,
    from_port: u16 = 0,
    to_host_buf: [64]u8 = undefined,
    to_host_len: usize = 0,
    verdict: bool,
    /// When true, also refuse the FIRST dial (`from == to`) — exercises the
    /// 2026-09-11 extension of A1 G5. Default false: the scenarios that use
    /// that default are specifically about redirect-hop gating, so the
    /// first dial is let through regardless of `verdict`, same as before
    /// that extension.
    refuse_first: bool = false,

    fn allow(ctx: ?*anyopaque, from: http.Url, to: http.Url) bool {
        const self: *RecordingFilter = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        self.from_port = from.port;
        self.to_host_len = @min(to.host.len, self.to_host_buf.len);
        @memcpy(self.to_host_buf[0..self.to_host_len], to.host[0..self.to_host_len]);
        // The first-dial call passes the exact same `Url` value for both
        // parameters (see `RedirectFilter.allow`'s doc) — a genuine redirect
        // hop's `to` is a freshly parsed `Location`, a different value even
        // when it happens to name the same host.
        const is_first_dial = from.host.ptr == to.host.ptr and from.port == to.port;
        if (is_first_dial) return !self.refuse_first;
        return self.verdict;
    }
};

test "request/requestPlain: redirect_filter gates the destination before any dial — refused means the host is never contacted (A1 G5)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try testing.allocator.create(Server);
    defer testing.allocator.destroy(server);
    server.* = Server.init(io, testing.allocator, .{ .handler = redirectToPortOneHandler });
    server.bind() catch |err| {
        server.deinit();
        return testkit.loopbackSkip("redirect_filter test loopback bind failed ({t})", .{err});
    };
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{ .pool = .{ .enabled = false } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    // Refused: one dial (the request that got the 302), the target — port 1,
    // unbindable, so a dial would fail loudly — never attempted.
    var rec: RecordingFilter = .{ .verdict = false };
    const filter: RedirectFilter = .{ .ctx = &rec, .allow = RecordingFilter.allow };
    try testing.expectError(error.RedirectRefused, client.request(.get, url, .{ .redirect_filter = filter }));
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    // 2 calls, not 1: the first-dial gate (A1 G5, extended 2026-09-11) fires
    // once for the original request (allowed — `refuse_first` defaults
    // false) and once more for the redirect hop (refused — `verdict`).
    try testing.expectEqual(@as(usize, 2), rec.calls);
    try testing.expectEqual(port, rec.from_port);
    try testing.expectEqualStrings("127.0.0.1", rec.to_host_buf[0..rec.to_host_len]);
    // `refuseAllRedirects` ignores `from`/`to` entirely and always says no —
    // so with the first dial now gated too, it refuses THAT, not just the
    // redirect: zero new dials, where before this extension it would have
    // been exactly one (the original request always got through; only the
    // redirect target was judged).
    try testing.expectError(error.RedirectRefused, client.requestPlain(.get, url, .{ .redirect_filter = .{ .allow = refuseAllRedirects } }));
    try testing.expectEqual(@as(usize, 1), client.dialCount());

    // Positive control: the same filter saying yes lets the hop happen — the
    // second dial is attempted (and refused by the kernel, port 1).
    rec = .{ .verdict = true };
    try testing.expectError(error.ConnectFailed, client.request(.get, url, .{ .redirect_filter = filter }));
    try testing.expectEqual(@as(usize, 2), rec.calls); // first dial + redirect hop
    // (`dialCount` counts connections that came up, not attempts — the
    // refused connect to port 1 does not add to it, so this is just the ONE
    // new successful dial since the count after the previous scenario (1):
    // the ConnectFailed above is the evidence that the hop was attempted.)
    try testing.expectEqual(@as(usize, 2), client.dialCount());
}

test "request: redirect_filter also gates the very FIRST dial, no redirect involved (A1 G5 extension, 2026-09-11)" {
    // Before this, the doc said outright: "The first hop is the caller's
    // own URL and is not gated here" — a consumer that lets a user supply
    // the request URL directly had no gate on THAT, only on where a 3xx
    // might later send it. `refuse_first` makes the filter say no to the
    // original destination itself.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer client.deinit();

    var rec: RecordingFilter = .{ .verdict = true, .refuse_first = true };
    const filter: RedirectFilter = .{ .ctx = &rec, .allow = RecordingFilter.allow };
    // Port 1 is unbindable — a dial would fail loudly (`ConnectFailed`), so
    // reaching `RedirectRefused` instead is proof no dial was attempted at
    // all, not merely that one failed for an unrelated reason.
    try testing.expectError(error.RedirectRefused, client.request(.get, "http://127.0.0.1:1/", .{ .redirect_filter = filter }));
    try testing.expectEqual(@as(usize, 0), client.dialCount());
    try testing.expectEqual(@as(usize, 1), rec.calls);
    try testing.expectEqualStrings("127.0.0.1", rec.to_host_buf[0..rec.to_host_len]);

    // requestPlain goes through the identical gate in `requestInnerPlain`.
    rec = .{ .verdict = true, .refuse_first = true };
    try testing.expectError(error.RedirectRefused, client.requestPlain(.get, "http://127.0.0.1:1/", .{ .redirect_filter = filter }));
    try testing.expectEqual(@as(usize, 0), client.dialCount());
    try testing.expectEqual(@as(usize, 1), rec.calls);
}

test "requestStreaming, putFile: redirect_filter is asked before the dial" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer client.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = "secret" });

    // Port 1: a dial would be `ConnectFailed`.
    const url = "http://127.0.0.1:1/";
    for (0..4) |i| for ([_]bool{ true, false }) |refuse| {
        errdefer std.debug.print("call {d}, refuse {}\n", .{ i, refuse });
        var rec: RecordingFilter = .{ .verdict = true, .refuse_first = refuse };
        const o: RequestOptions = .{ .redirect_filter = .{ .ctx = &rec, .allow = RecordingFilter.allow } };
        const err = switch (i) {
            0 => if (client.requestStreaming(.post, url, o, 6)) |_| error.TestUnexpectedResult else |e| e,
            1 => if (client.requestStreamingPlain(.post, url, o, null)) |_| error.TestUnexpectedResult else |e| e,
            2 => if (client.putFile(url, tmp.dir, "f", o)) |_| error.TestUnexpectedResult else |e| e,
            else => if (client.putFilePlain(url, tmp.dir, "f", o)) |_| error.TestUnexpectedResult else |e| e,
        };
        try testing.expectEqual(if (refuse) @as(anyerror, error.RedirectRefused) else error.ConnectFailed, err);
        try testing.expectEqual(@as(usize, 1), rec.calls);
        try testing.expectEqualStrings("127.0.0.1", rec.to_host_buf[0..rec.to_host_len]);
    };
}

fn redirectToPortOneHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = req;
    rw.status = 302;
    try rw.setHeader("Location", "http://127.0.0.1:1/final");
    try rw.writeAll("");
}

test "requestPlain: plaintext GET/POST loopback works and pools exactly like request" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var res1 = try client.requestPlain(.get, url, .{});
    drainAndDeinit(&res1);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    // Second request to the same origin: pooled connection reused, exactly
    // as `acquireConn`'s own pool tests prove for `request` — the pool is
    // shared, so this is also indirect proof `acquireConnPlain` and
    // `acquireConn` agree on what is poolable.
    var res2 = try client.requestPlain(.get, url, .{});
    drainAndDeinit(&res2);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    var up = try client.requestStreamingPlain(.post, url, .{}, 5);
    try up.writer().writeAll("hello");
    var res3 = try up.finish();
    defer res3.deinit();
    try testing.expectEqual(@as(u16, 200), res3.status);
    const body = try res3.readAllAlloc(testing.allocator, 64);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("hello", body);
}

test "putFilePlain: streams a real file over a plaintext loopback PUT" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const payload = "the quick brown fox jumps over the lazy dog";
    try tmp.dir.writeFile(io, .{ .sub_path = "upload.bin", .data = payload });

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    const status = try client.putFilePlain(url, tmp.dir, "upload.bin", .{});
    try testing.expectEqual(@as(u16, 200), status);
}

// Regression tests for `requestInnerPlain`/`requestStreamingPlain`'s `owned`
// double-free fix (see their doc comments a few hundred lines up). The
// TLS-side equivalents — "pool: stale-conn retry whose redial ALSO fails
// does not double-free conn" and "pool: requestStreaming's stale-conn retry
// whose redial ALSO fails does not double-free conn", both further down —
// were added in the same commit that fixed `requestInner`/`requestStreaming`
// and reproduced by reverting the fix; `requestInnerPlain`/
// `requestStreamingPlain` got the identical idiom one commit earlier (caught
// pre-commit when it segfaulted a test during development) but shipped with
// no test of their own that survives to catch a regression. These two are
// that test, built by pointing the exact same origins at the Plain entry
// points instead — `staleConnNoRedialOrigin`/`staleConnRstNoRedialOrigin`
// (both defined further down, alongside their first use) are already
// TLS-free raw-socket servers, so nothing about the origin changes, only
// which client method dials it.
test "requestPlain: pool: stale-conn retry whose redial ALSO fails does not double-free conn" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var vt: std.Io.VTable = undefined;
    const io = ioWithoutBatch(threaded.io(), &vt);

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("requestPlain stale-conn redial-fail test listen failed ({t})", .{err});
    };

    const port = listener.socket.address.getPort();
    var hung_up = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, staleConnNoRedialOrigin, .{ io, &listener, &hung_up });

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var res1 = try client.requestPlain(.get, url, .{});
    drainAndDeinit(&res1);
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    while (!hung_up.load(.acquire)) std.atomic.spinLoopHint();
    thread.join();

    // Close the listening socket entirely — nothing is left to accept the
    // retry's redial, so it fails with `error.ConnectFailed` instead of
    // succeeding, forcing `requestInnerPlain`'s retry branch to hit the
    // `conn.destroy(); conn = try c.dialPlain(url);` path and return an
    // error afterward — exactly the shape the fixed `owned` flag guards.
    listener.deinit(io);

    try testing.expectError(error.ConnectFailed, client.requestPlain(.get, url, .{}));
}

// `requestStreamingPlain`'s retry fires only off a WRITE failure, same as
// `requestStreaming`'s (see that test's comment further down): a plain FIN
// close does not fail a small buffered write, so this needs the hard-RST
// origin and a tiny `write_buffer_size` to force the request head through a
// real `write(2)` that the RST can actually fail.
test "requestStreamingPlain: pool: stale-conn retry whose redial ALSO fails does not double-free conn" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var vt: std.Io.VTable = undefined;
    const io = ioWithoutBatch(threaded.io(), &vt);

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("requestStreamingPlain redial-fail test listen failed ({t})", .{err});
    };

    const port = listener.socket.address.getPort();
    var hung_up = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, staleConnRstNoRedialOrigin, .{ io, &listener, &hung_up });

    // Same reasoning as `requestStreaming`'s own test: without a tiny
    // buffer the whole request head stays under the default 4KB write
    // buffer and never touches the socket until a later flush, so the RST
    // would never be observed at this call at all.
    var client = Client.init(io, testing.allocator, .{ .write_buffer_size = 8 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    // Populate the pool via an ordinary GET against the same origin
    // (`staleConnRstNoRedialOrigin` answers any request the same way).
    var res1 = try client.requestPlain(.get, url, .{});
    drainAndDeinit(&res1);
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    while (!hung_up.load(.acquire)) std.atomic.spinLoopHint();
    thread.join();
    listener.deinit(io);

    try testing.expectError(error.ConnectFailed, client.requestStreamingPlain(.put, url, .{}, 0));
}

// ── tests (connection pool: loopback + white-box) ────────────────────────────

/// GET → "ok"; POST → echoes the body. Used by every pool loopback test
/// below (a real `http.Server`, unmodified — it already supports h1
/// keep-alive, which is exactly what these tests exercise from the client
/// side).
fn poolTestHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (req.method == .post) {
        var buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        _ = try req.reader().streamRemaining(&w);
        try rw.writeAll(w.buffered());
        return;
    }
    try rw.writeAll("ok");
}

fn poolTestServeWrap(s: *Server) void {
    s.serve() catch {};
}

/// Read the whole body to completion, then `deinit` — a `Response` is only
/// pool-eligible once its body has actually been drained (see
/// `isBodyDrained`); these loopback tests care about *pooling*, not body
/// content, so they always fully drain before releasing.
fn drainAndDeinit(res: *Response) void {
    var sink: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&sink);
    _ = res.reader().streamRemaining(&w) catch {};
    res.deinit();
}

/// Bind a loopback `poolTestHandler` server (`max_requests_per_conn` 0 =
/// `Server`'s own effectively-unlimited default for these short tests).
/// Caller must spawn `poolTestServeWrap` on it and `defer server.shutdown()`
/// / `defer server.deinit()` / `defer testing.allocator.destroy(server)`,
/// same shape as the existing h2c-dogfood / proxy-integration loopback
/// helpers in this module.
fn poolTestLoopback(io: std.Io, max_requests_per_conn: u32) !*Server {
    const server = try testing.allocator.create(Server);
    errdefer testing.allocator.destroy(server);
    server.* = Server.init(io, testing.allocator, .{
        .handler = poolTestHandler,
        .max_requests_per_conn = if (max_requests_per_conn == 0) 1000 else max_requests_per_conn,
    });
    server.bind() catch |err| {
        server.deinit();
        testing.allocator.destroy(server);
        return testkit.loopbackSkip("pool test loopback bind failed ({t})", .{err});
    };
    return server;
}

test "pool: two sequential requests to the same origin reuse one connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var res1 = try client.request(.get, url, .{});
    drainAndDeinit(&res1);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    // Second request to the exact same origin: no re-dial — proof the pool
    // handed back the warm connection instead of opening a new one.
    var res2 = try client.request(.get, url, .{});
    drainAndDeinit(&res2);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
}

test "pool: on an Io that cannot bound a read, the idle look is skipped and the pooled connection is reused" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var vt: std.Io.VTable = undefined;
    const io = ioWithoutBatch(threaded.io(), &vt);

    const server = try poolTestLoopback(threaded.io(), 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    for (0..3) |_| {
        var res = try client.request(.get, url, .{});
        drainAndDeinit(&res);
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
}

test "pool: requestStreaming also reuses pooled connections" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    {
        var up = try client.requestStreaming(.post, url, .{}, 5);
        try up.writer().writeAll("hello");
        var res = try up.finish();
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 64);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello", body);
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount());

    {
        var up = try client.requestStreaming(.post, url, .{}, 5);
        try up.writer().writeAll("world");
        var res = try up.finish();
        defer res.deinit();
        const body = try res.readAllAlloc(testing.allocator, 64);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("world", body);
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount()); // reused, no re-dial
}

test "pool: distinct origins do not cross-pollinate" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server_a = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server_a);
    defer server_a.deinit();
    const thread_a = try std.Thread.spawn(.{}, poolTestServeWrap, .{server_a});
    defer thread_a.join();
    defer server_a.shutdown();
    const port_a = server_a.boundAddress().getPort();

    const server_b = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server_b);
    defer server_b.deinit();
    const thread_b = try std.Thread.spawn(.{}, poolTestServeWrap, .{server_b});
    defer thread_b.join();
    defer server_b.shutdown();
    const port_b = server_b.boundAddress().getPort();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var buf_a: [64]u8 = undefined;
    var buf_b: [64]u8 = undefined;
    const url_a = try std.mem.print(&buf_a, "http://127.0.0.1:{d}/", .{port_a});
    const url_b = try std.mem.print(&buf_b, "http://127.0.0.1:{d}/", .{port_b});

    var r1 = try client.request(.get, url_a, .{});
    drainAndDeinit(&r1);
    try testing.expectEqual(@as(usize, 1), client.dialCount());

    var r2 = try client.request(.get, url_b, .{});
    drainAndDeinit(&r2);
    try testing.expectEqual(@as(usize, 2), client.dialCount());
    try testing.expectEqual(@as(usize, 2), client.poolIdleCount());

    // Re-requesting either origin reuses its own warm connection — no
    // re-dial, and never the other origin's connection.
    var r3 = try client.request(.get, url_a, .{});
    drainAndDeinit(&r3);
    try testing.expectEqual(@as(usize, 2), client.dialCount());
    var r4 = try client.request(.get, url_b, .{});
    drainAndDeinit(&r4);
    try testing.expectEqual(@as(usize, 2), client.dialCount());
}

test "pool: a Connection: close response is not pooled" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // `max_requests_per_conn = 1` is an existing, unmodified `Server`
    // feature: it makes the server send `Connection: close` on the very
    // first response and end the connection — exactly the "server declined
    // to keep this alive" case the pool must respect.
    const server = try poolTestLoopback(io, 1);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var res1 = try client.request(.get, url, .{});
    try testing.expect(res1.head.connection_close);
    res1.deinit();
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 0), client.poolIdleCount()); // NOT pooled

    // A second request to the same origin has nothing to reuse — it must
    // dial again.
    var res2 = try client.request(.get, url, .{});
    res2.deinit();
    try testing.expectEqual(@as(usize, 2), client.dialCount());
}

/// `base` without timed reads, as an `Io` that has no batch: `stillIdle` sees
/// nothing on it, so a connection the peer closed while it was pooled reaches
/// the request, and the stale-connection retry, as it does anywhere when the
/// close comes a moment later.
fn ioWithoutBatch(base: std.Io, vt: *std.Io.VTable) std.Io {
    vt.* = base.vtable.*;
    vt.batchAwaitConcurrent = struct {
        fn unavailable(_: ?*anyopaque, _: *std.Io.Batch, _: std.Io.Timeout) std.Io.Batch.AwaitConcurrentError!void {
            return error.ConcurrencyUnavailable;
        }
    }.unavailable;
    return .{ .userdata = base.userdata, .vtable = vt };
}

/// One canned HTTP/1.1 200 response (Content-Length framed, no explicit
/// `Connection: close` — keep-alive-eligible per the client's own framing
/// rules), served over a raw accepted `net.Stream` and then hung up on —
/// exactly a peer that idle-timed-out a connection it had otherwise agreed
/// to keep alive. Used by the stale-connection-retry test below: a real
/// `http.Server` cannot be made to behave this uncooperatively (it always
/// advertises `Connection: close` before ending a connection), so this
/// fakes the origin at the raw-socket level instead, the same plumbing
/// (`net.Stream.reader`/`.writer`, `h1.readHead`) `Client`/`Server` both
/// build on.
fn staleConnOrigin(io: std.Io, listener: *net.Server, hung_up: *std.atomic.Value(bool)) void {
    const s1 = listener.accept(io) catch return;
    {
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var sr = s1.reader(io, &rbuf);
        var sw = s1.writer(io, &wbuf);
        var head_buf: [1024]u8 = undefined;
        _ = h1.readHead(&sr.interface, &head_buf) catch {};
        sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch {};
        sw.interface.flush() catch {};
    }
    s1.close(io); // hang up — the client has no idea yet, it is not reading right now
    hung_up.store(true, .release);

    // The client's redial after it notices the first connection went stale.
    const s2 = listener.accept(io) catch return;
    var rbuf: [1024]u8 = undefined;
    var wbuf: [1024]u8 = undefined;
    var sr = s2.reader(io, &rbuf);
    var sw = s2.writer(io, &wbuf);
    var head_buf: [1024]u8 = undefined;
    _ = h1.readHead(&sr.interface, &head_buf) catch {};
    sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch {};
    sw.interface.flush() catch {};
    s2.close(io);
}

test "pool: a stale reused connection (peer already closed it) is retried once transparently" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var vt: std.Io.VTable = undefined;
    const io = ioWithoutBatch(threaded.io(), &vt);

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("stale-conn test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var hung_up = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, staleConnOrigin, .{ io, &listener, &hung_up });
    defer thread.join();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var res1 = try client.request(.get, url, .{});
    drainAndDeinit(&res1);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    // Wait until the origin has actually hung up on connection #1 — avoids
    // a timing race against the assertions below (the pool doesn't need to
    // be told; it still believes the connection is good, exactly the
    // scenario the retry exists for).
    while (!hung_up.load(.acquire)) std.atomic.spinLoopHint();

    // The pool hands back the now-dead connection; the write and/or
    // response-head read against it fails in a way `isStaleConnError`
    // recognizes, and `request` transparently redials and resends against
    // the origin's second accepted connection — the caller never sees an
    // error.
    var res2 = try client.request(.get, url, .{});
    defer res2.deinit();
    try testing.expectEqual(@as(u16, 200), res2.status);
    const body = try res2.readAllAlloc(testing.allocator, 64);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("ok", body);
    try testing.expectEqual(@as(usize, 2), client.dialCount()); // original dial + the retry's redial
}

/// An origin for the "two stale pooled connections" retry tests: it answers
/// two connections that are open at the same time (so both end up idle in the
/// client's pool), hangs up on both, then answers one more -- the retry's
/// fresh dial. `release` wakes a run that is still waiting in `accept`.
const StaleTwoOrigin = struct {
    io: std.Io,
    listener: *net.Server,
    hung_up: std.atomic.Value(bool) = .init(false),
    stop: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),

    fn answer(o: *StaleTwoOrigin, s: net.Stream) void {
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var sr = s.reader(o.io, &rbuf);
        var sw = s.writer(o.io, &wbuf);
        var head_buf: [1024]u8 = undefined;
        _ = h1.readHead(&sr.interface, &head_buf) catch {};
        sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch {};
        sw.interface.flush() catch {};
    }

    fn run(o: *StaleTwoOrigin) void {
        defer o.done.store(true, .release);
        const s1 = o.listener.accept(o.io) catch return;
        o.answer(s1);
        const s2 = o.listener.accept(o.io) catch {
            s1.close(o.io);
            return;
        };
        o.answer(s2);
        s1.close(o.io);
        s2.close(o.io);
        o.hung_up.store(true, .release);
        const s3 = o.listener.accept(o.io) catch return;
        defer s3.close(o.io);
        if (o.stop.load(.acquire)) return;
        o.answer(s3);
    }

    fn release(o: *StaleTwoOrigin, port: u16) void {
        o.stop.store(true, .release);
        const addr = net.IpAddress.parse("127.0.0.1", port) catch return;
        while (!o.done.load(.acquire)) {
            if (addr.connect(o.io, .{ .mode = .stream })) |s| s.close(o.io) else |_| return;
            std.Thread.yield() catch {};
        }
    }
};

/// Both pooled connections of the origin are stale. The retry of a failed
/// exchange on the first must dial FRESH (`take_idle` false): taking the
/// other idle connection would hit a second dead one, and the one-shot retry
/// has no second retry.
fn expectStaleRetryDialsFresh(comptime plain: bool) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var vt: std.Io.VTable = undefined;
    const io = ioWithoutBatch(threaded.io(), &vt);

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("two stale pooled connections test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var origin: StaleTwoOrigin = .{ .io = io, .listener = &listener };
    const thread = try std.Thread.spawn(.{}, StaleTwoOrigin.run, .{&origin});
    defer {
        origin.release(port);
        thread.join();
    }

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    const send = if (plain) Client.requestPlain else Client.request;

    // Two exchanges in flight at once: two dials, and both connections go
    // back to the pool.
    var r1 = try send(&client, .get, url, .{});
    var r2 = try send(&client, .get, url, .{});
    drainAndDeinit(&r1);
    drainAndDeinit(&r2);
    try testing.expectEqual(@as(usize, 2), client.dialCount());
    try testing.expectEqual(@as(usize, 2), client.poolIdleCount());

    while (!origin.hung_up.load(.acquire)) std.atomic.spinLoopHint();

    var r3 = try send(&client, .get, url, .{});
    defer r3.deinit();
    try testing.expectEqual(@as(u16, 200), r3.status);
    const body = try r3.readAllAlloc(gpa, 64);
    defer gpa.free(body);
    try testing.expectEqualStrings("ok", body);
    try testing.expectEqual(@as(usize, 3), client.dialCount()); // the retry dialed, it did not take the other stale one
}

test "pool: with two stale pooled connections the retry dials a fresh one (request)" {
    try expectStaleRetryDialsFresh(false);
}

test "pool: with two stale pooled connections the retry dials a fresh one (requestPlain)" {
    try expectStaleRetryDialsFresh(true);
}

/// Same shape as `staleConnOrigin` but deliberately does NOT accept a second
/// connection: the test closes the listener right after this returns, so the
/// stale-connection retry's redial has nowhere to connect and must fail.
fn staleConnNoRedialOrigin(io: std.Io, listener: *net.Server, hung_up: *std.atomic.Value(bool)) void {
    const s1 = listener.accept(io) catch return;
    {
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var sr = s1.reader(io, &rbuf);
        var sw = s1.writer(io, &wbuf);
        var head_buf: [1024]u8 = undefined;
        _ = h1.readHead(&sr.interface, &head_buf) catch {};
        sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch {};
        sw.interface.flush() catch {};
    }
    s1.close(io);
    hung_up.store(true, .release);
}

/// Same as `staleConnNoRedialOrigin`, but closes with a hard RST
/// (`SO_LINGER{onoff=1,linger=0}`) instead of a graceful FIN.
/// `requestStreaming`'s stale-conn retry triggers off a failed WRITE (it
/// never reads a response before deciding to retry) — a plain FIN close only
/// fails the pooled connection's *next read*, since a single write into an
/// already-half-closed socket is typically still accepted into the local
/// send buffer without error. Forcing RST makes the pooled connection's next
/// write genuinely fail, which is what this test needs to reach the retry
/// path at all.
fn staleConnRstNoRedialOrigin(io: std.Io, listener: *net.Server, hung_up: *std.atomic.Value(bool)) void {
    const s1 = listener.accept(io) catch return;
    {
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var sr = s1.reader(io, &rbuf);
        var sw = s1.writer(io, &wbuf);
        var head_buf: [1024]u8 = undefined;
        _ = h1.readHead(&sr.interface, &head_buf) catch {};
        sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch {};
        sw.interface.flush() catch {};
    }
    const l = std.posix.linger{ .onoff = 1, .linger = 0 };
    std.posix.setsockopt(s1.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.LINGER, std.mem.asBytes(&l)) catch {};
    s1.close(io);
    hung_up.store(true, .release);
}

// Regression test for the double-free `requestInner`/`requestStreaming` had
// in their stale-connection retry: `errdefer conn.destroy()` stayed armed
// across the explicit `conn.destroy()` that precedes the redial, so a
// redial failure (this test forces one by closing the listener before the
// retry) freed the same `conn` a second time. Before the fix this crashed
// under `testing.allocator`'s double-free detector instead of returning
// `error.ConnectFailed`.
test "pool: stale-conn retry whose redial ALSO fails does not double-free conn" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var vt: std.Io.VTable = undefined;
    const io = ioWithoutBatch(threaded.io(), &vt);

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("stale-conn redial-fail test listen failed ({t})", .{err});
    };

    const port = listener.socket.address.getPort();
    var hung_up = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, staleConnNoRedialOrigin, .{ io, &listener, &hung_up });

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    var res1 = try client.request(.get, url, .{});
    drainAndDeinit(&res1);
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    while (!hung_up.load(.acquire)) std.atomic.spinLoopHint();
    thread.join();

    // Close the listening socket entirely — nothing is left to accept the
    // retry's redial, so it fails with `error.ConnectFailed` instead of
    // succeeding the way the sibling test above exercises.
    listener.deinit(io);

    try testing.expectError(error.ConnectFailed, client.request(.get, url, .{}));
}

// `requestStreaming` has the byte-identical stale-retry shape as
// `requestInner` above (`conn.destroy(); conn = try c.dialConn(url);` under
// what used to be a bare `errdefer conn.destroy()`), fixed with the same
// `owned` idiom. This is its regression test.
test "pool: requestStreaming's stale-conn retry whose redial ALSO fails does not double-free conn" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var vt: std.Io.VTable = undefined;
    const io = ioWithoutBatch(threaded.io(), &vt);

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("requestStreaming redial-fail test listen failed ({t})", .{err});
    };

    const port = listener.socket.address.getPort();
    var hung_up = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, staleConnRstNoRedialOrigin, .{ io, &listener, &hung_up });

    // A tiny `write_buffer_size` forces `writeRequestHead`'s buffered writer
    // to drain (an actual `write(2)`) partway through the request line —
    // otherwise the whole head (well under the 4KB default buffer) never
    // touches the socket until some later flush, and the RST above would
    // never be observed at this call at all.
    var client = Client.init(io, testing.allocator, .{ .write_buffer_size = 8 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});

    // Populate the pool via an ordinary GET against the same origin
    // (`staleConnRstNoRedialOrigin` answers any request the same way).
    var res1 = try client.request(.get, url, .{});
    drainAndDeinit(&res1);
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    while (!hung_up.load(.acquire)) std.atomic.spinLoopHint();
    thread.join();
    listener.deinit(io);

    try testing.expectError(error.ConnectFailed, client.requestStreaming(.put, url, .{}, 0));
}

test "pool: max_idle_per_host and max_idle_total cap eviction (oldest first)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // A bare listener is enough: `dialConn` only needs the TCP handshake to
    // complete, which the kernel does from its accept backlog even before
    // `accept()` is ever called — no need for a serving loop at all for
    // this bookkeeping-only test.
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("pool cap test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var url_buf: [64]u8 = undefined;
    const url = try http.Url.parse(try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port}));

    // Per-host cap: releasing a 3rd idle connection for the same origin
    // evicts the oldest (lowest `idle_since_ms`) of the first two.
    {
        var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_idle_per_host = 2, .max_idle_total = 100 } });
        defer client.deinit();
        const c0 = try client.dialConn(url, false, &.{});
        const c1 = try client.dialConn(url, false, &.{});
        const c2 = try client.dialConn(url, false, &.{});
        client.pool.release(c0, 100);
        client.pool.release(c1, 200);
        try testing.expectEqual(@as(usize, 2), client.poolIdleCount());
        client.pool.release(c2, 300); // 3rd for this origin, cap = 2
        try testing.expectEqual(@as(usize, 2), client.poolIdleCount());
    }

    // Total cap: same shape, but the cap that binds is the pool-wide one.
    {
        var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_idle_per_host = 100, .max_idle_total = 2 } });
        defer client.deinit();
        const c0 = try client.dialConn(url, false, &.{});
        const c1 = try client.dialConn(url, false, &.{});
        const c2 = try client.dialConn(url, false, &.{});
        client.pool.release(c0, 100);
        client.pool.release(c1, 200);
        try testing.expectEqual(@as(usize, 2), client.poolIdleCount());
        client.pool.release(c2, 300);
        try testing.expectEqual(@as(usize, 2), client.poolIdleCount());
    }
}

test "pool: idle_timeout_ms reaping via sweep" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("pool sweep test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var url_buf: [64]u8 = undefined;
    const url = try http.Url.parse(try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port}));

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .idle_timeout_ms = 100 } });
    defer client.deinit();

    const conn = try client.dialConn(url, false, &.{});
    client.pool.release(conn, 0); // idle_since_ms = 0
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    client.pool.sweep(50); // age 50ms <= 100ms: not stale yet
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());

    client.pool.sweep(150); // age 150ms > 100ms: reaped
    try testing.expectEqual(@as(usize, 0), client.poolIdleCount());
}

test "pool: concurrent acquire/release from many threads is leak-free and race-free" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("pool concurrency test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_idle_per_host = 8, .max_idle_total = 8 } });
    defer client.deinit();

    var url_buf: [64]u8 = undefined;
    const url = try http.Url.parse(try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port}));

    const n_threads = 8;
    const iters = 200;

    const Worker = struct {
        fn run(c: *Client, u: http.Url, tid: usize) void {
            // Each thread only ever holds ONE connection object at a time —
            // exclusively either checked out (this thread's local `conn`)
            // or parked in the pool between `release` and the next
            // `acquire` — so there is never a concurrent touch of the same
            // `*Conn` from two threads; only the pool's own bookkeeping is
            // contended, which is exactly what this test exercises.
            var conn = c.dialConn(u, false, &.{}) catch return;
            var now: i64 = @intCast(tid * 1_000_000);
            for (0..iters) |_| {
                c.pool.release(conn, now);
                now += 1;
                conn = c.pool.acquire(u.scheme, u.host, u.port, now, false, &.{}) orelse (c.dialConn(u, false, &.{}) catch return);
            }
            conn.destroy();
        }
    };

    var threads: [n_threads]std.Thread = undefined;
    for (0..n_threads) |i| threads[i] = try std.Thread.spawn(.{}, Worker.run, .{ &client, url, i });
    for (threads) |t| t.join();

    // Whatever is left idle is freed by `client.deinit()` (deferred above);
    // `testing.allocator` catches any leak or double-free across the whole
    // run.
    try testing.expect(client.poolIdleCount() <= 8);
}

/// A loopback listener nobody accepts on: connects still complete (the
/// kernel's backlog), which is all `checkoutConn`'s slot accounting needs.
fn capTestListener(io: std.Io) !struct { net.Server, http.Url } {
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err|
        return testkit.loopbackSkip("max_conns_per_host test listen failed ({t})", .{err});
    errdefer listener.deinit(io);
    const url: http.Url = .{ .scheme = .http, .host = "127.0.0.1", .port = listener.socket.address.getPort(), .path = "/", .query = "" };
    return .{ listener, url };
}

fn deadlineIn(io: std.Io, ms: i64) std.Io.Clock.Timestamp {
    return .fromNow(io, .{ .raw = .fromMilliseconds(ms), .clock = .awake });
}

test "max_conns_per_host: at the cap a checkout waits, takes a pooled connection, times out" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var listener, const url = try capTestListener(io);
    defer listener.deinit(io);

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_conns_per_host = 2 } });
    defer client.deinit();
    var reused = false;
    const a = try client.acquireConn(url, &reused, null, false, &.{});
    const b = try client.acquireConn(url, &reused, null, false, &.{});
    try testing.expect(a.holds_slot and b.holds_slot);
    try testing.expectEqual(@as(usize, 2), client.dialCount());

    // Third: nothing idle, no slot — the budget runs out, nothing dialed.
    try testing.expectError(error.Timeout, client.acquireConn(url, &reused, deadlineIn(io, 30), false, &.{}));
    try testing.expectEqual(@as(usize, 2), client.dialCount());
    try testing.expectEqual(@as(u32, 0), client.pool.waiters.load(.monotonic));

    // A connection back in the pool is the third request's.
    client.pool.release(a, client.nowMs());
    const c = try client.acquireConn(url, &reused, deadlineIn(io, 1000), false, &.{});
    try testing.expect(reused and c == a);
    try testing.expectEqual(@as(usize, 2), client.dialCount());

    // Another origin (port) has its own cap.
    var listener2, const other = try capTestListener(io);
    defer listener2.deinit(io);
    const d = try client.acquireConn(other, &reused, deadlineIn(io, 1000), false, &.{});
    d.destroy();

    b.destroy();
    c.destroy();
    try testing.expectEqual(@as(usize, 0), client.pool.slots.items.len);
}

test "max_conns_per_host: a parked waiter dials when a connection closes" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var listener, const url = try capTestListener(io);
    defer listener.deinit(io);

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false, .max_conns_per_host = 1 } });
    defer client.deinit();
    var reused = false;
    const a = try client.acquireConn(url, &reused, null, false, &.{});

    const Waiter = struct {
        got: ?*Conn = null,
        err: ?Error = null,
        fn run(w: *@This(), cl: *Client, u: http.Url) void {
            var r = false;
            w.got = cl.acquireConn(u, &r, null, false, &.{}) catch |e| {
                w.err = e;
                return;
            };
        }
    };
    var w: Waiter = .{};
    const t = try std.Thread.spawn(.{}, Waiter.run, .{ &w, &client, url });
    // Parked (no deadline) before the close, so the wake is what frees it.
    var spins: usize = 0;
    while (client.pool.waiters.load(.acquire) == 0) : (spins += 1) {
        if (spins > 5000) break;
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const parked = client.pool.waiters.load(.acquire) == 1;
    a.destroy();
    t.join();
    try testing.expect(parked);
    try testing.expectEqual(@as(?Error, null), w.err);
    try testing.expectEqual(@as(usize, 2), client.dialCount());
    w.got.?.destroy();
}

test "max_conns_per_host: a fresh redial at the cap evicts the origin's idle connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var listener, const url = try capTestListener(io);
    defer listener.deinit(io);

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_conns_per_host = 2 } });
    defer client.deinit();
    var reused = false;
    const a = try client.acquireConn(url, &reused, null, false, &.{});
    const b = try client.acquireConn(url, &reused, null, false, &.{});
    client.pool.release(b, client.nowMs());
    // `a` went stale: the retry destroys it and wants a FRESH dial; even
    // with `b` idle that must not wait (and must not hand `b` out).
    a.destroy();
    const a2 = try client.checkoutConn(url, &reused, deadlineIn(io, 1000), false, false, &.{}, dialConn);
    try testing.expect(!reused and a2 != b);
    // Now at the cap with `b` idle: the fresh dial takes over its slot.
    const c = try client.checkoutConn(url, &reused, deadlineIn(io, 1000), false, false, &.{}, dialConn);
    try testing.expect(!reused);
    try testing.expectEqual(@as(usize, 0), client.poolIdleCount());
    try testing.expectEqual(@as(usize, 4), client.dialCount());
    try testing.expectEqual(@as(u16, 2), client.pool.slots.items[0].n);
    a2.destroy();
    c.destroy();
    try testing.expectEqual(@as(usize, 0), client.pool.slots.items.len);
}

test "max_conns_per_host: a failed dial gives its slot back" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A port that was listening a moment ago: connects are refused.
    var listener, const url = try capTestListener(io);
    listener.deinit(io);

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_conns_per_host = 1 } });
    defer client.deinit();
    var reused = false;
    for (0..3) |_| try testing.expectError(error.ConnectFailed, client.acquireConn(url, &reused, deadlineIn(io, 1000), false, &.{}));
    try testing.expectEqual(@as(usize, 0), client.pool.slots.items.len);
}

test "max_conns_per_host: N+1 concurrent requests, N connections (Go MaxConnsPerHost)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();

    var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_conns_per_host = 2 } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{server.boundAddress().getPort()});

    const Worker = struct {
        fn run(cl: *Client, u: []const u8, failures: *std.atomic.Value(u32)) void {
            for (0..20) |_| {
                var res = cl.request(.get, u, .{}) catch {
                    _ = failures.fetchAdd(1, .monotonic);
                    return;
                };
                drainAndDeinit(&res);
            }
        }
    };
    var failures: std.atomic.Value(u32) = .init(0);
    var threads: [6]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Worker.run, .{ &client, url, &failures });
    for (threads) |t| t.join();
    try testing.expectEqual(@as(u32, 0), failures.load(.monotonic));
    try testing.expect(client.dialCount() <= 2);
}

test "max_conns_per_host: a request waiting for a slot ends at total_timeout_ms" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{server.boundAddress().getPort()});

    // Bounded by cancelation (`runBounded`) and, inline, by the deadline
    // the wait itself carries.
    for ([_]bool{ false, true }) |inline_blocking| {
        var client = Client.init(io, testing.allocator, .{
            .total_timeout_ms = 100,
            .inline_blocking = inline_blocking,
            .pool = .{ .max_conns_per_host = 1 },
        });
        defer client.deinit();
        var held = try client.request(.get, url, .{}); // body unread: holds the slot
        try testing.expectError(error.Timeout, client.request(.get, url, .{}));
        try testing.expectError(error.Timeout, client.requestPlain(.get, url, .{}));
        drainAndDeinit(&held);
        var again = try client.request(.get, url, .{});
        drainAndDeinit(&again);
        try testing.expectEqual(@as(usize, 1), client.dialCount());
    }
}

test "runBounded: inline_only takes the caller's-thread path without starting a task" {
    const Probe = struct {
        var ran: bool = false;
        fn f() error{ Nope, Timeout, Canceled }!u8 {
            ran = true;
            return 7;
        }
    };
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    try testing.expectError(error.ConcurrencyUnavailable, runBounded(io, true, null, Probe.f, .{}));
    try testing.expect(!Probe.ran);
    try testing.expectEqual(@as(u8, 7), try runBounded(io, false, null, Probe.f, .{}));
    try testing.expect(Probe.ran);
}

/// A `std.Io.Threaded` whose every task start -- `async`, `concurrent`,
/// `groupAsync`, `groupConcurrent` -- is counted and then done as usual:
/// "did this work stay on the calling thread" as a number.
const TaskCountingIo = struct {
    var inner: *const std.Io.VTable = undefined;
    var starts: std.atomic.Value(usize) = .init(0);

    fn wrap(threaded: *std.Io.Threaded, vtable: *std.Io.VTable) std.Io {
        const io = threaded.io();
        inner = io.vtable;
        vtable.* = io.vtable.*;
        vtable.async = async_;
        vtable.concurrent = concurrent;
        vtable.groupAsync = groupAsync;
        vtable.groupConcurrent = groupConcurrent;
        starts.store(0, .monotonic);
        return .{ .userdata = io.userdata, .vtable = vtable };
    }
    fn async_(ud: ?*anyopaque, r: []u8, ra: std.mem.Alignment, ctx: []const u8, ca: std.mem.Alignment, start: *const fn (*const anyopaque, *anyopaque) void) ?*std.Io.AnyFuture {
        _ = starts.fetchAdd(1, .monotonic);
        return inner.async(ud, r, ra, ctx, ca, start);
    }
    fn concurrent(ud: ?*anyopaque, rl: usize, ra: std.mem.Alignment, ctx: []const u8, ca: std.mem.Alignment, start: *const fn (*const anyopaque, *anyopaque) void) std.Io.ConcurrentError!*std.Io.AnyFuture {
        _ = starts.fetchAdd(1, .monotonic);
        return inner.concurrent(ud, rl, ra, ctx, ca, start);
    }
    fn groupAsync(ud: ?*anyopaque, g: *std.Io.Group, ctx: []const u8, ca: std.mem.Alignment, start: *const fn (*const anyopaque) void) void {
        _ = starts.fetchAdd(1, .monotonic);
        inner.groupAsync(ud, g, ctx, ca, start);
    }
    fn groupConcurrent(ud: ?*anyopaque, g: *std.Io.Group, ctx: []const u8, ca: std.mem.Alignment, start: *const fn (*const anyopaque) void) std.Io.ConcurrentError!void {
        _ = starts.fetchAdd(1, .monotonic);
        return inner.groupConcurrent(ud, g, ctx, ca, start);
    }
};

test "inline_blocking: resolving and connecting a host name starts no task on the Io" {
    // the web-server consumer's jwks probe (2026-09-28): with `inline_blocking`, a Landlocked
    // thread still resolved a name it had no grant for, because std's
    // `HostName.connect` runs the lookup and the connects as tasks. Counted
    // here instead of sandboxed: zero task starts is "all on this thread".
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var vtable: std.Io.VTable = undefined;
    const io = TaskCountingIo.wrap(&threaded, &vtable);

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var url_buf: [64]u8 = undefined;
    // "localhost" is a NAME (it goes through the resolver), and on most hosts
    // it resolves to ::1 first, where nothing listens: the one-at-a-time
    // fallback to 127.0.0.1 is exercised too.
    const url = try http.Url.parse(try std.mem.print(&url_buf, "http://localhost:{d}/", .{port}));

    var inline_client = Client.init(io, testing.allocator, .{ .inline_blocking = true });
    defer inline_client.deinit();
    TaskCountingIo.starts.store(0, .monotonic);
    const s = try inline_client.connectStream(url);
    s.close(io);
    try testing.expectEqual(@as(usize, 0), TaskCountingIo.starts.load(.monotonic));

    // Control: without it, the same connect does start tasks -- so the zero
    // above is the option's doing, not a counter that never counts.
    var pooled = Client.init(io, testing.allocator, .{});
    defer pooled.deinit();
    TaskCountingIo.starts.store(0, .monotonic);
    const s2 = try pooled.connectStream(url);
    s2.close(io);
    try testing.expect(TaskCountingIo.starts.load(.monotonic) > 0);
}

test "CaBundle: shared by two clients, loaded once, never freed by a client" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var ca: CaBundle = .{};
    defer ca.deinit(testing.allocator);
    var a = Client.init(io, testing.allocator, .{ .shared_ca = &ca });
    var b = Client.init(io, testing.allocator, .{ .shared_ca = &ca });
    a.loadCaBundle() catch |err| switch (err) {
        // A host without a readable system store: nothing to share.
        error.CertificateBundleLoadFailure => {
            a.deinit();
            b.deinit();
            return error.SkipZigTest;
        },
        else => return err,
    };
    try testing.expect(ca.scanned);
    try testing.expect(!a.ca_scanned and !b.ca_scanned); // neither loaded its own
    const n = ca.bundle.map.count();
    try b.loadCaBundle(); // already loaded: a no-op
    try testing.expectEqual(n, ca.bundle.map.count());
    a.deinit();
    b.deinit();
    // `ca` is still intact here and freed by its owner (the defer above);
    // a client freeing it would double-free under testing.allocator.
    try testing.expect(ca.scanned);
}

// ── outbound proxy (Options.proxy) ──────────────────────────────────────────

/// A proxy that answers one connection: records the request head, writes
/// `answer`, then records the first bytes the client sends after it (the
/// TLS ClientHello once a CONNECT tunnel is up) until the client hangs up.
const ProxyPeer = struct {
    io: std.Io,
    listener: *net.Server,
    answer: []const u8,
    head: [1024]u8 = undefined,
    head_len: usize = 0,
    after: [8]u8 = undefined,
    after_len: usize = 0,

    fn run(p: *ProxyPeer) void {
        const s = p.listener.accept(p.io) catch return;
        defer s.close(p.io);
        var rbuf: [2048]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var head_buf: [1024]u8 = undefined;
        const head = h1.readHead(&sr.interface, &head_buf) catch return;
        @memcpy(p.head[0..head.len], head);
        p.head_len = head.len;
        var wbuf: [256]u8 = undefined;
        var sw = s.writer(p.io, &wbuf);
        sw.interface.writeAll(p.answer) catch return;
        sw.interface.flush() catch return;
        p.after_len = sr.interface.readSliceShort(&p.after) catch 0;
    }

    fn recorded(p: *const ProxyPeer) []const u8 {
        return p.head[0..p.head_len];
    }
};

fn proxyText(buf: []u8, comptime fmt: []const u8, port: u16) []const u8 {
    return std.mem.print(buf, fmt, .{port}) catch unreachable;
}

test "proxy: an http:// request goes to the proxy in absolute form, with the proxy's Basic credentials" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    inline for (.{ false, true }) |plain| {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| {
            return testkit.loopbackSkip("proxy test listen failed ({t})", .{err});
        };
        defer listener.deinit(io);
        var peer: ProxyPeer = .{ .io = io, .listener = &listener, .answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" };
        const thread = try std.Thread.spawn(.{}, ProxyPeer.run, .{&peer});

        var pbuf: [64]u8 = undefined;
        var client = Client.init(io, testing.allocator, .{
            .pool = .{ .enabled = false },
            // The origin is never resolved: the proxy is what gets dialed.
            .proxy = .{ .http = proxyText(&pbuf, "http://user:pw@127.0.0.1:{d}", listener.socket.address.getPort()) },
        });
        defer client.deinit();
        {
            var res = if (plain)
                try client.requestPlain(.get, "http://origin.test:8080/a?b=1", .{ .headers = &.{.{ .name = "Proxy-Authorization", .value = "Basic Y2FsbGVy" }} })
            else
                try client.request(.get, "http://origin.test:8080/a?b=1", .{});
            defer res.deinit();
            try testing.expectEqual(@as(u16, 200), res.status);
            const body = try res.readAllAlloc(testing.allocator, 64);
            defer testing.allocator.free(body);
            try testing.expectEqualStrings("ok", body);
        }
        thread.join();
        // Absolute-form target (RFC 9112 §3.2.2), Host still the origin, the
        // configured credentials (user:pw), and not the caller's own.
        try testing.expect(std.mem.startsWith(u8, peer.recorded(), "GET http://origin.test:8080/a?b=1 HTTP/1.1\r\n" ++
            "Host: origin.test:8080\r\nProxy-Authorization: Basic dXNlcjpwdw==\r\n"));
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, peer.recorded(), "Proxy-Authorization"));
        try testing.expectEqual(@as(usize, 1), client.dialCount());
    }
}

test "proxy: an https:// request opens a CONNECT tunnel and starts TLS to the origin inside it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("proxy test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    var peer: ProxyPeer = .{ .io = io, .listener = &listener, .answer = "HTTP/1.1 200 Connection established\r\n\r\n" };
    const thread = try std.Thread.spawn(.{}, ProxyPeer.run, .{&peer});

    var pbuf: [64]u8 = undefined;
    var client = Client.init(io, testing.allocator, .{
        .pool = .{ .enabled = false },
        .tls = .{ .verify = .insecure_no_verify },
        .proxy = .{ .https = proxyText(&pbuf, "127.0.0.1:{d}", listener.socket.address.getPort()) },
    });
    defer client.deinit();
    // The peer reads the start of the handshake and hangs up: the request
    // fails, but only after the tunnel carried the ClientHello.
    try testing.expect(std.meta.isError(client.request(.get, "https://origin.test/x", .{})));
    thread.join();
    try testing.expectEqualStrings("CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n", peer.recorded());
    try testing.expect(peer.after_len >= 2);
    try testing.expectEqual(@as(u8, 0x16), peer.after[0]); // TLS handshake record
    try testing.expectEqual(@as(u8, 0x03), peer.after[1]);
}

test "proxy: a CONNECT refused by the proxy is ProxyRefused, and nothing follows it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("proxy test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    var peer: ProxyPeer = .{ .io = io, .listener = &listener, .answer = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n" };
    const thread = try std.Thread.spawn(.{}, ProxyPeer.run, .{&peer});

    var pbuf: [64]u8 = undefined;
    var client = Client.init(io, testing.allocator, .{
        .pool = .{ .enabled = false },
        .tls = .{ .verify = .insecure_no_verify },
        .proxy = .{ .https = proxyText(&pbuf, "http://a:b@127.0.0.1:{d}", listener.socket.address.getPort()) },
    });
    defer client.deinit();
    try testing.expectError(error.ProxyRefused, client.request(.get, "https://origin.test:8443/", .{}));
    thread.join();
    try testing.expectEqualStrings("CONNECT origin.test:8443 HTTP/1.1\r\nHost: origin.test:8443\r\n" ++
        "Proxy-Authorization: Basic YTpi\r\n", peer.recorded());
    try testing.expectEqual(@as(usize, 0), peer.after_len);
}

test "proxy: an unusable proxy setting is BadProxy before any dial, never a direct connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]Proxy{
        .{ .http = "socks5://127.0.0.1:1080" },
        .{ .http = "proxy host:1" },
        .{ .http = "127.0.0.1:99999" },
        .{ .http = "127.0.0.1:3128", .cgi = true },
    }) |proxy| {
        var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false }, .proxy = proxy });
        defer client.deinit();
        try testing.expectError(error.BadProxy, client.requestPlain(.get, "http://origin.test/", .{}));
        try testing.expectError(error.BadProxy, client.request(.get, "http://origin.test/", .{}));
        try testing.expectEqual(@as(usize, 0), client.dialCount());
    }
}

// ── cookie jar (Options.cookie_jar) ─────────────────────────────────────────

/// Answers `answers.len` connections in turn, recording each request head.
const ScriptedPeer = struct {
    io: std.Io,
    listener: *net.Server,
    answers: []const []const u8,
    heads: [4][1024]u8 = undefined,
    head_lens: [4]usize = @splat(0),

    fn run(p: *ScriptedPeer) void {
        for (p.answers, 0..) |answer, n| {
            const s = p.listener.accept(p.io) catch return;
            defer s.close(p.io);
            var rbuf: [2048]u8 = undefined;
            var sr = s.reader(p.io, &rbuf);
            var head_buf: [1024]u8 = undefined;
            const got = h1.readHead(&sr.interface, &head_buf) catch return;
            @memcpy(p.heads[n][0..got.len], got);
            p.head_lens[n] = got.len;
            var wbuf: [512]u8 = undefined;
            var sw = s.writer(p.io, &wbuf);
            sw.interface.writeAll(answer) catch return;
            sw.interface.flush() catch return;
        }
    }

    fn head(p: *const ScriptedPeer, n: usize) []const u8 {
        return p.heads[n][0..p.head_lens[n]];
    }
};

/// A jar that remembers the last `Set-Cookie` value it was handed, with the
/// path it came from, and sends it back as is.
const EchoJar = struct {
    value: [64]u8 = undefined,
    len: usize = 0,
    stored_from: [64]u8 = undefined,
    stored_from_len: usize = 0,
    stores: usize = 0,

    fn jar(e: *EchoJar) CookieJar {
        return .{ .ctx = e, .write_cookies = write, .store = store };
    }

    fn write(ctx: *anyopaque, url: http.Url, w: *std.Io.Writer, prefix: []const u8) std.Io.Writer.Error!bool {
        _ = url;
        const e: *EchoJar = @ptrCast(@alignCast(ctx));
        if (e.len == 0) return false;
        try w.writeAll(prefix);
        try w.writeAll(e.value[0..e.len]);
        return true;
    }

    fn store(ctx: *anyopaque, url: http.Url, head: *const h1.ResponseHead) void {
        const e: *EchoJar = @ptrCast(@alignCast(ctx));
        e.stores += 1;
        const v = head.header("set-cookie") orelse return;
        @memcpy(e.value[0..v.len], v);
        e.len = v.len;
        @memcpy(e.stored_from[0..url.path.len], url.path);
        e.stored_from_len = url.path.len;
    }
};

test "cookie jar: a cookie set on a redirect rides the next hop, after the caller's own Cookie" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    inline for (.{ false, true }) |plain| {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| {
            return testkit.loopbackSkip("cookie jar test listen failed ({t})", .{err});
        };
        defer listener.deinit(io);
        var peer: ScriptedPeer = .{ .io = io, .listener = &listener, .answers = &.{
            "HTTP/1.1 302 Found\r\nLocation: /home\r\nSet-Cookie: sid=42\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        } };
        const thread = try std.Thread.spawn(.{}, ScriptedPeer.run, .{&peer});

        var echo: EchoJar = .{};
        var client = Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false }, .cookie_jar = echo.jar() });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url_text = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/login", .{listener.socket.address.getPort()});
        const opts: RequestOptions = .{ .headers = &.{.{ .name = "Cookie", .value = "mine=1" }} };
        {
            var res = if (plain) try client.requestPlain(.get, url_text, opts) else try client.request(.get, url_text, opts);
            defer res.deinit();
            try testing.expectEqual(@as(u16, 200), res.status);
        }
        thread.join();
        // The jar saw both responses; the cookie came from the 302 at /login.
        try testing.expectEqual(@as(usize, 2), echo.stores);
        try testing.expectEqualStrings("/login", echo.stored_from[0..echo.stored_from_len]);
        // Hop 1: only the caller's cookie (the jar was empty). Hop 2: one
        // Cookie field, the caller's first, the jar's appended.
        try testing.expect(std.mem.find(u8, peer.head(0), "Cookie: mine=1\r\n") != null);
        try testing.expect(std.mem.find(u8, peer.head(1), "Cookie: mine=1; sid=42\r\n") != null);
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, peer.head(1), "Cookie:"));
    }
}

test "cookie jar: without a caller Cookie the jar writes its own field, and nothing when empty" {
    var buf: [512]u8 = undefined;
    var echo: EchoJar = .{};
    const url = try http.Url.parse("http://h.test/x");
    var w: std.Io.Writer = .fixed(&buf);
    try writeRequestHeadVia(&w, null, echo.jar(), .get, "", url, &.{}, "a", .none, false, true, false);
    try testing.expect(std.mem.find(u8, w.buffered(), "Cookie") == null);
    @memcpy(echo.value[0..3], "k=v");
    echo.len = 3;
    w = .fixed(&buf);
    try writeRequestHeadVia(&w, null, echo.jar(), .get, "", url, &.{}, "a", .none, false, true, false);
    try testing.expect(std.mem.find(u8, w.buffered(), "\r\nCookie: k=v\r\n") != null);
}

// ── transparent gzip (`Options.decompress`) ───────────

/// Keep-alive connections serving `answers` in order, recording each
/// request head; a `Content-Length` request body is read and dropped. When
/// the client drops a connection, the next answer goes to the next one it
/// dials. Ends when the answers run out. `release` dials it once more, so a
/// peer still waiting in `accept` after a failed assert cannot hang the join.
const KeepAlivePeer = struct {
    io: std.Io,
    listener: *net.Server,
    answers: []const []const u8,
    heads: [6][1024]u8 = undefined,
    head_lens: [6]usize = @splat(0),
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),

    fn run(p: *KeepAlivePeer) void {
        var n: usize = 0;
        while (n < p.answers.len) {
            const s = p.listener.accept(p.io) catch return;
            p.accepted.store(1, .release);
            defer s.close(p.io);
            if (p.stop.load(.acquire) != 0) return;
            p.serve(s, &n);
        }
    }

    fn serve(p: *KeepAlivePeer, s: net.Stream, n: *usize) void {
        var rbuf: [2048]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var wbuf: [4096]u8 = undefined;
        var sw = s.writer(p.io, &wbuf);
        while (n.* < p.answers.len) : (n.* += 1) {
            const answer = p.answers[n.*];
            var head_buf: [1024]u8 = undefined;
            const got = h1.readHead(&sr.interface, &head_buf) catch return;
            @memcpy(p.heads[n.*][0..got.len], got);
            p.head_lens[n.*] = got.len;
            if (std.mem.find(u8, got, "Content-Length: ")) |at| {
                const digits = got[at + "Content-Length: ".len ..];
                const len = std.fmt.parseInt(usize, digits[0 .. std.mem.findScalar(u8, digits, '\r') orelse return], 10) catch return;
                sr.interface.discardAll(len) catch return;
            }
            sw.interface.writeAll(answer) catch return;
            sw.interface.flush() catch return;
        }
    }

    fn head(p: *const KeepAlivePeer, n: usize) []const u8 {
        return p.heads[n][0..p.head_lens[n]];
    }

    fn release(p: *KeepAlivePeer, port: u16) void {
        p.stop.store(1, .release);
        const addr = net.IpAddress.parse("127.0.0.1", port) catch return;
        const s = addr.connect(p.io, .{ .mode = .stream }) catch return;
        s.close(p.io);
    }
};

/// A gzip member of `plain` from this module's own encoder.
fn testGzip(gpa: std.mem.Allocator, plain: []const u8, level: u4) ![]u8 {
    const s = try gpa.create(gzip.Scratch);
    defer gpa.destroy(s);
    var aw: std.Io.Writer.Allocating = try .initCapacity(gpa, 64);
    errdefer aw.deinit();
    const w = try s.begin(&aw.writer, level);
    try w.writeAll(plain);
    try s.finish();
    return aw.toOwnedSlice();
}

/// `HTTP/1.1 200` carrying `body` as `Content-Encoding: gzip`, framed with
/// Content-Length, or chunked in 1000-byte chunks.
fn gzipAnswer(gpa: std.mem.Allocator, body: []const u8, chunked: bool) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    try w.writeAll("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n");
    if (!chunked) {
        try w.print("Content-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    } else {
        try w.writeAll("Transfer-Encoding: chunked\r\n\r\n");
        var at: usize = 0;
        while (at < body.len) : (at += 1000) {
            const piece = body[at..@min(body.len, at + 1000)];
            try w.print("{x}\r\n{s}\r\n", .{ piece.len, piece });
        }
        try w.writeAll("0\r\n\r\n");
    }
    return aw.toOwnedSlice();
}

/// Text that compresses but still spans several decoder buffers.
fn testPlain(buf: []u8) []u8 {
    for (buf, 0..) |*b, i| b.* = "abcdefghij klmnopqrstuvwxyz\n"[(i * 7 + i / 97) % 28];
    return buf;
}

const GzipLoopback = struct {
    listener: net.Server,
    peer: KeepAlivePeer,
    thread: std.Thread,
    url_buf: [64]u8,
    url: []const u8,

    fn start(g: *GzipLoopback, io: std.Io, answers: []const []const u8, path: []const u8) !void {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        g.listener = addr.listen(io, .{}) catch |err|
            return testkit.loopbackSkip("gzip test listen failed ({t})", .{err});
        errdefer g.listener.deinit(io);
        g.peer = .{ .io = io, .listener = &g.listener, .answers = answers };
        g.url = try std.mem.print(&g.url_buf, "http://127.0.0.1:{d}{s}", .{ g.listener.socket.address.getPort(), path });
        g.thread = try std.Thread.spawn(.{}, KeepAlivePeer.run, .{&g.peer});
    }

    fn finish(g: *GzipLoopback, io: std.Io) void {
        g.peer.release(g.listener.socket.address.getPort());
        g.thread.join();
        g.listener.deinit(io);
    }
};

test "request: an extension method goes out as its token; 307 keeps it, 302 rewrites it to GET (Go)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var lb: GzipLoopback = undefined;
    try lb.start(io, &.{
        ok,
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n",
        ok,
        "HTTP/1.1 302 Found\r\nLocation: /c\r\nContent-Length: 0\r\n\r\n",
        ok,
        ok,
    }, "/");
    defer lb.finish(io);
    var client = Client.init(io, gpa, .{ .total_timeout_ms = 5000 });
    defer client.deinit();

    // A method this client cannot send is refused before any dial.
    try testing.expectError(error.InvalidHeader, client.request(.other, lb.url, .{}));
    try testing.expectError(error.InvalidHeader, client.request(.other, lb.url, .{ .method_token = "PU RGE" }));
    try testing.expectError(error.InvalidHeader, client.request(.other, lb.url, .{ .method_token = "PURGE\r\n" }));
    try testing.expectError(error.InvalidHeader, client.request(.get, lb.url, .{ .method_token = "PURGE" }));
    try testing.expectError(error.InvalidHeader, client.request(.connect, lb.url, .{}));
    try testing.expectError(error.InvalidHeader, client.requestStreaming(.other, lb.url, .{}, 0));

    for (0..3) |_| {
        var res = try client.request(.other, lb.url, .{ .method_token = "PURGE" });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
    }
    var up = try client.requestStreaming(.other, lb.url, .{ .method_token = "PROPFIND" }, 3);
    try up.writer().writeAll("abc");
    var res = try up.finish();
    res.deinit();

    const want = [_][]const u8{ "PURGE / ", "PURGE / ", "PURGE /b ", "PURGE / ", "GET /c ", "PROPFIND / " };
    for (want, 0..) |w, i| {
        errdefer std.debug.print("head {d}: {s}\n", .{ i, lb.peer.head(i) });
        try testing.expect(std.mem.startsWith(u8, lb.peer.head(i), w));
    }
}

test "gzip: decoded at levels 1/6/9, Content-Length and chunked framing, one pooled connection" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var plain_buf: [50_000]u8 = undefined;
    const plain = testPlain(&plain_buf);
    var answers: [3][]u8 = undefined;
    var made: usize = 0;
    defer for (answers[0..made]) |a| gpa.free(a);
    for ([_]u4{ 1, 6, 9 }, 0..) |level, i| {
        const gz = try testGzip(gpa, plain, level);
        defer gpa.free(gz);
        answers[i] = try gzipAnswer(gpa, gz, i == 2);
        made += 1;
    }

    var lb: GzipLoopback = undefined;
    try lb.start(io, &answers, "/");
    defer lb.finish(io);
    var client = Client.init(io, gpa, .{ .decompress = .gzip(1 << 20), .total_timeout_ms = 5000 });
    defer client.deinit();
    for (0..3) |i| {
        var res = try client.request(.get, lb.url, .{});
        defer res.deinit();
        try testing.expect(res.uncompressed);
        // Go's view: the wire coding and length are gone ...
        try testing.expectEqual(@as(?[]const u8, null), res.header("Content-Encoding"));
        try testing.expectEqual(@as(?[]const u8, null), res.header("content-length"));
        try testing.expectEqualStrings("text/plain", res.header("content-type").?);
        // ... the raw head keeps them.
        try testing.expectEqualStrings("gzip", res.head.header("content-encoding").?);
        const body = try res.readAllAlloc(gpa, 1 << 20);
        defer gpa.free(body);
        try testing.expectEqualSlices(u8, plain, body);
        _ = i;
    }
    // Every decoded body left the framing drained: no redial.
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
    try testing.expect(std.mem.find(u8, lb.peer.head(0), "\r\nAccept-Encoding: gzip\r\n") != null);
}

test "HTTP/1.1 trailers: read behind the head after the body, next response starts clean, overflow flagged" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const with_trailers = "HTTP/1.1 200 OK\r\nTrailer: X-Checksum\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "5\r\nhello\r\n0\r\nX-Checksum: c0ffee\r\nX-Other: 1\r\n\r\n";
    const without = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
    // One trailer line longer than what a 128-byte head buffer leaves.
    const big = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX-Small: s\r\nX-Sig: " ++
        (strRepeat("a", 200)) ++ "\r\n\r\n";
    var lb: GzipLoopback = undefined;
    try lb.start(io, &.{ with_trailers, without }, "/");
    defer lb.finish(io);
    var client = Client.init(io, gpa, .{ .total_timeout_ms = 5000 });
    defer client.deinit();
    {
        var res = try client.request(.get, lb.url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(?[]const u8, null), res.trailer("x-checksum"));
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("hello", body);
        try testing.expectEqualStrings("c0ffee", res.trailer("X-Checksum").?);
        try testing.expectEqualStrings("1", res.trailer("x-other").?);
        try testing.expect(!res.trailersTruncated());
        // The head is untouched by the capture behind it.
        try testing.expectEqualStrings("X-Checksum", res.header("trailer").?);
    }
    {
        var res = try client.request(.get, lb.url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("ok", body);
        try testing.expectEqual(@as(?[]const u8, null), res.trailer("x-checksum"));
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount());

    var lb2: GzipLoopback = undefined;
    try lb2.start(io, &.{ big, big }, "/");
    defer lb2.finish(io);
    var small = Client.init(io, gpa, .{ .total_timeout_ms = 5000, .max_head_bytes = 128 });
    defer small.deinit();
    {
        var res = try small.request(.get, lb2.url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("x", body);
        try testing.expectEqualStrings("s", res.trailer("x-small").?);
        try testing.expectEqual(@as(?[]const u8, null), res.trailer("x-sig"));
        try testing.expect(res.trailersTruncated());
    }
    { // The dropped line was still read off the wire: the connection pooled.
        var res = try small.request(.get, lb2.url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("x", body);
    }
    try testing.expectEqual(@as(usize, 1), small.dialCount());
}

test "Response.trailersTruncated: a head that fills max_head_bytes leaves no trailer room; only a dropped trailer line is flagged (2026-11-13)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // `max_head_bytes` == the head block (status line + fields, the closing
    // blank line is not part of it): the trailer capture buffer is empty.
    const head_block = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n";
    const no_trailers = head_block ++ "\r\n2\r\nok\r\n0\r\n\r\n";
    const dropped = head_block ++ "\r\n2\r\nok\r\n0\r\nX-A: 1\r\n\r\n";
    const sized = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var lb: GzipLoopback = undefined;
    try lb.start(io, &.{ no_trailers, dropped, sized }, "/");
    defer lb.finish(io);
    var client = Client.init(io, gpa, .{ .total_timeout_ms = 5000, .max_head_bytes = head_block.len });
    defer client.deinit();
    { // Nothing after the closing CRLF: nothing was dropped.
        var res = try client.request(.get, lb.url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("ok", body);
        try testing.expect(!res.trailersTruncated());
        try testing.expectEqual(@as(?[]const u8, null), res.trailer("x-a"));
    }
    { // A trailer line that had no room: read off the wire, dropped, flagged.
        var res = try client.request(.get, lb.url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("ok", body);
        try testing.expect(res.trailersTruncated());
        try testing.expectEqual(@as(?[]const u8, null), res.trailer("x-a"));
    }
    { // A body that is not chunked has no trailer section to truncate.
        var res = try client.request(.get, lb.url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("ok", body);
        try testing.expect(!res.trailersTruncated());
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

test "gzip: off by default — identity asked, a gzip body handed over as sent" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const gz = try testGzip(gpa, "hello", 6);
    defer gpa.free(gz);
    const answer = try gzipAnswer(gpa, gz, false);
    defer gpa.free(answer);
    var lb: GzipLoopback = undefined;
    try lb.start(io, &.{answer}, "/");
    defer lb.finish(io);
    var client = Client.init(io, gpa, .{ .total_timeout_ms = 5000 });
    defer client.deinit();
    var res = try client.request(.get, lb.url, .{});
    defer res.deinit();
    try testing.expect(!res.uncompressed);
    try testing.expectEqualStrings("gzip", res.header("content-encoding").?);
    const body = try res.readAllAlloc(gpa, 1024);
    defer gpa.free(body);
    try testing.expectEqualSlices(u8, gz, body);
    try testing.expect(std.mem.find(u8, lb.peer.head(0), "\r\nAccept-Encoding: identity\r\n") != null);
}

test "gzip: a caller Accept-Encoding, a Range, HEAD, x-gzip — not asked or not decoded" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const gz = try testGzip(gpa, "hello", 6);
    defer gpa.free(gz);
    const answer = try gzipAnswer(gpa, gz, false);
    defer gpa.free(answer);
    const xgzip = try gpa.print("HTTP/1.1 200 OK\r\nContent-Encoding: x-gzip\r\nContent-Length: {d}\r\n\r\n{s}", .{ gz.len, gz });
    defer gpa.free(xgzip);
    const head_answer = try gpa.print("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\n\r\n", .{gz.len});
    defer gpa.free(head_answer);

    var lb: GzipLoopback = undefined;
    try lb.start(io, &.{ answer, answer, head_answer, xgzip }, "/");
    defer lb.finish(io);
    var client = Client.init(io, gpa, .{ .decompress = .gzip(1 << 20), .total_timeout_ms = 5000 });
    defer client.deinit();

    const cases = [_]struct { method: http.Method, headers: []const http.Header, sent: []const u8 }{
        // The caller asked: the body is the caller's to decode (Go).
        .{ .method = .get, .headers = &.{.{ .name = "accept-encoding", .value = "gzip" }}, .sent = "\r\naccept-encoding: gzip\r\n" },
        .{ .method = .get, .headers = &.{.{ .name = "Range", .value = "bytes=0-" }}, .sent = "\r\nAccept-Encoding: identity\r\n" },
        .{ .method = .head, .headers = &.{}, .sent = "\r\nAccept-Encoding: identity\r\n" },
        // Asked, but only `gzip` itself is decoded (Go's EqualFold).
        .{ .method = .get, .headers = &.{}, .sent = "\r\nAccept-Encoding: gzip\r\n" },
    };
    for (cases, 0..) |case, i| {
        var res = try client.request(case.method, lb.url, .{ .headers = case.headers });
        defer res.deinit();
        try testing.expect(!res.uncompressed);
        try testing.expect(res.header("content-encoding") != null);
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualSlices(u8, if (case.method == .head) "" else gz, body);
        try testing.expect(std.mem.find(u8, lb.peer.head(i), case.sent) != null);
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, lb.peer.head(i), "ccept-")); // one Accept-Encoding
    }
}

test "gzip: concatenated members decode like Go's multistream reader; a bodiless answer is left alone" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const a = try testGzip(gpa, "first,", 1);
    defer gpa.free(a);
    const b = try testGzip(gpa, "second", 9);
    defer gpa.free(b);
    const both = try std.mem.concat(gpa, u8, &.{ a, b });
    defer gpa.free(both);
    const multi = try gzipAnswer(gpa, both, true);
    defer gpa.free(multi);
    const empty = try gzipAnswer(gpa, "", false);
    defer gpa.free(empty);
    const no_content = "HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\n\r\n";

    var lb: GzipLoopback = undefined;
    try lb.start(io, &.{ multi, empty, no_content }, "/");
    defer lb.finish(io);
    var client = Client.init(io, gpa, .{ .decompress = .gzip(1 << 20), .total_timeout_ms = 5000 });
    defer client.deinit();
    for ([_][]const u8{ "first,second", "", "" }, 0..) |want, i| {
        var res = try client.request(.get, lb.url, .{});
        defer res.deinit();
        // Go wraps only a response that may have a body (CL 0 and 204: no).
        try testing.expectEqual(i == 0, res.uncompressed);
        try testing.expectEqual(i != 0, res.header("content-encoding") != null);
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings(want, body);
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

test "gzip: optional header fields (FEXTRA, FNAME, FCOMMENT, FHCRC) are skipped" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const gz = try testGzip(gpa, "flagged", 6);
    defer gpa.free(gz);
    // Same deflate data and trailer behind a header that declares all four.
    const flagged = try std.mem.concat(gpa, u8, &.{
        &.{ 0x1f, 0x8b, 8, 0b0001_1110, 0, 0, 0, 0, 0, 3 },
        &.{ 3, 0, 'x', 'y', 'z' }, // FEXTRA: XLEN 3
        "name.txt\x00",
        "a comment\x00",
        &.{ 0xab, 0xcd }, // FHCRC, not checked (see gzip.skipGzipHeader)
        gz[10..],
    });
    defer gpa.free(flagged);
    const answer = try gzipAnswer(gpa, flagged, false);
    defer gpa.free(answer);

    var lb: GzipLoopback = undefined;
    try lb.start(io, &.{answer}, "/");
    defer lb.finish(io);
    var client = Client.init(io, gpa, .{ .decompress = .gzip(1 << 20), .total_timeout_ms = 5000 });
    defer client.deinit();
    var res = try client.request(.get, lb.url, .{});
    defer res.deinit();
    const body = try res.readAllAlloc(gpa, 1024);
    defer gpa.free(body);
    try testing.expectEqualStrings("flagged", body);
}

test "gzip: corrupt, truncated or trailing-garbage bodies fail CorruptGzip; the next request is unharmed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var plain_buf: [20_000]u8 = undefined;
    const gz = try testGzip(gpa, testPlain(&plain_buf), 6);
    defer gpa.free(gz);
    const Mutation = enum { crc, size, cut_deflate, cut_trailer, garbage, zeros_after, magic, deflate_bits };
    inline for (comptime std.enums.values(Mutation)) |m| {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        try body.appendSlice(gpa, gz);
        switch (m) {
            .crc => body.items[body.items.len - 8] ^= 1,
            .size => body.items[body.items.len - 1] ^= 1,
            .cut_deflate => body.shrinkRetainingCapacity(gz.len / 2),
            .cut_trailer => body.shrinkRetainingCapacity(gz.len - 3),
            .garbage => try body.appendSlice(gpa, "junk"),
            .zeros_after => try body.appendNTimes(gpa, 0, 10),
            .magic => body.items[1] = 0x8c,
            // A reserved block type (BTYPE 11) in the first block header.
            .deflate_bits => body.items[10] |= 0b110,
        }
        const good = try gzipAnswer(gpa, gz, false);
        defer gpa.free(good);
        for ([_]bool{ false, true }) |chunked| {
            const answer = try gzipAnswer(gpa, body.items, chunked);
            defer gpa.free(answer);
            var lb: GzipLoopback = undefined;
            try lb.start(io, &.{ answer, good }, "/");
            defer lb.finish(io);
            var client = Client.init(io, gpa, .{ .decompress = .gzip(1 << 20), .total_timeout_ms = 5000 });
            defer client.deinit();
            {
                var res = try client.request(.get, lb.url, .{});
                defer res.deinit();
                try testing.expectError(error.CorruptGzip, res.readAllAlloc(gpa, 1 << 20));
                // Sticky: the reader stays failed.
                try testing.expectError(error.ReadFailed, res.reader().discardRemaining());
                try testing.expectEqual(error.CorruptGzip, res.readFailure());
            }
            // The wire state, not the gzip verdict, decides pooling (as in
            // Go, whose pool sees the raw body's EOF): whether or not the
            // failed exchange left its connection reusable, the next
            // request reads its own answer, not the rest of the bad one.
            var res = try client.request(.get, lb.url, .{});
            defer res.deinit();
            const body2 = try res.readAllAlloc(gpa, 1 << 20);
            defer gpa.free(body2);
            try testing.expectEqualSlices(u8, &plain_buf, body2);
        }
    }
}

test "gzip: the decoded-size cap — exactly at it passes, one byte over is BodyTooLarge" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var plain_buf: [30_000]u8 = undefined;
    const plain = testPlain(&plain_buf);
    const gz = try testGzip(gpa, plain, 6);
    defer gpa.free(gz);
    const answer = try gzipAnswer(gpa, gz, false);
    defer gpa.free(answer);
    for ([_]u64{ plain.len, plain.len - 1 }) |cap| {
        var lb: GzipLoopback = undefined;
        try lb.start(io, &.{answer}, "/");
        defer lb.finish(io);
        var client = Client.init(io, gpa, .{ .decompress = .gzip(cap), .total_timeout_ms = 5000 });
        defer client.deinit();
        var res = try client.request(.get, lb.url, .{});
        defer res.deinit();
        if (cap == plain.len) {
            const body = try res.readAllAlloc(gpa, 1 << 20);
            defer gpa.free(body);
            try testing.expectEqualSlices(u8, plain, body);
        } else {
            try testing.expectError(error.BodyTooLarge, res.readAllAlloc(gpa, 1 << 20));
        }
    }
}

test "gzip: requestStreaming's Upload and getToFile decode too" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var plain_buf: [70_000]u8 = undefined;
    const plain = testPlain(&plain_buf);
    const gz = try testGzip(gpa, plain, 6);
    defer gpa.free(gz);
    const answer = try gzipAnswer(gpa, gz, true);
    defer gpa.free(answer);

    var lb: GzipLoopback = undefined;
    try lb.start(io, &.{ answer, answer }, "/");
    defer lb.finish(io);
    var client = Client.init(io, gpa, .{ .decompress = .gzip(1 << 20), .total_timeout_ms = 5000 });
    defer client.deinit();
    {
        var up = try client.requestStreaming(.post, lb.url, .{}, 3);
        try up.writer().writeAll("abc");
        var res = try up.finish();
        defer res.deinit();
        try testing.expect(res.uncompressed);
        const body = try res.readAllAlloc(gpa, 1 << 20);
        defer gpa.free(body);
        try testing.expectEqualSlices(u8, plain, body);
    }
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(@as(u64, plain.len), try client.getToFile(lb.url, tmp.dir, "out"));
    const got = try tmp.dir.readFileAlloc(io, "out", gpa, .limited(1 << 20));
    defer gpa.free(got);
    try testing.expectEqualSlices(u8, plain, got);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

fn gzipServerHandler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    var plain_buf: [40_000]u8 = undefined;
    try rw.setHeader("Content-Type", "text/plain");
    try rw.writer().writeAll(testPlain(&plain_buf));
}

test "gzip: against this module's own Server with compression on" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const server = try gpa.create(Server);
    defer gpa.destroy(server);
    server.* = Server.init(io, gpa, .{ .handler = gzipServerHandler, .compression = .{} });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("gzip server bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{server.boundAddress().getPort()});

    var plain_buf: [40_000]u8 = undefined;
    const plain = testPlain(&plain_buf);
    var client = Client.init(io, gpa, .{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    for (0..2) |_| {
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expect(res.uncompressed);
        const body = try res.readAllAlloc(gpa, 1 << 20);
        defer gpa.free(body);
        try testing.expectEqualSlices(u8, plain, body);
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

// ── fuzz: the response-body gzip decoder ────────────────────────────────────
//
// `Gunzip` reads bytes a server chose. On top of "no panic" (std's decoder
// aborts on a cut stream; the padded source is what keeps it away): the cap
// holds, a read that succeeds decoded members whose trailers all checked,
// and a failure is always a typed one, never a transport `ReadFailed`.

const fz = @import("fuzz_test.zig");
const GunzipMark = fz.Marker(enum { decoded, decoded_multi, empty, corrupt, too_large });

const gunzip_seeds = [_][]const u8{
    testkit.fuzz.seed("\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xcb\x48\xcd\xc9\xc9\x57\x48\xaf\xca\x2c\x00\x00\x19\x6a\xd2\xdf\x0a\x00\x00\x00"),
    testkit.fuzz.seed("\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\x4b\x4c\x4a\x4e\x1c\xca\x08\x00\x81\x45\x57\x33\xc0\x00\x00\x00"),
    testkit.fuzz.seed("\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    // Two members back to back.
    testkit.fuzz.seed("\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xcb\x48\xcd\xc9\xc9\x57\x48\xaf\xca\x2c\x00\x00\x19\x6a\xd2\xdf\x0a\x00\x00\x00"),
    // FNAME + FCOMMENT + FHCRC on an empty member.
    testkit.fuzz.seed("\x1f\x8b\x08\x1a\x00\x00\x00\x00\x02\xffn\x00c\x00\xab\xcd\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    testkit.fuzz.seed(""),
};

/// The raw body in pieces of at most `piece` bytes: a server's segments.
const PieceReader = struct {
    data: []const u8,
    piece: usize,
    reader: std.Io.Reader,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const p: *PieceReader = @alignCast(@fieldParentPtr("reader", r));
        if (p.data.len == 0) return error.EndOfStream;
        const n = try w.write(p.data[0..limit.minInt(@min(p.data.len, p.piece))]);
        p.data = p.data[n..];
        return n;
    }
};

test "fuzz driver: HTTP_FUZZ (client gunzip)" {
    try fz.fuzz_driver.run(fuzzGunzip, .{ .prefix = "HTTP_FUZZ", .name = "http-client-gunzip" });
}

test "fuzz harness: client gunzip, 300 seeds, reaches every outcome" {
    try GunzipMark.reach(fuzzGunzip, "http-client-gunzip", 300);
}

test "fuzz: the client's gzip decoder never panics, keeps its cap, fails typed" {
    try testing.fuzz({}, fuzzGunzipSmith, .{ .corpus = &gunzip_seeds });
}

fn fuzzGunzipSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzGunzip, smith, script[0..n]);
}

fn fuzzGunzip(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var input: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &input, &gunzip_seeds);
    const cap: u64 = src.valueRangeAtMost(u16, 1, 300);
    var raw: PieceReader = .{
        .data = input[0..len],
        .piece = src.valueRangeAtMost(u16, 1, 600),
        .reader = .{ .vtable = &.{ .stream = PieceReader.stream }, .buffer = &.{}, .seek = 0, .end = 0 },
    };
    const g = try gpa.create(Gunzip);
    defer gpa.destroy(g);
    g.init(&raw.reader, cap);

    var out: [400]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    const got = g.reader.streamRemaining(&w) catch |err| switch (err) {
        // `out` holds more than any cap: the decoder overran it.
        error.WriteFailed => return error.CapNotHeld,
        error.ReadFailed => {
            // The source never fails, so every failure is the body's own.
            const why = g.failure orelse return error.UntypedFailure;
            switch (why) {
                error.CorruptGzip => GunzipMark.mark(.corrupt),
                error.BodyTooLarge => GunzipMark.mark(.too_large),
                else => return error.UnexpectedFailure,
            }
            return;
        },
    };
    if (got > cap) return error.CapNotHeld;
    if (g.state != .done) return error.EndedEarly;
    // Success: every member's trailer checked and the source at its end.
    if (len == 0) return GunzipMark.mark(.empty);
    if (std.mem.count(u8, input[0..len], "\x1f\x8b\x08") > 1 and got > 0) GunzipMark.mark(.decoded_multi);
    GunzipMark.mark(.decoded);
}

// ── tests (Options.http2: the h2 exchange, over h2c prior knowledge) ────────
//
// No TLS server exists in this module, so ALPN itself is exercised by the
// interop lane (`tools/interop.zig`, a Go TLS server). Here the h2 exchange
// runs over a cleartext connection that `primeH2c` started an h2 session on
// — what `dialTls` does when ALPN picks h2 — and parked in the pool, where
// `request` finds it like any idle connection.

/// Dial `url`'s origin in the clear, start an h2 session on it and park it
/// in the pool.
fn primeH2c(client: *Client, url_text: []const u8) !void {
    const url = try http.Url.parse(url_text);
    const conn = try client.dialPlain(url, false, &.{});
    errdefer conn.destroy();
    try h2glue.start(conn);
    client.pool.release(conn, client.nowMs());
}

test "http2: a proxied upload that is answered while a write of it stands still leaves the shared connection to the others" {
    try @import("shared_upload_test.zig").run(struct {
        fn prime(client: *Client, url: []const u8) anyerror!void {
            try primeH2c(client, url);
        }
    }.prime);
}

/// The gzip body `/gz` answers with (set by the test before serving).
var h2_test_gz: []const u8 = "";

fn h2ClientHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/hello")) {
        try rw.setHeader("Content-Type", "text/plain");
        try rw.setHeader("Set-Cookie", "sid=h2; Path=/");
        try rw.writeAll("hello h2");
    } else if (std.mem.eql(u8, req.path, "/echo")) {
        var aw: std.Io.Writer.Allocating = .init(testing.allocator);
        defer aw.deinit();
        _ = try req.reader().streamRemaining(&aw.writer);
        try rw.setHeader("X-Method", req.methodName());
        try rw.writeAll(aw.written());
    } else if (std.mem.eql(u8, req.path, "/fields")) {
        // What arrived, one field per line, for the request-side checks.
        var it = req.iterateHeaders();
        while (it.next()) |f| try rw.writer().print("{s}={s}\n", .{ f.name, f.value });
    } else if (std.mem.eql(u8, req.path, "/trailers")) {
        try rw.declareTrailer("x-checksum");
        try rw.writeAll("body before trailers");
        try rw.setTrailer("x-checksum", "c0ffee");
    } else if (std.mem.eql(u8, req.path, "/gz")) {
        try rw.setHeader("Content-Encoding", "gzip");
        try rw.writeAll(h2_test_gz);
    } else if (std.mem.eql(u8, req.path, "/redirect")) {
        rw.setStatus(302);
        try rw.setHeader("Location", "/hello");
        try rw.writeAll("moved");
    } else if (std.mem.eql(u8, req.path, "/empty")) {
        rw.setStatus(204);
    } else if (std.mem.eql(u8, req.path, "/huge")) {
        var block: [1024]u8 = undefined;
        @memset(&block, 'h');
        for (0..huge_blocks) |_| try rw.writeAll(&block);
    } else {
        rw.setStatus(404);
        try rw.writeAll("nope");
    }
}

const H2ClientLoopback = struct {
    server: *Server,
    thread: std.Thread,
    url_buf: [64]u8,

    fn start(lb: *H2ClientLoopback, io: std.Io) !void {
        return lb.startWith(io, h2ClientHandler);
    }

    fn startWith(lb: *H2ClientLoopback, io: std.Io, handler: Server.Handler) !void {
        const server = try testing.allocator.create(Server);
        errdefer testing.allocator.destroy(server);
        server.* = Server.init(io, testing.allocator, .{ .handler = handler, .enable_h2c = true });
        server.bind() catch |err| {
            server.deinit();
            return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        };
        errdefer server.deinit();
        lb.server = server;
        lb.thread = try std.Thread.spawn(.{}, h2ServeWrap, .{server});
    }

    fn url(lb: *H2ClientLoopback, path: []const u8) []const u8 {
        return std.mem.print(&lb.url_buf, "http://127.0.0.1:{d}{s}", .{ lb.server.boundAddress().getPort(), path }) catch unreachable;
    }

    fn finish(lb: *H2ClientLoopback) void {
        lb.server.shutdown();
        lb.thread.join();
        lb.server.deinit();
        testing.allocator.destroy(lb.server);
    }
};

test "http2: request over an h2 connection — proto, head, body, cookies, one pooled connection" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();

    var echo: EchoJar = .{};
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000, .cookie_jar = echo.jar() });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));

    {
        var res = try client.request(.get, lb.url("/hello"), .{});
        defer res.deinit();
        try testing.expectEqual(Proto.http2, res.proto());
        try testing.expectEqualStrings("HTTP/2.0", res.proto().text());
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("OK", res.reason);
        try testing.expectEqualStrings("text/plain", res.header("Content-Type").?);
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("hello h2", body);
        // h2 trailers are not cut by the HTTP/1.1 head budget.
        try testing.expect(!res.trailersTruncated());
    }
    { // The cookie the h2 answer set goes out on the next request, and the
        // fields arrive as the h1 head writer would have sent them.
        var res = try client.request(.get, lb.url("/fields"), .{ .headers = &.{.{ .name = "X-Custom", .value = "v" }} });
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 4096);
        defer gpa.free(body);
        try testing.expect(std.mem.find(u8, body, "cookie=sid=h2; Path=/\n") != null);
        try testing.expect(std.mem.find(u8, body, "x-custom=v\n") != null);
        try testing.expect(std.mem.find(u8, body, "user-agent=zig-libs-http/0.1\n") != null);
        try testing.expect(std.mem.find(u8, body, "accept-encoding=identity\n") != null);
        try testing.expect(std.mem.find(u8, body, "connection") == null);
        // `:authority`, from the Host the h1 writer would have sent.
        try testing.expect(std.mem.find(u8, body, "host=127.0.0.1:") != null);
    }
    { // In-memory body.
        var res = try client.request(.post, lb.url("/echo"), .{ .body = "posted over h2" });
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("posted over h2", body);
    }
    { // An extension method is `:method` as its token, buffered or streamed.
        var res = try client.request(.other, lb.url("/echo"), .{ .method_token = "PROPFIND", .body = "<p/>" });
        defer res.deinit();
        try testing.expectEqualStrings("PROPFIND", res.header("x-method").?);
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("<p/>", body);
    }
    { // (Its own block: one exchange per h2 connection, `res` above is done.)
        var up = try client.requestStreaming(.other, lb.url("/echo"), .{ .method_token = "PURGE" }, null);
        try up.writer().writeAll("streamed");
        var res = try up.finish();
        defer res.deinit();
        try testing.expectEqualStrings("PURGE", res.header("x-method").?);
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("streamed", body);
    }
    { // HEAD and 204: no body.
        var res = try client.request(.head, lb.url("/hello"), .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqual(@as(usize, 0), try res.reader().discardRemaining());
    }
    {
        var res = try client.request(.get, lb.url("/empty"), .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 204), res.status);
        try testing.expectEqual(@as(usize, 0), try res.reader().discardRemaining());
    }
    // Every exchange ran on the primed connection: no dial at all.
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
}

test "http2: trailers, a redirect and an unread body keep the one connection" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();

    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));

    {
        var res = try client.request(.get, lb.url("/trailers"), .{});
        defer res.deinit();
        // Not known before the end of the body.
        try testing.expectEqual(@as(?[]const u8, null), res.trailer("x-checksum"));
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("body before trailers", body);
        try testing.expectEqualStrings("c0ffee", res.trailer("X-Checksum").?);
    }
    { // The 302's stream is reset, its connection carries the next hop.
        var res = try client.request(.get, lb.url("/redirect"), .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("hello h2", body);
    }
    { // 200 KiB, past the 64 KiB window, abandoned after one read: the
        // stream is reset and the connection still serves.
        var res = try client.request(.get, lb.url("/huge"), .{});
        var one: [10]u8 = undefined;
        try res.reader().readSliceAll(&one);
        res.deinit();
    }
    {
        var res = try client.request(.get, lb.url("/hello"), .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 1024);
        defer gpa.free(body);
        try testing.expectEqualStrings("hello h2", body);
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

test "http2: gzip decoding and a streamed upload" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var plain_buf: [50_000]u8 = undefined;
    const plain = testPlain(&plain_buf);
    const gz = try testGzip(gpa, plain, 6);
    defer gpa.free(gz);
    h2_test_gz = gz;
    defer h2_test_gz = "";

    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .decompress = .gzip(1 << 20), .total_timeout_ms = 5000 });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));

    {
        var res = try client.request(.get, lb.url("/gz"), .{});
        defer res.deinit();
        try testing.expectEqual(Proto.http2, res.proto());
        try testing.expect(res.uncompressed);
        try testing.expectEqual(@as(?[]const u8, null), res.header("content-encoding"));
        const body = try res.readAllAlloc(gpa, 1 << 20);
        defer gpa.free(body);
        try testing.expectEqualSlices(u8, plain, body);
    }
    // Unknown length, a declared one, and small writes the writer buffers.
    for ([_]?u64{ null, plain.len, null }, [_]usize{ 7000, 7000, 100 }) |length, piece| {
        var up = try client.requestStreaming(.post, lb.url("/echo"), .{}, length);
        var at: usize = 0;
        while (at < plain.len) : (at += piece) try up.writer().writeAll(plain[at..@min(plain.len, at + piece)]);
        var res = try up.finish();
        defer res.deinit();
        try testing.expectEqual(Proto.http2, res.proto());
        const body = try res.readAllAlloc(gpa, 1 << 20);
        defer gpa.free(body);
        try testing.expectEqualSlices(u8, plain, body);
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

/// `/early` is answered without a look at the body; `/turns` answers each piece
/// of it before it asks for the next; the rest says how many requests this
/// connection had before.
fn besideHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/early")) return rw.writeError(413, "no");
    if (!std.mem.eql(u8, req.path, "/turns")) return rw.writer().print("{d}", .{req.connRequestIndex()});
    var buf: [64]u8 = undefined;
    while (true) {
        var w: std.Io.Writer = .fixed(&buf);
        _ = req.reader().stream(&w, .limited(buf.len)) catch |err| switch (err) {
            error.EndOfStream => return,
            else => |e| return e,
        };
        if (w.end == 0) continue;
        try rw.writeAll(w.buffered());
        try rw.flush();
    }
}

fn besideStreams(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

fn largeRoute(_: ?*anyopaque, preview: http.mux.RequestPreview) http.mux.BodyLimits {
    return if (std.mem.eql(u8, preview.path(), "/large")) .{ .max_bytes = 100 } else .{};
}

fn countHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.writer().print("{d}", .{try req.reader().discardRemaining()});
}

fn noRoute(_: ?*anyopaque, _: http.mux.RequestPreview) http.mux.BodyLimits {
    return .{};
}

test "Server.Options.h2_body_limits and body_limits reach the HTTP/2 connections of a server: a route's own max_bytes beside the server's" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Hooks = struct { h2: ?Server.BodyLimitsFn = null, all: ?Server.BodyLimitsFn = null };
    for ([_]Hooks{
        .{ .h2 = largeRoute },
        // The one option for every version a `Server` speaks is asked where
        // HTTP/2 has none of its own, and not where it has.
        .{ .all = largeRoute },
        .{ .h2 = largeRoute, .all = noRoute },
    }, 0..) |hooks, i| {
        errdefer std.debug.print("hooks {d}\n", .{i});
        try expectLargeRouteOverH2(io, gpa, hooks.h2, hooks.all);
    }
}

fn expectLargeRouteOverH2(io: std.Io, gpa: std.mem.Allocator, h2_hook: ?Server.BodyLimitsFn, hook: ?Server.BodyLimitsFn) !void {
    var server = Server.init(io, gpa, .{
        .handler = countHandler,
        .enable_h2c = true,
        .max_body_bytes = 8,
        .h2_body_limits = h2_hook,
        .body_limits = hook,
        .read_timeout_ms = 4000,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, h2ServeWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    var client = Client.init(io, gpa, .{ .http2 = .alpn() });
    defer client.deinit();
    var url_buf: [2][64]u8 = undefined;
    var urls: [2][]const u8 = undefined;
    for (&urls, &url_buf, [_][]const u8{ "large", "small" }) |*url, *buf, path|
        url.* = try std.fmt.bufPrint(buf, "http://127.0.0.1:{d}/{s}", .{ server.boundAddress().getPort(), path });
    try primeH2c(&client, urls[0]);
    const body: [50]u8 = @splat('b');
    for (urls, [_]u16{ 200, 413 }) |url, status| {
        var res = try client.request(.post, url, .{ .body = &body });
        defer res.deinit();
        try testing.expectEqual(Proto.http2, res.proto());
        try testing.expectEqual(status, res.status);
        if (status == 200) try testing.expectEqualStrings("50", try res.reader().take(2));
    }
}

test "Upload.beside: the answer is read while the body is sent; half a body keeps the connection out of the pool" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]Proto{ .http1_1, .http2 }) |proto| {
        errdefer std.debug.print("{t}\n", .{proto});
        var server = Server.init(io, gpa, .{ .handler = besideHandler, .enable_h2c = true, .h2_stream_request = besideStreams, .read_timeout_ms = 4000 });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("bind failed ({t})", .{err});
        const thread = try std.Thread.spawn(.{}, h2ServeWrap, .{&server});
        defer thread.join();
        defer server.shutdown();
        var client = Client.init(io, gpa, .{ .http2 = .alpn() });
        defer client.deinit();
        var url_buf: [3][64]u8 = undefined;
        var urls: [3][]const u8 = undefined;
        for (&urls, &url_buf, [_][]const u8{ "early", "turns", "index" }) |*url, *buf, path|
            url.* = try std.fmt.bufPrint(buf, "http://127.0.0.1:{d}/{s}", .{ server.boundAddress().getPort(), path });
        if (proto == .http2) try primeH2c(&client, urls[2]);

        var out_buf: [16]u8 = undefined;
        for ([_]?u64{ null, 6 }) |length| {
            var up = try client.requestStreaming(.post, urls[1], .{}, length);
            up.beside(&out_buf);
            try up.writer().writeAll("one");
            try up.flush();
            var res = up.answer() catch |err| {
                up.abort();
                return err;
            };
            defer res.deinit();
            try testing.expectEqual(proto, res.proto());
            try testing.expectEqualStrings("one", try res.reader().take(3));
            try up.writer().writeAll("two");
            try up.flush();
            try testing.expectEqualStrings("two", try res.reader().take(3));
            try up.end();
            try testing.expectError(error.EndOfStream, res.reader().takeByte());
        }
        // Whole both ways: the connection has carried them all.
        const used = try besideIndex(&client, urls[2]);
        if (proto == .http1_1) try testing.expectEqual(@as(u32, 2), used);

        for ([_]?u64{ null, 6 }) |length| {
            var up = try client.requestStreaming(.post, urls[0], .{}, length);
            up.beside(&out_buf);
            try up.writer().writeAll("one");
            try up.flush();
            var res = up.answer() catch |err| {
                up.abort();
                return err;
            };
            {
                defer res.deinit();
                try testing.expectEqual(@as(u16, 413), res.status);
                try testing.expectEqualStrings("no\n", try res.reader().take(3));
                try testing.expectError(error.EndOfStream, res.reader().takeByte());
            }
            // The rest of that body is never sent: over HTTP/1.1 a new connection.
            if (proto == .http1_1) try testing.expectEqual(@as(u32, 0), try besideIndex(&client, urls[2]));
        }

        // Nothing was said, so nothing is answered: another task ends the wait.
        var up = try client.requestStreaming(.post, urls[1], .{}, null);
        up.beside(&out_buf);
        var waits = try io.concurrent(Upload.answer, .{&up});
        up.shutdown();
        if (waits.await(io)) |got| {
            var res = got;
            res.deinit();
            return error.TestUnexpectedResult;
        } else |_| up.abort();
        _ = try besideIndex(&client, urls[2]);
    }
}

fn besideIndex(client: *Client, url: []const u8) !u32 {
    var res = try client.request(.get, url, .{});
    defer res.deinit();
    const body = try res.readAllAlloc(testing.allocator, 16);
    defer testing.allocator.free(body);
    return std.fmt.parseInt(u32, body, 10);
}

/// Runs each h2 handler on its own thread (joined by `join` once the server
/// is down), so one connection's streams are answered at once.
const H2ThreadDispatcher = struct {
    threads: [64]std.Thread = undefined,
    n: std.atomic.Value(usize) = .init(0),

    fn iface(d: *H2ThreadDispatcher) Server.H2Dispatcher {
        return .{ .ctx = d, .spawn = spawn, .max_concurrent_handlers = 16 };
    }

    fn spawn(ctx: ?*anyopaque, task: Server.H2Task) bool {
        const d: *H2ThreadDispatcher = @ptrCast(@alignCast(ctx.?));
        const i = d.n.load(.monotonic);
        if (i == d.threads.len) return false;
        d.threads[i] = std.Thread.spawn(.{}, run, .{task}) catch return false;
        d.n.store(i + 1, .release);
        return true;
    }

    fn run(task: Server.H2Task) void {
        task.func(task.ctx);
    }

    fn join(d: *H2ThreadDispatcher) void {
        for (d.threads[0..d.n.load(.acquire)]) |t| t.join();
    }
};

var mx_fast_done: std.atomic.Value(bool) = .init(false);
var mx_io: std.Io = undefined;

/// `/slow` answers once `/fast` has been (or after 5 s, 504).
fn mxHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/fast")) {
        try rw.writeAll("fast");
        mx_fast_done.store(true, .release);
        return;
    }
    if (std.mem.eql(u8, req.path, "/slow")) {
        var waited: usize = 0;
        while (!mx_fast_done.load(.acquire)) : (waited += 1) {
            if (waited == 1000) {
                rw.setStatus(504);
                return rw.writeAll("slow alone");
            }
            mx_io.sleep(.fromMilliseconds(5), .awake) catch {};
        }
        return rw.writeAll("slow");
    }
    try rw.writeAll("hello");
}

const MxCaller = struct {
    client: *Client,
    url: []const u8,
    rounds: usize = 1,
    status: u16 = 0,
    body: [16]u8 = undefined,
    len: usize = 0,
    failed: ?anyerror = null,

    fn run(m: *MxCaller) void {
        for (0..m.rounds) |_| {
            var res = m.client.request(.get, m.url, .{}) catch |e| {
                m.failed = e;
                return;
            };
            defer res.deinit();
            m.status = res.status;
            const b = res.readAllAlloc(testing.allocator, 64) catch |e| {
                m.failed = e;
                return;
            };
            defer testing.allocator.free(b);
            m.len = @min(b.len, m.body.len);
            @memcpy(m.body[0..m.len], b[0..m.len]);
        }
    }
};

test "http2: concurrent requests to one origin share its h2 connection as streams (Go's Transport)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    mx_io = io;
    mx_fast_done.store(false, .release);
    var td: H2ThreadDispatcher = .{};
    var server = Server.init(io, gpa, .{ .handler = mxHandler, .enable_h2c = true, .h2_dispatcher = td.iface() });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const st = try std.Thread.spawn(.{}, h2ServeWrap, .{&server});
    defer td.join();
    defer st.join();
    defer server.shutdown();
    var url_buf: [3][64]u8 = undefined;
    const port = server.boundAddress().getPort();
    const root = try std.mem.print(&url_buf[0], "http://127.0.0.1:{d}/", .{port});
    const slow_url = try std.mem.print(&url_buf[1], "http://127.0.0.1:{d}/slow", .{port});
    const fast_url = try std.mem.print(&url_buf[2], "http://127.0.0.1:{d}/fast", .{port});

    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 10_000 });
    defer client.deinit();
    try primeH2c(&client, root);

    // The slow request is in flight (its response waits for the fast one)
    // while the fast one runs on the same connection.
    var slow: MxCaller = .{ .client = &client, .url = slow_url };
    var fast: MxCaller = .{ .client = &client, .url = fast_url };
    const ts = try std.Thread.spawn(.{}, MxCaller.run, .{&slow});
    io.sleep(.fromMilliseconds(50), .awake) catch {};
    const tf = try std.Thread.spawn(.{}, MxCaller.run, .{&fast});
    tf.join();
    ts.join();
    try testing.expectEqual(@as(?anyerror, null), fast.failed);
    try testing.expectEqual(@as(?anyerror, null), slow.failed);
    try testing.expectEqual(@as(u16, 200), fast.status);
    try testing.expectEqualStrings("fast", fast.body[0..fast.len]);
    try testing.expectEqual(@as(u16, 200), slow.status);
    try testing.expectEqualStrings("slow", slow.body[0..slow.len]);

    // Eight tasks, five requests each: every one on the one connection.
    var callers: [8]MxCaller = undefined;
    var threads: [8]std.Thread = undefined;
    for (&callers, &threads) |*m, *t| {
        m.* = .{ .client = &client, .url = root, .rounds = 5 };
        t.* = try std.Thread.spawn(.{}, MxCaller.run, .{m});
    }
    for (threads) |t| t.join();
    for (callers) |m| {
        try testing.expectEqual(@as(?anyerror, null), m.failed);
        try testing.expectEqualStrings("hello", m.body[0..m.len]);
    }
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
}

test "http2: an upgrade request never takes an h2 connection" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));

    var res = try client.request(.get, lb.url("/hello"), .{ .headers = &.{
        .{ .name = "Connection", .value = "Upgrade" },
        .{ .name = "Upgrade", .value = "websocket" },
    } });
    defer res.deinit();
    try testing.expectEqual(Proto.http1_1, res.proto());
    // A second connection, dialed for HTTP/1.1; the h2 one is still idle.
    try testing.expectEqual(@as(usize, 2), client.dialCount());
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
}

test "http2: at max_conns_per_host, a request that needs HTTP/1.1 evicts the idle h2 connection" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000, .pool = .{ .max_conns_per_host = 1 } });
    defer client.deinit();
    // The origin's one slot: an h2 connection, idle in the pool.
    const url = try http.Url.parse(lb.url("/"));
    var reused = false;
    const conn = try client.checkoutConn(url, &reused, null, true, false, &.{}, dialPlain);
    try h2glue.start(conn);
    client.pool.release(conn, client.nowMs());

    var res = try client.request(.get, lb.url("/hello"), .{ .headers = &.{
        .{ .name = "Connection", .value = "Upgrade" },
        .{ .name = "Upgrade", .value = "websocket" },
    } });
    defer res.deinit();
    try testing.expectEqual(Proto.http1_1, res.proto());
    try testing.expectEqual(@as(usize, 2), client.dialCount());
    try testing.expectEqual(@as(usize, 0), client.poolIdleCount());
}

test "http2: a session that saw GOAWAY or broke is not reused" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    var client = Client.init(io, gpa, .{ .http2 = .alpn() });
    defer client.deinit();
    const url = try http.Url.parse(lb.url("/"));
    for (0..3) |case| {
        const conn = try client.dialPlain(url, false, &.{});
        defer conn.destroy();
        try h2glue.start(conn);
        const s = &conn.h2.?.session;
        switch (case) {
            0 => {},
            1 => s.goaway = .{ .last_stream_id = 0, .code = .no_error },
            else => s.broken = error.ProtocolError,
        }
        try testing.expectEqual(case == 0, h2glue.usable(conn));
        // A checkout passes a dead one by: no exchange opens on it.
        if (case != 0) try testing.expectEqual(@as(?*Conn, null), try h2glue.openStream(conn, false));
    }
}

test "http2: a response field h1 could not carry is a malformed response" {
    var buf: [256]u8 = undefined;
    const ok = try h2glue.headFromFields(204, &.{
        .{ .name = ":status", .value = "204" },
        .{ .name = "content-length", .value = "0" },
        .{ .name = "x-a", .value = "1" },
    }, &buf);
    try testing.expectEqual(@as(u16, 204), ok.status);
    try testing.expectEqualStrings("No Content", ok.reason);
    try testing.expectEqual(@as(?u64, 0), ok.content_length);
    try testing.expectEqualStrings("content-length: 0\r\nx-a: 1\r\n", ok.header_block);
    for ([_]hpack.Field{
        .{ .name = "Content-Type", .value = "text/plain" }, // uppercase (RFC 9113 §8.2.1)
        .{ .name = "bad name", .value = "x" },
        .{ .name = "", .value = "x" },
        .{ .name = "x-a", .value = "1\r\nx-injected: 2" },
    }) |f| {
        try testing.expectError(error.MalformedResponse, h2glue.headFromFields(200, &.{f}, &buf));
    }
    try testing.expectError(error.HeadTooLarge, h2glue.headFromFields(200, &.{.{ .name = "x-a", .value = "1" }}, buf[0..4]));
}

// ── fuzz: an h2 response head as the h1 block the client reads ──────────────
//
// `headFromFields` copies field names and values a server chose into an h1
// header block. Beyond "no panic": a block it accepts reads back as exactly
// the non-pseudo fields, in order — no field split, merged or injected (a CR
// or LF smuggled in a value would add a line) — and a refusal is typed.

const H2HeadMark = fz.Marker(enum { ok, malformed, too_large });

const h2_head_seeds = [_][]const u8{
    testkit.fuzz.seed("content-type\x00text/plain\x00set-cookie\x00a=1\x00:status\x00200"),
    testkit.fuzz.seed("content-length\x0012\x00content-length\x0013"),
    testkit.fuzz.seed("Bad\x00x"),
    testkit.fuzz.seed("x-a\x00v\r\nx-b: injected"),
    testkit.fuzz.seed("x\x00  padded  "),
    testkit.fuzz.seed(""),
};

test "fuzz driver: HTTP_FUZZ (client h2 head)" {
    try fz.fuzz_driver.run(fuzzH2Head, .{ .prefix = "HTTP_FUZZ", .name = "http-client-h2-head" });
}

test "fuzz harness: client h2 head, 300 seeds, reaches every outcome" {
    try H2HeadMark.reach(fuzzH2Head, "http-client-h2-head", 300);
}

test "fuzz: an h2 response head becomes the same fields in the h1 block, or a typed refusal" {
    try testing.fuzz({}, fuzzH2HeadSmith, .{ .corpus = &h2_head_seeds });
}

fn fuzzH2HeadSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzH2Head, smith, script[0..n]);
}

fn fuzzH2Head(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var input: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &input, &h2_head_seeds);
    // NUL-separated name, value, name, value, …
    var fields_buf: [16]hpack.Field = undefined;
    var n: usize = 0;
    var parts = std.mem.splitScalar(u8, input[0..len], 0);
    while (n < fields_buf.len) {
        const name = parts.next() orelse break;
        fields_buf[n] = .{ .name = name, .value = parts.next() orelse "" };
        n += 1;
    }
    const fields = fields_buf[0..n];
    var buf: [128]u8 = undefined;
    const block_len = src.valueRangeAtMost(u8, 0, buf.len);
    const head = h2glue.headFromFields(200, fields, buf[0..block_len]) catch |err| switch (err) {
        error.MalformedResponse => {
            for (fields) |f| {
                if (f.name.len != 0 and f.name[0] == ':') continue;
                if (!h2glue.isLowerToken(f.name) or !h1.isValidFieldValue(f.value)) return H2HeadMark.mark(.malformed);
            }
            return error.RefusedValidFields;
        },
        error.HeadTooLarge => return H2HeadMark.mark(.too_large),
    };
    var it = head.iterate();
    for (fields) |f| {
        if (f.name.len != 0 and f.name[0] == ':') continue;
        const got = it.next() orelse return error.FieldLost;
        if (!std.mem.eql(u8, got.name, f.name)) return error.NameChanged;
        if (!std.mem.eql(u8, got.value, std.mem.trim(u8, f.value, " \t"))) return error.ValueChanged;
    }
    if (it.next() != null) return error.FieldInjected;
    H2HeadMark.mark(.ok);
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

test "re-audit 2026-10-28: h2 mapError keeps BodyTooLarge as BodyTooLarge" {
    // The BodyTooLarge arm touches no connection state, hence the unset `conn`.
    const e = h2glue.mapError(undefined, error.BodyTooLarge);
    try testing.expect(e == error.BodyTooLarge);
}

test "options no request can use and a streamed body are errors, not panics (2026-11-07)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var c = Client.init(io, testing.allocator, .{ .read_buffer_size = 0 });
        defer c.deinit();
        try testing.expectError(error.InvalidOptions, c.request(.get, "http://127.0.0.1:1/", .{}));
        try testing.expectError(error.InvalidOptions, c.requestPlain(.get, "http://127.0.0.1:1/", .{}));
        try testing.expectError(error.InvalidOptions, c.requestStreaming(.post, "http://127.0.0.1:1/", .{}, null));
        try testing.expectError(error.InvalidOptions, c.connectH2c("127.0.0.1", 1, .{}));
    }
    {
        var c = Client.init(io, testing.allocator, .{ .pool = .{ .max_idle_total = Pool.max_reap_batch + 1 } });
        defer c.deinit();
        try testing.expectError(error.InvalidOptions, c.request(.get, "http://127.0.0.1:1/", .{}));
    }
    {
        var c = Client.init(io, testing.allocator, .{});
        defer c.deinit();
        try testing.expectError(error.BodyNotAllowed, c.requestStreaming(.post, "http://127.0.0.1:1/", .{ .body = "x" }, null));
        try testing.expectError(error.BodyNotAllowed, c.requestStreamingPlain(.post, "http://127.0.0.1:1/", .{ .body = "x" }, 1));
    }
}

// ── whole-module mutation run, wave 2 (REST): the redirect loop, the retry
//    boundary, the Response accessors, the convenience helpers ───────────────

fn waveHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const p = req.path;
    if (std.mem.startsWith(u8, p, "/r/")) {
        const n = std.fmt.parseInt(u32, p[3..], 10) catch 0;
        if (n == 0) return rw.writeAll("done");
        var buf: [32]u8 = undefined;
        rw.status = 302;
        try rw.setHeader("Location", try std.mem.print(&buf, "/r/{d}", .{n - 1}));
        return rw.writeAll("");
    }
    if (std.mem.startsWith(u8, p, "/s/")) {
        rw.status = std.fmt.parseInt(u16, p[3..], 10) catch 500;
        return rw.writeAll("body");
    }
    if (std.mem.eql(u8, p, "/who")) return rw.writeAll(req.header("host") orelse "?");
    if (std.mem.eql(u8, p, "/post302")) {
        rw.status = 302;
        try rw.setHeader("Location", "/echo");
        return rw.writeAll("");
    }
    if (std.mem.eql(u8, p, "/post307")) {
        rw.status = 307;
        try rw.setHeader("Location", "/echo");
        return rw.writeAll("");
    }
    if (std.mem.eql(u8, p, "/307noloc")) {
        rw.status = 307;
        return rw.writeAll("n");
    }
    if (std.mem.eql(u8, p, "/301noloc")) {
        rw.status = 301;
        return rw.writeAll("n");
    }
    if (std.mem.eql(u8, p, "/to-https")) {
        rw.status = 302;
        try rw.setHeader("Location", "https://127.0.0.1:1/x");
        return rw.writeAll("");
    }
    if (std.mem.eql(u8, p, "/echo")) {
        var sink: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sink);
        _ = req.reader().streamRemaining(&w) catch {};
        var out: [96]u8 = undefined;
        return rw.writeAll(try std.mem.print(&out, "method={s} len={d}", .{ req.methodName(), w.buffered().len }));
    }
    rw.status = 404;
    return rw.writeAll("?");
}

fn waveServe(s: *Server) void {
    s.serve() catch {};
}

fn waveRequest(c: *Client, plain: bool, method: http.Method, url: []const u8, opts: RequestOptions) Error!Response {
    return if (plain) c.requestPlain(method, url, opts) else c.request(method, url, opts);
}

fn waveRefuseHop(_: ?*anyopaque, from: http.Url, to: http.Url) bool {
    return std.mem.eql(u8, from.path, to.path); // the first dial (from == to) passes, a hop does not
}

fn waveScenarios(c: *Client, plain: bool, port: u16) !void {
    const gpa = testing.allocator;
    var ub: [64]u8 = undefined;
    { // The caller can say no: the 3xx comes back as it is.
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/r/1", .{port});
        var res = try waveRequest(c, plain, .get, url, .{ .follow_redirects = false });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 302), res.status);
        try testing.expectEqualStrings("/r/0", res.header("location").?);
    }
    { // Exactly max_redirects hops (2) are followed; one more is the error.
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/r/2", .{port});
        var res = try waveRequest(c, plain, .get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(gpa, 16);
        defer gpa.free(body);
        try testing.expectEqualStrings("done", body);
        const url3 = try std.mem.print(&ub, "http://127.0.0.1:{d}/r/3", .{port});
        try testing.expectError(error.TooManyRedirects, waveRequest(c, plain, .get, url3, .{}));
    }
    inline for (.{ .{ "/post302", "method=GET len=0" }, .{ "/post307", "method=POST len=5" } }) |case| {
        // 301-303 turn a POST into a body-less GET; 307/308 replay method and body.
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}{s}", .{ port, case[0] });
        var res = try waveRequest(c, plain, .post, url, .{ .body = "hello" });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings(case[1], body);
    }
    { // 307 without a Location is returned; 301 without one is a protocol error.
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/307noloc", .{port});
        var res = try waveRequest(c, plain, .get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 307), res.status);
        const url2 = try std.mem.print(&ub, "http://127.0.0.1:{d}/301noloc", .{port});
        try testing.expectError(error.BadRedirect, waveRequest(c, plain, .get, url2, .{}));
    }
    { // A filter that refuses the hop (not the first dial) refuses before dialing it.
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/r/1", .{port});
        try testing.expectError(error.RedirectRefused, waveRequest(c, plain, .get, url, .{
            .redirect_filter = .{ .allow = waveRefuseHop },
        }));
    }
    if (plain) { // requestPlain never speaks TLS: neither the URL nor a hop may be https.
        try testing.expectError(error.UnsupportedScheme, c.requestPlain(.get, "https://127.0.0.1:1/", .{}));
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/to-https", .{port});
        try testing.expectError(error.UnsupportedScheme, c.requestPlain(.get, url, .{}));
    }
}

test "request/requestPlain: the redirect loop — follow switch, hop cap, 301-303 vs 307/308, a missing Location, the filter, https hops" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = waveHandler });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, waveServe, .{&server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{ .max_redirects = 2 });
    defer client.deinit();
    try waveScenarios(&client, false, port);
    try waveScenarios(&client, true, port);
}

test "Response and convenience helpers: getAlloc needs a 2xx (300 is not), getToFile likewise, upgraded() is null below 101, readAllAllocTimeout(0) is a plain read" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = waveHandler });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, waveServe, .{&server});
    defer thread.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var ub: [64]u8 = undefined;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]struct { status: []const u8, ok: bool }{
        .{ .status = "200", .ok = true },
        .{ .status = "204", .ok = true },
        .{ .status = "299", .ok = true },
        .{ .status = "300", .ok = false },
        .{ .status = "304", .ok = false },
        .{ .status = "404", .ok = false },
    }) |c| {
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/s/{s}", .{ port, c.status });
        if (c.ok) {
            const body = try client.getAlloc(gpa, url, 16);
            gpa.free(body);
            _ = try client.getToFile(url, tmp.dir, "out.bin");
        } else {
            try testing.expectError(error.UnexpectedStatus, client.getAlloc(gpa, url, 16));
            try testing.expectError(error.UnexpectedStatus, client.getToFile(url, tmp.dir, "out.bin"));
        }
    }
    {
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/r/0", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(?Upgraded, null), res.upgraded());
        try testing.expectEqual(Proto.http1_1, res.proto());
        const body = try res.readAllAllocTimeout(gpa, 16, 0);
        defer gpa.free(body);
        try testing.expectEqualStrings("done", body);
    }
    {
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/r/0", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        const body = try res.readAllAllocTimeout(gpa, 16, 5000);
        defer gpa.free(body);
        try testing.expectEqualStrings("done", body);
    }
}

test "needsHttp1: only a Connection line listing upgrade together with an Upgrade line" {
    try testing.expect(needsHttp1(&.{ .{ .name = "Connection", .value = "keep-alive, Upgrade" }, .{ .name = "Upgrade", .value = "websocket" } }));
    try testing.expect(!needsHttp1(&.{.{ .name = "Upgrade", .value = "websocket" }}));
    try testing.expect(!needsHttp1(&.{.{ .name = "Connection", .value = "upgrade" }}));
    // A value that merely says "upgrade" under another name is not a Connection line.
    try testing.expect(!needsHttp1(&.{ .{ .name = "X-Note", .value = "upgrade" }, .{ .name = "Upgrade", .value = "websocket" } }));
    try testing.expect(!needsHttp1(&.{ .{ .name = "Connection", .value = "close" }, .{ .name = "Upgrade", .value = "websocket" } }));
}

/// Accepts connections and closes each at once, answering nothing.
const SlamBackend = struct {
    io: std.Io,
    listener: *net.Server,
    max: usize,
    accepts: std.atomic.Value(usize) = .init(0),

    fn run(b: *SlamBackend) void {
        var i: usize = 0;
        while (i < b.max) : (i += 1) {
            const s = b.listener.accept(b.io) catch return;
            _ = b.accepts.fetchAdd(1, .release);
            s.close(b.io);
        }
    }

    /// Dial what the test did not use, so `join` cannot hang on a failed assertion.
    fn release(b: *SlamBackend) void {
        const port = b.listener.socket.address.getPort();
        for (b.accepts.load(.acquire)..b.max) |_| {
            const addr = net.IpAddress.parse("127.0.0.1", port) catch return;
            const s = addr.connect(b.io, .{ .mode = .stream }) catch return;
            s.close(b.io);
        }
    }
};

test "request/requestPlain: a FRESH connection that dies before any answer is not retried (exactly one dial)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
    defer listener.deinit(io);
    var backend: SlamBackend = .{ .io = io, .listener = &listener, .max = 4 };
    const bt = try std.Thread.spawn(.{}, SlamBackend.run, .{&backend});
    defer bt.join();
    defer backend.release();
    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/x", .{listener.socket.address.getPort()});

    if (client.request(.get, url, .{})) |r| {
        var res = r;
        res.deinit();
        return error.TestUnexpectedResult;
    } else |_| {}
    try testing.expectEqual(@as(usize, 1), backend.accepts.load(.acquire));
    if (client.requestPlain(.get, url, .{})) |r| {
        var res = r;
        res.deinit();
        return error.TestUnexpectedResult;
    } else |_| {}
    try testing.expectEqual(@as(usize, 2), backend.accepts.load(.acquire));
}

/// Answers one request with `reply` and closes.
const ReplyBackend = struct {
    io: std.Io,
    listener: *net.Server,
    reply: []const u8,

    fn run(b: *ReplyBackend) void {
        const s = b.listener.accept(b.io) catch return;
        defer s.close(b.io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = s.reader(b.io, &rbuf);
        var sw = s.writer(b.io, &wbuf);
        var head: [4096]u8 = undefined;
        _ = h1.readHead(&sr.interface, &head) catch return;
        sw.interface.writeAll(b.reply) catch return;
        sw.interface.flush() catch return;
    }
};

test "Response.proto: an HTTP/1.0 answer is http1_0, trailers of a plain body are null" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
    defer listener.deinit(io);
    var backend: ReplyBackend = .{ .io = io, .listener = &listener, .reply = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi" };
    const bt = try std.Thread.spawn(.{}, ReplyBackend.run, .{&backend});
    defer bt.join();
    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    var res = client.request(.get, url, .{}) catch |e| {
        // Unblock the backend thread before failing.
        if (net.IpAddress.parse("127.0.0.1", listener.socket.address.getPort())) |a| {
            if (a.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        } else |_| {}
        return e;
    };
    defer res.deinit();
    try testing.expectEqual(Proto.http1_0, res.proto());
    try testing.expectEqual(@as(?[]const u8, null), res.trailer("x"));
}

test "keepAliveEligible: never after Connection: close or a 101, an HTTP/1.0 answer only when it opted in" {
    const cases = [_]struct { wire: []const u8, want: bool }{
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", .want = true },
        .{ .wire = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", .want = false },
        .{ .wire = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n", .want = false },
        .{ .wire = "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", .want = false },
        .{ .wire = "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n", .want = true },
    };
    for (cases) |c| {
        var r: std.Io.Reader = .fixed(c.wire);
        var head_buf: [512]u8 = undefined;
        const head = try h1.ResponseHead.parse(try h1.readHead(&r, &head_buf));
        try testing.expectEqual(c.want, keepAliveEligible(head));
    }
}

test "pool: an idle connection is handed only to its own origin, never to another host:port" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a = Server.init(io, gpa, .{ .handler = waveHandler });
    defer a.deinit();
    a.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const ta = try std.Thread.spawn(.{}, waveServe, .{&a});
    defer ta.join();
    defer a.shutdown();
    var b = Server.init(io, gpa, .{ .handler = waveHandler });
    defer b.deinit();
    b.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const tb = try std.Thread.spawn(.{}, waveServe, .{&b});
    defer tb.join();
    defer b.shutdown();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var want: [2][32]u8 = undefined;
    const ports = [2]u16{ a.boundAddress().getPort(), b.boundAddress().getPort() };
    // A, B, A, B: each answer must name the server asked, and each origin dials once.
    for ([_]usize{ 0, 1, 0, 1 }) |which| {
        var ub: [64]u8 = undefined;
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/who", .{ports[which]});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings(try std.mem.print(&want[which], "127.0.0.1:{d}", .{ports[which]}), body);
    }
    try testing.expectEqual(@as(usize, 2), client.dialCount());
}

const gz_member = [_]u8{
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57,
    0x28, 0xcf, 0x2f, 0xca, 0x49, 0xd1, 0x51, 0xc8, 0x40, 0x70, 0x14, 0x91, 0x39, 0x03, 0x24, 0xc3,
    0x05, 0x00, 0x92, 0xc2, 0x1b, 0x3c, 0x9d, 0x00, 0x00, 0x00,
};

test "response gzip: a gzip member cut short is an error (bar its last zero bytes), never made-up bytes; the whole member decodes" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var client = Client.init(io, gpa, .{ .pool = .{ .enabled = false }, .decompress = .gzip(4096) });
    defer client.deinit();
    var n: usize = 1;
    while (n <= gz_member.len) : (n += 1) {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        defer listener.deinit(io);
        var reply_buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&reply_buf);
        try w.print("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{n});
        try w.writeAll(gz_member[0..n]);
        var backend: ReplyBackend = .{ .io = io, .listener = &listener, .reply = w.buffered() };
        const bt = try std.Thread.spawn(.{}, ReplyBackend.run, .{&backend});
        var ub: [64]u8 = undefined;
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
        var got: ?[]u8 = null;
        defer if (got) |g| gpa.free(g);
        if (client.request(.get, url, .{})) |r| {
            var res = r;
            defer res.deinit();
            got = res.readAllAlloc(gpa, 4096) catch null;
        } else |_| {
            // Unblock the backend when the request never reached it.
            if (listener.socket.address.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        }
        bt.join();
        // The member ends in three zero bytes (ISIZE = 157): a body cut inside
        // them is padded with the very bytes it lost, and the CRC has already
        // vouched for the data, so those prefixes may decode -- to the exact text.
        if (n < gz_member.len - 3) {
            testing.expect(got == null) catch |e| {
                std.debug.print("gzip prefix of {d} bytes decoded\n", .{n});
                return e;
            };
        } else if (got) |g| {
            try testing.expectEqual(@as(usize, 157), g.len);
            try testing.expect(std.mem.startsWith(u8, g, "hello world, hello world! hello world"));
        } else if (n == gz_member.len) {
            return error.TestUnexpectedResult; // the whole member must decode
        }
    }
}

// ── whole-module mutation run, wave 3: pool bookkeeping ─────────────────────
// Each test below pins a decision of `Pool` that a mutant (a dropped origin
// filter, a flipped age comparison, a skipped reap) used to leave alive. They
// drive `Pool` directly on connections dialed to bare loopback listeners
// (the kernel completes the handshake from its backlog), with explicit
// `now_ms` values so no test depends on the clock.

fn poolWaveClient(io: std.Io, opts: PoolOptions) Client {
    return Client.init(io, testing.allocator, .{ .pool = opts });
}

test "pool.checkout: at the cap without take_idle, the oldest idle connection OF THAT ORIGIN is evicted and its slot inherited" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var l1, const ua = try capTestListener(io);
    defer l1.deinit(io);
    var l2, const ub = try capTestListener(io);
    defer l2.deinit(io);

    var client = poolWaveClient(io, .{ .max_conns_per_host = 2 });
    defer client.deinit();
    var reused = false;
    const a = try client.acquireConn(ua, &reused, null, false, &.{});
    const b = try client.acquireConn(ua, &reused, null, false, &.{});
    const x = try client.acquireConn(ub, &reused, null, false, &.{});
    // `x` (another origin) is the oldest idle connection of all.
    client.pool.release(x, 50);
    client.pool.release(a, 100);
    client.pool.release(b, 200);

    const r = try client.pool.checkout(.http, ua.host, ua.port, 300, false, false, &.{});
    try testing.expect(r == .dial);
    try testing.expect(r.dial.? == a); // not `x`, not `b`
    try testing.expect(!a.holds_slot);
    try testing.expectEqual(@as(usize, 2), client.pool.idle.items.len);
    try testing.expect(client.pool.idle.items[0].conn == x);
    try testing.expect(client.pool.idle.items[1].conn == b);
    a.destroy();
}

test "pool.checkout: idle connections with the same age are evicted first-in first" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var l1, const ua = try capTestListener(io);
    defer l1.deinit(io);

    var client = poolWaveClient(io, .{ .max_conns_per_host = 2 });
    defer client.deinit();
    var reused = false;
    const a = try client.acquireConn(ua, &reused, null, false, &.{});
    const b = try client.acquireConn(ua, &reused, null, false, &.{});
    client.pool.release(a, 100);
    client.pool.release(b, 100);
    const r = try client.pool.checkout(.http, ua.host, ua.port, 300, false, false, &.{});
    try testing.expect(r == .dial and r.dial.? == a);
    a.destroy();
}

test "pool.checkout: with take_idle at the cap an idle HTTP/1.1 connection is handed out; without take_idle it is evicted" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var l1, const ua = try capTestListener(io);
    defer l1.deinit(io);

    // `enabled = false` keeps `acquire` out of the way, so the cap branch
    // decides (the race it exists for: pooled after `acquire` looked).
    var client = poolWaveClient(io, .{ .enabled = false, .max_conns_per_host = 1 });
    defer client.deinit();
    var reused = false;
    const a = try client.acquireConn(ua, &reused, null, true, &.{});
    client.pool.release(a, 100);
    const r = try client.pool.checkout(.http, ua.host, ua.port, 200, true, true, &.{});
    try testing.expect(r == .idle and r.idle == a);
    client.pool.release(a, 100);
    const r2 = try client.pool.checkout(.http, ua.host, ua.port, 200, false, true, &.{});
    try testing.expect(r2 == .dial and r2.dial.? == a);
    a.destroy();
}

test "pool.freeSlot: gives back the slot of the connection's own origin" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var l1, const ua = try capTestListener(io);
    defer l1.deinit(io);
    var l2, const ub = try capTestListener(io);
    defer l2.deinit(io);

    var client = poolWaveClient(io, .{ .max_conns_per_host = 2 });
    defer client.deinit();
    var reused = false;
    const a = try client.acquireConn(ua, &reused, null, false, &.{});
    const b = try client.acquireConn(ub, &reused, null, false, &.{});
    try testing.expectEqual(@as(usize, 2), client.pool.slots.items.len);
    b.destroy(); // origin 2's slot goes, origin 1's stays
    try testing.expectEqual(@as(usize, 1), client.pool.slots.items.len);
    try testing.expect(client.pool.slots.items[0].origin.eql(.http, ua.host, ua.port));
    try testing.expectEqual(@as(u16, 1), client.pool.slots.items[0].n);
    a.destroy();
    try testing.expectEqual(@as(usize, 0), client.pool.slots.items.len);
}

test "pool.acquire: reaps idle connections past idle_timeout_ms of every origin, keeps one exactly at the limit, hands out a fresh match" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var l1, const ua = try capTestListener(io);
    defer l1.deinit(io);
    var l2, const ub = try capTestListener(io);
    defer l2.deinit(io);

    var client = poolWaveClient(io, .{ .idle_timeout_ms = 100, .max_idle_per_host = 10, .max_idle_total = 10 });
    defer client.deinit();
    const c1 = try client.dialConn(ua, false, &.{});
    const c2 = try client.dialConn(ua, false, &.{});
    const c3 = try client.dialConn(ub, false, &.{});
    const c4 = try client.dialConn(ub, false, &.{});
    client.pool.release(c1, 0); // age 1050: stale
    client.pool.release(c2, 1000); // age 50: fresh
    client.pool.release(c3, 0); // stale, another origin
    client.pool.release(c4, 950); // age 100: exactly the limit, not stale

    const got = client.pool.acquire(.http, ua.host, ua.port, 1050, false, &.{});
    try testing.expect(got != null and got.? == c2);
    try testing.expectEqual(@as(usize, 1), client.pool.idle.items.len);
    try testing.expect(client.pool.idle.items[0].conn == c4);
    got.?.destroy();
}

test "pool.sweep: a connection exactly idle_timeout_ms old stays, one millisecond more goes" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var l1, const ua = try capTestListener(io);
    defer l1.deinit(io);

    var client = poolWaveClient(io, .{ .idle_timeout_ms = 100 });
    defer client.deinit();
    client.pool.release(try client.dialConn(ua, false, &.{}), 0);
    client.pool.sweep(100);
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
    client.pool.sweep(101);
    try testing.expectEqual(@as(usize, 0), client.poolIdleCount());
}

test "pool.release: the per-host cap counts only the connection's own origin, and ties evict first-in first" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var l1, const ua = try capTestListener(io);
    defer l1.deinit(io);
    var l2, const ub = try capTestListener(io);
    defer l2.deinit(io);

    {
        // Another origin's idle connection must not count against this one's cap.
        var client = poolWaveClient(io, .{ .max_idle_per_host = 1, .max_idle_total = 10 });
        defer client.deinit();
        client.pool.release(try client.dialConn(ub, false, &.{}), 100);
        client.pool.release(try client.dialConn(ua, false, &.{}), 200);
        try testing.expectEqual(@as(usize, 2), client.poolIdleCount());
    }
    {
        // Per-host cap with equal ages: the first idle one is the one evicted.
        var client = poolWaveClient(io, .{ .max_idle_per_host = 2, .max_idle_total = 10 });
        defer client.deinit();
        const a1 = try client.dialConn(ua, false, &.{});
        const a2 = try client.dialConn(ua, false, &.{});
        const a3 = try client.dialConn(ua, false, &.{});
        client.pool.release(a1, 100);
        client.pool.release(a2, 100);
        client.pool.release(a3, 100);
        try testing.expectEqual(@as(usize, 2), client.pool.idle.items.len);
        try testing.expect(client.pool.idle.items[0].conn == a2);
        try testing.expect(client.pool.idle.items[1].conn == a3);
    }
    {
        // Total cap with equal ages across origins: same rule.
        var client = poolWaveClient(io, .{ .max_idle_per_host = 10, .max_idle_total = 2 });
        defer client.deinit();
        const a1 = try client.dialConn(ua, false, &.{});
        const b1 = try client.dialConn(ub, false, &.{});
        const a2 = try client.dialConn(ua, false, &.{});
        client.pool.release(a1, 100);
        client.pool.release(b1, 100);
        client.pool.release(a2, 100);
        try testing.expectEqual(@as(usize, 2), client.pool.idle.items.len);
        try testing.expect(client.pool.idle.items[0].conn == b1);
        try testing.expect(client.pool.idle.items[1].conn == a2);
    }
}

test "pool.release: when the idle list cannot grow the connection is closed, not leaked" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var l1, const ua = try capTestListener(io);
    defer l1.deinit(io);

    var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
    var client = Client.init(io, fa.allocator(), .{});
    defer client.deinit();
    const conn = try client.dialConn(ua, false, &.{});
    fa.fail_index = fa.alloc_index; // the idle list's first growth fails
    client.pool.release(conn, 100);
    try testing.expectEqual(@as(usize, 0), client.poolIdleCount());
    // `testing.allocator` fails this test if `conn` was not freed.
}

test "pool.release: wakes max_conns_per_host waiters only when a cap is configured" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var l1, const ua = try capTestListener(io);
    defer l1.deinit(io);

    {
        var client = poolWaveClient(io, .{});
        defer client.deinit();
        const before = client.pool.epoch.raw;
        client.pool.release(try client.dialConn(ua, false, &.{}), 100);
        try testing.expectEqual(before, client.pool.epoch.raw);
    }
    {
        var client = poolWaveClient(io, .{ .max_conns_per_host = 1 });
        defer client.deinit();
        var reused = false;
        const c = try client.acquireConn(ua, &reused, null, false, &.{});
        const before = client.pool.epoch.raw;
        client.pool.release(c, 100);
        try testing.expect(client.pool.epoch.raw != before);
    }
}

// ── wave 3: the CA bundle is loaded for a strict TLS dial and only then ─────

fn acceptAndHangUp(io: std.Io, listener: *net.Server) void {
    const s = listener.accept(io) catch return;
    s.close(io);
}

test "dialTls: strict verification loads the CA store, insecure_no_verify does not" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // A host with no readable system CA store cannot show the difference.
    {
        var probe = Client.init(io, gpa, .{});
        defer probe.deinit();
        probe.loadCaBundle() catch return error.SkipZigTest;
    }
    // The peer hangs up on the ClientHello: the dial fails after
    // `ensureCaBundle` (strict) or right away (insecure), before any HTTP.
    inline for (.{ TlsOptions.Verify.strict, TlsOptions.Verify.insecure_no_verify }) |verify| {
        var listener, const url0 = try capTestListener(io);
        defer listener.deinit(io);
        const peer = try std.Thread.spawn(.{}, acceptAndHangUp, .{ io, &listener });
        defer peer.join();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{url0.port});
        var client = Client.init(io, gpa, .{ .tls = .{ .verify = verify }, .connect_timeout_ms = 0, .total_timeout_ms = 0 });
        defer client.deinit();
        try testing.expect(std.meta.isError(client.request(.get, url, .{})));
        try testing.expectEqual(verify == .strict, client.ca_scanned);
    }
}

// ── wave 3: h2 glue and bounded reads ───────────────────────────────────────

test "H2Session: request and openStream default :authority to the connected host:port, an explicit one wins" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    const port = lb.server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    const hs = client.connectH2c("127.0.0.1", port, .{}) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer hs.close();

    var want: [64]u8 = undefined;
    const default_host = try std.mem.print(&want, "host=127.0.0.1:{d}\n", .{port});
    {
        const sid = try hs.request(.get, "/fields", .{});
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expect(std.mem.find(u8, res.body, default_host) != null);
    }
    {
        const sid = try hs.request(.get, "/fields", .{ .authority = "other.example:81" });
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expect(std.mem.find(u8, res.body, "host=other.example:81\n") != null);
        try testing.expect(std.mem.find(u8, res.body, default_host) == null);
    }
    inline for (.{ false, true }) |explicit| {
        const sid = try hs.openStream(.get, "/fields", if (explicit) .{ .authority = "stream.example:82" } else .{});
        try hs.session.closeSend(sid);
        _ = try hs.session.awaitHead(sid);
        var body: [2048]u8 = undefined;
        var n: usize = 0;
        while (n < body.len) {
            const got = try hs.session.readBody(sid, body[n..]);
            if (got == 0) break;
            n += got;
        }
        if (explicit) {
            try testing.expect(std.mem.find(u8, body[0..n], "host=stream.example:82\n") != null);
        } else {
            try testing.expect(std.mem.find(u8, body[0..n], default_host) != null);
        }
    }
}

test "Response.readAllAllocTimeout: 0 means unbounded, not an already expired deadline" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const server = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{server.boundAddress().getPort()});
    var res = try client.request(.get, url, .{});
    defer res.deinit();
    const body = try res.readAllAllocTimeout(gpa, 1024, 0);
    defer gpa.free(body);
    try testing.expectEqualStrings("ok", body);
}

// ── wave 3: gzip body decoder, h2 body edges, options, error order ──────────

fn gunzipOver(raw: *std.Io.Reader, cap: u64) !*Gunzip {
    const g = try testing.allocator.create(Gunzip);
    g.init(raw, cap);
    return g;
}

test "Gunzip: a failed decoder stays failed on every later read, never ends cleanly" {
    var raw: PieceReader = .{
        .data = &gz_member,
        .piece = 7,
        .reader = .{ .vtable = &.{ .stream = PieceReader.stream }, .buffer = &.{}, .seek = 0, .end = 0 },
    };
    // A cap far below the 157 decoded bytes: the first read that crosses it fails.
    const g = try gunzipOver(&raw.reader, 10);
    defer testing.allocator.destroy(g);
    var out: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try testing.expectError(error.ReadFailed, g.reader.streamRemaining(&w));
    try testing.expect(g.failure.? == error.BodyTooLarge);
    // Reading again, however often, must not walk the decoder to the member's
    // end and report a clean EOF for a body that was refused.
    for (0..400) |_| {
        var w2: std.Io.Writer = .fixed(&out);
        try testing.expectError(error.ReadFailed, g.reader.streamRemaining(&w2));
    }
    try testing.expect(g.state != .done);
    // ... and the recorded cause is still the first one, not whatever a later
    // read tripped over (`Response.readFailure` reports it).
    try testing.expect(g.failure.? == error.BodyTooLarge);
}

test "Gunzip: a read of the transport that fails is final, wherever it was" {
    const FailsOnce = @import("cut_read_test.zig").FailsOnce;
    for (0..gz_member.len) |at| {
        errdefer std.debug.print("failed at {d}\n", .{at});
        var in_buf: [64]u8 = undefined;
        var src: FailsOnce = .init(&gz_member, at, &in_buf);
        const g = try gunzipOver(&src.interface, 4096);
        defer testing.allocator.destroy(g);
        var out: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try testing.expectError(error.ReadFailed, g.reader.streamRemaining(&w));
        const before = w.end;
        for (0..3) |_| try testing.expectError(error.ReadFailed, g.reader.streamRemaining(&w));
        try testing.expectEqual(before, w.end);
        // Not the body's fault: `Response.readFailure` asks the connection.
        try testing.expectEqual(@as(?Error, null), g.failure);
    }
}

test "Gunzip: a read with a zero limit returns 0 and decodes nothing" {
    var raw: PieceReader = .{
        .data = &gz_member,
        .piece = 7,
        .reader = .{ .vtable = &.{ .stream = PieceReader.stream }, .buffer = &.{}, .seek = 0, .end = 0 },
    };
    const g = try gunzipOver(&raw.reader, 4096);
    defer testing.allocator.destroy(g);
    var out: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    // Into the member body first (a real read), then a zero-limit one.
    // (A read may legitimately return 0 while the decoder takes in input.)
    var first: usize = 0;
    for (0..64) |_| {
        first += try Gunzip.stream(&g.reader, &w, .limited(64));
        if (first > 0) break;
    }
    try testing.expect(first > 0);
    try testing.expectEqual(@as(@TypeOf(g.state), .body), g.state);
    try testing.expectEqual(@as(usize, 0), try Gunzip.stream(&g.reader, &w, .limited(0)));
    try testing.expectEqual(@as(?Error, null), g.failure);
    // And the member still decodes to its full text afterwards.
    const rest = try g.reader.streamRemaining(&w);
    try testing.expectEqual(@as(usize, 157), first + rest);
}

test "checkOptions: pool.max_idle_total exactly at the reap batch is accepted, one more is refused" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_idle_total = Pool.max_reap_batch } });
        defer client.deinit();
        try client.checkOptions();
    }
    {
        var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_idle_total = Pool.max_reap_batch + 1 } });
        defer client.deinit();
        try testing.expectError(error.InvalidOptions, client.checkOptions());
    }
    {
        var client = Client.init(io, testing.allocator, .{ .read_buffer_size = 0 });
        defer client.deinit();
        try testing.expectError(error.InvalidOptions, client.checkOptions());
    }
}

test "request errors come in a fixed order: an https URL given to the plaintext twins is UnsupportedScheme before the header or method is looked at" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    const bad = [_]http.Header{.{ .name = "Bad Name", .value = "x" }};
    try testing.expectError(error.UnsupportedScheme, client.requestPlain(.get, "https://example.invalid/", .{ .headers = &bad }));
    try testing.expectError(error.UnsupportedScheme, client.requestStreamingPlain(.put, "https://example.invalid/", .{ .headers = &bad }, 0));
    // The same headers on an http URL are what they are: invalid.
    try testing.expectError(error.InvalidHeader, client.requestPlain(.get, "http://example.invalid/", .{ .headers = &bad }));
}

test "requestPlain: a redirect to https:// is UnsupportedScheme, decided before the redirect filter and before any dial" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
    defer listener.deinit(io);
    var backend: ReplyBackend = .{
        .io = io,
        .listener = &listener,
        .reply = "HTTP/1.1 302 Found\r\nLocation: https://other.invalid/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    };
    const bt = try std.Thread.spawn(.{}, ReplyBackend.run, .{&backend});
    defer bt.join();

    const Never = struct {
        fn allow(_: ?*anyopaque, from: http.Url, to: http.Url) bool {
            // Lets the first dial through, refuses every redirect target.
            return std.mem.eql(u8, from.host, to.host) and from.scheme == to.scheme and from.port == to.port;
        }
    };
    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    try testing.expectError(error.UnsupportedScheme, client.requestPlain(.get, url, .{ .redirect_filter = .{ .allow = Never.allow } }));
}

test "Url.parse: an authority with no host is BadUrl" {
    try testing.expectError(error.BadUrl, http.Url.parse("http://:80/"));
    try testing.expectError(error.BadUrl, http.Url.parse("https://:443/x"));
}

fn writeHeadFor(buf: []u8, headers: []const http.Header) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    const url = try http.Url.parse("http://h.example/p");
    try writeRequestHeadVia(&w, null, null, .get, "", url, headers, "ua", .none, false, true, false);
    return w.buffered();
}

test "request head: Connection: Upgrade is sent only for a Connection header that names upgrade, together with an Upgrade header" {
    var buf: [1024]u8 = undefined;
    // A header that merely has the value "upgrade" is not a Connection header.
    const other = [_]http.Header{ .{ .name = "X-Thing", .value = "upgrade" }, .{ .name = "Upgrade", .value = "websocket" } };
    const h1_text = try writeHeadFor(&buf, &other);
    try testing.expect(std.mem.find(u8, h1_text, "Connection: close\r\n") != null);
    try testing.expect(std.mem.find(u8, h1_text, "Connection: Upgrade") == null);
    // A Connection header without the token (and no Upgrade) stays managed.
    const plain = [_]http.Header{.{ .name = "Connection", .value = "keep-alive" }};
    const h2_text = try writeHeadFor(&buf, &plain);
    try testing.expect(std.mem.find(u8, h2_text, "Connection: close\r\n") != null);
    try testing.expect(std.mem.find(u8, h2_text, "keep-alive") == null);
    // Both: the upgrade goes through.
    const both = [_]http.Header{ .{ .name = "connection", .value = "keep-alive, Upgrade" }, .{ .name = "Upgrade", .value = "websocket" } };
    const h3_text = try writeHeadFor(&buf, &both);
    try testing.expect(std.mem.find(u8, h3_text, "Connection: Upgrade\r\n") != null);
    try testing.expect(std.mem.find(u8, h3_text, "Connection: close") == null);
}

// ── CONNECT through a proxy: status range and IPv6 authority ────────────────

const ProxyStub = struct {
    io: std.Io,
    listener: *net.Server,
    reply: []const u8,
    head_buf: [512]u8 = undefined,
    head_len: usize = 0,

    fn run(p: *ProxyStub) void {
        const s = p.listener.accept(p.io) catch return;
        defer s.close(p.io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        var head: [1024]u8 = undefined;
        const block = h1.readHead(&sr.interface, &head) catch return;
        const n = @min(block.len, p.head_buf.len);
        @memcpy(p.head_buf[0..n], block[0..n]);
        p.head_len = n;
        sw.interface.writeAll(p.reply) catch return;
        sw.interface.flush() catch return;
    }
};

/// Send one `request` to `target` through a proxy stub that answers the
/// CONNECT with `reply`; returns the request's error and the CONNECT head the
/// stub saw.
fn connectViaStub(reply: []const u8, target: []const u8, captured: *[512]u8, captured_len: *usize, err_out: *anyerror) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
    defer listener.deinit(io);
    var stub: ProxyStub = .{ .io = io, .listener = &listener, .reply = reply };
    const t = try std.Thread.spawn(.{}, ProxyStub.run, .{&stub});
    const port = listener.socket.address.getPort();
    var pb: [64]u8 = undefined;
    const proxy_text = try std.mem.print(&pb, "http://127.0.0.1:{d}", .{port});
    var client = Client.init(io, gpa, .{
        .proxy = .{ .https = proxy_text },
        .tls = .{ .verify = .insecure_no_verify },
        .connect_timeout_ms = 3000,
        .total_timeout_ms = 5000,
    });
    defer client.deinit();
    const result = client.request(.get, target, .{});
    // Unblock the stub when the request never reached it, then join.
    if (net.IpAddress.parse("127.0.0.1", port)) |a| {
        if (a.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
    } else |_| {}
    t.join();
    captured_len.* = stub.head_len;
    @memcpy(captured[0..stub.head_len], stub.head_buf[0..stub.head_len]);
    if (result) |r| {
        var res = r;
        res.deinit();
        return error.TestUnexpectedResult;
    } else |err| err_out.* = err;
}

test "CONNECT: a 2xx reply (299 included) opens the tunnel, anything else is ProxyRefused" {
    var cap: [512]u8 = undefined;
    var n: usize = 0;
    // 299: the tunnel is open, so the next thing that fails is the TLS
    // handshake with whatever the proxy then says (here: nothing, it hangs up).
    var e: anyerror = undefined;
    try connectViaStub("HTTP/1.1 299 Odd\r\n\r\n", "https://target.example:9/", &cap, &n, &e);
    try testing.expect(e != error.ProxyRefused);
    try testing.expect(std.mem.startsWith(u8, cap[0..n], "CONNECT target.example:9 HTTP/1.1\r\nHost: target.example:9\r\n"));
    try connectViaStub("HTTP/1.1 300 Multiple\r\n\r\n", "https://target.example:9/", &cap, &n, &e);
    try testing.expect(e == error.ProxyRefused);
    try connectViaStub("HTTP/1.1 199 Odd\r\n\r\n", "https://target.example:9/", &cap, &n, &e);
    try testing.expect(e == error.ProxyRefused);
    try connectViaStub("HTTP/1.1 403 Forbidden\r\n\r\n", "https://target.example:9/", &cap, &n, &e);
    try testing.expect(e == error.ProxyRefused);
}

test "CONNECT: an IPv6 literal target is sent bracketed, port explicit" {
    var cap: [512]u8 = undefined;
    var n: usize = 0;
    var e: anyerror = undefined;
    try connectViaStub("HTTP/1.1 403 Forbidden\r\n\r\n", "https://[2001:db8::1]:8443/", &cap, &n, &e);
    try testing.expect(e == error.ProxyRefused);
    try testing.expect(std.mem.startsWith(u8, cap[0..n], "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n"));
}

// ── wave 3: streaming uploads ───────────────────────────────────────────────

test "streaming: the cookie jar captures the response of an upload, the chunked framing carries a null-length body" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();

    inline for (.{ false, true }) |plain| {
        var echo: EchoJar = .{};
        var client = Client.init(io, gpa, .{ .cookie_jar = echo.jar() });
        defer client.deinit();
        // Set-Cookie on /hello: only a captured streaming response stores it.
        var up = try if (plain)
            client.requestStreamingPlain(.post, lb.url("/hello"), .{}, 0)
        else
            client.requestStreaming(.post, lb.url("/hello"), .{}, 0);
        var res = try up.finish();
        drainAndDeinit(&res);
        try testing.expectEqual(@as(usize, 1), echo.stores);
        try testing.expectEqualStrings("/hello", echo.stored_from[0..echo.stored_from_len]);

        // A body of unknown length goes out chunked and arrives whole.
        var up2 = try if (plain)
            client.requestStreamingPlain(.post, lb.url("/echo"), .{}, null)
        else
            client.requestStreaming(.post, lb.url("/echo"), .{}, null);
        try up2.writer().writeAll("abc");
        try up2.writer().writeAll("defgh");
        var res2 = try up2.finish();
        defer res2.deinit();
        const body = try res2.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("abcdefgh", body);
    }
}

test "streaming: an allocation failure while the Upload is assembled closes the acquired connection" {
    const io_gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(io_gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var listener, const url0 = try capTestListener(io);
    defer listener.deinit(io);
    var ub: [64]u8 = undefined;
    const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/", .{url0.port});

    inline for (.{ false, true }) |plain| {
        var echo: EchoJar = .{};
        // Count the allocations of one successful call; the last one is the
        // copy of the URL for the cookie jar.
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
        var count: usize = 0;
        {
            var client = Client.init(io, fa.allocator(), .{ .cookie_jar = echo.jar() });
            defer client.deinit();
            var up = try if (plain) client.requestStreamingPlain(.put, url, .{}, 0) else client.requestStreaming(.put, url, .{}, 0);
            count = fa.alloc_index;
            up.abort();
        }
        var fa2 = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = count - 1 });
        var client = Client.init(io, fa2.allocator(), .{ .cookie_jar = echo.jar() });
        defer client.deinit();
        try testing.expectError(error.OutOfMemory, if (plain) client.requestStreamingPlain(.put, url, .{}, 0) else client.requestStreaming(.put, url, .{}, 0));
        // `testing.allocator` fails this test if the connection leaked.
    }
}

/// Accepts connections and resets each at once (`SO_LINGER{1,0}`), so the
/// client's writes fail instead of queueing.
fn rstEveryone(io: std.Io, listener: *net.Server, accepted: *std.atomic.Value(u32)) void {
    while (true) {
        const s = listener.accept(io) catch return;
        _ = accepted.fetchAdd(1, .release);
        const l = std.posix.linger{ .onoff = 1, .linger = 0 };
        std.posix.setsockopt(s.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.LINGER, std.mem.asBytes(&l)) catch {};
        s.close(io);
        if (accepted.load(.acquire) >= 2) return;
    }
}

test "streaming: a request head that cannot be written to a FRESH connection is an error, not a silent second dial" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Stale-connection retries are for REUSED connections only: a fresh one
    // that fails has no history to blame.
    inline for (.{ false, true }) |plain| {
        var listener, const url0 = try capTestListener(io);
        defer listener.deinit(io);
        var accepted: std.atomic.Value(u32) = .init(0);
        const t = try std.Thread.spawn(.{}, rstEveryone, .{ io, &listener, &accepted });
        var ub: [64]u8 = undefined;
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/", .{url0.port});
        // Far more than the socket buffers hold: the head's own write must hit the reset.
        const big = try gpa.alloc(u8, 16 * 1024 * 1024);
        defer gpa.free(big);
        @memset(big, 'a');
        const headers = [_]http.Header{.{ .name = "X-Big", .value = big }};

        var client = Client.init(io, gpa, .{});
        defer client.deinit();
        const result = if (plain)
            client.requestStreamingPlain(.put, url, .{ .headers = &headers }, 0)
        else
            client.requestStreaming(.put, url, .{ .headers = &headers }, 0);
        const failed = if (result) |u| blk: {
            var up = u;
            up.abort();
            break :blk false;
        } else |err| blk: {
            try testing.expect(isStaleConnError(err));
            break :blk true;
        };
        // Release the accept loop (it waits for a second connection) and join.
        if (net.IpAddress.parse("127.0.0.1", url0.port)) |a| {
            if (a.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        } else |_| {}
        t.join();
        try testing.expect(failed);
        try testing.expectEqual(@as(usize, 1), client.dialCount());
    }
}

// ── wave 3: h2 body reader edges ────────────────────────────────────────────

test "http2: a zero-limit read returns 0, and an upload that wrote nothing still finishes" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();

    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));
    {
        var res = try client.request(.get, lb.url("/hello"), .{});
        defer res.deinit();
        try testing.expectEqual(Proto.http2, res.proto());
        var out: [32]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try testing.expectEqual(@as(usize, 0), try res.reader().stream(&w, .limited(0)));
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("hello h2", body); // nothing was lost or failed
    }
    {
        var up = try client.requestStreaming(.post, lb.url("/echo"), .{}, null);
        var res = try up.finish();
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("", body);
    }
}

// ── wave 3: timeouts of 0 mean "none", IPv6 literals dial ───────────────────

test "options: connect_timeout_ms = 0 and total_timeout_ms = 0 mean unbounded, not already expired" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const server = try poolTestLoopback(io, 0);
    defer testing.allocator.destroy(server);
    defer server.deinit();
    const thread = try std.Thread.spawn(.{}, poolTestServeWrap, .{server});
    defer thread.join();
    defer server.shutdown();
    var client = Client.init(io, gpa, .{ .connect_timeout_ms = 0, .total_timeout_ms = 0 });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/", .{server.boundAddress().getPort()});
    var res = try client.request(.get, url, .{});
    defer res.deinit();
    const body = try res.readAllAlloc(gpa, 16);
    defer gpa.free(body);
    try testing.expectEqualStrings("ok", body);
}

test "dial: an IPv6 literal host is dialed as an address" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = net.IpAddress.parse("::1", 0) catch return error.SkipZigTest;
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("no IPv6 loopback ({t})", .{err});
    defer listener.deinit(io);
    var backend: ReplyBackend = .{ .io = io, .listener = &listener, .reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok" };
    const bt = try std.Thread.spawn(.{}, ReplyBackend.run, .{&backend});
    defer bt.join();
    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const url = try std.mem.print(&ub, "http://[::1]:{d}/", .{listener.socket.address.getPort()});
    var res = client.request(.get, url, .{}) catch |err| {
        // The reply thread would wait for a connection that never came.
        if (net.IpAddress.parse("::1", listener.socket.address.getPort())) |a| {
            if (a.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        } else |_| {}
        return err;
    };
    defer res.deinit();
    try testing.expectEqual(@as(u16, 200), res.status);
}

test "http2: many sequential requests on one connection finish cleanly (a finished stream is released, not reset)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));
    for (0..300) |_| {
        var res = try client.request(.get, lb.url("/hello"), .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("hello h2", body);
    }
    // A reset per request would have tripped the server's rapid-reset
    // accounting (GOAWAY) long before; every exchange ran on the primed connection.
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

/// First connection: sleeps past the client's budget, then redirects to /next;
/// second connection: answers 200.
fn slowRedirectOrigin(io: std.Io, listener: *net.Server) void {
    var n: u32 = 0;
    while (n < 2) : (n += 1) {
        const s = listener.accept(io) catch return;
        defer s.close(io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        var sw = s.writer(io, &wbuf);
        var head: [1024]u8 = undefined;
        _ = h1.readHead(&sr.interface, &head) catch return;
        if (n == 0) {
            io.sleep(.fromMilliseconds(250), .awake) catch return;
            sw.interface.writeAll("HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") catch return;
        } else {
            sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch return;
        }
        sw.interface.flush() catch return;
    }
}

test "request: a redirect chain does not start a new hop on a spent total_timeout_ms (inline, no task to cancel)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    inline for (.{ false, true }) |plain| {
        var listener, const url0 = try capTestListener(io);
        defer listener.deinit(io);
        const t = try std.Thread.spawn(.{}, slowRedirectOrigin, .{ io, &listener });
        var client = Client.init(io, gpa, .{ .inline_blocking = true, .total_timeout_ms = 80 });
        defer client.deinit();
        var ub: [64]u8 = undefined;
        const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/", .{url0.port});
        const result = if (plain) client.requestPlain(.get, url, .{}) else client.request(.get, url, .{});
        // Release the origin's second accept if the client never came back.
        if (net.IpAddress.parse("127.0.0.1", url0.port)) |a| {
            if (a.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        } else |_| {}
        t.join();
        if (result) |r| {
            var res = r;
            res.deinit();
            return error.TestUnexpectedResult;
        } else |err| try testing.expect(err == error.Timeout);
    }
}

/// Head and half the body at once, the other half 300 ms later.
fn slowBodyOrigin(io: std.Io, listener: *net.Server) void {
    const s = listener.accept(io) catch return;
    defer s.close(io);
    var rbuf: [1024]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = s.reader(io, &rbuf);
    var sw = s.writer(io, &wbuf);
    var head: [1024]u8 = undefined;
    _ = h1.readHead(&sr.interface, &head) catch return;
    sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nok") catch return;
    sw.interface.flush() catch return;
    io.sleep(.fromMilliseconds(300), .awake) catch return;
    sw.interface.writeAll("ok") catch return;
    sw.interface.flush() catch return;
}

test "Response.readAllAllocTimeout: 0 waits for a slow body instead of timing out at once" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var listener, const url0 = try capTestListener(io);
    defer listener.deinit(io);
    const t = try std.Thread.spawn(.{}, slowBodyOrigin, .{ io, &listener });
    defer t.join();
    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const url = try std.mem.print(&ub, "http://127.0.0.1:{d}/", .{url0.port});
    var res = try client.request(.get, url, .{});
    defer res.deinit();
    const body = try res.readAllAllocTimeout(gpa, 64, 0);
    defer gpa.free(body);
    try testing.expectEqualStrings("okok", body);
}

// ── tests (wave 4: a raw h2 peer, and the cancel rigs) ──────────────────────
//
// `RawH2Peer` is one TCP connection spoken by an `h2.Connection` in server
// role, with a script that decides what leaves the wire and WHEN: the second
// half of a script is released by `gate`, which the test sets once the client
// has the first half, so the HEADERS and the later RST_STREAM/DATA frame are
// two separate reads by construction. (The loopback `Server` batches its wire
// flush, so HEADERS and a reset arrive together there and `request` itself
// fails.) The client reaches it by prior knowledge (`primeH2c`).

const wave4_ok_fields = [_]hpack.Field{.{ .name = ":status", .value = "200" }};

const RawH2Peer = struct {
    io: std.Io,
    listener: *net.Server,
    script: Script,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),
    /// Set once the first request HEADERS has arrived.
    got_request: std.atomic.Value(u32) = .init(0),
    /// Set by the test: release the second half of the script.
    gate: std.atomic.Value(u32) = .init(0),
    /// The head of the answer.
    head: []const hpack.Field = &wave4_ok_fields,

    const Script = enum {
        /// 200 HEADERS without END_STREAM, then (gate) RST_STREAM(CANCEL).
        head_then_rst,
        /// 200 HEADERS without END_STREAM, then (gate) DATA "boo" + END_STREAM.
        head_then_data,
        /// Nothing after the handshake.
        silent,
    };

    fn run(p: *RawH2Peer) void {
        p.serve() catch {};
    }

    fn release(p: *RawH2Peer, port: u16) void {
        releaseCancelPeer(p.io, &p.stop, &p.accepted, port);
    }

    fn flush(w: *std.Io.Writer, wire: *std.ArrayList(u8)) !void {
        if (wire.items.len == 0) return;
        try w.writeAll(wire.items);
        try w.flush();
        wire.clearRetainingCapacity();
    }

    fn awaitGate(p: *RawH2Peer) void {
        while (p.gate.load(.acquire) == 0 and p.stop.load(.acquire) == 0)
            p.io.sleep(.fromMilliseconds(1), .awake) catch return;
    }

    fn serve(p: *RawH2Peer) !void {
        const gpa = testing.allocator;
        const s = try p.listener.accept(p.io);
        p.accepted.store(1, .release);
        defer s.close(p.io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        const r = &sr.interface;
        const w = &sw.interface;
        var conn: h2.Connection = .init(gpa, .server, .{});
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer {
            for (events.items) |*ev| ev.deinit(gpa);
            events.deinit(gpa);
        }
        try conn.sendPreface(&wire);
        try flush(w, &wire);
        var answered = false;
        while (true) {
            _ = try r.peekGreedy(1);
            const bytes = r.buffered();
            try conn.recv(bytes, &wire, &events);
            r.toss(bytes.len);
            var request_sid: ?u31 = null;
            for (events.items) |*ev| {
                switch (ev.*) {
                    .headers => |h| {
                        if (request_sid == null) request_sid = h.stream_id;
                    },
                    else => {},
                }
                ev.deinit(gpa);
            }
            events.clearRetainingCapacity();
            try flush(w, &wire);
            const id = request_sid orelse continue;
            if (answered) continue;
            answered = true;
            p.got_request.store(1, .release);
            switch (p.script) {
                .silent => {},
                .head_then_rst => {
                    try conn.sendHeaders(&wire, id, p.head, false);
                    try flush(w, &wire);
                    p.awaitGate();
                    try conn.sendRstStream(&wire, id, .cancel);
                    try flush(w, &wire);
                },
                .head_then_data => {
                    try conn.sendHeaders(&wire, id, p.head, false);
                    try flush(w, &wire);
                    p.awaitGate();
                    try conn.sendData(&wire, id, "boo", true);
                    try flush(w, &wire);
                },
            }
        }
    }
};

/// The shared setup of the raw-h2 tests: a loopback listener, the peer
/// thread and a primed client are built by the test body; this only builds
/// the origin URL.
fn wave4Url(buf: []u8, port: u16) ![]const u8 {
    return std.mem.print(buf, "http://127.0.0.1:{d}/", .{port});
}

// 9052 / 25052: an h2 read failure AFTER the head. The failure is the
// connection's `H2Conn.failure`; `Response.readFailure` must report it
// (9052 drops the h2 arm, and the answer falls back to a plain ReadFailed),
// and `bodyStream` must keep reporting it on every later read (25052 drops
// the sticky check: the second read asks the session again, whose stream was
// dropped by the first failure, and the answer turns into MalformedResponse).
test "wave4: http2: a stream reset after the head is StreamReset on the first and on every later read (9052, 25052)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("wave4 h2 reset test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: RawH2Peer = .{ .io = io, .listener = &listener, .script = .head_then_rst };
    const peer_thread = try std.Thread.spawn(.{}, RawH2Peer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try wave4Url(&url_buf, port);
    try primeH2c(&client, url);

    var res = try client.request(.get, url, .{});
    defer res.deinit();
    try testing.expectEqual(@as(u16, 200), res.status);
    // The head is in our hands; only now does the reset leave the peer.
    peer.gate.store(1, .release);

    var buf: [16]u8 = undefined;
    try testing.expectError(error.ReadFailed, res.reader().readSliceShort(&buf));
    try testing.expectEqual(@as(Error, error.StreamReset), res.readFailure());
    // Sticky: the same failure again, not a new one.
    try testing.expectError(error.ReadFailed, res.reader().readSliceShort(&buf));
    try testing.expectEqual(@as(Error, error.StreamReset), res.readFailure());
}

test "http2: a body cut short of its content-length by END_STREAM is no whole body, with either way to read it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ false, true }) |buffered| {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| {
            return testkit.loopbackSkip("h2 cut body test listen failed ({t})", .{err});
        };
        defer listener.deinit(io);
        const port = listener.socket.address.getPort();

        var peer: RawH2Peer = .{ .io = io, .listener = &listener, .script = .head_then_data, .head = &.{
            .{ .name = ":status", .value = "200" },
            .{ .name = "content-length", .value = "100" },
        } };
        peer.gate.store(1, .release);
        const peer_thread = try std.Thread.spawn(.{}, RawH2Peer.run, .{&peer});
        defer peer_thread.join();
        defer peer.release(port);

        var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try wave4Url(&url_buf, port);
        try primeH2c(&client, url);

        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        if (buffered) {
            try testing.expectError(error.MalformedResponse, res.readAllAlloc(testing.allocator, 1024));
        } else {
            var buf: [3]u8 = undefined;
            try res.reader().readSliceAll(&buf);
            try testing.expectEqualStrings("boo", &buf);
            try testing.expectError(error.ReadFailed, res.reader().takeByte());
            try testing.expectEqual(@as(Error, error.MalformedResponse), res.readFailure());
        }
    }
}

// 9132 / 9134: after a HEAD request the response has no body, whatever a
// hostile peer sends. The peer answers a HEAD with HEADERS (no END_STREAM)
// and then a DATA frame; only the `method == .head` arm of `setupBodyH2` keeps
// the DATA from reaching the caller.
test "wave4: http2: a HEAD response has no body even when the peer sends DATA after the head (9132, 9134)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("wave4 h2 HEAD test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: RawH2Peer = .{ .io = io, .listener = &listener, .script = .head_then_data };
    const peer_thread = try std.Thread.spawn(.{}, RawH2Peer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try wave4Url(&url_buf, port);
    try primeH2c(&client, url);

    var res = try client.request(.head, url, .{});
    defer res.deinit();
    try testing.expectEqual(@as(u16, 200), res.status);
    peer.gate.store(1, .release);
    try testing.expectEqual(@as(usize, 0), try res.reader().discardRemaining());
}

// 25049 / 25050: a cancelation that reaches an h2 read must stay a
// cancelation. The session folds a failed read into ConnectionClosed;
// `mapError` asks `conn.readFailure()` and turns it back into Canceled. The
// peer finishes the handshake, takes the request and says nothing, so the
// client's head read is parked in the kernel when the cancel arrives.
test "wave4: http2: a canceled head read surfaces Canceled, not ConnectionClosed (25049, 25050)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("wave4 h2 cancel test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: RawH2Peer = .{ .io = io, .listener = &listener, .script = .silent };
    const peer_thread = try std.Thread.spawn(.{}, RawH2Peer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    // `total_timeout_ms = 0`: `request` then runs on this task, so the cancel
    // is the one that has to reach the blocked read itself (see the
    // request-head write test above for the same reasoning).
    var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 0 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try wave4Url(&url_buf, port);
    try primeH2c(&client, url);

    var fut = try io.concurrent(requestOnce, .{ &client, url, RequestOptions{} });
    const reached = awaitPeerFlag(io, &peer.got_request, cancel_peer_watchdog_ms);
    const result = fut.cancel(io);
    try testing.expect(reached);
    try testing.expectError(error.Canceled, result);
}

fn streamedPost(c: *Client, url: []const u8) anyerror!u16 {
    var up = try c.requestStreaming(.post, url, .{}, null);
    up.writer().writeAll("body") catch |err| {
        up.abort();
        return err;
    };
    var res = try up.finish();
    defer res.deinit();
    return res.status;
}

fn keyedRequest(c: *Client, method: http.Method, url: []const u8, headers: []const http.Header) anyerror!u16 {
    var res = try c.request(method, url, .{ .headers = headers });
    defer res.deinit();
    return res.status;
}

fn wholeRequest(c: *Client, method: http.Method, url: []const u8, body: ?[]const u8) anyerror!u16 {
    var res = try c.request(method, url, .{ .body = body });
    defer res.deinit();
    return res.status;
}

test "http2: requests that waited behind a canceled upload are made again, also without a limit of time" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Deaf = @import("h2_turns_test.zig").Deaf;
    var server: Deaf = undefined;
    try server.start(io);
    defer server.stop();
    var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 0 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try wave4Url(&url_buf, server.port());
    try primeH2c(&client, url);
    const sync = &client.pool.idle.items[0].conn.h2.?.sync;

    const much = try testing.allocator.alloc(u8, 32 << 20);
    defer testing.allocator.free(much);
    @memset(much, 'm');
    var up = try io.concurrent(wholeRequest, .{ &client, .post, url, much });
    defer _ = up.cancel(io) catch {};
    try server.waitStuck(sync);
    try server.fill(client.pool.idle.items[0].conn.stream);
    var get = try io.concurrent(wholeRequest, .{ &client, .get, url, null });
    defer _ = get.cancel(io) catch {};
    var post = try io.concurrent(wholeRequest, .{ &client, .post, url, "body" });
    defer _ = post.cancel(io) catch {};
    var streamed = try io.concurrent(streamedPost, .{ &client, url });
    defer _ = streamed.cancel(io) catch {};
    try io.sleep(.fromMilliseconds(30), .awake); // until they wait
    try testing.expectError(error.Canceled, up.cancel(io));
    try server.waitLater(3);
    for ([_]*std.Io.Future(anyerror!u16){ &get, &post, &streamed }) |f| try testing.expectEqual(200, try f.await(io));
    try testing.expectEqual(1, server.first.load(.acquire));
    try testing.expectEqual(3, server.later.load(.acquire));
}

test "http2: a request canceled on a full socket returns, and the next one gets a connection of its own" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const turns = @import("h2_turns_test.zig");
    var server: turns.Deaf = undefined;
    try server.start(io);
    defer server.stop();
    var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 0 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try wave4Url(&url_buf, server.port());
    try primeH2c(&client, url);
    const conn = client.pool.idle.items[0].conn;
    var get = try io.concurrent(wholeRequest, .{ &client, .get, url, null });
    defer _ = get.cancel(io) catch {};
    try server.waitFirst();
    var socket: turns.FullSocket = .{ .io = io, .stream = conn.stream };
    try server.fill(socket.stream);
    var rescue: turns.Rescue = undefined;
    try rescue.start(io, &socket, turns.FullSocket.cut);
    const got = get.cancel(io);
    try testing.expect(!rescue.wasLate(io));
    try testing.expectError(error.Canceled, got);
    try testing.expectEqual(200, try wholeRequest(&client, .get, url, null));
    try testing.expectEqual(1, server.later.load(.acquire));
}

test "http2: a request the server may have is not sent again when an upload beside it is canceled, unless its method allows it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const much = try testing.allocator.alloc(u8, 32 << 20);
    defer testing.allocator.free(much);
    @memset(much, 'm');
    const Deaf = @import("h2_turns_test.zig").Deaf;
    for ([_]?http.Method{ .post, .get, null }) |m| {
        const method = m orelse .post;
        // null: a POST whose caller allows it.
        const key: []const http.Header = if (m == null) &.{.{ .name = "Idempotency-Key", .value = "k" }} else &.{};
        var server: Deaf = undefined;
        try server.start(io);
        defer server.stop();
        var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 0 });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try wave4Url(&url_buf, server.port());
        try primeH2c(&client, url);
        const sync = &client.pool.idle.items[0].conn.h2.?.sync;
        // The whole request is in its head, and the server has that.
        var order = try io.concurrent(keyedRequest, .{ &client, method, url, key });
        defer _ = order.cancel(io) catch {};
        try server.waitFirst();
        var up = try io.concurrent(wholeRequest, .{ &client, .post, url, much });
        defer _ = up.cancel(io) catch {};
        try server.waitStuck(sync);
        try server.fill(client.pool.idle.items[0].conn.stream);
        try testing.expectError(error.Canceled, up.cancel(io));
        if (m == .post) {
            try testing.expectError(error.RequestLost, order.await(io));
            try testing.expectEqual(0, server.later.load(.acquire));
        } else {
            try testing.expectEqual(200, try order.await(io));
            try testing.expectEqual(1, server.later.load(.acquire));
        }
    }
}

test "http2: a request that a pooled connection's server refuses is made again, whatever its method, and an early answer is the result" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const body: [5000]u8 = @splat('b');
    // GOAWAY that leaves the stream out, and the connection stays; REFUSED_STREAM;
    // 400 and a reset without error.
    const goaway = [_]u8{ 0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const refused = [_]u8{ 0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7 };
    const early = [_]u8{ 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x8c } ++ [_]u8{ 0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    const Case = struct { says: []const u8, body: ?[]const u8, status: u16 = 200, later: u32 = 1 };
    for ([_]Case{
        .{ .says = &goaway, .body = &body }, // which waits for the stream's window
        .{ .says = &goaway, .body = null },
        .{ .says = &refused, .body = &body },
        .{ .says = &refused, .body = null },
        .{ .says = &early, .body = &body, .status = 400, .later = 0 },
    }) |case| {
        var server: @import("h2_turns_test.zig").Deaf = undefined;
        try server.startAs(io, true);
        defer server.stop();
        var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 0 });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try wave4Url(&url_buf, server.port());
        try primeH2c(&client, url);
        const h = client.pool.idle.items[0].conn.h2.?;
        const sync = &h.sync;
        {
            sync.lock();
            defer sync.unlock();
            while (h.session.conn.conn_send_window < 1 << 30) try h.session.poll(); // the stream's is 1000 now
        }
        var post = try io.concurrent(wholeRequest, .{ &client, .post, url, case.body });
        defer _ = post.cancel(io) catch {};
        try server.waitFirst();
        while (true) : (try io.sleep(.fromMilliseconds(1), .awake)) {
            sync.lock();
            defer sync.unlock();
            if (sync.reading) break;
        }
        try server.say(case.says);
        if (case.later != 0) try server.waitLater(case.later);
        try testing.expectEqual(case.status, try post.await(io));
        try testing.expectEqual(case.later, server.later.load(.acquire));
        try testing.expectEqual(1, server.first.load(.acquire));
    }
}

test "http2: a pooled connection that the server ended while nothing ran on it is not given a request, with a GOAWAY or without" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // 200 to stream 1; GOAWAY, no error, the last stream it took is 1.
    const ok = [_]u8{ 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88 };
    const goaway = [_]u8{ 0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    const ping = [_]u8{ 0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8 };
    const How = enum { goaway, closed, ping_goaway, ping_closed };
    for ([_]How{ .goaway, .closed, .ping_goaway, .ping_closed }) |how| {
        errdefer std.debug.print("ended by: {t}\n", .{how});
        var server: @import("h2_turns_test.zig").Deaf = undefined;
        try server.startAs(io, true);
        defer server.stop();
        var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 0 });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try wave4Url(&url_buf, server.port());
        try primeH2c(&client, url);
        // One request there, answered: the connection is back in the pool
        // with nothing on it.
        var get = try io.concurrent(wholeRequest, .{ &client, .get, url, null });
        defer _ = get.cancel(io) catch {};
        try server.waitFirst();
        try server.say(&ok);
        try testing.expectEqual(200, try get.await(io));
        try testing.expectEqual(1, client.pool.idleCount());

        switch (how) {
            .goaway => try server.say(&goaway),
            // Its end and no word: the server still reads, so a request sent
            // there would be taken and never answered.
            .closed => try server.narrow_stream.shutdown(io, .send),
            // The same behind a PING. On this cleartext connection one read
            // takes the PING and the GOAWAY, and the end only a second one.
            .ping_goaway => {
                try server.say(&ping);
                try server.say(&goaway);
            },
            .ping_closed => {
                try server.say(&ping);
                try server.narrow_stream.shutdown(io, .send);
            },
        }
        try io.sleep(.fromMilliseconds(50), .awake); // until it is here
        // A POST may not be made twice: sent to the first connection it is
        // lost (`error.RequestLost`), or made again only because the GOAWAY
        // left it out. Looked at first, the connection never gets it.
        try testing.expectEqual(200, try wholeRequest(&client, .post, url, null));
        try testing.expectEqual(1, server.first.load(.acquire));
        try testing.expectEqual(1, server.later.load(.acquire));
    }
}

/// Origin for the redial test: answers one request on the first connection
/// (keep-alive) and hangs up with an RST, so the pooled connection is dead
/// and the next write to it fails; then accepts the redial and stops reading
/// from it, so a large write into it blocks until it is canceled.
const StaleThenStallOrigin = struct {
    io: std.Io,
    listener: *net.Server,
    hung_up: std.atomic.Value(u32) = .init(0),
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),
    /// A request byte has arrived on the redialed connection.
    receiving: std.atomic.Value(u32) = .init(0),

    fn run(p: *StaleThenStallOrigin) void {
        defer p.hung_up.store(1, .release);
        {
            const s1 = p.listener.accept(p.io) catch return;
            var rbuf: [1024]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = s1.reader(p.io, &rbuf);
            var sw = s1.writer(p.io, &wbuf);
            var head_buf: [1024]u8 = undefined;
            _ = h1.readHead(&sr.interface, &head_buf) catch {};
            sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch {};
            sw.interface.flush() catch {};
            const l = std.posix.linger{ .onoff = 1, .linger = 0 };
            std.posix.setsockopt(s1.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.LINGER, std.mem.asBytes(&l)) catch {};
            s1.close(p.io);
        }
        p.hung_up.store(1, .release);
        if (p.stop.load(.acquire) != 0) return;
        const s2 = p.listener.accept(p.io) catch return;
        p.accepted.store(1, .release);
        defer s2.close(p.io);
        const small = std.mem.toBytes(@as(c_int, 2048));
        std.posix.setsockopt(s2.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &small) catch {};
        var one: [1]u8 = undefined;
        var sr2 = s2.reader(p.io, &one);
        _ = sr2.interface.takeByte() catch {};
        p.receiving.store(1, .release);
        while (p.stop.load(.acquire) == 0)
            p.io.sleep(.fromMilliseconds(5), .awake) catch return;
    }

    fn release(p: *StaleThenStallOrigin, port: u16) void {
        releaseCancelPeer(p.io, &p.stop, &p.accepted, port);
    }
};

// 9074 / 9075: `requestStreaming` found its pooled connection dead, redialed,
// and the head write on the FRESH connection is canceled. The redial's write
// failure goes through `writeFailure()`, which is what recovers Canceled;
// 9074 drops the mapping and 9075 flips its condition, so both report a plain
// WriteFailed, which `isStaleConnError` would treat as one more dead
// connection.
test "wave4: requestStreaming: a canceled head write on the redialed connection surfaces Canceled (9074, 9075)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("wave4 redial cancel test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var origin: StaleThenStallOrigin = .{ .io = io, .listener = &listener };
    const origin_thread = try std.Thread.spawn(.{}, StaleThenStallOrigin.run, .{&origin});
    defer origin_thread.join();
    defer origin.release(port);

    const padding = try testing.allocator.alloc(u8, 16 << 20);
    defer testing.allocator.free(padding);
    @memset(padding, 'x');

    // A tiny write buffer makes the head reach `write(2)` piecemeal, so the
    // RST on the pooled connection is seen by the first write.
    var client = Client.init(io, testing.allocator, .{ .write_buffer_size = 8 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try wave4Url(&url_buf, port);

    var res1 = try client.request(.get, url, .{});
    drainAndDeinit(&res1);
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
    try testing.expect(awaitPeerFlag(io, &origin.hung_up, cancel_peer_watchdog_ms));

    const headers = [_]http.Header{.{ .name = "X-Pad", .value = padding }};
    var fut = try io.concurrent(requestStreamingOnce, .{ &client, url, RequestOptions{ .headers = &headers } });
    const reached = awaitPeerFlag(io, &origin.receiving, cancel_peer_watchdog_ms);
    const result = fut.cancel(io);
    try testing.expect(reached);
    try testing.expectError(error.Canceled, result);
}

// ── mutation 2026-11-28 (delta audit): shared h2 connections ────────────────

test "mutation 2026-11-28: h2Accepts: alive, and strictly under the server's concurrent-stream limit" {
    var h: H2Conn = undefined;
    h.accepting = .init(true);
    h.streams = .init(0);
    h.limit = .init(1);
    try testing.expect(h2Accepts(&h));
    h.streams.store(1, .release); // at the limit: no room
    try testing.expect(!h2Accepts(&h));
    h.limit.store(2, .release);
    try testing.expect(h2Accepts(&h));
    h.accepting.store(false, .release); // GOAWAY or a dead session
    try testing.expect(!h2Accepts(&h));
}

test "mutation 2026-11-28: http2: a pooled h2 connection that takes no stream is passed by, whether its state was noted or is still stale" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));
    const url = try http.Url.parse(lb.url("/"));
    const idle = client.pool.idle.items[0].conn;

    // Alive: the pool offers an exchange on it, which counts as a reuse.
    {
        var r0 = false;
        const ex = try client.acquireConn(url, &r0, null, false, &.{});
        try testing.expect(r0);
        try testing.expect(ex.h2_stream != null);
        ex.destroy();
    }
    // Noted dead: the pool does not offer it.
    idle.h2.?.accepting.store(false, .release);
    switch (try client.pool.checkout(url.scheme, url.host, url.port, client.nowMs(), true, false, &.{})) {
        .dial => |evicted| if (evicted) |e| e.destroy(),
        else => return error.TestUnexpectedResult,
    }
    // Alive as last noted, but its session saw GOAWAY since: the pool offers
    // it, `open_stream` declines, and the checkout dials instead of failing.
    idle.h2.?.accepting.store(true, .release);
    idle.h2.?.session.goaway = .{ .last_stream_id = 0, .code = .no_error };
    var reused = true;
    const fresh = try client.acquireConn(url, &reused, null, false, &.{});
    defer fresh.destroy();
    try testing.expect(!reused);
    try testing.expectEqual(@as(usize, 2), client.dialCount());
}

test "mutation 2026-11-28: http2: a connection in regular use is not reaped as idle" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000, .pool = .{ .idle_timeout_ms = 400 } });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));
    for (0..6) |_| {
        io.sleep(.fromMilliseconds(150), .awake) catch {};
        var res = try client.request(.get, lb.url("/hello"), .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("hello h2", body);
    }
    // 900 ms in all against a 400 ms idle bound: each use refreshed the clock.
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

test "mutation 2026-11-28: http2: a request canceled while it reads for the shared session leaves the session to the others, and no stream state stays" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    mx_io = io;
    mx_fast_done.store(false, .release);
    var td: H2ThreadDispatcher = .{};
    var server = Server.init(io, gpa, .{ .handler = mxHandler, .enable_h2c = true, .h2_dispatcher = td.iface() });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const st = try std.Thread.spawn(.{}, h2ServeWrap, .{&server});
    defer td.join();
    defer st.join();
    defer server.shutdown();
    var url_buf: [3][64]u8 = undefined;
    const port = server.boundAddress().getPort();
    const root = try std.mem.print(&url_buf[0], "http://127.0.0.1:{d}/", .{port});
    const slow_url = try std.mem.print(&url_buf[1], "http://127.0.0.1:{d}/slow", .{port});
    const fast_url = try std.mem.print(&url_buf[2], "http://127.0.0.1:{d}/fast", .{port});
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 10_000 });
    defer client.deinit();
    try primeH2c(&client, root);

    // /slow waits in the shared session's read; its task is canceled there.
    var slow: MxCaller = .{ .client = &client, .url = slow_url };
    var fut = try io.concurrent(MxCaller.run, .{&slow});
    io.sleep(.fromMilliseconds(120), .awake) catch {};
    fut.cancel(io);
    // The connection is alive for the next request: no second dial.
    var fast: MxCaller = .{ .client = &client, .url = fast_url };
    MxCaller.run(&fast);
    try testing.expectEqual(@as(?anyerror, null), fast.failed);
    try testing.expectEqualStrings("fast", fast.body[0..fast.len]);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    // Both exchanges are over: the session holds no stream state.
    try testing.expectEqual(@as(usize, 1), client.pool.idle.items.len);
    try testing.expectEqual(@as(usize, 0), client.pool.idle.items[0].conn.h2.?.session.streams.count());
}

/// A one-connection h2c origin that answers every request completely (8000
/// octets in one DATA frame with END_STREAM) and notes whether the client ever resets a stream.
const RstOrigin = struct {
    io: std.Io,
    listener: *net.Server,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),
    rst_seen: std.atomic.Value(bool) = .init(false),
    /// How many leading request HEADERS get no answer at all (an `Upload`
    /// whose body the peer is still waiting for).
    silent: u32 = 0,

    fn run(p: *RstOrigin) void {
        p.serve() catch {};
    }

    fn release(p: *RstOrigin, port: u16) void {
        p.stop.store(1, .release);
        if (p.accepted.load(.acquire) != 0) return;
        const addr = net.IpAddress.parse("127.0.0.1", port) catch return;
        const s = addr.connect(p.io, .{ .mode = .stream }) catch return;
        s.close(p.io);
    }

    fn flush(w: *std.Io.Writer, wire: *std.ArrayList(u8)) !void {
        if (wire.items.len == 0) return;
        try w.writeAll(wire.items);
        try w.flush();
        wire.clearRetainingCapacity();
    }

    fn serve(p: *RstOrigin) !void {
        const gpa = testing.allocator;
        const s = try p.listener.accept(p.io);
        p.accepted.store(1, .release);
        defer s.close(p.io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        const r = &sr.interface;
        const w = &sw.interface;
        var conn: h2.Connection = .init(gpa, .server, .{});
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer {
            for (events.items) |*ev| ev.deinit(gpa);
            events.deinit(gpa);
        }
        try conn.sendPreface(&wire);
        try flush(w, &wire);
        const ok = [_]hpack.Field{.{ .name = ":status", .value = "200" }};
        const big: [8000]u8 = @splat('x'); // one DATA frame, larger than the reader's buffer
        var silent = p.silent;
        while (true) {
            _ = try r.peekGreedy(1);
            const bytes = r.buffered();
            try conn.recv(bytes, &wire, &events);
            r.toss(bytes.len);
            for (events.items) |*ev| {
                switch (ev.*) {
                    .headers => |hd| if (silent > 0) {
                        silent -= 1;
                    } else {
                        try conn.sendHeaders(&wire, hd.stream_id, &ok, false);
                        try conn.sendData(&wire, hd.stream_id, &big, true);
                    },
                    .stream_reset => p.rst_seen.store(true, .release),
                    else => {},
                }
                ev.deinit(gpa);
            }
            events.clearRetainingCapacity();
            try flush(w, &wire);
        }
    }
};

fn awaitRstSeen(o: *const RstOrigin) bool {
    var waited: u32 = 0;
    while (waited < 2000) : (waited += 5) {
        if (o.rst_seen.load(.acquire)) return true;
        std.Io.Threaded.global_single_threaded.io().sleep(.fromMilliseconds(5), .awake) catch {};
    }
    return false;
}

test "mutation 2026-11-28: http2: a response abandoned with body left resets its stream, one read to the end only releases it" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ true, false }) |read_all| {
        const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        var listener = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
        defer listener.deinit(io);
        const port = listener.socket.address.getPort();
        var origin: RstOrigin = .{ .io = io, .listener = &listener };
        const th = try std.Thread.spawn(.{}, RstOrigin.run, .{&origin});
        defer th.join();
        defer origin.release(port);
        var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
        try primeH2c(&client, url);
        {
            var res = try client.request(.get, url, .{});
            defer res.deinit();
            if (read_all) {
                const body = try res.readAllAlloc(gpa, 10_000);
                defer gpa.free(body);
                try testing.expectEqual(@as(usize, 8000), body.len);
            } else {
                // The reader takes its buffer's worth (4096 of the 8000): the
                // whole response is in (END_STREAM seen), part of it unread.
                const first = try res.reader().take(1);
                try testing.expectEqualStrings("x", first);
            }
        }
        if (read_all) {
            io.sleep(.fromMilliseconds(300), .awake) catch {};
            if (origin.rst_seen.load(.acquire)) return error.ResetAfterFullRead;
        } else {
            if (!awaitRstSeen(&origin)) return error.NoResetForUnreadBody;
        }
    }
}

test "mutation 2026-11-28: http2: the pool keeps the server's SETTINGS_MAX_CONCURRENT_STREAMS and its stream count" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = h2ClientHandler, .enable_h2c = true, .h2_limits = .{ .max_concurrent_streams = 7 } });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const st = try std.Thread.spawn(.{}, h2ServeWrap, .{&server});
    defer st.join();
    defer server.shutdown();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/hello", .{server.boundAddress().getPort()});
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    try primeH2c(&client, url);
    {
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("hello h2", body);
    }
    const h = client.pool.idle.items[0].conn.h2.?;
    try testing.expectEqual(@as(u32, 7), h.limit.load(.acquire));
    try testing.expect(h.accepting.load(.acquire));
    try testing.expectEqual(@as(u32, 0), h.streams.load(.acquire));
}

test "wave6: http2: an Upload aborted before finish resets its stream, leaks nothing, and the connection serves the next request" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    // The first request (the Upload) is never answered: the peer waits for its body.
    var origin: RstOrigin = .{ .io = io, .listener = &listener, .silent = 1 };
    const th = try std.Thread.spawn(.{}, RstOrigin.run, .{&origin});
    defer th.join();
    defer origin.release(port);
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    try primeH2c(&client, url);
    const h = client.pool.idle.items[0].conn.h2.?;

    var up = try client.requestStreaming(.post, url, .{}, null);
    try up.writer().writeAll("half a body");
    try testing.expectEqual(@as(u32, 1), h.streams.load(.acquire));
    up.abort();

    // RFC 9113 §8.1: a request ended early is cancelled with RST_STREAM(CANCEL).
    if (!awaitRstSeen(&origin)) return error.NoResetForAbortedUpload;
    try testing.expectEqual(@as(u32, 0), h.streams.load(.acquire));
    try testing.expectEqual(@as(usize, 0), h.session.streams.count());
    // The connection is still good: the next request is a stream on it.
    var res = try client.request(.get, url, .{});
    defer res.deinit();
    try testing.expectEqual(Proto.http2, res.proto());
    const body = try res.readAllAlloc(gpa, 10_000);
    defer gpa.free(body);
    try testing.expectEqual(@as(usize, 8000), body.len);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

/// `dialConn`'s h2 half over h2c prior knowledge, for `checkoutConn`.
fn dialH2cForTest(c: *Client, url: http.Url, h1_only: bool, to: *const Where) Error!*Conn {
    const conn = try dialPlain(c, url, h1_only, to);
    errdefer conn.destroy();
    try h2glue.start(conn);
    return conn;
}

test "wave6: http2: open_stream failing on a freshly dialed connection tears the connection down, whichever allocation it was" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    const url = try http.Url.parse(lb.url("/"));

    var failures: usize = 0;
    var idx: usize = 0;
    while (idx < 64) : (idx += 1) {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = idx });
        var client = Client.init(io, fa.allocator(), .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
        defer client.deinit();
        var reused = true;
        if (client.checkoutConn(url, &reused, null, true, false, &.{}, dialH2cForTest)) |ex| {
            defer ex.destroy();
            try testing.expect(ex.h2_stream != null);
            // Some allocation failures are absorbed (a fallback), so success
            // alone does not end the sweep: only an index past the last allocation.
            if (!fa.has_induced_failure) break;
        } else |err| {
            // `testing.allocator` fails this test when the dialed connection leaked.
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expect(fa.has_induced_failure);
            failures += 1;
        }
    } else return error.SweepNeverSucceeded;
    // dial (Conn, slab, ...), session start, then the exchange's three allocations.
    try testing.expect(failures >= 6);
}

/// `dialH2cForTest`, then the session sees a GOAWAY before the first stream
/// opens: `open_stream` declines on the fresh connection.
fn dialH2cGoawayForTest(c: *Client, url: http.Url, h1_only: bool, to: *const Where) Error!*Conn {
    const conn = try dialH2cForTest(c, url, h1_only, to);
    conn.h2.?.session.goaway = .{ .last_stream_id = 0, .code = .no_error };
    return conn;
}

test "wave6: http2: open_stream declining on a freshly dialed connection is ConnectionClosed, and the connection is torn down" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    const url = try http.Url.parse(lb.url("/"));
    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    var reused = true;
    try testing.expectError(error.ConnectionClosed, client.checkoutConn(url, &reused, null, true, false, &.{}, dialH2cGoawayForTest));
    try testing.expect(!reused);
    // The declined connection was not parked, and `testing.allocator` fails the
    // test if it was not freed.
    try testing.expectEqual(@as(usize, 0), client.pool.idle.items.len);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

// A `std.Io` whose batch wait reports `Timeout` although the read completed: the
// race `std.Io.Batch` documents (an operation "may have successfully
// completed regardless"). Bytes already taken from the socket must not be lost.
var fake_real_await: *const fn (?*anyopaque, *std.Io.Batch, std.Io.Timeout) std.Io.Batch.AwaitConcurrentError!void = undefined;

fn fakeAwaitTimesOutAfterCompleting(ud: ?*anyopaque, b: *std.Io.Batch, _: std.Io.Timeout) std.Io.Batch.AwaitConcurrentError!void {
    try fake_real_await(ud, b, .none); // the read completes ...
    return error.Timeout; // ... and the wait says it gave up
}

test "timedReadVec: a read that completed while the wait reported Timeout is not lost, and is not a stall" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const real = threaded.io();
    var vt = real.vtable.*;
    fake_real_await = vt.batchAwaitConcurrent;
    vt.batchAwaitConcurrent = fakeAwaitTimesOutAfterCompleting;
    const io: std.Io = .{ .userdata = real.userdata, .vtable = &vt };

    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var l = addr.listen(real, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer l.deinit(real);
    const port = l.socket.address.getPort();
    const peer = try net.IpAddress.parse("127.0.0.1", port);
    const cs = try peer.connect(real, .{ .mode = .stream });
    defer cs.close(real);
    const ss = try l.accept(real);
    defer ss.close(real);
    var wbuf: [16]u8 = undefined;
    var sw = ss.writer(real, &wbuf);
    try sw.interface.writeAll("hello");
    try sw.interface.flush();

    var conn: Conn = undefined;
    conn.h2 = null;
    conn.sr_vtable = null;
    conn.body_read_timeout_ms = 200;
    conn.read_timed_out = false;
    conn.keep_alive_eligible = true;
    var rbuf: [64]u8 = undefined;
    conn.sr = cs.reader(io, &rbuf);
    conn.sr.interface.vtable = &Conn.timed_sr_vtable;
    try testing.expectEqualStrings("hello", try conn.sr.interface.take(5));
    try testing.expect(!conn.read_timed_out);
    try testing.expect(conn.keep_alive_eligible);
}

// An `Io` with no poll-based batch: `timedReadVec` reads unbounded, as the doc
// of `Options.body_read_timeout_ms` says, and the bytes still arrive.
fn fakeAwaitUnavailable(_: ?*anyopaque, _: *std.Io.Batch, _: std.Io.Timeout) std.Io.Batch.AwaitConcurrentError!void {
    return error.ConcurrencyUnavailable;
}

test "timedReadVec: an Io that cannot run the batch reads the socket unbounded, and not as a failure" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const real = threaded.io();
    var vt = real.vtable.*;
    vt.batchAwaitConcurrent = fakeAwaitUnavailable;
    const io: std.Io = .{ .userdata = real.userdata, .vtable = &vt };

    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var l = addr.listen(real, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer l.deinit(real);
    const peer = try net.IpAddress.parse("127.0.0.1", l.socket.address.getPort());
    const cs = try peer.connect(real, .{ .mode = .stream });
    defer cs.close(real);
    const ss = try l.accept(real);
    defer ss.close(real);
    var wbuf: [16]u8 = undefined;
    var sw = ss.writer(real, &wbuf);
    try sw.interface.writeAll("hello");
    try sw.interface.flush();

    var conn: Conn = undefined;
    conn.h2 = null;
    conn.sr_vtable = null;
    conn.body_read_timeout_ms = 200;
    conn.read_timed_out = false;
    conn.keep_alive_eligible = true;
    var rbuf: [64]u8 = undefined;
    conn.sr = cs.reader(io, &rbuf);
    conn.sr.interface.vtable = &Conn.timed_sr_vtable;
    try testing.expectEqualStrings("hello", try conn.sr.interface.take(5));
    try testing.expect(!conn.read_timed_out);
}

// ── declared upload length, QUERY redirects ──────────────────────────────

/// Answers each connection's first request head at once, then collects what
/// else arrives on it until the client drops it.
const EarlyAnswerPeer = struct {
    io: std.Io,
    listener: *net.Server,
    after: [256]u8 = undefined,
    after_len: [2]usize = @splat(0),
    answered: std.atomic.Value(bool) = .init(false),
    stop: std.atomic.Value(bool) = .init(false),

    fn run(p: *EarlyAnswerPeer) void {
        for (0..2) |n| {
            const s = p.listener.accept(p.io) catch return;
            defer s.close(p.io);
            if (p.stop.load(.acquire)) return;
            var rbuf: [2048]u8 = undefined;
            var sr = s.reader(p.io, &rbuf);
            var wbuf: [256]u8 = undefined;
            var sw = s.writer(p.io, &wbuf);
            var head_buf: [1024]u8 = undefined;
            _ = h1.readHead(&sr.interface, &head_buf) catch continue; // dropped before its head was flushed
            sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
            sw.interface.flush() catch return;
            p.answered.store(true, .release);
            var at: usize = 0;
            while (at < p.after.len) {
                const got = sr.interface.peekGreedy(1) catch break;
                const take = @min(got.len, p.after.len - at);
                @memcpy(p.after[at..][0..take], got[0..take]);
                at += take;
                sr.interface.toss(take);
            }
            p.after_len[n] = at;
        }
    }

    fn release(p: *EarlyAnswerPeer) void {
        p.stop.store(true, .release);
        const s = p.listener.socket.address.connect(p.io, .{ .mode = .stream }) catch return;
        s.close(p.io);
    }
};

test "upload: a short body fails finish, an overrun fails the writer, neither connection is reused" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ false, true }) |plain| {
        for ([_]bool{ false, true }) |overrun| {
            errdefer std.debug.print("plain {} overrun {}\n", .{ plain, overrun });
            const addr = try net.IpAddress.parse("127.0.0.1", 0);
            var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("upload test listen failed ({t})", .{err});
            defer listener.deinit(io);
            var peer: EarlyAnswerPeer = .{ .io = io, .listener = &listener };
            const thread = try std.Thread.spawn(.{}, EarlyAnswerPeer.run, .{&peer});
            var joined = false;
            defer if (!joined) {
                peer.release();
                thread.join();
            };
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            var client = Client.init(io, testing.allocator, .{ .total_timeout_ms = 3000 });
            defer client.deinit();

            var up = if (plain)
                try client.requestStreamingPlain(.post, url, .{}, 3)
            else
                try client.requestStreaming(.post, url, .{}, 3);
            if (overrun) {
                const w = up.writer();
                const wrote = w.writeAll("abcd");
                try testing.expectError(error.WriteFailed, if (wrote) |_| w.flush() else |e| e);
                up.abort();
            } else {
                try up.writer().writeAll("ab");
                if (up.finish()) |answer| {
                    var res = answer;
                    res.deinit();
                    return error.ShortUploadAccepted;
                } else |err| try testing.expectEqual(error.WriteFailed, err);
            }

            var res = try client.request(.get, url, .{});
            res.deinit();
            try testing.expectEqual(@as(usize, 2), client.dialCount());
            client.deinit();
            client = Client.init(io, testing.allocator, .{});
            thread.join();
            joined = true;
            // The declared length is a ceiling for what reaches the wire.
            try testing.expect(peer.after_len[0] <= 3);
        }
    }
}

test "http2: an upload short of or past its declared length fails, the connection lives on" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();

    var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));
    {
        var up = try client.requestStreaming(.post, lb.url("/echo"), .{}, 5);
        try up.writer().writeAll("ab");
        if (up.finish()) |answer| {
            var res = answer;
            res.deinit();
            return error.ShortUploadAccepted;
        } else |err| try testing.expectEqual(error.WriteFailed, err);
    }
    {
        var up = try client.requestStreaming(.post, lb.url("/echo"), .{}, 3);
        const w = up.writer();
        const wrote = w.writeAll("abcd");
        try testing.expectError(error.WriteFailed, if (wrote) |_| w.flush() else |e| e);
        up.abort();
    }
    var up = try client.requestStreaming(.post, lb.url("/echo"), .{}, 3);
    try up.writer().writeAll("abc");
    var res = try up.finish();
    defer res.deinit();
    const body = try res.readAllAlloc(gpa, 64);
    defer gpa.free(body);
    try testing.expectEqualStrings("abc", body);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

test "redirect: QUERY keeps method and body on 301, 302, 307 and 308; 303 becomes GET (RFC 10008 section 2.5)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    for ([_]bool{ false, true }) |plain| {
        for ([_]u16{ 301, 302, 303, 307, 308 }) |status| for ([_]http.Method{ .query, .other }) |method| {
            errdefer std.debug.print("plain {} status {d} {t}\n", .{ plain, status, method });
            var answer_buf: [96]u8 = undefined;
            const answer = try std.mem.print(&answer_buf, "HTTP/1.1 {d} X\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n", .{status});
            var lb: GzipLoopback = undefined;
            try lb.start(io, &.{ answer, ok }, "/");
            defer lb.finish(io);
            var client = Client.init(io, gpa, .{ .total_timeout_ms = 5000 });
            defer client.deinit();
            const opts: RequestOptions = .{ .method_token = if (method == .other) "QUERY" else "", .body = "q=1" };
            var res = if (plain) try client.requestPlain(method, lb.url, opts) else try client.request(method, lb.url, opts);
            res.deinit();
            const second = lb.peer.head(1);
            const has_body = std.mem.find(u8, second, "Content-Length: 3\r\n") != null;
            try testing.expect(std.mem.startsWith(u8, second, if (status == 303) "GET /b " else "QUERY /b "));
            try testing.expectEqual(status != 303, has_body);
        };
    }
}

// ── a request body read from a reader (`RequestOptions.body_stream`) ────────

/// `content` octets of `testPlain`, then the end or an error. Counts what was
/// taken, so a second attempt at the same body shows.
const CountedSource = struct {
    content: []const u8,
    fails: bool = false,
    taken: usize = 0,
    /// When set: nothing past `gate_at` until it is true.
    gate: ?*std.atomic.Value(bool) = null,
    gate_at: usize = 0,
    /// Waits on this for ever instead of ending.
    stall: ?std.Io = null,
    reader: std.Io.Reader,

    fn init(s: *CountedSource, content: []const u8) void {
        s.* = .{ .content = content, .reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 } };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const s: *CountedSource = @alignCast(@fieldParentPtr("reader", r));
        if (s.gate) |g| if (s.taken >= s.gate_at) while (!g.load(.acquire)) std.atomic.spinLoopHint();
        if (s.taken == s.content.len) {
            if (s.stall) |io| {
                io.sleep(.fromSeconds(3600), .awake) catch return error.ReadFailed;
            }
            return if (s.fails) error.ReadFailed else error.EndOfStream;
        }
        // Uneven pieces: no buffer of the client's ends where one of these does.
        const n = try w.write(limit.sliceConst(s.content[s.taken..@min(s.content.len, s.taken + 777)]));
        s.taken += n;
        return n;
    }
};

const BodyStreamServer = struct {
    /// Bodies the handler read to their end. A cut one must never get here.
    var complete: std.atomic.Value(u32) = .init(0);

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        var aw: std.Io.Writer.Allocating = .init(testing.allocator);
        defer aw.deinit();
        _ = try req.reader().streamRemaining(&aw.writer);
        _ = complete.fetchAdd(1, .monotonic);
        const status = std.fmt.parseInt(u16, req.path[1..], 10) catch 200;
        rw.setStatus(status);
        if (status != 200) try rw.setHeader("Location", "/echo");
        try rw.setHeader("X-Method", req.methodName());
        try rw.setHeader("X-Length", req.header("content-length") orelse "none");
        try rw.writeAll(aw.written());
    }

    /// The same answers without a server.
    fn trip(_: ?*anyopaque, c: *Client, req: RoundTripRequest) Error!Response {
        var aw: std.Io.Writer.Allocating = .init(testing.allocator);
        defer aw.deinit();
        var length: ?u64 = null;
        if (req.stream) |s| {
            if (req.body != null) return error.MalformedResponse;
            length = s.length;
            s.streamTo(&aw.writer) catch |err| return switch (err) {
                error.WriteFailed => error.OutOfMemory,
                error.RequestBodyFailed => error.RequestBodyFailed,
            };
        } else if (req.body) |b| {
            length = b.len;
            aw.writer.writeAll(b) catch return error.OutOfMemory;
        }
        _ = complete.fetchAdd(1, .monotonic);
        var buf: [20]u8 = undefined;
        const text = if (length) |n| std.mem.print(&buf, "{d}", .{n}) catch unreachable else "none";
        const status = std.fmt.parseInt(u16, req.url.path[1..], 10) catch 200;
        return c.synthetic(.{ .status = status, .body = aw.written(), .headers = &.{
            .{ .name = "Location", .value = "/echo" },
            .{ .name = "X-Method", .value = req.method.token() },
            .{ .name = "X-Length", .value = text },
        } });
    }
};

/// The transports a request body goes over, each behind the same calls.
const BodyStreamVia = enum {
    h1,
    h1_plain,
    h2,
    round_tripper,
    round_tripper_plain,

    /// In place: a connection of the pool points at its client.
    fn start(via: BodyStreamVia, c: *Client, io: std.Io, lb: *H2ClientLoopback) !void {
        c.* = Client.init(io, testing.allocator, .{
            .http2 = if (via == .h2) .alpn() else null,
            .total_timeout_ms = 10_000,
            .round_tripper = switch (via) {
                .round_tripper, .round_tripper_plain => .{ .round_trip = BodyStreamServer.trip },
                else => null,
            },
        });
        errdefer c.deinit();
        if (via == .h2) try primeH2c(c, lb.url("/"));
    }

    fn send(via: BodyStreamVia, c: *Client, method: http.Method, url: []const u8, options: RequestOptions) Error!Response {
        return switch (via) {
            .h1_plain, .round_tripper_plain => c.requestPlain(method, url, options),
            else => c.request(method, url, options),
        };
    }

    /// Connections opened when `broken` exchanges ended with one closed.
    fn dials(via: BodyStreamVia, broken: usize) usize {
        return switch (via) {
            .h1, .h1_plain => 1 + broken,
            .h2 => 1,
            .round_tripper, .round_tripper_plain => 0,
        };
    }
};

test "body_stream: the same bodies over HTTP/1.1, HTTP/2 and a round tripper" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var plain_buf: [200_000]u8 = undefined;
    const plain = testPlain(&plain_buf);

    const Case = struct { has: usize, length: ?u64, fails: bool = false, sent: ?usize };
    const cases = [_]Case{
        .{ .has = 200_000, .length = null, .sent = 200_000 }, // past every window and buffer
        .{ .has = 200_000, .length = 200_000, .sent = 200_000 },
        .{ .has = 1, .length = 1, .sent = 1 },
        .{ .has = 0, .length = null, .sent = 0 },
        .{ .has = 2500, .length = 1000, .sent = 1000 }, // the rest stays in the reader
        .{ .has = 5, .length = 0, .sent = 0 },
        // Never a complete body: ends early, or fails.
        .{ .has = 999, .length = 1000, .sent = null },
        .{ .has = 100_000, .length = 100_001, .sent = null },
        .{ .has = 0, .length = 1, .sent = null },
        .{ .has = 3000, .length = null, .fails = true, .sent = null },
        .{ .has = 100_000, .length = null, .fails = true, .sent = null },
        .{ .has = 3000, .length = 4000, .fails = true, .sent = null },
        .{ .has = 0, .length = null, .fails = true, .sent = null },
    };
    for (std.enums.values(BodyStreamVia)) |via| {
        var lb: H2ClientLoopback = undefined;
        try lb.startWith(io, BodyStreamServer.handler);
        defer lb.finish();
        var client: Client = undefined;
        try via.start(&client, io, &lb);
        defer client.deinit();
        BodyStreamServer.complete.store(0, .monotonic);
        var complete: u32 = 0;
        var broken: usize = 0;
        for (cases, 0..) |case, n| {
            errdefer std.debug.print("{t}, case {d}\n", .{ via, n });
            var source: CountedSource = undefined;
            source.init(plain[0..case.has]);
            source.fails = case.fails;
            // The client frames the body; the caller's own length is not sent.
            const headers = [_]http.Header{.{ .name = "Content-Length", .value = "7" }};
            const result = via.send(&client, .post, lb.url("/echo"), .{ .body_stream = .{ .reader = &source.reader, .length = case.length }, .headers = &headers });
            if (case.sent) |sent| {
                var res = try result;
                defer res.deinit();
                complete += 1;
                try testing.expectEqual(@as(u16, 200), res.status);
                try testing.expectEqual(@as(Proto, if (via == .h2) .http2 else .http1_1), res.proto());
                var buf: [20]u8 = undefined;
                try testing.expectEqualStrings(if (case.length) |l| try std.mem.print(&buf, "{d}", .{l}) else "none", res.header("x-length").?);
                const body = try res.readAllAlloc(gpa, 1 << 20);
                defer gpa.free(body);
                try testing.expectEqualSlices(u8, plain[0..sent], body);
                try testing.expectEqual(sent, source.taken);
            } else {
                broken += 1;
                if (result) |answer| {
                    var res = answer;
                    res.deinit();
                    return error.CutBodyAccepted;
                } else |err| try testing.expectEqual(error.RequestBodyFailed, err);
            }
        }
        // Whatever failed, the next request works, and no connection a body was
        // cut on was used for it.
        var source: CountedSource = undefined;
        source.init("after");
        var res = try via.send(&client, .put, lb.url("/echo"), .{ .body_stream = .{ .reader = &source.reader } });
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("after", body);
        // The connection is dialed again only when the next request needs it,
        // so a run of failures costs one dial each but the last.
        try testing.expectEqual(via.dials(broken), client.dialCount());
        try testing.expectEqual(complete + 1, BodyStreamServer.complete.load(.monotonic));
    }
}

test "body_stream: what a redirect does with the body, over every transport" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Case = struct {
        path: []const u8,
        method: http.Method,
        length: ?u64,
        status: u16,
        /// What the last hop was, and what it carried.
        seen: []const u8,
        body: []const u8,
    };
    const cases = [_]Case{
        // Would have to be sent again: the answer comes back.
        .{ .path = "/307", .method = .post, .length = null, .status = 307, .seen = "POST", .body = "once" },
        .{ .path = "/308", .method = .put, .length = 4, .status = 308, .seen = "PUT", .body = "once" },
        .{ .path = "/302", .method = .query, .length = null, .status = 302, .seen = "QUERY", .body = "once" },
        // Becomes a GET, which has no body.
        .{ .path = "/301", .method = .post, .length = null, .status = 200, .seen = "GET", .body = "" },
        .{ .path = "/302", .method = .post, .length = 4, .status = 200, .seen = "GET", .body = "" },
        .{ .path = "/303", .method = .query, .length = null, .status = 200, .seen = "GET", .body = "" },
        // Nothing to read, so nothing against sending it again.
        .{ .path = "/307", .method = .post, .length = 0, .status = 200, .seen = "POST", .body = "" },
    };
    for (std.enums.values(BodyStreamVia)) |via| {
        var lb: H2ClientLoopback = undefined;
        try lb.startWith(io, BodyStreamServer.handler);
        defer lb.finish();
        var client: Client = undefined;
        try via.start(&client, io, &lb);
        defer client.deinit();
        for (cases, 0..) |case, n| {
            errdefer std.debug.print("{t}, case {d}\n", .{ via, n });
            var source: CountedSource = undefined;
            source.init("once");
            var res = try via.send(&client, case.method, lb.url(case.path), .{ .body_stream = .{ .reader = &source.reader, .length = case.length } });
            defer res.deinit();
            try testing.expectEqual(case.status, res.status);
            try testing.expectEqualStrings(case.seen, res.header("x-method").?);
            const body = try res.readAllAlloc(gpa, 64);
            defer gpa.free(body);
            try testing.expectEqualStrings(case.body, body);
            try testing.expectEqual(@as(usize, if (case.length == 0) 0 else 4), source.taken);
        }
    }
}

test "body_stream: with a body, or for a streaming upload, it is refused before anything is sent" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var source: CountedSource = undefined;
    source.init("abc");
    const stream: RequestBody = .{ .reader = &source.reader };
    var lb: H2ClientLoopback = undefined;
    try lb.startWith(io, BodyStreamServer.handler);
    defer lb.finish();
    BodyStreamServer.complete.store(0, .monotonic);
    for (std.enums.values(BodyStreamVia)) |via| {
        var client: Client = undefined;
        try via.start(&client, io, &lb);
        defer client.deinit();
        const url = lb.url("/echo");
        try testing.expectError(error.BodyNotAllowed, via.send(&client, .post, url, .{ .body = "", .body_stream = stream }));
        try testing.expectError(error.BodyNotAllowed, client.requestStreaming(.post, url, .{ .body_stream = stream }, null));
        try testing.expectError(error.BodyNotAllowed, client.requestStreamingPlain(.post, url, .{ .body_stream = stream }, null));
    }
    try testing.expectEqual(@as(usize, 0), source.taken);
    try testing.expectEqual(@as(u32, 0), BodyStreamServer.complete.load(.monotonic));
}

test "body_stream: a dead pooled connection is not retried once the reader was read" {
    for ([_]bool{ false, true }) |plain| {
        var threaded = std.Io.Threaded.init(testing.allocator, .{});
        defer threaded.deinit();
        var vt: std.Io.VTable = undefined;
        const io = ioWithoutBatch(threaded.io(), &vt);
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("body_stream stale test listen failed ({t})", .{err});
        defer listener.deinit(io);
        var hung_up = std.atomic.Value(bool).init(false);
        const thread = try std.Thread.spawn(.{}, staleConnOrigin, .{ io, &listener, &hung_up });
        defer thread.join();
        var client = Client.init(io, testing.allocator, .{});
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
        var first = try client.request(.get, url, .{});
        drainAndDeinit(&first);
        while (!hung_up.load(.acquire)) std.atomic.spinLoopHint();

        var source: CountedSource = undefined;
        source.init("once");
        const options: RequestOptions = .{ .body_stream = .{ .reader = &source.reader } };
        const result = if (plain) client.requestPlain(.put, url, options) else client.request(.put, url, options);
        if (result) |answer| {
            var res = answer;
            res.deinit();
            return error.SentTwice;
        } else |err| try testing.expect(isStaleConnError(err));
        try testing.expectEqual(@as(usize, 1), client.dialCount());
        try testing.expectEqual(@as(usize, 4), source.taken);
        // The origin's second connection, for a request that may be repeated.
        var res = try client.request(.get, url, .{});
        drainAndDeinit(&res);
        try testing.expectEqual(@as(usize, 2), client.dialCount());
    }
}

test "body_stream: a response that comes before the body is over is returned" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("body_stream early answer test listen failed ({t})", .{err});
    defer listener.deinit(io);
    var peer: EarlyAnswerPeer = .{ .io = io, .listener = &listener };
    const thread = try std.Thread.spawn(.{}, EarlyAnswerPeer.run, .{&peer});
    defer {
        peer.release();
        thread.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    // A write buffer the head and the first piece do not fit in: both are on
    // the wire before the rest of the body exists.
    var client = Client.init(io, testing.allocator, .{ .write_buffer_size = 32, .pool = .{ .enabled = false } });
    defer client.deinit();
    const content: [200]u8 = @splat('x');
    var source: CountedSource = undefined;
    source.init(&content);
    source.gate = &peer.answered;
    source.gate_at = 1;
    var source_buf: [1]u8 = undefined;
    source.reader.buffer = &source_buf;
    var res = try client.request(.post, url, .{ .body_stream = .{ .reader = &source.reader, .length = content.len } });
    defer res.deinit();
    const body = try res.readAllAlloc(testing.allocator, 64);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("ok", body);
    try testing.expectEqual(content.len, source.taken);
}

test "body_stream: the time the reader takes counts in total_timeout_ms" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.startWith(io, BodyStreamServer.handler);
    defer lb.finish();
    for ([_]BodyStreamVia{ .h1, .h2 }) |via| {
        errdefer std.debug.print("{t}\n", .{via});
        var client: Client = undefined;
        try via.start(&client, io, &lb);
        defer client.deinit();
        client.options.total_timeout_ms = 50;
        var source: CountedSource = undefined;
        source.init("some");
        source.stall = io;
        try testing.expectError(error.Timeout, via.send(&client, .post, lb.url("/echo"), .{ .body_stream = .{ .reader = &source.reader } }));
    }
}

/// Two hops: a redirect to another origin, then an answer.
const HopRecorder = struct {
    /// "name=value;" of each hop's headers, one hop a line.
    text: std.Io.Writer.Allocating,
    limits: [2]u32 = @splat(0),
    filters: [2]?*const fn (?*anyopaque, http.Url, http.Url) bool = @splat(null),
    hops: usize = 0,

    fn trip(ctx: ?*anyopaque, c: *Client, req: RoundTripRequest) Error!Response {
        const r: *HopRecorder = @ptrCast(@alignCast(ctx.?));
        for (req.headers) |hd| r.text.writer.print("{s}={s};", .{ hd.name, hd.value }) catch return error.OutOfMemory;
        r.text.writer.writeByte('\n') catch return error.OutOfMemory;
        r.limits[r.hops] = req.body_read_timeout_ms;
        r.filters[r.hops] = if (req.redirect_filter) |f| f.allow else null;
        r.hops += 1;
        if (r.hops == 1) return c.synthetic(.{ .status = 302, .headers = &.{
            .{ .name = "Location", .value = "https://other.example/b" },
            .{ .name = "Set-Cookie", .value = "s=1" },
        } });
        return c.synthetic(.{ .body = "end" });
    }

    fn allow(_: ?*anyopaque, _: http.Url, _: http.Url) bool {
        return true;
    }
};

/// Gives one cookie that names the host, and counts what it is told.
const HostJar = struct {
    stored: usize = 0,

    fn write(_: *anyopaque, url: http.Url, w: *std.Io.Writer, prefix: []const u8) std.Io.Writer.Error!bool {
        try w.print("{s}host={s}", .{ prefix, url.host });
        return true;
    }

    fn store(ctx: *anyopaque, _: http.Url, head: *const h1.ResponseHead) void {
        const j: *HostJar = @ptrCast(@alignCast(ctx));
        if (head.header("set-cookie") != null) j.stored += 1;
    }
};

test "round tripper: every hop has the filter and the body's limit, and no credentials go to another origin" {
    const gpa = testing.allocator;
    const given = [_]http.Header{
        .{ .name = "Authorization", .value = "Basic x" },
        .{ .name = "Host", .value = "first.example" },
        .{ .name = "Cookie", .value = "mine=1" },
        .{ .name = "Proxy-Authorization", .value = "Basic y" },
        .{ .name = "X-Kept", .value = "k" },
    };
    for ([_]bool{ false, true }) |with_jar| for ([_]?u32{ null, 0, 70 }) |own| {
        var rec: HopRecorder = .{ .text = .init(gpa) };
        defer rec.text.deinit();
        var jar: HostJar = .{};
        var client = Client.init(testing.io, gpa, .{
            .round_tripper = .{ .ctx = &rec, .round_trip = HopRecorder.trip },
            .body_read_timeout_ms = 50,
            .cookie_jar = if (with_jar) .{ .ctx = &jar, .write_cookies = HostJar.write, .store = HostJar.store } else null,
        });
        defer client.deinit();
        var res = try client.request(.get, "https://first.example/a", .{
            .headers = &given,
            .redirect_filter = .{ .allow = HopRecorder.allow },
            .body_read_timeout_ms = own,
        });
        res.deinit();
        try testing.expectEqualStrings(if (with_jar)
            "Authorization=Basic x;Host=first.example;Cookie=mine=1; host=first.example;Proxy-Authorization=Basic y;X-Kept=k;\n" ++
                "X-Kept=k;Cookie=host=other.example;\n"
        else
            "Authorization=Basic x;Host=first.example;Cookie=mine=1;Proxy-Authorization=Basic y;X-Kept=k;\n" ++
                "X-Kept=k;\n", rec.text.written());
        try testing.expectEqual([2]u32{ own orelse 50, own orelse 50 }, rec.limits);
        for (rec.filters) |f| try testing.expect(f == &HopRecorder.allow);
        try testing.expectEqual(@as(usize, if (with_jar) 1 else 0), jar.stored);
    };
}

// ── tests (RequestOptions.upgrade) ──────────────────────────────────────────

var upgrade_cut: std.atomic.Value(u32) = .init(0);

/// Takes a WebSocket over either version and echoes octets; no frames here.
/// `/last` and `/stays` speak when the client has ended; the second does not stop.
/// `/bye` says a word and ends first, `/wrong` accepts another key than it was
/// given, `/no` refuses.
fn upgradeHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/no")) return rw.writeError(403, "no");
    try testing.expectEqualStrings("echo", req.header("sec-websocket-protocol").?);
    if (req.header("sec-websocket-key")) |key| {
        try testing.expect(req.connect_protocol == null);
        var h: std.crypto.hash.Sha1 = .init(.{});
        h.update(if (std.mem.eql(u8, req.path, "/wrong")) "another" else key);
        h.update("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        var accept: [28]u8 = undefined;
        try rw.setHeader("Sec-WebSocket-Accept", std.base64.standard.Encoder.encode(&accept, &h.finalResult()));
    } else try testing.expectEqualStrings("websocket", req.connect_protocol.?);
    try rw.setHeader("X-Up", "1");
    try rw.upgrade("websocket");
    const up = req.upgraded(rw).?;
    if (std.mem.eql(u8, req.path, "/bye")) {
        try up.writer.writeAll("bye");
        return up.writer.flush();
    }
    if (std.mem.eql(u8, req.path, "/last") or std.mem.eql(u8, req.path, "/stays")) {
        try testing.expectError(error.EndOfStream, up.reader.takeByte());
        try up.writer.writeAll("last words");
        try up.writer.flush();
        if (req.path[1] == 'l') return;
        // Says a word now and then until it is cut off.
        for (0..4000) |_| {
            up.writer.writeByte('.') catch break;
            up.writer.flush() catch break;
            testing.io.sleep(.fromMilliseconds(5), .awake) catch break;
        } else return;
        _ = upgrade_cut.fetchAdd(1, .release);
        return;
    }
    while (true) {
        _ = up.reader.stream(up.writer, .unlimited) catch return;
        try up.writer.flush();
    }
}

test "upgrade: the same request opens a tunnel over HTTP/1.1, over HTTP/2, and through a proxy between any two of them" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var td: H2ThreadDispatcher = .{};
    defer td.join();
    var origins: [2]Server = undefined;
    for (&origins, 0..) |*s, i| s.* = Server.init(io, gpa, .{
        .handler = upgradeHandler,
        .enable_h2c = i == 1,
        .h2_websocket = true,
        .h2_dispatcher = td.iface(),
    });
    defer for (&origins) |*s| s.deinit();
    for (&origins) |*s| s.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});

    var back = Client.init(io, gpa, .{});
    defer back.deinit();
    var ph = try http.proxy.ProxyHandler.init(.{
        .client = &back,
        .backend = .{ .host = "127.0.0.1", .port = origins[0].boundAddress().getPort() },
    });
    var front = Server.init(io, gpa, .{
        .handler = http.proxy.ProxyHandler.handler,
        .context = &ph,
        .enable_h2c = true,
        .h2_websocket = true,
        .h2_dispatcher = td.iface(),
    });
    defer front.deinit();
    front.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});

    // The backend of this one speaks HTTP/2. Its limits are those of a request:
    // a tunnel sits idle past them.
    var back2 = Client.init(io, gpa, .{ .body_read_timeout_ms = 50, .total_timeout_ms = 200 });
    defer back2.deinit();
    var pool = http.h2_upstream.Pool.init(gpa, .{ .client = &back2 });
    defer pool.deinit();
    var ph2 = try http.proxy.ProxyHandler.init(.{
        .client = &back2,
        .h2_tunnel_grace_ms = 200,
        .h2_upstream = &pool,
        .backend = .{ .host = "127.0.0.1", .port = origins[1].boundAddress().getPort(), .protocol = .h2c },
    });
    var front2 = Server.init(io, gpa, .{
        .handler = http.proxy.ProxyHandler.handler,
        .context = &ph2,
        .enable_h2c = true,
        .h2_websocket = true,
        .h2_dispatcher = td.iface(),
    });
    defer front2.deinit();
    front2.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});

    const servers = [_]*Server{ &origins[0], &origins[1], &front, &front2 };
    var threads: [servers.len]std.Thread = undefined;
    for (servers, &threads) |s, *t| t.* = try std.Thread.spawn(.{}, h2ServeWrap, .{s});
    defer for (&threads) |t| t.join();
    defer for (servers) |s| s.shutdown();

    const Route = struct { server: *Server, h2: bool, h1_backend: bool = false, idle_ms: u32 = 0 };
    for ([_]Route{
        .{ .server = &origins[0], .h2 = false },
        .{ .server = &origins[1], .h2 = true },
        .{ .server = &front, .h2 = true, .h1_backend = true },
        .{ .server = &front2, .h2 = true, .idle_ms = 300 },
        .{ .server = &front2, .h2 = false, .idle_ms = 300 },
    }) |route| {
        errdefer std.debug.print("route {any}\n", .{route});
        const server = route.server;
        var client = Client.init(io, gpa, .{ .http2 = .alpn() });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        if (route.h2) try primeH2c(&client, try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{server.boundAddress().getPort()}));
        for ([_][]const u8{ "/ws", "/bye", "/wrong", "/no" }) |path| {
            const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}{s}", .{ server.boundAddress().getPort(), path });
            var res = try client.request(.get, url, .{
                .headers = &.{.{ .name = "Sec-WebSocket-Protocol", .value = "echo" }},
                .upgrade = .{ .protocol = "websocket", .h1_headers = &.{.{ .name = "Sec-WebSocket-Key", .value = "dGhlIHNhbXBsZSBub25jZQ==" }} },
            });
            defer res.deinit();
            const refused: ?u16 = if (std.mem.eql(u8, path, "/no")) 403 else if (route.h1_backend and std.mem.eql(u8, path, "/wrong")) 502 else null;
            if (refused) |status| {
                try testing.expectEqual(status, res.status);
                try testing.expect(res.upgraded() == null);
                continue;
            }
            try testing.expectEqual(@as(u16, if (route.h2) 200 else 101), res.status);
            try testing.expectEqualStrings("1", res.header("x-up").?);
            // Over HTTP/2 nobody was given a key.
            try testing.expectEqual(!route.h2, res.header("sec-websocket-accept") != null);
            // From a backend over HTTP/2 the proxy answered the key itself.
            if (!route.h2 and server == &front2) try testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", res.header("sec-websocket-accept").?);
            const up = res.upgraded().?;
            up.setReadTimeout(10_000);
            if (std.mem.eql(u8, path, "/bye")) {
                try testing.expectEqualStrings("bye", try up.reader().takeArray(3));
                try testing.expectError(error.EndOfStream, up.reader().takeByte());
                continue;
            }
            for ([_][]const u8{ "hello", "again" }) |word| {
                if (route.idle_ms != 0 and std.mem.eql(u8, path, "/ws")) try io.sleep(.fromMilliseconds(route.idle_ms), .awake);
                try up.writer().writeAll(word);
                try up.flush();
                try testing.expectEqualStrings(word, try up.reader().takeArray(5));
            }
            try testing.expect(up.finish(10_000));
        }
        // The client ends first, in order, and still gets what is said to that.
        // (To an HTTP/1.1 backend the proxy ends both directions at once.)
        if (!route.h1_backend) for ([_][]const u8{ "/last", "/stays" }) |path| {
            errdefer std.debug.print("path {s}\n", .{path});
            if (server != &front2 and path[1] == 's') continue; // only the proxy has a clock for it
            const cut = upgrade_cut.load(.acquire);
            const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}{s}", .{ server.boundAddress().getPort(), path });
            var res = try client.request(.get, url, .{
                .headers = &.{.{ .name = "Sec-WebSocket-Protocol", .value = "echo" }},
                .upgrade = .{ .protocol = "websocket", .h1_headers = &.{.{ .name = "Sec-WebSocket-Key", .value = "dGhlIHNhbXBsZSBub25jZQ==" }} },
            });
            defer res.deinit();
            const up = res.upgraded().?;
            up.setReadTimeout(10_000);
            if (route.h2) try client.options.http2.?.vt.end_tunnel(up.conn) else try up.conn.stream.shutdown(io, .send);
            try testing.expectEqualStrings("last words", try up.reader().takeArray(10));
            if (path[1] == 'l') {
                try testing.expectError(error.EndOfStream, up.reader().takeByte());
                continue;
            }
            while (up.reader().takeByte()) |b| try testing.expectEqual('.', b) else |_| {}
            for (0..10_000) |_| {
                if (upgrade_cut.load(.acquire) != cut) break;
                try io.sleep(.fromMilliseconds(1), .awake);
            } else return error.NeverCut;
        };
        // Every tunnel over HTTP/2 was a stream of the one connection.
        if (route.h2) try testing.expectEqual(@as(usize, 1), client.dialCount());
    }
    // And those of the proxy were streams of one connection to the backend.
    try testing.expectEqual(@as(usize, 1), pool.dials.load(.monotonic));
}

/// Answers with `n` interim responses, 103 with the number, then 200.
fn interimHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const n = try std.fmt.parseInt(u8, req.path[1..], 10);
    for (0..n) |i| {
        var buf: [4]u8 = undefined;
        try rw.sendInterim(103, &.{.{ .name = "x-n", .value = try std.mem.print(&buf, "{d}", .{i}) }});
    }
    try rw.writeAll("done");
}

const InterimLog = struct {
    text: [256]u8 = undefined,
    len: usize = 0,

    fn received(ctx: ?*anyopaque, head: *const h1.ResponseHead) void {
        const l: *InterimLog = @ptrCast(@alignCast(ctx.?));
        l.len += (std.mem.print(l.text[l.len..], "{d}={s};", .{ head.status, head.header("x-n") orelse "?" }) catch return).len;
    }
};

test "interim: the hook has every interim response in order before the head, over HTTP/1.1 and HTTP/2, buffered and streamed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = interimHandler, .enable_h2c = true });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, h2ServeWrap, .{&server});
    defer t.join();
    defer server.shutdown();
    for ([_]bool{ false, true }) |h2_conn| for ([_]u32{ 0, 5000 }) |total| {
        var client = Client.init(io, gpa, .{ .http2 = .alpn(), .total_timeout_ms = total });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/3", .{server.boundAddress().getPort()});
        if (h2_conn) try primeH2c(&client, url);
        {
            var log: InterimLog = .{};
            var res = try client.request(.get, url, .{ .interim = .{ .ctx = &log, .received = InterimLog.received } });
            defer res.deinit();
            try testing.expectEqual(@as(u16, 200), res.status);
            try testing.expectEqualStrings("103=0;103=1;103=2;", log.text[0..log.len]);
            _ = try res.reader().discardRemaining();
        }
        {
            var log: InterimLog = .{};
            var up = try client.requestStreaming(.post, url, .{ .interim = .{ .ctx = &log, .received = InterimLog.received } }, 1);
            up.writer().writeAll("x") catch |err| {
                up.abort();
                return err;
            };
            var res = try up.finish();
            defer res.deinit();
            try testing.expectEqualStrings("103=0;103=1;103=2;", log.text[0..log.len]);
            _ = try res.reader().discardRemaining();
        }
        // Nobody asked: read past, on the same connection.
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqual(@as(usize, 1), client.dialCount());
    };
}

fn targetHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.setHeader("Location", "/elsewhere");
    rw.setStatus(307);
    try rw.writeAll(req.target);
}

test "whole_server: OPTIONS * over HTTP/1.1 and HTTP/2, a redirect is returned; any other method or a path is refused" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = targetHandler, .enable_h2c = true });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, h2ServeWrap, .{&server});
    defer t.join();
    defer server.shutdown();
    for ([_]bool{ false, true }) |h2_conn| {
        var client = Client.init(io, gpa, .{ .http2 = .alpn() });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}", .{server.boundAddress().getPort()});
        if (h2_conn) try primeH2c(&client, url);
        var res = try client.request(.options, url, .{ .whole_server = true });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 307), res.status);
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("*", body);
        try testing.expectError(error.InvalidHeader, client.request(.get, url, .{ .whole_server = true }));
        try testing.expectError(error.BadUrl, client.request(.options, "http://127.0.0.1:1/x", .{ .whole_server = true }));
        try testing.expectError(error.BadUrl, client.request(.options, "http://127.0.0.1:1/?q", .{ .whole_server = true }));
        try testing.expectEqual(@as(usize, 1), client.dialCount());
    }
}

test "upgrade: a request that cannot be one is refused before anything is dialed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var client = Client.init(threaded.io(), testing.allocator, .{});
    defer client.deinit();
    const ws: Upgrade = .{ .protocol = "websocket" };
    const field: []const http.Header = &.{.{ .name = "upgrade", .value = "h2c" }};
    const Case = struct { method: http.Method = .get, o: RequestOptions, err: anyerror };
    for ([_]Case{
        .{ .method = .post, .o = .{ .upgrade = ws }, .err = error.InvalidHeader },
        .{ .o = .{ .upgrade = .{ .protocol = "" } }, .err = error.InvalidHeader },
        .{ .o = .{ .upgrade = .{ .protocol = "web socket" } }, .err = error.InvalidHeader },
        .{ .o = .{ .upgrade = ws, .headers = field }, .err = error.InvalidHeader },
        .{ .o = .{ .upgrade = .{ .protocol = "websocket", .h1_headers = field } }, .err = error.InvalidHeader },
        .{ .o = .{ .upgrade = ws, .body = "x" }, .err = error.BodyNotAllowed },
    }) |case| try testing.expectError(case.err, client.request(case.method, "http://127.0.0.1:1/", case.o));
    try testing.expectEqual(@as(usize, 0), client.dialCount());
}

// ── mutation delta 2026-12-28 (client) ──────────────────────────────────────

fn mdRefusingTrip(_: ?*anyopaque, c: *Client, _: RoundTripRequest) Error!Response {
    return c.synthetic(.{ .status = 307, .headers = &.{.{ .name = "Location", .value = "/elsewhere" }} });
}

test "upgrade and whole_server: every entry point refuses what it cannot send" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const url = "http://127.0.0.1:1/";
    const ws: Upgrade = .{ .protocol = "websocket" };
    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var src: std.Io.Reader = .fixed("");
    try testing.expectError(error.BodyNotAllowed, client.request(.get, url, .{ .upgrade = ws, .body_stream = .{ .reader = &src, .length = 0 } }));
    try testing.expectError(error.InvalidHeader, client.request(.get, url, .{ .upgrade = .{ .protocol = "websocket", .h1_headers = &.{.{ .name = "x", .value = "a\r\nb" }} } }));
    try testing.expectError(error.InvalidHeader, client.request(.get, url, .{ .upgrade = ws, .headers = &.{.{ .name = "Connection", .value = "close" }} }));
    try testing.expectError(error.InvalidHeader, client.requestPlain(.post, url, .{ .upgrade = ws }));
    try testing.expectError(error.BadUrl, client.requestPlain(.options, "http://127.0.0.1:1/x", .{ .whole_server = true }));
    try testing.expectError(error.BadUrl, client.requestStreamingPlain(.options, "http://127.0.0.1:1/x", .{ .whole_server = true }, 0));
    try testing.expectError(error.BadUrl, client.requestStreaming(.options, "http://127.0.0.1:1/x", .{ .whole_server = true }, 0));
    try testing.expectError(error.InvalidHeader, client.requestStreaming(.get, url, .{ .upgrade = ws }, 0));
    try testing.expectError(error.InvalidHeader, client.requestStreamingPlain(.get, url, .{ .upgrade = ws }, 0));
    try testing.expectError(error.InvalidHeader, client.putFile(url, std.Io.Dir.cwd(), "build.zig", .{ .upgrade = ws }));
    try testing.expectError(error.BodyNotAllowed, client.putFile(url, std.Io.Dir.cwd(), "build.zig", .{ .body = "x" }));
    try testing.expectEqual(@as(usize, 0), client.dialCount());

    var via = Client.init(io, testing.allocator, .{ .round_tripper = .{ .round_trip = mdRefusingTrip } });
    defer via.deinit();
    try testing.expectError(error.InvalidHeader, via.request(.post, url, .{ .upgrade = ws }));
    try testing.expectError(error.BadUrl, via.request(.options, "http://127.0.0.1:1/x", .{ .whole_server = true }));
    // A redirect of an `OPTIONS *` is returned, not followed.
    var res = try via.request(.options, "http://127.0.0.1:1", .{ .whole_server = true });
    defer res.deinit();
    try testing.expectEqual(@as(u16, 307), res.status);

    var proxied = Client.init(io, testing.allocator, .{
        .round_tripper = .{ .round_trip = mdRefusingTrip, .takes_addresses = true },
        .proxy = .{ .http = "127.0.0.1:1" },
    });
    defer proxied.deinit();
    const to = [_]net.IpAddress{.{ .ip4 = .loopback(1) }};
    try testing.expectError(error.InvalidOptions, proxied.request(.get, "http://origin.test/", .{ .addresses = &to }));
}

test "upload: putFile checks the client's options and keeps the round tripper's scheme" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var client = Client.init(io, testing.allocator, .{ .pool = .{ .max_idle_total = std.math.maxInt(u16) } });
    defer client.deinit();
    try testing.expectError(error.InvalidOptions, client.putFile("http://127.0.0.1:1/", std.Io.Dir.cwd(), "build.zig", .{}));
    var via = Client.init(io, testing.allocator, .{ .round_tripper = .{ .round_trip = mdRefusingTrip } });
    defer via.deinit();
    try testing.expectEqual(@as(u16, 307), try via.putFile("https://origin.test/", std.Io.Dir.cwd(), "build.zig", .{}));
    try testing.expectError(error.BodyNotAllowed, via.putFile("http://origin.test/", std.Io.Dir.cwd(), "build.zig", .{ .body = "x" }));
    try testing.expectError(error.InvalidHeader, via.putFile("http://origin.test/", std.Io.Dir.cwd(), "build.zig", .{ .upgrade = .{ .protocol = "websocket" } }));
}

test "redirectMethod: only the QUERY of an extension method is kept" {
    try testing.expectEqual(@as(?http.Method, .get), redirectMethod(301, .post, "QUERY"));
    try testing.expectEqual(@as(?http.Method, .other), redirectMethod(301, .other, "QUERY"));
}

test "addresses: a pooled connection to a link-local peer serves only the same link" {
    var peer: net.IpAddress = try net.IpAddress.parse("fe80::1", 80);
    peer.ip6.interface.index = 2;
    var to = peer;
    try testing.expect(peerAllowed(peer, &.{to}, 80));
    to.ip6.interface.index = 3;
    try testing.expect(!peerAllowed(peer, &.{to}, 80));
}

test "round tripper: the jar's cookies join the first Cookie field of a hop, the others stay" {
    var rec: HopRecorder = .{ .text = .init(testing.allocator) };
    defer rec.text.deinit();
    var jar: HostJar = .{};
    var client = Client.init(testing.io, testing.allocator, .{
        .round_tripper = .{ .ctx = &rec, .round_trip = HopRecorder.trip },
        .cookie_jar = .{ .ctx = &jar, .write_cookies = HostJar.write, .store = HostJar.store },
    });
    defer client.deinit();
    var res = try client.request(.get, "https://first.example/a", .{
        .headers = &.{ .{ .name = "Cookie", .value = "a=1" }, .{ .name = "Cookie", .value = "b=2" } },
        .redirect_filter = .{ .allow = HopRecorder.allow },
    });
    res.deinit();
    try testing.expect(std.mem.startsWith(u8, rec.text.written(), "Cookie=a=1; host=first.example;Cookie=b=2;\n"));
}

test "upgrade: the request does not ask for gzip, over request or requestPlain" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    const refused = "HTTP/1.1 403 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    var peer: KeepAlivePeer = .{ .io = io, .listener = &listener, .answers = &.{ refused, refused } };
    const thread = try std.Thread.spawn(.{}, KeepAlivePeer.run, .{&peer});
    defer {
        peer.release(port);
        thread.join();
    }
    var client = Client.init(io, testing.allocator, .{ .decompress = .gzip(1024), .total_timeout_ms = 3000 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    for ([_]bool{ false, true }) |plain| {
        const send = if (plain) &Client.requestPlain else &Client.request;
        var res = try send(&client, .get, url, .{ .upgrade = .{ .protocol = "websocket" } });
        res.deinit();
    }
    for (0..2) |i| try testing.expect(std.mem.find(u8, peer.head(i), "gzip") == null);
}

/// Answers once and resets the connection; the next connection gets an interim
/// response before its answer.
fn mdInterimAfterReset(io: std.Io, listener: *net.Server, reset: *std.atomic.Value(bool), pooled: bool) void {
    if (pooled) {
        staleConnRstNoRedialOrigin(io, listener, reset);
    }
    const s = listener.accept(io) catch return;
    defer s.close(io);
    var rbuf: [1024]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var sr = s.reader(io, &rbuf);
    var sw = s.writer(io, &wbuf);
    var head_buf: [1024]u8 = undefined;
    _ = h1.readHead(&sr.interface, &head_buf) catch return;
    sw.interface.writeAll("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") catch return;
    sw.interface.flush() catch return;
}

fn mdCountInterim(ctx: ?*anyopaque, _: *const h1.ResponseHead) void {
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
}

test "interim: the hook is there on a first connection and on the redialed one" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var vt: std.Io.VTable = undefined;
    const io = ioWithoutBatch(threaded.io(), &vt);
    for ([_]bool{ false, true }) |pooled| for (0..4) |how| {
        errdefer std.debug.print("pooled {} how {d}\n", .{ pooled, how });
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        defer listener.deinit(io);
        var reset: std.atomic.Value(bool) = .init(false);
        const thread = try std.Thread.spawn(.{}, mdInterimAfterReset, .{ io, &listener, &reset, pooled });
        defer thread.join();
        var client = Client.init(io, testing.allocator, .{ .write_buffer_size = 8, .total_timeout_ms = 3000 });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
        if (pooled) {
            var first = try client.request(.get, url, .{});
            drainAndDeinit(&first);
            while (!reset.load(.acquire)) std.atomic.spinLoopHint();
        }
        var n: usize = 0;
        const opts: RequestOptions = .{ .interim = .{ .ctx = &n, .received = mdCountInterim } };
        var res = switch (how) {
            0 => try client.request(.get, url, opts),
            1 => try client.requestPlain(.get, url, opts),
            else => res: {
                var up = if (how == 2)
                    try client.requestStreaming(.put, url, opts, 0)
                else
                    try client.requestStreamingPlain(.put, url, opts, 0);
                break :res try up.finish();
            },
        };
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqual(@as(usize, 1), n);
    };
}

test "upload: a declared length holds for vectors of slices and for a file sent" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = "abcdef" });
    for (0..3) |how| {
        errdefer std.debug.print("how {d}\n", .{how});
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        defer listener.deinit(io);
        const port = listener.socket.address.getPort();
        const ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        var peer: KeepAlivePeer = .{ .io = io, .listener = &listener, .answers = &.{ ok, ok } };
        const thread = try std.Thread.spawn(.{}, KeepAlivePeer.run, .{&peer});
        defer {
            peer.release(port);
            thread.join();
        }
        var client = Client.init(io, testing.allocator, .{ .total_timeout_ms = 3000 });
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
        const big: [20_000]u8 = @splat('q');
        var up = try client.requestStreaming(.post, url, .{}, switch (how) {
            0 => 3 * big.len,
            1 => 2 * big.len + 1,
            else => 9,
        });
        const w = up.writer();
        switch (how) {
            0 => {
                var parts = [_][]const u8{ &big, &big, &big };
                try w.writeVecAll(&parts);
                var res = try up.finish();
                res.deinit();
                // Exactly the declared octets went out: the peer finds the
                // next request where the body ended.
                var next = try client.request(.get, url, .{});
                next.deinit();
                try testing.expectEqual(@as(usize, 1), client.dialCount());
                try testing.expect(std.mem.startsWith(u8, peer.head(1), "GET "));
            },
            // One octet too many, and it sits in a middle slice.
            1 => {
                var parts = [_][]const u8{ &big, &big, &big };
                const wrote = w.writeVecAll(&parts);
                try testing.expectError(error.WriteFailed, if (wrote) |_| w.flush() else |e| e);
                up.abort();
            },
            // Six of nine from the file, then three: nothing left.
            else => {
                var file = try tmp.dir.openFile(io, "f", .{});
                defer file.close(io);
                var rbuf: [16]u8 = undefined;
                var fr = file.reader(io, &rbuf);
                _ = try w.sendFileAll(&fr, .unlimited);
                try w.writeAll("ghi");
                var res = try up.finish();
                res.deinit();
            },
        }
    }
}

test "upload beside: answer stores the response's cookies" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var peer: KeepAlivePeer = .{ .io = io, .listener = &listener, .answers = &.{"HTTP/1.1 200 OK\r\nSet-Cookie: s=1\r\nContent-Length: 0\r\n\r\n"} };
    const thread = try std.Thread.spawn(.{}, KeepAlivePeer.run, .{&peer});
    defer {
        peer.release(port);
        thread.join();
    }
    var jar: HostJar = .{};
    var client = Client.init(io, testing.allocator, .{ .cookie_jar = .{ .ctx = &jar, .write_cookies = HostJar.write, .store = HostJar.store } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    var up = try client.requestStreaming(.post, url, .{}, 2);
    var body_buf: [16]u8 = undefined;
    up.beside(&body_buf);
    try up.writer().writeAll("ab");
    try up.end();
    var res = try up.answer();
    defer res.deinit();
    try testing.expectEqual(@as(usize, 1), jar.stored);
}

const MdUpgraded = struct {
    io: std.Io,
    listener: *net.Server,
    chatty: bool,
    endless: bool = false,

    fn run(p: *MdUpgraded) void {
        const s = p.listener.accept(p.io) catch return;
        defer s.close(p.io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        var head_buf: [1024]u8 = undefined;
        _ = h1.readHead(&sr.interface, &head_buf) catch return;
        sw.interface.writeAll("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n") catch return;
        if (p.chatty) sw.interface.splatByteAll('x', 64 * 1024) catch return;
        sw.interface.flush() catch return;
        if (p.endless) while (true) {
            sw.interface.splatByteAll('x', 1024) catch return;
            sw.interface.flush() catch return;
        };
        if (p.chatty) return;
        std.Io.sleep(p.io, .fromMilliseconds(100), .awake) catch return;
        sw.interface.writeAll("y") catch return;
        sw.interface.flush() catch return;
        // Silent until the client has gone.
        _ = sr.interface.discardRemaining() catch return;
        std.Io.sleep(p.io, .fromMilliseconds(1500), .awake) catch return;
    }
};

test "upgraded: finish drains a talkative peer and gives up on a silent one in time" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ true, false }) |chatty| {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        defer listener.deinit(io);
        var peer: MdUpgraded = .{ .io = io, .listener = &listener, .chatty = chatty };
        const thread = try std.Thread.spawn(.{}, MdUpgraded.run, .{&peer});
        defer thread.join();
        var client = Client.init(io, testing.allocator, .{});
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
        var res = try client.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } });
        defer res.deinit();
        const up = res.upgraded().?;
        if (chatty) {
            try testing.expect(up.finish(5000));
        } else {
            // No limit again after one: a byte that comes late is still read.
            up.setReadTimeout(5000);
            up.setReadTimeout(0);
            try testing.expectEqual('y', try up.reader().takeByte());
            const t0 = std.Io.Clock.awake.now(io);
            try testing.expect(!up.finish(100));
            try testing.expect(t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 1200);
        }
    }
}

const MdTunnel = struct {
    limit: ?u32 = null,
    ended: usize = 0,
    shut_down: usize = 0,

    fn set(ctx: ?*anyopaque, ms: u32) void {
        const t: *MdTunnel = @ptrCast(@alignCast(ctx.?));
        t.limit = ms;
    }
    fn end(ctx: ?*anyopaque) void {
        const t: *MdTunnel = @ptrCast(@alignCast(ctx.?));
        t.ended += 1;
    }
    fn shut(ctx: ?*anyopaque) void {
        const t: *MdTunnel = @ptrCast(@alignCast(ctx.?));
        t.shut_down += 1;
    }
};

test "synthetic tunnel: the upgraded response reads, writes, limits and ends through the callbacks" {
    var client = Client.init(testing.io, testing.allocator, .{});
    defer client.deinit();
    var in: std.Io.Reader = .fixed("from the far end");
    var out_buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var nothing: std.Io.Reader = .fixed("");
    var t: MdTunnel = .{};
    var res = try client.synthetic(.{
        .status = 200,
        .stream = .{ .reader = &nothing, .length = 3, .failure = mdWhy },
        .tunnel = .{ .reader = &in, .writer = &out, .ctx = &t, .set_read_timeout = MdTunnel.set, .end = MdTunnel.end, .shutdown = MdTunnel.shut },
    });
    defer res.deinit();
    try testing.expect(res.header("content-length") == null);
    try testing.expectEqual(error.Timeout, res.readFailure());
    const up = res.upgraded().?;
    try testing.expectEqual(&in, up.reader());
    try testing.expectEqual(&out, up.writer());
    up.setReadTimeout(7);
    try testing.expectEqual(@as(?u32, 7), t.limit);
    try testing.expect(up.finish(1000));
    try testing.expectEqual(@as(usize, 1), t.ended);
    up.shutdown();
    try testing.expectEqual(@as(usize, 1), t.shut_down);
}

fn mdWhy(_: ?*anyopaque) ?Error {
    return error.Timeout;
}

test "upgrade: a shared connection that takes no extended CONNECT is left as it was, and HTTP/1.1 is dialed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var lb: H2ClientLoopback = undefined;
    try lb.start(io);
    defer lb.finish();
    var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
    defer client.deinit();
    try primeH2c(&client, lb.url("/"));
    var res = try client.request(.get, lb.url("/hello"), .{ .upgrade = .{ .protocol = "websocket" } });
    defer res.deinit();
    try testing.expectEqual(Proto.http1_1, res.proto());
    try testing.expectEqual(@as(usize, 2), client.dialCount());
}

test "upgraded: finish gives up on a peer that never stops sending" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
    defer listener.deinit(io);
    var peer: MdUpgraded = .{ .io = io, .listener = &listener, .chatty = false, .endless = true };
    const thread = try std.Thread.spawn(.{}, MdUpgraded.run, .{&peer});
    defer thread.join();
    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    var res = try client.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } });
    defer res.deinit();
    try testing.expect(!res.upgraded().?.finish(200));
}

// ── a scripted HTTP/2 server ────────────────────────────────────────────────

/// One step of `ScriptH2`. Frames queued by the sending steps leave in one
/// write, at the next step that waits.
const H2Step = union(enum) {
    /// Wait for the next request's HEADERS.
    request,
    /// Wait for this many DATA octets on the current request.
    data: usize,
    /// Wait for the client's END_STREAM on the current request.
    ended,
    /// Wait for the client's RST_STREAM with this code on the current request.
    reset_by_client: h2.ErrorCode,
    /// Wait until the client has closed the connection.
    eof,
    /// Wait for the client's GOAWAY.
    goaway_by_client,
    /// Make request `n` of the connection (0 is the first) the current one.
    on: u8,
    /// Response HEADERS with this status.
    head: struct { status: []const u8 = "200", end: bool = false },
    body: struct { bytes: []const u8 = "", end: bool = false },
    trailers,
    reset: h2.ErrorCode,
    /// Tell the test that the script came this far.
    say,
    close,
};

const ScriptH2 = struct {
    io: std.Io,
    listener: *net.Server,
    steps: []const H2Step,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),
    said: std.atomic.Value(u32) = .init(0),
    goaway_seen: bool = false,
    /// The DATA received, in order of arrival.
    got: [64]u8 = undefined,
    got_len: usize = 0,

    const Seen = struct { sid: u31 = 0, data: usize = 0, ended: bool = false, reset: ?h2.ErrorCode = null };

    const Wire = struct {
        peer: *ScriptH2,
        conn: h2.Connection,
        out: std.ArrayList(u8) = .empty,
        seen: [8]Seen = @splat(.{}),
        requests: usize = 0,
        r: *std.Io.Reader,
        w: *std.Io.Writer,

        fn flush(c: *Wire) !void {
            if (c.out.items.len == 0) return;
            try c.w.writeAll(c.out.items);
            try c.w.flush();
            c.out.clearRetainingCapacity();
        }

        /// Read what has arrived and note it.
        fn pump(c: *Wire) !void {
            const gpa = testing.allocator;
            try c.flush();
            _ = try c.r.peekGreedy(1);
            const bytes = c.r.buffered();
            var events: std.ArrayList(h2.Event) = .empty;
            defer {
                for (events.items) |*ev| ev.deinit(gpa);
                events.deinit(gpa);
            }
            try c.conn.recv(bytes, &c.out, &events);
            c.r.toss(bytes.len);
            for (events.items) |ev| switch (ev) {
                .headers => |h| {
                    if (c.of(h.stream_id)) |s| {
                        if (h.end_stream) s.ended = true;
                    } else {
                        c.seen[c.requests] = .{ .sid = h.stream_id, .ended = h.end_stream };
                        c.requests += 1;
                    }
                },
                .data => |d| if (c.of(d.stream_id)) |s| {
                    s.data += d.data.len;
                    if (d.end_stream) s.ended = true;
                    const n = @min(d.data.len, c.peer.got.len - c.peer.got_len);
                    @memcpy(c.peer.got[c.peer.got_len..][0..n], d.data[0..n]);
                    c.peer.got_len += n;
                },
                .stream_reset => |x| if (c.of(x.stream_id)) |s| {
                    s.reset = x.code;
                },
                .goaway => c.peer.goaway_seen = true,
                else => {},
            };
            try c.flush();
        }

        fn of(c: *Wire, sid: u31) ?*Seen {
            for (c.seen[0..c.requests]) |*s| if (s.sid == sid) return s;
            return null;
        }
    };

    fn run(p: *ScriptH2) void {
        p.serve() catch {};
    }

    fn release(p: *ScriptH2, port: u16) void {
        releaseCancelPeer(p.io, &p.stop, &p.accepted, port);
    }

    fn serve(p: *ScriptH2) !void {
        const gpa = testing.allocator;
        const sock = try p.listener.accept(p.io);
        p.accepted.store(1, .release);
        defer sock.close(p.io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = sock.reader(p.io, &rbuf);
        var sw = sock.writer(p.io, &wbuf);
        var c: Wire = .{ .peer = p, .conn = .init(gpa, .server, .{ .settings = .{ .enable_connect_protocol = true } }), .r = &sr.interface, .w = &sw.interface };
        defer c.conn.deinit();
        defer c.out.deinit(gpa);
        try c.conn.sendPreface(&c.out);
        try c.flush();
        var cur: usize = 0;
        var waited: usize = 0;
        for (p.steps) |step| switch (step) {
            .request => {
                while (c.requests <= waited) try c.pump();
                cur = waited;
                waited += 1;
            },
            .data => |n| while (c.seen[cur].data < n) try c.pump(),
            .ended => while (!c.seen[cur].ended) try c.pump(),
            .reset_by_client => |code| {
                while (c.seen[cur].reset == null) try c.pump();
                if (c.seen[cur].reset.? != code) return;
            },
            .eof => {
                while (true) c.pump() catch break;
                // What was queued for a client that has gone is not sent.
                c.out.clearRetainingCapacity();
            },
            .goaway_by_client => while (!p.goaway_seen) try c.pump(),
            .on => |n| cur = n,
            .head => |h| try c.conn.sendHeaders(&c.out, c.seen[cur].sid, &.{.{ .name = ":status", .value = h.status }}, h.end),
            .body => |b| try c.conn.sendData(&c.out, c.seen[cur].sid, b.bytes, b.end),
            .trailers => try c.conn.sendHeaders(&c.out, c.seen[cur].sid, &.{.{ .name = "x-t", .value = "1" }}, true),
            .reset => |code| try c.conn.sendRstStream(&c.out, c.seen[cur].sid, code),
            .say => {
                try c.flush();
                p.said.store(1, .release);
            },
            .close => {
                try c.flush();
                // Only the send side: closing the socket with something unread
                // resets the connection and may destroy what was just sent.
                try sock.shutdown(p.io, .send);
                while (c.r.peekGreedy(1)) |bytes| c.r.toss(bytes.len) else |_| return;
            },
        };
        while (true) try c.pump();
    }
};

/// A `ScriptH2` on loopback and a client that has its HTTP/2 connection.
const ScriptRig = struct {
    threaded: std.Io.Threaded,
    listener: net.Server,
    peer: ScriptH2,
    thread: std.Thread,
    client: Client,
    url_buf: [64]u8,
    url: []const u8,

    fn start(rig: *ScriptRig, steps: []const H2Step) !void {
        rig.threaded = .init(testing.allocator, .{});
        errdefer rig.threaded.deinit();
        const io = rig.threaded.io();
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        rig.listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        errdefer rig.listener.deinit(io);
        rig.peer = .{ .io = io, .listener = &rig.listener, .steps = steps };
        rig.thread = try std.Thread.spawn(.{}, ScriptH2.run, .{&rig.peer});
        rig.client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 5000 });
        rig.url = try wave4Url(&rig.url_buf, rig.listener.socket.address.getPort());
        try primeH2c(&rig.client, rig.url);
    }

    fn stop(rig: *ScriptRig) void {
        const io = rig.threaded.io();
        rig.client.deinit();
        rig.peer.release(rig.listener.socket.address.getPort());
        rig.thread.join();
        rig.listener.deinit(io);
        rig.threaded.deinit();
    }

    fn heard(rig: *ScriptRig) !void {
        try testing.expect(awaitPeerFlag(rig.threaded.io(), &rig.peer.said, 10_000));
    }

    fn tunnel(rig: *ScriptRig) !Response {
        return rig.client.request(.get, rig.url, .{ .upgrade = .{ .protocol = "websocket" } });
    }
};

fn expectBody(res: *Response, want: []const u8) !void {
    const got = try res.readAllAlloc(testing.allocator, 64);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "http2 hooks: a canceled write is told from a broken one and resumed; a failed one ends the transport" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .eof, .say });
    defer rig.stop();
    const conn = rig.client.pool.idle.items[0].conn;
    const sync = &conn.h2.?.sync;
    try testing.expect(!sync.write_canceled.?.func(sync.write_canceled.?.ctx));
    conn.sw.err = error.Canceled;
    try testing.expect(sync.write_canceled.?.func(sync.write_canceled.?.ctx));
    try testing.expect(sync.resume_write.?.func(sync.resume_write.?.ctx));
    try testing.expect(conn.sw.err == null);
    sync.write_failed.?.func(sync.write_failed.?.ctx);
    try rig.heard();
}

fn mdCount(ctx: ?*anyopaque, _: *const h1.ResponseHead) void {
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
}

test "http2 tunnel refused: the interim is delivered and the stream is ended" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{ .status = "103" } }, .{ .head = .{ .status = "403" } }, .ended, .say });
    defer rig.stop();
    var n: usize = 0;
    var res = try rig.client.request(.get, rig.url, .{ .upgrade = .{ .protocol = "websocket" }, .interim = .{ .ctx = &n, .received = mdCount } });
    defer res.deinit();
    try testing.expectEqual(403, res.status);
    try testing.expectEqual(1, n);
    try rig.heard();
}

test "http2 tunnel refused: a reset right behind the answer leaves the answer" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{ .status = "403" } }, .{ .reset = .no_error }, .say });
    defer rig.stop();
    var res = try rig.tunnel();
    defer res.deinit();
    try testing.expectEqual(403, res.status);
}

test "http2: a 101, and any interim response that ends the stream, is malformed and hands out no connection" {
    const heads = [_]struct { status: []const u8, end: bool }{
        .{ .status = "101", .end = true },
        .{ .status = "101", .end = false },
        .{ .status = "103", .end = true },
    };
    for (heads) |x| for ([_]bool{ true, false }) |tunnel| {
        var rig: ScriptRig = undefined;
        try rig.start(&.{ .request, .{ .head = .{ .status = x.status, .end = x.end } }, .{ .reset_by_client = .protocol_error }, .say });
        defer rig.stop();
        const got = if (tunnel) rig.tunnel() else rig.client.request(.get, rig.url, .{});
        if (got) |res| {
            var open = res;
            defer open.deinit();
            try testing.expect(open.upgraded() == null);
            return error.AcceptedAsResponse;
        } else |err| try testing.expectEqual(error.MalformedResponse, err);
        try rig.heard();
    };
}

test "http2 tunnel: a write after the reader met the server's reset reports the reset" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .{ .reset = .cancel }, .say });
    defer rig.stop();
    var res = try rig.tunnel();
    defer res.deinit();
    const up = res.upgraded().?;
    try testing.expectError(error.ReadFailed, up.reader().takeByte());
    try up.writer().writeAll("late");
    try testing.expectError(error.StreamReset, up.flush());
}

test "http2 tunnel: ended once by hand, finish still succeeds" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .ended, .{ .body = .{ .end = true } }, .say });
    defer rig.stop();
    var res = try rig.tunnel();
    defer res.deinit();
    const up = res.upgraded().?;
    try rig.client.options.http2.?.vt.end_tunnel(up.conn);
    try testing.expect(up.finish(5000));
}

test "http2 tunnel: given up unfinished, the stream is reset" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .{ .reset_by_client = .cancel }, .say });
    defer rig.stop();
    {
        var res = try rig.tunnel();
        res.deinit();
    }
    try rig.heard();
}

fn mdTakeByte(r: *std.Io.Reader, done: *std.atomic.Value(u32)) anyerror!u8 {
    defer done.store(1, .release);
    return r.takeByte();
}

test "http2 tunnel: shutdown resets the stream and wakes the task that reads" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .{ .reset_by_client = .cancel }, .say });
    defer rig.stop();
    const io = rig.threaded.io();
    var res = try rig.tunnel();
    defer res.deinit();
    const up = res.upgraded().?;
    var done: std.atomic.Value(u32) = .init(0);
    var read = try io.concurrent(mdTakeByte, .{ up.reader(), &done });
    defer _ = read.cancel(io) catch {};
    const sync = &up.conn.h2.?.sync;
    while (true) {
        sync.lock();
        const reading = sync.reading;
        sync.unlock();
        if (reading) break;
        std.Thread.yield() catch {};
    }
    up.shutdown();
    try rig.heard();
    try testing.expect(awaitPeerFlag(io, &done, 10_000));
    if (read.await(io)) |_| return error.ReadAfterShutdown else |_| {}
}

test "http2: a response given up with its body unfinished resets the stream" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .{ .reset_by_client = .cancel }, .say });
    defer rig.stop();
    {
        var res = try rig.client.request(.get, rig.url, .{});
        res.deinit();
    }
    try rig.heard();
}

test "http2 upload: a whole response to an unfinished upload, given up, resets the stream" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{ .end = true } }, .{ .reset_by_client = .cancel }, .say });
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, null);
    var buf: [32]u8 = undefined;
    up.beside(&buf);
    {
        var res = try up.answer();
        res.deinit();
    }
    try rig.heard();
}

test "http2 upload: finish returns the early answer of a stream the server reset, for a declared length too" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .data = 1 }, .{ .head = .{ .end = true } }, .{ .reset = .no_error }, .say });
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, 100_001);
    // One octet of the declared body is never written.
    const much: [100_000]u8 = @splat('m');
    const w = up.writer();
    const wrote = w.writeAll(&much);
    try testing.expectError(error.WriteFailed, if (wrote) |_| w.flush() else |e| e);
    var res = try up.finish();
    defer res.deinit();
    try testing.expectEqual(200, res.status);
}

test "http2 upload: a reset that another exchange read is met by finish, buffered octets or not" {
    for ([_][]const u8{ "ab", "" }) |buffered| {
        var rig: ScriptRig = undefined;
        try rig.start(&.{
            .request,                                     .request,
            .{ .on = 0 },                                 .{ .head = .{} },
            .{ .body = .{ .bytes = "hi", .end = true } }, .{ .reset = .no_error },
            .{ .on = 1 },                                 .{ .head = .{ .end = true } },
        });
        defer rig.stop();
        var up = try rig.client.requestStreaming(.post, rig.url, .{}, null);
        try up.writer().writeAll(buffered);
        var other = try rig.client.request(.get, rig.url, .{});
        other.deinit();
        var res = try up.finish();
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        try expectBody(&res, "hi");
    }
}

test "http2 upload: an answer that came before the connection closed is the result of finish" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .request, .{ .on = 0 }, .{ .head = .{ .end = true } }, .close });
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, null);
    try testing.expectError(error.RequestLost, rig.client.request(.post, rig.url, .{}));
    var res = try up.finish();
    defer res.deinit();
    try testing.expectEqual(200, res.status);
}

test "http2 upload beside: the response read does not overwrite what waits to be sent, and end sends it" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .{ .body = .{ .bytes = "xyz" } }, .{ .data = 2 }, .ended, .say });
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, null);
    var buf: [32]u8 = undefined;
    up.beside(&buf);
    try up.writer().writeAll("AB");
    var res = try up.answer();
    defer res.deinit();
    try testing.expectEqualStrings("xyz", try res.reader().takeArray(3));
    try up.end();
    // Nothing is left to send.
    try up.flush();
    try rig.heard();
    try testing.expectEqualStrings("AB", rig.peer.got[0..rig.peer.got_len]);
}

test "http2 upload beside: a write the server reset leaves the response readable" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .{ .body = .{ .bytes = "xyz", .end = true } }, .{ .reset = .no_error } });
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, null);
    var buf: [32]u8 = undefined;
    up.beside(&buf);
    var res = try up.answer();
    defer res.deinit();
    const much: [100_000]u8 = @splat('m');
    const w = up.writer();
    const wrote = w.writeAll(&much);
    try testing.expectError(error.WriteFailed, if (wrote) |_| w.flush() else |e| e);
    try expectBody(&res, "xyz");
}

test "http2 upload beside: end refuses a body short of its declared length" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{.request});
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, 5);
    var buf: [32]u8 = undefined;
    up.beside(&buf);
    defer up.abort();
    try up.writer().writeAll("AB");
    try testing.expectError(error.WriteFailed, up.end());
}

test "http2 trailers: none before the body is read to its end" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{
        .request,                       .{ .head = .{} },
        .request,                       .{ .on = 0 },
        .{ .body = .{ .bytes = "d" } }, .trailers,
        .{ .on = 1 },                   .{ .head = .{ .end = true } },
    });
    defer rig.stop();
    var res = try rig.client.request(.get, rig.url, .{});
    defer res.deinit();
    // The second exchange reads the first one's frames off the connection.
    var other = try rig.client.request(.get, rig.url, .{});
    other.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqual(0, (try res.trailersAlloc(arena.allocator())).len);
    try expectBody(&res, "d");
    try testing.expectEqual(1, (try res.trailersAlloc(arena.allocator())).len);
}

test "http2 trailers: of a stream that was reset after its end they are no longer to be had" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .{ .body = .{ .bytes = "d" } }, .trailers });
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, null);
    var buf: [32]u8 = undefined;
    up.beside(&buf);
    var res = try up.answer();
    defer res.deinit();
    try expectBody(&res, "d");
    up.shutdown();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.ConnectionClosed, res.trailersAlloc(arena.allocator()));
}

test "http2: a reset that refuses nothing is no refusal: the request is not made again" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .reset = .cancel } });
    defer rig.stop();
    try testing.expectError(error.StreamReset, rig.client.request(.post, rig.url, .{}));
    try testing.expectEqual(1, rig.client.dialCount());
}

test "http2: an earlier stream's refusal does not count for a request lost later" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .reset = .refused_stream }, .request, .{ .head = .{ .end = true } }, .request, .close });
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, null);
    var other = try rig.client.request(.get, rig.url, .{});
    other.deinit();
    const w = up.writer();
    const wrote = w.writeAll("x");
    try testing.expectError(error.WriteFailed, if (wrote) |_| w.flush() else |e| e);
    up.abort();
    try testing.expectError(error.RequestLost, rig.client.request(.post, rig.url, .{}));
}

test "http2 tunnel: each direction has a buffer as large as an HTTP/1.1 connection's" {
    const sent: [6000]u8 = @splat('b');
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .{ .body = .{ .bytes = &sent } } });
    defer rig.stop();
    rig.client.options.write_buffer_size = 8192;
    var res = try rig.tunnel();
    defer res.deinit();
    const up = res.upgraded().?;
    try testing.expectEqualStrings(&sent, try up.reader().peek(sent.len));
    try testing.expectEqual(8192, (try up.writer().writableSlice(8192)).len);
}

test "http2 upload: a write side that fails at the end of the body is reported, not waited out" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .eof });
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, null);
    try up.conn.stream.shutdown(rig.threaded.io(), .send);
    try testing.expectError(error.WriteFailed, up.finish());
}

/// An HTTP/1.1 peer for one connection: reads a request head, sends `answer`,
/// then reads `want` octets of body and sends `then`.
const MdH1 = struct {
    io: std.Io,
    listener: *net.Server,
    answer: []const u8 = "",
    want: usize = 0,
    then: []const u8 = "",
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),
    said: std.atomic.Value(u32) = .init(0),
    got: [16]u8 = @splat(0),

    fn run(p: *MdH1) void {
        p.serve() catch {};
    }

    fn serve(p: *MdH1) !void {
        const s = try p.listener.accept(p.io);
        p.accepted.store(1, .release);
        defer s.close(p.io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        var head_buf: [1024]u8 = undefined;
        _ = try h1.readHead(&sr.interface, &head_buf);
        try sw.interface.writeAll(p.answer);
        try sw.interface.flush();
        try sr.interface.readSliceAll(p.got[0..p.want]);
        p.said.store(1, .release);
        try sw.interface.writeAll(p.then);
        try sw.interface.flush();
        _ = try sr.interface.discardRemaining();
    }
};

const MdH1Rig = struct {
    threaded: std.Io.Threaded,
    listener: net.Server,
    peer: MdH1,
    thread: std.Thread,
    client: Client,
    url_buf: [64]u8,
    url: []const u8,

    fn start(rig: *MdH1Rig, answer: []const u8, want: usize, then: []const u8) !void {
        rig.threaded = .init(testing.allocator, .{});
        errdefer rig.threaded.deinit();
        const io = rig.threaded.io();
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        rig.listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        errdefer rig.listener.deinit(io);
        rig.peer = .{ .io = io, .listener = &rig.listener, .answer = answer, .want = want, .then = then };
        rig.thread = try std.Thread.spawn(.{}, MdH1.run, .{&rig.peer});
        rig.client = Client.init(io, testing.allocator, .{ .total_timeout_ms = 5000 });
        rig.url = try wave4Url(&rig.url_buf, rig.listener.socket.address.getPort());
    }

    fn stop(rig: *MdH1Rig) void {
        const io = rig.threaded.io();
        rig.client.deinit();
        releaseCancelPeer(io, &rig.peer.stop, &rig.peer.accepted, rig.listener.socket.address.getPort());
        rig.thread.join();
        rig.listener.deinit(io);
        rig.threaded.deinit();
    }
};

const md_ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

test "upgraded over HTTP/1.1: a flush that fails is a failed write" {
    var rig: MdH1Rig = undefined;
    try rig.start("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", 0, "");
    defer rig.stop();
    var res = try rig.client.request(.get, rig.url, .{ .upgrade = .{ .protocol = "websocket" } });
    defer res.deinit();
    const up = res.upgraded().?;
    try up.conn.stream.shutdown(rig.threaded.io(), .send);
    try up.writer().writeAll("x");
    try testing.expectError(error.WriteFailed, up.flush());
}

test "http2 tunnel: a flush after the server's reset says that it was reset" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} }, .request, .{ .on = 0 }, .{ .reset = .cancel }, .{ .on = 1 }, .{ .head = .{ .end = true } } });
    defer rig.stop();
    var res = try rig.tunnel();
    defer res.deinit();
    const up = res.upgraded().?;
    // The second exchange reads the reset off the connection.
    var other = try rig.client.request(.get, rig.url, .{});
    other.deinit();
    try up.writer().writeAll("x");
    try testing.expectError(error.StreamReset, up.flush());
}

test "http2 tunnel: the client's body read limit is not set on it" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} } });
    defer rig.stop();
    rig.client.options.body_read_timeout_ms = 50;
    var res = try rig.tunnel();
    defer res.deinit();
    const st = res.conn.h2_stream.?;
    st.shared.sync.lock();
    defer st.shared.sync.unlock();
    try testing.expectEqual(0, st.shared.session.streams.getPtr(st.sid.?).?.stall_ms);
}

test "http2 upload beside: a flush to a reset stream is a failed write" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .reset = .cancel } });
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, null);
    defer up.abort();
    var buf: [32]u8 = undefined;
    up.beside(&buf);
    try testing.expectError(error.StreamReset, up.answer());
    try up.writer().writeAll("x");
    try testing.expectError(error.WriteFailed, up.flush());
}

test "upload: a flush of the writer of a declared length reaches the server" {
    var rig: MdH1Rig = undefined;
    try rig.start("", 3, md_ok);
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, 6);
    errdefer up.abort();
    try up.writer().writeAll("abc");
    try up.writer().flush();
    try testing.expect(awaitPeerFlag(rig.threaded.io(), &rig.peer.said, 10_000));
    try up.writer().writeAll("def");
    var res = try up.finish();
    res.deinit();
}

test "upload: what was written before a file is sent ahead of it, and no more than declared" {
    for ([_]u64{ 4, 3 }) |declared| {
        var rig: MdH1Rig = undefined;
        try rig.start("", @intCast(declared), md_ok);
        defer rig.stop();
        const io = rig.threaded.io();
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = "cdefgh" });
        var file = try tmp.dir.openFile(io, "f", .{});
        defer file.close(io);
        var rbuf: [16]u8 = undefined;
        var fr = file.reader(io, &rbuf);
        var up = try rig.client.requestStreaming(.post, rig.url, .{}, declared);
        const w = up.writer();
        try w.writeAll("ab");
        // The file is longer than what is left: it fails, at the latest at the flush.
        const sent = w.sendFileAll(&fr, .unlimited);
        try testing.expectError(error.WriteFailed, if (sent) |_| w.flush() else |e| e);
        up.abort();
    }
}

test "upload: a file sent after written octets keeps the order" {
    var rig: MdH1Rig = undefined;
    try rig.start("", 4, md_ok);
    defer rig.stop();
    const io = rig.threaded.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = "cd" });
    var file = try tmp.dir.openFile(io, "f", .{});
    defer file.close(io);
    var rbuf: [16]u8 = undefined;
    var fr = file.reader(io, &rbuf);
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, 4);
    errdefer up.abort();
    try up.writer().writeAll("ab");
    _ = try up.writer().sendFileAll(&fr, .unlimited);
    var res = try up.finish();
    res.deinit();
    try testing.expectEqualStrings("abcd", rig.peer.got[0..4]);
}

test "upload: a canceled write of the body is not completed by finish" {
    var rig: MdH1Rig = undefined;
    try rig.start(md_ok, 0, "");
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, 0);
    try up.flush();
    up.conn.sw.err = error.Canceled;
    try testing.expectError(error.Canceled, up.finish());
}

test "upload beside: the buffer given is the writer's, framed and declared" {
    for ([_]?u64{ null, 5 }) |length| {
        var rig: MdH1Rig = undefined;
        try rig.start("", 0, "");
        defer rig.stop();
        var up = try rig.client.requestStreaming(.post, rig.url, .{}, length);
        defer up.abort();
        var buf: [32]u8 = undefined;
        up.beside(&buf);
        try testing.expectEqual(@as([*]u8, &buf), up.writer().buffer.ptr);
    }
}

fn mdEnded(ctx: *anyopaque) void {
    const n: *usize = @ptrCast(@alignCast(ctx));
    n.* += 1;
}

test "H2Session: a failed write ends a caller's transport through its hook" {
    var n: usize = 0;
    var hs: H2Session = .{ .gpa = testing.allocator, .owned = null, .session = undefined, .authority = &.{}, .end_transport = .{ .ctx = &n, .func = mdEnded } };
    H2Session.writeFailed(&hs);
    try testing.expectEqual(1, n);
}

/// A `ScriptH2` and a `connectH2c` session to it.
const SessionRig = struct {
    threaded: std.Io.Threaded,
    listener: net.Server,
    peer: ScriptH2,
    thread: std.Thread,
    client: Client,
    session: ?*H2Session,

    fn start(rig: *SessionRig, steps: []const H2Step) !void {
        rig.threaded = .init(testing.allocator, .{});
        errdefer rig.threaded.deinit();
        const io = rig.threaded.io();
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        rig.listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        errdefer rig.listener.deinit(io);
        rig.peer = .{ .io = io, .listener = &rig.listener, .steps = steps };
        rig.thread = try std.Thread.spawn(.{}, ScriptH2.run, .{&rig.peer});
        rig.client = Client.init(io, testing.allocator, .{});
        rig.session = try connectH2c(&rig.client, "127.0.0.1", rig.listener.socket.address.getPort(), .{});
    }

    /// Close the session and wait for the peer to have seen the end of it.
    fn join(rig: *SessionRig) void {
        if (rig.session) |hs| hs.close();
        rig.session = null;
        rig.peer.release(rig.listener.socket.address.getPort());
        rig.thread.join();
    }

    fn deinit(rig: *SessionRig) void {
        rig.client.deinit();
        rig.listener.deinit(rig.threaded.io());
        rig.threaded.deinit();
    }
};

test "H2Session over its own socket: a canceled read or write is told from a broken one" {
    var rig: SessionRig = undefined;
    try rig.start(&.{});
    defer rig.deinit();
    defer rig.join();
    const hs = rig.session.?;
    try testing.expect(!H2Session.resumeWrite(hs));
    hs.owned.?.sw.err = error.Canceled;
    try testing.expect(H2Session.resumeWrite(hs));
    try testing.expect(hs.owned.?.sw.err == null);
    hs.owned.?.sr.err = error.Canceled;
    try testing.expect(H2Session.readCanceled(hs));
    try testing.expect(hs.owned.?.sr.err == null);
    if (@import("builtin").os.tag == .linux) try testing.expect(H2Session.unsentOctets(hs) != null);
}

test "H2Session over its own socket: a failed write shuts the socket down" {
    var rig: SessionRig = undefined;
    try rig.start(&.{ .eof, .say });
    defer rig.deinit();
    defer rig.join();
    H2Session.writeFailed(rig.session.?);
    try testing.expect(awaitPeerFlag(rig.threaded.io(), &rig.peer.said, 10_000));
}

test "H2Session.close: the server is told with GOAWAY" {
    var rig: SessionRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{ .end = true } }, .goaway_by_client });
    defer rig.deinit();
    {
        defer rig.join();
        // An answer read: nothing of the server's is left unread at the close,
        // which would reset the connection and may destroy the GOAWAY.
        const hs = rig.session.?;
        const sid = try hs.openStream(.get, "/", .{});
        _ = try hs.session.awaitHead(sid);
    }
    try testing.expect(rig.peer.goaway_seen);
}

/// A writer into a fixed buffer that takes a file itself. No writer of std
/// under a connection does yet (`netWriteFile` is unimplemented).
fn mdSendFile(w: *std.Io.Writer, file: *std.Io.File.Reader, limit: std.Io.Limit) std.Io.Writer.FileError!usize {
    const n = try file.interface.readSliceShort(limit.slice(w.buffer[w.end..]));
    if (n == 0) return error.EndOfStream;
    w.end += n;
    return n;
}

test "upload: a declared length holds, and the order, over a writer that takes a file itself" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "cdefgh" });
    var file = try tmp.dir.openFile(testing.io, "f", .{});
    defer file.close(testing.io);
    var rbuf: [16]u8 = undefined;
    var fr = file.reader(testing.io, &rbuf);

    var wire: [32]u8 = undefined;
    var out: std.Io.Writer = .fixed(&wire);
    out.vtable = &.{ .drain = std.Io.Writer.fixedDrain, .sendFile = mdSendFile };
    var buf: [16]u8 = undefined;
    var d: Upload.Declared = .{ .out = &out, .left = 4, .interface = .{ .vtable = &Upload.Declared.vtable, .buffer = &buf } };
    const w = &d.interface;
    try w.writeAll("ab");
    const sent = w.sendFileAll(&fr, .unlimited);
    try testing.expectError(error.WriteFailed, if (sent) |_| w.flush() else |e| e);
    try testing.expectEqualStrings("abcd", out.buffered());
}

test "upload: a write that fails at the end of the body still hands over the answer, but no 101" {
    for ([_]bool{ false, true }) |switching| {
        var rig: MdH1Rig = undefined;
        try rig.start(if (switching) "HTTP/1.1 101 Switching Protocols\r\n\r\n" else md_ok, 0, "");
        defer rig.stop();
        var up = try rig.client.requestStreaming(.post, rig.url, .{}, 3);
        // The head leaves; the body stays in the buffer until the end of it.
        try up.flush();
        try up.writer().writeAll("abc");
        try up.conn.stream.shutdown(rig.threaded.io(), .send);
        if (switching) {
            try testing.expectError(error.WriteFailed, up.finish());
            continue;
        }
        var res = try up.finish();
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        // The limit of the read ahead is not left on the connection.
        try testing.expect(res.conn.sr_vtable == null);
    }
}

test "http2 tunnel: a read limit set on it ends a read that gets nothing" {
    var rig: ScriptRig = undefined;
    try rig.start(&.{ .request, .{ .head = .{} } });
    defer rig.stop();
    var res = try rig.tunnel();
    defer res.deinit();
    const up = res.upgraded().?;
    up.setReadTimeout(50);
    {
        const st = res.conn.h2_stream.?;
        st.shared.sync.lock();
        defer st.shared.sync.unlock();
        try testing.expectEqual(50, st.shared.session.streams.getPtr(st.sid.?).?.stall_ms);
    }
    try testing.expectError(error.ReadFailed, up.reader().takeByte());
    try testing.expectEqual(error.Timeout, res.readFailure());
}

/// A listener that never accepts: the kernel takes the connections, and
/// nothing ever comes back.
const MdMute = struct {
    threaded: std.Io.Threaded,
    listener: net.Server,
    client: Client,
    url_buf: [64]u8,
    url: []const u8,

    /// An HTTP/2 connection to it in the pool, whose SETTINGS never come.
    fn start(m: *MdMute, options: Options) !void {
        m.threaded = .init(testing.allocator, .{});
        errdefer m.threaded.deinit();
        const io = m.threaded.io();
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        m.listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        errdefer m.listener.deinit(io);
        m.client = Client.init(io, testing.allocator, options);
        m.url = try wave4Url(&m.url_buf, m.listener.socket.address.getPort());
        try primeH2c(&m.client, m.url);
    }

    fn stop(m: *MdMute) void {
        m.client.deinit();
        m.listener.deinit(m.threaded.io());
        m.threaded.deinit();
    }

    fn upgrade(m: *MdMute) !Response {
        return m.client.request(.get, m.url, .{ .upgrade = .{ .protocol = "websocket" } });
    }
};

test "upgrade: the wait for a server's SETTINGS ends at the nearer deadline, without the Io's help too" {
    const Case = struct { connect: u32, total: u32, inline_blocking: bool };
    for ([_]Case{
        .{ .connect = 100, .total = 0, .inline_blocking = false },
        .{ .connect = 0, .total = 100, .inline_blocking = true },
        .{ .connect = 100_000, .total = 100, .inline_blocking = true },
    }) |case| {
        var m: MdMute = undefined;
        try m.start(.{ .http2 = .alpn(), .connect_timeout_ms = case.connect, .total_timeout_ms = case.total, .inline_blocking = case.inline_blocking });
        defer m.stop();
        const dials = m.client.dialCount();
        try testing.expectError(error.Timeout, m.upgrade());
        // A connection that is silent is not a dead one: none other is dialed.
        try testing.expectEqual(dials, m.client.dialCount());
    }
}

/// Three connections in turn: a kept-alive HTTP/1.1 one, one that is closed
/// when the test says so, and one that switches protocols.
const MdThree = struct {
    io: std.Io,
    listener: *net.Server,
    stop: std.atomic.Value(u32) = .init(0),
    /// The second connection is closed once this is set: after the client
    /// has looked at it in its pool (`h2glue.lookIdle`), where a closed one
    /// is dropped before any request finds it dead.
    close_second: std.atomic.Value(u32) = .init(0),

    fn run(p: *MdThree) void {
        p.serve() catch {};
    }

    fn serve(p: *MdThree) !void {
        const first = try p.listener.accept(p.io);
        defer first.close(p.io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var head_buf: [1024]u8 = undefined;
        var sr = first.reader(p.io, &rbuf);
        var sw = first.writer(p.io, &wbuf);
        _ = try h1.readHead(&sr.interface, &head_buf);
        try sw.interface.writeAll(md_ok);
        try sw.interface.flush();

        const second = try p.listener.accept(p.io);
        while (p.close_second.load(.acquire) == 0 and p.stop.load(.acquire) == 0) try p.io.sleep(.fromMilliseconds(1), .awake);
        second.close(p.io);

        const third = try p.listener.accept(p.io);
        defer third.close(p.io);
        if (p.stop.load(.acquire) != 0) return;
        var rbuf3: [1024]u8 = undefined;
        var sr3 = third.reader(p.io, &rbuf3);
        var sw3 = third.writer(p.io, &wbuf);
        _ = try h1.readHead(&sr3.interface, &head_buf);
        try sw3.interface.writeAll("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
        try sw3.interface.flush();
        _ = try sr3.interface.discardRemaining();
    }
};

test "upgrade: after a pooled HTTP/2 connection found dead, a new one is dialed, not an idle one taken" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var peer: MdThree = .{ .io = io, .listener = &listener };
    const thread = try std.Thread.spawn(.{}, MdThree.run, .{&peer});
    var client = Client.init(io, testing.allocator, .{ .http2 = .alpn(), .total_timeout_ms = 2000 });
    defer {
        client.deinit();
        peer.stop.store(1, .release);
        // One connection is enough to end a peer that waits for its third.
        if (addr_connect(io, port)) |s| s.close(io);
        thread.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try wave4Url(&url_buf, port);
    {
        var res = try client.request(.get, url, .{});
        res.deinit();
    }
    try primeH2c(&client, url);
    const sync = for (client.pool.idle.items) |it| {
        if (it.conn.h2) |h| break &h.sync;
    } else return error.TestUnexpectedResult;
    var asked = try io.concurrent(upgradeStatus, .{ &client, url });
    defer _ = asked.cancel(io) catch {};
    // The request has the connection and waits for the server's SETTINGS:
    // only now does it end.
    var rounds: usize = 0;
    while (true) : (try io.sleep(.fromMilliseconds(1), .awake)) {
        sync.lock();
        defer sync.unlock();
        if (sync.reading) break;
        rounds += 1;
        if (rounds == 5000) return error.RequestNeverRead;
    }
    peer.close_second.store(1, .release);
    try testing.expectEqual(101, try asked.await(io));
}

fn upgradeStatus(c: *Client, url: []const u8) anyerror!u16 {
    var res = try c.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } });
    defer res.deinit();
    return res.status;
}

fn addr_connect(io: std.Io, port: u16) ?net.Stream {
    const to = net.IpAddress.parse("127.0.0.1", port) catch return null;
    return to.connect(io, .{ .mode = .stream }) catch null;
}

test "requestPlain: whole_server returns a redirect" {
    var rig: MdH1Rig = undefined;
    try rig.start("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n", 0, "");
    defer rig.stop();
    const url = rig.url[0..std.mem.findScalarLast(u8, rig.url, '/').?];
    var res = try rig.client.requestPlain(.options, url, .{ .whole_server = true });
    defer res.deinit();
    try testing.expectEqual(307, res.status);
}

test "readFailure: the failure hook of a synthetic body is asked only once the body has failed" {
    var client = Client.init(testing.io, testing.allocator, .{});
    defer client.deinit();
    var body: std.Io.Reader = .fixed("abc");
    var res = try client.synthetic(.{ .status = 200, .stream = .{ .reader = &body, .length = 3, .failure = mdWhy } });
    defer res.deinit();
    try testing.expectEqual(error.ReadFailed, res.readFailure());
}

/// A `MdH1` that reads one more request on its connection and answers it.
const MdAgain = struct {
    io: std.Io,
    listener: *net.Server,
    /// The answer to the second request.
    second: []const u8,
    /// Send `second` when the client has ended its half instead.
    after_eof: bool = false,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),
    /// `second` is on its way.
    said: std.atomic.Value(u32) = .init(0),
    got: [32]u8 = @splat(0),

    fn run(p: *MdAgain) void {
        p.serve() catch {};
    }

    fn serve(p: *MdAgain) !void {
        var head_buf: [32 * 1024]u8 = undefined;
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        {
            const s = try p.listener.accept(p.io);
            p.accepted.store(1, .release);
            defer s.close(p.io);
            var sr = s.reader(p.io, &rbuf);
            var sw = s.writer(p.io, &wbuf);
            _ = try h1.readHead(&sr.interface, &head_buf);
            try sw.interface.writeAll(md_ok);
            try sw.interface.flush();
            var asked = true;
            _ = h1.readHead(&sr.interface, &head_buf) catch {
                asked = false;
            };
            if (asked != p.after_eof) {
                try sw.interface.writeAll(p.second);
                try sw.interface.flush();
                p.said.store(1, .release);
                if (asked) _ = sr.interface.discardRemaining() catch {};
                return;
            }
        }
        // The request made again.
        if (p.stop.load(.acquire) != 0) return;
        const s = try p.listener.accept(p.io);
        defer s.close(p.io);
        if (p.stop.load(.acquire) != 0) return;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        _ = try h1.readHead(&sr.interface, &head_buf);
        try sw.interface.writeAll("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
        try sw.interface.flush();
    }
};

const MdAgainRig = struct {
    threaded: std.Io.Threaded,
    listener: net.Server,
    peer: MdAgain,
    thread: std.Thread,
    client: Client,
    url_buf: [64]u8,
    url: []const u8,

    /// A client with one pooled connection to the peer.
    fn start(rig: *MdAgainRig, second: []const u8, after_eof: bool) !void {
        rig.threaded = .init(testing.allocator, .{});
        errdefer rig.threaded.deinit();
        const io = rig.threaded.io();
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        rig.listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
        errdefer rig.listener.deinit(io);
        rig.peer = .{ .io = io, .listener = &rig.listener, .second = second, .after_eof = after_eof };
        rig.thread = try std.Thread.spawn(.{}, MdAgain.run, .{&rig.peer});
        rig.client = Client.init(io, testing.allocator, .{ .total_timeout_ms = 3000 });
        rig.url = try wave4Url(&rig.url_buf, rig.listener.socket.address.getPort());
        var res = try rig.client.request(.get, rig.url, .{});
        res.deinit();
    }

    fn stop(rig: *MdAgainRig) void {
        const io = rig.threaded.io();
        rig.client.deinit();
        rig.peer.stop.store(1, .release);
        if (addr_connect(io, rig.listener.socket.address.getPort())) |s| s.close(io);
        rig.thread.join();
        rig.listener.deinit(io);
        rig.threaded.deinit();
    }
};

const md_408 = "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

test "pooled connection: a 408 to a request that was sent whole is its answer" {
    var rig: MdAgainRig = undefined;
    try rig.start(md_408, false);
    defer rig.stop();
    var res = try rig.client.request(.get, rig.url, .{});
    defer res.deinit();
    try testing.expectEqual(408, res.status);
}

test "pooled connection: an answer to a request of which nothing left is not its answer" {
    var rig: MdAgainRig = undefined;
    try rig.start(md_408, true);
    defer rig.stop();
    var up = try rig.client.requestStreaming(.post, rig.url, .{}, 3);
    try up.writer().writeAll("abc");
    try up.conn.stream.shutdown(rig.threaded.io(), .send);
    try testing.expectError(error.WriteFailed, up.finish());
}

/// A transport that fails in the middle of a file: some of it may have left.
fn mdFileFails(_: *std.Io.Writer, _: *std.Io.File.Reader, _: std.Io.Limit) std.Io.Writer.FileError!usize {
    return error.WriteFailed;
}

/// A transport that takes a file itself, and what was buffered ahead of it.
fn mdFileTaken(w: *std.Io.Writer, file: *std.Io.File.Reader, limit: std.Io.Limit) std.Io.Writer.FileError!usize {
    var sink: [64]u8 = undefined;
    const n = try file.interface.readSliceShort(limit.slice(&sink));
    if (n == 0) return error.EndOfStream;
    w.end = 0;
    return n;
}

test "pooled connection: a file counts as sent when the transport took or lost some of it, not when it refused files" {
    const Way = enum { refused, lost, taken };
    for ([_]Way{ .refused, .lost, .taken }) |way| {
        errdefer std.debug.print("way {t}\n", .{way});
        var rig: MdAgainRig = undefined;
        try rig.start(md_408, true);
        defer rig.stop();
        const io = rig.threaded.io();
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = "abc" });
        var file = try tmp.dir.openFile(io, "f", .{});
        defer file.close(io);
        var rbuf: [16]u8 = undefined;
        var fr = file.reader(io, &rbuf);

        var up = try rig.client.requestStreaming(.post, rig.url, .{}, 3);
        // Until `finish` has it: a peer that waits for the connection's end gets it.
        var open = true;
        defer if (open) up.abort();
        // The head waits in the buffer for the body: nothing left yet.
        try testing.expect(up.conn.nothing_sent);
        // std's sockets take no files (`netWriteFile` answers `Unimplemented`);
        // the other two ways stand in for a transport that does.
        var other = up.conn.sw_vtable.*;
        other.sendFile = if (way == .lost) mdFileFails else mdFileTaken;
        if (way != .refused) up.conn.sw_vtable = &other;
        if (way != .taken) {
            // The server answers 408 to nothing, and no write gets through any more.
            try up.conn.stream.shutdown(io, .send);
            try testing.expect(awaitPeerFlag(io, &rig.peer.said, 10_000));
        }
        const sent = up.writer().sendFileAll(&fr, .unlimited);
        switch (way) {
            // Read into the buffer instead, and the write of that fails with
            // nothing gone: the 408 that lies there answers something else.
            .refused => {
                try testing.expectEqual(@as(usize, 3), try sent);
                try testing.expect(up.conn.nothing_sent);
                open = false;
                try testing.expectError(error.WriteFailed, up.finish());
            },
            // Who knows how much of it left: what the server said is looked at.
            .lost => {
                try testing.expectError(error.WriteFailed, sent);
                try testing.expect(!up.conn.nothing_sent);
                open = false;
                var res = try up.finish();
                defer res.deinit();
                try testing.expectEqual(408, res.status);
            },
            .taken => {
                try testing.expectEqual(@as(usize, 3), try sent);
                try testing.expect(!up.conn.nothing_sent);
            },
        }
    }
}

/// A jar that ends its connection's sending half while the head is written,
/// and has a cookie too long to stay in the write buffer.
const MdCutJar = struct {
    conn: ?*Client.Conn = null,
    io: std.Io,

    fn write(ctx: *anyopaque, _: http.Url, w: *std.Io.Writer, prefix: []const u8) std.Io.Writer.Error!bool {
        const j: *MdCutJar = @ptrCast(@alignCast(ctx));
        const conn = j.conn orelse return false;
        j.conn = null;
        conn.stream.shutdown(j.io, .send) catch return error.WriteFailed;
        try w.writeAll(prefix);
        try w.splatByteAll('c', 8 * 1024);
        return true;
    }

    fn store(_: *anyopaque, _: http.Url, _: *const h1.ResponseHead) void {}
};

test "pooled connection: a streamed request whose head did not leave is made again" {
    var rig: MdAgainRig = undefined;
    try rig.start("", false);
    defer rig.stop();
    var jar: MdCutJar = .{ .conn = rig.client.pool.idle.items[0].conn, .io = rig.threaded.io() };
    rig.client.options.cookie_jar = .{ .ctx = &jar, .write_cookies = MdCutJar.write, .store = MdCutJar.store };
    var body: std.Io.Reader = .fixed("abc");
    var res = try rig.client.request(.put, rig.url, .{ .body_stream = .{ .reader = &body, .length = 3 } });
    defer res.deinit();
    try testing.expectEqual(201, res.status);
}

/// A body that ends its connection's sending half when it is first asked for.
const MdCut = struct {
    conn: *Client.Conn,
    io: std.Io,
    interface: std.Io.Reader,
    cut: bool = false,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const c: *MdCut = @alignCast(@fieldParentPtr("interface", r));
        if (!c.cut) {
            // The head is out; nothing after it will be.
            c.conn.sw.interface.flush() catch return error.ReadFailed;
            c.conn.stream.shutdown(c.io, .send) catch return error.ReadFailed;
            c.cut = true;
        }
        var part: [512]u8 = @splat('b');
        return w.write(limit.slice(&part));
    }
};

test "pooled connection: a 408 that comes while a streamed body is sent is its answer" {
    var rig: MdAgainRig = undefined;
    try rig.start(md_408, false);
    defer rig.stop();
    var buf: [16]u8 = undefined;
    var body: MdCut = .{ .conn = rig.client.pool.idle.items[0].conn, .io = rig.threaded.io(), .interface = .{ .vtable = &.{ .stream = MdCut.stream }, .buffer = &buf, .seek = 0, .end = 0 } };
    var res = try rig.client.request(.put, rig.url, .{ .body_stream = .{ .reader = &body.interface, .length = 100_000 } });
    defer res.deinit();
    try testing.expectEqual(408, res.status);
}

test "upload: splat octets are counted against the declared length, and all written" {
    var wire: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&wire);
    var buf: [8]u8 = undefined;
    var d: Upload.Declared = .{ .out = &out, .left = 40, .interface = .{ .vtable = &Upload.Declared.vtable, .buffer = &buf } };
    const w = &d.interface;
    try w.splatByteAll('x', 30);
    try w.flush();
    try testing.expectEqual(30, out.buffered().len);
    try testing.expectEqual(10, d.left);
    const more = w.splatByteAll('y', 20);
    try testing.expectError(error.WriteFailed, if (more) |_| w.flush() else |e| e);
    try testing.expect(out.buffered().len <= 40);
}

test "a response given up with its body still to come is not pooled" {
    var rig: MdH1Rig = undefined;
    try rig.start("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 0, "");
    defer rig.stop();
    var res = try rig.client.request(.get, rig.url, .{});
    res.deinit();
    try testing.expectEqual(0, rig.client.pool.idle.items.len);
}

test "addresses: without concurrency the connect runs on the calling thread" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err});
    defer listener.deinit(io);
    var peer: MdH1 = .{ .io = io, .listener = &listener, .answer = md_ok };
    const thread = try std.Thread.spawn(.{}, MdH1.run, .{&peer});
    var client = Client.init(io, testing.allocator, .{ .connect_timeout_ms = 5000 });
    defer {
        client.deinit();
        releaseCancelPeer(io, &peer.stop, &peer.accepted, listener.socket.address.getPort());
        thread.join();
    }
    var url_buf: [64]u8 = undefined;
    const url = try wave4Url(&url_buf, listener.socket.address.getPort());
    var res = try client.request(.get, url, .{ .addresses = &.{.{ .ip4 = .loopback(0) }} });
    defer res.deinit();
    try testing.expectEqual(200, res.status);
}

// ── one proxy between a client and an origin ────────────────────────────────

/// An origin, a proxy in front of it that speaks to it over HTTP/1.1 or h2c,
/// and both servers' threads. In place.
const ProxyRig = struct {
    threaded: std.Io.Threaded,
    td: H2ThreadDispatcher,
    origin: Server,
    back: Client,
    pool: http.h2_upstream.Pool,
    ph: http.proxy.ProxyHandler,
    front: Server,
    threads: [2]std.Thread,

    const Setup = struct {
        origin: Server.Handler,
        h2: bool,
        back: Client.Options = .{},
        modify_response: ?http.proxy.ModifyResponse = null,
        error_handler: ?http.proxy.ErrorHandler = null,
        /// Off: the front server serves HTTP/2 without a dispatcher.
        front_dispatch: bool = true,
        /// On: the front server's handler runs at HEADERS and reads the body.
        front_stream: bool = false,
    };

    fn start(rig: *ProxyRig, setup: Setup) !void {
        const gpa = testing.allocator;
        rig.threaded = .init(gpa, .{});
        errdefer rig.threaded.deinit();
        const io = rig.threaded.io();
        rig.td = .{};
        rig.origin = Server.init(io, gpa, .{
            .handler = setup.origin,
            .enable_h2c = setup.h2,
            .h2_websocket = true,
            .h2_dispatcher = rig.td.iface(),
        });
        errdefer rig.origin.deinit();
        rig.origin.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        rig.back = Client.init(io, gpa, setup.back);
        errdefer rig.back.deinit();
        rig.pool = http.h2_upstream.Pool.init(gpa, .{ .client = &rig.back });
        errdefer rig.pool.deinit();
        rig.ph = try http.proxy.ProxyHandler.init(.{
            .client = &rig.back,
            .h2_upstream = if (setup.h2) &rig.pool else null,
            .backend = .{
                .host = "127.0.0.1",
                .port = rig.origin.boundAddress().getPort(),
                .protocol = if (setup.h2) .h2c else .http1,
            },
            .h2_tunnel_grace_ms = 2000,
            .modify_response = setup.modify_response,
            .error_handler = setup.error_handler,
        });
        rig.front = Server.init(io, gpa, .{
            .handler = http.proxy.ProxyHandler.handler,
            .context = &rig.ph,
            .enable_h2c = true,
            .h2_websocket = true,
            .h2_dispatcher = if (setup.front_dispatch) rig.td.iface() else null,
            .h2_stream_request = if (setup.front_stream) everyRequestStreams else null,
        });
        errdefer rig.front.deinit();
        rig.front.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        rig.threads[0] = try std.Thread.spawn(.{}, h2ServeWrap, .{&rig.origin});
        rig.threads[1] = try std.Thread.spawn(.{}, h2ServeWrap, .{&rig.front});
    }

    fn stop(rig: *ProxyRig) void {
        rig.front.shutdown();
        rig.threads[1].join();
        rig.front.deinit();
        rig.pool.deinit();
        rig.back.deinit();
        rig.origin.shutdown();
        rig.threads[0].join();
        rig.origin.deinit();
        rig.td.join();
        rig.threaded.deinit();
    }
};

/// A raw connection to the proxy, so that a test says what is sent and when.
const RawFront = struct {
    stream: net.Stream,
    io: std.Io,
    rbuf: [4096]u8,
    reader: net.Stream.Reader,
    head: [2048]u8,
    head_len: usize,

    fn open(f: *RawFront, rig: *ProxyRig) !void {
        f.io = rig.threaded.io();
        f.stream = try rig.front.boundAddress().connect(f.io, .{ .mode = .stream });
        f.reader = f.stream.reader(f.io, &f.rbuf);
        f.head_len = 0;
    }

    fn close(f: *RawFront) void {
        f.stream.close(f.io);
    }

    fn send(f: *RawFront, bytes: []const u8) !void {
        var w = f.stream.writer(f.io, &.{});
        try w.interface.writeAll(bytes);
    }

    /// The response head.
    fn readHead(f: *RawFront) ![]const u8 {
        while (true) {
            const line = try f.reader.interface.takeDelimiterInclusive('\n');
            if (line.len == 2) return f.head[0..f.head_len];
            @memcpy(f.head[f.head_len..][0..line.len], line);
            f.head_len += line.len;
        }
    }
};

const ws_request = "GET /ws HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" ++
    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

var tunnel_gone: std.atomic.Value(u32) = .init(0);

/// Accepts a tunnel with an accept value nobody asked it for, echoes, and says
/// "bye" after the other side's end.
fn strayAcceptOrigin(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.setHeader("Sec-WebSocket-Accept", "stray");
    try rw.upgrade("websocket");
    const up = req.upgraded(rw).?;
    while (true) {
        _ = up.reader.stream(up.writer, .unlimited) catch |err| {
            if (err != error.EndOfStream) _ = tunnel_gone.fetchAdd(1, .release);
            if (err != error.EndOfStream) return;
            break;
        };
        try up.writer.flush();
    }
    try up.writer.writeAll("bye");
    try up.writer.flush();
}

fn seenHook(_: ?*anyopaque, pr: *http.proxy.ProxyResponse) anyerror!void {
    try pr.rw.setHeader("X-Seen", "1");
}

fn failingHook(_: ?*anyopaque, _: *http.proxy.ProxyResponse) anyerror!void {
    return error.Unwanted;
}

test "proxy tunnel to an HTTP/2 backend: the proxy's own accept, the response hook, data and a half close" {
    var rig: ProxyRig = undefined;
    // No connect timeout: waiting for the backend's SETTINGS has no limit then.
    try rig.start(.{ .origin = strayAcceptOrigin, .h2 = true, .back = .{ .connect_timeout_ms = 0 }, .modify_response = .{ .func = seenHook } });
    defer rig.stop();
    var f: RawFront = undefined;
    try f.open(&rig);
    defer f.close();
    try f.send(ws_request);
    const head = try f.readHead();
    try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 101"));
    try testing.expect(std.mem.find(u8, head, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != null);
    try testing.expect(std.mem.find(u8, head, "stray") == null);
    try testing.expect(std.ascii.findIgnoreCase(head, "x-seen: 1") != null);
    try f.send("hello");
    try testing.expectEqualStrings("hello", try f.reader.interface.takeArray(5));
    // The end of what the client says is not the end of what it is told.
    try f.stream.shutdown(f.io, .send);
    try testing.expectEqualStrings("bye", try f.reader.interface.takeArray(3));
}

test "proxy tunnel to an HTTP/2 backend: an HTTP/2 client is given no accept value of the backend's" {
    var rig: ProxyRig = undefined;
    try rig.start(.{ .origin = strayAcceptOrigin, .h2 = true });
    defer rig.stop();
    var client = Client.init(rig.threaded.io(), testing.allocator, .{ .http2 = .alpn() });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{rig.front.boundAddress().getPort()});
    try primeH2c(&client, url);
    var res = try client.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } });
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    try testing.expect(res.header("sec-websocket-accept") == null);
    try testing.expect(res.upgraded().?.finish(5000));
}

test "proxy tunnel to an HTTP/2 backend: a response hook that fails refuses the tunnel" {
    var rig: ProxyRig = undefined;
    try rig.start(.{ .origin = strayAcceptOrigin, .h2 = true, .modify_response = .{ .func = failingHook } });
    defer rig.stop();
    var f: RawFront = undefined;
    try f.open(&rig);
    defer f.close();
    try f.send(ws_request);
    try testing.expect(std.mem.startsWith(u8, try f.readHead(), "HTTP/1.1 502"));
}

test "proxy tunnel to an HTTP/2 backend: a client that is torn away resets the backend's stream" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var rig: ProxyRig = undefined;
    try rig.start(.{ .origin = strayAcceptOrigin, .h2 = true });
    defer rig.stop();
    const before = tunnel_gone.load(.acquire);
    {
        var f: RawFront = undefined;
        try f.open(&rig);
        defer f.close();
        try f.send(ws_request);
        _ = try f.readHead();
        try f.send("x");
        _ = try f.reader.interface.takeByte();
        // Closing now resets the connection instead of ending it.
        const linger: std.os.linux.linger = .{ .onoff = 1, .linger = 0 };
        try testing.expectEqual(0, std.os.linux.setsockopt(f.stream.socket.handle, std.os.linux.SOL.SOCKET, std.os.linux.SO.LINGER, std.mem.asBytes(&linger), @sizeOf(std.os.linux.linger)));
    }
    var waited: usize = 0;
    while (tunnel_gone.load(.acquire) == before and waited < 600) : (waited += 1) {
        try rig.threaded.io().sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expect(tunnel_gone.load(.acquire) != before);
}

var keys_seen: [2][24]u8 = undefined;
var keys_count: std.atomic.Value(u32) = .init(0);

fn keyOrigin(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const i = keys_count.fetchAdd(1, .acq_rel);
    if (i < keys_seen.len) if (req.header("sec-websocket-key")) |key| @memcpy(&keys_seen[i], key[0..24]);
    try rw.writeError(403, "no");
}

test "proxy: each extended CONNECT forwarded over HTTP/1.1 gets a key of its own" {
    var rig: ProxyRig = undefined;
    try rig.start(.{ .origin = keyOrigin, .h2 = false });
    defer rig.stop();
    keys_count.store(0, .release);
    keys_seen = @splat(@splat(0));
    var client = Client.init(rig.threaded.io(), testing.allocator, .{ .http2 = .alpn() });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{rig.front.boundAddress().getPort()});
    try primeH2c(&client, url);
    for (0..2) |_| {
        var res = try client.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } });
        defer res.deinit();
        try testing.expectEqual(403, res.status);
    }
    try testing.expectEqual(2, keys_count.load(.acquire));
    try testing.expect(!std.mem.eql(u8, &keys_seen[0], &keys_seen[1]));
}

/// Reads the whole body, waits a little, and tells which connection it was.
fn lateOrigin(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    _ = try req.reader().streamRemaining(&w);
    try testing.io.sleep(.fromMilliseconds(80), .awake);
    try rw.writer().print("{d}", .{req.peer.?.getPort()});
}

/// A POST on a connection of its own, the body sent after a moment; the reply's body.
fn latePost(rig: *ProxyRig, chunked: bool, out: []u8) ![]const u8 {
    var f: RawFront = undefined;
    try f.open(rig);
    defer f.close();
    try f.send(if (chunked)
        "POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
    else
        "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\nhi");
    if (chunked) {
        try f.io.sleep(.fromMilliseconds(30), .awake);
        try f.send("2\r\nhi\r\n0\r\n\r\n");
    }
    const head = try f.readHead();
    try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200"));
    const at = std.ascii.findIgnoreCase(head, "content-length: ").? + "content-length: ".len;
    const n = try std.fmt.parseInt(usize, head[at..std.mem.findScalarPos(u8, head, at, '\r').?], 10);
    @memcpy(out[0..n], try f.reader.interface.take(n));
    return out[0..n];
}

test "proxy: an upload leaves the backend connection to the next request, and needs no total timeout" {
    var rig: ProxyRig = undefined;
    try rig.start(.{ .origin = lateOrigin, .h2 = false, .back = .{ .total_timeout_ms = 0 } });
    defer rig.stop();
    var first: [8]u8 = undefined;
    var next: [8]u8 = undefined;
    for ([_]bool{ true, false }) |chunked| {
        const one = try latePost(&rig, chunked, &first);
        const two = try latePost(&rig, chunked, &next);
        try testing.expectEqualStrings(one, two);
    }
}

var body_heads: std.atomic.Value(u32) = .init(0);

fn bodyOrigin(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = body_heads.fetchAdd(1, .acq_rel);
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    _ = try req.reader().streamRemaining(&w);
    try rw.writeAll("ok");
}

const BodyFailure = struct {
    err: ?anyerror = null,

    fn handle(ctx: ?*anyopaque, rw: *Server.ResponseWriter, _: *Server.Request, failure: http.proxy.Failure) anyerror!void {
        const s: *BodyFailure = @ptrCast(@alignCast(ctx.?));
        s.err = failure.err;
        rw.setStatus(failure.status);
    }
};

test "proxy: a request body that breaks while the backend is waited for is what the failure names" {
    for ([_]bool{ false, true }) |over_h2| {
        var seen: BodyFailure = .{};
        var rig: ProxyRig = undefined;
        try rig.start(.{ .origin = bodyOrigin, .h2 = over_h2, .error_handler = .{ .ctx = &seen, .func = BodyFailure.handle } });
        defer rig.stop();
        const before = body_heads.load(.acquire);
        var f: RawFront = undefined;
        try f.open(&rig);
        defer f.close();
        try f.send("POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n");
        var waited: usize = 0;
        while (body_heads.load(.acquire) == before and waited < 600) : (waited += 1) try f.io.sleep(.fromMilliseconds(5), .awake);
        try f.send("zz\r\n");
        try testing.expect(std.mem.startsWith(u8, try f.readHead(), "HTTP/1.1 502"));
        try testing.expectEqual(@as(?anyerror, error.RequestBodyFailed), seen.err);
    }
}

test "proxy: a client that waits for 100 Continue is invited to send its body" {
    var rig: ProxyRig = undefined;
    try rig.start(.{ .origin = lateOrigin, .h2 = false });
    defer rig.stop();
    var f: RawFront = undefined;
    try f.open(&rig);
    defer f.close();
    try f.send("POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try f.readHead(), "HTTP/1.1 100"));
    f.head_len = 0;
    try f.send("hi");
    try testing.expect(std.mem.startsWith(u8, try f.readHead(), "HTTP/1.1 200"));
}

/// Answers in two parts with a pause between them, after the whole body.
fn slowAnswerOrigin(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    _ = try req.reader().streamRemaining(&w);
    try rw.writer().writeAll("one");
    try rw.flush();
    try testing.io.sleep(.fromMilliseconds(600), .awake);
    try rw.writer().writeAll("two");
}

test "proxy: the total timeout of an upload ends with the head of its answer" {
    var rig: ProxyRig = undefined;
    try rig.start(.{ .origin = slowAnswerOrigin, .h2 = false, .back = .{ .total_timeout_ms = 250 } });
    defer rig.stop();
    var f: RawFront = undefined;
    try f.open(&rig);
    defer f.close();
    try f.send("POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    try f.io.sleep(.fromMilliseconds(20), .awake);
    try f.send("2\r\nhi\r\n0\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try f.readHead(), "HTTP/1.1 200"));
    var rest: [256]u8 = undefined;
    var out: std.Io.Writer = .fixed(&rest);
    _ = try f.reader.interface.streamRemaining(&out);
    // Both parts, and the end of the chunked body.
    try testing.expect(std.mem.find(u8, out.buffered(), "two") != null);
    try testing.expect(std.mem.endsWith(u8, out.buffered(), "0\r\n\r\n"));
}

fn everyRequestStreams(_: ?*anyopaque, _: Server.H2RequestPreview) bool {
    return true;
}

var early_answer: std.Io.Event = .unset;

fn earlyOrigin(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.writeAll("ok");
    try rw.flush();
    _ = try req.reader().discardRemaining();
}

fn earlyHook(ctx: ?*anyopaque, _: *http.proxy.ProxyResponse) anyerror!void {
    const io: *const std.Io = @ptrCast(@alignCast(ctx.?));
    early_answer.set(io.*);
}

test "proxy: an HTTP/2 upload takes a second task only where the server has a dispatcher" {
    for ([_]bool{ false, true }) |dispatch| {
        var io: std.Io = undefined;
        var rig: ProxyRig = undefined;
        early_answer.reset();
        try rig.start(.{ .origin = earlyOrigin, .h2 = false, .front_dispatch = dispatch, .front_stream = true, .modify_response = .{ .ctx = &io, .func = earlyHook } });
        defer rig.stop();
        io = rig.threaded.io();
        const stream = try rig.front.boundAddress().connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var wbuf: [512]u8 = undefined;
        var out = stream.writer(io, &wbuf);
        const w = &out.interface;
        // Preface, SETTINGS, the HEADERS of `POST http://t/` and half the body.
        try w.writeAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++ "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++
            "\x00\x00\x06\x01\x04\x00\x00\x00\x01" ++ "\x83\x86\x84\x41\x01t" ++
            "\x00\x00\x02\x00\x00\x00\x00\x00\x01" ++ "he");
        try w.flush();
        // The origin has answered. With one task the proxy reads that answer
        // only after the body, so no wait of any length sees it before.
        const wait: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(if (dispatch) 20 else 2), .clock = .awake } };
        const early = if (early_answer.waitTimeout(io, wait)) |_| true else |err| switch (err) {
            error.Timeout => false,
            else => return err,
        };
        try testing.expectEqual(dispatch, early);
        try w.writeAll("\x00\x00\x02\x00\x01\x00\x00\x00\x01" ++ "lo");
        try w.flush();
        try early_answer.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(20), .clock = .awake } });
    }
}
