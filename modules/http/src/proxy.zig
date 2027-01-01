// SPDX-License-Identifier: MIT

//! proxy — an HTTP/1.1 reverse-proxy handler: the forwarding half of an API
//! gateway. It composes the pieces this module already ships — the `Server`
//! request codec + `ResponseWriter` on the front side, the streaming
//! `Client` on the back side — into a `Server.Handler` that receives a
//! request, forwards it to a backend, and streams the response back.
//!
//! What it does per request (Go `httputil.ReverseProxy` / nginx
//! `proxy_pass` shape):
//! - **Backend selection** through the `Selector` seam (or a fixed
//!   `backend`). The seam is a plain `ctx + fn` so an upstream pool (the
//!   `upstream` module's load-balanced, health-checked `Pool`) or a route
//!   match (the `router` module) plugs in from *above* — see "Layering".
//! - **Hop-by-hop header stripping** (RFC 9110 §7.6.1): `Connection`,
//!   `Keep-Alive`, `TE`, `Trailer`/`Trailers`, `Transfer-Encoding`,
//!   `Upgrade`, every `Proxy-*`, and every field named in any of the
//!   message's `Connection` lines — dropped in both directions so per-hop
//!   framing never leaks end-to-end. A repeated response field is relayed
//!   whole: `Set-Cookie` line by line, any other joined with commas.
//! - **Upgrade passthrough** (WebSocket and any other `Upgrade`, Go's
//!   `handleUpgradeResponse`): a request whose `Connection` lists `upgrade`
//!   keeps `Connection: Upgrade` + its one `Upgrade` protocol on the way to
//!   an h1 backend; a backend `101` naming the same protocol is relayed and
//!   the two connections are spliced, bytes copied both ways (two tasks of
//!   the client's `Io`) until either side stops. A `101` for another
//!   protocol, or one nobody asked for, answers 502. The upgraded client
//!   connection is out of the HTTP timeouts (`Request.upgraded`). A WebSocket
//!   a client opens over HTTP/2 or HTTP/3 (extended CONNECT, RFC 8441 and
//!   RFC 9220; the server's `websocket` option) reaches an h1 backend as such
//!   an upgrade, with a key and its check made here.
//! - **Forwarding headers:** appends the socket peer to `X-Forwarded-For`
//!   (de-facto; every inbound line joins the chain, which is dropped when the
//!   client lists the field in `Connection`), sets `X-Forwarded-Proto` /
//!   `X-Forwarded-Host` (replacing a client's own claim), and injects
//!   `Via: 1.1 <pseudonym>` (RFC 9110 §7.6.3) on request and response,
//!   appending to any existing `Via`.
//! - **Hooks** (Go `ReverseProxy`): `Config.rewrite` edits the outbound
//!   request (`ProxyRequest`: backend, path, query, headers,
//!   `setXForwarded`), `Config.modify_response` the backend's answer
//!   (`ProxyResponse`: status, headers, body), `Config.error_handler`
//!   answers every failure before the response head is sent.
//! - **Streaming responses flushed as they arrive** (`Config.flush`, Go's
//!   `FlushInterval` default): SSE and responses of undeclared length are
//!   pushed to the client after every backend read.
//! - **Host rewrite:** the forwarded `Host` becomes the backend authority
//!   (default; `rewrite_host = false` preserves the client's Host — nginx
//!   `proxy_set_header Host $http_host`).
//! - **Streaming both ways, no full buffering:** the request body streams
//!   client → backend through `Client.requestStreaming` (Content-Length or
//!   chunked, matching the inbound framing); the response body streams
//!   backend → client through the `ResponseWriter` (which re-frames it —
//!   exact Content-Length when the backend declared one, else chunked).
//! - **Both at once:** the request body has a task of its own (`BodyUpload`),
//!   so either side may wait for the other (bidirectional gRPC), and an answer
//!   may come first. A complete answer ends the upload (as in Go and nginx);
//!   while it runs, the response is flushed after every read. In order, body
//!   first, for a small body that is here already, and where no task can be
//!   had: see "Known gaps".
//! - **Error mapping:** an unreachable/refused/reset backend → `502 Bad
//!   Gateway`, a backend timeout → `504 Gateway Timeout`, no selectable
//!   backend → `503 Service Unavailable`. Once response bytes are already on
//!   the wire a mid-stream backend failure can only close the connection
//!   (nothing else is truthful).
//!
//! ## Layering — why the seam, not a hard `upstream`/`router` import
//!
//! `http` is the foundational module; `router` and `upstream` sit *on top of
//! it* (`router` imports `http`; `upstream` imports `resilience`/`probe`).
//! For this handler to import them back would be a dependency cycle
//! (`router`) or would drag the whole resilience/probe stack into every
//! `http` consumer (`upstream`). So the composition is inverted: the proxy
//! exposes a `Selector` seam and those modules drive it. Wiring an
//! `upstream.Pool` is a three-line adapter (pick → forward → report) the
//! caller writes; a `router` route simply calls this handler. `resilience`
//! composes the same way — wrap the caller's forward-through-the-pool
//! operation in `resilience.run` / `Pool.call` above this handler.
//!
//! ## HTTP/2 (h2/h2c) upstreaming
//!
//! The forward path is **protocol-selectable per backend**
//! (`Backend.protocol`): `.http1` (the default) forwards over the h1
//! `Client` exactly as before — byte-for-byte unchanged — while `.h2c`
//! (cleartext prior-knowledge) and `.h2` (over TLS, via the BYO-TLS dial
//! seam) forward over HTTP/2. h2 forwarding composes an `h2_upstream.Pool`
//! (wired through `Config.h2_upstream`): the pool keeps ONE multiplexed h2
//! connection per backend origin and runs each proxied request as a fresh
//! stream on it, so many proxied requests share one upstream connection
//! (the whole point of h2 upstreaming). This module still owns the
//! translation — hop-by-hop stripping, `X-Forwarded-*` / `Via`, status +
//! header + body relay are shared with the h1 path; the pool owns
//! connection multiplexing, reuse and failure recovery (see `h2_upstream`).
//! Both bodies stream, as on the h1 path (Go's `ReverseProxy` over its h2
//! `Transport`), each bounded by `Config.h2_max_body_bytes`. The
//! trailers of a response are relayed to the client (as a chunked h1 trailer
//! section, or h2 trailers), minus the fields no trailer may carry: what the
//! backend announced (`Trailer`), and, where the response has a trailer
//! section, what it did not (gRPC's `grpc-status`).
//!
//! ## Known gaps (this pass)
//!
//! - **An HTTP/2 request without an `h2_dispatcher`, or any without an `Io`
//!   (`Request.io`), is forwarded body first**, the answer after it: a client
//!   that waits for an answer before it sends more stands still until a
//!   timeout.
//! - **The trailers of a request are dropped**, as by Go and nginx (RFC 9110
//!   §6.5.1 allows it).
//! - **An `Upgrade` to anything but a WebSocket has no form in HTTP/2**: to an
//!   `.h2c`/`.h2` backend it goes on as a plain request.
//! - **Go's timed `FlushInterval`** (flush at most every N ms) has no
//!   counterpart: `Flush` is per read or by buffer.
//! - **A `Rewrite` hook sees the raw query.** Go re-encodes a query with a
//!   `;` or a malformed escape before the hook (`cleanQueryParams`); the
//!   query here goes on as the client sent it, as `url` treats `;` as a byte.
//! - **No response buffer pool** for the *server*-side `ResponseWriter`
//!   (its per-connection buffer is reused across keep-alive requests but
//!   not shared across connections). The *client*-side shared buffer pool
//!   for pooled connections now exists (`Client.Options.buffer_pool`,
//!   backing h2 upstream dials).
//!
//! Backend connection pooling is **not** a gap: `Client` keeps a keyed idle
//! `Pool` (on by default, `Client.Options.pool`) and every backend
//! connection this handler opens through `Client.request`/
//! `Client.requestStreaming` is checked out of and returned to that pool
//! transparently — nothing here has to ask for it. Set
//! `.pool.enabled = false` on the `Client` passed into `Config` to fall
//! back to one-connection-per-forwarded-request (e.g. for a backend that
//! cannot be trusted to frame keep-alive correctly).
//!
//! ## Thread-safety
//!
//! One `ProxyHandler` (and its `*Client`) is shared by all of the server's
//! connection threads — safe: `forward` owns no mutable shared state, and
//! `Client`'s pool is internally synchronized (see `Client`'s module doc).
//! As always with a shared `Client`, the allocator must be thread-safe (the
//! server already requires that for its per-connection slabs).

const std = @import("std");
const builtin = @import("builtin");
const testkit = @import("testkit");
const http = @import("root.zig");
const h1 = @import("h1.zig");
const h2 = @import("h2.zig");
const Server = @import("Server.zig");
const Client = @import("Client.zig");
const h2_upstream = @import("h2_upstream.zig");
const hpack = @import("hpack.zig");
const netaddr = @import("netaddr");

/// Which protocol the proxy forwards to a backend over. `.http1` (the
/// default) is the streaming h1 `Client` path, unchanged. `.h2c` and `.h2`
/// forward over the multiplexing HTTP/2 client through `Config.h2_upstream`
/// (which must be set when any backend selects them).
pub const UpstreamProtocol = enum {
    /// HTTP/1.1 over the h1 `Client` (the original path).
    http1,
    /// Cleartext HTTP/2 via prior knowledge (RFC 9113 §3.3) — `:scheme`
    /// "http". Requires an `h2_upstream.Pool` on the built-in h2c dialer.
    h2c,
    /// HTTP/2 over TLS — `:scheme` "https". Requires an `h2_upstream.Pool`
    /// configured with a custom TLS dialer (BYO-TLS + ALPN "h2").
    h2,
};

/// One backend origin to forward to.
pub const Backend = struct {
    scheme: http.Url.Scheme = .http,
    /// Hostname or IP literal (IPv6 without brackets — added on the wire).
    host: []const u8,
    port: u16,
    /// Forward protocol (see `UpstreamProtocol`). Default `.http1` keeps the
    /// original h1 forward path.
    protocol: UpstreamProtocol = .http1,
};

/// Backend-selection seam. Return null to refuse the request with the
/// configured no-backend status (503) — e.g. an `upstream.Pool` whose
/// `pick()` found nothing healthy. `ctx` is your pool/router state.
pub const Selector = struct {
    ctx: ?*anyopaque = null,
    selectFn: *const fn (ctx: ?*anyopaque, req: *Server.Request) ?Backend,

    pub fn select(s: Selector, req: *Server.Request) ?Backend {
        return s.selectFn(s.ctx, req);
    }
};

pub const Config = struct {
    /// The back-side client. Shared across connection threads; give it a
    /// thread-safe allocator (the server already needs one).
    client: *Client,
    /// Fixed single backend — the simplest deployment. Ignored when
    /// `selector` is set. Exactly one of `backend`/`selector` must be set.
    backend: ?Backend = null,
    /// Dynamic backend selection (an `upstream.Pool`, a `router` match, …).
    selector: ?Selector = null,
    /// Token placed in the injected `Via` header (`Via: 1.1 <pseudonym>`).
    via_pseudonym: []const u8 = "zig-libs",
    /// Value for the injected `X-Forwarded-Proto` — the scheme the *client*
    /// reached this proxy on. Default "http" (this module terminates plain
    /// HTTP; set "https" when a TLS terminator sits in front of it).
    forwarded_proto: []const u8 = "http",
    /// Rewrite the forwarded `Host` to the backend authority (default). When
    /// false the client's original `Host` is forwarded unchanged.
    rewrite_host: bool = true,
    /// HTTP/2 upstream pool — required when any backend's `protocol` is
    /// `.h2c`/`.h2` (a request routed to such a backend with this null
    /// answers 502). Keeps one multiplexed h2 connection per backend and
    /// runs each proxied request as a stream on it (see `h2_upstream`). The
    /// `.http1` path never touches it. Shared across the server's connection
    /// threads, like `client`.
    h2_upstream: ?*h2_upstream.Pool = null,
    /// Upper bound (bytes) on a request/response body proxied over h2 (both
    /// stream). A request body past it answers 502; so does a response
    /// whose `content-length` is past it; a response body that crosses it
    /// while streaming ends the response early (502 while none of it is on
    /// the wire). Ignored by the `.http1` path.
    h2_max_body_bytes: usize = 8 * 1024 * 1024,
    /// A client that ends its side of a WebSocket in order ends the stream to an
    /// HTTP/2 backend in order too. The backend may still send for this long;
    /// then the stream is reset.
    h2_tunnel_grace_ms: u32 = 5_000,
    /// When the relayed response body is pushed to the client (Go's
    /// `FlushInterval`). See `Flush`.
    flush: Flush = .auto,
    /// Go's `Rewrite`: edit the outbound request — backend, path, query,
    /// headers — before it is sent. Setting it switches the forwarding
    /// headers to Go's `Rewrite` rules: the client's `Forwarded` and
    /// `X-Forwarded-For/-Host/-Proto` are removed and nothing is added
    /// unless the hook calls `ProxyRequest.setXForwarded` (a hook that
    /// forgets it no longer passes a client-supplied chain on as if this
    /// proxy had vouched for it). `Via` is still added after the hook.
    rewrite: ?Rewrite = null,
    /// Go's `ModifyResponse`: edit the backend's answer — status, headers,
    /// body — before any of it is sent. An error discards the answer and
    /// goes to `error_handler`. The body of the *request* is not the hook's to
    /// read: it may still be on its way to the backend.
    modify_response: ?ModifyResponse = null,
    /// Go's `ErrorHandler`: answer a failure that happens before the
    /// response head is on the wire (no backend, backend unreachable or
    /// timed out, a hook error, an answer that cannot be relayed). Null
    /// answers the default 502/503/504 with `Via`. After the head is sent a
    /// failure can only close the connection, with or without a hook. What is
    /// left of the request's body is the hook's to read from an HTTP/1.1 client;
    /// over HTTP/2 and HTTP/3 that read fails if the body was on its way to the
    /// backend.
    error_handler: ?ErrorHandler = null,
};

pub const Rewrite = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, pr: *ProxyRequest) anyerror!void,
};

pub const ModifyResponse = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, pr: *ProxyResponse) anyerror!void,
};

pub const ErrorHandler = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, rw: *Server.ResponseWriter, req: *Server.Request, failure: Failure) anyerror!void,
};

/// What went wrong, for an `ErrorHandler`.
pub const Failure = struct {
    /// The cause: a `Client`/`h2_upstream` error, a hook's own error, or
    /// one of `ForwardError`.
    err: anyerror,
    /// What the default handler answers for it (400, 501, 502, 503 or 504).
    status: u16,
};

/// Failures this module names itself.
pub const ForwardError = error{
    /// No backend: the `Selector` returned null.
    NoBackend,
    /// The outbound request could not be built: too many header lines, a
    /// target past the URL buffer, a rewritten path or query that is not
    /// origin-form (must start with `/`, no control octets, SP or `#`).
    BadOutboundRequest,
    /// The client's request body could not be read to its end, or is longer than
    /// `Config.h2_max_body_bytes`.
    RequestBodyFailed,
    /// The backend's answer cannot go onto our response (see `relayFailed`).
    ResponseNotRelayable,
    /// The target has a `.` or `..` path segment written with `%2e`: 400.
    EncodedDotSegment,
    /// An HTTP/2 backend was selected and `Config.h2_upstream` is null.
    NoH2Upstream,
    /// The backend answered `101` to a request that asked for no upgrade,
    /// or switched to another protocol than the one asked for.
    UpgradeMismatch,
    /// A CONNECT reached the proxy: it asks for a tunnel, not a request to
    /// relay (501).
    MethodNotSupported,
    /// A WebSocket for an HTTP/2 backend asked for over HTTP/1.1 without a
    /// valid `Sec-WebSocket-Key`: 400, as the server it goes to would say.
    BadWebSocketKey,
    /// The request's `Connection` lines list more than 32 different names:
    /// 400. (Each field is compared with the names listed, so their number
    /// has a bound; a response with as many is `ResponseNotRelayable`.)
    TooManyConnectionNames,
};

/// The outbound request, as a `Rewrite` hook sees and edits it (Go's
/// `ProxyRequest`: `In`, `Out`, `SetURL`, `SetXForwarded`).
pub const ProxyRequest = struct {
    /// The inbound request (Go `In`). Read only.
    in: *Server.Request,
    /// Where the request goes (Go `SetURL`).
    backend: Backend,
    /// The outbound path and raw query, encoded as sent (Go `Out.URL.Path`
    /// / `RawQuery`). A replacement must outlive the forward (a literal, or
    /// storage in the hook's `ctx`) and stay origin-form, else
    /// `error.BadOutboundRequest`.
    path: []const u8,
    query: []const u8,
    /// The outbound header lines, hop-by-hop already removed (Go
    /// `Out.Header`). A `Host` line here is sent as the `Host` (h1) /
    /// `:authority` (h2); without one the backend authority is used.
    headers: Headers,
    forwarded_proto: []const u8,
    xff_buf: []u8,

    /// Go's `SetXForwarded`: `X-Forwarded-For` becomes the outbound value
    /// (if any) with the client's address appended (removed when serving
    /// socket-free), `X-Forwarded-Host` the inbound `Host`,
    /// `X-Forwarded-Proto` `Config.forwarded_proto`.
    pub fn setXForwarded(pr: *ProxyRequest) error{TooManyHeaders}!void {
        if (pr.in.peerAddress() == null) {
            pr.headers.del("X-Forwarded-For");
        } else {
            var w: std.Io.Writer = .fixed(pr.xff_buf);
            const fits = blk: {
                for (pr.headers.slice()) |h| if (std.ascii.eqlIgnoreCase(h.name, "x-forwarded-for")) {
                    w.print("{s}, ", .{h.value}) catch break :blk false;
                };
                var ip_buf: [netaddr.max_ip_text_len]u8 = undefined;
                w.writeAll(peerText(pr.in, &ip_buf).?) catch break :blk false;
                break :blk true;
            };
            if (fits) {
                try pr.headers.set("X-Forwarded-For", w.buffered());
            } else {
                // Past the buffer: this hop's peer alone, as the default path does.
                var ip_buf: [netaddr.max_ip_text_len]u8 = undefined;
                const ip = peerText(pr.in, &ip_buf).?;
                @memcpy(pr.xff_buf[0..ip.len], ip);
                try pr.headers.set("X-Forwarded-For", pr.xff_buf[0..ip.len]);
            }
        }
        if (pr.in.header("host")) |h| try pr.headers.set("X-Forwarded-Host", h) else pr.headers.del("X-Forwarded-Host");
        try pr.headers.set("X-Forwarded-Proto", pr.forwarded_proto);
    }
};

/// The backend's answer, as a `ModifyResponse` hook sees and edits it (Go's
/// `*http.Response` handed to `ModifyResponse`).
pub const ProxyResponse = struct {
    /// The inbound request.
    in: *Server.Request,
    /// The status that will be sent; starts as the backend's.
    status: u16,
    /// The response being built, its headers already relayed (hop-by-hop
    /// removed, `Via` added): edit them with `setHeader`/`addHeader`/
    /// `delHeader`/`getHeader`. Do not write the body here.
    rw: *Server.ResponseWriter,
    /// The body to relay; starts as the backend's. A replacement must
    /// outlive the forward (the hook's `ctx`), and the hook adjusts or
    /// removes `Content-Length` to match it (Go: `ContentLength`).
    body: *std.Io.Reader,
};

/// An editable list of header lines over caller storage.
pub const Headers = struct {
    store: []http.Header,
    len: usize = 0,

    pub fn slice(h: *const Headers) []const http.Header {
        return h.store[0..h.len];
    }

    /// The first value of `name` (case-insensitive), or null.
    pub fn get(h: *const Headers, name: []const u8) ?[]const u8 {
        for (h.slice()) |x| if (std.ascii.eqlIgnoreCase(x.name, name)) return x.value;
        return null;
    }

    /// Append a line.
    pub fn add(h: *Headers, name: []const u8, value: []const u8) error{TooManyHeaders}!void {
        if (h.len == h.store.len) return error.TooManyHeaders;
        h.store[h.len] = .{ .name = name, .value = value };
        h.len += 1;
    }

    /// Replace every line of `name` with one.
    pub fn set(h: *Headers, name: []const u8, value: []const u8) error{TooManyHeaders}!void {
        h.del(name);
        return h.add(name, value);
    }

    /// Remove every line of `name`.
    pub fn del(h: *Headers, name: []const u8) void {
        var w: usize = 0;
        for (h.store[0..h.len]) |x| {
            if (std.ascii.eqlIgnoreCase(x.name, name)) continue;
            h.store[w] = x;
            w += 1;
        }
        h.len = w;
    }
};

/// When the proxy flushes a relayed response body. While the request's body is
/// still on its way, after every read, whatever is set here. A response that is
/// flushed after every read has its head sent at once, too, unless the first of
/// its body came with the head or it has none; a backend that fails after that
/// breaks the response off, where it was a 502.
pub const Flush = enum {
    /// Go's default: after every read for a `text/event-stream` response and
    /// for one whose length the backend did not declare (chunked or
    /// close-delimited — a stream of unknown length is a stream); otherwise
    /// only as the writer's buffer fills.
    auto,
    /// After every read, whatever the response (Go's negative
    /// `FlushInterval`). Go's positive interval — a timed flush — has no
    /// counterpart.
    immediate,
};

/// The proxy handler. Construct one, then point a `Server` at it:
///
/// ```zig
/// var ph = try proxy.ProxyHandler.init(.{ .client = &client,
///     .backend = .{ .host = "10.0.0.1", .port = 8080 } });
/// var server = http.Server.init(io, gpa, .{
///     .handler = proxy.ProxyHandler.handler,
///     .context = &ph,
/// });
/// ```
pub const ProxyHandler = struct {
    config: Config,

    /// `error.InvalidConfig` unless exactly one of `backend` and `selector`
    /// is set.
    pub fn init(config: Config) error{InvalidConfig}!ProxyHandler {
        if ((config.backend != null) == (config.selector != null)) return error.InvalidConfig;
        return .{ .config = config };
    }

    /// `Server.Handler` entry point — recovers the `*ProxyHandler` from
    /// `Request.context` (set `Server.Options.context` to `&handler`).
    pub fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        // `error.MissingContext`: `Server.Options.context` was not set to `&handler`.
        const ctx = req.context orelse return error.MissingContext;
        const self: *ProxyHandler = @ptrCast(@alignCast(ctx));
        return self.forward(req, rw);
    }

    /// Forward `req` to the selected backend and stream the response into
    /// `rw`. Callable directly (e.g. from a `router` route handler that
    /// already resolved `req.context` itself).
    pub fn forward(self: *ProxyHandler, req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        // CONNECT asks for a tunnel to the authority it names, which is a
        // forward proxy's job; a reverse proxy has no request to relay.
        if (req.method == .connect) return self.fail(rw, req, error.MethodNotSupported, 501);
        // An extended CONNECT of another protocol than WebSocket
        // (`Server.Request.connect_protocol`) is nothing this proxy can carry to
        // a backend: forwarded as the GET it looks like, its answer would be
        // taken for an acceptance.
        if (req.connect_protocol) |name| if (!std.ascii.eqlIgnoreCase(name, "websocket"))
            return self.fail(rw, req, error.MethodNotSupported, 501);
        // Routing reads `%2e` as ordinary text; a backend that decodes it
        // would resolve the segment outside the routed prefix.
        if (hasEncodedDotSegment(req.target)) return self.fail(rw, req, error.EncodedDotSegment, 400);
        const picked = self.pickBackend(req) orelse return self.fail(rw, req, error.NoBackend, 503);

        // ── build the outbound request, then let the hook edit it ───────
        var hdr_store: [max_fwd_headers]http.Header = undefined;
        var xff_buf: [max_xff_len]u8 = undefined;
        var via_buf: [max_via_len]u8 = undefined;
        var pr: ProxyRequest = .{
            .in = req,
            .backend = picked,
            .path = req.path,
            .query = req.query,
            .headers = .{ .store = &hdr_store },
            .forwarded_proto = self.config.forwarded_proto,
            .xff_buf = &xff_buf,
        };
        self.buildRequestHeaders(&pr) catch |err| return switch (err) {
            error.TooManyHeaders => self.fail(rw, req, error.BadOutboundRequest, 502),
            error.TooManyConnectionNames => self.fail(rw, req, error.TooManyConnectionNames, 400),
        };
        // An upgrade (WebSocket, …) asked for: the two hop-by-hop fields
        // that carry it go on again (RFC 9110 §7.8; Go does the same).
        // One that came as an extended CONNECT is an Upgrade over HTTP/1.1
        // (RFC 8441 §5), with the key that request had no use for.
        const upgrade = upgradeRequested(req, rw);
        var key_buf: [24]u8 = undefined;
        if (upgrade) |protocol| {
            pr.headers.add("Connection", "Upgrade") catch return self.fail(rw, req, error.BadOutboundRequest, 502);
            pr.headers.add("Upgrade", protocol) catch return self.fail(rw, req, error.BadOutboundRequest, 502);
            if (req.connect_protocol != null) {
                var random: [16]u8 = undefined;
                self.config.client.io.randomSecure(&random) catch |e| return self.fail(rw, req, e, 502);
                pr.headers.set("Sec-WebSocket-Key", std.base64.standard.Encoder.encode(&key_buf, &random)) catch
                    return self.fail(rw, req, error.BadOutboundRequest, 502);
            }
        }
        if (self.config.rewrite) |hook| {
            hook.func(hook.ctx, &pr) catch |e| return self.fail(rw, req, e, 502);
            // `*` is no path, but what an OPTIONS came with may stay.
            const whole_server = wholeServer(&pr);
            if (!whole_server and !originForm(pr.path, pr.query)) return self.fail(rw, req, error.BadOutboundRequest, 502);
        }
        // A request that may be a replay says so to the backend, which can
        // then refuse it with 425 (RFC 8470 section 5.1: an intermediary that
        // forwards early data MUST add the field). After the hook, so that it
        // cannot be lost there.
        if (req.early_data and !hasField(pr.headers.slice(), "early-data"))
            pr.headers.add("Early-Data", "1") catch return self.fail(rw, req, error.BadOutboundRequest, 502);
        // Via (request side): append to the client's own, if any. A chain
        // too long for `via_buf` omits it rather than failing the forward —
        // the *response* side is where a header the peer never sees changes
        // what the client believes, and that one answers 502 (`relayFailed`).
        if (buildVia(&via_buf, req.header("via"), self.config.via_pseudonym)) |v| {
            pr.headers.set("Via", v) catch return self.fail(rw, req, error.BadOutboundRequest, 502);
        } else |_| {}

        // Protocol split: h2/h2c forward over the multiplexing HTTP/2 client
        // (a shared upstream connection per backend); h1 takes the streaming
        // path below.
        if (pr.backend.protocol != .http1) return self.forwardH2(&pr, rw, upgrade);

        // `OPTIONS *`, and `OPTIONS http://host`, which means the same (RFC 9112
        // §3.2.4), ask the server and no resource of it.
        const whole_server = wholeServer(&pr) or (self.config.rewrite == null and req.method == .options and namesNoPath(req.target));
        var url_buf: [max_url_len]u8 = undefined;
        const url = buildUrl(&url_buf, pr.backend, if (whole_server) "/" else pr.path, pr.query) catch
            return self.fail(rw, req, error.BadOutboundRequest, 502);
        const interim: Client.Interim = .{ .ctx = rw, .received = relayInterimHead };

        const c = self.config.client;
        // An extension method travels as its token (Go relays any method).
        const method_token = if (req.method == .other) req.methodName() else "";
        const body = bodyOf(req) catch return self.fail(rw, req, error.RequestBodyFailed, 502);

        var up: Client.Upload = undefined;
        var upload: BodyUpload = undefined;
        if (body != .none) {
            // Stream the request body through with the same framing shape.
            up = c.requestStreaming(req.method, url, .{
                .headers = pr.headers.slice(),
                .method_token = method_token,
                .interim = interim,
                .whole_server = whole_server,
            }, switch (body) {
                .known => |n| n,
                else => null,
            }) catch |err| return self.onBackendError(rw, req, err);
            upload.start(req, rw, c.io, body, .{ .h1 = &up }, std.math.maxInt(u64));
        }
        // Before `res.deinit`: the task still writes to the connection.
        var res: Client.Response = if (body != .none) blk: {
            const sent = upload.result.load(.acquire);
            // `finish` ends the `Upload` on an error itself.
            const got = (if (sent == .sent) up.finish() else if (upload.lost()) error.WriteFailed else up.answer()) catch |err| {
                const why = upload.stop();
                if (sent != .sent) up.abort();
                return switch (why) {
                    .failed => self.fail(rw, req, error.RequestBodyFailed, 502),
                    .timed_out => self.onBackendError(rw, req, error.Timeout),
                    else => self.onBackendError(rw, req, err),
                };
            };
            upload.answered.set(upload.io);
            break :blk got;
        } else c.request(req.method, url, .{
            .headers = pr.headers.slice(),
            .method_token = method_token,
            .follow_redirects = false, // a proxy relays 3xx, never chases them
            .interim = interim,
            .whole_server = whole_server,
            .no_early_data = true, // the client did not ask for the risk (RFC 8470 §5.2)
        }) catch |err| return self.onBackendError(rw, req, err);
        defer res.deinit();
        // Before that `deinit`: the task still has the connection.
        defer if (body != .none) {
            _ = upload.stop();
        };

        // ── relay status + response headers ─────────────────────────────
        // The backend's three digits are not necessarily a status (000–099,
        // 600–999): relaying one would hand the client a response it cannot
        // classify. 1xx other than 101 never gets here (the client consumes it).
        const beside: ?*BodyUpload = if (body == .none) null else &upload;
        if (res.status != 101 and !finalStatus(res.status)) return self.relayFailed(rw, req, beside);
        rw.setStatus(res.status);
        relayHead(rw, res.head) catch return self.relayFailed(rw, req, beside);
        if (res.status == 101) return self.relayUpgrade(rw, req, &res, upgrade, &key_buf, &via_buf);
        var names = res.head.iterate();
        while (names.next()) |f| if (std.ascii.eqlIgnoreCase(f.name, "trailer")) declareTrailers(rw, f.value);
        const at_hand: AtHand = if (bodyIsNone(&res)) .nothing else if (bodyAtHand(&res)) .octets else .no;
        try self.finishResponse(rw, req, res.status, res.header("via"), res.reader(), at_hand, &via_buf, beside);
        // The end of the connection is the end of such a body; here it may be
        // one that `BodyUpload` made, when the client failed or time ran out.
        if (body != .none and res.conn.body == .until_close) switch (upload.result.load(.acquire)) {
            .failed, .timed_out => return error.ProxyBackendStreamAborted,
            else => {},
        };
        // Lines that the client had no room for: `Client.Options.max_head_bytes`.
        if (res.trailersTruncated() and rw.trailersSupported()) return self.relayFailed(rw, req, beside);
        var arena: std.heap.ArenaAllocator = .init(c.gpa);
        defer arena.deinit();
        const trailers = if (!rw.trailersSupported()) &.{} else res.trailersAlloc(arena.allocator()) catch
            return self.relayFailed(rw, req, beside);
        try self.endResponse(rw, req, trailers, beside);
    }

    /// The backend switched protocols: answer the client's upgrade with the
    /// backend's 101 (its end-to-end fields, `Via`, the `ModifyResponse`
    /// hook), then copy bytes both ways until either side stops — Go's
    /// `handleUpgradeResponse`.
    fn relayUpgrade(
        self: *ProxyHandler,
        rw: *Server.ResponseWriter,
        req: *Server.Request,
        res: *Client.Response,
        asked: ?[]const u8,
        /// The key made here for an extended CONNECT.
        key: *const [24]u8,
        via_buf: []u8,
    ) anyerror!void {
        const want = asked orelse return self.fail(rw, req, error.UpgradeMismatch, 502);
        const got = (if (connectionLists(res.head.iterate(), "upgrade")) res.header("upgrade") else null) orelse
            return self.fail(rw, req, error.UpgradeMismatch, 502);
        if (!std.ascii.eqlIgnoreCase(got, want)) return self.fail(rw, req, error.UpgradeMismatch, 502);
        if (req.connect_protocol != null) {
            // The client gave no key to check this with; whoever asked checks it.
            const accept = res.header("sec-websocket-accept") orelse "";
            if (!std.mem.eql(u8, accept, &acceptKey(key))) return self.fail(rw, req, error.UpgradeMismatch, 502);
            try rw.delHeader("Sec-WebSocket-Accept");
        }

        const via = buildVia(via_buf, res.header("via"), self.config.via_pseudonym) catch
            return self.relayFailed(rw, req, null);
        rw.setHeader("Via", via) catch return self.relayFailed(rw, req, null);
        if (self.config.modify_response) |hook| {
            // A 101 has no body; the hook edits the head only.
            var none: std.Io.Reader = .fixed("");
            var presp: ProxyResponse = .{ .in = req, .status = 101, .rw = rw, .body = &none };
            hook.func(hook.ctx, &presp) catch |e| return self.fail(rw, req, e, 502);
        }
        rw.upgrade(got) catch |e| return self.fail(rw, req, e, 502);
        // `upgradeRequested` checked both ends can be handed over.
        const front = req.upgraded(rw).?;
        const back = res.upgraded().?;
        splice(self.config.client.io, front, back);
    }

    /// What of the response's body is here with its head.
    const AtHand = enum {
        /// The next read waits for the backend.
        no,
        octets,
        /// There is none, and no trailers.
        nothing,
    };

    /// The shared tail of both forward paths, once the backend's headers are
    /// on `rw`: response-side `Via`, the `ModifyResponse` hook, the body.
    fn finishResponse(
        self: *ProxyHandler,
        rw: *Server.ResponseWriter,
        req: *Server.Request,
        status: u16,
        backend_via: ?[]const u8,
        body: *std.Io.Reader,
        at_hand: AtHand,
        via_buf: []u8,
        upload: ?*BodyUpload,
    ) anyerror!void {
        // Response-side Via (append to the backend's own, if any).
        const via = buildVia(via_buf, backend_via, self.config.via_pseudonym) catch
            return self.relayFailed(rw, req, upload);
        rw.setHeader("Via", via) catch return self.relayFailed(rw, req, upload);

        var presp: ProxyResponse = .{ .in = req, .status = status, .rw = rw, .body = body };
        if (self.config.modify_response) |hook| {
            hook.func(hook.ctx, &presp) catch |e| return self.failBeside(rw, req, e, upload);
            rw.setStatus(presp.status);
        }

        // ── stream the response body back (no full buffering) ───────────
        // While the request is still on its way, both sides may wait for what the
        // other one says next: nothing is held back then, the head neither.
        const both_ways = if (upload) |u| u.running() else false;
        const flush_each = both_ways or switch (self.config.flush) {
            .immediate => true,
            .auto => rw.declared_len == null or isEventStream(rw.getHeader("content-type")),
        };
        // Nor does the head of a stream wait for its first octet (Go flushes it,
        // too). One write is enough for an answer that is here with its head. One
        // that is nothing else has nobody waiting for what comes behind it, and has
        // to end with the head: a gRPC status is one in trailers or in such a head.
        const head_is_all = at_hand == .nothing and presp.body == body;
        if (!head_is_all and (both_ways or (flush_each and at_hand == .no and presp.body.bufferedLen() == 0)))
            rw.commitHead() catch return error.ProxyBackendStreamAborted;
        relayBody(presp.body, rw, flush_each) catch {
            // Head may already be on the wire (large body outgrew the
            // buffer) — then the only honest move is to close the
            // connection; the serving loop does that when we return an
            // error. If nothing was sent yet, a 502 still fits.
            if (rw.headSent()) return error.ProxyBackendStreamAborted;
            return self.relayFailed(rw, req, upload);
        };
        // No early `end()`. It used to be forced here so `writeHead` read the
        // relayed header slices before the deferred `res.deinit()` freed the
        // backend head buffer they pointed into; `setHeader` copies those
        // bytes now, and the body is likewise in the writer's own buffer or
        // already framed onto the wire. The serving loop ends the response.
    }

    /// End the response with the trailers of the backend, whether it announced
    /// them or not, each as often as it comes (Go copies `res.Trailer`, the ones
    /// nobody announced with `http.TrailerPrefix`). Left out are fields that no
    /// trailer section may have, and all of them where the response has none:
    /// with a `Content-Length`, without a body, to an HTTP/1.0 client. Any other
    /// that cannot go on breaks the response off, as the client could not tell.
    fn endResponse(self: *ProxyHandler, rw: *Server.ResponseWriter, req: *Server.Request, fields: []const http.Header, upload: ?*BodyUpload) anyerror!void {
        if (fields.len != 0 and rw.trailersSupported())
            rw.endWithTrailers(fields) catch return self.relayFailed(rw, req, upload);
        // Only now is the upload stopped, and that may wait for the backend: an
        // HTTP/1.1 client need not. Over HTTP/2 and HTTP/3 the end of the response
        // leaves when the handler has returned.
        if (upload == null or !upload.?.running() or rw.field_sink != null) return;
        try rw.end();
        try rw.out.flush();
    }

    /// Forward to an HTTP/2 (h2/h2c) backend through the shared
    /// `h2_upstream.Pool`: translate the request into a stream on the
    /// backend's one multiplexed connection, collect the response, relay it
    /// back. Header translation and the hooks are shared with the h1 path;
    /// both bodies stream, each bounded by `Config.h2_max_body_bytes`.
    fn forwardH2(self: *ProxyHandler, pr: *ProxyRequest, rw: *Server.ResponseWriter, upgrade: ?[]const u8) anyerror!void {
        const req = pr.in;
        const pool = self.config.h2_upstream orelse return self.fail(rw, req, error.NoH2Upstream, 502);
        const backend = pr.backend;

        // `:authority` — a `Host` line in the outbound set (the client's,
        // kept by `rewrite_host = false`, or a hook's), else the backend
        // authority. Not sent as a field as well.
        var auth_buf: [max_authority_len]u8 = undefined;
        const authority = pr.headers.get("host") orelse
            (buildAuthority(&auth_buf, backend) catch return self.fail(rw, req, error.BadOutboundRequest, 502));
        pr.headers.del("host");
        // HTTP/2 has no Upgrade (RFC 9113 §8.6): one for a WebSocket goes on as
        // an extended CONNECT (RFC 8441), any other as a plain request.
        pr.headers.del("connection");
        pr.headers.del("upgrade");
        const websocket = if (upgrade) |protocol| std.ascii.eqlIgnoreCase(protocol, "websocket") and req.method == .get else false;
        var accept: ?[28]u8 = null;
        if (websocket) {
            if (req.connect_protocol == null)
                accept = acceptKey(validKey(req.header("sec-websocket-key")) orelse return self.fail(rw, req, error.BadWebSocketKey, 400));
            // The two of the handshake have no use there (RFC 8441 §5).
            pr.headers.del("sec-websocket-key");
        }

        // `:path` (RFC 9113 §8.3.1): the raw inbound target unless a hook
        // rewrote it, or it is not what the path was routed as: an
        // absolute-form one (its scheme and authority do not belong here), or
        // one whose dot segments were resolved, as on the h1 path.
        var target_buf: [max_url_len]u8 = undefined;
        const routed = std.mem.eql(u8, req.target[0 .. std.mem.findScalar(u8, req.target, '?') orelse req.target.len], req.path);
        const target = if (self.config.rewrite != null)
            buildTarget(&target_buf, pr.path, pr.query) catch return self.fail(rw, req, error.BadOutboundRequest, 502)
        else if (routed)
            (if (req.target.len == 0) "/" else req.target)
        else if (req.method == .options and namesNoPath(req.target))
            "*"
        else
            buildTarget(&target_buf, pr.path, pr.query) catch return self.fail(rw, req, error.BadOutboundRequest, 502);

        const cap = self.config.h2_max_body_bytes;
        const body = bodyOf(req) catch return self.fail(rw, req, error.RequestBodyFailed, 502);
        // Go's transport tells the length it knows, 0 for the methods that are
        // expected to have a body (`shouldSendReqContentLength`). Nobody else
        // sets it: it is no field of the client's to pass on (`buildRequestHeaders`).
        pr.headers.del("content-length");
        var length_buf: [20]u8 = undefined;
        const length: ?u64 = switch (body) {
            .known => |n| n,
            .unknown => null,
            .none => if (req.method == .post or req.method == .put or req.method == .patch) 0 else null,
        };
        if (length) |n| {
            if (n > cap) return self.fail(rw, req, error.RequestBodyFailed, 502);
            pr.headers.add("content-length", std.fmt.bufPrint(&length_buf, "{d}", .{n}) catch unreachable) catch
                return self.fail(rw, req, error.BadOutboundRequest, 502);
        }
        // gRPC wants to hear that nobody on the way drops trailers (Go passes it
        // on too, though `TE` is hop by hop).
        if (acceptsTrailers(req)) pr.headers.add("te", "trailers") catch return self.fail(rw, req, error.BadOutboundRequest, 502);

        const be: h2_upstream.Backend = .{
            .host = backend.host,
            .port = backend.port,
            .secure = backend.protocol == .h2,
        };
        const parts: h2_upstream.RequestParts = .{
            .method = if (websocket) .connect else req.method,
            .protocol = if (websocket) "websocket" else "",
            .interim = true,
            .method_token = if (req.method == .other) req.methodName() else "",
            .path = target,
            .authority = authority,
            .scheme = if (backend.protocol == .h2) "https" else "http",
            .headers = pr.headers.slice(),
        };
        // The request body streams through, piece by piece under §5.2 flow
        // control, as on the h1 path (Go's `ReverseProxy` over its h2
        // `Transport`); none: END_STREAM on HEADERS.
        const call = (if (body != .none or websocket) pool.beginStream(be, parts) else pool.begin(be, parts)) catch |err|
            return self.onH2Error(rw, req, err);
        defer pool.finish(call);
        var upload: BodyUpload = undefined;
        if (body != .none) upload.start(req, rw, self.config.client.io, body, .{ .h2 = .{ .pool = pool, .call = &call } }, cap);
        // Before `finish`: the task still has the stream.
        defer if (body != .none) {
            _ = upload.stop();
        };
        // Nothing of the response is on the wire yet.
        if (body != .none and upload.lost()) return self.fail(rw, req, error.RequestBodyFailed, 502);

        const up: ?*BodyUpload = if (body == .none) null else &upload;
        while (pool.nextInterim(&call) catch |err| return self.onH2UploadError(rw, req, err, up)) |list| {
            defer pool.freeInterim(&call, list);
            const status = std.fmt.parseInt(u16, list.fields[0].value, 10) catch continue;
            relayInterim(rw, status, FieldIter{ .fields = list.fields });
        }
        const beside = if (up) |u| u.task != null else false;
        var head = (if (beside) pool.awaitHeadOwned(&call, pool.gpa) else pool.awaitHead(&call)) catch |err|
            return self.onH2UploadError(rw, req, err, up);
        defer if (beside) head.headers.deinit(pool.gpa);
        const accepted = websocket and head.status >= 200 and head.status < 300;
        // Refused: an ordinary answer, and nothing more to say to it.
        if (websocket and !accepted) pool.sendBody(&call, "", true) catch {};
        // ── relay status + response headers ─────────────────────────────
        // h2 has no 101 (RFC 9113 §8.6) and a final head is never 1xx.
        if (!finalStatus(head.status)) return self.relayFailed(rw, req, up);
        // A body the cap cannot take, announced: refused before the head. The answer
        // to HEAD and a 304 announce one that does not come (RFC 9110 §8.6).
        const bodiless = accepted or req.method == .head or head.status == 304;
        if (if (bodiless) null else head.header("content-length")) |cl| {
            const len = std.fmt.parseUnsigned(u64, cl, 10) catch std.math.maxInt(u64);
            if (len > cap) return self.failBeside(rw, req, error.BodyTooLarge, up);
        }
        rw.setStatus(head.status);
        const fields = head.headers.fields;
        const listed = Listed.of(FieldIter{ .fields = fields }) catch return self.relayFailed(rw, req, up);
        for (fields, 0..) |f, at| {
            if (f.name.len != 0 and f.name[0] == ':') continue; // pseudo-headers (:status)
            if (isHopByHop(f.name, null) or listed.has(f.name)) continue;
            if (std.ascii.eqlIgnoreCase(f.name, "connection") or
                std.ascii.eqlIgnoreCase(f.name, "via") or
                std.ascii.eqlIgnoreCase(f.name, "alt-svc")) continue;
            relayField(rw, FieldIter{ .fields = fields }, at, f.name, f.value) catch return self.relayFailed(rw, req, up);
        }
        var via_buf: [max_via_len]u8 = undefined;
        if (accepted) return self.relayTunnel(rw, req, pool, &call, head.header("via"), if (accept) |*a| a else null, &via_buf);
        // Response trailers (RFC 9113 §8.1), as Go's `ReverseProxy`: the
        // names the backend announced in `Trailer` are declared before the
        // body, so the response goes out chunked with the section after it.
        // The fields follow when the body has ended, announced or not
        // (`endResponse`).
        for (fields) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, "trailer")) declareTrailers(rw, f.value);
        }
        // The body streams too: read off the stream as the client takes it.
        var answer: H2Body = .{ .pool = pool, .call = &call, .cap = cap };
        answer.reader = .{ .vtable = &.{ .stream = H2Body.stream }, .buffer = &answer.buf, .seek = 0, .end = 0 };
        defer if (answer.trailers) |*list| list.deinit(pool.gpa);
        const at_hand: AtHand = if (pool.headIsAll(&call)) .nothing else if (pool.bodyAtHand(&call)) .octets else .no;
        try self.finishResponse(rw, req, head.status, head.header("via"), &answer.reader, at_hand, &via_buf, up);
        const fields_after: []const hpack.Field = if (answer.trailers) |list| list.fields else &.{};
        const trailers = try pool.gpa.alloc(http.Header, fields_after.len);
        defer pool.gpa.free(trailers);
        for (trailers, fields_after) |*to, f| to.* = .{ .name = f.name, .value = f.value };
        try self.endResponse(rw, req, trailers, up);
    }

    /// The backend took the extended CONNECT: accept the client's WebSocket, 101
    /// with the answer to its key over HTTP/1.1, 200 over HTTP/2 and HTTP/3; then
    /// octets both ways until either side ends. The stream shares the backend's
    /// connection with the other requests however long it is open.
    fn relayTunnel(
        self: *ProxyHandler,
        rw: *Server.ResponseWriter,
        req: *Server.Request,
        pool: *h2_upstream.Pool,
        call: *const h2_upstream.Call,
        backend_via: ?[]const u8,
        /// `Sec-WebSocket-Accept`, for a client that gave a key.
        accept: ?*const [28]u8,
        via_buf: []u8,
    ) anyerror!void {
        try rw.delHeader("Content-Length"); // of no meaning here (RFC 9110 §9.3.6)
        try rw.delHeader("Sec-WebSocket-Accept");
        if (accept) |a| rw.setHeader("Sec-WebSocket-Accept", a) catch return self.relayFailed(rw, req, null);
        const via = buildVia(via_buf, backend_via, self.config.via_pseudonym) catch return self.relayFailed(rw, req, null);
        rw.setHeader("Via", via) catch return self.relayFailed(rw, req, null);
        if (self.config.modify_response) |hook| {
            var none: std.Io.Reader = .fixed("");
            var presp: ProxyResponse = .{ .in = req, .status = 101, .rw = rw, .body = &none };
            hook.func(hook.ctx, &presp) catch |e| return self.fail(rw, req, e, 502);
        }
        rw.upgrade("websocket") catch |e| return self.fail(rw, req, e, 502);
        var back: H2Tunnel = .{ .pool = pool, .call = call, .grace_ms = self.config.h2_tunnel_grace_ms };
        back.in = .{ .vtable = &.{ .stream = H2Tunnel.stream }, .buffer = &back.in_buf, .seek = 0, .end = 0 };
        back.out = .{ .vtable = &.{ .drain = H2Tunnel.drain }, .buffer = &back.out_buf };
        splice(self.config.client.io, req.upgraded(rw).?, &back);
    }

    /// The two directions of an accepted extended CONNECT, as `splice` wants them.
    const H2Tunnel = struct {
        pool: *h2_upstream.Pool,
        call: *const h2_upstream.Call,
        grace_ms: u32,
        in_buf: [8 * 1024]u8 = undefined,
        out_buf: [8 * 1024]u8 = undefined,
        in: std.Io.Reader = undefined,
        out: std.Io.Writer = undefined,

        fn reader(t: *H2Tunnel) *std.Io.Reader {
            return &t.in;
        }

        fn writer(t: *H2Tunnel) *std.Io.Writer {
            return &t.out;
        }

        fn flush(t: *H2Tunnel) std.Io.Writer.Error!void {
            return t.out.flush();
        }

        /// The client ended its side in order: so do we. The backend has a while
        /// to say its last words. False: it is gone.
        fn end(t: *H2Tunnel) bool {
            t.pool.sendBody(t.call, "", true) catch return false;
            t.pool.setDeadline(t.call, .fromNow(t.pool.options.client.io, .{ .raw = .fromMilliseconds(t.grace_ms), .clock = .awake }));
            return true;
        }

        fn shutdown(t: *H2Tunnel) void {
            t.pool.cancelTunnel(t.call);
        }

        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const t: *H2Tunnel = @alignCast(@fieldParentPtr("in", r));
            const dest = limit.slice(try w.writableSliceGreedy(1));
            if (dest.len == 0) return 0;
            const n = t.pool.readBody(t.call, dest) catch return error.ReadFailed;
            if (n == 0) return error.EndOfStream;
            w.advance(n);
            return n;
        }

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const t: *H2Tunnel = @alignCast(@fieldParentPtr("out", w));
            t.pool.sendBody(t.call, w.buffered(), false) catch return error.WriteFailed;
            w.end = 0;
            for (data, 1..) |bytes, i| for (0..if (i == data.len) splat else 1) |_| {
                if (bytes.len != 0) t.pool.sendBody(t.call, bytes, false) catch return error.WriteFailed;
            };
            return std.Io.Writer.countSplat(data, splat);
        }
    };

    /// The response body of an h2 `Call`, read as it arrives; past `cap`
    /// octets the read fails (the relay ends the response, or answers 502
    /// while nothing is on the wire). At its end `trailers` is there.
    const H2Body = struct {
        pool: *h2_upstream.Pool,
        call: *const h2_upstream.Call,
        cap: usize,
        got: usize = 0,
        /// A copy (`pool.gpa`): the upload beside may lose the stream.
        trailers: ?hpack.HeaderList = null,
        buf: [8 * 1024]u8 = undefined,
        reader: std.Io.Reader = undefined,

        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const b: *H2Body = @alignCast(@fieldParentPtr("reader", r));
            const dest = limit.slice(try w.writableSliceGreedy(1));
            if (dest.len == 0) return 0;
            const n = b.pool.readBody(b.call, dest) catch return error.ReadFailed;
            if (n == 0) {
                if (b.trailers == null) b.trailers = b.pool.trailersOwned(b.call, b.pool.gpa) catch return error.ReadFailed;
                return error.EndOfStream;
            }
            b.got += n;
            if (b.got > b.cap) return error.ReadFailed;
            w.advance(n);
            return n;
        }
    };

    /// `onH2Error` for a wait beside an upload, whose failure ends the wait too.
    fn onH2UploadError(self: *ProxyHandler, rw: *Server.ResponseWriter, req: *Server.Request, err: anyerror, upload: ?*BodyUpload) anyerror!void {
        if (upload) |u| if (u.stop() == .failed) return self.fail(rw, req, error.RequestBodyFailed, 502);
        return self.onH2Error(rw, req, err);
    }

    /// Map an `h2_upstream` forward error to a gateway status (or surface a
    /// genuine OOM as the server's 500).
    fn onH2Error(self: *ProxyHandler, rw: *Server.ResponseWriter, req: *Server.Request, err: anyerror) anyerror!void {
        if (err == error.OutOfMemory) return err;
        const status: u16 = switch (err) {
            error.Timeout => 504, // Gateway Timeout
            else => 502, // Bad Gateway (dial/protocol/reset/goaway/…)
        };
        return self.fail(rw, req, err, status);
    }

    /// A final response status a client can classify (RFC 9110 §15).
    fn finalStatus(status: u16) bool {
        return status >= 200 and status <= 599;
    }

    fn pickBackend(self: *ProxyHandler, req: *Server.Request) ?Backend {
        if (self.config.selector) |sel| return sel.select(req);
        return self.config.backend;
    }

    /// Every failure before the response head is on the wire ends here: the
    /// half-built response is discarded and `error_handler` (or the default
    /// gateway page) answers.
    fn fail(self: *ProxyHandler, rw: *Server.ResponseWriter, req: *Server.Request, err: anyerror, status: u16) anyerror!void {
        if (rw.headSent()) return error.ProxyBackendStreamAborted;
        // `headSent` was checked on the line above, so the error path is
        // unreachable here — `try` rather than an assert so it stays that
        // way in ReleaseFast.
        try rw.reset();
        if (self.config.error_handler) |hook| return hook.func(hook.ctx, rw, req, .{ .err = err, .status = status });
        if (err == error.ResponseNotRelayable)
            return gatewayErrorReason(rw, status, self.config.via_pseudonym, "Bad Gateway: backend response headers could not be relayed\n");
        return gatewayError(rw, status, self.config.via_pseudonym);
    }

    /// A backend response header would not go onto our response — the
    /// writer's copied-header byte budget or its field table ran out, the
    /// `Via` chain outgrew `max_via_len`, or the backend sent a field we
    /// refuse (an unparseable `Content-Length`, a CR/LF in a value).
    ///
    /// This was `catch {}` until 2026-08-13, and a silent drop is the worst
    /// of the available answers: the client gets a 200 that *looks* complete
    /// while missing the `Location` of a redirect, the `WWW-Authenticate` of
    /// a 401, the `Set-Cookie` of a login, or the `Content-Encoding` of a
    /// compressed body — which it will then decode as plaintext. Neither end
    /// can tell, so nobody ever finds out.
    ///
    /// The alternatives, and why not:
    ///   * **Propagate the error.** The serving loop turns it into a bare 500
    ///     and closes the connection, which names neither the hop nor the
    ///     cause — and on the h1 path costs a connection per occurrence.
    ///   * **Truncate with a marker header.** There is no marker a client is
    ///     obliged to read, so the mutilated response still gets consumed as
    ///     if whole; and the marker wants budget in the one moment there is
    ///     none.
    ///   * **Reject up front**, as `security-headers` does for its static
    ///     configuration. A proxy cannot: it learns the backend's header set
    ///     only once the backend has answered, and re-deriving "will this
    ///     fit" here would duplicate the writer's own accounting — the copy
    ///     store's budget, replace-by-name, the managed headers —
    ///     which is a second constant to get wrong.
    ///
    /// So the proxy reports what happened: it could not faithfully relay the
    /// backend's answer, which is a gateway failure. Nothing is on the wire
    /// yet (the head is written when the body starts, and no body byte has
    /// been relayed), so `fail` discards the half-relayed set and the 502
    /// goes out clean, carrying `Via` so the failing hop is identifiable.
    fn relayFailed(self: *ProxyHandler, rw: *Server.ResponseWriter, req: *Server.Request, upload: ?*BodyUpload) anyerror!void {
        return self.failBeside(rw, req, error.ResponseNotRelayable, upload);
    }

    /// `fail` with a 502 when the body of the request may still be on its way: the
    /// hook gets the request with nobody else at it.
    fn failBeside(self: *ProxyHandler, rw: *Server.ResponseWriter, req: *Server.Request, err: anyerror, upload: ?*BodyUpload) anyerror!void {
        if (upload) |u| _ = u.stop();
        return self.fail(rw, req, err, 502);
    }

    /// Map a `Client` error to a gateway status, or surface a genuine
    /// out-of-memory as a plain error (→ the server's 500).
    fn onBackendError(self: *ProxyHandler, rw: *Server.ResponseWriter, req: *Server.Request, err: Client.Error) anyerror!void {
        if (err == error.OutOfMemory) return err;
        return self.fail(rw, req, err, statusForBackendError(err));
    }

    /// Assemble the forwarded header set: pass-through end-to-end headers,
    /// drop hop-by-hop + client-managed framing, add the forwarding headers
    /// (Go's `Director` shape; with a `Rewrite` hook, Go's `Rewrite` shape —
    /// see `Config.rewrite`). `Via` is added by the caller, after the hook.
    fn buildRequestHeaders(self: *ProxyHandler, pr: *ProxyRequest) error{ TooManyHeaders, TooManyConnectionNames }!void {
        const req = pr.in;
        const h = &pr.headers;
        const rewriting = self.config.rewrite != null;
        const listed: Listed = try .of(req.head.iterate());
        var it = req.head.iterate();
        while (it.next()) |entry| {
            const name = entry.name;
            // Host is set below (rewrite) or preserved explicitly; framing
            // headers are the client's job.
            if (std.ascii.eqlIgnoreCase(name, "host")) continue;
            if (std.ascii.eqlIgnoreCase(name, "content-length")) continue;
            if (std.ascii.eqlIgnoreCase(name, "via")) continue; // re-injected after the hook
            // Folded into the one chain built below, every line of it.
            if (std.ascii.eqlIgnoreCase(name, "x-forwarded-for")) continue;
            // Set below (or by the hook): a client's own claim must not ride
            // in front of ours — a backend reading the first line would take
            // `X-Forwarded-Proto: https` from a plain-HTTP client.
            if (std.ascii.eqlIgnoreCase(name, "x-forwarded-host") or
                std.ascii.eqlIgnoreCase(name, "x-forwarded-proto")) continue;
            // `Early-Data` is end to end whatever `Connection` says of it
            // (RFC 8470 section 5.1 forbids listing it there).
            if (isHopByHop(name, null) or (listed.has(name) and
                !std.ascii.eqlIgnoreCase(name, "early-data"))) continue;
            // Go's `Rewrite`: the client's `Forwarded` does not pass either.
            if (rewriting and std.ascii.eqlIgnoreCase(name, "forwarded")) continue;
            try h.add(entry.name, entry.value);
        }

        // Host: preserve the client's when not rewriting (rewrite = let the
        // client default it to the backend authority, so nothing is added).
        if (!self.config.rewrite_host) {
            if (req.header("host")) |host| try h.add("Host", host);
        }
        if (rewriting) return;
        // X-Forwarded-For: append this hop's socket peer.
        if (buildForwardedFor(pr.xff_buf, req)) |xff| try h.add("X-Forwarded-For", xff);
        try h.add("X-Forwarded-Proto", self.config.forwarded_proto);
        // X-Forwarded-Host: the original Host the client asked for.
        if (req.header("host")) |host| try h.add("X-Forwarded-Host", host);
    }
};

// ── pure helpers (offline-testable) ─────────────────────────────────────────

/// RFC 9110 §7.6.1 hop-by-hop set, plus every `Proxy-*` field and every
/// field named in the message's own `Connection` token list. Case-insensitive.
pub fn isHopByHop(name: []const u8, connection_value: ?[]const u8) bool {
    const fixed = [_][]const u8{
        "connection", "keep-alive",        "te",      "trailer",
        "trailers",   "transfer-encoding", "upgrade",
    };
    for (fixed) |h| if (std.ascii.eqlIgnoreCase(name, h)) return true;
    if (std.ascii.startsWithIgnoreCase(name, "proxy-")) return true;
    if (connection_value) |cv| if (h1.tokenListContains(cv, name)) return true;
    return false;
}

/// Copy a backend body into `rw`; with `flush_each`, push every read to the
/// client at once (an event must not wait for the next one to fill a
/// buffer).
fn relayBody(r: *std.Io.Reader, rw: *Server.ResponseWriter, flush_each: bool) !void {
    if (!flush_each) {
        _ = try r.streamRemaining(rw.writer());
        return;
    }
    while (true) {
        _ = r.stream(rw.writer(), .unlimited) catch |e| switch (e) {
            error.EndOfStream => return,
            else => |x| return x,
        };
        try rw.flush();
    }
}

/// Whether a response `Content-Type` is Server-Sent Events, as Go's
/// `flushInterval` reads it (`mime.ParseMediaType`'s type).
fn isEventStream(content_type: ?[]const u8) bool {
    const ct = content_type orelse return false;
    return std.ascii.eqlIgnoreCase(http.body.checkMediaType(ct).media_type, "text/event-stream");
}

/// Map a back-side `Client` error to the gateway status a client should see.
pub fn statusForBackendError(err: Client.Error) u16 {
    return switch (err) {
        error.Timeout => 504, // Gateway Timeout
        else => 502, // Bad Gateway (unreachable/refused/reset/malformed/…)
    };
}

/// `X-Forwarded-For` value: the existing chain (if any) with this hop's
/// socket peer appended. Null when there is no peer (socket-free serving).
fn buildForwardedFor(buf: []u8, req: *Server.Request) ?[]const u8 {
    var ip_buf: [netaddr.max_ip_text_len]u8 = undefined;
    const ip_text = peerText(req, &ip_buf) orelse return null;

    // The existing chain is every `X-Forwarded-For` line, in order (RFC 9110
    // §5.3: repeated lines are one comma-separated list) — unless the client
    // named the field in `Connection`, which makes its value this hop's only.
    var w: std.Io.Writer = .fixed(buf);
    if (!connectionLists(req.head.iterate(), "x-forwarded-for")) {
        var it = req.head.iterate();
        while (it.next()) |e| {
            if (!std.ascii.eqlIgnoreCase(e.name, "x-forwarded-for")) continue;
            w.print("{s}, ", .{e.value}) catch return ip_shortcut(buf, ip_text);
        }
    }
    w.writeAll(ip_text) catch return ip_shortcut(buf, ip_text);
    return w.buffered();
}

/// The socket peer's address as text (IPv4-mapped IPv6 unmapped), or null
/// when serving socket-free.
fn peerText(req: *Server.Request, buf: *[netaddr.max_ip_text_len]u8) ?[]const u8 {
    const peer = req.peerAddress() orelse return null;
    const ip = netaddr.Ip.fromStd(peer);
    return netaddr.formatIp(ip.unmap(), buf);
}

/// The body to forward: what the head says of it, but a request that is not
/// expected to have one is waited for if its head leaves that open. Over HTTP/2
/// and HTTP/3 the end of a stream may come behind the head, and a GET has to
/// arrive as one without a body (which the client may repeat on another
/// connection, too).
fn bodyOf(req: *Server.Request) error{ReadFailed}!h1.RequestHead.BodyLength {
    const said = req.head.bodyLength();
    if (!req.head.undeclared_body) return said;
    switch (req.method) {
        .get, .head, .options, .trace, .delete => {},
        else => return said,
    }
    _ = bodyReader(req).peekGreedy(1) catch |err| switch (err) {
        error.EndOfStream => return .none,
        error.ReadFailed => |e| return e,
    };
    return said;
}

/// The body as it came: a coded one goes on coded, as its head says of it, even
/// where the server decodes for its handlers. Asking invites the body
/// (`Expect: 100-continue`).
fn bodyReader(req: *Server.Request) *std.Io.Reader {
    _ = req.reader();
    return req.body.reader();
}

/// The way of a request body to the backend, beside the response: a backend may
/// answer before it has the whole of it, and a client may wait for that answer
/// before it says more (RFC 9113 §8.1; bidirectional gRPC). The body is a task of
/// its own (`concurrent`), the response stays with the handler; so one task uses
/// the request's body and another the `ResponseWriter`.
///
/// How one end reaches the other:
/// - The client's body fails, or passes the limit: the exchange with the backend
///   is cut, which must not take what it has for a whole request.
/// - The backend takes no more: the body stops, the answer decides.
/// - The answer is complete, or failed: `stop`. What the client still sends is
///   not read; the server that serves it deals with the rest.
///
/// Where no second task may touch the request (HTTP/2 without a dispatcher, no
/// `Io`), and for a small body that is here already, `start` sends all of it.
const BodyUpload = struct {
    from: *std.Io.Reader,
    to: To,
    /// Octets that are to come; null when nobody said.
    left: ?u64,
    /// Octets that may still come.
    budget: u64,
    io: std.Io,
    result: std.atomic.Value(Result) = .init(.running),
    /// The client's body has been read to its end: the rest is quick.
    ending: std.atomic.Value(bool) = .init(false),
    /// `stop` has begun: nothing more goes to the backend.
    over: std.atomic.Value(bool) = .init(false),
    finished: std.Io.Event = .unset,
    /// The response head is here.
    answered: std.Io.Event = .unset,
    /// Ends a read of the body that waits for the client, over HTTP/2 and HTTP/3.
    cut: ?Server.ResponseWriter.FieldSink,
    task: ?std.Io.Future(void) = null,
    /// The piece on its way.
    buf: [8 * 1024]u8 = undefined,
    /// `Client.Upload.beside`; a piece goes past it.
    out_buf: [64]u8 = undefined,

    const Result = enum(u8) {
        running,
        /// All of it is with the backend, its end not told yet (`start` alone).
        sent,
        /// The backend has the whole request.
        whole,
        /// The client's body failed or was too long.
        failed,
        /// The backend took no more of it.
        refused,
        /// The whole request is with the backend, and no answer came in time.
        timed_out,
    };

    const To = union(enum) {
        h1: *Client.Upload,
        h2: struct { pool: *h2_upstream.Pool, call: *const h2_upstream.Call },
    };

    /// Go's `maxWriteWaitBeforeConnReuse`: how long a body that was read to its
    /// end may take to leave once the answer is complete.
    const last_piece_ms = 50;

    fn start(u: *BodyUpload, req: *Server.Request, rw: *Server.ResponseWriter, client_io: std.Io, body: h1.RequestHead.BodyLength, to: To, limit: u64) void {
        u.* = .{
            .from = bodyReader(req),
            .to = to,
            .left = switch (body) {
                .known => |n| n,
                else => null,
            },
            .budget = limit,
            .io = client_io,
            .cut = rw.field_sink,
        };
        if (!u.arrived(req)) if (taskIo(req, client_io)) |io| {
            u.io = io;
            if (to == .h1) {
                to.h1.beside(&u.out_buf);
                // The backend hears of the request also when the client first waits
                // for what it says; else the head goes with the first octets.
                // It failed: the task finds out. A cancelation is not its to find.
                if (u.left == null or u.here(req) == 0) to.h1.flush() catch |err| if (err == error.Canceled) io.recancel();
            }
            u.task = io.concurrent(run, .{u}) catch null;
            if (u.task != null) return;
        };
        const how = u.copy(false);
        // An HTTP/1.1 connection with half a request on it carries no other.
        if (to == .h1 and how != .sent) to.h1.conn.upload_open = true;
        u.result.store(how, .release);
    }

    /// The client's body failed; the request is not to be answered.
    fn lost(u: *const BodyUpload) bool {
        return u.result.load(.acquire) == .failed;
    }

    /// The `Io` on which a second task may work on this request, if any may.
    fn taskIo(req: *const Server.Request, client_io: std.Io) ?std.Io {
        // Without a dispatcher whoever waits for the client reads the connection.
        if (req.protocol != .h1) return if (req.h2_live != null) req.io orelse client_io else null;
        return req.io;
    }

    /// Whether the whole body is in the server's memory, and small: neither side
    /// can keep the other waiting for it.
    fn arrived(u: *const BodyUpload, req: *const Server.Request) bool {
        const n = u.left orelse return false;
        return n <= u.buf.len and n <= u.here(req);
    }

    /// Octets of a body of known length that are in the server's memory.
    fn here(u: *const BodyUpload, req: *const Server.Request) usize {
        return u.from.bufferedLen() + switch (req.body.*) {
            .limited => |*l| l.in.bufferedLen(),
            else => 0,
        };
    }

    fn running(u: *const BodyUpload) bool {
        return u.result.load(.acquire) == .running;
    }

    fn run(u: *BodyUpload) void {
        const how = u.copy(true);
        // First why, then the cut that wakes the other task.
        u.result.store(how, .release);
        if (how == .failed and !u.over.load(.acquire)) u.giveUp();
        u.finished.set(u.io);
        if (how != .whole or u.to != .h1) return;
        // `Client.Upload.finish` bounds the wait for the head from here on.
        const c = u.to.h1.conn.client;
        const ms = c.options.total_timeout_ms;
        if (ms == 0) return;
        u.answered.waitTimeout(u.io, .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } }) catch |err| switch (err) {
            error.Canceled => {},
            error.Timeout => {
                u.result.store(.timed_out, .release);
                u.to.h1.shutdown();
            },
        };
    }

    /// Copy the body, piece by piece as it comes. `beside`: in a task of its own.
    fn copy(u: *BodyUpload, beside: bool) Result {
        while (true) {
            if (u.left) |n| if (n == 0) break;
            const n = u.step(beside) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed, error.TooLong => return .failed,
                error.WriteFailed => return .refused,
            };
            u.budget -= n;
            if (u.left) |*left| left.* -|= n;
        }
        u.ending.store(true, .release);
        if (u.over.load(.acquire)) return .refused;
        switch (u.to) {
            .h1 => |up| {
                if (!beside) return .sent;
                up.end() catch return .refused;
            },
            .h2 => |b| if (u.left == null) b.pool.sendBody(b.call, "", true) catch return .refused,
        }
        return .whole;
    }

    fn step(u: *BodyUpload, beside: bool) error{ EndOfStream, ReadFailed, WriteFailed, TooLong }!usize {
        if (u.to == .h1 and !beside) return u.from.stream(u.to.h1.writer(), .unlimited);
        var w: std.Io.Writer = .fixed(&u.buf);
        _ = try u.from.stream(&w, .limited(u.buf.len));
        const piece = w.buffered();
        if (piece.len > u.budget) return error.TooLong;
        if (piece.len == 0) return 0;
        if (u.over.load(.acquire)) return error.WriteFailed;
        switch (u.to) {
            .h1 => |up| {
                try up.writer().writeAll(piece);
                // A client that waits for the answer to this sends nothing behind it.
                up.flush() catch return error.WriteFailed;
            },
            // END_STREAM on the last octet when it is known to be that.
            .h2 => |b| b.pool.sendBody(b.call, piece, piece.len == u.left) catch return error.WriteFailed,
        }
        return piece.len;
    }

    /// The backend is not to take what it has for the whole request.
    fn giveUp(u: *BodyUpload) void {
        switch (u.to) {
            .h1 => |up| up.shutdown(),
            // Not `cancelTunnel`: the other task may be reading the head, which goes
            // with the stream. The deadline ends its next wait, or `finish` the stream.
            .h2 => |b| b.pool.setDeadline(b.call, .fromNow(u.io, .{ .raw = .zero, .clock = .awake })),
        }
    }

    /// The answer is over: so is the upload. Says how it stood until then. More
    /// than once is fine.
    ///
    /// Bounded, whatever the two sides do: all that the task may wait for ends with
    /// its cancelation. A write to an HTTP/1.1 backend ends with its connection
    /// before that. A connection over HTTP/2 is shared, whichever of `To` it is, and
    /// its session sees to it: what the write had begun goes out, for as long as the
    /// backend takes some of it, and the connection stays with the others. It is
    /// ended when no octet left for a second (`h2_client.Session`).
    fn stop(u: *BodyUpload) Result {
        const was = u.result.load(.acquire);
        if (u.task) |*task| {
            u.over.store(true, .release);
            u.answered.set(u.io);
            if (u.ending.load(.acquire)) u.waitFinished(last_piece_ms);
            if (!u.finished.isSet()) {
                switch (u.to) {
                    .h1 => |up| up.shutdown(),
                    .h2 => |b| b.pool.cancelTunnel(b.call),
                }
                if (u.cut) |sink| if (sink.cut) |cut| cut(sink.ctx);
            }
            task.cancel(u.io);
            u.task = null;
        }
        return was;
    }

    /// Not at all in a task that is canceled itself.
    fn waitFinished(u: *BodyUpload, ms: i64) void {
        if (u.finished.isSet()) return;
        u.finished.waitTimeout(u.io, .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } }) catch |err| switch (err) {
            error.Canceled => u.io.recancel(),
            error.Timeout => {},
        };
    }
};

/// Whether the response has no body, as its head says.
fn bodyIsNone(res: *Client.Response) bool {
    return switch (res.conn.body) {
        .none => true,
        .limited => |*l| l.remaining == 0,
        else => false,
    };
}

/// Whether the next read of the response's body does not wait for the backend:
/// octets came with the head, or there are none.
fn bodyAtHand(res: *Client.Response) bool {
    return switch (res.conn.body) {
        .none => true,
        .limited => |*l| l.remaining == 0 or l.in.bufferedLen() != 0,
        .chunked => |*c| c.in.bufferedLen() != 0,
        else => res.reader().bufferedLen() != 0,
    };
}

/// Announce what a backend announced in one `Trailer` line; a name that cannot be
/// a trailer of this response, or one too many, is not announced.
fn declareTrailers(rw: *Server.ResponseWriter, names: []const u8) void {
    var it = std.mem.tokenizeAny(u8, names, ", \t");
    while (it.next()) |name| rw.declareTrailer(name) catch {};
}

/// Whether the client's `TE` lists `trailers`.
fn acceptsTrailers(req: *const Server.Request) bool {
    var it = req.head.iterate();
    while (it.next()) |f| if (std.ascii.eqlIgnoreCase(f.name, "te") and h1.tokenListContains(f.value, "trailers")) return true;
    return false;
}

/// The protocol `req` asks to switch to, when this proxy can carry the
/// switch: `Connection` lists `upgrade`, `Upgrade` names one protocol
/// (`name[/version]`, both tokens — a list could never match the backend's
/// single answer), and the request is an HTTP/1.1 one without a body served
/// over a socket (`ResponseWriter.upgrade` and `Request.upgraded` can hand
/// the connection over). Or `websocket`, by an extended CONNECT over HTTP/2 or
/// HTTP/3. Otherwise null, and the two fields are dropped as hop-by-hop.
fn upgradeRequested(req: *Server.Request, rw: *const Server.ResponseWriter) ?[]const u8 {
    if (req.connect_protocol != null) return if (rw.upgradable) "websocket" else null;
    if (!rw.upgradable or rw.upgrade_in == null or req.control == null) return null;
    if (!connectionLists(req.head.iterate(), "upgrade")) return null;
    const protocol = req.header("upgrade") orelse return null;
    const slash = std.mem.findScalar(u8, protocol, '/');
    if (!h1.isToken(protocol[0 .. slash orelse protocol.len])) return null;
    if (slash) |i| if (!h1.isToken(protocol[i + 1 ..])) return null;
    return protocol;
}

/// `Sec-WebSocket-Accept` for a key (RFC 6455 §4.2.2).
fn acceptKey(key: *const [24]u8) [28]u8 {
    var h: std.crypto.hash.Sha1 = .init(.{});
    h.update(key);
    h.update("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    var out: [28]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&out, &h.finalResult());
    return out;
}

/// Copy bytes both ways between an upgraded client connection and an
/// upgraded backend connection until either direction ends, then shut both
/// down (Go: the first copier to finish ends the exchange), but for the orderly
/// end of the client in front of an HTTP/2 backend (`H2Tunnel.end`). The client
/// to backend direction runs in a task of its own.
///
/// A cancelation ends it and goes no further. No one after it would need it: an
/// upgraded HTTP/1.1 connection ends with the handler, and over HTTP/2 or HTTP/3 a
/// tunnel's handler has a task of its own. Handed on (`Io.recancel`), it would meet
/// the backend's connection next, which other requests share.
fn splice(io: std.Io, front: Server.Upgraded, back: anytype) void {
    const B = Splice(@TypeOf(back));
    var group: std.Io.Group = .init;
    group.concurrent(io, B.toBackend, .{ front, back }) catch {
        front.shutdown();
        back.shutdown();
        return;
    };
    B.toClient(front, back);
    group.await(io) catch {};
}

/// `Back`: `Client.Upgraded` or `*ProxyHandler.H2Tunnel`.
fn Splice(comptime Back: type) type {
    return struct {
        fn toBackend(front: Server.Upgraded, back: Back) void {
            while (true) {
                _ = front.reader.stream(back.writer(), .unlimited) catch |err| {
                    // A reset at once would overtake what the backend says to the
                    // end: `toClient` waits for that and shuts both down.
                    if (Back == *ProxyHandler.H2Tunnel and err == error.EndOfStream and back.end()) return;
                    break;
                };
                back.flush() catch break;
            }
            both(front, back);
        }

        fn toClient(front: Server.Upgraded, back: Back) void {
            defer both(front, back);
            while (true) {
                _ = back.reader().stream(front.writer, .unlimited) catch return;
                front.writer.flush() catch return;
            }
        }

        fn both(front: Server.Upgraded, back: Back) void {
            front.shutdown();
            back.shutdown();
        }
    };
}

fn validKey(value: ?[]const u8) ?*const [24]u8 {
    const key = value orelse return null;
    return if (h1.isWebSocketKey(key)) key[0..24] else null;
}

/// Whether the outbound request asks for the server as a whole.
fn wholeServer(pr: *const ProxyRequest) bool {
    return pr.in.method == .options and pr.query.len == 0 and std.mem.eql(u8, pr.path, "*");
}

fn relayInterimHead(ctx: ?*anyopaque, head: *const h1.ResponseHead) void {
    relayInterim(@ptrCast(@alignCast(ctx.?)), head.status, head.iterate());
}

/// Send a backend's interim response on (RFC 9110 §15.2: a proxy MUST), its
/// hop-by-hop fields left out. Not a 100: this proxy reads the request body by
/// itself and has told the client so. One the writer refuses (the fifth, a field
/// it cannot take) is dropped; a client that is gone shows at the response.
fn relayInterim(rw: *Server.ResponseWriter, status: u16, fields: anytype) void {
    if (status == 100) return;
    var store: [max_interim_fields]http.Header = undefined;
    var n: usize = 0;
    const listed = Listed.of(fields) catch return;
    var it = fields;
    while (it.next()) |f| {
        if (f.name.len == 0 or f.name[0] == ':') continue;
        if (isHopByHop(f.name, null) or listed.has(f.name) or
            std.ascii.eqlIgnoreCase(f.name, "content-length") or std.ascii.eqlIgnoreCase(f.name, "alt-svc")) continue;
        if (n == store.len) return;
        store[n] = .{ .name = f.name, .value = f.value };
        n += 1;
    }
    rw.sendInterim(status, store[0..n]) catch {};
}

/// Most fields of an interim response that goes on.
const max_interim_fields = 32;

/// Whether a (rewritten) path and query can go on a request line as
/// origin-form: the path starts with `/`, and neither holds a control octet,
/// SP, DEL or `#` — anything else would split the request line or be cut
/// off as a fragment.
fn originForm(path: []const u8, query: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    for ([_][]const u8{ path, query }) |part| for (part) |c| {
        if (c <= 0x20 or c == 0x7f or c == '#') return false;
    };
    return true;
}

/// Whether an absolute-form target ends with its authority. For OPTIONS that
/// asks about the server as a whole, which `*` says in a request without
/// scheme and authority (RFC 9112 §3.2.4, RFC 9113 §8.3.1).
fn namesNoPath(target: []const u8) bool {
    const at = std.mem.find(u8, target, "://") orelse return false;
    return std.mem.findAny(u8, target[at + 3 ..], "/?") == null;
}

/// Whether the path of `target` has a segment that is `.` or `..` once `%2e`
/// is decoded, and was written with at least one `%2e`.
fn hasEncodedDotSegment(target: []const u8) bool {
    const path = target[0 .. std.mem.findScalar(u8, target, '?') orelse target.len];
    if (std.mem.findScalar(u8, path, '%') == null) return false;
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| {
        var rest = segment;
        var dots: usize = 0;
        var encoded = false;
        while (rest.len != 0) : (dots += 1) {
            if (rest[0] == '.') {
                rest = rest[1..];
            } else if (std.ascii.startsWithIgnoreCase(rest, "%2e")) {
                rest = rest[3..];
                encoded = true;
            } else break;
        }
        if (encoded and rest.len == 0 and dots <= 2) return true;
    }
    return false;
}

/// `path` + `?query` (when non-empty) into `buf`.
fn buildTarget(buf: []u8, path: []const u8, query: []const u8) error{Overflow}![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    w.writeAll(path) catch return error.Overflow;
    if (query.len != 0) w.print("?{s}", .{query}) catch return error.Overflow;
    return w.buffered();
}

fn hasField(fields: []const http.Header, name: []const u8) bool {
    for (fields) |f| if (std.ascii.eqlIgnoreCase(f.name, name)) return true;
    return false;
}

/// The names the `Connection` lines of one message list (RFC 9110 §7.6.1),
/// gathered once for the message. Every line counts: `Connection: a` +
/// `Connection: b` is the one list `a, b` (§5.3). Asking the lines again for
/// every field compared each field with each name listed, which a head of
/// 16 KiB makes millions of steps (a long list, and as many short fields as
/// fit beside it); here a field is compared with `max` names at most.
const Listed = struct {
    names: [max][]const u8 = undefined,
    len: usize = 0,

    /// More different names than this in one message and the proxy does not
    /// relay it. A name said again counts once.
    const max = 32;

    /// How many names were compared. Counted in tests only.
    var compared: usize = 0;

    fn of(fields: anytype) error{TooManyConnectionNames}!Listed {
        var l: Listed = .{};
        var it = fields;
        while (it.next()) |e| {
            if (!std.ascii.eqlIgnoreCase(e.name, "connection")) continue;
            var names = std.mem.splitScalar(u8, e.value, ',');
            while (names.next()) |raw| {
                const name = std.mem.trim(u8, raw, " \t");
                if (name.len == 0 or l.has(name)) continue;
                if (l.len == max) return error.TooManyConnectionNames;
                l.names[l.len] = name;
                l.len += 1;
            }
        }
        return l;
    }

    fn has(l: *const Listed, name: []const u8) bool {
        for (l.names[0..l.len]) |listed| {
            if (builtin.is_test) compared += 1;
            if (std.ascii.eqlIgnoreCase(listed, name)) return true;
        }
        return false;
    }
};

/// Whether any `Connection` field line in `fields` (an iterator yielding
/// `.name`/`.value`) lists `name` (RFC 9110 §7.6.1), for one question about
/// a message. For a question about each of its fields: `Listed`.
fn connectionLists(fields: anytype, name: []const u8) bool {
    var it = fields;
    while (it.next()) |e| {
        if (std.ascii.eqlIgnoreCase(e.name, "connection") and h1.tokenListContains(e.value, name)) return true;
    }
    return false;
}

/// Put an h1 backend response's end-to-end fields on `rw`: hop-by-hop ones
/// (the fixed set, `Proxy-*`, every field a `Connection` line names) and
/// `Via` (re-built by the caller) dropped, repeated ones relayed whole.
/// `Transfer-Encoding` is hop-by-hop; `Content-Length` is copied so `rw`
/// re-frames identity with the exact length. The writer manages
/// `Connection`/`Date`/`Server` itself.
fn relayHead(rw: *Server.ResponseWriter, head: h1.ResponseHead) !void {
    const listed: Listed = try .of(head.iterate());
    var it = head.iterate();
    var at: usize = 0;
    while (it.next()) |entry| : (at += 1) {
        if (isHopByHop(entry.name, null) or listed.has(entry.name)) continue;
        if (std.ascii.eqlIgnoreCase(entry.name, "via")) continue;
        // The backend's alternative service is its own, not this proxy's.
        if (std.ascii.eqlIgnoreCase(entry.name, "alt-svc")) continue;
        // With `Transfer-Encoding` the length does not frame the body we
        // read (RFC 9112 §6.3).
        if (head.has_transfer_encoding and std.ascii.eqlIgnoreCase(entry.name, "content-length")) continue;
        try relayField(rw, head.iterate(), at, entry.name, entry.value);
    }
}

/// `connectionLists`/`relayField` over an h2 response's field slice.
const FieldIter = struct {
    fields: []const hpack.Field,
    i: usize = 0,

    fn next(it: *FieldIter) ?hpack.Field {
        if (it.i == it.fields.len) return null;
        defer it.i += 1;
        return it.fields[it.i];
    }
};

/// Relay one backend response field, the `at`-th of `fields`, keeping every
/// line: `Set-Cookie` lines each stay a line of their own (RFC 6265 §3; they
/// cannot be joined); any other repeated field is sent once, at its first
/// line, as the comma-joined list of all of them (RFC 9110 §5.3) —
/// `setHeader` replaces by name, so relaying line by line kept only the last.
fn relayField(rw: *Server.ResponseWriter, fields: anytype, at: usize, name: []const u8, value: []const u8) !void {
    if (std.ascii.eqlIgnoreCase(name, "set-cookie")) return rw.addSetCookie(value);
    // The parsers refuse differing lengths, so repeated lines are one length.
    if (std.ascii.eqlIgnoreCase(name, "content-length")) return rw.setHeader(name, value);
    var joined: [max_joined_field_len]u8 = undefined;
    var w: std.Io.Writer = .fixed(&joined);
    var it = fields;
    var i: usize = 0;
    var count: usize = 0;
    while (it.next()) |e| : (i += 1) {
        if (!std.ascii.eqlIgnoreCase(e.name, name)) continue;
        if (i < at) return; // not the first line: already sent, joined
        try w.writeAll(if (count == 0) "" else ", ");
        try w.writeAll(e.value);
        count += 1;
    }
    try rw.setHeader(name, if (count <= 1) value else w.buffered());
}

/// Longest comma-joined value `relayField` builds from repeated lines; a
/// longer one fails the relay (502), as a header too big for the writer does.
const max_joined_field_len = 8 * 1024;

/// Fallback when the combined XFF chain would overflow `buf`: forward just
/// this hop's peer (never drop the header entirely — the backend still needs
/// a client identity).
fn ip_shortcut(buf: []u8, ip_text: []const u8) ?[]const u8 {
    if (ip_text.len > buf.len) return null;
    @memcpy(buf[0..ip_text.len], ip_text);
    return buf[0..ip_text.len];
}

/// `Via` value: the existing `Via` (if any) with `", 1.1 <pseudonym>"`
/// appended (RFC 9110 §7.6.3 — received-protocol + pseudonym).
fn buildVia(buf: []u8, existing: ?[]const u8, pseudonym: []const u8) error{Overflow}![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    if (existing) |e| {
        w.print("{s}, 1.1 {s}", .{ e, pseudonym }) catch return error.Overflow;
    } else {
        w.print("1.1 {s}", .{pseudonym}) catch return error.Overflow;
    }
    return w.buffered();
}

/// Build the `:authority` value (backend host + `:port` when non-default for
/// the forward protocol) for an h2/h2c request into `buf`. IPv6 literals get
/// brackets (RFC 9113 §8.3.1 / §3.3, same authority shape as h1's Host).
fn buildAuthority(buf: []u8, backend: Backend) error{Overflow}![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    if (std.mem.findScalar(u8, backend.host, ':') != null) {
        w.print("[{s}]", .{backend.host}) catch return error.Overflow;
    } else {
        w.writeAll(backend.host) catch return error.Overflow;
    }
    const default_port: u16 = if (backend.protocol == .h2) 443 else 80;
    if (backend.port != default_port) w.print(":{d}", .{backend.port}) catch return error.Overflow;
    return w.buffered();
}

/// Build `scheme://authority{path}{?query}` for the backend into `buf`.
fn buildUrl(buf: []u8, backend: Backend, path: []const u8, query: []const u8) error{Overflow}![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    const scheme = switch (backend.scheme) {
        .http => "http",
        .https => "https",
    };
    w.print("{s}://", .{scheme}) catch return error.Overflow;
    // IPv6 literals need brackets in the authority.
    if (std.mem.findScalar(u8, backend.host, ':') != null) {
        w.print("[{s}]", .{backend.host}) catch return error.Overflow;
    } else {
        w.writeAll(backend.host) catch return error.Overflow;
    }
    w.print(":{d}", .{backend.port}) catch return error.Overflow;
    const p = if (path.len == 0) "/" else path;
    w.writeAll(p) catch return error.Overflow;
    if (query.len != 0) w.print("?{s}", .{query}) catch return error.Overflow;
    return w.buffered();
}

/// Write a small gateway error response (only possible before any response
/// byte is on the wire; the caller guarantees that).
fn gatewayError(rw: *Server.ResponseWriter, status: u16, pseudonym: []const u8) anyerror!void {
    return gatewayErrorReason(rw, status, pseudonym, switch (status) {
        400 => "Bad Request\n",
        502 => "Bad Gateway\n",
        503 => "Service Unavailable\n",
        504 => "Gateway Timeout\n",
        else => "Proxy Error\n",
    });
}

/// `gatewayError` with the reason spelled out in the body — for a failure
/// whose cause is *this hop*, where a bare "Bad Gateway" would send an
/// operator hunting an unreachable backend that is in fact answering fine.
///
/// The two `catch {}` here are on the error page's own decoration and are
/// deliberate: the status line and the body already carry the failure, and a
/// second failure while reporting the first has nowhere left to go.
fn gatewayErrorReason(
    rw: *Server.ResponseWriter,
    status: u16,
    pseudonym: []const u8,
    msg: []const u8,
) anyerror!void {
    if (rw.headSent()) return error.ProxyBackendStreamAborted;
    rw.setStatus(status);
    rw.setHeader("Content-Type", "text/plain") catch {};
    var via_buf: [max_via_len]u8 = undefined;
    if (buildVia(&via_buf, null, pseudonym)) |v| rw.setHeader("Via", v) catch {} else |_| {}
    try rw.writeAll(msg);
}

// Sizing: generous fixed scratch, no per-request allocation of our own.
const max_url_len = 16 * 1024; // covers the server's 8 KiB request-line cap + authority
const max_fwd_headers = 96;
const max_xff_len = 4 * 1024;
const max_via_len = 512;
const max_authority_len = 300; // host (≤253) + brackets + ":port"

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const net = std.Io.net;

test "isHopByHop: fixed set, Proxy-*, and Connection-listed tokens" {
    // Fixed hop-by-hop set (case-insensitive).
    try testing.expect(isHopByHop("Connection", null));
    try testing.expect(isHopByHop("keep-alive", null));
    try testing.expect(isHopByHop("TE", null));
    try testing.expect(isHopByHop("Trailer", null));
    try testing.expect(isHopByHop("Transfer-Encoding", null));
    try testing.expect(isHopByHop("Upgrade", null));
    // Every Proxy-* field.
    try testing.expect(isHopByHop("Proxy-Authorization", null));
    try testing.expect(isHopByHop("Proxy-Connection", null));
    // End-to-end headers pass through.
    try testing.expect(!isHopByHop("Content-Type", null));
    try testing.expect(!isHopByHop("Authorization", null));
    try testing.expect(!isHopByHop("X-Custom", null));
    // A field named in the Connection token list is hop-by-hop for this hop.
    try testing.expect(isHopByHop("X-Custom", "keep-alive, X-Custom"));
    try testing.expect(!isHopByHop("X-Other", "keep-alive, X-Custom"));
}

test "statusForBackendError: timeout → 504, everything else → 502" {
    try testing.expectEqual(@as(u16, 504), statusForBackendError(error.Timeout));
    try testing.expectEqual(@as(u16, 502), statusForBackendError(error.ConnectFailed));
    try testing.expectEqual(@as(u16, 502), statusForBackendError(error.UnknownHostName));
    try testing.expectEqual(@as(u16, 502), statusForBackendError(error.ConnectionClosed));
    try testing.expectEqual(@as(u16, 502), statusForBackendError(error.MalformedResponse));
    try testing.expectEqual(@as(u16, 502), statusForBackendError(error.TlsFailed));
}

test "buildVia: fresh and appended" {
    var buf: [max_via_len]u8 = undefined;
    try testing.expectEqualStrings("1.1 zig-libs", try buildVia(&buf, null, "zig-libs"));
    try testing.expectEqualStrings("1.0 edge, 1.1 gw", try buildVia(&buf, "1.0 edge", "gw"));
    // The chain that does not fit reports it — the response-side caller turns
    // that into a 502 rather than quietly forwarding an unmarked hop.
    var tiny: [4]u8 = undefined;
    try testing.expectError(error.Overflow, buildVia(&tiny, null, "zig-libs"));
}

test "buildUrl: authority, path, query, IPv6 brackets, default path" {
    var buf: [max_url_len]u8 = undefined;
    try testing.expectEqualStrings(
        "http://10.0.0.1:8080/api?x=1",
        try buildUrl(&buf, .{ .host = "10.0.0.1", .port = 8080 }, "/api", "x=1"),
    );
    try testing.expectEqualStrings(
        "http://10.0.0.1:8080/",
        try buildUrl(&buf, .{ .host = "10.0.0.1", .port = 8080 }, "", ""),
    );
    try testing.expectEqualStrings(
        "https://[2001:db8::1]:443/v1",
        try buildUrl(&buf, .{ .scheme = .https, .host = "2001:db8::1", .port = 443 }, "/v1", ""),
    );
}

// ── integration: a real proxy in front of a real origin, over loopback ──────

/// Origin handler: reflects the forwarding headers it received into the
/// response (so the client, through the proxy, can assert them), and echoes
/// any request body back.
fn originHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/reflect")) {
        try rw.setHeader("X-Saw-XFF", req.header("x-forwarded-for") orelse "none");
        try rw.setHeader("X-Saw-Proto", req.header("x-forwarded-proto") orelse "none");
        try rw.setHeader("X-Saw-Host", req.header("x-forwarded-host") orelse "none");
        try rw.setHeader("X-Saw-Via", req.header("via") orelse "none");
        try rw.setHeader("X-Saw-Early", req.header("early-data") orelse "none");
        try rw.setHeader("Alt-Svc", "h3=\":8443\"");
        try rw.setHeader("X-Saw-Upgrade", req.header("upgrade") orelse "none");
        try rw.setHeader("X-Saw-ProxyAuth", req.header("proxy-authorization") orelse "none");
        try rw.setHeader("X-Saw-Keep", req.header("x-keep") orelse "none");
        try rw.setHeader("X-Saw-ReqHost", req.header("host") orelse "none");
        // A hop-by-hop response header the proxy must strip on the way back
        // (Keep-Alive is in the fixed set and, unlike Connection, is not
        // managed away by the ResponseWriter — so it really hits the wire).
        try rw.setHeader("Keep-Alive", "timeout=5");
        try rw.writeAll("reflected");
    } else if (std.mem.eql(u8, req.path, "/trailers")) {
        try rw.declareTrailers(&.{ "X-Sum", "X-Count" });
        try rw.writeAll("body with trailers");
        try rw.setTrailer("X-Sum", "ab12");
        try rw.setTrailer("X-Count", "18");
    } else if (std.mem.eql(u8, req.path, "/echo")) {
        var buf: [1 << 20]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        _ = try req.reader().streamRemaining(&w);
        try rw.setHeader("X-Saw-Method", req.methodName());
        try rw.writeAll(w.buffered());
    } else {
        rw.setStatus(404);
        try rw.writeAll("origin: not found\n");
    }
}

fn serveWrap(s: *Server) void {
    s.serve() catch {};
}

test "integration: reverse proxy forwards, injects headers, strips hop-by-hop, 502 on dead upstream" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Origin server.
    var origin = Server.init(io, testing.allocator, .{ .handler = originHandler });
    defer origin.deinit();
    origin.bind() catch |err| {
        return testkit.loopbackSkip("origin bind failed ({t})", .{err});
    };
    const origin_thread = try std.Thread.spawn(.{}, serveWrap, .{&origin});
    defer origin_thread.join();
    defer origin.shutdown();
    const origin_port = origin.boundAddress().getPort();

    // Proxy server: forwards everything to the origin, on its own multicore
    // accept engine (exercise Part 1 and Part 2 together).
    var proxy_client = Client.init(io, testing.allocator, .{});
    defer proxy_client.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .backend = .{ .host = "127.0.0.1", .port = origin_port },
    });
    var proxy = Server.init(io, testing.allocator, .{
        .handler = ProxyHandler.handler,
        .context = &ph,
        .accept_threads = 2,
    });
    defer proxy.deinit();
    proxy.bind() catch |err| {
        return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
    };
    const proxy_thread = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer proxy_thread.join();
    defer proxy.shutdown();
    const proxy_port = proxy.boundAddress().getPort();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;

    { // Forwarding + header injection + hop-by-hop stripping.
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/reflect", .{proxy_port});
        var res = try client.request(.get, url, .{
            .headers = &.{
                .{ .name = "X-Keep", .value = "kept" }, // end-to-end → forwarded
                .{ .name = "Upgrade", .value = "websocket" }, // hop-by-hop → stripped
                .{ .name = "Proxy-Authorization", .value = "secret" }, // Proxy-* → stripped
            },
        });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 256);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("reflected", body);

        // Forwarding headers the origin saw:
        try testing.expectEqualStrings("127.0.0.1", res.header("x-saw-xff").?);
        try testing.expectEqualStrings("http", res.header("x-saw-proto").?);
        try testing.expect(std.mem.find(u8, res.header("x-saw-via").?, "1.1 zig-libs") != null);
        try testing.expectEqualStrings("kept", res.header("x-saw-keep").?);
        // Host rewritten to the backend authority (default rewrite_host).
        var host_buf: [32]u8 = undefined;
        const want_host = try std.mem.print(&host_buf, "127.0.0.1:{d}", .{origin_port});
        try testing.expectEqualStrings(want_host, res.header("x-saw-reqhost").?);
        // Hop-by-hop request headers were stripped before the origin.
        try testing.expectEqualStrings("none", res.header("x-saw-upgrade").?);
        try testing.expectEqualStrings("none", res.header("x-saw-proxyauth").?);
        // The origin's hop-by-hop response header (Keep-Alive) was stripped
        // by the proxy and never reached the client.
        try testing.expectEqual(@as(?[]const u8, null), res.header("keep-alive"));
        // The proxy injected a response-side Via too.
        try testing.expect(std.mem.find(u8, res.header("via").?, "1.1 zig-libs") != null);
    }

    { // Streaming request + response body (large, outgrows every buffer).
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/echo", .{proxy_port});
        const payload = strRepeat("STREAM", 20_000); // 120 KB
        var res = try client.request(.post, url, .{ .body = payload });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, payload.len + 16);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings(payload, body);
    }

    { // An extension method is relayed as its token, body and all (Go).
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/echo", .{proxy_port});
        for ([_]?[]const u8{ "<propfind/>", null }) |payload| {
            var res = try client.request(.other, url, .{ .method_token = "PROPFIND", .body = payload });
            defer res.deinit();
            try testing.expectEqual(@as(u16, 200), res.status);
            try testing.expectEqualStrings("PROPFIND", res.header("x-saw-method").?);
            const body = try res.readAllAlloc(testing.allocator, 64);
            defer testing.allocator.free(body);
            try testing.expectEqualStrings(payload orelse "", body);
        }
    }

    { // CONNECT asks a reverse proxy for a tunnel: 501, nothing dialed.
        const addr = try net.IpAddress.parse("127.0.0.1", proxy_port);
        const s = try addr.connect(io, .{ .mode = .stream });
        defer s.close(io);
        var wbuf: [128]u8 = undefined;
        var sw = s.writer(io, &wbuf);
        try sw.interface.writeAll("CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n");
        try sw.interface.flush();
        var rbuf: [1024]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        const line = try sr.interface.takeDelimiterExclusive('\n');
        try testing.expectEqualStrings("HTTP/1.1 501 Not Implemented\r", line);
    }

    { // Dead upstream → 502 Bad Gateway.
        var dead_client = Client.init(io, testing.allocator, .{});
        defer dead_client.deinit();
        var dead_ph = try ProxyHandler.init(.{
            .client = &dead_client,
            // Port 1 is reserved/unbindable — connect refuses fast.
            .backend = .{ .host = "127.0.0.1", .port = 1 },
        });
        var dead_proxy = Server.init(io, testing.allocator, .{
            .handler = ProxyHandler.handler,
            .context = &dead_ph,
        });
        defer dead_proxy.deinit();
        dead_proxy.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const dt = try std.Thread.spawn(.{}, serveWrap, .{&dead_proxy});
        defer dt.join();
        defer dead_proxy.shutdown();
        const dp = dead_proxy.boundAddress().getPort();

        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/anything", .{dp});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 502), res.status);
        try testing.expect(std.mem.find(u8, res.header("via").?, "zig-libs") != null);
    }
}

// ── integration: a backend answer the proxy cannot relay ────────────────────

/// One response header block a `FatHeaderOrigin` answers with.
const HeaderShape = struct {
    /// How many `X-Fat-NNN` response headers.
    count: usize,
    /// Bytes in each of their values.
    value_len: usize,
};

/// An origin that answers with a header block of the caller's choosing —
/// including blocks past what `ResponseWriter` can hold. Faked at the socket
/// level (the same `net.Stream` + `h1.readHead` plumbing `Client` and
/// `Server` are built on) because a real `http.Server` origin *cannot*
/// produce one: its response writer has the very limits under test, so an
/// origin able to send these bytes is precisely what an `http.Server` is not.
///
/// The schedule is fixed up front and the thread returns when it runs out, so
/// the origin can never be left parked in `accept` waiting for a request the
/// test is not going to make.
const FatHeaderOrigin = struct {
    io: std.Io,
    listener: *net.Server,
    /// One shape per request, in order. Read only by this thread.
    shapes: []const HeaderShape,

    fn run(o: *FatHeaderOrigin) void {
        for (o.shapes) |shape| {
            const s = o.listener.accept(o.io) catch return;
            defer s.close(o.io);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = s.reader(o.io, &rbuf);
            var sw = s.writer(o.io, &wbuf);
            var head_buf: [4096]u8 = undefined;
            _ = h1.readHead(&sr.interface, &head_buf) catch return;

            var value: [1024]u8 = undefined;
            @memset(&value, 'v');
            const w = &sw.interface;
            // `Connection: close` so every request gets a fresh connection and
            // the accept count matches the request count exactly.
            w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n") catch return;
            for (0..shape.count) |i|
                w.print("X-Fat-{d:0>3}: {s}\r\n", .{ i, value[0..shape.value_len] }) catch return;
            w.writeAll("\r\nok") catch return;
            w.flush() catch return;
        }
    }
};

/// What one round trip through the proxy left behind, copied out before the
/// response is released.
///
/// All three round trips are captured BEFORE anything is asserted, on
/// purpose: a `try` that fired in the middle of the sequence would leave the
/// origin thread blocked in `accept` for a request that never comes, and the
/// deferred `join` would hang the suite instead of failing it.
const Relayed = struct {
    status: u16 = 0,
    body_buf: [160]u8 = undefined,
    body_len: usize = 0,
    /// Value length of the backend's first/last `X-Fat` header, null = the
    /// header did not reach the client.
    fat_first: ?usize = null,
    fat_last: ?usize = null,
    via_buf: [128]u8 = undefined,
    via_len: usize = 0,

    fn body(r: *const Relayed) []const u8 {
        return r.body_buf[0..r.body_len];
    }
    fn via(r: *const Relayed) []const u8 {
        return r.via_buf[0..r.via_len];
    }

    /// A failed request leaves `status` 0 rather than propagating — see the
    /// type doc.
    fn get(client: *Client, url: []const u8) Relayed {
        var r: Relayed = .{};
        var res = client.request(.get, url, .{}) catch return r;
        defer res.deinit();
        r.status = res.status;
        if (res.header("x-fat-000")) |v| r.fat_first = v.len;
        if (res.header("x-fat-007")) |v| r.fat_last = v.len;
        if (res.header("via")) |v| {
            r.via_len = @min(v.len, r.via_buf.len);
            @memcpy(r.via_buf[0..r.via_len], v[0..r.via_len]);
        }
        var w: std.Io.Writer = .fixed(&r.body_buf);
        _ = res.reader().streamRemaining(&w) catch {};
        r.body_len = w.buffered().len;
        return r;
    }
};

test "integration: a backend header set the proxy cannot relay answers 502, not a mutilated 200" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("fat-header origin listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const origin_port = listener.socket.address.getPort();

    var origin: FatHeaderOrigin = .{
        .io = io,
        .listener = &listener,
        .shapes = &.{
            // 1. Past the copied-header BYTE budget: 8 × (9 + 600) ≈ 4.9 KB
            //    of name+value against `header_copy_bytes` (4 KiB), while the
            //    field COUNT stays well inside `max_response_headers`.
            .{ .count = 8, .value_len = 600 },
            // 2. The mirror image: 40 fields, ~0.5 KB of bytes — over the
            //    count limit, nowhere near the byte one.
            .{ .count = 40, .value_len = 4 },
            // 3. Control: fat but relayable, inside both limits.
            .{ .count = 8, .value_len = 100 },
        },
    };
    const origin_thread = try std.Thread.spawn(.{}, FatHeaderOrigin.run, .{&origin});
    defer origin_thread.join();

    var proxy_client = Client.init(io, testing.allocator, .{});
    defer proxy_client.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .backend = .{ .host = "127.0.0.1", .port = origin_port },
    });
    var proxy = Server.init(io, testing.allocator, .{ .handler = ProxyHandler.handler, .context = &ph });
    defer proxy.deinit();
    proxy.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const proxy_thread = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer proxy_thread.join();
    defer proxy.shutdown();
    const proxy_port = proxy.boundAddress().getPort();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{proxy_port});

    const over_bytes = Relayed.get(&client, url);
    const over_count = Relayed.get(&client, url);
    const fits = Relayed.get(&client, url);

    // The item this pins: a backend header that will not fit is NOT dropped
    // behind the client's back. The old `catch {}` produced a 200 that looked
    // perfectly normal and was missing `X-Fat-005` onward.
    try testing.expectEqual(@as(u16, 502), over_bytes.status);
    try testing.expect(std.mem.find(u8, over_bytes.body(), "could not be relayed") != null);
    // Not even the fields that DID fit before the budget ran out ride along
    // on the 502 — `reset` drops the half-relayed set.
    try testing.expectEqual(@as(?usize, null), over_bytes.fat_first);
    try testing.expectEqual(@as(?usize, null), over_bytes.fat_last);
    // …and the hop that failed names itself.
    try testing.expect(std.mem.find(u8, over_bytes.via(), "zig-libs") != null);

    // Same answer when it is the field count rather than the byte budget.
    try testing.expectEqual(@as(u16, 502), over_count.status);
    try testing.expectEqual(@as(?usize, null), over_count.fat_first);

    // Control: a fat-but-relayable answer still goes through whole, so the
    // two 502s above are the limits talking and not the scaffold.
    try testing.expectEqual(@as(u16, 200), fits.status);
    try testing.expectEqual(@as(?usize, 100), fits.fat_first);
    try testing.expectEqual(@as(?usize, 100), fits.fat_last);
    try testing.expectEqualStrings("ok", fits.body());
}

// ── integration: a streaming response reaches the client as it is produced ──

/// An origin that answers each request with a chunked body in two halves and
/// holds the second back until the client behind the proxy has the first —
/// or until `wait_ms` runs out, which it records as "the first half was
/// stuck in the proxy". Faked at the socket level so the origin itself
/// flushes each half for certain.
const StreamingOrigin = struct {
    io: std.Io,
    listener: *net.Server,
    /// One response `Content-Type` per request, in order.
    content_types: []const []const u8,
    /// Set by the client once it has read the first half.
    got_first: std.atomic.Value(bool) = .init(false),
    /// Per request: did the client see the first half before the origin
    /// sent the second?
    in_time: [4]bool = @splat(false),
    const wait_ms = 2000;

    fn run(o: *StreamingOrigin) void {
        for (o.content_types, 0..) |ct, i| {
            const s = o.listener.accept(o.io) catch return;
            defer s.close(o.io);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [1024]u8 = undefined;
            var sr = s.reader(o.io, &rbuf);
            var sw = s.writer(o.io, &wbuf);
            var head_buf: [4096]u8 = undefined;
            _ = h1.readHead(&sr.interface, &head_buf) catch return;
            const w = &sw.interface;
            o.got_first.store(false, .release);
            w.print("HTTP/1.1 200 OK\r\nContent-Type: {s}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" ++
                "b\r\ndata: one\n\n\r\n", .{ct}) catch return;
            w.flush() catch return;
            var waited: usize = 0;
            while (!o.got_first.load(.acquire) and waited < wait_ms) : (waited += 5)
                o.io.sleep(.fromMilliseconds(5), .awake) catch return;
            o.in_time[i] = o.got_first.load(.acquire);
            w.writeAll("b\r\ndata: two\n\n\r\n0\r\n\r\n") catch return;
            w.flush() catch return;
        }
    }
};

/// One request through the proxy, signalling the origin once the first half
/// is in. Never fails the test itself (see `Relayed`): the origin thread
/// must always get its requests.
fn readStreamed(client: *Client, url: []const u8, origin: *StreamingOrigin, out: []u8) []const u8 {
    var res = client.request(.get, url, .{}) catch return "";
    defer res.deinit();
    // One `stream` per read: `readSliceShort` waits for a full buffer.
    var w: std.Io.Writer = .fixed(out);
    const r = res.reader();
    while (true) {
        _ = r.stream(&w, .unlimited) catch break;
        if (std.mem.find(u8, w.buffered(), "data: one\n\n") != null) origin.got_first.store(true, .release);
    }
    return w.buffered();
}

test "integration: a streaming response (SSE, or no declared length) is flushed through as it arrives" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("origin listen failed ({t})", .{err});
    defer listener.deinit(io);
    var origin: StreamingOrigin = .{
        .io = io,
        .listener = &listener,
        // Go's `flushInterval`: SSE by media type, anything of unknown length.
        .content_types = &.{ "text/event-stream; charset=utf-8", "application/x-ndjson" },
    };
    const origin_thread = try std.Thread.spawn(.{}, StreamingOrigin.run, .{&origin});
    defer origin_thread.join();

    var proxy_client = Client.init(io, testing.allocator, .{});
    defer proxy_client.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .backend = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort() },
    });
    var proxy = Server.init(io, testing.allocator, .{ .handler = ProxyHandler.handler, .context = &ph });
    defer proxy.deinit();
    proxy.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const proxy_thread = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer proxy_thread.join();
    defer proxy.shutdown();

    var client = Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{proxy.boundAddress().getPort()});
    var bufs: [2][64]u8 = undefined;
    const sse = readStreamed(&client, url, &origin, &bufs[0]);
    const ndjson = readStreamed(&client, url, &origin, &bufs[1]);

    try testing.expectEqualStrings("data: one\n\ndata: two\n\n", sse);
    try testing.expectEqualStrings("data: one\n\ndata: two\n\n", ndjson);
    try testing.expect(origin.in_time[0]);
    try testing.expect(origin.in_time[1]);
}

// ── integration: an upgrade (WebSocket-style) passes through ───────────────

/// A backend that switches to a toy `echo` protocol — or, on `/mismatch`, to
/// one nobody asked for — and echoes until the peer closes. Records the
/// request head it saw.
const EchoBackend = struct {
    io: std.Io,
    listener: *net.Server,
    n: usize,
    saw_upgrade: [2]bool = @splat(false),
    accepted: std.atomic.Value(usize) = .init(0),

    fn run(b: *EchoBackend) void {
        for (0..b.n) |i| b.one(i) catch {};
    }

    /// Dial whatever connections the test did not get to, so a failed
    /// assertion fails the test instead of hanging its `join`.
    fn release(b: *EchoBackend) void {
        const port = b.listener.socket.address.getPort();
        for (b.accepted.load(.acquire)..b.n) |_| {
            const addr = net.IpAddress.parse("127.0.0.1", port) catch return;
            const s = addr.connect(b.io, .{ .mode = .stream }) catch return;
            s.close(b.io);
        }
    }

    fn one(b: *EchoBackend, i: usize) !void {
        const s = try b.listener.accept(b.io);
        _ = b.accepted.fetchAdd(1, .release);
        defer s.close(b.io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var sr = s.reader(b.io, &rbuf);
        var sw = s.writer(b.io, &wbuf);
        var head_buf: [2048]u8 = undefined;
        const block = try h1.readHead(&sr.interface, &head_buf);
        const head = try h1.RequestHead.parse(block);
        b.saw_upgrade[i] = std.ascii.eqlIgnoreCase(head.header("upgrade") orelse "", "echo") and
            h1.tokenListContains(head.header("connection") orelse "", "upgrade");
        const w = &sw.interface;
        if (std.mem.startsWith(u8, block, "GET /mismatch")) {
            try w.writeAll("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n");
            return w.flush();
        }
        try w.writeAll("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\nX-Up: 1\r\nKeep-Alive: timeout=1\r\n\r\n");
        try w.flush();
        while (true) {
            _ = sr.interface.stream(w, .unlimited) catch return;
            try w.flush();
        }
    }
};

test "integration: an upgrade passes through — 101 relayed, bytes both ways, idle past the read timeout, ends when a side closes" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("echo backend listen failed ({t})", .{err});
    defer listener.deinit(io);
    var backend: EchoBackend = .{ .io = io, .listener = &listener, .n = 2 };
    const backend_thread = try std.Thread.spawn(.{}, EchoBackend.run, .{&backend});
    defer backend_thread.join();
    defer backend.release();

    var proxy_client = Client.init(io, testing.allocator, .{});
    defer proxy_client.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .backend = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort() },
    });
    // A short per-read stall timeout: the upgraded connection must outlive it.
    var proxy = Server.init(io, testing.allocator, .{ .handler = ProxyHandler.handler, .context = &ph, .read_timeout_ms = 200 });
    defer proxy.deinit();
    proxy.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const proxy_thread = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer proxy_thread.join();
    defer proxy.shutdown();
    const front = try net.IpAddress.parse("127.0.0.1", proxy.boundAddress().getPort());

    { // The switch, and an echo both ways.
        const s = try front.connect(io, .{ .mode = .stream });
        defer s.close(io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        var sw = s.writer(io, &wbuf);
        // "hello" rides right behind the request head.
        try sw.interface.writeAll("GET /ws HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\nhello");
        try sw.interface.flush();
        var head_buf: [1024]u8 = undefined;
        const head = try h1.readHead(&sr.interface, &head_buf);
        try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 101 "));
        const parsed = try h1.ResponseHead.parse(head);
        try testing.expectEqualStrings("echo", parsed.header("upgrade").?);
        try testing.expect(h1.tokenListContains(parsed.header("connection").?, "upgrade"));
        try testing.expectEqualStrings("1", parsed.header("x-up").?); // end-to-end field relayed
        try testing.expectEqual(@as(?[]const u8, null), parsed.header("keep-alive")); // hop-by-hop dropped
        try testing.expect(std.mem.find(u8, parsed.header("via").?, "zig-libs") != null);
        var got: [5]u8 = undefined;
        try sr.interface.readSliceAll(&got);
        try testing.expectEqualStrings("hello", &got);
        // Idle for twice the proxy's read timeout: HTTP timeouts no longer apply.
        try io.sleep(.fromMilliseconds(400), .awake);
        try sw.interface.writeAll("world");
        try sw.interface.flush();
        try sr.interface.readSliceAll(&got);
        try testing.expectEqualStrings("world", &got);
        // Our half-close reaches the backend, which closes; so does the proxy.
        try s.shutdown(io, .send);
        try testing.expectError(error.EndOfStream, sr.interface.takeByte());
    }
    { // The backend switches to a protocol nobody asked for: 502.
        var client = Client.init(io, testing.allocator, .{});
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/mismatch", .{proxy.boundAddress().getPort()});
        var res = try client.request(.get, url, .{ .headers = &.{
            .{ .name = "Connection", .value = "Upgrade" },
            .{ .name = "Upgrade", .value = "echo" },
        } });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 502), res.status);
    }
    try testing.expect(backend.saw_upgrade[0]);
    try testing.expect(backend.saw_upgrade[1]);
}

// ── integration: h1 proxy forwarding over h2c to an HTTP/2 backend ──────────

/// One concurrent client hitting the proxy — used to prove many clients
/// share the ONE upstream h2 connection.
const H2Worker = struct {
    io: std.Io,
    port: u16,
    ok: bool = false,

    fn run(w: *H2Worker) void {
        var client = Client.init(w.io, testing.allocator, .{});
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const url = std.mem.print(&url_buf, "http://127.0.0.1:{d}/reflect", .{w.port}) catch return;
        var res = client.request(.get, url, .{}) catch return;
        defer res.deinit();
        if (res.status != 200) return;
        const body = res.readAllAlloc(testing.allocator, 64) catch return;
        defer testing.allocator.free(body);
        w.ok = std.mem.eql(u8, body, "reflected");
    }
};

test "integration: reverse proxy forwards over h2c to an HTTP/2 backend (multiplex + reuse)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // h2c backend — the SAME `originHandler` serves h1 and h2 (proof the
    // translation is protocol-agnostic).
    var backend = Server.init(io, gpa, .{ .handler = originHandler, .enable_h2c = true });
    defer backend.deinit();
    backend.bind() catch |err| {
        return testkit.loopbackSkip("h2 backend bind failed ({t})", .{err});
    };
    const bt = try std.Thread.spawn(.{}, serveWrap, .{&backend});
    defer bt.join();
    defer backend.shutdown();
    const backend_port = backend.boundAddress().getPort();

    // h2 upstream pool + an h1 proxy that forwards to the backend over h2c.
    var proxy_client = Client.init(io, gpa, .{});
    defer proxy_client.deinit();
    var up = http.h2_upstream.Pool.init(gpa, .{ .client = &proxy_client });
    defer up.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .h2_upstream = &up,
        .backend = .{ .host = "127.0.0.1", .port = backend_port, .protocol = .h2c },
    });
    var proxy = Server.init(io, gpa, .{ .handler = ProxyHandler.handler, .context = &ph });
    defer proxy.deinit();
    proxy.bind() catch |err| {
        return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
    };
    const pt = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer pt.join();
    defer proxy.shutdown();
    const proxy_port = proxy.boundAddress().getPort();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;

    { // GET /reflect: forwarding headers injected, hop-by-hop stripped — over h2.
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/reflect", .{proxy_port});
        var res = try client.request(.get, url, .{
            .headers = &.{
                .{ .name = "X-Keep", .value = "kept" }, // end-to-end → forwarded
                .{ .name = "Proxy-Authorization", .value = "secret" }, // Proxy-* → stripped
            },
        });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("reflected", body);
        // Forwarding headers the h2 backend saw:
        try testing.expectEqualStrings("127.0.0.1", res.header("x-saw-xff").?);
        try testing.expectEqualStrings("http", res.header("x-saw-proto").?);
        try testing.expect(std.mem.find(u8, res.header("x-saw-via").?, "1.1 zig-libs") != null);
        try testing.expectEqualStrings("kept", res.header("x-saw-keep").?);
        // Hop-by-hop request header stripped before the backend.
        try testing.expectEqualStrings("none", res.header("x-saw-proxyauth").?);
        // Response-side Via injected; backend's hop-by-hop Keep-Alive stripped.
        try testing.expect(std.mem.find(u8, res.header("via").?, "1.1 zig-libs") != null);
        try testing.expectEqual(@as(?[]const u8, null), res.header("keep-alive"));
    }

    { // A trailer section from the h2 backend reaches the h1 client.
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/trailers", .{proxy_port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("body with trailers", body);
        try testing.expectEqualStrings("ab12", res.trailer("x-sum").?);
        try testing.expectEqualStrings("18", res.trailer("x-count").?);
    }

    { // POST /echo, large body → exercises h2 send-side flow control.
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/echo", .{proxy_port});
        const payload = strRepeat("H2PROXY", 20_000); // ~140 KB, past the 64 KiB window
        var res = try client.request(.post, url, .{ .body = payload });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(gpa, payload.len + 16);
        defer gpa.free(body);
        try testing.expectEqualStrings(payload, body);
    }

    // Every request so far went over the ONE shared upstream connection.
    try testing.expectEqual(@as(usize, 1), up.dialCount());

    { // Concurrent clients → still one shared upstream connection.
        var workers: [3]H2Worker = undefined;
        var threads: [3]std.Thread = undefined;
        for (&workers) |*w| w.* = .{ .io = io, .port = proxy_port };
        for (&threads, &workers) |*t, *w| t.* = try std.Thread.spawn(.{}, H2Worker.run, .{w});
        for (&threads) |t| t.join();
        for (workers) |w| try testing.expect(w.ok);
    }
    try testing.expectEqual(@as(usize, 1), up.dialCount());
}

/// h2c backend for the `relayFailed` test below: answers with `count`
/// response headers of `value_len` bytes each, both taken from the request
/// path (`/fat/{count}/{value_len}`).
///
/// Unlike the h1 side, this is a REAL `http.Server` rather than a socket-level
/// fake. `FatHeaderOrigin` had to be a fake because an `http.Server` cannot
/// overrun the byte budget under test — but it can overrun the FIELD COUNT
/// one, because the proxy's table is strictly larger than the backend's: the
/// backend's `Date`/`Server`/`Content-Length` are managed fields that never
/// occupy a slot in ITS table, yet arrive at the proxy as ordinary response
/// headers that do occupy one — and the proxy adds its own `Via` on top. So a
/// backend answering with a table it can just hold produces one the proxy
/// cannot, and that is the door into the h2 arm of `relayFailed`.
fn fatH2OriginHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    var it = std.mem.tokenizeScalar(u8, req.path, '/');
    _ = it.next(); // "fat"
    const count = try std.fmt.parseInt(usize, it.next() orelse "0", 10);
    const value_len = try std.fmt.parseInt(usize, it.next() orelse "0", 10);
    var value: [256]u8 = undefined;
    @memset(&value, 'v');
    var name_buf: [16]u8 = undefined;
    for (0..count) |i| {
        const name = try std.mem.print(&name_buf, "X-Fat-{d:0>3}", .{i});
        try rw.setHeader(name, value[0..value_len]);
    }
    try rw.writeAll("ok");
}

test "integration: an h2 backend header set the proxy cannot relay answers 502, not a mutilated 200" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var backend = Server.init(io, gpa, .{ .handler = fatH2OriginHandler, .enable_h2c = true });
    defer backend.deinit();
    backend.bind() catch |err| {
        return testkit.loopbackSkip("h2 fat backend bind failed ({t})", .{err});
    };
    const bt = try std.Thread.spawn(.{}, serveWrap, .{&backend});
    defer bt.join();
    defer backend.shutdown();
    const backend_port = backend.boundAddress().getPort();

    var proxy_client = Client.init(io, gpa, .{});
    defer proxy_client.deinit();
    var up = http.h2_upstream.Pool.init(gpa, .{ .client = &proxy_client });
    defer up.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .h2_upstream = &up,
        .backend = .{ .host = "127.0.0.1", .port = backend_port, .protocol = .h2c },
    });
    var proxy = Server.init(io, gpa, .{ .handler = ProxyHandler.handler, .context = &ph });
    defer proxy.deinit();
    proxy.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const pt = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer pt.join();
    defer proxy.shutdown();
    const proxy_port = proxy.boundAddress().getPort();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;

    // 32 fields is exactly what the backend's own table holds; the proxy needs
    // those 32 plus `Via` (plus the backend's now-ordinary `Date`/`Server`),
    // so `max_response_headers` is overrun no matter how those two are handled.
    const over_url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/fat/32/4", .{proxy_port});
    const over_count = Relayed.get(&client, over_url);
    var url_buf2: [64]u8 = undefined;
    const fits_url = try std.mem.print(&url_buf2, "http://127.0.0.1:{d}/fat/8/100", .{proxy_port});
    const fits = Relayed.get(&client, fits_url);

    // The h1 arm of this claim is pinned by the `FatHeaderOrigin` test above.
    // This is the second instance, and it is a separate function body
    // (`forwardH2`) with its own relay loop and its own `relayFailed` calls
    // (`:347`, `:350`, `:351`) — code-identical in shape is not evidence.
    try testing.expectEqual(@as(u16, 502), over_count.status);
    try testing.expect(std.mem.find(u8, over_count.body(), "could not be relayed") != null);
    // `reset` ran on the h2 path too: not even the fields that fit ride along.
    try testing.expectEqual(@as(?usize, null), over_count.fat_first);
    try testing.expectEqual(@as(?usize, null), over_count.fat_last);
    try testing.expect(std.mem.find(u8, over_count.via(), "zig-libs") != null);

    // Control: a fat-but-relayable h2 answer goes through whole, so the 502 is
    // the limit talking and not the h2 scaffold failing for its own reasons.
    try testing.expectEqual(@as(u16, 200), fits.status);
    try testing.expectEqual(@as(?usize, 100), fits.fat_first);
    try testing.expectEqual(@as(?usize, 100), fits.fat_last);
    try testing.expectEqualStrings("ok", fits.body());
}

// ── integration: the h2c → h1 request-smuggling seam (A1 G1) ────────────────

/// A backend that is not an `http.Server` on purpose: it records the raw
/// bytes the proxy puts on its wire — the only place the smuggled second
/// request could be observed — and answers 200 to whatever it got. One
/// accept per entry in `expected`, so the thread can never be left parked
/// in `accept` for a connection the proxy was right not to make.
const RawBackend = struct {
    io: std.Io,
    listener: *net.Server,
    /// Everything received, across all accepted connections, in order.
    buf: [8192]u8 = undefined,
    len: usize = 0,
    accepts: usize,

    fn run(b: *RawBackend) void {
        for (0..b.accepts) |_| {
            const s = b.listener.accept(b.io) catch return;
            defer s.close(b.io);
            var rbuf: [8192]u8 = undefined;
            var wbuf: [256]u8 = undefined;
            var sr = s.reader(b.io, &rbuf);
            var sw = s.writer(b.io, &wbuf);
            const start = b.len;
            while (b.len < b.buf.len) {
                const avail = sr.interface.peekGreedy(1) catch break;
                const take = @min(avail.len, b.buf.len - b.len);
                @memcpy(b.buf[b.len..][0..take], avail[0..take]);
                b.len += take;
                sr.interface.toss(take);
                if (std.mem.find(u8, b.buf[start..b.len], "\r\n\r\n") != null) break;
            }
            sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch {};
            sw.interface.flush() catch {};
        }
    }
};

/// The attacker's side: a bare `h2.Connection` driven over a socket, so the
/// request head can carry bytes `Client.connectH2c` now refuses to frame.
const RawH2Peer = struct {
    gpa: std.mem.Allocator,
    conn: h2.Connection,
    wire: std.ArrayList(u8) = .empty,
    events: std.ArrayList(h2.Event) = .empty,
    /// Per stream: the reset code, or the `:status`, whichever arrived.
    rst: std.AutoArrayHashMapUnmanaged(u31, h2.ErrorCode) = .empty,
    status: std.AutoArrayHashMapUnmanaged(u31, u16) = .empty,
    ended: std.AutoArrayHashMapUnmanaged(u31, void) = .empty,
    /// The ones whose head carried END_STREAM.
    head_ended: std.AutoArrayHashMapUnmanaged(u31, void) = .empty,
    /// Octets of DATA, of all streams.
    octets: usize = 0,

    fn deinit(p: *RawH2Peer) void {
        p.head_ended.deinit(p.gpa);
        p.ended.deinit(p.gpa);
        p.status.deinit(p.gpa);
        p.rst.deinit(p.gpa);
        p.events.deinit(p.gpa);
        p.wire.deinit(p.gpa);
        p.conn.deinit();
    }

    fn flush(p: *RawH2Peer, w: *std.Io.Writer) !void {
        if (p.wire.items.len == 0) return;
        try w.writeAll(p.wire.items);
        try w.flush();
        p.wire.clearRetainingCapacity();
    }

    fn pump(p: *RawH2Peer, r: *std.Io.Reader) !void {
        _ = try r.peekGreedy(1);
        const bytes = r.buffered();
        try p.conn.recv(bytes, &p.wire, &p.events);
        r.toss(bytes.len);
        for (p.events.items) |*ev| {
            switch (ev.*) {
                .headers => |*hd| {
                    for (hd.headers.fields) |f| {
                        if (std.mem.eql(u8, f.name, ":status"))
                            try p.status.put(p.gpa, hd.stream_id, std.fmt.parseInt(u16, f.value, 10) catch 0);
                    }
                    if (hd.end_stream) {
                        try p.ended.put(p.gpa, hd.stream_id, {});
                        try p.head_ended.put(p.gpa, hd.stream_id, {});
                    }
                },
                .data => |d| {
                    p.octets += d.data.len;
                    if (d.end_stream) try p.ended.put(p.gpa, d.stream_id, {});
                },
                .stream_reset => |rs| {
                    try p.rst.put(p.gpa, rs.stream_id, rs.code);
                    try p.ended.put(p.gpa, rs.stream_id, {});
                },
                else => {},
            }
            ev.deinit(p.gpa);
        }
        p.events.clearRetainingCapacity();
    }
};

test "integration: an h2c :path/:authority carrying CR/LF or SP never becomes a second request on the h1 backend's wire (A1 G1)" {
    // Measured 2026-09-04 (`A1/repro/http/client/probe3.zig`): with
    // `enable_h2c`, a `:path` of
    // `/a\r\nX-Path-Injected: yes\r\nContent-Length: 0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n`
    // reached the backend as exactly that — a complete second request —
    // and the unauthenticated h2c client got 200 for it. Three guards were
    // missing (h2 §8.2.1 field validity, the h2 `:path` guard, and the
    // client's own line discipline); this test stands on the composition,
    // at the one place the attack is observable: the backend's wire.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("raw backend listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    // Exactly ONE backend connection is expected: the control request. If a
    // malformed request were forwarded the count would be higher — and the
    // extra bytes would be in `backend.buf` — so the backend accepts once
    // and the assertions below read what that one connection carried.
    var backend: RawBackend = .{ .io = io, .listener = &listener, .accepts = 1 };
    const backend_port = listener.socket.address.getPort();
    const bt = try std.Thread.spawn(.{}, RawBackend.run, .{&backend});

    var proxy_client = Client.init(io, gpa, .{ .pool = .{ .enabled = false } });
    defer proxy_client.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .backend = .{ .host = "127.0.0.1", .port = backend_port },
    });
    var proxy = Server.init(io, gpa, .{
        .handler = ProxyHandler.handler,
        .context = &ph,
        .enable_h2c = true,
    });
    defer proxy.deinit();
    proxy.bind() catch |err| {
        bt.join();
        return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
    };
    const pt = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer pt.join();
    defer proxy.shutdown();

    const stream = proxy.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        bt.join();
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [8192]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var peer: RawH2Peer = .{ .gpa = gpa, .conn = .init(gpa, .client, .{}) };
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const smuggle = "/a\r\nX-Path-Injected: yes\r\nContent-Length: 0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n";
    const attacks = [_][2][]const u8{
        .{ smuggle, "front.example" }, // A: CRLF in :path — the full second request
        .{ "/front", "front.example\r\nX-Authority-Injected: yes" }, // B: CRLF in :authority
        .{ "/a HTTP/1.1", "front.example" }, // C: SP in :path — request-line confusion
    };
    var attack_sids: [attacks.len]u31 = undefined;
    for (attacks, 0..) |a, i| {
        attack_sids[i] = try peer.conn.startStream(&peer.wire, &.{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":path", .value = a[0] },
            .{ .name = ":authority", .value = a[1] },
        }, true);
    }
    // Control: the benign neighbour, forwarded and answered normally.
    const sid_control = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/front" },
        .{ .name = ":authority", .value = "front.example" },
    }, true);
    try peer.flush(&sw.interface);

    var all_ended = false;
    while (!all_ended) {
        try peer.pump(&sr.interface);
        try peer.flush(&sw.interface); // SETTINGS ACKs, window updates
        all_ended = peer.ended.contains(sid_control);
        for (attack_sids) |sid| all_ended = all_ended and peer.ended.contains(sid);
    }
    bt.join();

    for (attack_sids) |sid| {
        try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.rst.get(sid));
        try testing.expectEqual(@as(?u16, null), peer.status.get(sid));
    }
    try testing.expectEqual(@as(?u16, 200), peer.status.get(sid_control));

    const seen = backend.buf[0..backend.len];
    try testing.expect(std.mem.startsWith(u8, seen, "GET /front HTTP/1.1\r\n"));
    // One request line on the backend's wire, and none of the injected bytes.
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, seen, "HTTP/1.1\r\n"));
    try testing.expectEqual(@as(?usize, null), std.mem.find(u8, seen, "GET /admin"));
    try testing.expectEqual(@as(?usize, null), std.mem.find(u8, seen, "X-Path-Injected"));
    try testing.expectEqual(@as(?usize, null), std.mem.find(u8, seen, "X-Authority-Injected"));
}

test "integration: h2c backend unreachable → 502 Bad Gateway" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var proxy_client = Client.init(io, gpa, .{});
    defer proxy_client.deinit();
    var up = http.h2_upstream.Pool.init(gpa, .{ .client = &proxy_client });
    defer up.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .h2_upstream = &up,
        // Port 1 is unbindable — the h2c dial refuses fast.
        .backend = .{ .host = "127.0.0.1", .port = 1, .protocol = .h2c },
    });
    var proxy = Server.init(io, gpa, .{ .handler = ProxyHandler.handler, .context = &ph });
    defer proxy.deinit();
    proxy.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const pt = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer pt.join();
    defer proxy.shutdown();
    const proxy_port = proxy.boundAddress().getPort();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/x", .{proxy_port});
    var res = try client.request(.get, url, .{});
    defer res.deinit();
    try testing.expectEqual(@as(u16, 502), res.status);
    try testing.expect(std.mem.find(u8, res.header("via").?, "zig-libs") != null);
}

// ── fuzz: a backend response head through the relay ─────────────────────────
//
// `relayHead` is where a backend's header section becomes ours: hop-by-hop
// stripping over arbitrary `Connection` token lists, repeated fields joined.
// The harness checks the property that matters on top of "no panic": no
// field the backend made hop-by-hop reaches the client.

const seed = testkit.fuzz.seed;
const fz = @import("fuzz_test.zig");
const RelayMark = fz.Marker(enum { rejected, relayed, refused, dropped, joined });

/// Header lines (CRLF-separated, no status line, no final blank line).
const relay_seeds = [_][]const u8{
    seed("Content-Type: text/plain\r\nX-A: 1\r\nX-A: 2"),
    seed("Connection: X-Secret, keep-alive\r\nX-Secret: 1\r\nKeep-Alive: timeout=5"),
    seed("connection: x-a\r\nConnection: X-B\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3"),
    seed("Proxy-Authenticate: Basic\r\nProxy-Foo: x\r\nTE: trailers\r\nUpgrade: h2c"),
    seed("Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nVia: 1.1 other"),
    seed("Connection: ,,Content-Type,\r\nContent-Type: text/html\r\nContent-Length: 2"),
    seed("Transfer-Encoding: chunked\r\nTrailer: X-T\r\nX-T: 1"),
    seed("Connection: X-A\r\nX-A: 1\r\nX-a: 2\r\nx-A: 3"),
    seed(many_fields), // more fields than the writer holds: the relay refuses
};

const many_fields = blk: {
    var s: []const u8 = "";
    for (0..40) |i| s = s ++ std.fmt.comptimePrint("X{d}: 1\r\n", .{i});
    break :blk s[0 .. s.len - 2];
};

test "fuzz: relayHead never panics, never relays a hop-by-hop field" {
    try testing.fuzz({}, fuzzRelaySmith, .{ .corpus = &relay_seeds });
}

test "fuzz driver: HTTP_FUZZ (proxy relay)" {
    try fz.fuzz_driver.run(fuzzRelay, .{ .prefix = "HTTP_FUZZ", .name = "http-proxy-relay" });
}

test "fuzz harness: proxy relay, 300 seeds, reaches every outcome" {
    try RelayMark.reach(fuzzRelay, "http-proxy-relay", 300);
}

fn fuzzRelaySmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzRelay, smith, script[0..n]);
}

fn fuzzRelay(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var lines: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &lines, &relay_seeds);
    var raw: [600]u8 = undefined;
    const block = std.mem.print(&raw, "HTTP/1.1 200 OK\r\n{s}\r\n\r\n", .{lines[0..len]}) catch unreachable;
    const head = h1.ResponseHead.parse(block) catch return RelayMark.mark(.rejected);

    var out_buf: [2048]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    relayHead(&rw, head) catch return RelayMark.mark(.refused);
    RelayMark.mark(.relayed);

    // No field the backend made hop-by-hop is on our response.
    var it = head.iterate();
    while (it.next()) |e| {
        const hop = isHopByHop(e.name, null) or connectionLists(head.iterate(), e.name) or
            std.ascii.eqlIgnoreCase(e.name, "via");
        const got = rw.getHeader(e.name);
        if (hop) {
            // Managed names (`Connection`, framing) never read back anyway.
            if (got != null) return error.HopByHopRelayed;
            RelayMark.mark(.dropped);
        }
    }
    // Only `Set-Cookie` may repeat: any other repeated field is one joined line.
    for (rw.headers[0..rw.headers_len], 0..) |a, i| for (rw.headers[0..i]) |b| {
        if (std.ascii.eqlIgnoreCase(a.name, b.name) and !std.ascii.eqlIgnoreCase(a.name, "set-cookie"))
            return error.FieldNotJoined;
    };
    var repeated = false;
    var names = head.iterate();
    while (names.next()) |e| {
        var count: usize = 0;
        var again = head.iterate();
        while (again.next()) |f| count += @intFromBool(std.ascii.eqlIgnoreCase(e.name, f.name));
        if (count > 1 and rw.getHeader(e.name) != null) repeated = true;
    }
    if (repeated) RelayMark.mark(.joined);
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

test "re-audit 2026-10-28: proxy finalStatus bounds" {
    try testing.expect(!ProxyHandler.finalStatus(0));
    try testing.expect(!ProxyHandler.finalStatus(100));
    try testing.expect(!ProxyHandler.finalStatus(101));
    try testing.expect(!ProxyHandler.finalStatus(199));
    try testing.expect(ProxyHandler.finalStatus(200));
    try testing.expect(ProxyHandler.finalStatus(599));
    try testing.expect(!ProxyHandler.finalStatus(600));
    try testing.expect(!ProxyHandler.finalStatus(999));
}

fn reAuditStatusOrigin(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/600")) {
        rw.setStatus(600);
        try rw.writeAll("x");
    } else if (std.mem.eql(u8, req.path, "/big")) {
        try rw.writeAll(strRepeat("a", 1000));
    } else {
        try rw.writeAll("ok");
    }
}

/// One GET through a proxy in front of `reAuditStatusOrigin`; the proxy's
/// answer status (0 when the request itself failed).
fn reAuditProxyGet(use_h2: bool, h2_cap: usize, path: []const u8) !u16 {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var backend = Server.init(io, gpa, .{ .handler = reAuditStatusOrigin, .enable_h2c = use_h2 });
    defer backend.deinit();
    backend.bind() catch |err| return testkit.loopbackSkip("backend bind failed ({t})", .{err});
    const bt = try std.Thread.spawn(.{}, serveWrap, .{&backend});
    defer bt.join();
    defer backend.shutdown();
    const backend_port = backend.boundAddress().getPort();

    var proxy_client = Client.init(io, gpa, .{});
    defer proxy_client.deinit();
    var up = http.h2_upstream.Pool.init(gpa, .{ .client = &proxy_client });
    defer up.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .h2_upstream = if (use_h2) &up else null,
        .h2_max_body_bytes = h2_cap,
        .backend = .{ .host = "127.0.0.1", .port = backend_port, .protocol = if (use_h2) .h2c else .http1 },
    });
    var proxy = Server.init(io, gpa, .{ .handler = ProxyHandler.handler, .context = &ph });
    defer proxy.deinit();
    proxy.bind() catch |err| return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
    const pt = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer pt.join();
    defer proxy.shutdown();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}{s}", .{ proxy.boundAddress().getPort(), path });
    var res = client.request(.get, url, .{}) catch return 0;
    defer res.deinit();
    return res.status;
}

test "re-audit 2026-10-28: proxy h1 backend answering status 600 is a 502, not relayed" {
    try testing.expectEqual(@as(u16, 200), try reAuditProxyGet(false, 1 << 20, "/ok"));
    try testing.expectEqual(@as(u16, 502), try reAuditProxyGet(false, 1 << 20, "/600"));
}

test "re-audit 2026-10-28: proxy h2 backend answering status 600 is a 502, not relayed" {
    try testing.expectEqual(@as(u16, 200), try reAuditProxyGet(true, 1 << 20, "/ok"));
    try testing.expectEqual(@as(u16, 502), try reAuditProxyGet(true, 1 << 20, "/600"));
}

test "re-audit 2026-10-28: proxy h2 response body is capped by Config.h2_max_body_bytes" {
    try testing.expectEqual(@as(u16, 200), try reAuditProxyGet(true, 1 << 20, "/big"));
    try testing.expectEqual(@as(u16, 502), try reAuditProxyGet(true, 16, "/big"));
}

// ── whole-module mutation run 2026-11-06: tests the schemata asked for ──────

test "Headers: get is case-insensitive and first-match, add refuses past its storage, set replaces" {
    var store: [3]http.Header = undefined;
    var h: Headers = .{ .store = &store };
    try testing.expectEqual(@as(?[]const u8, null), h.get("x"));
    try h.add("X-One", "1");
    try h.add("x-one", "2");
    try testing.expectEqualStrings("1", h.get("X-ONE").?);
    try h.add("Y", "3");
    try testing.expectError(error.TooManyHeaders, h.add("Z", "4"));
    try testing.expectEqual(@as(usize, 3), h.slice().len);
    try testing.expectError(error.TooManyHeaders, h.set("Z", "4"));
    try h.set("x-one", "9"); // two lines out, one in
    try testing.expectEqual(@as(usize, 2), h.slice().len);
    try testing.expectEqualStrings("9", h.get("X-One").?);
}

test "buildAuthority: IPv6 brackets, and the port only when it is not the protocol's default" {
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings("10.0.0.1", try buildAuthority(&buf, .{ .host = "10.0.0.1", .port = 80 }));
    try testing.expectEqualStrings("10.0.0.1:8080", try buildAuthority(&buf, .{ .host = "10.0.0.1", .port = 8080 }));
    try testing.expectEqualStrings("10.0.0.1:443", try buildAuthority(&buf, .{ .host = "10.0.0.1", .port = 443 })); // h1: 443 is not default
    try testing.expectEqualStrings("10.0.0.1:80", try buildAuthority(&buf, .{ .host = "10.0.0.1", .port = 80, .protocol = .h2 })); // h2: 80 is not default
    try testing.expectEqualStrings("10.0.0.1", try buildAuthority(&buf, .{ .host = "10.0.0.1", .port = 443, .protocol = .h2 }));
    try testing.expectEqualStrings("[2001:db8::1]", try buildAuthority(&buf, .{ .host = "2001:db8::1", .port = 80 }));
    try testing.expectEqualStrings("[::1]:8443", try buildAuthority(&buf, .{ .host = "::1", .port = 8443, .protocol = .h2 }));
    var tiny: [4]u8 = undefined;
    try testing.expectError(error.Overflow, buildAuthority(&tiny, .{ .host = "10.0.0.1", .port = 80 }));
}

test "originForm and buildTarget: a rewritten path must stay one request-line token" {
    try testing.expect(originForm("/a/b", "x=1"));
    try testing.expect(originForm("/", ""));
    try testing.expect(!originForm("", ""));
    try testing.expect(!originForm("a", ""));
    try testing.expect(!originForm("/a b", ""));
    try testing.expect(!originForm("/a\x00", ""));
    try testing.expect(!originForm("/a\x1f", ""));
    try testing.expect(!originForm("/a\x7f", ""));
    try testing.expect(!originForm("/a#frag", ""));
    try testing.expect(!originForm("/a", "q=1 2"));
    try testing.expect(!originForm("/a", "q\r\nX: y"));
    try testing.expect(!originForm("/a", "q#f"));
    try testing.expect(originForm("/\x21~\x80", "\x21")); // 0x21 is the first allowed byte
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("/p?q=1", try buildTarget(&buf, "/p", "q=1"));
    try testing.expectEqualStrings("/p", try buildTarget(&buf, "/p", ""));
    var tiny: [3]u8 = undefined;
    try testing.expectError(error.Overflow, buildTarget(&tiny, "/p", "q=1"));
    try testing.expectError(error.Overflow, buildTarget(&tiny, "/pppp", ""));
}

test "ProxyHandler.init refuses a config with neither backend nor selector (2026-11-07)" {
    var client: Client = undefined;
    try testing.expectError(error.InvalidConfig, ProxyHandler.init(.{ .client = &client }));
    _ = try ProxyHandler.init(.{ .client = &client, .backend = .{ .host = "127.0.0.1", .port = 1 } });
}

// ── whole-module mutation run, wave 2 (REST): the proxy's socket-level paths ─
//
// A raw TCP backend that records the request head the proxy put on its wire
// and answers a canned reply, in front of a proxy served socket-free
// (`httptest.record`, a fake `peer` when asked) or over a real socket. What
// the backend SAW is the observable of every forwarding rule below.

const httptest = http.httptest;

const hop_ok_reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

const ScriptBackend = struct {
    io: std.Io,
    listener: *net.Server,
    reply: []const u8,
    buf: [16384]u8 = undefined,
    len: usize = 0,
    accepted: std.atomic.Value(bool) = .init(false),

    fn run(b: *ScriptBackend) void {
        const s = b.listener.accept(b.io) catch return;
        defer s.close(b.io);
        b.accepted.store(true, .release);
        var rbuf: [16384]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = s.reader(b.io, &rbuf);
        var sw = s.writer(b.io, &wbuf);
        while (b.len < b.buf.len) {
            const avail = sr.interface.peekGreedy(1) catch break;
            const take = @min(avail.len, b.buf.len - b.len);
            @memcpy(b.buf[b.len..][0..take], avail[0..take]);
            b.len += take;
            sr.interface.toss(take);
            if (std.mem.find(u8, b.buf[0..b.len], "\r\n\r\n") != null) break;
        }
        sw.interface.writeAll(b.reply) catch {};
        sw.interface.flush() catch {};
    }

    /// Let a thread parked in `accept` go when the proxy never dialed.
    fn release(b: *ScriptBackend) void {
        if (b.accepted.load(.acquire)) return;
        if (b.listener.socket.address.connect(b.io, .{ .mode = .stream })) |s| s.close(b.io) else |_| {}
    }
};

const HopOut = struct {
    rec: httptest.Recording = undefined,
    seen: [16384]u8 = undefined,
    seen_len: usize = 0,

    fn seenBytes(o: *const HopOut) []const u8 {
        return o.seen[0..o.seen_len];
    }
};

const FreeHop = struct {
    wire: []const u8,
    reply: []const u8 = hop_ok_reply,
    rewrite: ?Rewrite = null,
    modify_response: ?ModifyResponse = null,
    error_handler: ?ErrorHandler = null,
    on_error: ?Server.ErrorFn = null,
    on_error_ctx: ?*anyopaque = null,
    peer: ?net.IpAddress = null,
    client_gpa: ?std.mem.Allocator = null,
    early_data: bool = false,
    alt_svc: ?[]const u8 = null,
    max_decompressed_request_bytes: usize = 0,
};

/// `h.wire` through a socket-free proxy in front of a `ScriptBackend`.
fn freeHop(out: *HopOut, h: FreeHop) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("backend listen failed ({t})", .{err});
    defer listener.deinit(io);
    var backend: ScriptBackend = .{ .io = io, .listener = &listener, .reply = h.reply };
    const bt = try std.Thread.spawn(.{}, ScriptBackend.run, .{&backend});
    var proxy_client = Client.init(io, h.client_gpa orelse gpa, .{ .pool = .{ .enabled = false } });
    defer proxy_client.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .backend = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort() },
        .rewrite = h.rewrite,
        .modify_response = h.modify_response,
        .error_handler = h.error_handler,
    });
    const rec = httptest.record(gpa, .{
        .handler = ProxyHandler.handler,
        .context = &ph,
        .server_name = null,
        .peer = h.peer,
        .on_error = h.on_error,
        .on_error_ctx = h.on_error_ctx,
        .early_data = h.early_data,
        .alt_svc = h.alt_svc,
        .max_decompressed_request_bytes = h.max_decompressed_request_bytes,
    }, h.wire, .{});
    backend.release();
    bt.join();
    out.seen_len = backend.len;
    @memcpy(out.seen[0..backend.len], backend.buf[0..backend.len]);
    out.rec = try rec;
}

/// `wire` through a proxy on a real socket (`Request.control` is set, so an
/// upgrade can be carried); only what the backend saw is returned.
fn socketHop(out: *HopOut, wire: []const u8) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("backend listen failed ({t})", .{err});
    defer listener.deinit(io);
    var backend: ScriptBackend = .{ .io = io, .listener = &listener, .reply = hop_ok_reply };
    var proxy_client = Client.init(io, gpa, .{ .pool = .{ .enabled = false } });
    defer proxy_client.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .backend = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort() },
    });
    var proxy = Server.init(io, gpa, .{ .handler = ProxyHandler.handler, .context = &ph });
    defer proxy.deinit();
    proxy.bind() catch |err| return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
    const bt = try std.Thread.spawn(.{}, ScriptBackend.run, .{&backend});
    const pt = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer pt.join();
    defer proxy.shutdown();
    defer {
        backend.release();
        bt.join();
        out.seen_len = backend.len;
        @memcpy(out.seen[0..backend.len], backend.buf[0..backend.len]);
    }
    const s = try proxy.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    var wbuf: [1024]u8 = undefined;
    var sw = s.writer(io, &wbuf);
    try sw.interface.writeAll(wire);
    try sw.interface.flush();
    var rbuf: [2048]u8 = undefined;
    var sr = s.reader(io, &rbuf);
    var head_buf: [2048]u8 = undefined;
    _ = try h1.readHead(&sr.interface, &head_buf);
}

fn lowerSeen(buf: []u8, seen: []const u8) []const u8 {
    return std.ascii.lowerString(buf[0..seen.len], seen);
}

fn dropEarlyData(_: ?*anyopaque, pr: *ProxyRequest) anyerror!void {
    pr.headers.del("Early-Data");
}

test "proxy: a request taken as early data is forwarded with Early-Data: 1" {
    var low: [16384]u8 = undefined;
    const plain = "POST /pay HTTP/1.1\r\nHost: t\r\n\r\n";
    const marked = "POST /pay HTTP/1.1\r\nHost: t\r\nEarly-Data: 1\r\n\r\n";
    const listed = "POST /pay HTTP/1.1\r\nHost: t\r\nConnection: early-data\r\nEarly-Data: 1\r\n\r\n";
    for ([_]struct { wire: []const u8, early: bool, lines: usize, rewrite: ?Rewrite = null }{
        .{ .wire = plain, .early = false, .lines = 0 },
        .{ .wire = plain, .early = true, .lines = 1 },
        .{ .wire = marked, .early = true, .lines = 1 },
        .{ .wire = marked, .early = false, .lines = 1 },
        // `Connection` cannot strip it (RFC 8470 section 5.1).
        .{ .wire = listed, .early = false, .lines = 1 },
        // A hook cannot lose the mark of this hop.
        .{ .wire = plain, .early = true, .lines = 1, .rewrite = .{ .func = dropEarlyData } },
    }) |case| {
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = case.wire, .early_data = case.early, .rewrite = case.rewrite });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
        const seen = lowerSeen(&low, out.seenBytes());
        try testing.expectEqual(case.lines, std.mem.count(u8, seen, "early-data:"));
        try testing.expectEqual(case.lines, std.mem.count(u8, seen, "\r\nearly-data: 1\r\n"));
    }
}

test "proxy: a backend's Alt-Svc is not relayed, the proxy's own goes out" {
    const reply = "HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":8443\"\r\nContent-Length: 2\r\n\r\nok";
    for ([_]?[]const u8{ null, "h3=\":443\"" }) |own| {
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .reply = reply, .alt_svc = own });
        defer out.rec.deinit();
        const res = try out.rec.only();
        try testing.expectEqual(@as(u16, 200), res.status);
        if (own) |v| try testing.expectEqualStrings(v, res.header("alt-svc").?) else try testing.expectEqual(null, res.header("alt-svc"));
    }
}

test "proxy over h2c: early data is forwarded with Early-Data: 1, the backend's Alt-Svc is not relayed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var backend = Server.init(io, gpa, .{ .handler = originHandler, .enable_h2c = true });
    defer backend.deinit();
    backend.bind() catch |err| return testkit.loopbackSkip("h2 backend bind failed ({t})", .{err});
    const bt = try std.Thread.spawn(.{}, serveWrap, .{&backend});
    defer bt.join();
    defer backend.shutdown();

    var proxy_client = Client.init(io, gpa, .{});
    defer proxy_client.deinit();
    var up = http.h2_upstream.Pool.init(gpa, .{ .client = &proxy_client });
    defer up.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .h2_upstream = &up,
        .backend = .{ .host = "127.0.0.1", .port = backend.boundAddress().getPort(), .protocol = .h2c },
    });
    for ([_]bool{ false, true }) |early| {
        var rec = try httptest.record(gpa, .{
            .handler = ProxyHandler.handler,
            .context = &ph,
            .server_name = null,
            .early_data = early,
        }, "GET /reflect HTTP/1.1\r\nHost: t\r\n\r\n", .{});
        defer rec.deinit();
        const res = try rec.only();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings(if (early) "1" else "none", res.header("x-saw-early").?);
        try testing.expectEqual(null, res.header("alt-svc"));
    }
}

// ── setXForwarded, read straight off a hook's ProxyRequest ──────────────────

const XffCtx = struct { lines: []const []const u8 };

fn xffProbe(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const ctx: *const XffCtx = @ptrCast(@alignCast(req.context.?));
    var store: [8]http.Header = undefined;
    var xbuf: [max_xff_len]u8 = undefined;
    var pr: ProxyRequest = .{
        .in = req,
        .backend = .{ .host = "h", .port = 1 },
        .path = req.path,
        .query = req.query,
        .headers = .{ .store = &store },
        .forwarded_proto = "https",
        .xff_buf = &xbuf,
    };
    for (ctx.lines) |l| try pr.headers.add("X-Forwarded-For", l);
    try pr.headers.add("X-Forwarded-Host", "stale");
    try pr.setXForwarded();
    for (pr.headers.slice()) |h| {
        try rw.writeAll(h.name);
        try rw.writeAll(": ");
        try rw.writeAll(h.value);
        try rw.writeAll("\n");
    }
}

fn xffRun(peer: ?net.IpAddress, lines: []const []const u8, wire: []const u8) !httptest.Recording {
    var ctx: XffCtx = .{ .lines = lines };
    return httptest.record(testing.allocator, .{
        .handler = xffProbe,
        .context = &ctx,
        .peer = peer,
        .server_name = null,
    }, wire, .{});
}

test "setXForwarded: the hook's chain gets the peer appended; no peer, no chain; a chain past the buffer is the peer alone" {
    const peer = try net.IpAddress.parse("10.1.2.3", 4242);
    const with_host = "GET /x HTTP/1.1\r\nHost: front.example\r\n\r\n";
    { // Two chain lines the hook added, then the peer, in order.
        var rec = try xffRun(peer, &.{ "1.1.1.1", "2.2.2.2" }, with_host);
        defer rec.deinit();
        try testing.expectEqualStrings(
            "X-Forwarded-For: 1.1.1.1, 2.2.2.2, 10.1.2.3\nX-Forwarded-Host: front.example\nX-Forwarded-Proto: https\n",
            (try rec.only()).body,
        );
    }
    { // Served socket-free: there is no peer to vouch for, so the field goes
        // away whatever the hook put there (Go: removed when serving socket-free).
        var rec = try xffRun(null, &.{"6.6.6.6"}, with_host);
        defer rec.deinit();
        try testing.expectEqualStrings(
            "X-Forwarded-Host: front.example\nX-Forwarded-Proto: https\n",
            (try rec.only()).body,
        );
    }
    { // A chain that cannot fit `xff_buf` falls back to this hop's peer alone.
        const long: []const u8 = strRepeat("a", 5000);
        var rec = try xffRun(peer, &.{long}, with_host);
        defer rec.deinit();
        try testing.expectEqualStrings(
            "X-Forwarded-For: 10.1.2.3\nX-Forwarded-Host: front.example\nX-Forwarded-Proto: https\n",
            (try rec.only()).body,
        );
    }
    { // No Host: no X-Forwarded-Host either (a stale one is removed).
        var rec = try xffRun(peer, &.{}, "GET /x HTTP/1.0\r\n\r\n");
        defer rec.deinit();
        try testing.expectEqualStrings(
            "X-Forwarded-For: 10.1.2.3\nX-Forwarded-Proto: https\n",
            (try rec.only()).body,
        );
    }
}

test "ip_shortcut: the peer text fits the buffer exactly, or there is no shortcut" {
    var b8: [8]u8 = undefined;
    try testing.expectEqualStrings("10.0.0.1", ip_shortcut(&b8, "10.0.0.1").?);
    var b7: [7]u8 = undefined;
    try testing.expectEqual(@as(?[]const u8, null), ip_shortcut(&b7, "10.0.0.1"));
}

// ── a hook's rewrite must stay origin-form; the request-side fields ─────────

fn hookBadPath(_: ?*anyopaque, pr: *ProxyRequest) anyerror!void {
    pr.path = "/a b";
}

fn echoFailure(_: ?*anyopaque, rw: *Server.ResponseWriter, _: *Server.Request, f: Failure) anyerror!void {
    rw.setStatus(f.status);
    try rw.writeAll(@errorName(f.err));
}

test "proxy: a rewrite hook that leaves a path that is not origin-form is BadOutboundRequest, before anything is dialed" {
    var out: HopOut = .{};
    try freeHop(&out, .{
        .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n",
        .rewrite = .{ .func = hookBadPath },
        .error_handler = .{ .func = echoFailure },
    });
    defer out.rec.deinit();
    const res = try out.rec.only();
    try testing.expectEqual(@as(u16, 502), res.status);
    // The proxy's own named error, not whatever the client would have said
    // about an unparseable URL.
    try testing.expectEqualStrings("BadOutboundRequest", res.body);
    try testing.expectEqual(@as(usize, 0), out.seen_len);
}

test "proxy: the names Connection lists are gathered once for a message: a long list beside many fields costs a few comparisons a field, and more than 32 different names are not relayed" {
    var wire: std.Io.Writer.Allocating = .init(testing.allocator);
    defer wire.deinit();
    const w = &wire.writer;
    var low: [16384]u8 = undefined;
    {
        // One name said thousands of times, a second one at the end, and as
        // many fields of that name as fit beside the list: 12 KiB of head.
        const said = 3000;
        const fields = 1500;
        try w.writeAll("GET /x HTTP/1.1\r\nHost: t\r\nConnection: ");
        for (0..said) |_| try w.writeAll("x,");
        try w.writeAll("a\r\n");
        for (0..fields) |_| try w.writeAll("a:\r\n");
        try w.writeAll("B: kept\r\n\r\n");
        Listed.compared = 0;
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = wire.written() });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
        const seen = lowerSeen(&low, out.seenBytes());
        try testing.expect(std.mem.find(u8, seen, "\r\nb: kept\r\n") != null);
        try testing.expect(std.mem.find(u8, seen, "\r\na:") == null);
        // Each name said and each field is compared with the two names that
        // differ. Field by name said, that was 4.5 million comparisons.
        try testing.expect(Listed.compared != 0);
        try testing.expect(Listed.compared <= 2 * (said + fields) + 64);
    }
    // The request: 32 different names go on, with 33 it is the proxy's 400
    // and no backend hears of it. A name said again counts once, and an
    // empty element of the list is no name.
    for ([_]usize{ 32, 33 }) |names| {
        wire.clearRetainingCapacity();
        try w.writeAll("GET /x HTTP/1.1\r\nHost: t\r\n");
        for (0..names) |i| try w.print("Connection: , n{d},, N{d} ,\r\n", .{ i, i });
        try w.writeAll("N31: listed\r\nN32: listed by the 33rd\r\n\r\n");
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = wire.written(), .error_handler = .{ .func = echoFailure } });
        defer out.rec.deinit();
        const res = try out.rec.only();
        const seen = lowerSeen(&low, out.seenBytes());
        if (names == 32) {
            try testing.expectEqual(@as(u16, 200), res.status);
            try testing.expect(std.mem.find(u8, seen, "\r\nn31:") == null);
            try testing.expect(std.mem.find(u8, seen, "\r\nn32: listed by the 33rd\r\n") != null);
        } else {
            try testing.expectEqual(@as(u16, 400), res.status);
            try testing.expectEqualStrings("TooManyConnectionNames", res.body);
            try testing.expectEqual(@as(usize, 0), out.seen_len);
        }
    }
    // The answer of a backend: with 33 it cannot be relayed.
    for ([_]usize{ 32, 33 }) |names| {
        wire.clearRetainingCapacity();
        try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n");
        for (1..names) |i| try w.print("Connection: n{d}\r\n", .{i});
        try w.writeAll("N31: listed\r\nN32: listed by the 33rd\r\n\r\nok");
        var out: HopOut = .{};
        try freeHop(&out, .{
            .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n",
            .reply = wire.written(),
            .error_handler = .{ .func = echoFailure },
        });
        defer out.rec.deinit();
        const res = try out.rec.only();
        if (names == 32) {
            try testing.expectEqual(@as(u16, 200), res.status);
            try testing.expectEqualStrings("ok", res.body);
            try testing.expect(res.header("n31") == null);
            try testing.expectEqualStrings("listed by the 33rd", res.header("n32").?);
        } else {
            try testing.expectEqual(@as(u16, 502), res.status);
            try testing.expectEqualStrings("ResponseNotRelayable", res.body);
        }
    }
}

test "proxy: the client's Content-Length is the proxy's framing, not a second line; an over-long Via is omitted, never forwarded as the client's own" {
    var low: [16384]u8 = undefined;
    { // One Content-Length on the backend's wire.
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc" });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
        const seen = lowerSeen(&low, out.seenBytes());
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, seen, "content-length:"));
        try testing.expect(std.mem.endsWith(u8, out.seenBytes(), "abc"));
    }
    { // A short Via is extended with this hop.
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\nVia: 1.0 front\r\n\r\n" });
        defer out.rec.deinit();
        const seen = lowerSeen(&low, out.seenBytes());
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, seen, "via:"));
        try testing.expect(std.mem.find(u8, seen, "via: 1.0 front, 1.1 zig-libs\r\n") != null);
    }
    { // A Via that outgrows `via_buf` is left off the forward altogether.
        var out: HopOut = .{};
        const wire = "GET /x HTTP/1.1\r\nHost: t\r\nVia: 1.0 " ++ strRepeat("v", 600) ++ "\r\n\r\n";
        try freeHop(&out, .{ .wire = wire });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
        const seen = lowerSeen(&low, out.seenBytes());
        try testing.expectEqual(@as(?usize, null), std.mem.find(u8, seen, "via:"));
    }
}

test "proxy: Upgrade is carried only as name[/version] with both tokens; anything else is dropped as hop-by-hop" {
    var low: [16384]u8 = undefined;
    { // An empty version is not a token: no upgrade is asked of the backend.
        var out: HopOut = .{};
        try socketHop(&out, "GET /x HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: echo/\r\n\r\n");
        const seen = lowerSeen(&low, out.seenBytes());
        try testing.expect(std.mem.startsWith(u8, seen, "get /x http/1.1\r\n"));
        try testing.expectEqual(@as(?usize, null), std.mem.find(u8, seen, "upgrade"));
    }
    { // The same request with a real version is carried, both fields.
        var out: HopOut = .{};
        try socketHop(&out, "GET /x HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: echo/1\r\n\r\n");
        try testing.expect(std.mem.find(u8, out.seenBytes(), "Upgrade: echo/1\r\n") != null);
        try testing.expect(std.mem.find(u8, out.seenBytes(), "Connection: Upgrade\r\n") != null);
    }
}

// ── after the head is on the wire a failure only cuts the connection ────────

const ErrCap = struct {
    err: ?anyerror = null,
    handler_called: bool = false,
};

fn captureHandlerError(ctx: ?*anyopaque, kind: Server.ErrorKind, err: ?anyerror, _: u16, _: ?net.IpAddress) void {
    const c: *ErrCap = @ptrCast(@alignCast(ctx.?));
    if (kind == .handler_failed) c.err = err;
}

fn markErrorHandler(ctx: ?*anyopaque, _: *Server.ResponseWriter, _: *Server.Request, _: Failure) anyerror!void {
    const c: *ErrCap = @ptrCast(@alignCast(ctx.?));
    c.handler_called = true;
}

fn hookCommitThenFail(_: ?*anyopaque, pr: *ProxyResponse) anyerror!void {
    try pr.rw.writeAll("x");
    try pr.rw.flush(); // the head is on the wire now
    return error.TestHookFailed;
}

test "proxy: a failure after the head is sent surfaces as ProxyBackendStreamAborted and never reaches the error handler" {
    var cap: ErrCap = .{};
    var out: HopOut = .{};
    try freeHop(&out, .{
        .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n",
        .modify_response = .{ .func = hookCommitThenFail },
        .error_handler = .{ .ctx = &cap, .func = markErrorHandler },
        .on_error = captureHandlerError,
        .on_error_ctx = &cap,
    });
    defer out.rec.deinit();
    try testing.expect(cap.err != null);
    try testing.expectEqual(@as(anyerror, error.ProxyBackendStreamAborted), cap.err.?);
    try testing.expect(!cap.handler_called);
}

// ── an allocation failure is the server's 500, never a gateway 502 ──────────

test "proxy: an allocation failure in the back-side client is not a 502 (h1 backend)" {
    var saw500 = false;
    var idx: usize = 0;
    while (idx < 48) : (idx += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = idx });
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .client_gpa = fa.allocator() });
        defer out.rec.deinit();
        const st = (try out.rec.only()).status;
        try testing.expect(st == 200 or st == 500);
        if (st == 500) saw500 = true;
    }
    try testing.expect(saw500);
}

// ── an HTTP/2 backend: a raw h2 server that records the request fields and
//    answers with whatever fields the test wants ────────────────────────────

const RawH2Server = struct {
    io: std.Io,
    listener: *net.Server,
    gpa: std.mem.Allocator,
    reply: []const hpack.Field,
    trailers: []const hpack.Field = &.{},
    /// Interim responses before it, `:status` included.
    interims: []const []const hpack.Field = &.{},
    status: []const u8 = "200",
    /// The response ends with its head.
    head_only: bool = false,
    accepted: std.atomic.Value(bool) = .init(false),
    seen: [4096]u8 = undefined,
    seen_len: usize = 0,

    fn run(b: *RawH2Server) void {
        b.serve() catch {};
    }

    fn serve(b: *RawH2Server) !void {
        const s = try b.listener.accept(b.io);
        defer s.close(b.io);
        b.accepted.store(true, .release);
        var rbuf: [8192]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = s.reader(b.io, &rbuf);
        var sw = s.writer(b.io, &wbuf);
        var conn: h2.Connection = .init(b.gpa, .server, .{});
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(b.gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        // A step that fails (an answer to a stream the proxy has reset
        // meanwhile) leaves events that nobody looked at: theirs to free here.
        var handled: usize = 0;
        defer {
            for (events.items[handled..]) |*ev| ev.deinit(b.gpa);
            events.deinit(b.gpa);
        }
        try conn.sendPreface(&wire);
        var answered = false;
        // Keep serving (ACKs, window updates) until the proxy closes.
        while (true) {
            if (wire.items.len != 0) {
                try sw.interface.writeAll(wire.items);
                try sw.interface.flush();
                wire.clearRetainingCapacity();
            }
            _ = try sr.interface.peekGreedy(1);
            const bytes = sr.interface.buffered();
            try conn.recv(bytes, &wire, &events);
            sr.interface.toss(bytes.len);
            for (events.items) |*ev| {
                switch (ev.*) {
                    .headers => |*hd| if (!answered) {
                        var w: std.Io.Writer = .fixed(&b.seen);
                        for (hd.headers.fields) |f| w.print("{s}: {s}\n", .{ f.name, f.value }) catch {};
                        b.seen_len = w.buffered().len;
                        var fields: [24]hpack.Field = undefined;
                        fields[0] = .{ .name = ":status", .value = b.status };
                        for (b.reply, 0..) |f, i| fields[i + 1] = f;
                        for (b.interims) |list| try conn.sendHeaders(&wire, hd.stream_id, list, false);
                        try conn.sendHeaders(&wire, hd.stream_id, fields[0 .. b.reply.len + 1], b.head_only);
                        if (!b.head_only) try conn.sendData(&wire, hd.stream_id, "ok", b.trailers.len == 0);
                        if (b.trailers.len != 0) try conn.sendHeaders(&wire, hd.stream_id, b.trailers, true);
                        answered = true;
                    },
                    else => {},
                }
                ev.deinit(b.gpa);
                handled += 1;
            }
            events.clearRetainingCapacity();
            handled = 0;
        }
    }

    fn release(b: *RawH2Server) void {
        if (b.accepted.load(.acquire)) return;
        if (b.listener.socket.address.connect(b.io, .{ .mode = .stream })) |s| s.close(b.io) else |_| {}
    }
};

/// An HTTP/2 backend whose first response is `long` octets, sent as fast as the
/// windows take them and before anything of the second one, which has two.
const GreedyH2Server = struct {
    io: std.Io,
    listener: *net.Server,
    const long = 200_000;

    fn run(b: *GreedyH2Server) void {
        b.serve() catch {};
    }

    fn serve(b: *GreedyH2Server) !void {
        const gpa = testing.allocator;
        const s = try b.listener.accept(b.io);
        defer s.close(b.io);
        var rbuf: [8192]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = s.reader(b.io, &rbuf);
        var sw = s.writer(b.io, &wbuf);
        var conn: h2.Connection = .init(gpa, .server, .{});
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        var handled: usize = 0;
        defer {
            for (events.items[handled..]) |*ev| ev.deinit(gpa);
            events.deinit(gpa);
        }
        const filler: [1024]u8 = @splat('x');
        var left = [_]usize{ long, 2 };
        var ids: [2]u31 = undefined;
        var asked: usize = 0;
        try conn.sendPreface(&wire);
        while (true) {
            for (ids[0..asked], left[0..asked]) |id, *n| while (n.* != 0) {
                const window = @min(conn.conn_send_window, conn.stream(id).?.send_window);
                const now: usize = @min(n.*, filler.len, @as(usize, @intCast(@max(0, window))));
                if (now == 0) break;
                n.* -= now;
                try conn.sendData(&wire, id, filler[0..now], n.* == 0);
            };
            try sw.interface.writeAll(wire.items);
            try sw.interface.flush();
            wire.clearRetainingCapacity();
            _ = try sr.interface.peekGreedy(1);
            const bytes = sr.interface.buffered();
            try conn.recv(bytes, &wire, &events);
            sr.interface.toss(bytes.len);
            for (events.items) |*ev| {
                if (ev.* == .headers and asked != ids.len) {
                    ids[asked] = ev.headers.stream_id;
                    asked += 1;
                    try conn.sendHeaders(&wire, ev.headers.stream_id, &.{.{ .name = ":status", .value = "200" }}, false);
                }
                ev.deinit(gpa);
                handled += 1;
            }
            events.clearRetainingCapacity();
            handled = 0;
        }
    }
};

/// A client that takes nothing of its response before `go`.
const IdleClient = struct {
    context: *ProxyHandler,
    stuck: std.atomic.Value(bool) = .init(false),
    go: std.atomic.Value(bool) = .init(false),
    got: usize = 0,
    buf: [1024]u8 = undefined,
    out: std.Io.Writer = undefined,

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const c: *IdleClient = @alignCast(@fieldParentPtr("out", w));
        c.stuck.store(true, .release);
        while (!c.go.load(.acquire)) std.Thread.yield() catch {};
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| n += d.len;
        n += data[data.len - 1].len * splat;
        c.got += w.end + n;
        w.end = 0;
        return n;
    }

    fn run(c: *IdleClient) void {
        c.out = .{ .vtable = &.{ .drain = drain }, .buffer = &c.buf };
        var in: std.Io.Reader = .fixed("GET /long HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        var head_buf: [1024]u8 = undefined;
        var request_body_buf: [256]u8 = undefined;
        var response_body_buf: [1024]u8 = undefined;
        var chunk_buf: [1024]u8 = undefined;
        var trailer_buf: [256]u8 = undefined;
        Server.serveStream(.{ .handler = ProxyHandler.handler, .context = c.context }, &in, &c.out, .{
            .head = &head_buf,
            .request_body = &request_body_buf,
            .response_body = &response_body_buf,
            .chunk = &chunk_buf,
            .trailers = &trailer_buf,
        });
    }
};

test "proxy h2: a client that does not read its response does not hold up the others on the connection" {
    const T = struct {
        fn other(ph: *ProxyHandler, done: *std.atomic.Value(bool), rec: *anyerror!httptest.Recording) void {
            rec.* = httptest.record(testing.allocator, .{ .handler = ProxyHandler.handler, .context = ph }, "GET / HTTP/1.1\r\nHost: t\r\n\r\n", .{});
            done.store(true, .release);
        }
        /// False: not within 20 s.
        fn comes(io: std.Io, flag: *std.atomic.Value(bool)) bool {
            const until = std.Io.Clock.awake.now(io).toNanoseconds() + 20 * std.time.ns_per_s;
            while (!flag.load(.acquire)) {
                if (std.Io.Clock.awake.now(io).toNanoseconds() > until) return false;
                std.Thread.yield() catch {};
            }
            return true;
        }
    };
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("h2 backend listen failed ({t})", .{err});
    defer listener.deinit(io);
    var backend: GreedyH2Server = .{ .io = io, .listener = &listener };
    const bt = try std.Thread.spawn(.{}, GreedyH2Server.run, .{&backend});
    defer bt.join();
    var proxy_client = Client.init(io, gpa, .{});
    defer proxy_client.deinit();
    var pool = h2_upstream.Pool.init(gpa, .{ .client = &proxy_client });
    defer pool.deinit(); // closes the connection: the backend's loop ends
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .h2_upstream = &pool,
        .backend = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort(), .protocol = .h2c },
    });

    var idle: IdleClient = .{ .context = &ph };
    const it = try std.Thread.spawn(.{}, IdleClient.run, .{&idle});
    const stuck = T.comes(io, &idle.stuck);
    var done: std.atomic.Value(bool) = .init(false);
    var rec: anyerror!httptest.Recording = undefined;
    const ot = try std.Thread.spawn(.{}, T.other, .{ &ph, &done, &rec });
    const served = T.comes(io, &done);
    idle.go.store(true, .release);
    it.join();
    ot.join();
    var other = try rec;
    defer other.deinit();
    try testing.expect(stuck);
    try testing.expect(served);
    try testing.expectEqualStrings("xx", (try other.only()).body);
    try testing.expect(idle.got > GreedyH2Server.long);
    try testing.expectEqual(@as(usize, 1), pool.dialCount());
}

fn plainH2Dial(ctx: ?*anyopaque, backend: h2_upstream.Backend) Client.Error!*Client.H2Session {
    const c: *Client = @ptrCast(@alignCast(ctx.?));
    return c.connectH2c(backend.host, backend.port, .{});
}

const H2Hop = struct {
    wire: []const u8,
    reply: []const hpack.Field = &.{},
    trailers: []const hpack.Field = &.{},
    interims: []const []const hpack.Field = &.{},
    status: []const u8 = "200",
    head_only: bool = false,
    protocol: UpstreamProtocol = .h2c,
    rewrite: ?Rewrite = null,
    pool_gpa: ?std.mem.Allocator = null,
    h2_max_body_bytes: usize = 8 * 1024 * 1024,
    error_handler: ?ErrorHandler = null,
};

/// `h.wire` through a socket-free proxy that forwards over HTTP/2 to a
/// `RawH2Server`; `out.seen` is the request fields the backend received as
/// `name: value` lines.
fn h2Hop(out: *HopOut, h: H2Hop) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("h2 backend listen failed ({t})", .{err});
    defer listener.deinit(io);
    var backend: RawH2Server = .{ .io = io, .listener = &listener, .gpa = gpa, .reply = h.reply, .trailers = h.trailers, .interims = h.interims, .status = h.status, .head_only = h.head_only };
    const bt = try std.Thread.spawn(.{}, RawH2Server.run, .{&backend});
    var proxy_client = Client.init(io, gpa, .{});
    defer proxy_client.deinit();
    const dialer: ?h2_upstream.Dialer = if (h.protocol == .h2) .{ .ctx = &proxy_client, .dialFn = plainH2Dial } else null;
    var pool = h2_upstream.Pool.init(h.pool_gpa orelse gpa, .{ .client = &proxy_client, .dialer = dialer });
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .h2_upstream = &pool,
        .backend = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort(), .protocol = h.protocol },
        .rewrite = h.rewrite,
        .h2_max_body_bytes = h.h2_max_body_bytes,
        .error_handler = h.error_handler,
    });
    const rec = httptest.record(gpa, .{
        .handler = ProxyHandler.handler,
        .context = &ph,
        .server_name = null,
    }, h.wire, .{});
    pool.deinit(); // closes the upstream connection: the raw server's loop ends
    backend.release();
    bt.join();
    out.seen_len = backend.seen_len;
    @memcpy(out.seen[0..backend.seen_len], backend.seen[0..backend.seen_len]);
    out.rec = try rec;
}

fn hookRewritePath(_: ?*anyopaque, pr: *ProxyRequest) anyerror!void {
    pr.path = "/rewritten";
    pr.query = "q=1";
}

test "proxy h2: the answer to HEAD and a 304 announce a body over the cap that does not come" {
    const Case = struct { wire: []const u8, status: []const u8, want: u16 };
    for ([_]Case{
        .{ .wire = "HEAD /x HTTP/1.1\r\nHost: t\r\n\r\n", .status = "200", .want = 200 },
        .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\nIf-None-Match: \"a\"\r\n\r\n", .status = "304", .want = 304 },
        .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .status = "200", .want = 502 },
    }) |c| {
        var out: HopOut = .{};
        try h2Hop(&out, .{
            .wire = c.wire,
            .status = c.status,
            .head_only = c.want != 502,
            .reply = &.{.{ .name = "content-length", .value = "100" }},
            .h2_max_body_bytes = 10,
        });
        defer out.rec.deinit();
        try testing.expectEqual(c.want, (try out.rec.only()).status);
    }
}

test "proxy h2: the request target is the raw one (query marker kept) unless a hook rewrote it; the method token and scheme travel" {
    { // No hook: the target as sent, `?` with nothing after it and all.
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = "GET /a/b? HTTP/1.1\r\nHost: t\r\n\r\n" });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
        try testing.expect(std.mem.find(u8, out.seenBytes(), ":path: /a/b?\n") != null);
        try testing.expect(std.mem.find(u8, out.seenBytes(), ":method: GET\n") != null);
        try testing.expect(std.mem.find(u8, out.seenBytes(), ":scheme: http\n") != null);
    }
    { // A hook's path and query replace the inbound target.
        var out: HopOut = .{};
        try h2Hop(&out, .{
            .wire = "GET /orig HTTP/1.1\r\nHost: t\r\n\r\n",
            .rewrite = .{ .func = hookRewritePath },
        });
        defer out.rec.deinit();
        try testing.expect(std.mem.find(u8, out.seenBytes(), ":path: /rewritten?q=1\n") != null);
    }
    { // An extension method travels as its token.
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = "PROPFIND /x HTTP/1.1\r\nHost: t\r\n\r\n" });
        defer out.rec.deinit();
        try testing.expect(std.mem.find(u8, out.seenBytes(), ":method: PROPFIND\n") != null);
    }
    { // h2 (TLS) says https; the dialer here is a plain socket standing in for TLS.
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .protocol = .h2 });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
        try testing.expect(std.mem.find(u8, out.seenBytes(), ":scheme: https\n") != null);
    }
}

test "proxy h2: a hostile upstream's hop-by-hop, Connection-listed and Proxy-* response fields never reach the client" {
    var out: HopOut = .{};
    try h2Hop(&out, .{
        .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n",
        .reply = &.{
            .{ .name = "content-type", .value = "text/plain" },
            .{ .name = "keep-alive", .value = "timeout=5" },
            .{ .name = "connection", .value = "x-leak" },
            .{ .name = "x-leak", .value = "secret" },
            .{ .name = "proxy-foo", .value = "1" },
            .{ .name = "x-ok", .value = "yes" },
            .{ .name = "via", .value = "1.0 up" },
        },
    });
    defer out.rec.deinit();
    const res = try out.rec.only();
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqualStrings("ok", res.body);
    try testing.expectEqualStrings("yes", res.header("x-ok").?);
    try testing.expectEqual(@as(?[]const u8, null), res.header("keep-alive"));
    try testing.expectEqual(@as(?[]const u8, null), res.header("x-leak"));
    try testing.expectEqual(@as(?[]const u8, null), res.header("proxy-foo"));
    try testing.expectEqual(@as(?[]const u8, null), res.header("connection"));
    // The upstream's own Via is extended with this hop, not relayed as it was.
    try testing.expectEqualStrings("1.0 up, 1.1 zig-libs", res.header("via").?);
}

const SeenFailure = struct {
    err: ?anyerror = null,

    fn handle(ctx: ?*anyopaque, rw: *Server.ResponseWriter, _: *Server.Request, failure: Failure) anyerror!void {
        const seen: *SeenFailure = @ptrCast(@alignCast(ctx.?));
        seen.err = failure.err;
        rw.setStatus(failure.status);
    }
};

test "proxy h2: a body over h2_max_body_bytes is refused at its announced length, both ways" {
    { // The request: refused before the backend hears of it.
        var seen: SeenFailure = .{};
        var out: HopOut = .{};
        try h2Hop(&out, .{
            .wire = "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 11\r\n\r\nhello world",
            .h2_max_body_bytes = 10,
            .error_handler = .{ .ctx = &seen, .func = SeenFailure.handle },
        });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 502), (try out.rec.only()).status);
        try testing.expectEqual(@as(?anyerror, error.RequestBodyFailed), seen.err);
        try testing.expectEqual(@as(usize, 0), out.seen_len);
    }
    { // The response: refused at its head, not when the octets run past the cap.
        var seen: SeenFailure = .{};
        var out: HopOut = .{};
        try h2Hop(&out, .{
            .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n",
            .reply = &.{.{ .name = "content-length", .value = "100" }},
            .h2_max_body_bytes = 10,
            .error_handler = .{ .ctx = &seen, .func = SeenFailure.handle },
        });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 502), (try out.rec.only()).status);
        try testing.expectEqual(@as(?anyerror, error.BodyTooLarge), seen.err);
    }
}

fn hookAddLength(_: ?*anyopaque, pr: *ProxyRequest) anyerror!void {
    try pr.headers.add("content-length", "999");
}

test "proxy h2: the content-length sent on is the proxy's own: 0 for an empty PUT or PATCH, never a hook's" {
    for ([_][]const u8{ "PUT /x HTTP/1.1\r\nHost: t\r\n\r\n", "PATCH /x HTTP/1.1\r\nHost: t\r\n\r\n" }) |wire| {
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = wire });
        defer out.rec.deinit();
        try testing.expect(std.mem.find(u8, out.seenBytes(), "content-length: 0\n") != null);
    }
    var out: HopOut = .{};
    try h2Hop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .rewrite = .{ .func = hookAddLength } });
    defer out.rec.deinit();
    try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
    try testing.expect(std.mem.find(u8, out.seenBytes(), "content-length") == null);
}

test "proxy h2: te: trailers goes on only for a client whose TE says it" {
    for ([_][]const u8{
        "GET /x HTTP/1.1\r\nHost: t\r\nTE: gzip\r\n\r\n",
        "GET /x HTTP/1.1\r\nHost: t\r\nX-List: trailers\r\n\r\n",
    }) |wire| {
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = wire });
        defer out.rec.deinit();
        try testing.expect(std.mem.find(u8, out.seenBytes(), "te: trailers\n") == null);
    }
}

test "proxy h2: the Trailer a backend announces is announced to the client" {
    var out: HopOut = .{};
    try h2Hop(&out, .{
        .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n",
        .reply = &.{.{ .name = "trailer", .value = "x-sum" }},
        .trailers = &.{.{ .name = "x-sum", .value = "7" }},
    });
    defer out.rec.deinit();
    const res = try out.rec.only();
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqualStrings("x-sum", res.header("trailer").?);
}

test "proxy: Sec-WebSocket-Accept is the one of RFC 6455 section 1.3" {
    try testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &acceptKey("dGhlIHNhbXBsZSBub25jZQ=="));
}

fn hookStar(_: ?*anyopaque, pr: *ProxyRequest) anyerror!void {
    pr.path = "*";
}

fn hookStarQuery(_: ?*anyopaque, pr: *ProxyRequest) anyerror!void {
    pr.path = "*";
    pr.query = "q=1";
}

test "proxy: `*` is a request target only for OPTIONS without a query" {
    for ([_]struct { wire: []const u8, hook: Rewrite }{
        .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .hook = .{ .func = hookStar } },
        .{ .wire = "OPTIONS /x HTTP/1.1\r\nHost: t\r\n\r\n", .hook = .{ .func = hookStarQuery } },
    }) |case| {
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = case.wire, .rewrite = case.hook });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 502), (try out.rec.only()).status);
        try testing.expectEqual(@as(usize, 0), out.seen_len);
    }
}

test "proxy: only OPTIONS asks for the server with an absolute-form target that has no path" {
    var out: HopOut = .{};
    try freeHop(&out, .{ .wire = "GET http://t HTTP/1.1\r\nHost: t\r\n\r\n" });
    defer out.rec.deinit();
    try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
    try testing.expect(std.mem.startsWith(u8, out.seenBytes(), "GET / HTTP/1.1\r\n"));
}

test "proxy: a response that the close delimits is relayed whole to a request without a body" {
    var out: HopOut = .{};
    try freeHop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .reply = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it" });
    defer out.rec.deinit();
    const res = try out.rec.only();
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqualStrings("all of it", res.body);
}

test "proxy: an interim response with more fields than are relayed does not break the exchange" {
    const many = comptime blk: {
        var s: []const u8 = "HTTP/1.1 103 Early Hints\r\n";
        for (0..40) |i| s = s ++ std.fmt.comptimePrint("X-{d}: 1\r\n", .{i});
        break :blk s ++ "\r\n" ++ hop_ok_reply;
    };
    var out: HopOut = .{};
    try freeHop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .reply = many });
    defer out.rec.deinit();
    try testing.expectEqualStrings("ok", (try out.rec.only()).body);
}

test "proxy h2: a request body of undeclared length is bounded as a whole by h2_max_body_bytes" {
    var seen: SeenFailure = .{};
    var out: HopOut = .{};
    try h2Hop(&out, .{
        .wire = "POST /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nabcdef\r\n6\r\nghijkl\r\n0\r\n\r\n",
        .h2_max_body_bytes = 10,
        .error_handler = .{ .ctx = &seen, .func = SeenFailure.handle },
    });
    defer out.rec.deinit();
    try testing.expectEqual(@as(u16, 502), (try out.rec.only()).status);
    try testing.expectEqual(@as(?anyerror, error.RequestBodyFailed), seen.err);
}

fn otherProtocolProbe(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    // Only the HTTP/3 server takes another protocol than WebSocket.
    req.connect_protocol = "connect-udp";
    return ProxyHandler.handler(req, rw);
}

test "proxy: an extended CONNECT of another protocol than WebSocket is 501, nothing dialed" {
    var client = Client.init(testing.io, testing.allocator, .{});
    defer client.deinit();
    var ph = try ProxyHandler.init(.{ .client = &client, .backend = .{ .host = "127.0.0.1", .port = 1 } });
    var rec = try httptest.record(testing.allocator, .{
        .handler = otherProtocolProbe,
        .context = &ph,
        .server_name = null,
    }, "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .{});
    defer rec.deinit();
    try testing.expectEqual(@as(u16, 501), (try rec.only()).status);
}

test "proxy: a GET that declares an empty chunked body keeps that framing to the backend" {
    var low: [16384]u8 = undefined;
    var out: HopOut = .{};
    try freeHop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" });
    defer out.rec.deinit();
    try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
    try testing.expect(std.mem.find(u8, lowerSeen(&low, out.seenBytes()), "\r\ntransfer-encoding: chunked\r\n") != null);
}

test "proxy h2: a backend's interim heads are bounded, and each is checked like a head" {
    const hint: []const hpack.Field = &.{.{ .name = ":status", .value = "103" }};
    const bad: []const hpack.Field = &.{ .{ .name = ":status", .value = "103" }, .{ .name = "X-Upper", .value = "1" } };
    const many: [@import("h2_client.zig").max_interim_heads + 1][]const hpack.Field = @splat(hint);
    for ([_]struct { interims: []const []const hpack.Field, status: u16 }{
        .{ .interims = many[0..@import("h2_client.zig").max_interim_heads], .status = 200 },
        .{ .interims = &many, .status = 502 },
        .{ .interims = &.{bad}, .status = 502 },
    }) |case| {
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .interims = case.interims });
        defer out.rec.deinit();
        try testing.expectEqual(case.status, (try out.rec.only()).status);
    }
}

test "proxy: an allocation failure in the h2 upstream pool is not a 502" {
    var saw500 = false;
    var idx: usize = 0;
    while (idx < 24) : (idx += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = idx });
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .pool_gpa = fa.allocator() });
        defer out.rec.deinit();
        const st = (try out.rec.only()).status;
        try testing.expect(st == 200 or st == 500);
        if (st == 500) saw500 = true;
    }
    try testing.expect(saw500);
}

// ── mutation 2026-11-28 (delta audit): the h2 upstream body caps ────────────

fn capOrigin(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const n: usize = if (std.mem.startsWith(u8, req.query, "n=")) (std.fmt.parseInt(usize, req.query[2..], 10) catch 0) else 0;
    if (std.mem.eql(u8, req.path, "/sink")) {
        var sink: [4096]u8 = undefined;
        const r = req.reader();
        while (true) {
            const got = r.readSliceShort(&sink) catch return error.ReadFailed;
            if (got < sink.len) break;
        }
        return rw.writeAll("ok");
    }
    if (std.mem.eql(u8, req.path, "/sinklen")) {
        var total: usize = 0;
        var sink: [4096]u8 = undefined;
        const r = req.reader();
        while (true) {
            const got = r.readSliceShort(&sink) catch return error.ReadFailed;
            total += got;
            if (got < sink.len) break;
        }
        var nb: [16]u8 = undefined;
        return rw.writeAll(try std.mem.print(&nb, "{d}", .{total}));
    }
    const piece: [50]u8 = @splat('x');
    if (std.mem.eql(u8, req.path, "/gen")) {
        // Small enough to be buffered: a Content-Length response.
        const buf: [256]u8 = @splat('x');
        return rw.writeAll(buf[0..n]);
    }
    if (std.mem.eql(u8, req.path, "/genlen")) {
        // Announces more than the proxy may carry, then sends it in pieces.
        try rw.setHeader("Content-Length", "300");
        var left: usize = 300;
        while (left > 0) {
            const k = @min(left, piece.len);
            try rw.writeAll(piece[0..k]);
            try rw.flush();
            left -= k;
        }
        return;
    }
    if (std.mem.eql(u8, req.path, "/genstream")) {
        // Flushed in pieces: no Content-Length, the body streams.
        try rw.setHeader("X-Note", "abc");
        var left = n;
        while (left > 0) {
            const k = @min(left, piece.len);
            try rw.writeAll(piece[0..k]);
            try rw.flush();
            left -= k;
        }
        return;
    }
    rw.setStatus(404);
}

test "mutation 2026-11-28: reverse proxy over h2: h2_max_body_bytes is the exact bound of both bodies, announced or streamed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var backend = Server.init(io, gpa, .{ .handler = capOrigin, .enable_h2c = true });
    defer backend.deinit();
    backend.bind() catch |err| return testkit.loopbackSkip("h2 backend bind failed ({t})", .{err});
    const bt = try std.Thread.spawn(.{}, serveWrap, .{&backend});
    defer bt.join();
    defer backend.shutdown();
    var proxy_client = Client.init(io, gpa, .{});
    defer proxy_client.deinit();
    var up = http.h2_upstream.Pool.init(gpa, .{ .client = &proxy_client });
    defer up.deinit();
    var ph = try ProxyHandler.init(.{
        .client = &proxy_client,
        .h2_upstream = &up,
        .h2_max_body_bytes = 100,
        .backend = .{ .host = "127.0.0.1", .port = backend.boundAddress().getPort(), .protocol = .h2c },
    });
    var proxy = Server.init(io, gpa, .{ .handler = ProxyHandler.handler, .context = &ph });
    defer proxy.deinit();
    proxy.bind() catch |err| return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
    const pt = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
    defer pt.join();
    defer proxy.shutdown();
    const proxy_port = proxy.boundAddress().getPort();
    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var url_buf: [96]u8 = undefined;

    // A request body of exactly the bound passes, one octet more is a 502.
    const body: [101]u8 = @splat('r');
    {
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/sink", .{proxy_port});
        var ok = try client.request(.post, url, .{ .body = body[0..100] });
        defer ok.deinit();
        try testing.expectEqual(@as(u16, 200), ok.status);
        var over = try client.request(.post, url, .{ .body = body[0..101] });
        defer over.deinit();
        try testing.expectEqual(@as(u16, 502), over.status);
    }
    // A response announcing exactly the bound passes, one more is a 502, and
    // a plain response carries neither a Trailer declaration nor a chunked body.
    {
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/gen?n=100", .{proxy_port});
        var ok = try client.request(.get, url, .{});
        defer ok.deinit();
        try testing.expectEqual(@as(u16, 200), ok.status);
        try testing.expectEqualStrings("100", ok.header("content-length").?);
        try testing.expectEqual(@as(?[]const u8, null), ok.header("trailer"));
        const got = try ok.readAllAlloc(gpa, 1000);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 100), got.len);
        const url2 = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/gen?n=101", .{proxy_port});
        var over = try client.request(.get, url2, .{});
        defer over.deinit();
        try testing.expectEqual(@as(u16, 502), over.status);
    }
    // An announced length past the bound is refused before any of it flows.
    {
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/genlen", .{proxy_port});
        var over = try client.request(.get, url, .{});
        defer over.deinit();
        try testing.expectEqual(@as(u16, 502), over.status);
    }
    // A chunked request body is forwarded, not dropped.
    {
        const s = try backend_and_proxy_connect(io, &proxy);
        defer s.close(io);
        var wbuf: [256]u8 = undefined;
        var sw = s.writer(io, &wbuf);
        try sw.interface.writeAll("POST /sinklen HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
        try sw.interface.flush();
        var rbuf: [512]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        var out: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        _ = sr.interface.streamRemaining(&w) catch {};
        try testing.expect(std.mem.startsWith(u8, w.buffered(), "HTTP/1.1 200"));
        try testing.expect(std.mem.endsWith(u8, w.buffered(), "5"));
    }
    // A streamed response (no Content-Length): the bound is enforced as it
    // flows. Exactly the bound arrives whole; past it the client never gets
    // more than the bound (a 502, or a response cut short).
    {
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/genstream?n=100", .{proxy_port});
        var ok = try client.request(.get, url, .{});
        defer ok.deinit();
        try testing.expectEqual(@as(u16, 200), ok.status);
        // "X-Note: abc" is an ordinary header, not a trailer announcement.
        try testing.expectEqual(@as(?[]const u8, null), ok.header("trailer"));
        const got = try ok.readAllAlloc(gpa, 1000);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 100), got.len);
        const url2 = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/genstream?n=400", .{proxy_port});
        if (client.request(.get, url2, .{})) |r| {
            var over = r;
            defer over.deinit();
            if (over.status == 200) {
                if (over.readAllAlloc(gpa, 1000)) |all| {
                    defer gpa.free(all);
                    try testing.expect(all.len <= 100); // ended early, never past the bound
                } else |_| {}
            } else try testing.expectEqual(@as(u16, 502), over.status);
        } else |_| {}
    }
    // Every call was finished: one live session, held by the entry alone.
    io.sleep(.fromMilliseconds(150), .awake) catch {};
    try testing.expectEqual(@as(usize, 1), up.liveSessionCount());
    try testing.expectEqual(@as(usize, 1), up.entries.items[0].current.?.refs);
}

fn backend_and_proxy_connect(io: std.Io, proxy: *Server) !std.Io.net.Stream {
    return proxy.boundAddress().connect(io, .{ .mode = .stream });
}

test "relayHead: the Content-Length of a chunked response stays behind, identical lines are one" {
    const cases = [_]struct { fields: []const u8, declared: ?u64 }{
        .{ .fields = "Transfer-Encoding: chunked\r\nContent-Length: 3\r\n", .declared = null },
        .{ .fields = "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n", .declared = null },
        .{ .fields = "Content-Length: 5\r\nContent-Length: 5\r\n", .declared = 5 },
        .{ .fields = "Content-Length: 5\r\n", .declared = 5 },
    };
    for (cases) |c| {
        errdefer std.debug.print("fields {s}\n", .{c.fields});
        var raw: [256]u8 = undefined;
        const block = try std.mem.print(&raw, "HTTP/1.1 200 OK\r\n{s}\r\n", .{c.fields});
        const head = try h1.ResponseHead.parse(block);
        var out_buf: [256]u8 = undefined;
        var out: std.Io.Writer = .fixed(&out_buf);
        var body_buf: [16]u8 = undefined;
        var chunk_buf: [16]u8 = undefined;
        var rw: Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
        try relayHead(&rw, head);
        try testing.expectEqual(c.declared, rw.declared_len);
    }
}

test "proxy: a target with an encoded dot segment is 400 before anything is dialed" {
    var client = Client.init(testing.io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer client.deinit();
    var ph = try ProxyHandler.init(.{ .client = &client, .backend = .{ .host = "127.0.0.1", .port = 1 } });
    const cases = [_]struct { target: []const u8, refused: bool }{
        .{ .target = "/api/%2e%2e/admin", .refused = true },
        .{ .target = "/api/%2E%2E/admin", .refused = true },
        .{ .target = "/api/.%2e/admin", .refused = true },
        .{ .target = "/api/%2E./admin", .refused = true },
        .{ .target = "/api/%2e/admin", .refused = true },
        .{ .target = "/api/%2e%2e", .refused = true },
        // Popped by the `..` behind it in the normalized path, still refused.
        .{ .target = "/api/%2e%2e/../x", .refused = true },
        .{ .target = "http://t/api/%2e%2e/admin", .refused = true },
        // Not dot segments: reach the (dead) backend.
        .{ .target = "/api/%2e%2e%2e/x", .refused = false },
        .{ .target = "/api/a%2eb/%2ehidden", .refused = false },
        .{ .target = "/api/x?q=/%2e%2e/", .refused = false },
    };
    for (cases) |c| {
        errdefer std.debug.print("target {s}\n", .{c.target});
        var wire_buf: [128]u8 = undefined;
        const wire = try std.mem.print(&wire_buf, "GET {s} HTTP/1.1\r\nHost: t\r\n\r\n", .{c.target});
        var rec = try httptest.record(testing.allocator, .{ .handler = ProxyHandler.handler, .context = &ph, .server_name = null }, wire, .{});
        defer rec.deinit();
        try testing.expectEqual(@as(u16, if (c.refused) 400 else 502), (try rec.only()).status);
    }
}

test "proxy: a target with a fragment is 400 before anything is dialed" {
    var client = Client.init(testing.io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer client.deinit();
    var ph = try ProxyHandler.init(.{ .client = &client, .backend = .{ .host = "127.0.0.1", .port = 1 } });
    for ([_]struct { []const u8, u16 }{
        .{ "/public#/../admin", 400 },
        .{ "http://t/public#/../admin", 400 },
        .{ "/public?q#f", 400 },
        // Data: reaches the (dead) backend.
        .{ "/public%23/x", 502 },
    }) |c| {
        errdefer std.debug.print("target {s}\n", .{c[0]});
        var wire_buf: [128]u8 = undefined;
        const wire = try std.mem.print(&wire_buf, "GET {s} HTTP/1.1\r\nHost: t\r\n\r\n", .{c[0]});
        var rec = try httptest.record(testing.allocator, .{ .handler = ProxyHandler.handler, .context = &ph, .server_name = null }, wire, .{});
        defer rec.deinit();
        try testing.expectEqual(c[1], (try rec.only()).status);
    }
}

test "proxy h2: plain dot segments are forwarded resolved, as on the h1 path" {
    var out: HopOut = .{};
    try h2Hop(&out, .{ .wire = "GET /a/b/../c/./d?x=.. HTTP/1.1\r\nHost: t\r\n\r\n" });
    defer out.rec.deinit();
    try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
    try testing.expect(std.mem.find(u8, out.seenBytes(), ":path: /a/c/d?x=..\n") != null);
}

test "proxy h2: an absolute-form target goes on as path and query, `*` stays `*`" {
    for ([_]struct { line: []const u8, path: []const u8, rewrite: ?Rewrite = null }{
        .{ .line = "GET http://t/x", .path = "/x" },
        .{ .line = "GET HTTPS://t/a/b?q=1&r", .path = "/a/b?q=1&r" },
        .{ .line = "GET http://t/a/../b", .path = "/b" },
        .{ .line = "GET http://t?q=1", .path = "/?q=1" },
        .{ .line = "OPTIONS *", .path = "*" },
        .{ .line = "OPTIONS http://t/", .path = "/" },
        .{ .line = "OPTIONS http://t?q", .path = "/?q" },
        // RFC 9112 section 3.2.4: no path and no query is the server as a whole.
        .{ .line = "OPTIONS http://t", .path = "*" },
        .{ .line = "GET http://t", .path = "/" },
        // A hook that does not touch the target.
        .{ .line = "OPTIONS *", .path = "*", .rewrite = .{ .func = dropEarlyData } },
        .{ .line = "GET http://t/x?q", .path = "/x?q", .rewrite = .{ .func = dropEarlyData } },
        .{ .line = "OPTIONS *", .path = "/rewritten?q=1", .rewrite = .{ .func = hookRewritePath } },
    }) |case| {
        errdefer std.debug.print("line {s}\n", .{case.line});
        var wire_buf: [128]u8 = undefined;
        const wire = try std.mem.print(&wire_buf, "{s} HTTP/1.1\r\nHost: t\r\n\r\n", .{case.line});
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = wire, .rewrite = case.rewrite });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
        var want_buf: [64]u8 = undefined;
        const want = try std.mem.print(&want_buf, ":path: {s}\n", .{case.path});
        errdefer std.debug.print("seen {s}\n", .{out.seenBytes()});
        try testing.expect(std.mem.find(u8, out.seenBytes(), want) != null);
    }
}

/// What of `raw`, a recorded wire, came before the final response.
fn interimPart(raw: []const u8) []const u8 {
    return raw[0 .. std.mem.find(u8, raw, "HTTP/1.1 200 ") orelse raw.len];
}

test "proxy: the interim responses of a backend go on, their hop-by-hop fields and every 100 stay behind" {
    const want = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\nLink: </b.js>; rel=preload\r\n\r\n" ++
        "HTTP/1.1 102 Processing\r\n\r\n";
    {
        var out: HopOut = .{};
        try freeHop(&out, .{
            .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n",
            .reply = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\nLink: </b.js>; rel=preload\r\n" ++
                "Connection: X-Hop\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\nAlt-Svc: h3=\":1\"\r\nContent-Length: 7\r\n\r\n" ++
                "HTTP/1.1 100 Continue\r\n\r\n" ++
                "HTTP/1.1 102 Processing\r\n\r\n" ++
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer out.rec.deinit();
        try testing.expectEqualStrings("ok", (try out.rec.only()).body);
        const got = try std.mem.replaceOwned(u8, testing.allocator, interimPart(out.rec.raw), "link:", "Link:");
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(want, got);
    }
    {
        var out: HopOut = .{};
        try h2Hop(&out, .{
            .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n",
            .interims = &.{
                &.{
                    .{ .name = ":status", .value = "103" },
                    .{ .name = "link", .value = "</a.css>; rel=preload" },
                    .{ .name = "link", .value = "</b.js>; rel=preload" },
                    .{ .name = "alt-svc", .value = "h3=\":1\"" },
                },
                &.{.{ .name = ":status", .value = "100" }},
                &.{.{ .name = ":status", .value = "102" }},
            },
        });
        defer out.rec.deinit();
        try testing.expectEqualStrings("ok", (try out.rec.only()).body);
        const got = try std.mem.replaceOwned(u8, testing.allocator, interimPart(out.rec.raw), "link:", "Link:");
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(want, got);
    }
}

test "proxy: a backend with more interim responses than the writer takes is still answered; one without an end to them is a 502" {
    const field: []const hpack.Field = &.{.{ .name = ":status", .value = "103" }};
    for ([_]struct { n: usize, status: u16 }{ .{ .n = 8, .status = 200 }, .{ .n = 9, .status = 502 } }) |c| {
        var reply: std.Io.Writer.Allocating = .init(testing.allocator);
        defer reply.deinit();
        for (0..c.n) |_| try reply.writer.writeAll("HTTP/1.1 103 Early Hints\r\n\r\n");
        try reply.writer.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        var one: HopOut = .{};
        try freeHop(&one, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .reply = reply.written() });
        defer one.rec.deinit();
        try testing.expectEqual(c.status, (try one.rec.only()).status);

        const lists: [9][]const hpack.Field = @splat(field);
        var two: HopOut = .{};
        try h2Hop(&two, .{ .wire = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n", .interims = lists[0..c.n] });
        defer two.rec.deinit();
        try testing.expectEqual(c.status, (try two.rec.only()).status);
        try testing.expectEqual(@as(usize, 4), std.mem.count(u8, one.rec.raw, "HTTP/1.1 103 "));
        // The ninth can be here before the first is asked for.
        if (c.n == 8) try testing.expectEqual(@as(usize, 4), std.mem.count(u8, two.rec.raw, "HTTP/1.1 103 "));
    }
}

test "proxy: `OPTIONS *` reaches an HTTP/1.1 backend as `*`, also from the absolute form without a path" {
    for ([_]struct { line: []const u8, want: []const u8, rewrite: ?Rewrite = null }{
        .{ .line = "OPTIONS *", .want = "OPTIONS * HTTP/1.1\r\n" },
        .{ .line = "OPTIONS http://t", .want = "OPTIONS * HTTP/1.1\r\n" },
        .{ .line = "OPTIONS http://t/", .want = "OPTIONS / HTTP/1.1\r\n" },
        .{ .line = "OPTIONS /x?q", .want = "OPTIONS /x?q HTTP/1.1\r\n" },
        .{ .line = "OPTIONS *", .want = "OPTIONS * HTTP/1.1\r\n", .rewrite = .{ .func = dropEarlyData } },
        .{ .line = "OPTIONS *", .want = "OPTIONS /rewritten?q=1 HTTP/1.1\r\n", .rewrite = .{ .func = hookRewritePath } },
        // With a body, the streaming path.
        .{ .line = "OPTIONS *", .want = "OPTIONS * HTTP/1.1\r\n" },
    }, 0..) |c, i| {
        errdefer std.debug.print("line {s}\n", .{c.line});
        var wire_buf: [128]u8 = undefined;
        const wire = try std.mem.print(&wire_buf, "{s} HTTP/1.1\r\nHost: t\r\n{s}", .{ c.line, if (i == 6) "Content-Length: 1\r\n\r\nx" else "\r\n" });
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = wire, .rewrite = c.rewrite });
        defer out.rec.deinit();
        try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
        errdefer std.debug.print("seen {s}\n", .{out.seenBytes()});
        try testing.expect(std.mem.startsWith(u8, out.seenBytes(), c.want));
    }
}

test "proxy h2: a WebSocket to a backend that does not offer the extended CONNECT is a 502, one without a valid key a 400" {
    for ([_]struct { key: []const u8, status: u16 }{
        .{ .key = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", .status = 502 },
        .{ .key = "", .status = 400 },
        .{ .key = "Sec-WebSocket-Key: short\r\n", .status = 400 },
        .{ .key = "Sec-WebSocket-Key: !!!!!!!!!!!!!!!!!!!!!!==\r\n", .status = 400 },
        // 24 characters too, but of 18 and of 17 octets.
        .{ .key = "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAAAA\r\n", .status = 400 },
        .{ .key = "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAAA=\r\n", .status = 400 },
    }) |c| {
        const gpa = testing.allocator;
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("h2 backend listen failed ({t})", .{err});
        defer listener.deinit(io);
        var backend: RawH2Server = .{ .io = io, .listener = &listener, .gpa = gpa, .reply = &.{} };
        const bt = try std.Thread.spawn(.{}, RawH2Server.run, .{&backend});
        defer bt.join();
        defer backend.release();
        var proxy_client = Client.init(io, gpa, .{});
        defer proxy_client.deinit();
        var pool = h2_upstream.Pool.init(gpa, .{ .client = &proxy_client });
        defer pool.deinit();
        var ph = try ProxyHandler.init(.{
            .client = &proxy_client,
            .h2_upstream = &pool,
            .backend = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort(), .protocol = .h2c },
        });
        var proxy = Server.init(io, gpa, .{ .handler = ProxyHandler.handler, .context = &ph });
        defer proxy.deinit();
        proxy.bind() catch |err| return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
        const pt = try std.Thread.spawn(.{}, serveWrap, .{&proxy});
        defer pt.join();
        defer proxy.shutdown();
        const s = try proxy.boundAddress().connect(io, .{ .mode = .stream });
        defer s.close(io);
        var wbuf: [1024]u8 = undefined;
        var sw = s.writer(io, &wbuf);
        try sw.interface.print("GET /ws HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n{s}\r\n", .{c.key});
        try sw.interface.flush();
        var rbuf: [2048]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        var head_buf: [2048]u8 = undefined;
        const head = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
        try testing.expectEqual(c.status, head.status);
        // Nothing of it was a request to the backend.
        try testing.expectEqual(@as(usize, 0), backend.seen_len);
    }
}

/// Notes the last request: its method, what its head said of the body, the body.
const BodyNote = struct {
    text: [64]u8 = undefined,
    len: usize = 0,
    calls: usize = 0,

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const n: *BodyNote = @ptrCast(@alignCast(req.context.?));
        var w: std.Io.Writer = .fixed(&n.text);
        try w.print("{s} {t} ", .{ req.methodName(), req.head.bodyLength() });
        _ = try req.reader().streamRemaining(&w);
        n.len = w.end;
        n.calls += 1;
        try rw.writeAll("ok");
    }
};

/// Gives one piece for each read: what comes later comes later.
const Pieces = struct {
    pieces: [][]const u8,
    reader: std.Io.Reader,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const p: *Pieces = @alignCast(@fieldParentPtr("reader", r));
        if (p.pieces.len == 0) return error.EndOfStream;
        const n = try w.write(limit.sliceConst(p.pieces[0]));
        p.pieces[0] = p.pieces[0][n..];
        if (p.pieces[0].len == 0) p.pieces = p.pieces[1..];
        return n;
    }
};

test "proxy: the body of a request streamed over HTTP/2 arrives, its length declared or not, at a backend of either version" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const all = struct {
        fn all(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
            return true;
        }
    }.all;
    var note: BodyNote = .{};
    var backend = Server.init(io, gpa, .{ .handler = BodyNote.handler, .context = &note, .enable_h2c = true, .h2_stream_request = all });
    defer backend.deinit();
    backend.bind() catch |err| return testkit.loopbackSkip("backend bind failed ({t})", .{err});
    const bt = try std.Thread.spawn(.{}, serveWrap, .{&backend});
    defer bt.join();
    defer backend.shutdown();
    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var pool = h2_upstream.Pool.init(gpa, .{ .client = &client });
    defer pool.deinit();
    var calls: usize = 0;
    for ([_]UpstreamProtocol{ .http1, .h2c }) |protocol| {
        var ph = try ProxyHandler.init(.{
            .client = &client,
            .h2_upstream = &pool,
            .backend = .{ .host = "127.0.0.1", .port = backend.boundAddress().getPort(), .protocol = protocol },
        });
        for ([_]struct { method: []const u8, length: ?[]const u8 = null, body: ?[]const []const u8, want: []const u8 }{
            .{ .method = "POST", .body = &.{ "01234", "56789" }, .want = "POST unknown 0123456789" },
            .{ .method = "POST", .length = "10", .body = &.{ "01234", "56789" }, .want = "POST known 0123456789" },
            .{ .method = "POST", .body = null, .want = "POST none " },
            .{ .method = "GET", .body = null, .want = "GET none " },
            // Its end comes behind its head.
            .{ .method = "GET", .body = &.{""}, .want = "GET none " },
            .{ .method = "GET", .body = &.{ "que", "ry" }, .want = "GET unknown query" },
        }) |c| {
            errdefer std.debug.print("{t}: {s}, length {?s}, {any}\n", .{ protocol, c.method, c.length, c.body });
            var peer: h2.Connection = .init(gpa, .client, .{});
            defer peer.deinit();
            var wires: [3]std.ArrayList(u8) = @splat(.empty);
            defer for (&wires) |*w| w.deinit(gpa);
            try peer.sendPreface(&wires[0]);
            const fields = [_]hpack.Field{
                .{ .name = ":method", .value = c.method },
                .{ .name = ":scheme", .value = "http" },
                .{ .name = ":path", .value = "/up" },
                .{ .name = ":authority", .value = "t" },
                .{ .name = "content-length", .value = c.length orelse "" },
            };
            const id = try peer.startStream(&wires[0], fields[0 .. fields.len - @intFromBool(c.length == null)], c.body == null);
            const parts = c.body orelse &.{};
            for (parts, 1..) |part, i| try peer.sendData(&wires[i], id, part, i == parts.len);
            var slices: [3][]const u8 = undefined;
            for (&slices, &wires) |*s, w| s.* = w.items;
            var in_buf: [1024]u8 = undefined;
            var in: Pieces = .{ .pieces = slices[0 .. 1 + parts.len], .reader = .{ .vtable = &.{ .stream = Pieces.stream }, .buffer = &in_buf, .seek = 0, .end = 0 } };
            var out: std.Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            http.h2_server.serveStream(gpa, &in.reader, &out.writer, null, .{ .handler = ProxyHandler.handler, .context = &ph, .stream_request = all });
            calls += 1;
            try testing.expectEqual(calls, note.calls);
            try testing.expectEqualStrings(c.want, note.text[0..note.len]);
        }
    }
}

const cut_read = @import("cut_read_test.zig");

// ── both directions at once ─────────────────────────────────────────────────

/// Handlers as tasks of an `Io`.
const TaskDispatcher = struct {
    io: std.Io,
    group: std.Io.Group = .init,

    fn iface(d: *TaskDispatcher) Server.H2Dispatcher {
        return .{ .ctx = d, .spawn = spawn, .max_concurrent_handlers = 8 };
    }

    fn spawn(ctx: ?*anyopaque, task: Server.H2Task) bool {
        const d: *TaskDispatcher = @ptrCast(@alignCast(ctx.?));
        d.group.concurrent(d.io, run, .{task}) catch return false;
        return true;
    }

    fn run(task: Server.H2Task) void {
        task.func(task.ctx);
    }
};

fn streamAll(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

/// A proxy between a client's connections and a backend, all over loopback.
const Hop = struct {
    io: std.Io,
    dispatched: TaskDispatcher,
    backend: Server,
    client: Client,
    pool: h2_upstream.Pool,
    ph: ProxyHandler,
    front: Server,
    done: ?*std.Io.Event,
    threads: [2]std.Thread,

    const Setup = struct {
        backend: UpstreamProtocol,
        handler: Server.Handler,
        context: ?*anyopaque = null,
        client: Client.Options = .{},
        /// Handlers of the front on its connection's own task.
        inline_front: bool = false,
        /// Set when a handler of the front is through.
        done: ?*std.Io.Event = null,
    };

    fn handle(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const h: *Hop = @ptrCast(@alignCast(req.context.?));
        defer if (h.done) |e| e.set(h.io);
        req.context = &h.ph;
        return ProxyHandler.handler(req, rw);
    }

    fn start(h: *Hop, io: std.Io, setup: Setup) !void {
        const gpa = testing.allocator;
        h.io = io;
        h.done = setup.done;
        h.dispatched = .{ .io = io };
        h.backend = .init(io, gpa, .{ .handler = setup.handler, .context = setup.context, .enable_h2c = true, .h2_stream_request = streamAll });
        errdefer h.backend.deinit();
        h.backend.bind() catch |err| return testkit.loopbackSkip("backend bind failed ({t})", .{err});
        h.client = .init(io, gpa, setup.client);
        errdefer h.client.deinit();
        h.pool = .init(gpa, .{ .client = &h.client });
        errdefer h.pool.deinit();
        h.ph = try .init(.{
            .client = &h.client,
            .h2_upstream = &h.pool,
            .backend = .{ .host = "127.0.0.1", .port = h.backend.boundAddress().getPort(), .protocol = setup.backend },
        });
        // What stands still ends here, so that a test fails and does not hang.
        h.front = .init(io, gpa, .{
            .handler = handle,
            .context = h,
            .enable_h2c = true,
            .h2_stream_request = streamAll,
            .h2_dispatcher = if (setup.inline_front) null else h.dispatched.iface(),
            .read_timeout_ms = 4000,
        });
        errdefer h.front.deinit();
        h.front.bind() catch |err| return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
        h.threads[0] = try .spawn(.{}, serveWrap, .{&h.backend});
        errdefer {
            h.backend.shutdown();
            h.threads[0].join();
        }
        h.threads[1] = try .spawn(.{}, serveWrap, .{&h.front});
    }

    fn stop(h: *Hop) void {
        h.front.shutdown();
        h.threads[1].join();
        h.dispatched.group.cancel(h.io);
        h.pool.deinit();
        h.client.deinit();
        h.backend.shutdown();
        h.threads[0].join();
        h.front.deinit();
        h.backend.deinit();
    }

    fn port(h: *const Hop) u16 {
        return h.front.boundAddress().getPort();
    }
};

/// An `Io` that cancels the task which writes the head of a proxied upload, once.
const CancelsHead = struct {
    var real: std.Io = undefined;
    var canceled: std.atomic.Value(u32) = undefined;
    var again: std.atomic.Value(u32) = undefined;
    var table: std.Io.VTable = undefined;

    fn init(io: std.Io) std.Io {
        real = io;
        canceled = .init(0);
        again = .init(0);
        table = io.vtable.*;
        table.operate = operate;
        table.recancel = recancel;
        return .{ .userdata = io.userdata, .vtable = &table };
    }

    fn operate(ctx: ?*anyopaque, op: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        if (op == .net_write and std.mem.startsWith(u8, op.net_write.header, "POST /early") and canceled.fetchAdd(1, .acq_rel) == 0)
            return error.Canceled;
        return real.vtable.operate(ctx, op);
    }

    fn recancel(_: ?*anyopaque) void {
        _ = again.fetchAdd(1, .acq_rel);
    }
};

test "proxy: a cancelation that ends the first write to an HTTP/1.1 backend is kept for the handler" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var hop: Hop = undefined;
    try hop.start(CancelsHead.init(io), .{ .backend = .http1, .handler = earlyHandler });
    defer hop.stop();
    const s = try hop.front.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    var rbuf: [1024]u8 = undefined;
    var sr = s.reader(io, &rbuf);
    var sw = s.writer(io, &.{});
    // None of the body: the head goes to the backend by itself.
    try sw.interface.writeAll("POST /early HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\n");
    _ = sr.interface.peekGreedy(1) catch {};
    try testing.expect(CancelsHead.canceled.load(.acquire) != 0);
    try testing.expectEqual(1, CancelsHead.again.load(.acquire));
}

/// Answers each piece of the body before it asks for the next one, and ends with
/// a trailer nobody announced.
fn turnsHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.setHeader("X-Te", req.header("te") orelse "-");
    var buf: [64]u8 = undefined;
    while (true) {
        var w: std.Io.Writer = .fixed(&buf);
        _ = req.reader().stream(&w, .limited(buf.len)) catch |err| switch (err) {
            error.EndOfStream => break,
            else => |e| return e,
        };
        if (w.end == 0) continue;
        try rw.writer().print("[{s}]", .{w.buffered()});
        try rw.flush();
    }
    try rw.endWithTrailers(&.{.{ .name = "grpc-status", .value = "7" }});
}

test "proxy: a client that waits for an answer to each piece it sends gets it, over either version on either side" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]UpstreamProtocol{ .http1, .h2c }) |backend| {
        var hop: Hop = undefined;
        try hop.start(io, .{ .backend = backend, .handler = turnsHandler });
        defer hop.stop();
        var client = Client.init(io, gpa, .{});
        defer client.deinit();
        errdefer std.debug.print("backend {t}\n", .{backend});
        {
            errdefer std.debug.print("over HTTP/1.1\n", .{});
            var url_buf: [64]u8 = undefined;
            const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/turns", .{hop.port()});
            var up = try client.requestStreaming(.post, url, .{}, null);
            var out_buf: [32]u8 = undefined;
            up.beside(&out_buf);
            try up.writer().writeAll("one");
            try up.flush();
            var res = up.answer() catch |err| {
                up.abort();
                return err;
            };
            defer res.deinit();
            try testing.expectEqual(@as(u16, 200), res.status);
            try testing.expectEqualStrings("[one]", try res.reader().take(5));
            try up.writer().writeAll("two");
            try up.flush();
            try testing.expectEqualStrings("[two]", try res.reader().take(5));
            try up.end();
            try testing.expectError(error.EndOfStream, res.reader().takeByte());
            // Only the HTTP/2 client says which trailers there were without a name.
            if (backend == .h2c) try testing.expectEqualStrings("7", res.trailer("grpc-status").?);
        }
        errdefer std.debug.print("over HTTP/2\n", .{});
        var pool = h2_upstream.Pool.init(gpa, .{ .client = &client });
        defer pool.deinit();
        const call = try pool.beginStream(.{ .host = "127.0.0.1", .port = hop.port() }, .{
            .method = .post,
            .path = "/turns",
            .authority = "t",
            .headers = &.{.{ .name = "te", .value = "trailers" }},
        });
        defer pool.finish(call);
        try pool.sendBody(&call, "one", false);
        const head = try pool.awaitHead(&call);
        try testing.expectEqual(@as(u16, 200), head.status);
        try testing.expectEqualStrings(if (backend == .h2c) "trailers" else "-", head.header("x-te").?);
        for ([_][]const u8{ "one", "two" }, 0..) |said, i| {
            if (i != 0) try pool.sendBody(&call, said, false);
            var got: [5]u8 = undefined;
            var n: usize = 0;
            while (n < got.len) {
                const more = try pool.readBody(&call, got[n..]);
                if (more == 0) return error.TestUnexpectedResult;
                n += more;
            }
            try testing.expectEqualStrings(said, got[1..4]);
        }
        try pool.sendBody(&call, "", true);
        var rest: [8]u8 = undefined;
        try testing.expectEqual(@as(usize, 0), try pool.readBody(&call, &rest));
        var trailers = (try pool.trailersOwned(&call, gpa)).?;
        defer trailers.deinit(gpa);
        try testing.expectEqual(@as(usize, 1), trailers.fields.len);
        try testing.expectEqualStrings("grpc-status", trailers.fields[0].name);
        try testing.expectEqualStrings("7", trailers.fields[0].value);
    }
}

/// `/early` is refused without a look at the body; everything else is answered
/// with the number of requests its connection had before.
fn earlyHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/early")) return rw.writeError(413, "too much");
    try rw.writer().print("{d}", .{req.connRequestIndex()});
}

test "proxy: an answer that comes before the body is through reaches the client at once, and its connection goes on" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]UpstreamProtocol{ .http1, .h2c }) |backend| {
        errdefer std.debug.print("backend {t}\n", .{backend});
        var hop: Hop = undefined;
        try hop.start(io, .{ .backend = backend, .handler = earlyHandler });
        defer hop.stop();
        const s = try hop.front.boundAddress().connect(io, .{ .mode = .stream });
        defer s.close(io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        var sw = s.writer(io, &wbuf);
        const zeros: [1000]u8 = @splat('0');
        try sw.interface.writeAll("POST /early HTTP/1.1\r\nHost: t\r\nContent-Length: 100000\r\n\r\n");
        try sw.interface.writeAll(&zeros);
        try sw.interface.flush();
        var head_buf: [2048]u8 = undefined;
        const early = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
        try testing.expectEqual(@as(u16, 413), early.status);
        try testing.expectEqualStrings("too much\n", try sr.interface.take(@intCast(early.content_length.?)));
        // The server reads what is left of a body, up to its limit.
        for (0..99) |_| try sw.interface.writeAll(&zeros);
        try sw.interface.writeAll("GET /next HTTP/1.1\r\nHost: t\r\n\r\n");
        try sw.interface.flush();
        const next = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
        try testing.expectEqual(@as(u16, 200), next.status);
        const index = try sr.interface.take(@intCast(next.content_length.?));
        // Half a request is on the first connection to an HTTP/1.1 backend.
        if (backend == .http1) try testing.expectEqualStrings("0", index);
    }
}

fn earlyWhenTold(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const site: *cut_read.Site = @ptrCast(@alignCast(req.context.?));
    if (try site.other(req, rw)) return;
    try site.waitGo();
    try rw.writeError(413, "no");
}

test "proxy: an answer that comes when the body has arrived up to anywhere never makes a request out of the body's data" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]UpstreamProtocol{ .http1, .h2c }) |backend| {
        errdefer std.debug.print("backend {t}\n", .{backend});
        var site: cut_read.Site = .{ .io = io };
        var hop: Hop = undefined;
        try hop.start(io, .{ .backend = backend, .handler = earlyWhenTold, .context = &site, .done = &site.done });
        defer hop.stop();
        try site.everyCut(hop.front.boundAddress());
    }
}

/// Sends a head and nothing behind it until `go`, then breaks off, or not.
const HeadFirst = struct {
    io: std.Io,
    go: std.Io.Event = .unset,
    /// Nobody said `go`: the client had no head.
    alone: bool = false,

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const s: *HeadFirst = @ptrCast(@alignCast(req.context.?));
        try rw.commitHead();
        s.go.waitTimeout(s.io, .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } }) catch |err| {
            s.alone = true;
            return err;
        };
        if (std.mem.eql(u8, req.path, "/broken")) return error.Broken;
        try rw.writeAll("late");
    }
};

test "proxy: the head of a stream does not wait for its body; a backend that fails behind it breaks the response off" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]UpstreamProtocol{ .http1, .h2c }) |backend| for ([_]bool{ false, true }) |inline_front| {
        errdefer std.debug.print("backend {t}, front without a dispatcher: {}\n", .{ backend, inline_front });
        var site: HeadFirst = .{ .io = io };
        var hop: Hop = undefined;
        try hop.start(io, .{ .backend = backend, .handler = HeadFirst.handler, .context = &site, .inline_front = inline_front });
        defer hop.stop();
        var client = Client.init(io, gpa, .{});
        defer client.deinit();
        var pool = h2_upstream.Pool.init(gpa, .{ .client = &client });
        defer pool.deinit();
        for ([_][]const u8{ "/whole", "/broken" }) |path| {
            errdefer std.debug.print("path {s}\n", .{path});
            {
                errdefer std.debug.print("over HTTP/1.1\n", .{});
                site.go.reset();
                var url_buf: [64]u8 = undefined;
                var res = try client.request(.get, try std.mem.print(&url_buf, "http://127.0.0.1:{d}{s}", .{ hop.port(), path }), .{});
                defer res.deinit();
                site.go.set(io);
                try testing.expect(!site.alone);
                try testing.expectEqual(@as(u16, 200), res.status);
                var got: [16]u8 = undefined;
                if (std.mem.eql(u8, path, "/broken"))
                    try testing.expectError(error.ReadFailed, res.reader().readSliceShort(&got))
                else
                    try testing.expectEqualStrings("late", got[0..try res.reader().readSliceShort(&got)]);
            }
            errdefer std.debug.print("over HTTP/2\n", .{});
            site.go.reset();
            const call = try pool.begin(.{ .host = "127.0.0.1", .port = hop.port() }, .{ .method = .get, .path = path, .authority = "t" });
            defer pool.finish(call);
            const head = try pool.awaitHead(&call);
            try testing.expectEqual(@as(u16, 200), head.status);
            site.go.set(io);
            try testing.expect(!site.alone);
            var got: [16]u8 = undefined;
            if (std.mem.eql(u8, path, "/broken")) {
                try testing.expectError(error.StreamReset, pool.readBody(&call, &got));
            } else {
                try testing.expectEqualStrings("late", got[0..try pool.readBody(&call, &got)]);
                try testing.expectEqual(@as(usize, 0), try pool.readBody(&call, &got));
            }
        }
    };
}

/// Its whole answer is a head, sent before the body of the request is there: what a
/// gRPC server says to a method it does not have.
fn headIsAll(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.setHeader("Grpc-Status", "12");
}

/// A body that a hook puts in the place of none, and that is not there before `go`.
const LateBody = struct {
    io: std.Io,
    go: std.Io.Event = .unset,
    reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },
    done: bool = false,

    fn put(ctx: ?*anyopaque, pr: *ProxyResponse) anyerror!void {
        const b: *LateBody = @ptrCast(@alignCast(ctx.?));
        try pr.rw.delHeader("Content-Length");
        pr.body = &b.reader;
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const b: *LateBody = @alignCast(@fieldParentPtr("reader", r));
        if (b.done) return error.EndOfStream;
        b.go.waitTimeout(b.io, .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } }) catch return error.ReadFailed;
        b.done = true;
        try w.writeAll("late");
        return 4;
    }
};

test "proxy: a head that ends the response ends it at the client too, also while the request is on its way" {
    // For gRPC a status in a head without END_STREAM is no status (grpc-go: "server
    // closed the stream without sending trailers", `Internal`).
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]UpstreamProtocol{ .http1, .h2c }) |backend| for ([_]bool{ false, true }) |replaced| {
        errdefer std.debug.print("backend {t}, a hook gives it a body: {}\n", .{ backend, replaced });
        var late: LateBody = .{ .io = io };
        var hop: Hop = undefined;
        try hop.start(io, .{ .backend = backend, .handler = headIsAll });
        defer hop.stop();
        if (replaced) hop.ph.config.modify_response = .{ .ctx = &late, .func = LateBody.put };
        const s = try hop.front.boundAddress().connect(io, .{ .mode = .stream });
        defer s.close(io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        var sw = s.writer(io, &wbuf);
        var peer: RawH2Peer = .{ .gpa = gpa, .conn = .init(gpa, .client, .{}) };
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        // The request does not end: the proxy still waits for its body.
        const sid = try peer.conn.startStream(&peer.wire, &.{
            .{ .name = ":method", .value = "POST" },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":path", .value = "/s.S/Missing" },
            .{ .name = ":authority", .value = "t" },
        }, false);
        try peer.flush(&sw.interface);
        while (!peer.ended.contains(sid)) {
            try peer.pump(&sr.interface);
            try peer.flush(&sw.interface);
            // Not before the client has the head.
            if (peer.status.contains(sid)) late.go.set(io);
        }
        try testing.expectEqual(@as(?u16, 200), peer.status.get(sid));
        try testing.expectEqual(!replaced, peer.head_ended.contains(sid));
        try testing.expectEqual(@as(usize, if (replaced) 4 else 0), peer.octets);
    };
}

/// A connection's writer that keeps what its first flush sent.
const FirstFlush = struct {
    buf: [4096]u8 = undefined,
    writer: std.Io.Writer = undefined,
    first: ?usize = null,

    fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        const f: *FirstFlush = @alignCast(@fieldParentPtr("writer", w));
        if (f.first == null and w.end != 0) f.first = w.end;
    }
};

test "proxy: an answer that is here with its head leaves in one piece, also where every read is flushed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const site = struct {
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            if (std.mem.eql(u8, req.path, "/hello")) return rw.writeAll("hello");
            rw.setStatus(204);
        }
    };
    var backend: Server = .init(io, gpa, .{ .handler = site.handler, .enable_h2c = true });
    defer backend.deinit();
    backend.bind() catch |err| return testkit.loopbackSkip("backend bind failed ({t})", .{err});
    const thread: std.Thread = try .spawn(.{}, serveWrap, .{&backend});
    defer thread.join();
    defer backend.shutdown();
    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    var pool = h2_upstream.Pool.init(gpa, .{ .client = &client });
    defer pool.deinit();
    for ([_]UpstreamProtocol{ .http1, .h2c }) |protocol| for ([_][2][]const u8{ .{ "/hello", "hello" }, .{ "/none", "HTTP/1.1 204" } }) |c| {
        errdefer std.debug.print("backend {t}, path {s}\n", .{ protocol, c[0] });
        var ph = try ProxyHandler.init(.{
            .client = &client,
            .h2_upstream = &pool,
            .backend = .{ .host = "127.0.0.1", .port = backend.boundAddress().getPort(), .protocol = protocol },
            .flush = .immediate,
        });
        var wire_buf: [128]u8 = undefined;
        var in: std.Io.Reader = .fixed(try std.mem.print(&wire_buf, "GET {s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{c[0]}));
        var out: FirstFlush = .{};
        out.writer = .{ .vtable = &.{ .drain = std.Io.Writer.fixedDrain, .flush = FirstFlush.flush }, .buffer = &out.buf };
        var head_buf: [1024]u8 = undefined;
        var request_body: [256]u8 = undefined;
        var response_body: [1024]u8 = undefined;
        var chunk: [128]u8 = undefined;
        Server.serveStream(.{ .handler = ProxyHandler.handler, .context = &ph }, &in, &out.writer, .{
            .head = &head_buf,
            .request_body = &request_body,
            .response_body = &response_body,
            .chunk = &chunk,
        });
        try testing.expect(std.mem.find(u8, out.buf[0..out.first.?], c[1]) != null);
    };
}

/// How the backend saw the body end.
const BodyEnd = struct {
    io: std.Io,
    got: std.atomic.Value(u32) = .init(0),
    ended: std.Io.Event = .unset,
    whole: bool = false,
    /// Do not answer before this.
    answer: ?*std.Io.Event = null,

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const b: *BodyEnd = @ptrCast(@alignCast(req.context.?));
        defer b.ended.set(b.io);
        while (true) {
            const n = req.reader().discard(.limited(64)) catch |err| switch (err) {
                error.EndOfStream => break,
                else => |e| return e,
            };
            _ = b.got.fetchAdd(@intCast(n), .acq_rel);
        }
        b.whole = true;
        if (b.answer) |e| try e.wait(b.io);
        try rw.writeAll("ok");
    }
};

test "proxy: a body that breaks off is no whole request to the backend" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]UpstreamProtocol{ .http1, .h2c }) |backend| {
        errdefer std.debug.print("backend {t}\n", .{backend});
        var end: BodyEnd = .{ .io = io };
        var hop: Hop = undefined;
        try hop.start(io, .{ .backend = backend, .handler = BodyEnd.handler, .context = &end });
        defer hop.stop();
        {
            const s = try hop.front.boundAddress().connect(io, .{ .mode = .stream });
            defer s.close(io);
            var sw = s.writer(io, &.{});
            try sw.interface.writeAll("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n");
            while (end.got.load(.acquire) < 3) try io.sleep(.fromMilliseconds(1), .awake);
        }
        try end.ended.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } });
        try testing.expect(!end.whole);
    }
}

test "proxy: a backend that has the whole request and does not answer is a 504 after `total_timeout_ms`, however slow the body was" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var never: std.Io.Event = .unset;
    var end: BodyEnd = .{ .io = io, .answer = &never };
    var hop: Hop = undefined;
    try hop.start(io, .{ .backend = .http1, .handler = BodyEnd.handler, .context = &end, .client = .{ .total_timeout_ms = 200 } });
    defer hop.stop();
    defer never.set(io);
    const s = try hop.front.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    var rbuf: [1024]u8 = undefined;
    var sr = s.reader(io, &rbuf);
    var sw = s.writer(io, &.{});
    try sw.interface.writeAll("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n");
    while (end.got.load(.acquire) < 3) try io.sleep(.fromMilliseconds(1), .awake);
    try io.sleep(.fromMilliseconds(300), .awake);
    try sw.interface.writeAll("3\r\ndef\r\n0\r\n\r\n");
    var head_buf: [1024]u8 = undefined;
    const head = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
    try testing.expectEqual(@as(u16, 504), head.status);
    try testing.expectEqual(@as(u32, 6), end.got.load(.acquire));
}

test "proxy: a backend that hangs up while the client still sends is a 502 at once" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("backend listen failed ({t})", .{err});
    defer listener.deinit(io);
    const Hangup = struct {
        fn run(l: *net.Server, i: std.Io) void {
            const s = l.accept(i) catch return;
            defer s.close(i);
            var buf: [1024]u8 = undefined;
            var r = s.reader(i, &buf);
            r.interface.fill(1) catch {};
        }
    };
    const t = try std.Thread.spawn(.{}, Hangup.run, .{ &listener, io });
    defer t.join();
    var hop: Hop = undefined;
    try hop.start(io, .{ .backend = .http1, .handler = earlyHandler });
    defer hop.stop();
    hop.ph.config.backend.?.port = listener.socket.address.getPort();
    var cause: ?anyerror = null;
    hop.ph.config.error_handler = .{ .ctx = &cause, .func = noteCause };
    const s = try hop.front.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    var rbuf: [1024]u8 = undefined;
    var sr = s.reader(io, &rbuf);
    var sw = s.writer(io, &.{});
    try sw.interface.writeAll("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 50000\r\n\r\nabc");
    var head_buf: [1024]u8 = undefined;
    const head = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
    try testing.expectEqual(@as(u16, 502), head.status);
    // Not because the client was waited for until its time was up.
    try testing.expect(cause.? != error.RequestBodyFailed);
}

test "proxy: a coded request body goes on as it came, also where the server decodes for its handlers" {
    // Not decoded by anybody, so it need not be gzip.
    var out: HopOut = .{};
    try freeHop(&out, .{
        .wire = "POST / HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\nCODED",
        .max_decompressed_request_bytes = 1 << 20,
    });
    defer out.rec.deinit();
    try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
    try testing.expect(std.mem.find(u8, out.seenBytes(), "Content-Encoding: gzip") != null);
    try testing.expect(std.mem.endsWith(u8, out.seenBytes(), "\r\n\r\nCODED"));
}

const many_trailers = [_]hpack.Field{
    .{ .name = "x-warning", .value = "one" },
    .{ .name = "x-warning", .value = "two" },
} ++ @as([Server.max_response_trailers]hpack.Field, @splat(.{ .name = "x-more", .value = "v" })) ++ [_]hpack.Field{
    .{ .name = "grpc-status", .value = "3" },
    .{ .name = "grpc-status-details-bin", .value = &@as([Server.header_copy_bytes + 1000]u8, @splat('d')) },
};

const many_trailer_lines = blk: {
    var lines: []const u8 = "";
    for (many_trailers) |f| lines = lines ++ f.name ++ ": " ++ f.value ++ "\r\n";
    break :blk lines[0..lines.len].*;
};

test "proxy: all trailers of a backend go on in their order, announced or not, however many and long, or the response breaks off" {
    const get = "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    const end = "\r\n2\r\nok\r\n0\r\n" ++ many_trailer_lines ++ "\r\n";
    {
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = get, .trailers = &many_trailers });
        defer out.rec.deinit();
        try testing.expect(std.mem.endsWith(u8, out.rec.raw, end));
    }
    const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: grpc-status\r\n\r\n2\r\nok\r\n0\r\n";
    {
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = get, .reply = chunked ++ many_trailer_lines ++ "Content-Length: 1\r\n\r\n" });
        defer out.rec.deinit();
        try testing.expect(std.mem.find(u8, out.rec.raw, "\r\nTrailer: grpc-status\r\n") != null);
        try testing.expect(std.mem.endsWith(u8, out.rec.raw, end));
    }
    { // More than the client of the backend keeps: no end, so nobody takes it for whole.
        const line = "x-long: " ++ @as([20_000]u8, @splat('l')) ++ "\r\n";
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = get, .reply = chunked ++ "grpc-status: 3\r\n" ++ line ++ "\r\n" });
        defer out.rec.deinit();
        try testing.expect(std.mem.find(u8, out.rec.raw, "ok") != null);
        try testing.expect(!std.mem.endsWith(u8, out.rec.raw, "\r\n\r\n"));
        try testing.expect(std.mem.find(u8, out.rec.raw, "grpc-status: 3") == null);
    }
    { // A value that may not go on, with nothing sent yet and behind the head.
        const reply = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\ngrpc-status: 3\r\nx-bad: \x01\r\n\r\n";
        var out: HopOut = .{};
        try freeHop(&out, .{ .wire = get, .reply = reply });
        defer out.rec.deinit();
        try testing.expect(std.mem.find(u8, out.rec.raw, "0\r\n\r\n") == null);
        try testing.expect(std.mem.find(u8, out.rec.raw, "grpc-status") == null);
    }
    // No trailer section: as before, and as Go does.
    var out: HopOut = .{};
    try h2Hop(&out, .{ .wire = get, .reply = &.{.{ .name = "content-length", .value = "2" }}, .trailers = &many_trailers });
    defer out.rec.deinit();
    try testing.expect(std.mem.endsWith(u8, out.rec.raw, "\r\n\r\nok"));
}

/// An HTTP/2 backend that opens its windows wide and reads nothing behind the head
/// of the first request; it answers, with a whole body, when told.
const Swamp = struct {
    io: std.Io,
    listener: *net.Server,
    answer: std.Io.Event = .unset,
    leave: std.Io.Event = .unset,

    fn run(b: *Swamp) void {
        b.serve() catch {};
    }

    fn serve(b: *Swamp) !void {
        const gpa = testing.allocator;
        const s = try b.listener.accept(b.io);
        defer s.close(b.io);
        var rbuf: [2048]u8 = undefined;
        var sr = s.reader(b.io, &rbuf);
        var sw = s.writer(b.io, &.{});
        var conn: h2.Connection = .init(gpa, .server, .{ .settings = .{ .initial_window_size = 1 << 30 } });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        try conn.sendPreface(&wire);
        try conn.sendWindowUpdate(&wire, 0, 1 << 30);
        var id: ?u31 = null;
        while (id == null) {
            try sw.interface.writeAll(wire.items);
            wire.clearRetainingCapacity();
            _ = try sr.interface.peekGreedy(1);
            const bytes = sr.interface.buffered();
            try conn.recv(bytes, &wire, &events);
            sr.interface.toss(bytes.len);
            for (events.items) |*ev| {
                if (ev.* == .headers) id = ev.headers.stream_id;
                ev.deinit(gpa);
            }
            events.clearRetainingCapacity();
        }
        try conn.sendHeaders(&wire, id.?, &.{.{ .name = ":status", .value = "200" }}, false);
        try conn.sendData(&wire, id.?, "ok", true);
        b.answer.waitUncancelable(b.io);
        try sw.interface.writeAll(wire.items);
        b.leave.waitUncancelable(b.io);
    }

    /// Sends the body of its request for as long as somebody takes it.
    fn flood(io: std.Io, s: net.Stream, sent: *std.atomic.Value(usize)) void {
        var sw = s.writer(io, &.{});
        const zeros: [16384]u8 = @splat('0');
        while (true) {
            sw.interface.writeAll(&zeros) catch return;
            _ = sent.fetchAdd(zeros.len, .acq_rel);
        }
    }

    fn cancelServe(io: std.Io, serving: *std.Io.Future(void), back: *std.Io.Event) void {
        serving.cancel(io);
        back.set(io);
    }
};

test "proxy h2: a backend that takes nothing keeps neither the end of its answer from the client nor a canceled server from its end" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const soon: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(20), .clock = .awake } };
    for ([_]bool{ true, false }) |answered| {
        errdefer std.debug.print("answered: {}\n", .{answered});
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err| return testkit.loopbackSkip("h2 backend listen failed ({t})", .{err});
        defer listener.deinit(io);
        var swamp: Swamp = .{ .io = io, .listener = &listener };
        const bt = try std.Thread.spawn(.{}, Swamp.run, .{&swamp});
        defer bt.join();
        var client = Client.init(io, gpa, .{});
        defer client.deinit();
        var pool = h2_upstream.Pool.init(gpa, .{ .client = &client });
        defer pool.deinit();
        var ph = try ProxyHandler.init(.{
            .client = &client,
            .h2_upstream = &pool,
            .h2_max_body_bytes = 1 << 30,
            .backend = .{ .host = "127.0.0.1", .port = listener.socket.address.getPort(), .protocol = .h2c },
        });
        var front = Server.init(io, gpa, .{ .handler = ProxyHandler.handler, .context = &ph, .max_body_bytes = 1 << 30 });
        defer front.deinit();
        front.bind() catch |err| return testkit.loopbackSkip("proxy bind failed ({t})", .{err});
        var serving = try io.concurrent(serveWrap, .{&front});
        var back: std.Io.Event = .unset;
        const s = try front.boundAddress().connect(io, .{ .mode = .stream });
        defer s.close(io);
        var rbuf: [1024]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        var sw = s.writer(io, &.{});
        try sw.interface.writeAll("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1000000000\r\n\r\n");
        var sent: std.atomic.Value(usize) = .init(0);
        const ft = try std.Thread.spawn(.{}, Swamp.flood, .{ io, s, &sent });
        defer ft.join();
        defer s.shutdown(io, .both) catch {};
        // The way to the backend is full when nothing moves any more.
        var before: usize = 0;
        while (true) {
            try io.sleep(.fromMilliseconds(200), .awake);
            const now = sent.load(.acquire);
            if (now == before and now != 0) break;
            before = now;
        }
        var got: [1024]u8 = undefined;
        var got_len: usize = 0;
        const Reading = struct {
            fn run(r: *std.Io.Reader, buf: []u8, len: *usize, i: std.Io, end: *std.Io.Event) void {
                while (std.mem.find(u8, buf[0..len.*], "\r\n0\r\n\r\n") == null)
                    len.* += r.readVec(@constCast(&[_][]u8{buf[len.*..]})) catch break;
                end.set(i);
            }
        };
        var end: std.Io.Event = .unset;
        const rt = try std.Thread.spawn(.{}, Reading.run, .{ &sr.interface, &got, &got_len, io, &end });
        defer rt.join();
        const ended = ended: {
            if (!answered) break :ended {};
            swamp.answer.set(io);
            break :ended end.waitTimeout(io, soon);
        };
        const ct = try std.Thread.spawn(.{}, Swamp.cancelServe, .{ io, &serving, &back });
        const returned = back.waitTimeout(io, soon);
        // From here on everything ends, also where the proxy did not see to it.
        swamp.answer.set(io);
        swamp.leave.set(io);
        ct.join();
        try ended;
        try returned;
        if (answered) try testing.expect(std.mem.endsWith(u8, got[0..got_len], "\r\n2\r\nok\r\n0\r\n\r\n"));
    }
}

/// Fails the answer, then reads what is left of the request's body for the client.
const LateReader = struct {
    io: std.Io,
    go: std.Io.Event = .unset,

    fn refuse(_: ?*anyopaque, _: *ProxyResponse) anyerror!void {
        return error.NotThisOne;
    }

    fn handle(ctx: ?*anyopaque, rw: *Server.ResponseWriter, req: *Server.Request, f: Failure) anyerror!void {
        const l: *LateReader = @ptrCast(@alignCast(ctx.?));
        rw.setStatus(f.status);
        l.go.set(l.io);
        try rw.writer().print("{t} {d}", .{ f.err, try req.reader().discardRemaining() });
    }
};

test "proxy: the hook for a failure behind the backend's head has the request's body to itself" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]UpstreamProtocol{ .http1, .h2c }) |backend| {
        errdefer std.debug.print("backend {t}\n", .{backend});
        var late: LateReader = .{ .io = io };
        var hop: Hop = undefined;
        try hop.start(io, .{ .backend = backend, .handler = earlyHandler });
        defer hop.stop();
        hop.ph.config.modify_response = .{ .func = LateReader.refuse };
        hop.ph.config.error_handler = .{ .ctx = &late, .func = LateReader.handle };
        const s = try hop.front.boundAddress().connect(io, .{ .mode = .stream });
        defer s.close(io);
        var rbuf: [1024]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        var sw = s.writer(io, &.{});
        try sw.interface.writeAll("POST /early HTTP/1.1\r\nHost: t\r\nContent-Length: 10000\r\n\r\n");
        try late.go.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
        // The first octets are the ones that another reader would take.
        for (0..100) |i| {
            const some: [100]u8 = @splat('b');
            try sw.interface.writeAll(&some);
            if (i == 0) try io.sleep(.fromMilliseconds(20), .awake);
        }
        var head_buf: [1024]u8 = undefined;
        const head = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
        try testing.expectEqual(@as(u16, 502), head.status);
        try testing.expectEqualStrings("NotThisOne 10000", try sr.interface.take(@intCast(head.content_length.?)));
    }
}

fn noteCause(ctx: ?*anyopaque, rw: *Server.ResponseWriter, _: *Server.Request, f: Failure) anyerror!void {
    @as(*?anyerror, @ptrCast(@alignCast(ctx.?))).* = f.err;
    try rw.writeError(f.status, "no");
}

test "proxy h2: the length of a known body goes to the backend, and `te: trailers` of a client that gives it" {
    for ([_]struct { wire: []const u8, length: ?[]const u8, te: bool = false }{
        .{ .wire = "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTE: gzip, trailers\r\nConnection: close, TE\r\n\r\nhello", .length = "5", .te = true },
        .{ .wire = "POST / HTTP/1.1\r\nHost: t\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", .length = null },
        .{ .wire = "POST / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .length = "0" },
        .{ .wire = "DELETE / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .length = null },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c.wire});
        var out: HopOut = .{};
        try h2Hop(&out, .{ .wire = c.wire });
        defer out.rec.deinit();
        const seen = out.seenBytes();
        var line_buf: [32]u8 = undefined;
        const want = try std.fmt.bufPrint(&line_buf, "\ncontent-length: {s}\n", .{c.length orelse ""});
        try testing.expectEqual(c.length != null, std.mem.find(u8, seen, want) != null);
        try testing.expectEqual(@as(usize, @intFromBool(c.length != null)), std.mem.count(u8, seen, "content-length"));
        try testing.expectEqual(c.te, std.mem.find(u8, seen, "\nte: trailers\n") != null);
    }
}

test "proxy: trailers a backend sent that did not fit do not cost an HTTP/1.0 client the response" {
    const line = "x-t: " ++ @as([1000]u8, @splat('v')) ++ "\r\n";
    var reply: std.ArrayList(u8) = .empty;
    defer reply.deinit(testing.allocator);
    try reply.appendSlice(testing.allocator, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n");
    for (0..24) |_| try reply.appendSlice(testing.allocator, line);
    try reply.appendSlice(testing.allocator, "\r\n");
    var out: HopOut = .{};
    var cap: ErrCap = .{};
    try freeHop(&out, .{
        .wire = "GET /x HTTP/1.0\r\nHost: t\r\n\r\n",
        .reply = reply.items,
        .on_error = captureHandlerError,
        .on_error_ctx = &cap,
    });
    defer out.rec.deinit();
    try testing.expectEqual(@as(u16, 200), (try out.rec.only()).status);
    try testing.expectEqual(@as(?anyerror, null), cap.err);
}
