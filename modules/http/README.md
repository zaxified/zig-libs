# http

HTTP/1.1 client **and server** in pure Zig (client TLS over `tlsclient` — std's client with RFC 5280 chain checks).

- HTTP/1.1 **and HTTP/2** client + server, plus a reverse-proxy handler and
  an opt-in multicore (SO_REUSEPORT thread-per-core) accept engine.
- **Model after:** `lalinsky/dusty` (1.1 client shape) + Go `net/http`
  (redirect/header semantics, Server shape); h2spec and curl/nghttp2 are the
  HTTP/2 oracles.
- **Why:** a native client instead of shelling `curl` or depending on the
  churny `std.http` (explicit non-dependency). `dns` (DoH), `rdap` and the
  REST cluster (`router` → `ratelimit` → …) sit on this.
- **Platform:** any. **Role:** both.
  **Concurrency:** single-owner handles; the Server runs its own
  per-connection tasks — handlers must be thread-safe if they share state.
  **Deps:** `netaddr`, `datefmt`, `tlsclient`, `crc32`, `b64ct`, `proxyproto`, `tlsserver`, `std.Io.net`.

Provenance: original work of the zig-libs authors (MIT); the HTTP/1.1 framing,
the server, HPACK, HTTP/2 and the reverse proxy are clean-room from the RFCs.
Design references (behavior only, no source copied): `lalinsky/dusty` (MIT; the
1.1 client shape), Go `net/http` (BSD-3-Clause, The Go Authors; redirect
semantics, server shape, gzip handler), Go `net/http/httputil.ReverseProxy`
(BSD-3-Clause) and nginx `proxy_pass` (BSD-2-Clause) for the reverse-proxy
behavior. The full spec list and the design-reference record are in
[`NOTICE`](NOTICE) beside this file.

## Phases

1. **DONE — HTTP/1.1 client over TCP + TLS.**
2. **DONE — HTTP/1.1 server** (request codec, response writer, serving
   loop). **Phase 2.1 (DONE) hardened it for direct internet exposure** —
   peer address + request index on `Request`, `on_connect` accept hook +
   `activeConnections()`, 431/414/413 size limits, stall + whole-request +
   write timeouts (details below). **Phase 2.2 (DONE) added negotiated
   gzip response compression** (`Options.compression`, off by default —
   see "Response compression"). TLS: `Options.tls` terminates it on the listener over the sibling module `tlsserver` (HTTP/1.1, or HTTP/2 when ALPN picks `h2`); or the caller's (`serveStream` + ALPN) or a reverse proxy's.
3. **DONE — HTTP/2** (`hpack` RFC 7541 + `h2` RFC 9113 framing/state
   machine/flow control): opt-in cleartext h2c on the server
   (`Options.enable_h2c`, prior knowledge), a multiplexing client
   (`Client.connectH2c`), and the bring-your-own-TLS seam
   (`h2_server.serveStream` / `Client.connectH2Over` after ALPN "h2").
   Client *and* server are incremental in both directions — see "HTTP/2
   client" and "HTTP/2 server" below.
4. **DONE — API-gateway building blocks:** a reverse-proxy handler
   (`http.proxy`, see "Reverse proxy") and an opt-in multicore accept
   engine (`Options.accept_threads`, see "Multicore accept engine").

## Client API

A program whose entry point is `main(init: std.process.Init)` passes `init.io` to `Client.init` and
needs no `std.Io.Threaded` of its own; the snippet below builds one for code that has no `Io` yet.

```zig
const http = @import("http");

var threaded = std.Io.Threaded.init(gpa, .{});
defer threaded.deinit();
var client = http.Client.init(threaded.io(), gpa, .{});
defer client.deinit();

// One-liners
const body = try client.getAlloc(gpa, "https://example.com/", 1 << 20);
_ = try client.getToFile("https://host/fw.bin", std.Io.Dir.cwd(), "fw.bin");
_ = try client.putFile("http://host:9070/v1/backup", std.Io.Dir.cwd(), "db.tar", .{});

// Full control + streaming response body
var res = try client.request(.post, "https://api.example/v1", .{
    .headers = &.{.{ .name = "Authorization", .value = "Bearer …" }},
    .body = payload, // in-memory; replayed on 307/308
});
defer res.deinit();
_ = res.status; // u16
_ = res.header("content-type");
_ = try res.reader().streamRemaining(some_writer); // no full-body buffering

// Streaming request body, pulled from a reader (null length → chunked)
var res3 = try client.request(.put, url, .{ .body_stream = .{ .reader = &file_reader.interface, .length = size } });
defer res3.deinit();
// It can be sent once: a 307/308 is returned instead of followed, and nothing
// is retried after the first read. The reader failing, or ending before
// `length`, is `error.RequestBodyFailed`; the server never sees a whole body.

// Streaming request body, pushed by the caller (unknown length → chunked)
var up = try client.requestStreaming(.put, url, .{}, null);
try up.writer().writeAll(part1); // … as much as you like
var res2 = try up.finish();
defer res2.deinit();
// With a length instead of null, exactly that many octets must be written:
// otherwise the writer or `finish` fails with `error.WriteFailed`.
```

`finish` ends the body and then reads the response. To read the response while the
body is still being sent, over HTTP/1.1 or HTTP/2, `up.beside(&buffer)` parts the
two: one task writes the body and calls `end`, another one calls `answer`; the
documentation of `Upload.beside` says which call belongs to which task.

### Addresses given by the caller

`RequestOptions.addresses` is where the connection goes in place of a lookup of
the URL's host, for a caller that has resolved the name already or that checked
the addresses and must not have them looked up again (SSRF, DNS rebinding):

```zig
const ip = try std.Io.net.IpAddress.parse("203.0.113.7", 0); // port 0: the URL's
var res = try client.request(.get, "https://example.com/", .{ .addresses = &.{ip} });
```

`Host`, SNI, the certificate check and `:authority` stay the URL's. The list is
tried in order, at most 16 entries, all within `connect_timeout_ms`; only a
failed TCP connect goes on to the next, and an address that never answers can
use the whole timeout. A port in an address is used as it is. A pooled or shared
HTTP/2 connection is taken only if its peer is in the request's list, and a
request without a list never takes one made with a list. A redirect to the same
origin keeps the list; one to another origin is looked up, so a caller that
judges destinations needs `redirect_filter` too (or `follow_redirects = false`).
With a proxy for the URL, or a `round_tripper` without `takes_addresses`, the
request fails with `error.InvalidOptions`. `http3.Client` takes them.

`RequestOptions.address_hint` is for a caller that only wants to save the
lookup: addresses it has looked up itself a moment ago. They pin nothing. A
connection that stands for the origin is taken as always and the hint is not
looked at; where one has to be made, it is made to the hint (at most 16, port 0
the URL's) as it would be to a lookup's result, all at once and the first that
answers, and it serves later requests like any other. Beside `addresses`, with a
proxy for the URL and with a `round_tripper` the hint is ignored, and a redirect
to another origin is looked up.

### A connection made ahead

`Client.warm(url, address_hint)` has a connection to the URL's origin stand in
the pool: TCP, for `https://` the TLS handshake, and what HTTP/2 says first;
nothing else is sent. It answers `.stood` when the pool had one that a request
would take, `.made` when it made one. It blocks; run it as a task to have it
beside other work, and cancel the task to end it (`error.Canceled`, no
connection left behind). For a caller that knows a request is coming, or that
has two ways to a server and takes the one that stands first: `http3.Client`
makes TCP ready so while a connection of HTTP/3 takes its time. Without a pool
or with a `round_tripper` it is `error.InvalidOptions`.

### Interceptors (auth, retry, tracing)

`Client.Options.interceptors` wraps every `request`/`requestPlain` the way a
Go user wraps `http.RoundTripper` or an OkHttp user adds an application
`Interceptor`. The first entry is the outermost; `chain.proceed()` runs the
rest and, last, the real exchange (redirects and the stale-connection retry
run inside it, so an interceptor sees one call per request).

```zig
fn bearer(ctx: ?*anyopaque, chain: *http.Client.Chain) http.Client.Error!http.Client.Response {
    const token: *const []const u8 = @ptrCast(@alignCast(ctx.?));
    var hdrs: [1]http.Header = .{.{ .name = "Authorization", .value = token.* }};
    chain.options.headers = &hdrs; // replaces the downstream headers; copy yours in to keep them
    return chain.proceed();
}
const list = [_]http.Client.Interceptor{.{ .ctx = &token, .intercept = bearer }};
var client = http.Client.init(io, gpa, .{ .interceptors = &list });
```

`proceed` may be called 0 times (return `error.Intercepted` or any other
`Error` to refuse) or several (retry); the interceptor must `deinit` every
`Response` it does not return.

A retrying interceptor must look at the method, not only at the error.
`error.RequestLost` comes only from a pooled connection; on a new one the same
loss is `ConnectionClosed`, `ReadFailed` or `WriteFailed` (or `Timeout`), so a
`POST` repeated on any of those can reach the server twice.

`total_timeout_ms` covers the whole chain,
retries included. `requestStreaming*`/`putFile*` are not intercepted (a
streamed body cannot be replayed); the list is borrowed for the client's
lifetime; do not call `request` on the same client from inside an
interceptor. A retry of a request with `body_stream` must set a new reader
first. Bearer-token and tracing interceptors exist as test-only
examples in `src/interceptor_test.zig`, not as module API.

### Another transport: round tripper and synthetic responses

`Client.Options.round_tripper` (Go's `Client.Transport`) answers every hop of
`request`/`requestPlain` (redirects included) instead of a connection, and
`client.synthetic(.{ .status = 200, .headers = ..., .body = "..." })` builds
the `Response` for it, or for an interceptor that answers by itself. Tests and
in-process backends need no socket (`src/roundtrip_test.zig`). `.proto` is what
`Response.proto` then says (`.http3` for a transport of that kind: the client of
[`http3`](../http3/README.md) is one).

A streamed request body arrives as `RoundTripRequest.stream`
(`RequestOptions.body_stream`, and the file of `putFile*`); send it with
`stream.streamTo(writer)`. **`requestStreaming*` goes to the network even when a
round tripper is set.**

A download need not sit in memory: give `synthetic` a `stream` instead of
`body`. The body is read as the caller reads the `Response`; `length` (null =
until the reader ends), `trailer_at`, `failure` (why the reader failed, e.g.
`error.Canceled`) and `close` are optional, and `close` runs exactly once, also
when the body is abandoned or `synthetic` fails.

```zig
return client.synthetic(.{
    .headers = fields,                 // e.g. Content-Encoding: gzip
    .stream = .{ .reader = &dl.reader, .length = dl.len, .ctx = dl, .close = Download.close },
    .decompress = true,                // if this transport asked for gzip
});
```

### Plaintext-only client

`Client.requestPlain` / `Client.requestStreamingPlain` / `Client.putFilePlain`
are `http://`-only twins of `request`/`requestStreaming`/`putFile` — same
redirect/retry/pooling behavior, `error.UnsupportedScheme` on `https://`
(checked before any dial, including a redirect hop that points there). They
exist for one measured reason: a consumer shipping a device agent on an 8 MB
router overlay measured `http.Client` at **+351 000 B on x86-64
musl/ReleaseSmall (+49%) and +607 200 B on big-endian MIPS32** for two
plaintext one-shot operations (a `putFile` upload and a `request` +
`streamRemaining` fetch, both to an IP literal, no TLS) — attributed almost
entirely (**89.8%, 325 760 B**) to one thing: `dialConn` computing
`tls_needed` from a runtime URL value meant the `if (tls_needed)` branch
forced every caller, plaintext-only or not, to pull in the whole TLS client
(handshake state machine, X.509 parse/verify, every hash/curve/AEAD it uses).

```zig
var client = http.Client.init(threaded.io(), gpa, .{});
defer client.deinit();

_ = try client.putFilePlain("http://10.0.0.1:9070/v1/backup", std.Io.Dir.cwd(), "db.tar", .{});

var res = try client.requestPlain(.get, "http://10.0.0.1:9070/v1/status", .{});
defer res.deinit();
_ = try res.reader().streamRemaining(some_writer);

// error.UnsupportedScheme, not a TLS attempt:
_ = client.requestPlain(.get, "https://example.com/", .{});
```

`request`/`requestStreaming`/`putFile` are **unchanged** — they still go
through `dialConn` (now a two-line dispatcher onto `dialPlain`/`dialTls`)
and still cost what they always cost, TLS included; `requestPlain` and
friends are a separate call graph (`acquireConnPlain`/`dialPlain`) that never
names `dialConn`/`dialTls`/`ensureCaBundle`, so nothing forces Sema to
analyse the TLS client for a binary that only calls the plaintext entry
points — the same mechanism that already gives HTTP/2 (`connectH2c`, its own
entry point `dialConn` never calls) its zero cost when unused.

**Measured saving** (`modules/http/sizeprobe/`, static `ReleaseSmall`, the
same two call sites as the consumer measurement above):

| target | before (TLS-capable entry points) | after (plaintext-only entry points) | delta |
|---|---:|---:|---:|
| x86_64-linux-musl | 490 408 B | 165 520 B | **324 888 B** |
| mips-linux-musleabi (BE MIPS32) | 923 904 B | 238 576 B | **685 328 B** |

`nm` on an unstripped build of the plaintext-only probe shows **zero**
`tls.Client`/`Certificate`/curve/hash symbols on either target (196 such
symbols on the TLS-capable probe, for contrast — see the sizeprobe README).

### HTTP/2 client: multiplexed, and incremental in both directions

For plain `request`/`requestStreaming` over h2 on `https://`, set
`Options.http2 = .alpn()` (see "Client behavior notes"). For multiplexing
by hand: `Client.connectH2c` (cleartext h2c, prior knowledge) /
`connectH2Over` (a stream that ALPN already selected `h2` on) return an `H2Session` that
multiplexes any number of requests. Buffered use is `request` + a fully
assembled `awaitResponse`. Underneath it — and usable directly for a body
you do not have yet, a response you must process as it arrives, or both at
once on one stream — is the incremental surface:

```zig
const hs = try client.connectH2c("127.0.0.1", 8080, .{});
defer hs.close();

const sid = try hs.openStream(.post, "/rpc", .{});  // HEADERS, no END_STREAM
const s = &hs.session;                              // the rest lives here

try s.sendData(sid, first_chunk, false);            // blocks until it is away
const head = try s.awaitHead(sid);                  // status/headers, early
try s.sendData(sid, last_chunk, true);              // END_STREAM: body done

var buf: [4096]u8 = undefined;
while (true) {
    const n = try s.readBody(sid, &buf);            // 0 = body complete
    if (n == 0) break;
    consume(buf[0..n]);
}
if (s.trailers(sid)) |tr| { … }                     // distinct from the end
s.release(sid);
```

- **Receive-side flow control follows consumption, not arrival**: the
  WINDOW_UPDATE for an octet (§6.9) is sent when `readBody` hands it to the
  caller, so "credit outstanding" means "buffer space actually free". A
  caller that stops reading applies real backpressure to the peer, on its own
  stream: the window of the connection is larger
  (`h2_client.Options.connection_window`, 1 GiB as in Go's transport), so the
  other streams go on. A session keeps at most one stream window unread
  (65 535 octets, `Options.settings.initial_window_size`) for each open
  request; `connection_window = 65_535` makes that the bound of the whole
  connection, at the price that one unread response stops all of them.
- **Send-side**: `sendData` blocks until every octet is away, reading the
  connection for grants when the peer's window is shut; `sendDataPartial`
  is the non-blocking variant and returns the count it accepted, which Zig
  will not let you drop by accident.
- `cancel(sid, .cancel)` aborts a stream (RST_STREAM) and returns the
  unconsumed octets' connection-window credit — §6.9.1, or an abandoned
  download shrinks the shared window for good.
- `awaitResponse` is written on top of all this, so there is one
  flow-control engine, not a buffered one and a streaming one that drift.

## Server API

```zig
fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    // req: .method (http.Method; .other + .methodName() for an
    //      extension method such as PURGE), .target, .path, .query,
    //      .header("name"), .iterateHeaders(), .reader() (streaming body,
    //      Content-Length + chunked already decoded), .context,
    //      .peerAddress() (socket peer, the direct client),
    //      .connRequestIndex() (Nth request on this keep-alive connection).
    if (std.mem.eql(u8, req.path, "/hello")) {
        try rw.setHeader("Content-Type", "text/plain");
        try rw.writeAll("hello");            // or stream via rw.writer()
        // rw.end() is optional — the loop calls it after the handler.
    } else {
        rw.setStatus(404);
        try rw.writeAll("not found\n");
    }
}

var server = http.Server.init(threaded.io(), gpa, .{
    .handler = handler,
    .addr = "127.0.0.1",
    .port = 0, // ephemeral; resolved port via server.boundAddress()
    // Hardening knobs (defaults shown; see "Direct-internet posture"):
    // .read_timeout_ms = 10_000, .request_timeout_ms = 60_000,
    // .write_timeout_ms = 10_000, .max_header_bytes = 16 * 1024,
    // .max_request_line_bytes = 8 * 1024, .max_body_bytes = 1 << 20,
    // .on_connect = myGate, .on_connect_ctx = &gate,   // accept/reject
    // .on_conn_state = myMetrics,                      // Go ConnState-style
    // .on_conn_closed = mySummary,                     // one ConnSummary per connection
    // .compression = .{},   // negotiated gzip; off when omitted (see below)
    // .alt_svc = "h3=\":443\"; ma=86400", // Alt-Svc (RFC 7838) on h1 and h2 responses
});
defer server.deinit();
server.bind() catch |err| {           // boundAddress() valid from here
    // BindError is still just { BadAddress, ListenFailed, Canceled }; the
    // underlying std.Io.net error (e.g. "AddressInUse") survives in
    // bindErrorName() for logging, since the tag alone often is not enough.
    std.log.err("bind failed: {s} ({s})", .{ @errorName(err), server.bindErrorName() orelse "?" });
    return err;
};
try server.serve();                   // accept loop; or server.listen() = bind+serve
// From another thread: server.shutdown() → serve() drains and returns;
// server.activeConnections() = admitted, not-yet-closed connections.
```

### Query parameters

`req.query` is the raw query string, still encoded, without the `?`. `http.url` reads it:

```zig
// The first `page` parameter, percent-decoded into `buf` (`+` is a space); null when absent.
var buf: [256]u8 = undefined;
const page = try http.url.param(req.query, "page", &buf); // or error.MalformedEscape, error.NoSpaceLeft

// Every pair in order, for repeated keys. Keys and values come out still encoded:
// compare with `http.url.keyEquals`, decode with `http.url.decodeComponent`.
var it = http.url.QueryIterator.init(req.query);
while (it.next()) |pair| {
    if (http.url.keyEquals(pair.key, "tag")) addTag(try http.url.decodeComponent(&buf, pair.value));
}
```

In a `router` handler the same string is `ctx.req.query`. To decode a whole query into a typed
struct, see `validate.parseQueryLeaky`.

**Graceful shutdown (Go's `Shutdown`/`Close`).** `server.shutdownGraceful(timeout_ms)`
stops accepting, runs the `registerOnShutdown` hooks, closes idle keep-alive
connections at once and lets each request in flight finish — its response says
`Connection: close` when the head has not gone out yet — then returns, or
`error.DeadlineExceeded` with connections still open (`0` = no deadline). As in Go, a
connection that has not sent its first request is not idle until it is 5 s old: the request (or
the TLS handshake before it) may be on its way, and is served. An HTTP/2 connection sends GOAWAY (NO_ERROR, its last stream), refuses streams
above it, finishes the rest and closes. `server.close()` ends everything at
once. `server.isDraining()` tells a long-running handler (SSE, long poll) to
wrap up; `server.setKeepAlivesEnabled(false)` answers every request
`Connection: close` without stopping the server. Upgraded and detached
connections are not tracked (Go does not either): the shutdown hook is how they
learn. A connection accepted while a shutdown runs sees it at its first wait
and closes.

A connection served over your own transport (`serveStream`, `serveStep`, `h2_server.serveStream`)
takes the same stop through a flag you own:

```zig
var draining: std.atomic.Value(bool) = .init(false);
var idle: std.atomic.Value(bool) = .init(false); // one per h2 connection
http.h2_server.serveStream(gpa, in, out, peer, .{ .handler = h, .draining = &draining, .idle = &idle });
// From another thread: draining.store(true, .monotonic), then until the connection has
// returned, every now and then: if idle is true, shut the RECEIVE side of its socket down.
```

h2 says GOAWAY, refuses newer streams and finishes the open ones; h1 (`StreamOptions.draining`)
puts `Connection: close` on the next response head and ends after it. A connection blocked in a read
does not see the flag, hence the second half. h1 has no `idle`: wait for the first byte of each
request yourself and call `serveStep`, then you know when the receive side may go. With
`serveByAlpn`, set the flag in both `h1` and `h2`.

### Which protocol, early data, `Alt-Svc`

`req.protocol` is `.h1`, `.h2` or `.h3` (this module serves the first two);
`req.stream_id` (`?u64`) is null on HTTP/1.1. A route that a replayed request
must not reach starts with
`if (!try req.requireNoEarlyData(rw)) return;`, which answers 425 Too Early
(RFC 8470) to early data and to a request a gateway marked `Early-Data: 1`.

The TLS listener takes 0-RTT when the `tlsserver.Config` has `early_data` (and
tickets); without it, the default, it takes none. A returning client's
requests are then read and answered before its handshake is complete, and
each one whose head was read before the client's Finished carries
`req.early_data`. A request read after the Finished is not marked, on the same
connection too. What the mark means: the request may be a recording sent
again, and what a resumed session says of the client (its certificate) is not
proved yet, so guard every route that changes something. The replay guard of
the configuration is asked by every connection's task: put one without a lock
of its own behind `Server.tls_listener.ReplayLock`
(`.replay = lock.guard()`, with `.inner = tlsserver.server.strikeRegisterGuard(&register)`).
Over a TLS stack of your own, `StreamOptions.early` (and
`h2_server.Options.early`) is the same question, asked once per request.

`Options.alt_svc` puts `Alt-Svc` on final responses over HTTP/1.1 and HTTP/2,
not on 421 (RFC 7838 section 6); a handler that sets the header itself wins.
Null, the default, sends nothing.

### Held-open responses and a gone peer (SSE push, long poll, cancellation)

The handler stays in the handler, as in Go. `Server.Hold` keeps a response open
and writes what other threads hand it; `Server.PeerWatch` tells a running
handler that its client went away (Go's `Request.Context().Done()` and
`context.AfterFunc`).

```zig
fn events(req: *http.Server.Request, rw: *http.Server.ResponseWriter) !void {
    var es = try http.sse.EventStream.start(rw); // status + headers, nothing sent
    var queue: [16 * 1024]u8 = undefined;
    var hold: http.Server.Hold = .{};
    hold.begin(req, rw, &queue, .{ .heartbeat_ms = 15_000, .heartbeat = ": ping\n\n" }) catch |e| switch (e) {
        error.TooManyHeld => { rw.setStatus(503); return; },
        else => return e,
    };
    defer hold.end();
    hub.add(&hold); // other threads: hold.send("data: ...\n\n"), hold.finish()
    defer hub.remove(&hold);
    if (hold.run() == .shutdown) es.data("bye") catch {};
}
```

- `run` returns `.finished` (after `finish`, queue written), `.peer_gone`,
  `.shutdown` (`shutdownGraceful`/`close` wake every held response), `.idle`
  (`idle_timeout_ms`), `.overflow` or `.write_failed`.
- `send` copies one message into the caller's queue, whole or not at all. A
  message that does not fit fails `error.Full`; `on_full = .end_stream` (default)
  then ends the stream (`.overflow`), `.reject` keeps it open for the feeder to
  drop or retry. (Go's writer blocks, hyper/axum's `Sse` is a bounded channel the
  producer awaits; a feeder thread here has no `Io` to block on.)
- `begin` lifts `response_timeout_ms` for the response; `write_timeout_ms` still
  bounds each write. `Options.max_held_responses` caps held responses
  server-wide (default none: `error.TooManyHeld` past it).
- `PeerWatch.start(req, hook)` after the body is read (`error.BodyUnread`
  otherwise); `gone()`; `stop()` before the handler returns. HTTP/1.1: a peer
  that closes or half-closes is gone, a pipelined next request is not. HTTP/2: a
  reset stream or an ended connection.
- HTTP/2 needs `Options.h2_dispatcher` (OS threads for `Hold`); without it both
  are `error.Unsupported`, as is `PeerWatch` socket-free. A socket-free `Hold`
  works without peer detection. Linux.

### Methods, CONNECT and tunnels

Every method token reaches the handler, as in Go: the standard ones as
`http.Method` members (`.connect` and `.trace` included), anything else
(`PURGE`, `PROPFIND`, a lower-case `get` — methods are case-sensitive) as
`.other`, whose name is `req.methodName()`. A `router` route for `.other`
serves every extension method; `router.any` does not (chi: 405).

`CONNECT host:port` (authority-form, RFC 9112 §3.2.3) arrives with
`req.target` = the authority and an empty `req.path`; it needs no Host. A
forward proxy answers it with `rw.tunnel(200)` — a 2xx without
Content-Length or Transfer-Encoding (RFC 9110 §9.3.6), flushed — and then
`req.upgraded(rw)` is the connection (Go: `WriteHeader` + `Hijack`). Over
HTTP/2, CONNECT is answered 501 unless `Options.h2_allow_connect` is on.
Authority-form is refused for every other method, and `CONNECT *`,
`CONNECT host/path`, `CONNECT user@host` are 400 — Go lets all of them
through (recorded in the Go oracle's divergence table).

On the client, `RequestOptions.method_token` names the method sent for
`.other`; a 301/302/303 turns it into GET, a 307/308 keeps it (Go). `.query`
(RFC 10008: safe and idempotent as GET, with a body) keeps method and body on
301 and 302. The client does not send CONNECT itself (`Options.proxy` builds its tunnels).
The reverse proxy relays any extension method and answers CONNECT 501.
A CONNECT the handler does not take over (`tunnel`, `upgrade`) closes the
HTTP/1.1 connection, and no 2xx to CONNECT carries `Content-Length` or
`Transfer-Encoding`.

### Response trailers

Fields whose value is only known once the body is finished (payload
checksum, row count, generation time) — RFC 9112 §7.1.2 on HTTP/1.1, RFC
9113 §8.1 on HTTP/2, from the same handler code:

```zig
try rw.declareTrailers(&.{ "X-Checksum", "X-Rows" }); // before the head goes out
try rw.writeAll(body);                                 // stream as usual
try rw.setTrailer("X-Checksum", checksum_hex);         // after it
try rw.setTrailer("X-Rows", rows_str);
```

- **Declaring commits the response to chunked framing** — an exact
  `Content-Length` is deliberately not used, and `setHeader("Content-Length",
  …)` afterwards is refused. h2 re-frames that as a trailing HEADERS frame
  with END_STREAM (so the last DATA frame does not carry it).
- **`setTrailer` is a two-gate filter.** The name must not be in the RFC 9110
  §6.5.1 forbidden set (`error.ForbiddenTrailer`: framing, routing, request
  modifiers, auth, response control data, payload-processing fields, plus
  connection-specific ones, `Cookie`/`Set-Cookie` and any `:` pseudo-header),
  **and** it must have been advertised (`error.TrailerNotDeclared`).
  Arbitrary handler-chosen trailers are a request-smuggling / cache-poisoning
  vector — intermediaries treat trailers inconsistently.
- **`endWithTrailers(fields)`** is for a relay: it ends the response with the
  trailers that somebody else sent, announced or not (`grpc-status` never is), in
  their order, a name as often as it comes. The first gate holds, by leaving such
  a field out. Nothing is copied, so there is no limit to their number or length;
  `setTrailer` takes 8 names, in 4 KiB together with the head's fields.
- **Nothing is dropped silently.** A response that cannot carry a trailer
  section — HTTP/1.0 peer, declared `Content-Length`, HEAD/1xx/204/304 —
  fails with `error.TrailersUnsupported` at set time (check
  `rw.trailersSupported()` first if you must serve HTTP/1.0 too), or fails
  `end()` in the one case only `setStatus` could have caused.
- Reading them is symmetric: `req.trailer("X-Checksum")` /
  `req.iterateTrailers()` work on both protocols, valid once the request body
  has been drained to end-of-stream. On the client, `Client`'s
  `Response.trailer(name)` (HTTP/1.1 chunked and h2 alike, once the body is
  read; `trailersTruncated()` when an h1 section outgrew what `max_head_bytes`
  left after the head) and `h2_client`'s `Response.trailer(name)` /
  `Response.trailers`.

The codec works **without a socket**: `h1.RequestHead.parse` +
`Server.RequestBody` decode requests from any `std.Io.Reader`,
`Server.ResponseWriter` emits to any `std.Io.Writer`, and
`Server.serveStream` runs the whole per-connection loop over an arbitrary
Reader/Writer pair — that is what the offline tests (and the future
`router`) use.

### HTTP/2 server: streaming in both directions

The h2 serving loop (`Options.enable_h2c`, or `h2_server.serveStream` behind
your own TLS) runs the *same* `Options.handler` as HTTP/1.1. Both directions
stream, and both can be live on one stream at once. What the handler sees is
held to the same rules on both protocols: an h2 field is validated per RFC
9113 §8.2.1 (a CR/LF/NUL in a value, or a name that is not a lowercase token,
resets the stream), and `:path` passes the h1 path guard — dot-segments
collapsed, NUL/`%00` → 400, over-long → 414 — before it becomes `req.path`.

**Responses stream always — no opt-in, and no second code path.** The
handler still writes an ordinary HTTP/1.1 response through `ResponseWriter`;
what changed is that the h1→h2 re-framing now happens *as it is written*
rather than after it. So the whole `ResponseWriter` feature set (gzip,
ranges, conditional requests, content negotiation, response trailers) works
on h2 unchanged — none of it knows the difference — and there is exactly one
response engine that cannot drift from itself:

```zig
// Nothing h2-specific. Reaches the client progressively on both protocols.
try rw.setHeader("Content-Type", "text/event-stream");
while (try next_event()) |ev| {
    try rw.writeAll(ev);
    try rw.flush();     // h1: a chunk. h2: a DATA frame. Compressed or not.
}
```

A response that fits `response_buffer_size` is still framed exactly as
before (HEADERS + one DATA frame carrying END_STREAM); past that it streams,
under §5.2 flow control, without ever holding the whole body. The one visible
consequence: a handler that fails *after* part of the body is already on the
wire can no longer be rewritten into a clean 500 — that stream is reset with
INTERNAL_ERROR (h1 kills the connection in the same situation).

**Request bodies are buffered until END_STREAM by default, and stream
per-route on opt-in** (`Options.h2_stream_request`). The default is not
laziness. Two answers this server gives *before* a handler runs — 413 for a
body over `max_body_bytes`, a reset for a `content-length` that disagrees with
the DATA total (RFC 9113 §8.1.1) — both need the whole body first, and h1
only manages them because it knows the length up front. Opting a route in
trades those two pre-dispatch answers for h1's actual behavior:

```zig
fn streamUploads(_: ?*anyopaque, p: http.Server.H2RequestPreview) bool {
    return std.mem.eql(u8, p.path(), "/upload");
}
// …
.enable_h2c = true,
.h2_stream_request = streamUploads,
```

On such a route the handler is dispatched when the HEADERS arrive and
`req.reader()` yields DATA as it lands (blocking only when nothing has
arrived, ending only at END_STREAM). Both checks stay: over `max_body_bytes`
the read fails and the answer is 413, and a `content-length` mismatch resets
the stream with PROTOCOL_ERROR as soon as it shows, which fails the read. A stream that is reset, or a connection
that ends, fails the read too, behind the octets that had arrived: a cut body never looks whole. `req.trailer()` /
`iterateTrailers()` are the same surface as everywhere else — the trailer
HEADERS frame is materialized into it once the body ends. Whether a body follows
and how long it is, `req.head.bodyLength()` says over every version (`.unknown`:
no length was declared); `req.head.chunked` is about HTTP/1.1 alone.

**Body limits for one route** (`Options.body_limits`, HTTP/1.1 and HTTP/2;
`http3` has the same hook, and `Options.h2_body_limits` is one for HTTP/2
alone). The server's timeouts and `max_body_bytes` hold for every request. A
route that needs others answers for itself, from the same preview
`h2_stream_request` sees (over HTTP/1.1 the names of HTTP/2 answer too:
`:path`, `:method`, `:authority`, a field in lower case):

```zig
fn bodyLimits(_: ?*anyopaque, preview: http.Server.RequestPreview) http.Server.BodyLimits {
    // A conversation in both directions: the client may be quiet for an hour.
    if (std.mem.startsWith(u8, preview.path(), "/rpc/")) return .{ .timeout = 0 };
    // Uploads: 64 MiB, and at least 1000 octets a second in every minute.
    if (std.mem.eql(u8, preview.path(), "/upload"))
        return .{ .max_bytes = 64 << 20, .timeout = 60 * std.time.ns_per_s, .rate = 1000 };
    return .{}; // the server's limits
}
// …
.body_limits = bodyLimits,
```

`timeout` is in nanoseconds, `rate` in octets a second, `max_bytes` in octets
(`std.math.maxInt(u64)`: none); a field left out keeps the server's value. A
`content-length` over `max_bytes` (the route's, else the server's) is answered
413 when the head is in, on every version, before an octet of the body is kept;
over HTTP/2 and HTTP/3 only that stream ends.

Over HTTP/2, as with the server's own values (`h2_limits.body_timeout`,
`h2_limits.body_rate`), a body its handler reads (`h2_stream_request`) has a
clock only with a rate, so a `timeout` alone is for bodies the server collects.
Read a route with a larger `max_bytes` as it arrives: a body the server
collects counts against one sum for its connection, and the 413 of another
request whose octets go over it ends the connection.

Over HTTP/1.1 the handler always reads the body, and the server's clocks are
`read_timeout_ms` (one read that stands) and `request_timeout_ms` (head and
body together, 60 s by default). `timeout` stands in for the first while the
body is read, `rate` for the second: with a rate the body may take as long as
it brings that many octets over each `timeout` of waiting, with `rate = 0` as
long as one read never stands for `timeout`, and `timeout = 0` takes every
clock off it. So an upload route says a rate (or 0): `timeout` and `max_bytes`
alone leave it under the server's 60 s. The rate counts what the connection
brings (chunk framing and TLS records included). The route's clocks hold while
its handler has the request: what a handler leaves unread is read under the
server's again. A server driven through `serveStream` has the caller's clocks,
and of the answer only `max_bytes` is used.

- **Receive-side flow control differs by surface, on purpose.** A *buffered*
  body's WINDOW_UPDATE goes back on **arrival**: nothing can consume an
  octet before END_STREAM, so waiting for consumption would withhold exactly
  the credit the peer needs to send the END_STREAM the dispatch is waiting
  for — any upload past the initial 64 KiB window would deadlock. The memory
  is bounded by `max_body_bytes` instead. A *streaming* body's credit goes
  back on **consumption**, the same policy and the same argument as the h2
  client's `readBody`: an octet sitting unread in our buffer is still
  occupying us, so unread octets can never exceed the advertised window
  however slowly the handler reads. Either policy applied to the other
  surface is a bug.
- **The window all requests of a connection share is given back on arrival**,
  whatever the surface, so requests that wait for a handler never keep out
  the bodies of the running ones, however few handlers there are.
- **What one HTTP/2 connection can make the server hold** of request bodies:

  | Bodies | Bound | At the defaults |
  |---|---|---|
  | collected (the default) | `max_body_bytes`, for all requests of the connection together | 1 MiB |
  | streamed (`h2_stream_request`), and tunnels | `h2_limits.max_concurrent_streams` × 65 535 octets | 100 × 65 535 = 6.5 MB |

  That many octets nobody has read. The memory for them can be more: a
  buffer grows by halves, up to half as much again, and beside a handler that
  reads, what it has read is dropped in batches, up to one window more. Count
  up to three windows (200 KB) for each streamed request a handler reads. The
  second line is reached by a client that starts 100 uploads to streaming
  routes at once and handlers that do not read them; it was 64 KiB until
  2026-12-25. **To lower it** where many connections share little memory,
  lower `max_concurrent_streams` (32 make 2 MB), or set
  `h2_limits.max_unread`, one number for all streamed bodies of a connection
  that are not read yet. With `max_unread` below 65 535 octets for each
  request a client has open at once, uploads that wait for a handler can stop
  the running ones again, until `h2_limits.unread_timeout` (60 s) resets one.
  Tunnels do not count, nor does a request that was reset or is malformed
  while its handler still runs: each holds 65 535 octets at most.
  A client that fills all of it and then says nothing loses the connection
  after `read_timeout_ms` (10 s). One that keeps sending a little does not,
  only after `max_h2c_connection_ms` (4 h, for reads and writes alike): count
  on the bound above for every connection you admit. A request head that
  comes a little at a time is another matter: `h2_limits.head_timeout` (60 s)
  ends the connection when a header block is not whole by then (over TLS
  the time counts from the record that brings the block's first octet).
- **Credit is coalesced either way** (like nghttp2, h2o and Go's
  `x/net/http2`): returned credit goes out as one WINDOW_UPDATE per window
  once it reaches half the window or at least what the peer may still send,
  so a peer sending 1-octet DATA frames gets O(bytes / 32 KiB) updates back,
  not two per frame. Below that the peer still has over half a window to
  send into.
- **With an `h2_dispatcher` a write that waits for the client does not stop the reading**, over TLS too: a client on one
  blocking thread that writes before it reads gets through. What the server owes such a client is bounded; one that asks on
  and on and reads nothing is not read any more. Keep `write_timeout_ms` on: it is what ends such a connection. A tunnel
  over HTTP/1.1 (`Server.Upgraded`) with `Options.tls`, read by one thread and written by another, is safe, but its reads
  do wait for a write that waits, unless the handler calls `Upgraded.share()` before it starts the second thread:
  `const up = req.upgraded(rw).?; try up.share();`. It costs a copy of what is written, so a tunnel of one thread
  leaves it out. An upgraded connection has no timeouts left, the write stall included: a handler that only carries
  octets and has no ping of its own calls `up.setWriteTimeout(ms)`, or a client that stops reading holds it for as
  long as it keeps the connection.
- **Concurrent handlers on OS threads (`h2_dispatcher` without `io`) park
  while they wait** for credit or for request body, and give up after
  `Dispatcher.stall_timeout_ms` (60 s, nginx's `send_timeout` /
  `client_body_timeout`) without the stream moving: a response write ends
  the stream with RST_STREAM(CANCEL), a body read fails.
- **A handler that never reads the body cannot wedge the connection.** It
  gets no stream-level credit (it is not invited to send more), and when the
  response is done the stream is retired with RST_STREAM(NO_ERROR) — RFC
  9113 §8.1's "complete response before the request finished". The
  connection's window has had its octets back on arrival.

## Server behavior notes

- **Concurrency = task per connection** (Go's model): `serve` accepts and
  spawns each connection into an `std.Io.Group` (`Io.concurrent`; with
  `std.Io.Threaded` that is one OS thread per connection). `serve` returns
  only after all connection tasks drain. Limiting concurrency is the later
  `throttle` module's job.
- **Keep-alive:** HTTP/1.1 persistent by default; `Connection: close`
  honored both ways; unread request bodies are drained up to 256 KiB before
  the next request (beyond that the connection closes). HTTP/1.0
  connections always close (no keep-alive opt-in) and large 1.0 responses
  use identity-until-close instead of chunked.
- **Response framing (Go-like):** bodies that fit the response buffer
  (`response_buffer_size`, default 4 KiB) get an exact auto
  `Content-Length`; larger bodies switch to chunked streaming — **silently**,
  which has bitten a consumer whose own minimal HTTP client on the other end
  does not decode `Transfer-Encoding: chunked`. If a response can exceed the
  buffer and the peer is such a client, set an explicit
  `rw.setHeader("Content-Length", …)` on it instead of relying on the auto
  framing. A `Content-Length` set via `setHeader` selects identity framing
  and the byte count is enforced (mismatch → connection close; before the
  head is sent it degrades to a 500). HEAD/204/304 never send a body; HEAD
  mirrors GET's Content-Length when known.
- **Auto headers:** `Date` (IMF-fixdate) + `Server` on every response,
  overridable via `setHeader`; `Connection`/`Transfer-Encoding` are managed
  by the writer (`setHeader("Connection", "close")` requests a close,
  Transfer-Encoding is ignored). `setHeader` replaces same-named headers;
  `Set-Cookie` repeats through `addSetCookie`. To omit
  either auto header instead of overriding it, set `Options.server_name =
  null` (`Server`) — omits `Server`; `.emit_date = false` — omits `Date`.
  Both default to their historical always-on behavior, and both are also
  available on the socket-free codec (`StreamOptions.server_name = null` /
  `.now = null`), which the socket path now agrees with byte-for-byte.
- **Handler helpers (Go's, held to Go by the oracle):** `rw.addHeader`
  (another line, Go `Header.Add`), `rw.getHeader`, `rw.delHeader`;
  `rw.redirect(req, location, status)` (Go `http.Redirect`: a relative
  location is joined to the request path and cleaned, non-ASCII escaped, a
  GET gets the small HTML body; a location resolving to `/\host` is refused);
  `rw.writeError(status, msg)` / `rw.notFound()` (Go `http.Error`/`NotFound`:
  plain text, `nosniff`, a declared length dropped); `req.headerAll(name)`
  (every line, Go `Header.Values`); `req.basicAuth(&buf)` and
  `http.basicAuthHeader` for the client (RFC 7617 as Go reads it);
  `Server.BodyLimit` (Go `MaxBytesReader`: a per-handler cap below
  `max_body_bytes`, a declared length over it refused before `100 Continue`,
  the connection closed after it trips).
- **Interim responses:** `rw.sendInterim(103, &.{.{ .name = "Link", .value =
  "</app.css>; rel=preload; as=style" }})` sends Early Hints (RFC 8297) at once,
  while the handler still works on the answer; `rw.sendInterim(100, &.{})`
  invites the body before the first read does. HTTP/1.1, HTTP/2 and HTTP/3; an
  HTTP/1.0 client gets none. At most `ResponseWriter.max_interim` (4) per
  response, none after the final head (`error.HeadersSent`), no 101 (that is
  `upgrade`) and no `Content-Length`, `Transfer-Encoding` or connection field.
  It writes to the client, so it may block as `flush` does. `ProxyHandler`
  passes the interim responses of a backend on, but a 100.
- **Priorities over HTTP/2 (RFC 9218):** with `Options.h2_priorities` the server
  reads the `priority` field of a request and PRIORITY_UPDATE frames, starts the most
  urgent request first and, with an `h2_dispatcher`, sends its DATA first; equal
  incremental responses take turns. Off by default: an urgent response without
  an end holds the others up for as long as it lives. Not behind a proxy that puts several clients on one
  connection. HTTP/3 orders its responses by the same rules, always.
- **More of Go's `net/http`, held to Go by the oracle:** `http.serveContent(req,
  rw, bytes, .{ .etag, .last_modified, .content_type })` (Go `ServeContent` for
  an in-memory representation: preconditions → 412/304, `If-Range`, one range →
  206, several → `multipart/byteranges`, none satisfiable → 416, a set larger
  than the representation served whole, `Content-Type` given / already set /
  sniffed, exact `Content-Length`, HEAD; files with descriptors and
  precompressed variants are `staticfiles`); `http.detectContentType(bytes)`
  (Go `DetectContentType`, the WHATWG MIME Sniffing tables over the first 512
  bytes); `http.CrossOriginProtection` (Go 1.25's token-free CSRF guard:
  `check(req)` refuses a non-GET whose `Sec-Fetch-Site` is cross-site, or
  without it whose `Origin` names another host, unless the origin is trusted
  or the `bypass` predicate — Go's `ServeMux` bypass patterns — accepts it;
  `deny(rw, err)` is Go's 403); `http.serveByAlpn(negotiated, in, out, peer,
  .{ .h1, .h1_buffers, .h2, .gpa })` (Go `ServeTLS`'s protocol choice for a
  connection your TLS layer terminated: h2 when ALPN picked it, HTTP/1.1
  otherwise).
- **Errors:** malformed head → 400, a `#` in the request target included (an escaped `%23` is data;
  over HTTP/2 and HTTP/3 the stream is reset, as for every malformed `:path`); oversized head → 431; over-long
  request line → 414; oversized body → 413; unsupported HTTP version →
  505; missing Host on 1.1 → 400 (not for CONNECT, as Go);
  `Transfer-Encoding` without chunked → 400 (Go answers 501 here);
  handler error → 500 when nothing was sent (413 when a body cap was the cause, 400 when
  the request body's framing was broken; `Request.bodyOverCap` reports the 413 case),
  otherwise the connection dies mid-response. `Expect: 100-continue` is acknowledged on the handler's first body read
  (`Request.reader`); a handler that answers without reading never invites
  the body, and the response then closes the connection.
- **TLS:** `Options.tls = .{ .config = &tls_config }` (a `tlsserver.Config`, `alpn_protocols`
  `h2` and `http/1.1`) terminates it on the listener; or terminate in front (any proxy, or your own
  TLS layer over `serveByAlpn` / `serveStream`). **PROXY protocol:** `Options.proxy_protocol = .{ .trusted = ... }`
  reads a balancer's HAProxy header so `Request.peerAddress` is the real client's. **h2 CONNECT:**
  `Options.h2_allow_connect` hands the tunnel to the handler (501 otherwise). **WebSocket over HTTP/2** (RFC 8441):
  `Options.h2_websocket = true` with an `h2_dispatcher`; the handler is the one of HTTP/1.1 (`websocket.accept`), and holds
  one of the dispatcher's `max_concurrent_handlers` (8 by default) for as long as the WebSocket lives. **Other protocols
  of an extended CONNECT over HTTP/2** (`connect-udp`, `connect-ip`, your own): `Options.h2_connect_protocols` names
  them, and the handler takes one with `ResponseWriter.upgrade`. **A tunnel without a handler:**
  `Request.upgraded(rw).?.leave(&tunnel)` as the handler's last call leaves the tunnel to its connection, so that it
  holds no task. `tunnel` is a `Server.LeftTunnel` inside a struct of yours:

  ```zig
  const Mine = struct {
      left: http.Server.LeftTunnel = .{ .on_data = onData, .on_end = onEnd },
      lock: std.Io.Mutex = .init,

      // On the connection's task and under its lock: take the octets and go. `left.reply` may answer from here.
      fn onData(l: *http.Server.LeftTunnel, bytes: []const u8) http.Server.LeftTunnel.Next { ... }
      // Once, after the handler has returned; then the memory is yours again.
      fn onEnd(l: *http.Server.LeftTunnel, why: http.Server.LeftTunnel.End) void { ... }
  };
  // From any other task, under `lock`, which `onEnd` takes too: all of `bytes`, or WouldBlock and none. Never waits.
  mine.left.send(bytes) catch |err| ...;
  // Under `lock` too. True: it is over, `onEnd` does not come, and the memory is yours.
  if (mine.left.end()) ...;
  ```

  Over HTTP/1.1 and HTTP/3 `leave` is `error.Unsupported` with nothing changed, and the handler stays in the tunnel as
  ever. [`connectudp`](../connectudp/README.md) and [`connectip`](../connectip/README.md) serve their tunnels so.

- **A response that outlives its handler** (a stream of events), for who serves connections with
  `h2_server.serveStream`. The handler begins the response, calls `rw.detach()` and returns; from then on
  `h2_server.Detached` pushes to it. With a `dispatcher` from any task (the same function may be
  the hook of HTTP/3):

  ```zig
  .dispatcher = pool.dispatcher(),
  .on_detached = onDetached,
  .on_detached_ctx = &hub,

  fn onDetached(ctx: ?*anyopaque, d: http.h2_server.Detached, event: http.h2_server.DetachedEvent) void {
      const hub: *Hub = @ptrCast(@alignCast(ctx.?));
      hub.lock(); // the lock that is held around every push, close and flush
      defer hub.unlock();
      switch (event) {
          .open => |id| hub.add(d, id), // `d.ptr` is what `h2_server.connectionOf(req)` was in the handler
          .room => |id| hub.pushAgain(d, id), // a push said WouldBlock, and as much fits now
          .gone => |id| hub.remove(d, id), // the last word for this one; `d` may be dead afterwards
          else => {}, // later versions may tell more
      }
  }
  // From anywhere, under that lock: all of `bytes` or none. Never waits for the client.
  d.push(id, bytes) catch |err| ...; // WouldBlock: wait for `room`; else `d.close(id)`
  d.flush() catch {};
  ```

  `Overloaded` is a push longer than 65 535 octets, the window HTTP/2 begins with, and than any the client gave so far (cut it), or no
  memory or task to send it: no `room` follows. A client may give no room for ever, so set a limit to how long you wait for `room`, and
  close. **Stop in
  `gone` what you started for a response**: a client that opens and resets them is bounded by its number of streams only.
  `connectionOf` is an address that a later connection uses again: drop what you noted for a connection when its `serveStream`
  has returned. **From `LeftTunnel.on_data`** push only to responses of the same connection, and without your lock, since the
  lock of the connection is held there; to publish to others, queue the octets and push them from another task. Two connections
  that push to each other from there wait for ever. **`.end_read`** (with `.end_read_ctx`) shuts the receive side of
  your transport down; with it a connection ends as soon as its last stream after a GOAWAY does, and without it at the client's next frame.
  A TCP socket whose receive side is shut down answers what the client still sends with a reset as soon as you close it: wait until
  the client has taken what you wrote (`SIOCOUTQ` on Linux), as `Server` does.

  Without a `dispatcher` it is `on_detached_idle`, called before each blocking read.

## Multicore accept engine (SO_REUSEPORT thread-per-core)

`Options.accept_threads` (default 1 = the classic single accept loop on the
caller's thread) opts into an N-listener engine: `bind` binds N listener
sockets on the same address — each with SO_REUSEPORT (`reuse_port`,
forced on) — and `serve` runs N independent accept loops, each on its own
OS thread pinned to a distinct core (Linux `sched_setaffinity`; a
best-effort no-op elsewhere). The kernel load-balances incoming connections
across the listeners (the nginx/glommio model), so there is **zero
cross-core accept contention** and no thundering herd on one listen queue.
Each accept loop owns its own `Io.Group`; `shutdown` drains all N, `serve`
returns once every listener's connections have drained. Pass
`http.Server.cpuCount()` for one listener per core. With an ephemeral port
(port 0) all N listeners share the *resolved* port. io_uring is deliberately
not used — its net vtable is `Unavailable` in std 0.17.

```zig
var server = http.Server.init(io, gpa, .{
    .handler = handler,
    .accept_threads = http.Server.cpuCount(), // one core-pinned listener per CPU
});
```

## Reverse proxy (`http.proxy`)

`http.proxy.ProxyHandler` is a `Server.Handler` that forwards a request to a
backend through the `Client` and streams the response back — the forwarding
half of an API gateway. It strips hop-by-hop headers both ways (RFC 9110
§7.6.1: `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`,
`Upgrade`, every `Proxy-*`, and every field named in the request's
`Connection`), appends the socket peer to `X-Forwarded-For`, sets
`X-Forwarded-Proto` / `X-Forwarded-Host`, injects `Via: 1.1 <pseudonym>`
(both directions), rewrites `Host` to the backend authority (default),
streams request and response bodies without full buffering, and maps a
dead backend → **502**, a timeout → **504**, no selectable backend → **503**,
a target with a `.` or `..` segment written with `%2e` → **400**, a request
whose `Connection` lists more than 32 different names → **400** (a backend's
answer with as many → **502**). An `Upgrade`
the backend accepts passes through, and so does a WebSocket that came over
HTTP/2 or HTTP/3 (the front server's `h2_websocket` / `websocket` option): an
HTTP/1.1 backend sees the upgrade, an `.h2c`/`.h2` one an extended CONNECT, if it
offers it (else **502**). The interim responses of a backend (103 Early Hints) go
on, and `OPTIONS *` reaches it as `*`.

Request body and response go side by side, so a bidirectional gRPC call works, and
an answer may come before the body is through (a 413, say): it goes to the client at
once, and when it is complete the backend gets no more of the body. While the body
is on its way every piece of the response is flushed. The head of a stream (a
response of undeclared length, `text/event-stream`) goes on when it comes, before
its body; when the backend fails after that, the response breaks off.

The body beside the response needs the socket server (`Request.io`) for HTTP/1.1
clients and an `h2_dispatcher` for HTTP/2 ones; without
a dispatcher an HTTP/2 request's body is sent whole first, and a client that waits
for an answer before it sends more stands still until a timeout. A two-way call that
is quiet for long also needs the timeouts of server, client and pool set for it, and
one that says much needs room: `Server.Options.max_body_bytes` (1 MiB) counts all of
its request, `Config.h2_max_body_bytes` (8 MiB) each direction to an HTTP/2 backend.
Trailers of a response go on, announced or not (`grpc-status` never is), in their
order and a repeated name with all its values, as through Go's `ReverseProxy`. The
limits are those of the clients that read them: `Client.Options.max_head_bytes` for
head and trailers of an HTTP/1.1 backend, the header block limit of the pool's
sessions for an HTTP/2 one, and 64 KiB for one field towards an HTTP/2 or HTTP/3
client. A trailer that does not fit breaks the response off; the client never gets
one that looks whole without its `grpc-status`. What is left out without a word:
fields that no trailer section may have (`Server.forbiddenTrailerName`), and the
trailers of a response that has no such section (it has a `Content-Length` or no
body, or the client speaks HTTP/1.0). Trailers of a request are dropped.

A backend that takes nothing more holds nobody up for long once its answer is complete:
over HTTP/1.1 its connection is closed, over HTTP/2 the stream is reset behind the piece
of the body that was on its way. The connection stays with the other calls for as long as
the backend takes some of it, and is given up when no octet left for a second. Until then
an HTTP/2 or HTTP/3 client, which has the body of the answer, waits for its end and its
trailers: 20 s at most, behind a backend that is slow and has windows larger than the
socket's buffer. An HTTP/1.0 client, whose answer ends with the connection, waits as long.

```zig
var client = http.Client.init(io, gpa, .{});
var ph = try http.proxy.ProxyHandler.init(.{
    .client = &client,
    .backend = .{ .host = "10.0.0.1", .port = 8080 },
});
var server = http.Server.init(io, gpa, .{
    .handler = http.proxy.ProxyHandler.handler,
    .context = &ph,
    .accept_threads = http.Server.cpuCount(),
});
```

Backend selection is a **seam** (`Config.selector` — a `ctx + fn` returning
a `Backend`), not a hard dependency, because `http` is foundational and
`router`/`upstream` sit *on top of it* (importing them back would cycle or
drag the resilience/probe stack into every `http` consumer). An
`upstream.Pool` (load-balanced, health-checked backends) or a `router`
route composes from above through that seam; `resilience` wraps the
forward operation there too. Backends can also be forwarded over **HTTP/2**
per-backend (`Backend.protocol` = `.h2c`/`.h2`), multiplexed through an
`h2_upstream.Pool` — see "Reverse proxy" below. **Known gaps this pass:**
no shared response buffer pool for the *server*-side `ResponseWriter`
(the *client*-side one, `Client.Options.buffer_pool`, already exists).
Backend connection pooling is **not** a gap: `Client` keeps a keyed idle
`Pool` on by default, and every backend connection this handler opens is
checked out of and returned to it transparently.

## Direct-internet posture (Phase 2.1 hardening)

The server is built to run **without a reverse proxy in front**. Model:
Go `net/http` (`ConnState`, `MaxHeaderBytes`, `ReadTimeout`) + nginx
(`client_max_body_size`, `limit_conn`).

**Client identity.** `req.peerAddress()` is the socket peer (`?IpAddress`;
null only when the codec runs socket-free via `serveStream` without
`StreamOptions.peer`), `req.connRequestIndex()` the 0-based request ordinal
on the connection. `ratelimit` keys on the peer when no trusted
`X-Forwarded-For` is present; `abuseguard` builds per-IP caps/bans
on the same surface.

**Admission.** `Options.on_connect(ctx, peer) → .accept | .reject` runs on
the accept loop right after `accept`, before any allocation or read —
keep it fast and thread-safe. A `.reject` **closes the socket without
writing anything** (no 429/503; nginx `limit_conn` answers 503, we drop at
the TCP level so abusive peers cost no response bytes — a polite 503 can
be layered as middleware). `Server.activeConnections()` is a thread-safe
count of admitted, not-yet-closed connections — the enforcement input for
a global cap. `Options.on_conn_state` optionally observes
`new / active / idle / closed` per connection (Go ConnState-style;
`active` fires when a request head arrived, not on the first byte;
rejected connections fire nothing). `Options.on_conn_closed` is a
second, optional callback fired once per admitted connection, after
`.closed` and after the cause is known, with a `Server.ConnSummary`
(`peer`, `requests`, `duration_ns`, `end`: `normal`, `timed_out`,
`errored`, `refused`, and `timeout_phase`: `idle`, `head`, `body` or `write`
when `end` is `timed_out`, else null) — h1 and h2c alike. `Options.on_error` is Go's
`ErrorLog` as a callback: a handler error (`handler_failed`, with the
error), a request the server refused (`request_refused`, with the status it
was answered with, 0 for a stream that was reset, and a name of
`Server.RefusedError` for what its client did: `error.BadTarget`,
`error.BodyTooLarge` …), a server-side failure (`server_failed`: 503 no
working memory, 500 broken framing) and `accept` errors (`accept_failed`) —
h1, h2 and h3 alike; success never calls it. Over HTTP/2 it also hears of a
client that broke the protocol itself: `connection_violated` once, before the
connection ends, and `stream_violated` for a stream that was reset
(`h2_limits.max_reset_streams` bounds how often).

**Memory per connection.** An idle admitted connection costs about 46 KiB
before its first byte (its buffer slab and bookkeeping), and the server has
no built-in connection cap: `Options.on_connect` is the admission control and
`Server.activeConnections()` its input, so size `max connections x 46 KiB`
into the process budget. With `Options.tls` every connection has its TLS
record buffers on top (about 16 KiB for input and the handshake flight for
output; `tls_listener.Options`).

**Size limits** (all configurable in `Options`):

| Limit | Default | Response |
|---|---|---|
| `max_header_bytes` — whole request head | 16 KiB | 431 |
| `h2_limits.max_header_block` — the same as it is sent over HTTP/2, compressed | 4 × `max_header_bytes`, at least 64 KiB | GOAWAY |
| `max_request_line_bytes` — request line (within the head budget; null = off) | 8 KiB | 414 |
| `max_body_bytes` — request body (null = off) | 1 MiB | 413 |

An over-limit **declared** Content-Length is refused before the handler
runs (and before any `100 Continue`). A **chunked** body is capped *while
streaming*: the handler's body reader fails once decoded bytes cross the
cap, the server answers 413 (if nothing was sent) and closes. Bodies are
never buffered — memory per connection is a fixed buffer slab regardless
of body size; the cap protects body-buffering handlers and bandwidth, not
server memory.

**`max_body_bytes` defaults to 1 MiB — set it to `null` for any route that
streams or accepts real uploads,** or every request body over 1 MiB gets a
413 before the handler ever runs. This is the single most likely first-run
failure for a new consumer moving real traffic onto this server. It applies
to `enable_h2c` requests identically (`Server` forwards the same value into
the HTTP/2 path), so raising or nulling it once covers both protocols.

**Timeouts** — enforced through `std.Io` alone: every blocking read or write
arms a deadline, and one reaper task per `serve` shuts down the sockets whose
deadline passed, at most one tick late (a tenth of the shortest timeout,
1..100 ms). An `Io` that cannot run that task concurrently serves without
timeouts:

| Timeout | Default | Bounds |
|---|---|---|
| `read_timeout_ms` | 10 s | any single read **stall**: head wait, body wait, keep-alive idle |
| `request_timeout_ms` | 60 s | one whole request read — head + body from the request's first byte, **dribble included** (Go `ReadTimeout`; re-checked at every refill, so slowloris byte-trickling is bounded). The keep-alive wait before it is not counted (it was until 2026-10-12). Handler compute and response writing are not counted. **It also bounds what comes before the first request**, from `accept`: the PROXY header, the TLS handshake and the look for the HTTP/2 preface share one such budget (with `read_header_timeout_ms`, when set, as the tighter one), and on HTTP/1.1 it starts with the first octet that arrives during the wait for a request, so TLS records that carry nothing of a request cannot hold the connection |
| `read_header_timeout_ms` | off | the head alone, absolute from its first byte (Go `ReadHeaderTimeout`): a head sent a line at a time passes every stall timeout, not this |
| `idle_timeout_ms` | off | the keep-alive wait for the next request, absolute, in place of `read_timeout_ms` there (Go `IdleTimeout`) |
| `write_timeout_ms` | 10 s | any single write **stall** (peer stops reading — slow-read attack); per socket write. A trickle-reading peer restarts the window per write |
| `response_timeout_ms` | off | the whole response, absolute from the end of the request head — handler time included, enforced on the writes (Go `WriteTimeout`). A streaming handler moves it with `req.setWriteDeadline(ms)`, a long upload its read deadline with `req.setReadDeadline(ms)` (Go `ResponseController`) |

0 (or null for the size limits) disables the individual bound.

A **cancelation is not a stall.** Cancel the task `serve` runs on, whether it
accepts or waits for its connections after `shutdown`: it ends them all as
`close` does, cancels their tasks and returns `error.Canceled`, and the server
is closed. (Or cancel the connection tasks alone, `Group.cancel` on the group
`serve` fills.) Then
each connection leaves its read or write wait immediately, rather than
sitting out the remaining `read_timeout_ms`/`write_timeout_ms` first: the
waits are ordinary `std.Io` reads and writes. Handing a caller-owned stream to `serveStream` (the BYO-TLS
entry) is the exception: there is no fd to consult there, a cancelation
arrives as `error.ReadFailed`, and recovering the real cause from the
concrete reader's `err` field belongs to whoever built it. Both entry points
say so in their doc comments.

## Response compression (Phase 2.2)

Negotiated **gzip** response compression, `Options.compression: ?Compression`
— modeled after the Go `net/http` gzip-handler / nginx `gzip` semantics
(std `std.compress.flate` + RFC 9110/1952 behavior, no third-party code).

**Posture: off by default** (`null` — zero behavior change); `.{}` enables
with safe defaults:

| Knob | Default | Meaning |
|---|---|---|
| `min_size` | 1 KiB | plain-body size below which compression is skipped (nginx `gzip_min_length`). A body whose size is *unknown* when it starts streaming (no declared length, outgrew the response buffer) is compressed regardless — nginx's unknown-length behavior |
| `level` | 6 | flate level 1 (fastest) … 9 (best); 6 = zlib / Go default. Out-of-range clamps |
| `content_types` | see below | compressible-type allowlist |

**Default allowlist:** `text/` (every text subtype), `application/json`,
`application/javascript`, `application/xml`, plus the structured-syntax
suffixes `+json` / `+xml` (covers `image/svg+xml`,
`application/problem+json`, Atom/RSS…). Entries match the response
`Content-Type` case-insensitively with parameters (`; charset=…`) stripped;
entry forms: exact, `type/` prefix (trailing `/`), `+suffix` (leading `+`).
No `Content-Type` → never compressed.

**Negotiation (RFC 9110):** compressed only when the request's
`Accept-Encoding` admits gzip — an explicit `gzip` (or `x-gzip`) entry wins
over `*`; `q=0` is a refusal; an **absent header compresses nothing** (the
conservative Go/nginx middleware posture). **Eligibility:** a body must
exist (HEAD/1xx/204/304 never compress; HEAD advertises the identity
variant), the response must not already carry a `Content-Encoding`
(handler-set = pre-compressed → passed through, never double-compressed),
HTTP/1.1 only (nginx `gzip_http_version 1.1`; 1.0 has no chunked framing).

**Encoding path — streaming** (the SPEC's preferred option): handler bytes
→ `std.compress.flate` gzip encoder → the existing chunked framing.
Handler code is unchanged — it writes normally and the server compresses
transparently in bounded memory. Compressed responses are therefore always
`Transfer-Encoding: chunked` with **no** `Content-Length` — a
handler-declared length is dropped from the wire, exactly like Go's gzip
middleware and nginx (the declared byte count is still enforced against
what the handler writes). **`Vary: Accept-Encoding` goes on every response
while compression is enabled** — compressed or not — so caches key
correctly for clients that didn't opt in (added next to a handler-set
`Vary` unless that one already covers Accept-Encoding or `*`).

**Cost:** one gzip encoder state per connection while enabled — ~290 KiB
(deflate's inherent window + match tables; zlib pays the same), allocated
at connection admission, reused across keep-alive requests. Socket-free
`serveStream` callers pass it via `StreamBuffers.gzip`
(`Server.GzipScratch`); without it, `StreamOptions.compression` stays
inert. `deflate` is not implemented (it adds nothing over gzip).

**Other codings (zstd, br): `ResponseWriter.encoder`.** An embedder that
negotiates a coding itself arms `encoder: ?Server.Encoder` -- a token for
`Content-Encoding` plus `begin(ctx, dst, plain_len) -> *Writer` and
`finish(ctx)` -- and eligible responses go through it instead of gzip (it
wins over `accept_gzip`; it does nothing while `compression` is null). The
eligibility gate, chunked framing, declared-length enforcement, weak `ETag`
and `Vary` are the gzip pipeline's, unchanged; `plain_len` is the plain
body's exact size when known (buffered, or declared). A flush of the writer
`begin` returned must put everything written so far into `dst`, decodable at
once (a sync flush): `ResponseWriter.flush` relies on it, and with it every
Server-Sent Event. This module links no
codec for it -- a server that never builds an `Encoder` carries none.

**The serving loops negotiate one themselves: `encoder_provider`.** Give
`Options` (or `StreamOptions`, `h2_server.Options`) a
`Server.EncoderProvider.init(name, ctx, acquire, release)` -- the coding's
token plus `acquire(ctx) ?Encoder` and `release(ctx, Encoder)` over the
caller's own pool -- and `serve`,
`serveStream` and h2 pick it per request from `Accept-Encoding`: it wins when
its q-value is at least gzip's (a tie goes to it, as nginx, Caddy and Go's
`klauspost/compress` handlers choose zstd), or when gzip is not acceptable; an
absent header admits nothing. It rides on `compression`: inert without it, and
the same eligibility gate decides. An encoder is acquired only for a response
that passed the gate -- a small or binary answer never touches the pool -- and
given back when the request is over, a detached one included. `acquire`
returning null (pool empty) falls back to gzip, else identity. With streams
served concurrently (a threaded `serve`, the h2 dispatcher or fibers) the
provider is called concurrently too. For zstd, zig-libs `zstd.StreamWriter`
(`initScratch` + `reset` per response) is such an encoder, and so is
`brotli.StreamWriter`; both flush as asked above.

## Client behavior notes

- **Redirects:** 301/302/303 rewrite non-GET/HEAD to GET and drop the body;
  307/308 preserve method + body (Go semantics). On a hop that changes the
  origin (scheme, host or port — exact match, unlike Go's subdomain rule)
  `Authorization`, `Cookie` and `Proxy-Authorization` are dropped and a
  caller-supplied `Host` is replaced by the hop's own authority. Cap via
  `Options.max_redirects`. **Where a redirect may go is the caller's
  decision:** `RequestOptions.redirect_filter` is consulted with the URL
  being left and the resolved target before any dial (`false` →
  `error.RedirectRefused`, nothing sent); unset, every redirect within the
  cap is followed — a consumer that accepts user-supplied URLs and does not
  set it has no destination gate.
- **Connections:** a keyed idle-connection `Pool` (`Options.pool`, on by
  default) keeps warm, keep-alive-eligible connections per origin; a
  request checks one out on a hit or dials fresh on a miss, and returns it
  to the pool only when the response left it clean and fully drained
  (`Connection: close`, an HTTP/1.0 response with no explicit
  `keep-alive`, a `101` upgrade, an undrained body, or any read/write error
  all close the connection instead of pooling it). Set
  `Options.pool.enabled = false` for the old one-shot-per-request behavior
  (`Connection: close` on every request). `Options.pool.max_conns_per_host`
  (0 = unlimited, the default) caps an origin's connections -- dialing, in
  use and idle -- like Go's `MaxConnsPerHost`: a request at the cap takes
  the next connection released to the pool or dials when one closes,
  waiting at most `total_timeout_ms` (`error.Timeout`). An idle HTTP/1.1
  connection that the server closed, or on which it sent more than the
  response it owed, is not used again: the pool looks before it hands one out.
- **A request on a pooled connection that is lost** (HTTP/2: on any) is made
  once more on a new one when nothing of it was sent, the server refused it, or
  it may be repeated (`Method.isRepeatable`): its method is idempotent, or it
  has an `Idempotency-Key` header. Any other, a `POST` say, ends with
  `error.RequestLost`: the server may have acted on it. An answer that came
  before the body was through (a 413, say) is the result, not a loss. `h2_upstream.Pool`
  does the same. Refused is what a GOAWAY leaves out, and what is reset with
  REFUSED_STREAM.
- **A call that ends early on a shared HTTP/2 connection** (canceled, timed
  out, or its response dropped unread) resets its stream and leaves the
  connection to the others. If the server takes nothing at all for a second then,
  with the socket full, the connection is ended, and the calls beside it fail or
  go out again.
- **Credentials in memory:** `Options.wipe_buffers = true` zeroes every block
  the client frees and what a finished exchange left in a connection that
  stays open (tokens, cookies, login bodies, TLS keys). Off by default; your
  own buffers, including what `readAllAlloc` returned, stay yours to wipe.
- **Outbound proxy:** `Options.proxy` (default: none). `http://` requests
  go to the `http` proxy with an absolute-form target; `https://` requests
  open a `CONNECT` tunnel through the `https` proxy and run TLS to the origin
  inside it (a non-2xx answer is `error.ProxyRefused`). Credentials in the
  proxy URL (`http://user:pw@proxy:3128`) become `Proxy-Authorization: Basic`.
  Selection follows Go's `ProxyFromEnvironment` -- `localhost` and loopback
  always direct, `no_proxy` names/subdomains/IPs/CIDRs/ports/`*` -- and is
  held to Go by the oracle. The client never reads the environment itself:
  `.proxy = http.Client.Proxy.fromEnviron(&env_map)` does, from the map
  `main` got. A setting it cannot use (unparseable, `https://`/`socks5://`
  proxies, `HTTP_PROXY` under CGI) is `error.BadProxy` before any dial,
  never a silent direct connection.
- **Cookies:** `Options.cookie_jar` (default: none) — `cookies.Jar.cookieJar()`
  or any `Client.CookieJar`. Consulted for every request and given every
  response head, redirect hops included; a caller's own `Cookie` header comes
  first in the one `Cookie` field, the jar's cookies after it.
- **TLS:** `tlsclient.Client` (std's `std.crypto.tls.Client` with the server chain verified by RFC 5280 — std checks no basicConstraints, ziglang/zig #35877), system CA bundle loaded lazily once per
  Client; `tls.verify = .insecure_no_verify` opt-out for testing. A server behind a private CA:
  `tls.anchors = &.{ca_der}` adds DER certificates (at most sixteen) to the trusted ones, and
  `tls.system_roots = false` leaves the system store (and a `shared_ca`) out, so the anchors are all that is trusted.
- **Resumption and early data** (both off by default): with `tls.sessions = &cache` a new connection to a server
  seen before resumes (no certificates, no signature). With `tls.early_data = true` beside it, a request goes out
  with the ClientHello of such a connection, a round trip sooner:

  ```zig
  var entries: [16]http.Client.TlsSession = undefined; // some 20 KB each, one per host name
  var mutex: std.Io.Mutex = .init;
  var cache: http.Client.SessionCache = .init(&entries, .{ .io = io, .mutex = &mutex });
  defer cache.deinit(); // after the client: it holds secrets
  var client: http.Client = .init(io, gpa, .{ .tls = .{ .sessions = &cache, .early_data = true } });
  ```

  **Whoever records such a request can send it to the server again** (RFC 8470). So only requests of a safe method
  (GET, HEAD, OPTIONS, TRACE, QUERY) without a body go early, `RequestOptions.no_early_data` takes one out, and
  `ProxyHandler` sends none. A server that refuses, answers 425 or fails gets the request once more without;
  `Response.sentEarly()` says how it went.
- **Plaintext-only entry points:** `requestPlain`/`requestStreamingPlain`/
  `putFilePlain` never reference the TLS client at all (see "Plaintext-only
  client" above) — use them when every target is `http://` and binary size
  matters; `request`/`requestStreaming`/`putFile` are unaffected either way.
- **Timeouts:** both budgets are enforced, and neither by the socket layer —
  std 0.17.0 has no per-read deadline and `Io.Threaded` panics outright ("TODO
  implement netConnectIpPosix with timeout") if `ConnectOptions.timeout` is
  set. What std does offer is cancelation, so each blocking phase runs on a
  concurrent task and blowing the deadline cancels it, interrupting the
  syscall it is parked in. `connect_timeout_ms` bounds name resolution +
  `connect`; `total_timeout_ms` bounds a whole `request` (every redirect hop,
  the TLS handshake and the response-head read) and, measured from the call,
  an `Upload.finish`. `body_read_timeout_ms` (client and per request, off by
  default) limits one socket read of a streamed response body, restarted by
  every read that returns: a stall is `error.ReadFailed` from the reader and
  `Response.readFailure()` says `error.Timeout`, the connection is not pooled
  (over h2 the limit is per stream: that stream is canceled, the connection
  and its other streams carry on).
  **Not** bounded: the total time of a body read through
  `Response.reader` (the caller drives those reads), an `H2Session` past its
  dial, and anything at all on an `Io` that cannot supply a unit of
  concurrency (single-threaded build, or a `Threaded` at its
  `concurrent_limit`) — there is then nothing to cancel and only the
  between-phase deadline checks apply.
- **A cancelation is not a transport failure.** `Error.Canceled` is distinct
  from `WriteFailed`/`ReadFailed` everywhere the client owns the socket —
  dialing, the request-head write, the in-memory/streamed body, the response
  head and body reads (`readAllAlloc`, `getToFile`, `putFile`/`putFilePlain`)
  — recovered from the connection's own reader/writer rather than reported as
  a dead peer. This is what lets the connection pool tell its own canceled
  wait apart from a genuinely stale pooled connection worth a transparent
  retry; folding the two together would let a retry start with the
  cancelation that triggered it already spent. A caller reading a response
  body through `Response.reader()` directly (rather than `readAllAlloc`) gets
  a bare `*std.Io.Reader`, whose own error set cannot carry `Canceled` either
  — call `Response.readFailure()` right after such a read reports
  `error.ReadFailed` to recover the same distinction (`llmclient`'s
  `EventIterator.next`, built on `reader()`, is the reference consumer).
- **Transparent gzip is opt-in** (`Accept-Encoding: identity` is sent by
  default, and the decoder is not linked in). Set
  `.decompress = .gzip(max_bytes)` (a decoded-size cap; `maxInt(u64)` = Go's
  uncapped `Transport`) and the client asks for gzip and
  decodes it the way Go's does: only when the caller set no
  `Accept-Encoding`/`Range` and the method is not HEAD; `Response.uncompressed`
  says it happened, `Response.header` then hides `Content-Encoding` and
  `Content-Length`. Every trailer is checked; a bad body reads as
  `error.CorruptGzip`. A caller that sends its own `Accept-Encoding` decodes
  the body itself.
- **HTTP/2 over TLS is opt-in** (`.http2 = .alpn()`; off, no h2 code is
  linked in). Every `https://` dial then offers `h2` and `http/1.1` by ALPN;
  where the server picks h2 the request runs as a stream on that connection,
  with the same headers, cookies, redirects, `decompress`, pool and
  timeouts as over HTTP/1.1. `Response.proto()` says which (`.text()` is
  Go's `HTTP/2.0`); `Response.trailer(name)` reads the h2 trailer section, `trailersAlloc` all of it,
  once the body has been read to its end. A body left unread resets the
  stream and the connection goes back to the pool. One request at a time
  per connection: concurrent requests to one origin use several
  connections (Go multiplexes them on one — SPEC Backlog). A request with
  `Connection: Upgrade` + `Upgrade` always goes over HTTP/1.1;
  `RequestOptions.upgrade` asks for a WebSocket over whichever version the
  server takes it on, and `Response.upgraded()` is the tunnel over each
  (`websocket.connect` does both and checks the handshake).
- 1xx interim responses are read past (101 returned as-is), or handed to
  `RequestOptions.interim` one by one before the final head; more than 8 are
  `error.MalformedResponse`. `RequestOptions.whole_server` sends `OPTIONS *`. HEAD/204/304
  responses get an empty body reader; an HTTP/1.1 chunked trailer section
  is captured behind the head: `Response.trailer(name)` answers on h1 as on
  h2, and `trailersTruncated()` says when lines past `max_head_bytes` were
  dropped.

## Submodules

`http.h1` — pure HTTP/1.1 wire framing (request + response head parsers,
chunked encoder/decoder, Content-Length reader with truncation detection),
fully offline-testable and shared by both sides; `http.Url` / `http.Method`
/ `http.Header` — shared vocabulary; `http.redirectMethodFor` /
`http.resolveLocation` (RFC 3986 §5.2) — the redirect state machine as pure
functions; `http.Server.serveStream` / `http.Server.ResponseWriter` /
`http.Server.RequestBody` — the server codec, socket-free; `http.hpack` /
`http.h2` / `http.h2_client` / `http.h2_server` — the HTTP/2 stack;
`http.mux` — what `h2_server` does that is not HTTP/2, as a seam for a module
that adds another multiplexed protocol (its contract is at `mux.Mux`; an
application has no use for it);
`http.proxy` — the reverse-proxy handler (offline-testable pure helpers
`isHopByHop` / `statusForBackendError` / URL + `Via` builders, plus a
loopback origin↔proxy↔client integration test); `http.problem` — RFC 9457
problem details (`application/problem+json`): `problem.write(w, .{ .status =
404 }, .{ .extra = x })` writes the standard members plus any struct's fields
as extensions, allocation-free; the standard string members are always valid
UTF-8 (invalid bytes → U+FFFD), and `problem.Problem` doubles as the
`std.json` parse target for a client.

## Verification

- `zig build test-http` — offline: URL parser, request- and response-head
  parsers (incl. malformed corpora), chunked decoder (split reads, trailers,
  extensions, truncation), chunked encoder round-trip, Content-Length
  truncation, request-head writer (exact bytes), redirect chain on
  fabricated responses; server: golden response bytes (fixed, chunked,
  HEAD/204, error pages), keep-alive two-requests-from-one-buffer, chunked +
  Content-Length request body decode, 100-continue, HTTP/1.0 fallback,
  declared-Content-Length enforcement, handler-error 500, IMF-fixdate;
  hardening: over-long request line → 414 (configurable), declared
  Content-Length over cap → golden 413 before the handler, chunked body
  over cap → 413 mid-stream with the body larger than all serving buffers
  combined (bounded-memory proof), exact-at-cap passes + keep-alive
  survives, peer address + request index surfaced socket-free, ConnState
  sequence `new→active→idle→active→closed`; compression:
  Accept-Encoding negotiation table (gzip/absent/`q=0`/`*`/alias/
  precedence), content-type allowlist matching, gzip round-trip through a
  `GzipScratch`, compressed responses (streaming + fully-buffered paths)
  decode chunked→gunzip back to the exact handler bytes, identity fallbacks
  (no opt-in / refusal / HTTP 1.0 / tiny body / non-listed type /
  pre-encoded) each with `Vary` present, HEAD/204 exclusion, declared
  Content-Length dropped, keep-alive across a compressed response.
- **In-process integration (dogfood, not skipped):** the Phase-1 `Client`
  drives the `Server` on `127.0.0.1:0` — GET with query + headers, POST
  with body (echo), chunked response decode; a raw TCP connection proves
  keep-alive (two requests, one connection, close honored), the read
  timeout (stalled half-request gets dropped), the loopback peer address +
  rising request index across keep-alive reuse (`on_connect` fires once
  per connection), an `on_connect` reject (handshake completes, first read
  fails, never admitted) and `activeConnections()` around an in-flight
  request (0 → 1 → 0); compression on over loopback — a gzip-accepting
  request to a >1 KiB JSON route comes back `Content-Encoding: gzip` +
  `Vary` + chunked and gunzips (via `std.compress.flate`, since the
  Phase-1 client leaves decode to the caller) to the exact JSON, the same
  route without the opt-in arrives plain, a tiny body stays uncompressed.
  Skips via `SkipZigTest` only if loopback is unavailable.
- Live client tests (auto-skipped without network): `GET
  https://example.com` over TLS returns 200 + body; an `http://` request
  completes.
