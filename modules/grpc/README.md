# grpc

A **gRPC client and server** over HTTP/2, per the [`grpc-over-http2`](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)
protocol specification. It is the third piece of a stack whose other two already live here:
the multiplexing HTTP/2 client and server in [`http`](../http) carry the bytes,
[`protobuf`](../protobuf) codes the messages, and this module is the layer between them — the
five-byte Length-Prefixed-Message envelope, the header/trailer contract, the status, and the
metadata. There is **no code generation**: a service method is a name and its messages are
ordinary Zig structs with a `pb_fields` descriptor.

- **Model after:** the published `grpc-over-http2` protocol specification. Verified live against
  **Python `grpcio` 1.83** (the reference implementation) in **both directions** — as the server
  our client calls, and as the client calling our server. It is also the first third-party
  HTTP/2 peer the `http` module's h2 client and h2 server have talked to.
- **Platform:** any. **Role:** both. **Concurrency:** a `Client` takes calls of any number of tasks;
  a `Channel` is single-owner (one task drives it) unless its session is shared (`Channel.sync`); the
  server's handlers run on the connection's task unless `Router.pool` is set.
- **Deps:** `http`, `protobuf`, `b64ct` (constant-time `-bin` base64), `clock`, `workerpool`, `deadline`,
  `tlsclient`.

Provenance: the `grpc-over-http2` protocol specification and `doc/compression.md` are public
specifications (merger doctrine — CONVENTIONS.md §5); clean-room. `Client` is written from the gRPC
project's published documents (`connection-backoff.md`, `connectivity-semantics-and-api.md`, `naming.md`,
`wait-for-ready.md`, `service_config.md`, gRFC A6 and A8); where one leaves a choice open, what grpc-go
(Apache-2.0) does was looked up. No gRPC implementation source was ported. The Python `grpcio` package and
grpc-go are run as black-box test oracles only. No NOTICE entry needed. The two scripts that drive that oracle — `tools/reference_client.py` and
`tools/reference_server.py` — are this repo's own (`SPDX-License-Identifier: MIT`) and neither
reproduces any part of `grpcio`. They live in `tools/`, **outside the module**: `src/` is
standalone Zig with no external dependency, and nothing under `src/` spawns a process. What the
module's own tests use is `src/testdata/grpcio/*.bin` — a recording of one real conversation
with `grpcio`, replayed offline.

## Quick start

```zig
const grpc = @import("grpc");
const pb = @import("protobuf");

const EchoRequest = struct {
    text: []const u8 = "",
    count: i32 = 0,
    pub const pb_fields = .{
        .text  = pb.Field{ .number = 1, .kind = .string },
        .count = pb.Field{ .number = 2, .kind = .int32 },
    };
};
const EchoReply = struct {
    text: []const u8 = "",
    index: i32 = 0,
    pub const pb_fields = .{
        .text  = pb.Field{ .number = 1, .kind = .string },
        .index = pb.Field{ .number = 2, .kind = .int32 },
    };
};

var client = http.Client.init(io, gpa, .{});
defer client.deinit();
const hs = try client.connectH2c("127.0.0.1", 50051, .{});
defer hs.close();

var ch = grpc.Channel.overH2Session(hs, .{});

var reply = try grpc.unary(EchoRequest, EchoReply, &ch,
    "/echo.Echo/Unary", .{ .text = "hi", .count = 7 }, .{});
defer reply.deinit();
// reply.value.text
```

A `Channel` over TLS (`Client`, below, has it built in): do the handshake with your own TLS library offering `http.alpn_offer`, and when ALPN
selects `h2`, hand the plaintext reader/writer to `http.Client.connectH2Over`; then set
`.scheme = "https"` in `grpc.Options`. The `http` module is BYO-TLS throughout
(CONVENTIONS.md §2) and this module inherits that seam unchanged.

## A client that connects itself

`Channel` is one HTTP/2 connection the caller opened. `grpc.Client` is what grpc-go calls a `ClientConn`: it is
given a target, connects when a call needs it, connects again after a loss, and takes calls of any number of
tasks at once. TLS is built in.

```zig
const c: *grpc.Client = try .init(gpa, io, "dns:///echo.example:443", .{
    .tls = .{},                       // the system's certificates; null (the default): cleartext
    .balancing = .round_robin,        // default .pick_first
    .service_config = .{ .methods = &.{.{
        .names = &.{.{ .service = "echo.Echo" }},   // .{} alone: every method
        .timeout_ms = 2_000,
        .retry = .{ .max_attempts = 4, .initial_backoff_ms = 100, .max_backoff_ms = 1_000, .retryable = &.{.unavailable} },
    }} },
    .keepalive = .{ .time_ms = 300_000 },
});
defer c.deinit();

var reply = try c.unary(EchoRequest, EchoReply, "/echo.Echo/Unary", .{ .text = "hi" }, .{});
defer reply.deinit();

var s = try grpc.ClientStream(EchoRequest, EchoReply).start(c, "/echo.Echo/Bidi", .{});  // as `Stream`
defer s.deinit();
```

- **Targets:** `host[:port]` (443 when none), `[v6]:port`, `dns:///host:port`, `ipv4:a:p,b:p`, `ipv6:[a]:p,…`;
  or `.addresses`, a `Resolver` of your own, or `updateAddresses` when something tells you of changes. A name is
  asked for again after a loss. Addresses only say where to connect: `:authority` and the name the certificate
  is checked against stay the target's (`.authority`, `.tls.server_name` change them).
- **Errors:** what goes wrong below gRPC is a status, with the reason in the message: `error.Unavailable`,
  "10.0.0.7:443: ConnectionRefused". While the client cannot connect a call fails like that at once, or waits with
  `.wait_for_ready = true`. `sendMessage` on a call that is over is `error.CallEnded`; `finish` says how it ended.
- **Deadlines** cover the wait for a connection, every attempt, what the call sends and the pauses between. They hold
  while another call of the same connection writes to a server that takes nothing. One thing may outlast a call's own
  deadline: a piece of its message that is being written then is not cut in the middle, for the connection is other
  calls' too. That takes at most `ClientOptions.write_timeout_ms` (20 s) for the whole message, not for each piece;
  then the connection is ended.
- **A send that is canceled or runs out of time** ends the call (CANCELLED, DEADLINE_EXCEEDED), in `Call` too: the
  server may have a part of the message, and would read the next one as its rest. A send canceled while it still waits
  for another send of the same call to end leaves the call as it is.
- **Retries** follow gRFC A6: per method, with throttling and the server's pushback, never after the response has
  begun, at most five attempts. A call the server says it did not process (`REFUSED_STREAM`, or left out by GOAWAY)
  is sent again once without any policy, and one that never left the client as often as that happens.
- **One call, two tasks:** one may send while another receives.
- **Closing:** `close(grace_ms)` takes no new calls and lets the running ones end; `deinit` ends them at once
  (CANCELLED). Calls other tasks still hold stay valid until their own `deinit`.
- **Bounded:** connections (64), waiting calls (1024), messages kept for a retry (256 KiB a call, 16 MiB in all).
- **Costs a task** (a thread, with `std.Io.Threaded`) for each connection, and one that watches them. `gpa` must be
  thread-safe.

## The four call shapes

`grpc.Stream(Req, Rep)` covers all of them, because on the wire they are the same thing — only
the service contract differs. `grpc.unary` is a convenience over it.

```zig
const Echo = grpc.Stream(EchoRequest, EchoReply);

// server-streaming: one request, many replies
var s = try Echo.start(&ch, "/echo.Echo/ServerStream", .{});
defer s.deinit();
try s.sendEnd(.{ .text = "tick", .count = 5 });
while (try s.receive()) |*r| { defer @constCast(r).deinit(); use(r.value); }
try s.finish();

// client-streaming: many requests, one reply
var c = try Echo.start(&ch, "/echo.Echo/ClientStream", .{});
defer c.deinit();
try c.send(.{ .text = "a" });
try c.send(.{ .text = "b" });
try c.closeSend();
var reply = (try c.receive()).?;

// bidirectional: interleave freely — both halves stay open
var b = try Echo.start(&ch, "/echo.Echo/Bidi", .{});
defer b.deinit();
try b.send(.{ .text = "one" });
var first = (try b.receive()).?;   // reply read before the next request goes out
```

`receive()` returns null when the response is complete; `finish()` then reports the status.
Any number of calls may be in flight on one channel at once — they are separate HTTP/2 streams
on one connection.

## Status and errors

A non-OK status is a **Zig error, one per code** (`error.NotFound`, `error.PermissionDenied`,
…), so it cannot be ignored the way a returned enum can. `grpc.Status` is the enum form
(non-exhaustive: the wire may carry a code from a newer spec revision), and
`grpc.statusToError` / `grpc.statusFromError` convert.

The human-readable `grpc-message` cannot ride in a Zig error value, so it stays on the call
(`call.statusMessage()`) — or is copied out through `CallOptions.failure`:

```zig
var failure: grpc.Failure = .{};
defer failure.deinit(gpa);
const r = grpc.unary(Req, Rep, &ch, "/svc/M", req, .{ .failure = &failure });
// r == error.PermissionDenied; failure.status == .permission_denied;
// failure.message is the decoded grpc-message ("denied: ☃", newlines and all)
```

`grpc-message` is percent-encoded on the wire and is decoded for you.

## Options

`grpc.Options` (per channel):

| Option | Default | Effect |
|---|---|---|
| `max_recv_message_size` | 4 MiB | Ceiling on one received message, checked against the *declared* length before any of its payload is accepted. Exceeding it fails the call `RESOURCE_EXHAUSTED`. |
| `max_send_message_size` | null | Local ceiling on one sent message. |
| `content_subtype` | `"proto"` | The `application/grpc+{subtype}` sent and required. |
| `user_agent` | `"grpc-zig-libs/0.1"` | null omits it. |
| `accept_encoding` | `"gzip,deflate,identity"` | `grpc-accept-encoding`; a response in another encoding fails the call. |
| `request_encoding` | `.identity` | `.gzip` / `.deflate`: compress every request message and send `grpc-encoding`. |
| `scheme` | `"http"` | `:scheme` — `"https"` over TLS. |
| `read_chunk` | 16 KiB | Read buffer size, not a message limit. |

`grpc.CallOptions` (per call): `timeout`, `metadata`, `failure`.

## Deadlines

```zig
.{ .timeout = grpc.Timeout.fromMillis(250) }          // → grpc-timeout: 250000u
.{ .timeout = .{ .value = 30, .unit = .seconds } }    // → grpc-timeout: 30S
```

The wire grammar allows **at most 8 digits** plus a unit (`H`/`M`/`S`/`m`/`u`/`n`), so a
duration is converted to the finest unit that still fits, always rounding **up** — rounding a
deadline down would cancel a call the caller still wanted.

## Metadata

```zig
.{ .metadata = &.{
    .{ .name = "authorization", .value = "Bearer …" },
    .{ .name = "x-trace-bin",   .value = &raw_bytes },  // -bin: raw, not base64
} }
```

A key ending in `-bin` carries arbitrary binary and is base64-encoded on the wire for you; the
base64 never appears in the API in either direction, and unpadded values are accepted on receive
(as the spec requires). Received metadata:

```zig
const v = call.metadataValue("x-echo");                    // wire form
const b = (try call.metadataValueDecoded("x-echo-bin")).?; // decoded; b.deinit(gpa)
```

Header names this layer owns (`grpc-timeout`, `content-type`, `te`, the pseudo-headers, …) are
refused with `error.ReservedMetadata` rather than duplicated onto the wire.

### gRPC-Web

The same `Router` answers `application/grpc-web[-text][+proto]` requests: messages as usual, the status
in a last frame (flag `0x80`, `name: value` lines) instead of trailers, base64 for `-text`. Nothing to
enable; a browser's `grpc-web` client can call the server directly (add CORS in front of it).

### Interceptors

Call-level hooks, so credentials, logging and metrics are written once. On a channel,
`Options.interceptors` takes `grpc.ClientInterceptor`s: `on_start(ctx, path, out)` adds request
metadata (`out.add`) or fails the call, `on_finish(ctx, path, status, message)` runs once when the
call is released. On a server, `Router.interceptors` takes `grpc.Interceptor`s: `before(ctx, call)`
runs ahead of the handler and may reject (`return call.fail(.unauthenticated, "...")`, or
`error.PermissionDenied`), `after(ctx, call)` runs for every call, rejected ones included, with
the final status. They are call-level (tonic's interceptor shape), not per-message wrappers.

## Untyped calls

`grpc.Call` is the same engine with opaque byte messages — for a codec other than protobuf
(`content_subtype = "json"`, say), or a schema not known at compile time:

```zig
var call = try ch.start("/svc/M", .{});
defer call.deinit();
try call.sendMessage(my_bytes, true);
while (try call.receive()) |msg| { … }   // borrowed until the next receive
try call.finish();
```

`grpc.frame` exposes the Length-Prefixed-Message envelope on its own (`Deframer`,
`encodeAlloc`), which is also what gRPC-Web rides on.

## Server

**Health checking.** `grpc.Health` is a thread-safe status registry and
`grpc.health.service_from_context` the standard `grpc.health.v1.Health` service
(`Check`, `Watch`) over it: set `Router.context = &health`, add the service to
`services`, then `try health.set("pkg.Svc", .serving)` (`""` = overall, starts
`SERVING`). `Check` of an unregistered name is `NOT_FOUND`, `Watch` streams
`SERVICE_UNKNOWN`; `health.shutdown()` flips everything to `NOT_SERVING` and
ends open watches. `grpc.health.Service(getFn)` takes the registry from your own
context instead.

```zig
const M = grpc.Methods(EchoRequest, EchoReply);

fn unary(c: *grpc.ServerCall, req: EchoRequest) anyerror!EchoReply {
    if (req.text.len == 0) return c.fail(.invalid_argument, "text is required");
    return .{ .text = try std.fmt.allocPrint(c.arena, "echo:{s}", .{req.text}) };
}
fn ticks(s: *M.Stream, req: EchoRequest) anyerror!void {
    var i: i32 = 0;
    while (i < req.count) : (i += 1) try s.send(.{ .index = i });
}

var router: grpc.Router = .{ .gpa = gpa, .services = &.{.{
    .name = "echo.Echo",
    .methods = &.{ M.unary("Unary", unary), M.serverStreaming("ServerStream", ticks) },
}} };

var srv = http.Server.init(io, gpa, router.httpOptions(.{
    .handler = grpc.handleHttp, .port = 50051,
}));
defer srv.deinit();
try srv.listen();
```

`Router.httpOptions` wires the handler, the context and the HTTP/2 streaming predicate together
— they all have to agree about which router they mean, and this is the one place that can
guarantee it. It forces `enable_h2c` on, because gRPC is HTTP/2 only. Over TLS, terminate it
yourself and call `http.h2_server.serveStream` with `Router.h2ServerOptions` instead.

What bounds a call, and what runs beside what:

- **Octets.** `max_recv_message_size` (4 MiB) bounds each message. `httpOptions` and `h2ServerOptions` switch
  `max_body_bytes` of the HTTP server off, whatever the options they get say: it counts all messages of a request stream
  together, and its default of 1 MiB would end a client that streams. For a limit on a whole request stream, or when
  another handler takes some of the requests, set `max_body_bytes` in the options they return.
- **Memory of a connection.** Messages that no handler has read yet stay within the windows of the calls: at most
  `h2_limits.max_concurrent_streams` × 65 535 octets, 6.5 MB at the default of 100 (README of `http`, "What one HTTP/2
  connection can make the server hold"). The calls that run come on top: each may hold a message that is not
  whole yet, up to `max_recv_message_size` (4 MiB), and twice that if it is compressed. So count handlers for a
  connection (`HandlerPool` `per_connection`, 8) × 4 MiB: 8 unfinished calls at the defaults held 35 MB. To hold
  less, lower `max_recv_message_size` first, then `per_connection`.
- **Time and count** (`Router.options`). The request of a unary or server-streaming call has
  `request_timeout_ns` (a minute, 0 for none) to arrive whole with its end of stream: a client that sends its one
  message a few octets at a time is answered `DEADLINE_EXCEEDED` and gives the handler back. The whole message has
  to come in that time, whatever the client's `grpc-timeout`: 4 MiB in a minute is about 70 kB/s, so raise it
  together with `max_recv_message_size`, or for clients on slower links. A method that reads a
  stream of requests has no clock by default, since a stream may be meant to stay open: a client without
  `grpc-timeout` that sends an empty message now and then keeps its handler. Bound it with `max_call_ns` (the
  longest any call may last; the call's deadline is the earlier of it and the client's), with
  `max_request_messages` (`RESOURCE_EXHAUSTED` at the one after), or in the handler with
  `c.setReceiveDeadline(ns)`, for the whole stream or again after each message for the wait for the next. The
  two receive clocks are looked at between two reads of the request, `max_call_ns` there, before the handler and
  at each `send`, the count at each message. None of them interrupts: a handler that computes or waits for an
  event of its own runs on (it asks `c.remaining()`), and a read that waits for a client that sends nothing at all
  is ended by `http` with a failed read, not with `DEADLINE_EXCEEDED` (`h2_limits`, the dispatcher's
  `stall_timeout_ms`, `read_timeout_ms`; a dispatcher on fibers, `Dispatcher.io`, has no stall clock, and the
  connection's own bounds are what is left there).
- **Handlers.** Without `Router.pool` a connection's calls run one after another; with a `grpc.HandlerPool`,
  `per_connection` of them at once. Calls beyond that wait and hold up nobody.

**Registration is a data table, not comptime reflection.** `Service(MyImpl)` scanning a struct's
decls was rejected because the *call shape* cannot be read off a Zig signature without guessing:
`fn(*Stream) !Rep` could be client-streaming or a unary method that likes streams, and inferring
it means an accidental signature change silently rewrites a published method's wire contract.
Naming the shape at the call site makes a mismatched implementation a compile error instead. A
`.proto` service is data in every other gRPC stack, so a table also maps onto it one-to-one and
can be assembled at run time from configuration; the methods themselves stay comptime-typed.

The four constructors are `M.unary`, `M.serverStreaming`, `M.clientStreaming`,
`M.bidiStreaming`, plus `grpc.Method.raw` for opaque byte messages. A handler fails with
`return c.fail(.not_found, "…")` (or `c.failFmt`), reads request metadata with
`c.metadataValue`, sends its own with `c.addInitialMetadata` /
`c.declareTrailingMetadata` + `c.setTrailingMetadata`, and sees the client's deadline through
`c.remaining()` / `c.expired()`. A handler that waits for an event of its own (it neither reads
nor writes the stream meanwhile) asks `c.clientGone()` between waits and returns when it says
yes: a client that reset the stream or closed the connection is not noticed otherwise, and
under `Router.pool` the call keeps its worker. The health service's `Watch` does so once a second.

### The response contract

Two legal shapes, and they are not variants of each other:

| | frames |
|---|---|
| normal | `HEADERS(200, content-type, Trailer)` · `DATA…` · `HEADERS(grpc-status, …) END_STREAM` |
| Trailers-Only | `HEADERS(200, content-type, grpc-status, …) END_STREAM` — **one** field block, no DATA |

In the second, `grpc-status` is a *header*, not a trailer. A response is Trailers-Only exactly
when nothing has gone out ahead of the status — which includes a **successful** call that
produced no message, not only errors. There is one predicate for this (`head_committed`), it
flips in one place (`commitHead`, reached only from `send`/`sendInitialMetadata`), and that
place is the only caller of `ResponseWriter.declareTrailers`, so a response either has a trailer
section and went through it or does not and never did.

### Request validation

| condition | answer |
|---|---|
| `:method` is not POST | **405** + `Allow: POST` (HTTP, not gRPC — a gRPC error is HTTP 200) |
| `content-type` does not begin `application/grpc` | **415** (spec: SHOULD) |
| malformed path, unknown service, unknown method | `grpc-status` **12 UNIMPLEMENTED**, Trailers-Only |
| `grpc-encoding` that is not enabled (`snappy`, ...) | **12 UNIMPLEMENTED** + `grpc-accept-encoding: gzip,deflate,identity` |
| a message that inflates past `max_recv_message_size` | **8 RESOURCE_EXHAUSTED** |
| a corrupt compressed message | **13 INTERNAL** |
| malformed `grpc-timeout` | **13 INTERNAL** — never silently ignored |
| request message over `max_recv_message_size` | **8 RESOURCE_EXHAUSTED**, refused at the 5-byte header |
| more request messages than `max_request_messages` | **8 RESOURCE_EXHAUSTED** |
| the request of a unary or server-streaming call not whole after `request_timeout_ns` | **4 DEADLINE_EXCEEDED** |

### Deadlines

`grpc-timeout` is parsed, surfaced (`c.remaining()`, `c.expired()`) and enforced at every engine
boundary — before dispatch, around each `receive`, before each `send`. It cannot be enforced
*during* a blocking body read: handlers run on the connection's task and the h2 request-body
reader has no deadline hook, so `http`'s own `read_timeout_ms` / `request_timeout_ms` are the
transport-level backstop. The clock is injected (`ServerOptions.clock`), so deadline tests are
exact and never sleep.

The server has deadlines of its own beside the client's: `max_call_ns` for a whole call (off by
default; `c.remaining()` reports the earlier of the two), `request_timeout_ns` for the request of
a unary or server-streaming call (a minute), and `c.setReceiveDeadline(ns)` for a handler that
reads a stream. The last two do not ask `enforce_deadline`.

## Verify

```bash
zig build test-grpc --summary all
```

**`test-grpc` needs nothing but Zig — no `python3`, no `go`, no network, no child process — and
it skips nothing.** The external anchor still runs there, as a *replay*: `src/reference_replay.zig`
feeds `src/testdata/grpcio/*.bin` — a byte-for-byte recording of one real conversation with
`grpcio`, in **both directions** — back through the same code paths that made it.

- *the reference server's bytes → our client*: all four shapes, a Trailers-Only failure whose
  `grpc-message` is full of bytes the ABNF forbids, a status in a trailer section after a body,
  metadata both ways including `-bin`, a deadline the reference read back, a 256 KiB reply
  reassembled across DATA frames, the receive limit refusing an oversized one, three calls
  multiplexed on one connection;
- *the reference client's bytes → our server*: the same twelve observations, with everything
  **we produce** decoded at the frame level and checked against what `grpcio` itself read off
  the wire at capture time. That is the stronger direction, because a client that mis-frames can
  still be understood by a lenient peer while a server that mis-frames cannot.

The **live** comparison is a separate program, `tools/interop.zig`, and it is the only thing that
can find a *new* divergence:

```bash
zig build interop-grpc               # live, both directions (needs grpcio)
zig build interop-grpc -- --capture  # …and rewrite the replay fixture
zig build check-interop              # compile it; run no peer (rot guard)
zig build interop-grpc-client        # `Client` and the server against grpc-go (needs `go` and its module cache)
```

`$GRPC_PYTHON` points it at a virtualenv with `grpcio` and `protobuf`; without one it says so and
exits 2, never as a silent pass. `src/testdata/grpcio_capture.zig` records which grpcio, on which
day, by which command, and what was pinned to make replay deterministic.

Offline, the server tests put an `h2.Connection` in client role on the other end of
`h2_server.serve` and assert on **frames**, not field values: how many HEADERS blocks, which one
carried END_STREAM, whether a DATA frame exists at all. That is the only way to see the
Trailers-Only distinction, since both shapes use the same field names.

## Not provided

Message compression other than `gzip`/`deflate` (`snappy`, `zstd`). **Hedging**, a service config as JSON,
xDS, `unix:` targets, a typed `google.rpc.Status` (`grpc-status-details-bin` is carried as raw bytes: `ServerCall.setStatusDetails`, `Failure.details`),
a gRPC-Web *client*, and **reflection** services (the standard health service is provided, see Server). On the server: preemptive deadline cancellation, and concurrent handlers unless you set `Router.pool` (a `grpc.HandlerPool`; the default stays
sequential per connection). See SPEC.md *What is deliberately not done* for why each, and *Backlog / deferred* for the ones that are open work.
