# websocket

The WebSocket protocol (RFC 6455): the **opening handshake** over HTTP/1.1 (`Upgrade`), HTTP/2 (RFC 8441) and HTTP/3
(RFC 9220), the **frame layer**, permessage-deflate (RFC 7692), and a message loop over any
`std.Io.Reader` and `std.Io.Writer`.

## One handler over HTTP/1.1, HTTP/2 and HTTP/3

`websocket.accept` in a handler of `http` takes the WebSocket whichever version it came over;
`websocket.connect` opens one through an `http.Client`.

```zig
const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const tlsserver = @import("tlsserver");
const websocket = @import("websocket");
const workerpool = @import("workerpool");

fn echo(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    const ws = websocket.accept(req, rw, .{ .protocols = &.{"chat"} }) catch |err| switch (err) {
        error.OriginNotAllowed => return rw.writeError(403, "origin not allowed"),
        else => return rw.writeError(400, "a WebSocket, please"),
    };
    var message: [64 * 1024]u8 = undefined;
    var c: websocket.conn.Conn = try .init(.server, ws.reader(), ws.writer(), &message, .{});
    while (true) {
        // Closed in order, or broken; what a client did wrong it has been told in a Close. An error returned here would
        // reset the stream, and over HTTP/3 could overtake that.
        const m = c.readMessage() catch return;
        try c.writeMessage(m.opcode, m.payload);
    }
}

/// The handlers of HTTP/2 and HTTP/3 run on one pool; a WebSocket holds a thread of it while it is open.
fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
    const pool: *workerpool.WorkerPool = @ptrCast(@alignCast(ctx.?));
    pool.submit(.{ .func = task.func, .ctx = task.ctx }) catch return false;
    return true;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 4) return error.Usage; // port chain.pem key.pem
    const port = try std.fmt.parseInt(u16, args[1], 10);
    const chain = try std.Io.Dir.cwd().readFileAlloc(io, args[2], init.arena.allocator(), .limited(1 << 20));
    const key = try std.Io.Dir.cwd().readFileAlloc(io, args[3], init.arena.allocator(), .limited(1 << 20));
    var pair: tlsserver.CertKeyPair = undefined;
    try pair.fromPem(gpa, chain, key);
    defer pair.deinit(gpa);
    const certificate = pair.certifiedKey();
    const tls: tlsserver.Config = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .random = undefined, // each server brings its own
    };
    const pool: *workerpool.WorkerPool = try .init(gpa, .{ .io = io, .n_workers = 256 });
    defer pool.deinit();
    const dispatcher: http.mux.Dispatcher = .{ .ctx = pool, .spawn = spawn, .max_concurrent_handlers = 32 };

    var quick: http3.Server = undefined;
    try quick.init(gpa, io, .{
        .http = .{ .handler = echo, .websocket = true, .dispatcher = dispatcher },
        .tls = &tls,
        .address = try .parse("0.0.0.0", port),
    });
    defer quick.deinit();
    try quick.start();

    var classic: http.Server = .init(io, gpa, .{
        .handler = echo,
        .addr = "0.0.0.0",
        .port = port,
        .tls = .{ .config = &tls },
        .h2_websocket = true,
        .h2_dispatcher = dispatcher,
    });
    defer classic.deinit();
    try classic.bind();
    try classic.serve();
}
```

**How long a client may be quiet.** Over HTTP/1.1 `accept` gives the connection three clocks, all of
`ServerAcceptOptions` and all on by default: a client that sends nothing for `idle_timeout_ms` (two minutes) ends
with `error.ReadFailed` from `readMessage`, one that takes nothing of a write for `write_timeout_ms` (ten seconds)
with `error.WriteFailed`, and a close begun with `ws.close(&c, code, reason)` gives the client `close_timeout_ms`
(five seconds) to answer, whatever else it sends. 0 turns one off. Nothing pings a client for you, and browsers send
no pings of their own: where clients are alive and silent for longer than the idle time, raise the option. A handler
with one task (an echo, a request and its answer) has no other way. One with a second task that writes can ping from
it (`c.ping("")`; the pong is what renews the clock), if that task's writes are serialized against the pongs and the
close that `readMessage` writes itself, and over TLS after `ws.up.share()`, called before the second task exists.
`ws.close` is for the task that reads: a read that another task stands in keeps the idle time it began with. The
clocks need a server that runs one (any `*_timeout_ms` of `http.Server.Options`, as by default), and a second
`req.upgraded(rw)` takes them off again. Over HTTP/2 and HTTP/3 the stream lives by its connection's clocks and the
three options do nothing.

```zig
const ws = try websocket.accept(req, rw, .{ .idle_timeout_ms = 45_000 }); // clients ping every 30 s
var c: websocket.conn.Conn = try .init(.server, ws.reader(), ws.writer(), &message, .{});
// …
try ws.close(&c, 1001, "going away"); // not `c.close`: that one starts no clock
while (c.readMessage()) |_| {} else |_| {} // `error.Closed`, or `error.ReadFailed` five seconds later
```

The same call on the client's side. Which version carries it is the `http.Client`'s business: HTTP/1.1 as it stands, a
stream of its HTTP/2 connection with `.http2 = .alpn()` when the server takes WebSockets there (else HTTP/1.1), HTTP/3 with
an `http3.Client` as its `round_tripper`.

```zig
var ws = try websocket.connect(&client, "wss://example.com/chat", .{ .protocols = &.{"chat"} });
defer ws.deinit(); // cuts it off, unless `finish` ended it
var seed: u64 = undefined;
try io.randomSecure(std.mem.asBytes(&seed));
var prng: std.Random.DefaultPrng = .init(seed);
var c: websocket.conn.Conn = try .init(.client, ws.reader(), ws.writer(), &message, .{ .mask_random = prng.random() });
try c.writeMessage(.text, "hello");
const m = try c.readMessage();
// …
try c.close(1000, "");
while (c.readMessage()) |_| {} else |err| if (err != error.Closed) return err;
_ = ws.finish(5_000);
```

What to know before serving them over HTTP/2 and HTTP/3:

- Both are off until the server's option says otherwise (`h2_websocket`, `http3`'s `websocket`), and HTTP/2 needs a
  dispatcher: a client then keeps to HTTP/1.1 by itself.
- An open WebSocket holds one handler. A connection has 8 of them by default (`max_concurrent_handlers`); a
  browser puts all its WebSockets to one origin on one connection, and the ninth waits.
- A handler that returns an error resets its stream; the other WebSockets go on. Over HTTP/3 a reset may overtake what
  was written before it: a Close with its code, or the answer to the handshake (`connect` then fails with
  `error.StreamReset`). After `close`, or an error of `readMessage` that `Conn` answered with a Close, just return.
- `Origin` is checked as over HTTP/1.1 (`origins`), against `:authority`.
- A compressed frame has to fit the reader's buffer, which is 16 KiB over HTTP/2 and HTTP/3; uncompressed ones may be as
  long as `message`. A larger compressed one is answered with 1009; to take it, read through a buffer of your own:
  `var wide = ws.reader().limited(.unlimited, &buf)` and `&wide.interface` for `Conn.init`.

## Handshake and frames by hand

For a transport that is not a server of `http`.

```zig
// server: validate the client's Upgrade request, answer 101
const accept = try websocket.handshake.acceptHandshake(request_head, .{ .protocols = &.{"chat"} });
try websocket.handshake.writeResponse(response_writer, accept);

// then, per received frame:
switch (try websocket.frame.parseFrame(read_buf, .server, max_frame_size)) {
    .need_more => {}, // read more bytes, retry
    .frame => |f| { … f.opcode, f.payload (already unmasked) … },
}
```

```zig
// client: generate a key, send the request, verify the 101 response
// `random` can be any `std.Random` (the key is an anti-cache-poisoning nonce,
// not a secret, so a fast non-CSPRNG is fine) — but RFC 6455 §4.1 point 7
// requires it to be selected randomly FOR EACH CONNECTION, so the seed must
// differ every time; never hardcode it the way this snippet used to.
var seed: u64 = undefined;
try io.randomSecure(std.mem.asBytes(&seed));
var prng = std.Random.DefaultPrng.init(seed);
const key = websocket.handshake.generateKey(prng.random());
try websocket.handshake.writeRequest(w, .{ .host = "example.com", .target = "/ws", .key = &key });
// … read the response head with http.h1.ResponseHead.parse …
const result = try websocket.handshake.verifyResponse(response_head, &key, &.{});
```

- **`accept` / `connect`** (`over_http`) — the above: `accept(req, rw, ServerAcceptOptions) AcceptError!Accepted`,
  `connect(client, url, ConnectOptions) ConnectError!Connected`; both give `reader()`, `writer()`, `protocol`, `deflate`
  (for `conn.Options.deflate`).
- **`handshake`** — `acceptHandshake(head, options) ServerAccept` / `writeResponse(w, accept)` /
  `respond(rw, accept)` / `respondUpgraded(req, rw, accept)` (server; from an `http.Server`
  handler, the latter also hands over the connection, over HTTP/1.1 only; `acceptExtended` / `respondExtended` /
  `verifyExtended` are their counterparts for RFC 8441, without key and accept field); `generateKey(random) [24]u8` / `writeRequest(w, options)` /
  `verifyResponse(head, key, offered_protocols) ClientVerifyResult` (client); shared
  `computeAcceptKey(key) [28]u8`. Subprotocol negotiation via `ServerAcceptOptions.protocols` /
  `ClientRequestOptions.protocols`. `ServerAcceptOptions.origins` is the server's `Origin`
  allow-list (empty default = same-host: no `Origin` header, or one whose host matches the
  request's `Host`; `"*"` allows any origin; a non-empty list otherwise replaces the same-host
  default with an explicit allow-list) — a mismatch is `error.OriginNotAllowed`, typically mapped
  to HTTP 403; see SPEC.md for the exact matching rule (case-insensitivity, port handling, `Origin:
  null`). Every malformed/non-conformant handshake is a typed `HandshakeError`, never a panic.
- **`frame`** — `Opcode` (continuation/text/binary/close/ping/pong), `Frame`, `Role` (`.server` /
  `.client` — which masking direction to enforce on parse), `parseFrame(buf, role,
  max_frame_size) FrameError!ParseResult` (streaming: `.frame`, `.need_more`, or a typed error —
  never blocks or panics on a truncated buffer), `parseHeader(buf, role, max_frame_size)` (the
  same checks, header only, payload untouched), `writeFrame(w, WriteOptions) WriteError!void`
  (refuses a fragmented or over-125-byte control frame with the same error names the parser uses,
  before writing anything). `mask_key: ?[4]u8`
  on `WriteOptions` is the entire masking decision — null = unmasked, a key = masked with that
  key. Helpers: `applyMask`, `pongFor(ping_payload, mask_key)`, `encodeCloseBody`/
  `decodeCloseBody`, `closeCode(err) u16` (maps any error from this module to its RFC close code).
- **`connection`** — `Connection.init(role, message_buf, max_frame_size)` +
  `receive(buf) Error!Result`: an optional small state machine that reassembles fragmented
  messages into `message_buf` (whose length is the aggregate max-message-size cap, alongside
  `max_fragments`, a per-message frame-count cap), lets control frames interleave
  mid-fragmentation, validates a text message's UTF-8 as it arrives (per fragment, and
  within a frame that is still incomplete), and surfaces the close
  handshake: `close_received` is set automatically on receipt; `close_sent` is a plain field the
  caller sets itself after writing its own close frame (this module does no I/O, so it cannot see
  that write); `bothClosed()` reflects both. `enableDeflate(compressed_buf, window)` (`error.BufferTooSmall` unless `compressed_buf` is longer than `deflate.inflate_tail.len`) turns on
  permessage-deflate receiving (RSV1 accepted on a message's first frame; the message is
  decompressed into `message_buf`, whose length stays the cap — the decompression-bomb bound).
- **`deflate`** — RFC 7692 permessage-deflate, **no context takeover by default** (the
  gorilla/websocket mode, coder/websocket's `CompressionNoContextTakeover`; opt-in context takeover below): `selectOffer`
  (server: first acceptable offer), `verifyResponse` (client), `response_value` / `offer_value`,
  `Compressor.compressMessage` (sender; std flate, ~225 KiB, reusable across connections that do
  not write at once), `inflate` (receiver; bounded by the output buffer, a back-reference before
  the start of the message is an error). Turned on by `ServerAcceptOptions.permessage_deflate` /
  `ClientRequestOptions.permessage_deflate` + `verifyResponseWith(.{ .permessage_deflate = true })`;
  `ServerAccept.deflate` / `ClientVerifyResult.deflate` say whether it was agreed, and
  `writeResponse`/`respond` then answer with the extension.
  **Context takeover (opt-in, per direction, both roles):** `deflate.Takeover{ .server, .client }` in
  `ServerAcceptOptions.deflate_takeover` / `ClientRequestOptions.deflate_takeover` (+ `ClientVerifyOptions.deflate_takeover`);
  `ServerAccept.deflate` / `ClientVerifyResult.deflate` (`deflate.Params`) say what was agreed. A direction that keeps its
  context needs caller-owned per-connection state, initialised in place and never moved: `deflate.Inflater` (what we receive,
  `inflater_size` ≈ 69 KB) and `deflate.ContextCompressor` (what we send, `context_compressor_size` ≈ 296 KB); pass them in
  `conn.Deflate` (`.params`, `.inflater`, `.context_compressor`) or `Connection.enableDeflateParams`. `Conn.init` and
  `enableDeflateParams` fail (`MissingInflater`, `MissingContextCompressor`, …) when the negotiated mode needs state that was not
  given. Any failed message poisons the `Inflater` (every later message is refused, end the connection); a message sent
  uncompressed (below `min_size`, or `out_buf` shorter than `deflate.compressBound`) never enters the context. Messages that
  did not shrink are still sent compressed. ⚠ **Security:** compressing several messages in one context lets an attacker who can
  inject text next to a secret measure the compressed length across messages (CRIME/BREACH); enable it only where no message mixes
  the two. The ratio and the cost are not measured yet (`SPEC.md`).
  ⚠ A libc-free executable that sends compressed messages should install `fastmem`
  (`fastmem.exportSymbols()` in its root): std's compressor resets a 96 KiB token list per message (unchanged in 0.17.0, `flate/Compress.zig`),
  which Zig 0.16's own memset does a byte at a time (~30 µs per message, measured on 0.16; 0.17.0's compiler_rt memset is vectorised, not re-measured here).
- **`conn`** — optional read/write loop over a `std.Io.Reader` + `std.Io.Writer`:
  `Conn.init(role, reader, writer, message_buf, .{ .mask_random, .deflate })` (`InitError`: a client without `mask_random`, a too-short `compressed_buf`, state missing for the negotiated deflate mode; `conn.Deflate.window` / `.compressor` are optional fields now: pass the ones the mode needs),
  `readMessage()` (answers pings, answers the peer's close and returns `error.Closed`, answers a
  protocol error with its close code), `writeMessage(opcode, payload)` (text/binary only, else `error.InvalidOpcode`; masks on the client,
  compresses messages ≥ `min_size` when deflate is on), `ping`, `close(code, reason)`.

```zig
// server with compression, after `acceptHandshake(head, .{ .permessage_deflate = true })`:
var c: websocket.conn.Conn = try .init(.server, reader, writer, &message_buf, .{
    .deflate = if (accept.deflate != null) .{
        .compressed_buf = &compressed_buf, .window = &window, // receiving
        .compressor = &compressor, .out_buf = &out_buf, // sending
    } else null,
});
while (true) {
    const m = c.readMessage() catch |err| switch (err) {
        error.Closed => break, // the peer's close was answered
        else => return err,
    };
    try c.writeMessage(m.opcode, m.payload); // echo
}
```

- **Role:** both (client + server). **Platform:** any. **Deps:** `http` (the handshake's
  `h1.RequestHead`/`ResponseHead` + `Header`), `std.crypto.hash.Sha1`, `std.base64`,
  `std.unicode`. **Concurrency:** reentrant (`handshake`/`frame` carry no state); a `Connection`
  is single-owner if shared across calls (mutates its own fields, not thread-safe to share
  concurrently).

Provenance: written from RFC 6455 (The WebSocket Protocol) and RFC 7692 (permessage-deflate). No
third-party source copied. For permessage-deflate, coder/websocket v1.8.15 (ISC) was read for its
behaviour only: which offer parameters it accepts (`accept.go` `acceptDeflate`), and that it reads a
missing end-of-data as the end of a message (`read.go`). Its behaviour was matched where the RFC
leaves room; no code was taken.

## Not provided

Automatic keepalive/ping scheduling (the caller's event loop owns the timer; `Conn.ping` sends), the transport (TLS/TCP are the caller's), extensions other than permessage-deflate, and a Wasm target: `SPEC.md` *What is deliberately not done* and *Backlog / deferred* say why.

## Verification

`scripts/modtest websocket` (`zig build test-websocket`): the RFC 6455 §1.3
handshake worked example and the §5.7 frame examples byte-exact (both parse and serialize),
constructed Autobahn-style adversarial cases (unmasked-client/masked-server rejection,
RSV/opcode/length-encoding/size-cap/fragmentation-sequencing/UTF-8 rejections, each with a
positive control), every RFC 7692 §7.2.3 example, and deterministic fuzz harnesses over the
handshake, the frame and close codecs, `Connection`, the extension grammar, `inflate`, a deflate
`Connection` and `Conn`'s direct-payload path. `zig build interop-websocket` runs coder/websocket
and gorilla/websocket (and, when built, karlseguin/websocket.zig) as live peers in both directions. See SPEC.md for the full security-rule
rationale and what's deliberately out of scope.
