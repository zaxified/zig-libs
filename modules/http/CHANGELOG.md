# http — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-02** — **BEHAVIOURAL (server, HTTP/2, responses left open beside a dispatcher):** one that is over no longer counts for
  `Limits.max_concurrent_streams` until its `gone` was told. A client at the limit that reset one and sent its next request in
  the same flight had that refused (REFUSED_STREAM). Only where more than the limit wait to be told, because the hook is slow, do those
  above it count.
- **2027-01-02** — **BEHAVIOURAL (server, HTTP/2, responses left open beside a dispatcher):** `Detached.push` of up to 65,535 octets,
  the window HTTP/2 begins with, never says `error.Overloaded` for its length: it is `error.WouldBlock`, and `room` follows when the
  client gives that much. It said `Overloaded`, with no `room`, for what was longer than any window the client had given so far, so a client
  that begins with a window of 0 and gives credit by and by lost its stream to an embedder that closes on that. A longer push is
  `Overloaded` as before unless the client once gave as much: cut it.
- **2027-01-02** — **BEHAVIOURAL (server):** `on_error` says why a request was refused. `ErrorKind.request_refused` comes with a name of
  the new closed set `Server.RefusedError` (`error.BadTarget`, `error.HostMismatch`, `error.MalformedTrailers` …, each documented there)
  over HTTP/1.1, HTTP/2 and HTTP/3, where `err` was null before: **a hook that took `err == null` for "refused" has to look at `kind`**.
  Over HTTP/2 and HTTP/3 it is now also called for the requests that were refused in silence: those answered at their head
  (400, 413, 414, 415, 501; the status is told) and those whose stream was reset for what they said (status 0). A handler
  that fails because its read of the body failed for that is not reported beside it. A collected body there is no memory for is `server_failed` with
  `error.OutOfMemory`, still answered 413. Nothing of the request is in the error. The names are those of what the client
  did, so several places have one name; a head with several faults has the name of one of them.
- **2027-01-02** — **BREAKING (enum), BEHAVIOURAL (server, HTTP/2):** two more tags of `Server.ErrorKind`: an exhaustive `switch` over it needs them.
  `connection_violated`: the client broke a rule of the whole connection, which ends with GOAWAY; once, with the error of the h2 layer
  (`error.FlowControlError`, `error.CompressionError`, and `error.EnhanceYourCalm` for a flood). `stream_violated`: it broke one of a
  stream, which is reset; the same errors, at most `h2_limits.max_reset_streams` times and once more for a connection. Of the
  faults of streams that one read of the connection finds up to 15 are told. `h2_server.Options.on_error` has what an
  embedder has to expect.
- **2027-01-02** — **FIX (server, HTTP/2 with a dispatcher):** `on_error` is called without the connection's lock for `error.HeadTimeout`
  too. A hook that used `Detached` or a `LeftTunnel` of the connection there waited for itself for ever.
- **2027-01-02** — **FIX (server, HTTP/2 without a dispatcher):** after a client broke the rules of the connection it is not read
  again. A handler that read its body then, or the connection's loop behind it, read once more, and the client was sent the same GOAWAY
  a second time.
- **2027-01-02** — **ADDITIVE (for a session of `mux` of your own):** `mux.headFault` names what was wrong with a head that
  `mux.checkHead` did not take, `Mux(S).refused` marks a request whose stream the session ends for what the client sent,
  and `Mux(S).reportError` calls `Options.on_error`.
- **2027-01-02** — **ADDITIVE:** a response may stay open behind its handler (`ResponseWriter.detach`) over HTTP/2 with a
  dispatcher too, beside slow handlers and tunnels on the same connection. `h2_server.Options.on_detached` is
  told when one is open, when there is room again after a refused push, and when it is over (`h2_server.DetachedEvent`, which is
  `mux.DetachedEvent`, the type that `http3` has too), and `Detached` may then be used from any task: no call of it waits
  for the client. `h2_server.connectionOf(req)` names the connection to a handler. Such a response counts for
  `Limits.max_concurrent_streams`, and a client that resets it is not charged for a cancelled request. Without
  `on_detached` a `detach` beside a dispatcher ends the response as before, and without a dispatcher nothing
  changed (`on_detached_idle`). `mux.Dispatcher.spawn` is asked for one task more for such a connection while something is
  to be sent, as it is for tunnels without a handler. A session of `mux` of your own may offer the hook from the tasks of
  handlers with one optional declaration, `tellDetached`. From `LeftTunnel.on_data` `Detached` may be used for the same connection only,
  and without a lock of your own (`mux.Gate.inOnData`).
- **2027-01-02** — **BEHAVIOURAL, FIX (server, HTTP/2 with a dispatcher):** once the client has said GOAWAY, the connection ends with its last stream
  also when that ends in a handler's task, as it did after a GOAWAY of ours. It waited for another frame of the client, or for the
  read timeout. The client hears our GOAWAY(NO_ERROR) before that end, also where it closed its side meanwhile. **ADDITIVE:** `h2_server.Options.end_read` and `end_read_ctx`, which end the read under way where the transport is
  the caller's own (`h2_server.serveStream`); without them such a connection waits as before.
- **2027-01-02** — **FIX (server, HTTP/2 over a socket):** a connection that ends with its last stream after a GOAWAY of either side closes
  only when the client has taken all that was written (Linux; given up after 5 s without progress, 30 s in all). It closed at
  once with its receive side shut down, so a client that still sent something (credit, the answer to a PING) was answered with a
  reset and lost the tail of its last response.
- **2027-01-02** — **FIX:** an HTTP/2 connection is no longer ended as flooded because the peer gives back each small DATA frame
  by itself. Of the WINDOW_UPDATEs that followed one send only the first was no charge, so a client that closed a tunnel
  with more than 1024 small packets on their way to it, and returned the credit of each, lost the connection
  (`error.EnhanceYourCalm` here, `error.RequestLost` or a failed read there). Ten for each DATA frame sent are free now, of a
  frame larger than 16 KiB ten for each 16 KiB (the default of Envoy); what is beyond that counts as before.
  **ADDITIVE:** `h2.window_updates_per_data_frame`, `h2.Connection.window_updates_due`.
- **2027-01-01** — **FIX:** an HTTP/2 connection remembers the last 128 streams it reset (it was 32), so that the 100 a
  server allows at once by default can all be given up together. Of more than 32, the frames still on their way came
  out as stream errors, and a hundred of those ended the connection. A connection is about 1 KB larger for it.
- **2027-01-01** — **FIX:** three ways in which an HTTP/2 connection was ended as flooded by a peer that did nothing wrong,
  with every other exchange on it. **Octets in flight for a stream we reset** were counted frame by frame as no
  progress, so a client that closed a tunnel with more than 1024 small packets on their way to it lost the
  connection (`error.MalformedResponse` or a failed read for the others). What fits the window that the stream had is
  free now; what is beyond it, and empty frames, count as before. **Answers without a body** counted in the client:
  after 1024 of them in a row on one connection (HEAD, 204, 304) it gave the connection up. The first head of an
  answer is progress now. **Tunnels that the peer resets** counted as cancelled requests against
  `Limits.max_reset_streams` (100 in the life of a connection), so closing about a hundred tunnels ended the connection and the
  tunnels that were still open. A tunnel that was accepted no longer counts, on either side; a CONNECT that is
  reset before its 2xx does. `h2.Connection` sees both in the heads it sends and
  reads (`h2.Stream.tunnel`), so a server or client of your own over it has nothing to do.
- **2027-01-01** — **ADDITIVE:** extended CONNECT of any protocol over HTTP/2, and tunnels that hold no handler.
  `Server.Options.h2_connect_protocols` (`h2_server.Options.connect_protocols`) names protocols beside WebSocket that an
  HTTP/2 client may open a tunnel for (`connect-udp`, `connect-ip`); it needs `h2_dispatcher`, as `h2_websocket` does.
  `Upgraded.leave(t)` leaves an accepted tunnel to its connection, so that the handler returns: the new
  `Server.LeftTunnel` is told what the client sends (`on_data`) and of the end (`on_end`), and `send` gives octets to
  the client from any task, all or none, without ever waiting for it. Once a tunnel is over, its calls answer
  `error.Closed` or false and touch nothing of the connection, which may be gone. Over HTTP/2 only: an upgrade over HTTP/1.1 and a
  stream of HTTP/3 answer `error.Unsupported` and keep their handler. A session of `mux` of your own may offer it
  with two optional declarations, `stageLeft` and `unlockLeft`.
- **2027-01-01** — **ADDITIVE:** TLS resumption and early data in the client, both off by default.
  `Client.TlsOptions.sessions` takes a session cache (`Client.SessionCache` over `Client.TlsSession` entries), so a new
  connection to a server seen before resumes. `TlsOptions.early_data` (needs `sessions`, else
  `error.InvalidOptions`) sends a request of a safe method without a body together with the ClientHello of such a
  connection (TLS 1.3 0-RTT, RFC 8470), over HTTP/1.1 and HTTP/2. Such a request can be replayed by whoever records
  it. When the server refuses it, answers 425, or the connection fails, the request goes once more without early data.
  `RequestOptions.no_early_data` keeps one request out (`ProxyHandler` sets it on all of its own),
  `RoundTripRequest.no_early_data` tells a round tripper, `Response.sentEarly` says what happened, and
  `Method.isSafe` is new.
  **FIX:** a request canceled by its caller during the TLS handshake fails with `error.Canceled`; it was
  `error.ConnectFailed`.
- **2027-01-01** — **BEHAVIOURAL:** two bounds that did not hold (exposure audit of 2026-12-31). **The cap on the
  streams of an HTTP/2 connection (`Limits.max_streams_per_connection`) is said when it is reached.** The server
  waited with its GOAWAY until no handler ran, and with `h2_dispatcher` one nearly always does: a connection with
  one long request took streams without end. Without a dispatcher a client did the same by letting every response
  wait for its credit and sending the next request together with it; that put off the GOAWAY of a shutdown too.
  Now GOAWAY(NO_ERROR) goes out at once, the streams taken by then
  finish (a request whose body was still arriving included: it was cut), later ones are refused with
  REFUSED_STREAM, and the connection closes when the last one is done; with a dispatcher at once too, where it
  waited for the client's next frame or the read timeout (a shutdown's as well), and without one when
  `on_detached_idle` closes the last response left open, where it waited in the same way. A peer that opens more than ten times
  `max_concurrent_streams` streams above a GOAWAY of ours (this one, a shutdown's) loses the connection with
  GOAWAY(ENHANCE_YOUR_CALM); such streams were refused one by one for as long as it liked. A connection that
  has said GOAWAY already (a shutdown) does not say it again at the cap. **`ProxyHandler` compares a field with at most 32 names of `Connection`.** It asked
  every `Connection` line again for every field of a message, so one request of 12 KiB (a long list, and as many
  short fields as fit) cost 4.5 million comparisons; the names are now gathered once a message, a name said again
  counts once, and a message that lists more than 32 different names is not relayed: a request is answered 400
  (`error.TooManyConnectionNames`, a new member of `ForwardError`), a backend's answer 502
  (`ResponseNotRelayable`), an interim response with as many is left out. **To migrate:** nothing, unless a client
  of yours lists more than 32 names in `Connection`, or counts on requests being taken above the cap.
- **2027-01-01** — **BEHAVIOURAL, not breaking:** how the three clocks below are reported, and where the cap holds
  (from their review). `ConnSummary` says `.timed_out` with `timeout_phase == .head` for an HTTP/2 connection that
  `head_timeout` ended (it said nothing: only `on_error` heard it). A read of an upgraded connection that one of
  the handler's clocks ended is `error.ReadTimeout` in the phase `.idle`, not `error.BodyTimeout` in `.body`. A
  server with `tls` runs its clock for `max_h2c_connection_ms` alone, as one with `enable_h2c` always did: with
  every `*_timeout_ms` at 0 its HTTP/2 connections had no lifetime cap. `Upgraded.setReadDeadline` no longer
  asks whether the server runs a clock before it notes the deadline (nothing reads it without one).

- **2027-01-01** — **BEHAVIOURAL, SECURITY:** an HTTP/2 request head has a deadline, `h2_server.Limits.head_timeout`
  (`Server.Options.h2_limits`), 60 s by default. It runs from the first octet of a header block (HEADERS with its
  CONTINUATION frames, trailers too, and the connection preface) to the frame that ends the block, and counts only
  the time the connection's reads waited, so a handler that runs meanwhile costs the client nothing. A block that
  is not whole by then ends the connection: GOAWAY(ENHANCE_YOUR_CALM), and `Options.on_error` hears `.timed_out`
  with `error.HeadTimeout`. Before, a client that sent a head an octet at a time inside `read_timeout_ms` held its
  connection, and the header storage it had filled, until the lifetime cap (4 h): HTTP/1.1 has had
  `request_timeout_ms` for this all along. 0 is the old behaviour. With and without `h2_dispatcher`. What it
  counts is the octets the HTTP/2 engine has: over TLS a block begins once the record that carries its first octet is
  whole, and a record that comes an octet at a time is under `read_timeout_ms` alone, as a frame that is no header
  block is over any transport (a PING an octet at a time). Such a connection holds its place and no stream or header
  storage, until the lifetime cap; a least rate for a connection's octets is in the SPEC's backlog. A connection
  that ends this way has `ConnSummary.end == .timed_out` and `timeout_phase == .head`, and says one GOAWAY: a
  server that begins to drain meanwhile adds no GOAWAY(NO_ERROR) after it.
- **2027-01-01** — **BEHAVIOURAL, SECURITY:** the lifetime cap of an HTTP/2 connection (`max_h2c_connection_ms`, 4 h)
  ends writes too. It was looked at only when the connection read: a client that took a long response a little at
  a time, each piece inside `write_timeout_ms`, kept the connection past the cap for as long as the response
  lasted (an endless one, for ever). A write that begins or stands at the cap now fails as a write timeout does and
  the socket is shut down. The option's documentation said it bounds a cleartext connection; it is armed for every
  HTTP/2 connection, over TLS too, and says so now. A server over TLS with `enable_h2c` off and every
  `*_timeout_ms` at 0 ran no clock, so its HTTP/2 connections had no cap at all: the cap alone starts the clock
  now, with `tls` as with `enable_h2c`.
- **2027-01-01** — **NEW API:** `Server.Upgraded.setReadTimeout(ms)` and `setReadDeadline(ms)`, the read side of
  `setWriteTimeout`. An upgraded connection begins with no clock at all; the first makes a read fail when the client
  sent nothing for `ms` (every octet renews it: the idle bound of the new protocol), the second makes every read
  fail once `ms` from the call have passed, whatever the client sent (the end of an exchange, a closing handshake).
  `error.ReadFailed`, and the socket is shut down with it. Both do nothing after an extended CONNECT, socket-free,
  and on a server that runs no clock. A read they end reaches `Options.on_error` as `.timed_out` with
  `error.ReadTimeout`, and the connection's summary as `timeout_phase == .idle`: no request is in hand by then. A
  second `req.upgraded(rw)` takes every clock off again, as the first does. `websocket.accept` sets the idle bound
  and the write timeout by default from now on, and `Accepted.close` the deadline.
- **2027-01-01** — **TESTS:** `http2: a proxied upload that is answered while a write of it stands still leaves the
  shared connection to the others` hung the test binary in a tenth of its runs on a busy machine (32 copies side by
  side on two processors; found by running the whole suite as six copies there). The test's backend
  (`shared_upload_test.zig`) is a task that the test ends by canceling it, and its loop took every error of a
  connection for the connection's: a cancelation, which is delivered once, that came while a connection was served
  was lost, and the loop went back into an `accept` nothing ends (the core dump: the test in `Future.cancel`, the
  task in `accept4`). On a quiet machine the backend has seen its client close before the cancel comes. The loop now
  ends on a flag the test sets before it cancels, as `early_answer_test.zig` does. 384 runs under the same load since,
  none hung. Nothing of the module's code was involved.
- **2027-01-01** — **TESTS:** `turns: a full socket holds neither a canceled call nor the end of a session` failed in a
  tenth to a third of its runs on a busy machine (32 copies side by side on two processors, in Debug and ReleaseSafe
  alike): a session was left alive after the canceled call. The client was right and the test's `fillSocket` was not:
  it took a socket for full after 50 refused writes in a row, while the server's window was still open (40960 octets
  in each of the 10 failing runs it was read in) and only smaller than the one segment the writes had piled up into
  (45056). The kernel's timer for a
  peer that takes nothing sent a window's worth 200 ms later, and the canceled call's RST_STREAM found room. Now a
  socket is full once its peer has announced a window of 0 and nothing sent is unacknowledged (`staysFull`, from
  `TCP_INFO`; the test is skipped on a kernel before 5.4, which does not say). 1,280 runs under the same load since,
  none failed. The same helper fills the socket in `h2_slow_peer_test.zig` and in three tests of `Client.zig`.
- **2027-01-01** — **TESTS:** two faults of tests that were seen once. (1) The leak of `proxy h2: a request body of
  undeclared length is bounded as a whole by h2_max_body_bytes` (2026-12-30, the decoded fields of one HEADERS block)
  was the test's own HTTP/2 backend, not the proxy: when the request's HEADERS and the proxy's RST_STREAM came in one
  read, the backend's answer to the stream failed and the events it had not looked at yet were dropped unfreed. The
  backend frees them since later that day (`RawH2Server.serve`). Shown on 2027-01-01 with the old lines behind a
  switch: 3 of the first 32 runs leaked with the recorded stack; without them none of 18,400 runs did (Debug and
  ReleaseSafe, up to 48 copies side by side on two processors). No change of the module's code was needed. (2) The
  hang of `go oracle max_conns` (2026-12-28) was not reproduced (960 runs, 16 copies side by side on two
  processors). It was not a request waiting in the client: each ends with `total_timeout_ms`, and a wake-up of the
  pool's that is not sent, or a peer that stops accepting, shows as failed requests (both tried behind a switch).
  What has no clock is the test's own joins of the peer's threads. The test now watches each case (`MaxConnsWatch`)
  and ends one that stands for 60 s with a report (the stage, requests ended, the pool's waiters, slots and idle
  connections, the peer's accepts, its connection threads ended, whether its acceptor still accepts) and a core
  dump. Checked with two faults behind a switch: an acceptor that is never ended and a connection thread that does
  not end are reported, and told apart. A passing run prints nothing.
- **2027-01-01** — **ADDED** (`Server`): the limits of one route's body over HTTP/1.1. `Options.body_limits` and
  `StreamOptions.body_limits` take the function HTTP/2 and HTTP/3 already have (`BodyLimitsFn`, answering
  `BodyLimits{ timeout, rate, max_bytes }`); `Options.body_limits` is asked over HTTP/2 too where `h2_body_limits` is
  null, so one option covers what a `Server` speaks. `RequestPreview` answers for an HTTP/1.1 head under the names
  of HTTP/2 (`:path`, `:method`, `:authority`, `:scheme`, any field), and its `path()` is there the path the handler
  is routed on. Over HTTP/1.1 `max_bytes` stands in for `max_body_bytes`, above it or below (a declared length over
  it is a 413 before the handler and before a `100 Continue`, a chunked body is held to it as it is read); `timeout`
  stands in for `read_timeout_ms` while the body is read; `rate` stands in for `request_timeout_ms`: 0 takes that
  deadline off, a rate takes it off and holds the body to that many octets over each `timeout` its reads waited, as
  over HTTP/2; `timeout = 0` takes every clock off the body. The route's clocks hold while the handler has the
  request: what it leaves unread is read under the server's again. The clocks are the socket server's; through
  `serveStream` only `max_bytes` is used. New aliases `Server.BodyLimitsFn`, `BodyLimits`, `RequestPreview` (the
  `H2…` names stay). Nothing changes without the option. Tests: `src/route_body_test.zig`.
- **2027-01-01** — **BEHAVIOURAL** (`mux`: HTTP/2, and HTTP/3 through it): a request whose head declares a
  `content-length` over its body's limit (`body_limits.max_bytes`, else `max_body_bytes`) is answered 413 when the
  head is taken in. Before, the 413 came when the octets crossed the limit, and over HTTP/2 it ended the connection
  (GOAWAY) with every other request on it. Now no octet of that body is kept, its handler does not run, and only its
  stream ends (RST_STREAM with NO_ERROR after the answer; over HTTP/3 a request to stop); the connection goes on. A
  malformed head is still reset, whatever it declares. A body without a declared length is handled as before. Test:
  `src/mux_test.zig` ("a content-length over a body's limit is answered at the head, and the connection goes on").
- **2026-12-31** — **ADDED / BEHAVIOURAL** (`Server`): the TLS listener takes 0-RTT. `bind` refused a TLS
  configuration with `early_data`; it binds now, and a returning client's requests that arrive as early data are read
  and answered before its handshake is complete, over HTTP/1.1 and HTTP/2. A request whose head was read before the
  client's Finished was verified carries `Request.early_data`, so `requireNoEarlyData` answers it 425; a request read
  after the Finished is not marked, on the same connection too (RFC 8470 section 3: the completed handshake shows
  that the ClientHello was not a replay). Nothing changes for a configuration without `early_data` (the default).
  New, all optional: `StreamOptions.early` and `h2_server.Options.early` (`StreamOptions.Early`, a question asked once
  per request head, for a TLS stack of the caller's; `early_data: bool` still marks every request),
  `tls_listener.Session.early`, and `tls_listener.ReplayLock`: the server runs each connection's handshake on that
  connection's task, so a replay guard without a lock (`tlsserver.server.strikeRegisterGuard`) goes behind it. A
  consumer whose configuration already had `early_data` and relied on the refusal now takes early data.
  Tests: `src/widen_test.zig` (HTTP/1.1 socket-free, `tlsserver`'s recorded OpenSSL 0-RTT session through the
  listener's session and its ClientHello against the socket server, the lock), `src/h2_server.zig` ("h2 early
  data"); live against OpenSSL's `s_client`:
  `zig build interop-http -- --phase early` (`tools/early.zig`).
- **2026-12-31** — **FIXED** (`Client`, not released): the addresses of `RequestOptions.address_hint` and of
  `Client.warm` were tried one after another, not at once, where the `Io` had no thread to spare for `async` (a
  `std.Io.Threaded` on a machine with two processors, under one task of the caller's): an address that never answers
  then held up one that does until the kernel gave the connect up. Each connect now asks for a task of its own
  (`Group.concurrent`), and an address for which the `Io` has none is tried on the caller's thread after the others.
  Found by the CI's two-processor runners, where the test of it timed out; the test runs on an `Io` without `async`
  threads now and fails on any machine with the old code. Test: `src/Client.zig` ("address_hint: an address that never
  answers does not hold up one that does").
- **2026-12-31** — **ADDED** (`Client`): `RequestOptions.address_hint` and `Client.warm`. A caller that had looked a
  name up could hand the addresses on only as `addresses`, which pins: the connection made served no later request
  without the same list, and the list was tried one address after another. `address_hint` is used only where a
  connection has to be made, as a lookup's result is (all at once, the first that answers; at most 16; port 0 is the
  URL's), and the connection is the origin's like any other; it is ignored beside `addresses`, with a proxy, with a
  round tripper and after a redirect to another origin. `warm(url, address_hint)` has a connection to the URL's
  origin stand in the pool without sending a request (`.stood` or `.made`; `error.InvalidOptions` without a pool or
  with a round tripper; canceled, it leaves nothing behind). Nothing that exists changes. Tests:
  `src/addresses_test.zig`, `src/Client.zig`.
- **2026-12-31** — **ADDED** (`Client`): `TlsOptions.anchors` and `TlsOptions.system_roots`. A server behind a
  private CA could be verified only with its certificate in the system store. `anchors` are DER certificates (at
  most sixteen, `tlsclient`'s bound; with more every dial is `error.TlsFailed`) trusted beside the CA bundle for
  `verify = .strict`; `system_roots = false` reads no system store and looks at no `Options.shared_ca`, so the
  anchors are all the Client trusts, and `loadCaBundle` loads nothing. Defaults (`&.{}`, `true`) are the behaviour
  before. Tests: `src/anchors_test.zig`.
- **2026-12-31** — **ADDED** (`Server`): `Upgraded.setWriteTimeout(ms)`. `Request.upgraded` lifts every timeout of
  the connection, the write stall too, so a handler that writes to a client that stopped reading waited for as long
  as the client kept the connection. A handler whose protocol has no liveness of its own (a tunnel that only
  carries) now sets the bound itself: a write the client takes nothing of for `ms` fails and the socket is shut
  down, as before the upgrade. 0 is how an upgraded connection begins. HTTP/1.1 only: after an extended CONNECT it
  does nothing, since the stream is on a connection that keeps its own timeouts. Nothing that exists changes.

- **2026-12-31** — **BEHAVIOURAL (security)** (server): what a connection sends before its first request has an
  absolute deadline. From `accept`, the PROXY header, the TLS handshake (`Options.tls`) and the look for the HTTP/2
  preface share `request_timeout_ms` (60 s by default), and `read_header_timeout_ms` when it is set; before, only
  `read_timeout_ms` held there, which every octet renews, so a ClientHello sent one octet every few seconds kept a
  connection and its 46 KiB and more for days. And on HTTP/1.1 the whole-request deadline starts with the first octet
  that arrives while the connection waits for a request, not with the first octet of the request: over TLS a record
  that never ends, or records with nothing in them, held a connection for as long as they kept coming (41 hours for
  one record). Such a connection ends as `timed_out` with `error.NoRequestTimeout`; the handshake one as
  `request_refused`. A client that completes its handshake and sends its request within the budget sees no
  difference; one that needs longer than `request_timeout_ms` for the handshake alone is now cut. HTTP/2 connections
  keep `max_h2c_connection_ms` after the handshake, as before.

- **2026-12-31** — **ADDED** (`mux`): `Gate.waitUntil(seen, deadline)`, `Gate.wait` that ends with `error.Timeout`
  at a deadline of the awake clock, and `Gate.deadlineIn(ms)`, which makes one. On both paths of a gate (a futex, and
  a condition of an `Io`). For a session whose handler waits a bounded time for something its owner brings: `http3`
  uses it for `Datagrams.receiveBy` and `sendBy`. Nothing that exists changes.

- **2026-12-30** — **ADDED** (`mux`): `Gate.held()`, true while somebody has the gate's lock (always on the sequential
  path, which has none), and `dropJob` asserts it. A session that drops a job without the lock is now stopped by every
  test that passes there with handlers on other tasks, not only by one that loses the race for the map. Behaviour of a
  correct caller is unchanged.

- **2026-12-30** — **CHANGED** (server, HTTP/1.1): a connection that ends while its client may still be sending is
  closed as an HTTP/2 one is: our FIN (the close_notify first under TLS), then what the client sends is read and
  dropped until it closes, 1 s and 1 MiB at the most. That is a request whose head was refused (431, 400, 414, 505) or
  one with a body after which the connection is not kept (a handler that read nothing with more than 256 KiB to come,
  a 413, `Connection: close`), or one answered 503 for want of buffers. Closing at once made the kernel send a reset,
  which drops what of the answer was not sent yet and on some systems what the client had not read. A request without
  a body never waits; nothing is waited for on a server without any timeout, and a server that is stopping ends the
  wait (`shutdownGraceful` keeps its deadline). A worker is held up to a second longer for a client that neither
  sends nor closes, and `on_conn_state`'s `.closed` comes before that wait.

- **2026-12-30** — **FIXED** (client, HTTP/2): three ways an answer was lost, each a POST that ended in
  `error.RequestLost` (or a PUT sent twice) though the server had answered. A request without a body whose task went on
  to send for others and failed there is asked whether it was answered, as one with a body was. A write that fails
  while another call reads the connection waits for that reader, 100 ms at the most, before the session is ended. A
  pooled connection that carries nothing is looked at before a request goes to it (its socket is read without
  waiting until it has nothing more, as on HTTP/1.1; up to 50 ms for a record or a frame that came in part): one the
  server ended, with a GOAWAY or without, also behind a PING, is not given the request.

- **2026-12-30** — **ADDITIVE** (`h2_client.Session`, for a caller that keeps a shared session itself):
  `isQuiet()`, `lost()` and `pollFor(ms)`, the three steps of the look at a session that carries nothing; the field
  `rest_ms` (100), how long a write that failed waits for the answer that made it fail.

- **2026-12-30** — **ADDITIVE** (server, a tunnel over HTTP/1.1 and TLS): `Server.Upgraded.share()`. A handler that reads
  on one task and writes on another calls it before it starts the second, and a write that waits for the client no
  longer stops the reads. Without it the two took turns at the connection's lock, which a write holds while it waits, so
  a client that wrote and read nothing meanwhile was not read and both sides stood. It costs a copy of what is written
  and up to about 80 KiB that stay with the connection, as HTTP/2 with a dispatcher has had; without the call nothing
  changes. Nothing to do without TLS or after an extended CONNECT.

- **2026-12-30** — **FIXED** (HTTP/2 server, and the framer both sides use): credit for a client whose WINDOW_UPDATE
  found no memory was lost. The window was raised and the debt forgotten, the frame never written: the client's upload
  stood until a clock ended the stream. `h2.Connection.sendWindowUpdate` now takes the frame's room before it counts
  anything, and the server keeps what it could not give and offers it again before its task waits for the client, and
  with a dispatcher whenever a handler lets go of the session's lock (it is then sent by that handler). The client's
  side still forgets such credit (backlog).

- **2026-12-30** — **FIXED** (client, HTTP/1.1 without TLS): a streamed upload of a declared length on a pooled
  connection whose first write is a file (`Upload.writer().sendFileAll`) and fails with nothing gone no longer takes a
  response that lay on the connection for its answer. A chunked upload and one over TLS never hand a file to the
  connection, and were not affected. The server's 408 to an idle connection is the usual one; `finish` now fails with `error.WriteFailed`, as
  it does when the first write is of octets. A file counted as sent the moment it was handed to the transport, and
  std's sockets refuse files before they write (`netWriteFile` is unimplemented in 0.17.1); it now counts when the
  transport took it or failed in the middle. Found by a mutation survivor of 2026-12-28 that was right where the line
  was not. Tests for the other three open survivors (the size of a DATA piece beside a send, a new HTTP/2 connection
  that ends before its SETTINGS, an upgrade made again over TLS): no change of behaviour.

- **2026-12-30** — **ADDITIVE** (HTTP/2 server, and the multiplexer HTTP/3 shares): the limits of a request's body for one
  route. `h2_server.Options.body_limits` (`Server.Options.h2_body_limits`) is asked once for a request that may bring a
  body, with the decoded fields, and answers `BodyLimits{ timeout, rate, max_bytes }`: values for that request in place
  of `Limits.body_timeout` (nanoseconds), `Limits.body_rate` (octets a second) and `max_body_bytes`; a field left null
  keeps the connection's. `timeout = 0` leaves the body without a clock, for a route whose client may be quiet for a
  long time, and leaves the request out of `Waits.State.body`. A collected body's `max_bytes` holds the connection's sum
  to the larger of the two limits (SPEC, "The limits of one route's body"). Without the hook nothing changes. New:
  `mux.BodyLimits`, `mux.BodyLimitsFn`, `mux.Options.body_limits`, `mux.Job.limits`, `Job.bodyCap`, `Job.bodyUntimed`,
  `h2_server.BodyLimits`, `h2_server.BodyLimitsFn`, `Server.H2BodyLimits`, `Server.H2BodyLimitsFn`. A session type over
  `mux` needs the field `body_limits` in its options.

- **2026-12-30** — Performance (the multiplexer, for a session that asks): `mux.checkHead` takes `fields_checked`, and a
  session type may declare `pub const fields_checked = true`. The octets of names, values, the method, the scheme, the
  path and `:protocol`, the connection-specific names and `te` are then not scanned again; the shape of the head, a
  `host`, the authority and a `content-length` are. HTTP/2 does not declare it: `checkHead` is its only check. A session
  that declares it must refuse at least what is left out, or a CR or LF of a value reaches the block a handler reads.

- **2026-12-30** — Performance (HTTP/2 and the multiplexer HTTP/3 shares): a request's rebuilt header block lies in the slab
  that already holds its `ResponseWriter` and buffers, so the request's arena takes one block from the allocator where it
  took two (the header block by itself was the arena's first chunk, and the slab never fitted beside it). One more request
  of a connection takes five blocks, not six. No change of behaviour.

- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** tests of the HTTP/2 client session (turns, wake-ups, flow control, resets,
  GOAWAY, teardown), of the upstream pool and of the reverse proxy (tunnels to an HTTP/2 backend, uploads), from the delta
  mutation run.

- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** tests that failed on a busy machine wait for what they assume (a
  request in its handler, a socket that stays full) and allow for late scheduling; the suite runs in parts
  (`test_parts` in `build.zig`).

- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** client tests of pooled connections found dead, a 408, the deadline of the extended CONNECT wait and declared uploads.

- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** client tests of HTTP/2 sessions on their own socket, failing uploads, declared lengths and tunnels over TLS and HTTP/2.

- **2026-12-28** — **Fix, BEHAVIOURAL (client over HTTP/2):** a server's `101` is malformed (RFC 9113 §8.6 has none), and so is any
  interim response that ends the stream (§8.1): `error.MalformedResponse`, the stream is reset. A `101` with END_STREAM was taken for the
  final response before, and `Response.upgraded` then handed out the socket of a connection other requests share.
- **2026-12-28** — **Fix (reverse proxy to an HTTP/2 backend):** the answer to HEAD, and a 304, is passed on whatever `Content-Length` it
  names. Above `Config.h2_max_body_bytes` (8 MiB by default) it was answered with 502, although no body comes.
- **2026-12-28** — **Fix (client, tunnel over HTTP/2):** a write after the reader has met the server's reset reports `error.StreamReset`, not
  `error.MalformedResponse`.
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** tests of the reverse proxy (the HTTP/2 body cap, fields sent on,
  interim heads of a backend, extended CONNECT of another protocol), added where the delta mutation found no guard.
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** client tests against a scripted HTTP/2 server (tunnels, resets and half-closes of uploads and responses, trailers).
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** tests of the client from a mutation run (refusals at every entry point, interim responses on a redialed connection, declared uploads, upgraded and synthetic tunnels).
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** more tests from the delta mutation of the server
  side.
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** a test handler shared by the protocol tests waits
  until the test has handed its request over (a race of the test).
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** tests added for guards of the server side that
  no test noticed the removal of (delta mutation).
- **2026-12-28** — **SECURITY, Fix (server, HTTP/2, `h2_server.Options.priorities` with a dispatcher): a client could make a handler
  spin.** An urgent response without room and a less urgent one behind it: each time the first asked for room and got none,
  it woke all who wait, itself too, and asked again, some 200,000 times a second for as long as the client gave nothing
  (`Dispatcher.stall_timeout_ms`). One core for each such connection, for one request more; and `Waits.starved` counted each
  round, so whoever watches it took a silent client for one that takes its response. Off by default.
- **2026-12-28** — **BEHAVIOURAL, Fix (server, HTTP/2 and HTTP/3): a CONNECT that was answered with a 2xx is a tunnel, and no
  limit of a request's body holds for it any more** (`allow_connect`, `Server.Options.h2_allow_connect`). It died after
  `max_body_bytes`, 1 MiB by default, or after 60 s without an octet of the client (`Dispatcher.stall_timeout_ms`, handlers
  on threads), and with a `body_rate` as soon as it was quiet; its unread octets counted for `max_unread`. A CONNECT with
  `:protocol` (WebSocket) had none of this, nor has one over HTTP/1.1. Until the 2xx is out, and with any other answer, it
  is a request with a body as before. **Nothing but the PING after a read timeout bounds a quiet CONNECT tunnel now: a
  handler that wants a bound has to set it itself.** Trailers on such a tunnel are malformed (RFC 9113 §8.5).
- **2026-12-28** — **Fix (server, HTTP/2, `h2_server.Options.waits`; new since the last release): a tunnel whose handler
  waits for its client is not `Waits.State.body`.** A caller that ends connections by that flag ended every quiet
  WebSocket.
- **2026-12-28** — **Fix (server, HTTP/2): a handler that reads its body after its response was given up fails at once.** A write that
  was canceled, or found no credit for `stall_timeout_ms`, ends the stream; the handler's next read waited for octets that
  could not come any more, with `Dispatcher.io` until the connection ended. That goes for another task of the handler, too,
  which reads while the write fails (a tunnel in two directions): it slept until the client sent something.
- **2026-12-28** — **Fix (server, HTTP/2 and HTTP/3, `max_decompressed_request_bytes` with `allow_connect`): what a CONNECT tunnel carries is
  not decoded when its request names `content-encoding: gzip`.** The tunnel ended with an error at its first octets.
- **2026-12-27** — **BUG FIX (`ProxyHandler`): a response that is a head and nothing else ends with that head, also while the request is still on its way.** The head was sent ahead and its end in an empty DATA frame after it, so a gRPC client got `Internal` in place of the status of a server that answers before it has the request (`Unimplemented`). New since the last release. ADDED: `h2_upstream.Pool.headIsAll`.
- **2026-12-27** — **SECURITY (server, HTTP/2; new since the last release, with `Limits.body_rate`): the end of a DATA frame
  of a stream the server has reset no longer counts against the next stream.** The octets of a frame that was not whole
  were remembered for the connection, not for the stream, and the rest of a frame of a stream we reset makes no event: the
  next DATA of another stream subtracted them. A client whose upload was answered early and who sent a small request behind
  it stopped a server built with safety checks, with any `Limits`; without the checks that body was never late.
- **2026-12-26** — **ADDED (server, HTTP/2): `h2_server.Limits.body_rate`**, the least a request's body has to bring, in octets a second over a `body_timeout`. A client that sent one octet a minute kept its stream and what was collected for as long as it liked. With a rate, a body that brought less in the window is late: its stream is reset with CANCEL and the connection goes on. It holds as well for a body that a handler reads, while the handler waits for octets. 0, the default, is no rate, as before. **BEHAVIOURAL:** the clock of `body_timeout` runs only while the connection is read and there is room in the windows: without a dispatcher a handler that worked for long made the bodies behind it late, though their octets had arrived. And an octet counts when it is here, not when its DATA frame is whole, so that a slow client with large frames is no longer reset in the middle of one. `Waits.State.reading` says that the connection's task reads, `Waits.heard` how often octets of the client were taken in, `Waits.received` counts parts of frames as well. For it: `h2.Connection.dataBegun`; `mux.Job.pieces` became `arrived`, in octets.
- **2026-12-26** — **ADDED (`mux`): a session of `mux.Mux` may have `awaitsBody(id, begins)`**, beside `wantsWaits`: the handler of this stream begins to wait for octets of its body, or stops, so that the session can time each body by itself. Optional; without it nothing changes.
- **2026-12-26** — **ADDED (server, HTTP/2): `h2_server.Options.waits`**, a `*h2_server.Waits` in which a connection says what it waits for: that a request's head has begun and is not whole, that a body has to go on arriving, that a handler has no credit for its response, that a response was left open, or only that a stream is open, when the client owes nothing. Beside it the octets of bodies that arrived and that went, without framing, and how often a handler ran out of credit. A caller that serves its own transport can bound each of these by its own clock, as over HTTP/1.1 (`Server.Options.read_header_timeout_ms` and the others are the socket server's); octets on the wire do not tell a slow client from one that takes a response an octet at a time. `Options.idle` stays as it was. Null by default, and nothing is counted. For it: `h2.Connection.blockBegun` and `blocks`; a session of `mux.Mux` may have `wantsWaits` and `starves` (`Gate.awaiting_body`, `awaiting_credit`).
- **2026-12-26** — **ADDED (server): extended CONNECT of protocols the server names.** `mux.Options.connect_protocols` and the same field of `mux.checkHead`: a `:protocol` in the list (compared without case) is taken as `websocket` is, so the handler gets `Request.connect_protocol` and `ResponseWriter.upgrade(name)`; any other name is still answered 501. Empty by default, and nothing changes; `h2_server` has no such option. **BEHAVIOURAL (`ProxyHandler`):** an extended CONNECT of another protocol than WebSocket is answered 501; it cannot come in without the new option. A handler that takes `connect_protocol != null` for "a WebSocket" has to compare the name once a list is set.
- **2026-12-26** — **BUG FIX (HTTP/2: the stream table and HPACK's encoder indices): a long connection no longer pays for every stream and header value it has already forgotten.** `std.HashMap` leaves a tombstone for every removed entry and never rehashes, so after enough streams or evicted header values a lookup that found nothing, and every insert, walked the whole table (bounded here by the concurrent streams and by the 4 KiB HPACK table: hundreds of nanoseconds, not more). Each map is now rehashed in place after an eighth of its capacity was removed. ADDITIVE: `h2.Connection.streams_removed`.
- **2026-12-25** — **BEHAVIOURAL (client, HTTP/2, `Client` with its pool, `h2_upstream.Pool`): canceling an upload no longer takes the connection from the other calls on it.** A cancelation that met a write in progress cut a frame, so the connection ended, and with it every call beside. What the write had begun goes out now, then the reset of the stream, and only the canceled call ends. The task that cancels waits for that: while the server takes it slowly for some seconds, 20 at the most; a server that takes nothing for a second loses the connection, as before. So `cancel` of a task in `Pool.sendBody` or in the writer of a `Client.Upload` is safe and bounded. On Windows a canceled write still ends the connection, and now so does a canceled read, which could leave the others in the middle of a frame. **ADDED:** `Client.H2Session.resume_write` and `unsent`, by which the session of an `h2_upstream.Dialer` gets the same (without them as before), `h2_client.Session.Sync.resume_write` and `unsent`, `h2_client.unsentOctets` for a socket (Linux; null elsewhere), and `h2_client.Session.away_max_ms`.
- **2026-12-25** — **BUG FIX (client, HTTP/2, `Client` with its pool, `h2_upstream.Pool`, `connectH2c`): ending a call returns, also when the server takes nothing.** A call canceled while it read, `Pool.finish`, `cancelTunnel`, `Response.deinit` before the end and the closing of a connection write a last frame, and on a full socket nothing ended that write: `Future.cancel` never returned. It ends now when nothing has left for a second (ten seconds in all), and the connection with it, also when nobody was canceled: a server that pauses for longer with a full socket loses the calls beside the one that ends. **BEHAVIOURAL:** on an `Io` that has no room for one more task (`Io.concurrent` fails) that frame is not written and the connection ends, so the other calls on it do, too. A `sendBody` or `readBody` whose own write was ended by its task's cancelation fails with `error.Canceled` (it was `error.WriteFailed`, or, for the credit of a read, lost). A call of `h2_upstream.Pool` that waits for another one's connect can be canceled. **ADDED:** `h2_client.Session.io`, for the same limit in a session that is not shared, `Session.releaseEnding`, and `Session.isAnswered`. In release `2026-12-23`, too.
- **2026-12-25** — **BUG FIX (client, HTTP/1.1; HTTP/2 for `Upload`, `body_stream` and `putFile`): a response that comes before the end of the request's body is the result there, too.** A server that answered 413 or 401 and closed the connection made the write fail, and nobody read the answer: `error.WriteFailed`, on a pooled connection `error.RequestLost`, and a PUT went out again to a server that had answered. **BEHAVIOURAL:** `Upload.finish` after its writer failed returns that answer; without one the error is as before, up to 100 ms later. Over HTTP/2 it may still be lost when the server closes the connection behind it and another call reads that connection. A 408 to a request whose write failed on a pooled HTTP/1.1 connection counts as a connection closed for its idle time: a request that may be repeated goes out again. In every release.
- **2026-12-25** — **BEHAVIOURAL (client, HTTP/2): a request on a connection that it dialed itself is made again by the same rule as one on a pooled connection**: once, when the server refused it or it may be repeated. A POST on it that the server may have ends with `error.RequestLost`, as before. HTTP/1.1: a new connection that fails is still not replaced. `h2_upstream.Pool` does not repeat a request that was reset as refused behind the head of its response.
- **2026-12-25** — **BUG FIX (client, HTTP/2, `Client` with its pool, `h2_upstream.Pool` and `h2_client.Session` shared by several calls): a request that the server refused is made again, whatever its method.** One whose body waited for the flow-control window did not hear of the GOAWAY that left it out: it waited until the server closed the connection or a timeout ended it, and a POST then failed. It ends at once and is made again on a new connection. **BEHAVIOURAL:** a reset with REFUSED_STREAM counts as refused, too (RFC 9113 §8.7): made again once, by `Client`, by `Pool.begin` until the request is sent and by `roundtrip` also while it waits for the response; the connection stays in the pool. When that is not possible, or it is refused again, `Client` returns `error.ConnectionClosed` for it, where it returned `error.StreamReset`. Release `2026-12-23` has both defects.
- **2026-12-25** — **BUG FIX (`h2_upstream.Pool`): a call canceled while it reads for the others of its connection ends `error.Canceled`, alone.** The canceled read was taken for a lost connection: the other calls failed or went out again, and so did the canceled request, on a new connection, with the cancelation used up. Release `2026-12-23` has it. **ADDED:** `Client.H2Session.read_canceled`, by which the session of an `h2_upstream.Dialer` tells that its read was canceled and took nothing (without it, as before), `H2Session.readCanceled`, and `Session.Sync.write_canceled`: a call that was refused and is canceled while it sends its reset is not made again.
- **2026-12-25** — **BUG FIX (client, HTTP/2): a response that comes before the end of the request's body is the result** when the server then resets the stream or closes the connection (RFC 9113 §8.1), a 413 say. The send that failed was: `error.StreamReset`, or `error.WriteFailed` when the answer was still in the socket. For a body given whole (`RequestOptions.body`, `Session.request`, `Pool.begin`), in release `2026-12-23`, too.
- **2026-12-25** — **Fix (client, HTTP/2, shared sessions):** `readBody` of octets that are here waits once for a write that stands still, not 5 ms at every call (new since the last release). `h2_upstream.Pool` dials again after a call whose session ended in `error.OutOfMemory`; every later `begin` got that error.
- **2026-12-25** — **ADDED (server, HTTP/2 and HTTP/3): `Dispatcher.finished`**, called when a handler is over and before the connection starts the next stream in its place. A dispatcher that counts its handlers and refuses at a limit gives the place back there; after `task.func`, as in the examples so far, a full pool refused every stream of the connection that waited for that very place (`REFUSED_STREAM`, which a client may repeat). Null, the default, changes nothing.
- **2026-12-25** — **SECURITY (server, request smuggling, HTTP/1.1): a read of a chunked body that fails within a chunk-size line or a trailer line is final.** The octets it had taken were forgotten, and the next read took the rest of the line for a whole one. A handler that read the body in a task of its own, canceled that task and answered left the server to read the rest of the body, and a client could time its octets so that the data of a chunk were served as the next request (`40`, cut behind the `4`: a last chunk). So could a client of `Client` that read on after a canceled or timed-out read, and got a wrong body. Now every later read fails and the server closes the connection; a read that fails between two lines or within a chunk's data loses nothing, as before. New: `h1.ChunkedReader.line_cut`. In the releases since 2026-09-02, for handlers that cancel a read of the body; nothing in this module did before the entry on `ProxyHandler` below, which is in no release.
- **2026-12-25** — **BEHAVIOURAL (fix, server and client): a gzip body is not read on after a failed read** (`Options.max_decompressed_request_bytes`, `Client.Options.decompress`). The gzip header and trailer are read in pieces, and a read that went on after a time limit or a cancelation took the middle of one for its beginning, so that a body could decode to something else, or fail as corrupt. The reader stays failed now.
- **2026-12-25** — **BUG FIX (server): `ConnSummary` calls a connection that died `.errored`, also when a handler had canceled a read on it before**; it said `.normal`.
- **2026-12-25** — **BREAKING (`Client.Error` has a new member, `RequestLost`) and BUG FIX (client, HTTP/2, `Client` with its pool and `h2_upstream.Pool`): a request that the server may have is not sent a second time.** When a connection was lost, for instance because a call beside it was canceled in its write, a POST that the server already had went out again on a new connection. Now a request is made again only when nothing of it left, when the server refused it, or when its method is idempotent (new: `Method.isIdempotent`: GET, HEAD, OPTIONS, TRACE, PUT, DELETE, QUERY); any other ends with `error.RequestLost`. **To migrate:** a `switch` over all of `Client.Error` needs a branch for it; whoever repeats a request on `error.ConnectionClosed` or `error.WriteFailed` has to decide whether to on `error.RequestLost`. HTTP/1.1: see the next entry. In every release that has the pools.
- **2026-12-25** — **BEHAVIOURAL (client, HTTP/1.1): a request that the server may have is not sent a second time there either.** When a pooled connection failed before the response head, `request` and `requestPlain` sent any request once more on a new one, a POST included, so a server that had taken it and then died got it twice. Now it goes out again only when nothing of it was written or when it may be repeated; any other ends with `error.RequestLost`. The reverse proxy answers its client 502 then, and the backend has the request once. New: `Method.isRepeatable`, the one rule over HTTP/1.1 and HTTP/2: an idempotent method, or an `Idempotency-Key` or `X-Idempotency-Key` header, as in Go. A connection that the server closed while it was idle is still found before the request, which then goes out on a new one without an error. **To migrate:** a POST or PATCH that may be repeated gets an `Idempotency-Key`; otherwise handle `error.RequestLost` (ask the server what became of the request, or repeat it yourself). An `Io` without timed reads cannot look at an idle connection: there every POST after the server's idle timeout ends so; set `pool.idle_timeout_ms` below that timeout.
- **2026-12-25** — **ADDED:** `RequestOptions.written` of `h2_client` (as in `StreamOptions`, for the body as well) and `Client.H2Session.write_canceled`, by which the session of an `h2_upstream.Dialer` tells that a write failed for its task's cancelation: `Pool.begin` and `beginStream` return `error.Canceled` then, also from their second attempt, and do not make the request again.
- **2026-12-25** — **Fix (client, HTTP/2, shared sessions):** a call that reads the connection for all does not wait for the one that writes, which could last for ever with a server that takes nothing before its own data is read; `readBody` waits 5 ms at most. A call canceled in a wait leaves the sending to another that waits. A head that waits for its turn hears of a GOAWAY at once (`error.StreamRefused`). `Pool.complete` resets the stream of a call that was canceled. New since the last release, but for the last one.
- **2026-12-25** — **Fix (server): a compressed or chunked response that lost octets does not end as a whole one.** When an encoder failed
  (`EncoderProvider`, `Encoder`) and the handler ignored the error of `flush` or of a write, `end` wrote the last chunk (END_STREAM over
  HTTP/2 and HTTP/3) all the same, and the client had a short body for a complete one. `ResponseWriter.end` fails now, and so does every
  write in between: the connection closes without the last chunk, or the stream is reset. In every release that has `Encoder`.
- **2026-12-25** — **Fix (server): `ResponseWriter.upgrade` that fails leaves the response as it was**, as documented, so a handler can
  still answer. Over HTTP/1.1, in every release that has it, `Connection: Upgrade` stayed on the next answer when there was no room for
  `Upgrade`. Over HTTP/2 and HTTP/3 (new since the last release) the fields stayed with the framer and the body was thrown away; a `flush`
  behind it ran into an assertion, and a handler that went on answered with an empty `:status`. ADDED: `FieldSink.undo`.
- **2026-12-25** — **Fix (server): what a handler writes behind its own `ResponseWriter.end` fails with `error.WriteFailed`.** It ran into
  an assertion, or, over HTTP/1.1 and in a build without them or behind a chunked body, went on the wire as octets of the next response.
  And a handler that swallows an error of its own `end` gets the 500 it was meant to be; over HTTP/2 it was a head without a status.
  In every release so far.
- **2026-12-25** — **BEHAVIOURAL (fix, server): a compressed response ends although its handler calls `ResponseWriter.detach`.** It stayed
  open, and what was pushed went as plain octets behind the gzip ones, which no client can read; in every release since tag `2026-09-02`
  where `Options.compression` is on and the client takes the coding (`text/event-stream` is among the default types). Call `detach`
  before the first `flush` or `commitHead`: the response is not compressed then, and stays open.
- **2026-12-25** — **BEHAVIOURAL (fix, server): a response without a body (to HEAD, 204, 304) ends although its handler calls
  `ResponseWriter.detach`.** Over HTTP/2 and HTTP/3 its stream stayed open, `mux.Detached.push` put DATA on it, which such a response must
  not have, and a client that waits for the end waited for ever; over HTTP/1.1 nothing was answered at all if the head was not out yet.
  `push` answers `error.StreamGone` now, and `on_detached` of HTTP/3 is not called. New since the last release over HTTP/2 and HTTP/3, since
  tag `2026-09-02` over HTTP/1.1. A held response (`Hold`) to such a request held it for ever, in every release that has `Hold`; `run`
  returns `.finished` at once. ADDED: `ResponseWriter.staysOpen`.
- **2026-12-25** — **BEHAVIOURAL (fix, client): `resolveLocation` follows RFC 3986 §5.2.2 whole**, with the table of §5.4 as its test.
  Since `v0.1.0`: `?page=2` went to the directory and lost the last segment (`/a/b` → `/a/?page=2`, now `/a/b?page=2`), so did `#frag`; dot
  segments of an absolute path or URL stayed in (`/public/../admin`), where Go and the browsers take them out before they ask a
  `redirect_filter` or send; `ftp://…` and `http:x` were read as relative paths of the same host (now `Client` answers
  `error.BadRedirect`). An empty `Location` is the URL itself, as in browsers, and no longer `error.BadRedirect`: a GET that gets nothing
  else ends in `error.TooManyRedirects`. `out` has to hold the URL as it is before the dot segments go.
- **2026-12-25** — **BEHAVIOURAL, SECURITY (defence in depth, HTTP/2 server): `Limits.max_header_block` follows `max_header_bytes`** (four times
  as much, at least 64 KiB; the field is an optional now, null by default). It was 1 MiB whatever the head could be, so a client could make
  every connection hold 512 KiB of a header block that is never finished, before a check of anything. A block over the limit ends the
  connection; a head over `max_header_bytes` within it is a 431, as before. A number set by the caller stands.
- **2026-12-25** — **BEHAVIOURAL (fix, `ProxyHandler`): the head of a streamed response goes on when it comes**, over HTTP/1.1, HTTP/2 and HTTP/3, as from Go's `ReverseProxy`. It waited for the first octet of the body, since the proxy exists (release 2026-08-14), so the client of an event stream that is quiet at first saw no status. It holds where every read is flushed (`Config.flush`), unless the first of the body came with the head or there is none: such an answer leaves in one write, as before. A backend that fails between its head and its body breaks the response off now (the connection closed inside a chunked body, the stream reset); it was a 502.
- **2026-12-25** — **ADDED (`h2_upstream.Pool`):** `bodyAtHand`, whether `readBody` returns at once.
- **2026-12-25** — **BEHAVIOURAL (fix, `ProxyHandler`): the request's body and the backend's response go side by side.** The proxy sent the whole body before it looked at the response, since it exists (release 2026-08-14): a request in both directions at once, a bidirectional gRPC call for one, stood still until a timeout, and a backend's early 413 reached the client after the whole upload or not at all. Now the head goes to the client as soon as it is there, and while the body is on its way each piece of the response is flushed, whatever `Config.flush` says. An HTTP/1.1 backend has the head of the request before the first octet of the body, too, when that is not here yet. A response that is complete ends the upload, as with Go's `ReverseProxy` and nginx. A connection to an HTTP/2 backend stays with its other calls, unless no octet has left on it for a second. The body has a task of its own on `Request.io` (on the client's `Io` with an `h2_dispatcher`): one more task for a request with a body. Without a dispatcher over HTTP/2, without an `Io` or where it has no task left, and for a body of known length up to 8 KiB that has arrived whole the order is the old one. A body that breaks off is `error.RequestBodyFailed` as before; a backend that takes no more of it is no longer: its answer counts, or its failure does.
- **2026-12-25** — **BEHAVIOURAL (`ProxyHandler`, `.h2c`/`.h2` backends):** the backend gets `content-length` when the length of the request's body is known (`0` for a POST, PUT or PATCH without one), and the client's `TE: trailers`, both as from Go. gRPC servers may refuse a call without the latter. A known body over `Config.h2_max_body_bytes` is refused before a stream is opened.
- **2026-12-25** — **BEHAVIOURAL (`ProxyHandler`): all trailers of a backend reach the client**, announced or not (`grpc-status` never is), in their order and with every value of a repeated name, where the client's response has a trailer section. Those of an HTTP/1.1 backend were dropped, of an HTTP/2 one (through the pool or `Client.Options.http2`) all that it had not announced, a ninth field and what did not fit 4 KiB beside the head. One that cannot be relayed breaks the response off now, so that nobody takes it for whole; the limits are in the README.
- **2026-12-25** — **BUG FIX (`ProxyHandler`): a request body with a `Content-Encoding` goes to the backend as it came.** Behind a server that decodes request bodies the backend got the decoded octets under the `Content-Encoding` and `Content-Length` of the coded ones.
- **2026-12-25** — **ADDED (`h2_upstream.Pool`):** `awaitHeadOwned`, the head in the caller's memory, for one task that waits for it while another sends the body.
- **2026-12-25** — **ADDED (server): `ResponseWriter.endWithTrailers`**, for a relay: ends the response with trailers that the head did not name (Go's `http.TrailerPrefix`), any number of them, a name as often as it comes, not copied. The deny-list of `setTrailer` holds, by leaving such a field out. `setTrailer` still wants the announcement. **`h2_upstream.Pool.trailersOwned`**, a copy of the trailers for a caller that has another task send on the stream.
- **2026-12-25** — **ADDED (client): `Response.trailersAlloc(arena)`**, every trailer field in order, a repeated name as often as it came, over each protocol. For that `SyntheticBody.trailer`, which was in no release, is `trailer_at(ctx, index)` now.
- **2026-12-25** — **ADDED (client): `Client.Upload.beside(buffer)`**, with `end`, `flush`, `answer` and `shutdown`: the body of a `requestStreaming` upload and its response side by side over HTTP/1.1 and HTTP/2, one task writing the one, another reading the other. `finish` reads the response after the body's end, as before. An HTTP/1.1 connection whose body did not come to its end is never used again, however whole the answer was.
- **2026-12-25** — **BEHAVIOURAL, SECURITY (defence in depth, server): a request target with a `#` in it is refused before any handler**: 400
  over HTTP/1.1 (every form of the target), `RST_STREAM(PROTOCOL_ERROR)` over HTTP/2, as for every malformed `:path`. Since `v0.1.0` it
  reached the handler in `path` or `query` and went on to a backend through `ProxyHandler`, and whoever cuts at the `#` (nginx, hyper) saw
  another path than whoever does not (Go, this server): `/public#/../admin`. `%23` is data, as before. `h1.isValidRequestTarget` says so,
  hence `h2_client` answers such a path with `error.InvalidHeader`; `Url.parse` cuts a fragment off, as before.
- **2026-12-25** — **BEHAVIOURAL (fix, server): `ResponseWriter.flush` gets through response compression.** With `Options.compression` and a client that takes gzip (or `encoder_provider`'s coding), what was flushed stayed in the encoder until its window was full or the response ended; `text/event-stream` is compressed by default, so Server-Sent Events did not arrive one by one, nor what `ProxyHandler` relays read by read. Over HTTP/1.1 and HTTP/2, in every release since `v0.1.0`. A flush with something new costs a few octets (gzip: an empty block); one without costs nothing. **An `Encoder` of your own:** the writer its `begin` returns must do a sync flush when it is flushed (`zstd.StreamWriter` and `brotli.StreamWriter` do); one that ignores it behaves as before.
- **2026-12-25** — **BEHAVIOURAL (fix, server): `ResponseWriter.commitHead` sends the head over HTTP/2 and HTTP/3**, before any octet of a body, as documented and as over HTTP/1.1. There it waited for the first octet or the end, so the client of a held response (`Hold`), a long poll or an event stream without events yet saw no status. In every release that has it (since tag `2026-11-30`). A response without a body that was committed ends with an empty DATA frame (HEAD, 204 and 304 too); one that is detached after `commitHead` alone stays open, where it used to end; and an error after it breaks the response off, where the client got a 500 before. A response that does not call it is sent as before.
- **2026-12-25** — **ADDED (client): `RequestOptions.addresses`** (at most `Client.max_addresses`, 16), the addresses to connect to in place of a lookup of the URL's host, for a caller that resolved the name itself or pins addresses it has checked. The name stays the URL's (`Host`, SNI, certificate, `:authority`), the port is the address's (0: the URL's). The pool hands such a request only a connection made by a list whose peer is in its own, and a request without a list none of those. A redirect to the same origin, a retry and a redial use them, a redirect to another origin does not. `error.InvalidOptions` with a proxy for the URL, and with a `Options.round_tripper` that does not set the new **`RoundTripper.takes_addresses`** (default false; `RoundTripRequest.addresses` carries them): a pin is never dropped without a word. Nothing changes for a request without them.
- **2026-12-25** — **BEHAVIOURAL (fix, server, HTTP/2 without an `h2_dispatcher`): `ResponseWriter.flush` sends.** As documented, and as over HTTP/1.1 and with a dispatcher: what was written is with the client before the handler returns. Pieces under 2 KiB, a Server-Sent Event for one, waited until the handler returned or read from the connection. In every release that has HTTP/2. A handler that flushes makes a socket write each time now, and one more for the end; one that does not flush sends as before. A flush that fails, is canceled or meets `write_timeout_ms` ends the connection, like any other failed write.
- **2026-12-25** — **ADDED (server):** `Request.io`, the `Io` of the socket server a request came over (null without one), so that a handler can let a task of its own write the response while it works, over HTTP/2 without a dispatcher too. The task must have ended when the handler returns.
- **2026-12-25** — **Fix (client, HTTP/2, `Client` with its pool and `h2_upstream.Pool`): a write that failed or was canceled ends the connection for the call that reads it, too.** A request that waited behind that write was dropped with it, and its call could wait for the answer until the server sent something or closed: without an end in `h2_upstream.Pool`, until `total_timeout_ms` in `Client`. The socket is shut down now, and what never left is made again on a new connection, whatever its method: by `Client.request` and `requestStreaming`, and by `Pool.begin` and `beginStream`, which return once the head is written. New since the last release.
- **2026-12-25** — **ADDED (`h2_client`):** `Session.Sync.write_failed`, called when a write failed: whoever shares a `Session` over a transport of its own has to end that transport there; `StreamOptions.wait_sent` / `RequestOptions.wait_sent` and `StreamOptions.written`; `Session.neverSent(sid)`: nothing of this request was given to the transport, or will be. `Client.H2Session.end_transport`, for the session an `h2_upstream.Dialer` makes over a stream of its own: set it, or a call may wait on a connection whose write failed.
- **2026-12-25** — **BUG FIX (`h2_upstream.Pool`):** a task canceled while `begin`, `beginStream` or `roundtrip` writes gets `error.Canceled`. The failed write was taken for a dead connection, and the request was sent again on a new one with the cancelation used up. In every release that has the pool.
- **2026-12-25** — **BUG FIX (HTTP/2, both sides): a send that finds no memory leaves nothing of its frames behind.** After `error.OutOfMemory` the list could hold half a frame, DATA that was not counted against the windows, or half a header block whose fields the peer's HPACK table did not get; a connection that went on was then broken for all its streams. `h2.Connection.sendHeaders`, `sendData` and the frame encoders leave the list as it was.
- **2026-12-25** — **Fix (client, HTTP/2, shared sessions):** `Session.last_reset_code` is that of the call's own stream when another one is reset at the same moment; a task that sends on a stream does not get the cancelation of the one that receives on it; a call that only sends the credit of others hands that over after two turns. New since the last release.
- **2026-12-25** — **BEHAVIOURAL (fix, server): a cancelation of `Server.serve` while it waits for its connections is reported, and nothing keeps `serve` waiting after it.** After `shutdown` it was swallowed: `serve` returned success although `ServeError` has `Canceled`. With one accept loop the connections were canceled, but one whose handler had used its cancelation up could read on until a timeout; a cancelation that met `accept`, and an accept error that ended the loop, only waited for the connections to end by themselves; and with `accept_threads` > 1 no cancelation reached anything. Now every error of `serve` ends all connections as `close` does and cancels their tasks, and with several accept loops an error of one ends the others. **Changed for callers:** after `error.Canceled` or `error.AcceptFailed` the server is closed, and `serve` cannot be called again on it. Such connections still end as `ConnEnd.normal`. `shutdown` and `shutdownGraceful` do what they did.
- **2026-12-25** — **Fix (server, HTTP/2 with `Limits.max_unread`):** the octets of a request that its client reset, or that is malformed, no longer count once it is given up. If its handler did not read, they kept the window of the connection shut for all other requests, and no clock ran for it. `max_unread` is new since the last release.
- **2026-12-25** — README: what the buffers of streamed bodies can take on top of the unread octets.
- **2026-12-25** — **BUG FIX (client, HTTP/2, a session shared by several calls: `h2_client.Session.Sync`, `Client` with its pool, `h2_upstream.Pool`): a server that takes nothing holds up only the call that writes.** The session's lock was held during the write, so every other call of the connection stood still with it, past its deadline and its cancelation. Frames are now made under the lock and sent outside it, in the same order, by one task at a time. A failed write wakes all of them at once, and nothing is sent behind it (the frame that failed was sent again with the next one). A send of several DATA frames goes out in turns of 64 KiB. A `Session` without `Sync` does what it did.
- **2026-12-25** — **BEHAVIOURAL (client, HTTP/2, shared sessions):** a `sendData` that ends in `error.Canceled` or `error.OutOfMemory` has reset its stream, as one that ends in `error.Timeout` did. A peer that sends PINGs or SETTINGS without end and takes nothing ends the connection (ENHANCE_YOUR_CALM) once 64 KiB of answers wait. An empty body with no end is no longer an empty DATA frame, and the end of a body needs no flow-control window, also not one below zero (RFC 9113 §6.9.1).
- **2026-12-25** — **ADDED (`h2_client`):** `Session.sendPiece`, one step of `sendData`; `StreamOptions.deadline`; `Sync.own_reader` (one task reads, no other call ever does), `Sync.timed_writes` and `Sync.sending_since` (for an owner that ends a write that lasts too long); `Session.Goaway.debug()`. **Fix:** `Session.nextInterim` has `:status` first wherever the server put it, as its doc says.
- **2026-12-25** — **BUG FIX (security, client, HTTP/2): a response body cut short of its `content-length` by END_STREAM no longer reads as a whole one** (RFC 9113 §8.1.1), in releases since 2026-07-30. The octets that came are handed over, then `Session.readBody` fails `error.MalformedResponse` where the end was, and so do `awaitResponse`, the body reader of `Client` (`Response.readFailure`) and `readAllAlloc`; the stream is reset with PROTOCOL_ERROR. A body that goes on past its `content-length` ends the same way after the octets that were promised. Not checked, as they have none: responses to HEAD, 204, 304, and a tunnel (extended CONNECT) that was opened. `ProxyHandler` over an HTTP/2 backend fails such a response too, instead of ending it. HTTP/1.1 and HTTP/3 were right.
- **2026-12-25** — **BEHAVIOURAL (fix, server, HTTP/2): requests that wait for a handler no longer hold up the ones that have one.** The connection's receive window was given back as handlers read, so the bodies of waiting requests could fill it: the running handlers then waited for octets that could not come, and nothing moved until `unread_timeout` (60 s) reset one request after another. 32 uploads of up to 31 KB over one connection stood still without a dispatcher, and with one that has fewer handlers than the client has uploads. The window has every octet back when it arrives now; a stream's window still follows the reader. **Memory:** one connection can make the server hold `Limits.max_concurrent_streams` × 65 535 octets of bodies that streaming handlers have not read (6.5 MB at the default of 100), 65 535 before; README, "What one HTTP/2 connection can make the server hold". Affected: all tags with streamed request bodies over HTTP/2.
- **2026-12-25** — **ADDED (server, HTTP/2):** `h2_server.Limits.max_unread` (`Server.Options.h2_limits`), default null: a bound for the unread octets of all streamed bodies of one connection. **BEHAVIOURAL:** `Limits.unread_timeout` acts only with it, since without it the window is never shut.
- **2026-12-25** — **BREAKING for a protocol module over `mux.Mux` only, not for users of the server:** its session needs no `tunnelClosed`, and `mux.Job.lent` is gone. A WebSocket brings no window of its own any more; it needs none.
- **2026-12-25** — **Fix (server, WebSocket over HTTP/2, and over HTTP/3 in `http3`):** `Request.reader()` of an extended CONNECT is empty, as over HTTP/1.1, and what the client sends is read from `ResponseWriter.upgrade` only. A handler that read the body of such a request, one for ordinary requests on another path say, got the tunnel's octets without a limit of size or time, and its client could hold it for ever. New since the last release.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE** (client, HTTP/2): why a stream failed is kept in an atomic; one task that reads a tunnel and one that writes it could store it at once.
- **2026-12-25** — **Fix (server, HTTP/2 with an `h2_dispatcher`):** the connection's task stopped reading when more than 64 KiB waited for a sender, counting what handlers had staged too, so with a few large responses under way a client that writes before it reads stood still until `write_timeout_ms`. It counts its own frames now, as documented. New since the last release.
- **2026-12-25** — **Fix (`ProxyHandler`, WebSocket to an `.h2c`/`.h2` backend):** what the backend says after the client ended its side in order still arrives; the stream was reset at once. The backend has `Config.h2_tunnel_grace_ms` (new, 5 s) to end its own side. ADDED for it: `h2_upstream.Pool.setDeadline`. New since the last release.
- **2026-12-25** — **Fix (server, HTTP/2 with `Options.tls` and an `h2_dispatcher`):** after a TLS flush that found no memory an alert or a KeyUpdate answer of the reading task was queued and not sent. New since the last release.
- **2026-12-25** — **BUG FIX (data loss, `ProxyHandler`): the body of a request streamed over HTTP/2 without a `content-length` reaches the backend**, since release 2026-08-14 (over HTTP/3 since there is one). Behind `h2_stream_request` the proxy took such a request, legal there and usual for gRPC and streamed uploads, for one without a body: the backend had an empty POST, the client a 200. It goes on chunked, or as DATA. A GET, HEAD, OPTIONS, TRACE or DELETE that leaves open whether a body follows is forwarded once that is known.
- **2026-12-25** — **ADDED: `h1.RequestHead.bodyLength()`** (`.none`, `.known`, `.unknown`) and the field behind it, `undeclared_body`: what a request says of its body, over every version. `chunked or content_length` cannot tell a body of unknown length from none over HTTP/2 and HTTP/3.
- **2026-12-25** — **Fix (server, HTTP/2 with an `h2_dispatcher`):** credit or a reset that a handler staged while the connection's own task sent its last batch went out only when the peer said something again; a peer that waited for that credit stood still. New since the last release.
- **2026-12-25** — **ADDED: `h1.isWebSocketKey`**, the one check of a `Sec-WebSocket-Key` (`websocket` uses it). `ProxyHandler` in front of an `.h2c`/`.h2` backend had one of its own that decoded a key of 24 characters without `==` past its buffer, so any client could stop the process; that path is new since the last release.
- **2026-12-25** — **ADDED (`h2_client.Session`):** `setDeadline(sid, at)`: `awaitHead`, `readBody` and a `sendData` that waits for the window end at a time of the stream's own (RST_STREAM CANCEL, `error.Timeout`), the other streams carry on; and `poll()`, one turn of reading for a task that reads the connection for all calls, so that a PING, a GOAWAY and the connection's end are seen while no request waits. Both for a shared session (`Session.Sync`). Without them nothing changes.
- **2026-12-25** — **ADDED: priorities of HTTP/2 responses (RFC 9218), `Server.Options.h2_priorities` / `h2_server.Options.priorities`, off by default.** The most urgent request starts first and, with a dispatcher, its DATA goes out first; equal incremental responses take turns. New: `http.priority` (`Priority`, `Rank`, `parse`, `format`), `h2.encodePriorityUpdate`, `h2.Connection.Options.priority_updates`, `h2.Connection.takePriority`, `h2.Settings.no_rfc7540_priorities`. BREAKING for an exhaustive `switch`: `h2.Frame`, `h2.Event` and `h2.FrameType` have `priority_update`, `h2.Settings.Id` has `no_rfc7540_priorities`.
- **2026-12-25** — **BEHAVIOURAL (HTTP/2):** a PRIORITY_UPDATE frame sent to a client, and a SETTINGS_NO_RFC7540_PRIORITIES of more than 1, end the connection with PROTOCOL_ERROR (RFC 9218 §7.1, §2.1); both were ignored.
- **2026-12-25** — **ADDED: `ProxyHandler` relays what it left out.** The interim responses of a backend (103 Early Hints, 102; not a 100) go to the client, up to `ResponseWriter.max_interim`. `OPTIONS *`, and `OPTIONS http://host`, reach an HTTP/1.1 backend as `*` (the first was a 502, the second went on as `/`). A WebSocket, asked for over any version, goes to an `.h2c`/`.h2` backend as an extended CONNECT (RFC 8441): before, an `Upgrade: websocket` went there as a plain GET and one over HTTP/2 or HTTP/3 was not accepted. A backend that does not offer it is a 502, an HTTP/1.1 client without a valid `Sec-WebSocket-Key` a 400 (`error.BadWebSocketKey` in the proxy's error set).
- **2026-12-25** — **ADDED (client):** `Client.RequestOptions.interim` (`Client.Interim`: told of every interim response), `.whole_server` (`OPTIONS *`), `RoundTripRequest.interim`; `h2_client.StreamOptions.interim` / `RequestOptions.interim`, `Session.nextInterim`, `h2_client.max_interim_heads`; `h2_upstream.RequestParts.protocol` / `.interim`, `Pool.nextInterim`, `Pool.freeInterim`, `Pool.cancelTunnel`, `error.ConnectNotOffered` (in the pool's error set: BREAKING for an exhaustive `switch` over it).
- **2026-12-25** — **BEHAVIOURAL (HTTP/2 client): more than 8 interim responses to one request, or one with a malformed field, are `error.MalformedResponse`.** They were read past without an end; over HTTP/1.1 the limit was there.
- **2026-12-25** — **BEHAVIOURAL (fix, HTTP/2, server and client; the server side of HTTP/3 too): what arrived is delivered before the loss is told.** The octets of a body or a tunnel (WebSocket, extended CONNECT) received before a RST_STREAM or before the end of the connection were dropped when the reader had not taken them yet; now it gets them, and then the failure it got before (`error.ReadFailed`, `error.StreamReset`, ...), as over HTTP/1.1 and in Go. A cut body still never ends as a whole one. `h2_client.Session.awaitHead` returns the head of a response that was reset or cut behind it. A body whose end arrived together with the end of the connection is whole; a handler on a dispatcher could get `error.ReadFailed` for it. After `Server.Upgraded.shutdown` the reads end at once, as before.
- **2026-12-25** — **Performance (HTTP/2):** unread octets of a body move with `@memmove`; they moved one by one.
- **2026-12-25** — **BUG FIX (server, HTTP/2 with an `h2_dispatcher`, with and without `Options.tls`): a write that waits for the client no longer stops the reading.** The connection's lock was held during the write, so a client that writes before it reads (one blocking thread, its receive window larger than the socket buffers) and the server waited for each other until `write_timeout_ms` dropped the connection, and for ever with that at 0. Frames, and TLS records, are now made under the lock and sent outside it, in the same order. A response of several DATA frames goes out in fewer, larger writes. Over TLS a connection with a dispatcher takes up to about 80 KiB more, once a flush was that long; without a dispatcher nothing changed. Left (SPEC, Backlog): a tunnel over HTTP/1.1 and TLS that is read by one thread and written by another.
- **2026-12-25** — **BUG FIX (security): HTTP/2 server with `Options.tls` together with an `h2_dispatcher` that runs handlers on other threads**, since release 2026-11-25. The connection's task, reading, and a handler, writing, used the TLS connection at once, with no lock. Shown: a client that sends DATA while it is answered ended the process of a build with safety checks (integer overflow), or its connection broke off in the middle of the transfer (test `h2 over TLS: the client's DATA comes in while handlers on other threads write…`). By reading, not shown: an answer to a client's KeyUpdate and a handler's record could be sealed under one sequence number. The listener now holds a lock while it seals and opens. Not affected: HTTP/1.1, HTTP/2 without a dispatcher, cleartext. **Keep `write_timeout_ms` on there** (README): while a write waits for the client, nothing is read from it.
- **2026-12-25** — **Fix (client):** a flush of `Client.Upgraded.writer` itself reaches the socket over `https` too, as `Upgraded.flush` always did; it left the records in the socket's buffer, so whoever knew the writer only (`websocket.conn.Conn`) waited for ever.
- **2026-12-25** — **ADDED (`http.proxy`):** a WebSocket opened over HTTP/2 or HTTP/3 (the front server's `h2_websocket` / `websocket`) reaches an HTTP/1.1 backend as an `Upgrade`: `ProxyHandler` makes the `Sec-WebSocket-Key` such a request does not carry and checks the answer to it. `Server.Upgraded` has a field `sink` (default null) and its `shutdown` ends the reads of a stream too; `ResponseWriter.FieldSink.cut`. To an `.h2c`/`.h2` backend it is 501 (SPEC, Backlog).
- **2026-12-25** — **ADDED: WebSocket over HTTP/2 (RFC 8441), server and client, and what HTTP/3 needs of it.** Server: `Server.Options.h2_websocket` (`h2_server.Options.websocket`, with a dispatcher; off by default) announces `SETTINGS_ENABLE_CONNECT_PROTOCOL` and hands an extended CONNECT to the handler as the GET it is over HTTP/1.1, with `Request.connect_protocol` set; `ResponseWriter.upgrade` and `Request.upgraded` accept it with the same two calls. While one is open a read timeout is answered by a PING first. Client: `RequestOptions.upgrade` (`Client.Upgrade`) asks for a protocol over an HTTP/2 connection that offers it, else over HTTP/1.1; `Client.Upgraded` works over both and gained `finish` and `setReadTimeout`; `SyntheticOptions.tunnel` and `RoundTripRequest.upgrade` let a round tripper carry one. `h2_client.Session.offersConnect`, `Session.ping`, `StreamOptions.protocol`, `h2.Settings.enable_connect_protocol`. **BREAKING for a protocol module over `mux.Mux` only:** its session needs `tunnelOpened(id)` and `tunnelClosed(lent)`.
- **2026-12-25** — **BEHAVIOURAL (HTTP/2, both sides):** a peer's `SETTINGS_ENABLE_CONNECT_PROTOCOL` that is not 0 or 1, or is 0 after a 1, ends the connection with PROTOCOL_ERROR (RFC 8441 §3); the setting was ignored as unknown.
- **2026-12-25** — **ADDED (client):** `RoundTripRequest.redirect_filter` and `RoundTripRequest.body_read_timeout_ms`, filled on every hop: a round tripper that connects by itself can ask the caller's filter about an address of its own and keep the caller's limit on body reads.
- **2026-12-25** — **BUG FIX (security, client with `Options.round_tripper`):** a redirect to another origin takes `Authorization`, `Cookie`, `Proxy-Authorization` and a custom `Host` off before the next call of the round tripper, as the exchange over the network always did; they were handed on unchanged. `Options.cookie_jar` is asked and told on every hop over a round tripper; it was ignored there. **Exposed were only callers whose round tripper sends the request to a network**: it gave the credentials of one host to another one that a redirect named. A client without `round_tripper` (the default), and one whose round tripper answers by itself (tests, `file://`), leaked nothing. Affected: all tags since 2026-11-25, the first with the option (2026-11-21).
- **2026-12-25** — **BUG FIX (security, client):** `requestStreaming`, `requestStreamingPlain`, `putFile` and `putFilePlain` ask `RequestOptions.redirect_filter` before they connect, and return `error.RedirectRefused` when it says no. They connected without asking, although the filter is documented as consulted before every dial: a caller who used it to keep user-supplied URLs away from internal hosts (SSRF) had no gate on these four calls.
- **2026-12-25** — **BUG FIX (HTTP/2, server and client):** a DATA frame past its stream's window resets the stream as before, and its octets are now given back to the connection's window (RFC 9113 §6.9). The peer had taken them off its own count, so a peer that breaks a stream's window lost that much of the connection for good. Affected: all tags with HTTP/2.
- **2026-12-25** — **ADDED (client):** `RequestOptions.body_stream` (`RequestBody{ reader, length }`), a request body read from a `std.Io.Reader` while it is sent, for `request` and `requestPlain` over HTTP/1.1, HTTP/2 and a round tripper (`RoundTripRequest.stream`, `RequestBody.streamTo`). It is sent once: a redirect that keeps the body is returned instead of followed, and nothing is retried after the first read. `SyntheticOptions.proto` sets what `Response.proto` says; `SyntheticBody.failure` lets a streamed response body fail with `error.Canceled` or any other cause instead of `error.ReadFailed`. **BREAKING (source)** for a `switch` over all members: `Client.Proto` has `http3`, `Client.Error` has `RequestBodyFailed` (the caller's reader failed or ended early, never the network).
- **2026-12-25** — **BEHAVIOURAL (client):** `putFile` and `putFilePlain` go to `Options.round_tripper` when one is set, as `request` does; they went to the network past it. `requestStreaming*` still do, and their documentation says so.
- **2026-12-25** — **BREAKING (source):** `Method` has a member `query` (RFC 10008: safe and idempotent as GET, with a body), so a `switch` over all methods needs a branch for it, and a server hands a `QUERY` request over as `.query` instead of `.other` with a token. `redirectMethodFor` keeps it on 301 and 302. On the client `.other` with `method_token = "QUERY"` works as before.
- **2026-12-25** — **BUG FIX (client, HTTP/2): a body read with `readBody` by somebody slower than the server no longer stays in memory as a whole.** What was read was forgotten only when nothing unread was left, which never happens as long as the server keeps the window full, so a long download grew to its own size (`h2_client.Session.readBody`, `Client` over HTTP/2, `ProxyHandler`). The buffer is now at most about twice the stream's window. `awaitResponse` after a partial `readBody` returns what is left, as documented; it returned the octets already read as well. Affected: all tags since 2026-08-14.
- **2026-12-25** — **BEHAVIOURAL (fix, client and proxy, HTTP/2): a response nobody reads no longer holds up the others on its connection.** The connection's receive window was no larger than one stream's (65 535 octets), so a client of `ProxyHandler` that stopped reading stopped every answer over the same backend connection. It is 1 GiB now, announced behind SETTINGS in the first write; **ADDED:** `h2_client.Options.connection_window` sets it, and `65_535` gives the old behaviour. What a session holds unread was at most 65 535 octets in all and is now at most 65 535 for each open request (`Options.settings.initial_window_size`).
- **2026-12-25** — **BEHAVIOURAL (fix, client, HTTP/2):** a response whose trailer section has a pseudo-header or an invalid name or value, or does not end the stream, is malformed (RFC 9113 §8.1.1): `error.MalformedResponse` from `h2_client` when it is collected or read, a failed body read from `Client`, and the stream is reset with PROTOCOL_ERROR. The section was dropped and the body handed over as complete.
- **2026-12-25** — **ADDED (server):** `ResponseWriter.sendInterim(status, headers)` sends an interim response ahead of the final one, over HTTP/1.1, HTTP/2 and HTTP/3: `103 Early Hints` with `Link` fields, or a `100 Continue` of the handler's own. An HTTP/1.0 client gets none; at most `ResponseWriter.max_interim` (4) per response. A `ResponseWriter.FieldSink` may take them (`interim`, optional). **BREAKING for a protocol module over `mux.Mux` only, not for users of the server:** its session needs `sendInterim(id, fields)`.
- **2026-12-25** — **BEHAVIOURAL (fix, server, HTTP/2 and `mux`):** a streamed request body longer or shorter than its declared `content-length` resets the stream with PROTOCOL_ERROR (RFC 9113 §8.1.1), as a collected one does and as HTTP/3 did already. It was a failed read and a 500, and nothing at all when the handler did not read. A `content-length` on a CONNECT is ignored. **BREAKING for a protocol module over `mux.Mux` only, not for users of the server:** `Mux(Session).takeBody` returns false for octets past the declared length, and `takeEnd` ends a request in place of `Job.complete`.
- **2026-12-25** — **BUG FIX (server, HTTP/2): uploads could stand still behind a handler that does not read its body.** Up to 32 KiB of the connection's window that other requests had given back were held until they were worth a WINDOW_UPDATE, and nobody looked again when unread octets used up the rest of the window. Affected: tags since 2026-11-18.
- **2026-12-25** — **BEHAVIOURAL (server, HTTP/2):** two limits, both 60 s and `0` for none, in nanoseconds as in `http3`: `h2_server.Limits.body_timeout` (`Server.Options.h2_limits`) resets a request whose body the server collects and that brings nothing for that long; `Limits.unread_timeout` resets one whose octets nobody takes while they keep the connection's receive window shut, or refuses it if it still waits for a handler, and gives the window back. One stalled upload held its stream, and one handler that never read stopped every upload of the connection, for as long as other traffic went on. **A slow but legal upload that ran before may now be reset:** the first limit counts from the last DATA frame with at least one octet (one octet is enough, there is no minimum rate), so only a pause of 60 s ends an upload; the second runs while the connection's window is shut and starts anew when the server gives window back or the handler starts, so it hits a handler that takes longer than 60 s between reads of a body larger than the window.
- **2026-12-25** — **BEHAVIOURAL (fix, server, HTTP/2):** a request whose trailer section has a pseudo-header, an invalid name or value, a connection-specific field or `te` is malformed: its stream is reset with PROTOCOL_ERROR and a handler at the body gets `error.ReadFailed` (RFC 9113 §8.1.1). The section was dropped and the request served. **BREAKING for a protocol module over `mux.Mux` only, not for users of the server:** `Mux(Session).takeTrailers` returns whether the section was valid.
- **2026-12-25** — **BUG FIX (proxy, HTTP/2):** an absolute-form target (`GET http://host/x`) goes on to an h2 backend as `:path: /x`, as over HTTP/1.1; the whole URI was sent (RFC 9113 §8.3.1). `OPTIONS http://host` goes on as `*`, and `OPTIONS *` passes a `rewrite` hook that leaves the path alone (it was a 502).
- **2026-12-25** — **SECURITY (server, request smuggling):** a CONNECT that the handler does not take over with `tunnel` or `upgrade` now closes the connection, a refused one included; what followed it was read as further requests. A 2xx to CONNECT carries no `Content-Length` or `Transfer-Encoding` on HTTP/1.1, HTTP/2 and `mux`; a body written over h1 follows the head as it is.
- **2026-12-25** — **SECURITY (proxy):** `ProxyHandler` no longer relays the `Content-Length` of a chunked backend response, which framed a different body than the one sent. Identical repeated `Content-Length` lines are relayed as one instead of a 502.
- **2026-12-25** — **SECURITY (client):** `requestStreaming` with a `content_length` counts the body. Short of it, `Upload.finish` fails; past it, the writer does (at the latest on flush); both `error.WriteFailed`, and the connection (h1) or stream (h2) is not used again. Before, a short body could leave a desynchronised connection in the pool.
- **2026-12-25** — **SECURITY (h2 client):** a response with differing or unparsable `content-length` lines is malformed (stream `PROTOCOL_ERROR`, `error.MalformedResponse`), as for requests on the server.
- **2026-12-25** — **BEHAVIOURAL, SECURITY (proxy):** a request target with a `.` or `..` path segment written with `%2e` is answered 400 (`ForwardError.EncodedDotSegment`). Over h2 upstreams a target with plain dot segments now goes on resolved, as over h1.
- **2026-12-25** — **BEHAVIOURAL (multipart):** a part with a second `Content-Disposition` line is `error.MalformedBody`; the first one used to win.
- **2026-12-25** — **BEHAVIOURAL (client):** a 301 or 302 keeps the method and body of `QUERY` (RFC 10008 §2.5); 303 still turns into GET. A redirect that turns an extension method into GET no longer hands its token to `round_tripper`, which refused it.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** more tests: the window and the `content-length` of a request behind an HTTP/2 response left open, padding at the end of a stream and behind it, blanks on one side of a header value.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** `ResponseWriter.setHeader` is an inline wrapper that looks for SP and HTAB at the two ends of the value; what it takes, refuses and sets is as before.
- **2026-12-23** — **BUG FIX (HTTP/2, server and client): the padding of DATA frames is given back to the flow-control windows** (RFC 9113 section 6.9.1). It was charged and never returned, so a peer that pads its DATA had no window left after 64 KiB of padding on a connection or a stream, and an upload or a download stood still. The connection layer returns it itself (`h2.Connection.recv`); a caller of that layer goes on returning only the octets it sees. **ADDED:** `h2.shouldSendCredit`, when a WINDOW_UPDATE is worth its octets.
  Affected: tags 2026-08-14 to 2026-12-19.
- **2026-12-23** — **BUG FIX (server, HTTP/2): a stream error on a response left open is reported.** The server reset the stream and kept it among those that are open: `takeClosed` did not give its id, `push` went on taking octets, and WINDOW_UPDATEs for nobody could follow.
  Affected: tags 2026-09-02 to 2026-12-19.
- **2026-12-23** — **BEHAVIOURAL (server, HTTP/2): without `Options.on_detached_idle` a response cannot be left open**; it ends when its handler returns. Nobody could push to it, so it stayed open for as long as the connection.
- **2026-12-23** — **BEHAVIOURAL (server, HTTP/2): `server_name` and `alt_svc` lose SP and HTAB around them**, and an empty `server_name` sends no `server` field, as an empty `alt_svc` did already.
- **2026-12-23** — **BEHAVIOURAL (server, HTTP/2 and `mux`): `ResponseWriter.detach` works while the request is still arriving.** The response was ended instead, so whether a handler's stream stayed open depended on END_STREAM having come. What is left of the body is dropped and its window given back, the stream's up to `max_body_bytes`; if the response ends first, RST_STREAM(NO_ERROR) follows. A body that does not keep to its `content-length` ends the stream (PROTOCOL_ERROR). `mux.Mux` hands `Session.detach` a third argument, `mux.Rest`.
- **2026-12-23** — **BEHAVIOURAL (fix, server): SP and HTAB around a header or trailer value are taken off when it is set** (RFC 9110 section 5.5: they are not part of the value). It holds for `setHeader`, `addHeader`, `addSetCookie`, `setHeaderStatic`, `setHeaderBorrowed`, `setTrailer` and `error_headers`. Over HTTP/1.1 they went out for the peer to drop; over HTTP/2 the field was malformed (RFC 9113 section 8.2.1), and a strict client reset the whole response. `getHeader` gives the value without them. `setHeader("Content-Length", " 5")` works now; it was `InvalidHeader`.
- **2026-12-23** — **ADDED:** `mux.Mux(Session).answer`: a protocol's session sends one of the server's own answers (status, `date`, `server`, `alt-svc`, `error_headers`, text) to a request that never became one, for example 431 for a head it could not read.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the requests that HTTP/2 and the model protocol of the tests have to answer alike are shared with protocol modules (`mux_scenarios`, in test builds only).
- **2026-12-23** — **SECURITY (denial of service):** one header field with an empty name and an empty value, sent as "literal with incremental indexing" (`40 00 00`), ended the whole process in a build with safety checks (Debug, ReleaseSafe): its HPACK entry owns a block of no octets, and the wipe before the free (`zeroize`) rounded that block's address up past the end of the address space. Reachable by any peer without a login: a client against the HTTP/2 server, a server against the HTTP/2 client and the upstream proxy; the panic came when the entry was evicted or the connection ended. Such a request now gets its `PROTOCOL_ERROR` on its own stream. ReleaseFast and ReleaseSmall were not affected (the sum wraps and no octet is written). In every release since the wipe was added (2026-10-07).
- **2026-12-23** — **BUG FIX (server, HTTP/2): a streamed request body there is no memory for no longer leaves a response without an end** (RFC 9113 section 8.1). A handler that ignored the failed read got its HEADERS sent and nothing after them; the stream is now reset with INTERNAL_ERROR, or with NO_ERROR where the response was complete.
- **2026-12-23** — **BUG FIX (server, HTTP/2): a stream that is closed gets no RST_STREAM** (RFC 9113 sections 5.1 and 6.4). A response that failed after its head, while the request was still arriving, was reset twice (INTERNAL_ERROR, then NO_ERROR), and a failure after the peer's own RST_STREAM answered it with one. Where the response is complete and only the request still arrives, the code is NO_ERROR.
- **2026-12-23** — **BEHAVIOURAL (server): a 1xx status a handler sets is no longer sent as the response** (RFC 9110 section 15.2; RFC 9113 section 8.1). Over HTTP/1.1 it left a kept connection waiting for a final response that never came. Now the write, `commitHead` or `end` that would put it on the wire fails with `error.WriteFailed`, `on_error` hears it and the peer gets 500, also when the handler swallows the error or calls `detach`. `ResponseWriter.upgrade` sends 101 as before. A handler that used `setStatus(101)` calls `upgrade` instead.
- **2026-12-23** — **BEHAVIOURAL (server, HTTP/1.1 and HTTP/2): an error the server answers by itself to a HEAD request has no content** (RFC 9110 section 9.3.2). Status and fields, `content-length` included, are those of the answer to GET; the text is not sent, and over HTTP/2 the HEADERS frame carries END_STREAM. A request whose request line could not be read (HTTP/1.1) is answered with the text, as before. `mux.Mux`: `sendAnswer` may get an empty text, and then the head carries the end.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** A test pins that HTTP/2 sends nothing when there is no memory for a streamed body: the handler's failed read is the only sign.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** The contract at `mux.Mux` says more: what runs without the gate, the three hooks that run with it, who wakes the owner, the bound on open requests, `Detached` beside handlers on other tasks.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** A streamed request body there is no memory for: over a session other than HTTP/2 the peer is told to stop, and a response left without an end is reset.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** When a response ends the connection, the multiplexing core refuses the requests that have no handler yet, so that the peer can repeat them. HTTP/2 does as before: its owner drops the connection.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** The check that drops a `server_name` or `alt_svc` with CR, LF or NUL moved from `h2_server` into the multiplexing core, where the first request of any session passes it.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** A handler that waits for room to send ends as soon as its job is given up: the multiplexing core asks before it offers octets, where only the HTTP/2 session did. HTTP/2 sends the same octets.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** New tests of the multiplexing core: a connection lost or a stream reset at each point of a response, a stream that cannot stay open, a request that no longer takes octets, and running out of memory; the HTTP/2 side of the seam directly.
- **2026-12-23** — **ADDITIVE:** `http.mux`, the seam a protocol module serves requests through: `Mux(Session)` with a written contract that is checked when it is compiled. Not for applications. Its tests run one list of requests over HTTP/2 and over a second connection with the stream semantics of HTTP/3.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** serving a request (dispatch, head, body, handler, response framer) moved from `h2_server` to `src/mux.zig`, generic over the session of a protocol; HTTP/2 framing stayed.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the types of `h2_server` that are not about HTTP/2 (`Dispatcher`, `Task`, `Detached`, `IdleVerdict`, `StreamRequestFn`, `RequestPreview` and private ones) moved to `src/mux.zig`; `h2_server` keeps every public name as an alias of the same type.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** inside `h2_server`, functions that are not about HTTP/2 are called as such, ahead of their move to a file of their own; an unused constant is gone.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** `h2_server.Detached` reaches the connection through a function table (its fields were and are not for callers). Its methods, their errors and the octets they send did not change.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** inside `h2_server`, the rules a decoded request head is held to are one function (`checkHead`), apart from serving the request. The same heads are refused, in the same way.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** inside `h2_server`, the lock of a connection, the wait of a handler for its peer and the count of running handlers are one type (`Gate`). When they lock, wait and wake did not change.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** inside `h2_server`, serving a request asks the framing for what it needs through a small set of functions (`Session.sendFields`, `sendData`, `abort`, …) instead of writing frames itself. The octets on the wire did not change (`src/h2_corpus_test.zig`).
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the octets of the HTTP/2 server are pinned by a corpus of 20 389 generated sessions (`src/h2_corpus_test.zig`): what goes out, when it is flushed, what handler and hooks see. An ordinary test run takes every seventh, `HTTP_H2_CORPUS=<dir>` all of them.
- **2026-12-23** — **SECURITY, BEHAVIOURAL (server, TLS listener): a replayed request could reach a handler as an ordinary one.** `Server.Options.tls` with a `tlsserver` config that had `early_data` set served 0-RTT requests with nothing marking them, so a recorded ClientHello sent again ran the same request again. `bind` now refuses such a config with `error.InvalidOptions` (RFC 8470 sections 3 and 5: a server that cannot tell them apart must not take them). A caller that needs no 0-RTT leaves `early_data` null. A caller serving over its own TLS stream keeps 0-RTT off or, on HTTP/1.1, sets `StreamOptions.early_data`. A config that gains `early_data` after `bind` takes none either: the listener clears it on each connection's copy. Affected: tags 2026-11-25 to 2026-12-19.
- **2026-12-23** — **BEHAVIOURAL (proxy): early data is forwarded as early data.** `ProxyHandler` adds `Early-Data: 1` to a request with `Request.early_data` that has no such field, over HTTP/1.1 and HTTP/2, after the `rewrite` hook (RFC 8470 section 5.1), and `Connection: early-data` no longer strips a client's own field.
- **2026-12-23** — **BEHAVIOURAL (proxy): a backend's `Alt-Svc` is not relayed.** It named the backend's own ports, and it kept `Options.alt_svc` off the response. A handler leaves `Options.alt_svc` off one response with `rw.alt_svc = null`.
- **2026-12-23** — **BEHAVIOURAL (client): a synthetic `101` hands no connection over.** `Response.upgraded()` on a `101` built by `Client.synthetic` returned an `Upgraded` whose reader, writer and `shutdown` used a socket that was never set; it is null now. `Response.readFailure` of a synthetic response no longer depends on that unset state either.
  Affected: tags 2026-11-30 to 2026-12-19.
- **2026-12-23** — **BREAKING:** `Server.Request.stream_id` is `?u64` (was `?u32`), room for an HTTP/3 stream id: a caller that stores it in a `u32` widens its variable or `@intCast`s.
- **2026-12-23** — **BREAKING:** `held.StreamLiveness.id` and the `id` parameter of its `attachFn` / `detachFn` are `u62` (was `u31`): a caller that builds a `StreamLiveness` declares both callbacks with `id: u62`.
- **2026-12-23** — **BREAKING:** `h2_server.Detached.takeClosed` returns `?u62` and `writable` / `push` / `close` take `u62` (were `u31`): a caller keeps ids in a `u62` and passes `@intCast(req.stream_id.?)`. An id no HTTP/2 stream can have answers 0, `error.StreamGone` and nothing.
- **2026-12-23** — **ADDITIVE:** `Server.Request.protocol` (`Request.Protocol`: `.h1`, `.h2`, `.h3`), `alpn_h3 = "h3"` (not offered by `alpn_offer`), `Request.early_data` with `StreamOptions.early_data`, and `Request.requireNoEarlyData`, which answers 425 Too Early to early data and to a request with an `Early-Data` header (RFC 8470).
- **2026-12-23** — **ADDITIVE:** `alt_svc` on `Server.Options`, `Server.StreamOptions`, `h2_server.Options` and `ResponseWriter.InitOptions`: `Alt-Svc` on final responses over HTTP/1.1 and HTTP/2 (not on 421). Null by default; nothing on the wire changes then.
- **2026-12-23** — **ADDITIVE (client):** `Client.synthetic` takes a streamed body (`SyntheticOptions.stream`, `Client.SyntheticBody`) with trailers and a `close` that runs exactly once, and decodes gzip as for a real response when `SyntheticOptions.decompress` is set, so a `RoundTripper` need not hold a download in memory. A stream is framed by `length` or by a `Content-Length` in `headers` (the two disagreeing is `error.InvalidHeader`), a failed read stays failed, and the answer to a HEAD has no body.
- **2026-12-21** — **NO CONSUMER-VISIBLE CHANGE:** the SSE oracle vectors (`src/sse_oracle_vectors.zig`) were re-taken with events without data (`.data = null`: a bare retry, id, event type, and all three). sseclient-py 1.9.0 and httpx-sse 0.4.3 dispatch none of them as the WHATWG rules make them, with two listed departures of their own (httpx-sse dispatches an empty message for each, sseclient-py loses a bare id); the writer's bytes did not change. Test: "sse oracle: the vectors hold events without data".
- **2026-12-18** — **FEATURE (server, additive):** graceful stop of a connection served over the caller's own transport. `StreamOptions.draining` (h1) and `h2_server.Options.draining` (`?*const std.atomic.Value(bool)`, default null) do for `serveStream`/`serveStep` what `shutdownGraceful` does for the socket server: h1 puts `Connection: close` on the next head to go out and ends after it; h2 says GOAWAY (NO_ERROR), refuses newer streams, finishes the open ones and returns. `h2_server.Options.idle` (`?*std.atomic.Value(bool)`) is published by the connection: true while no stream is open, which is when the caller may shut the receive side of its transport down to end the wait for a silent peer. A request only partly received when the read side ends is reset with REFUSED_STREAM (safe to repeat). `shutdownGraceful` gains two things from the same code: an h1 head the handler streams out after the stop began says `Connection: close` too (before, only a buffered one did), and an h2 request cut short is refused the same way. Nothing else changes with the fields left null. Tests: `draining: ...` in `Server.zig` and `h2_server.zig`.
- **2026-12-16** — **NO CONSUMER-VISIBLE CHANGE:** `subtagCount` (Accept-Language range weighting) types its dash count `usize` (it was a `u15` filled to exactly `maxInt(i16) - 1`, so `1 + dashes` fit by one). One-time `@min`/`@max` narrowing audit; no input overflowed.
- **2026-12-14** — **SECURITY (client, h1): a response that arrives while a pooled connection is idle is not handed to the next request.** The fix below covered only bytes that came together with the answer; a server (or whoever desynchronised it) could still send a response later, and the next request on that connection, possibly another user's, read it as its own. The connection is now looked at when it leaves the pool (one read that does not wait) and closed if anything but a TLS session ticket or a KeyUpdate is there. **Behaviour change that comes with it:** a connection the server closed while it was idle is noticed before the request is sent, so `requestStreaming`, whose body cannot be replayed, no longer fails on it. `dialCount` is unchanged; the stale-connection retry stays for a close that comes later.
  Affected: tags 2026-08-15 to 2026-12-11.
- **2026-12-14** — **Behaviour change (server): `shutdownGraceful` no longer drops the first request of a new connection.** An HTTP/1.1 connection that has not sent its first request yet counted as idle and was closed at once, so a client that connected just before a drain lost its request without an answer. As Go's `Server.Shutdown`, such a connection is now left alone until it is 5 s old: its request is served (`Connection: close`). A silent new connection can therefore hold `shutdownGraceful` for up to 5 s (or until `timeout_ms`); `close` still ends everything at once. The same rule now covers the time before the request loop (a PROXY header, a TLS handshake, the h2c preface): a connection silent there was not closed at all and held the drain until its own timeout. HTTP/2 is unchanged (GOAWAY tells the client to retry). Found by running the suite on a coroutine `Io` (`scripts/io-lane`).
- **2026-12-14** — **SECURITY (client, h1): a response nobody asked for is no longer handed to the next request.** When a server sent a second response in the same write as the first, its bytes stayed in the pooled connection's buffer and were read as the answer to the next request on that connection, possibly another user's. Such a connection is closed now, plain and over TLS, as Go and hyper do.
  Affected: tags 2026-08-15 to 2026-12-11.
- **2026-12-14** — **FEATURE (client, additive):** `Options.wipe_buffers` (default off): every block the client frees is zeroed first (connection buffers, TLS keys, redirect URLs, the gzip decoder, h2 bodies and header blocks), and a connection that goes back to the pool keeps nothing of the finished exchange. `h2_client.Session.wipeUsed` and `h2.Connection.wipeUsed` do the same for a session you drive yourself.
- **2026-12-13** — Delta mutation of the body stall limit (66 mutants, 0 open) and its tests: `requestPlain`, `requestStreaming`, `requestStreamingPlain` with the client's and the request's limit, a body read through `stream` into a large writer, an until-close body ending with the close, an `Io` without poll-based batch. No code change.
- **2026-12-13** — **Fix (client, new in this release):** the timed body read (`body_read_timeout_ms`) no longer drops a read that completed while the batch wait reported a timeout or a cancelation (`std.Io.Batch` documents that race): the completed read is returned, a cancelation re-armed (`recancel`). With `Io.Threaded` it cannot happen; with another `Io` the lost bytes would have broken a shared h2 connection. Test: "timedReadVec: a read that completed while the wait reported Timeout is not lost" (an `Io` with a faked wait).
- **2026-12-13** — **FEATURE (client h2) + API change (additive, one exhaustive-switch break):** `body_read_timeout_ms` over h2 is per stream: `h2_client.Session.setStallLimit(sid, ms)` (shared sessions), `h2_client.Error.Timeout` (a stream's own stall limit ran out; the stream is canceled with RST_STREAM CANCEL and the session lives on) — an exhaustive `switch` over `h2_client.Error` (or `h2_upstream.Error`) must handle it; `Session.Sync` gained `read_deadline`, `read_timed_out` and `read_arm` (the transport hook; nothing to set unless you write your own transport). The clock is the stream's own (any frame on it restarts it), a leader reads with the time that remains, a follower waits with its own deadline. Tests: `h2_client.zig` "stall limit: ..." (leader and follower variants, other streams' traffic, trickle, empty DATA frames, cancelation) and `body_timeout_test.zig` over TLS h2.
- **2026-12-13** — **FEATURE (client, additive):** `Options.body_read_timeout_ms` and `RequestOptions.body_read_timeout_ms` (`?u32`, null = the client's): a stall limit on every socket read of a streamed response body, restarted by each read that returns (reqwest `read_timeout`). A stalled read ends in `error.ReadFailed` from `Response.reader()`, `Response.readFailure()` names `error.Timeout`, the connection is closed, never pooled; a cancelation stays `Canceled`. Content-Length, chunked (trailers too), until-close and gzip bodies, plain and TLS; not the head, not a 101. No task: an `std.Io.Batch` read with a timeout. Off (0, the default) changes nothing. Tests: `src/body_timeout_test.zig`. Closes the SPEC backlog item (the `matrix-client` media download can use it).
- **2026-12-12** — **Fix (multi-listener server, Linux):** accept threads are pinned to CPUs the process may run on. The index was used as an absolute CPU number, so under a cpuset without CPU 0 (a container, a systemd `AllowedCPUs=`) the pin failed and the thread ran unpinned (Debug builds printed `unexpected errno: 22`). Test: "nthAllowedCpu counts only the allowed CPUs, wraps, and refuses an empty set".
- **2026-12-12** — **API change (SSE):** `sse.Event.data` is `?[]const u8` (was `[]const u8`, default still `""`). `null` writes no `data:` line, so `send(.{ .retry = ms, .data = null })` sets the client's reconnection time (and `.id` its last event id) without dispatching an event; before, every event carried a `data:` line and a bare `retry` reached the browser as an empty `message`. Building an `Event` needs no change; code that reads `ev.data` as a slice must unwrap it. Requested by qap. Test: "sse: null data writes no `data:` line".
- **2026-12-09** — **Fix (dead stack, TLS listener):** `tls_listener.Session.create` burned no stack: `DefaultCsprng.init`'s frames left the connection CSPRNG's keystream on the dead stack (96 16-byte windows of its state, 239..735 B below the call; that CSPRNG draws every random value of the connection's handshakes, ephemeral key shares included), and the `seed` was not wiped when an allocation after `randomSecure` failed. The body now runs one frame down and a 4 KiB burn (new `src/burn.zig`) follows it on every path; the seed is wiped by `defer`; `destroy` wipes the CSPRNG's state before it frees the `Session` (`s.* = undefined` wrote nothing in an optimized build). Tests: `src/stackprobe_test.zig` "tls_listener.Session.create leaves no seed or CSPRNG state" (ReleaseFast; removing the burn fails it) and `src/wipespy_test.zig` "the connection CSPRNG's state is gone from the freed Session" (removing the wipe fails it). No API change.
- **2026-12-09** — **NO CONSUMER-VISIBLE CHANGE:** tests only — `src/Client.zig` `wave6:` tests: an h2 `Upload` aborted before `finish` resets its stream (RST_STREAM CANCEL), keeps no stream state and leaves the connection usable; `open_stream` failing (allocation sweep) or declining (GOAWAY) on a freshly dialed h2 connection tears that connection down. Deleting the guarded reset or `destroy` fails the matching test. `RstOrigin` gained a `silent` count of unanswered requests.
- **2026-12-09** — **NO CONSUMER-VISIBLE CHANGE:** tests only — `src/wipespy_test.zig`: a `testkit.WipeSpy` as the allocator of a `tls_listener.Session` (ReleaseFast only, `optimizedOnly`) observes the `joiner` wipe in `destroy`, which Debug/Safe `free` poisoning hid; deleting the wipe fails it. The `seed` wipe in `create` stays unobserved (SPEC Backlog).
- **2026-12-05** — **NO CONSUMER-VISIBLE CHANGE:** test: a raw h2 backend (`h2_upstream`'s `Wave4Origin`, new script `bad_content_length`) announcing a non-numeric `content-length` makes the reverse proxy answer 502. The SPEC's test-gap bullet now says which remaining gaps are observable only in optimized builds.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** the test-only wipe-spy allocator in http's tests is `testkit.WipeSpy` (duplicate-code pass #23).
- **2026-12-04** — **NEW (additive API):** `form.escapeComponent(w, s)`: RFC 3986 component escape (unreserved as is, every other octet `%XX`, a space `%20`), next to `form.escape` whose space is `+`. Test in `form.zig`.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** the private `parsePort` copy is replaced by `netaddr.parsePort` (duplicate-code pass); same accept/reject set.
- **2026-12-03** — Internal: the deadline on a blocking call now comes from the new `deadline` module (`deadline.run`) instead of this module's own copy of the helper; same outcomes, plus: when the caller's own task is canceled and the call still succeeds in the cancelation window, the success is returned and the cancel is re-armed for the caller's next cancelation point (before, it was lost). `connect_timeout_ms`/`total_timeout_ms` deadlines are built by `deadline.fromMillis` (0 = none, as before).
- **2026-11-28** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation run over the 18 commits since 2026-11-19 (424 mutants, 359 killed, 65 equivalent or unobservable, 0 open); 62 new tests across `held.zig`, `Server.zig`, `Client.zig`, the h2 files, `proxy.zig`, `roundtrip_test.zig`; the `isChunkExt` doc comment brought in line with the BWS rule it implements.
- **2026-11-28** — **Fix (held responses):** `Hold.begin` puts the response head on the wire before it returns, as documented; it called `flush`, which with nothing buffered sends nothing, so a held response's client (an SSE `EventSource.onopen`) saw no byte until the first `send` or heartbeat. Go's `Flusher.Flush` sends the head at once. **CONSUMER-VISIBLE (additive):** `ResponseWriter.commitHead()`, `flush` that forces the head out with no body byte buffered. Found by the 2026-11-28 delta mutation run.
- **2026-11-28** — **CONSUMER-VISIBLE (opt-in):** build option `-Dhttp-tls` (default `true`; `-Dprofile=small` → `false`). Off, `Server.tls_enabled` is false, `Options.tls` is `?void` and `tls_listener`/`tlsserver` with the TLS stack behind them are not in a server binary (`.tls = {}` is refused by `bind` with `InvalidOptions`). A plaintext server measured `.text` 6.15 → 1.84 MB. New `pub const Server.tls_enabled` and `Server.TlsOptions` (the `Options.tls` payload type); the default build is unchanged. Tests: the two listener rigs skip without TLS, and "built without TLS ..." checks the refusal. SPEC § Build options.
- **2026-11-24** — **Behaviour change (h1 request framing, found by the hyper and llhttp differential, `--phase h1parsers`):** (1) empty lines before the request-line are skipped, their bytes counted against the head limit (`error.HeadTooLarge` past it, so a stream of blank lines cannot hold the reader) (RFC 9112 §2.2 SHOULD ignore at least one; a CRLF left behind by a client after a body used to be a 400 on the next request); (2) a chunk extension may be preceded by whitespace, `5 ;a=b` (RFC 9112 §7.1.1's grammar has BWS before the first `;`; it used to fail the body; a size followed by whitespace alone still does); (3) a chunked trailer line that is not a field line (starts with SP/HTAB, or has no token name followed by a colon) now fails the body instead of being skipped, so a CRLF-only parser and this one cannot read the trailer section differently.
- **2026-11-24** — **FEATURE (server):** held-open responses and peer liveness (new `src/held.zig`). `Server.PeerWatch` (`start(req, hook)`, `gone`, `stop`) tells a running handler that its client went away, Go's `Request.Context().Done()` + `context.AfterFunc`: on HTTP/1.1 a task polls the socket for a close, half-close or reset without consuming a byte (a pipelined request is not a gone peer; the body must be read first, `error.BodyUnread`); on HTTP/2 with `h2_dispatcher` the connection task fires it on RST_STREAM or the connection's end. `Server.Hold` keeps a response open and writes what other threads `send` (a bounded caller queue, `on_full = .end_stream | .reject`) until `finish`, the peer leaving, `shutdownGraceful`/`close`, `idle_timeout_ms` or a failed write; optional `heartbeat_ms`. `Options.max_held_responses` (default null = no cap) and `Server.heldResponses()`. `Request.h2_live` (new field, default null). h2 without a dispatcher, and `PeerWatch` socket-free, are `error.Unsupported`. Linux. Additive: nothing changes for a handler that does not use them.
- **2026-11-21** — **FEATURE:** `Request.is_tls`: true when this server terminated the TLS connection (`Options.tls`, h1 and h2) or `serveByAlpn` served it; `StreamOptions.is_tls` and `h2_server.Options.is_tls` set it for a caller-terminated TLS plaintext stream. Default false (new fields with defaults, nothing breaks).
- **2026-11-21** — **NO CONSUMER-VISIBLE CHANGE:** `conditional.parseHttpDate` is now `datefmt.parseHttpDateLenient` plus `partsToUnix` instead of a private copy of the three parsers (same accepted set: weekday name not checked against the date, `:60` kept, day of month checked against the month's length).
- **2026-11-21** — **FEATURE (client) + API change (source-breaking):** `Options.http2`: concurrent requests to one origin share its h2 connection as streams, as Go's `Transport` does (each request checked an h2 connection out for a whole exchange, so concurrent ones opened several connections). The connection stays in the pool while exchanges run on it, each on its own internal `Conn`, up to the server's `SETTINGS_MAX_CONCURRENT_STREAMS` (past it, or after GOAWAY or a failure, a request dials another). `h2_client.Error` gains `Canceled` (a task of a shared session canceled while it waited; the session lives on) — an exhaustive `switch` over `h2_client.Error` (or `h2_upstream.Error`) must handle it; `h2_client.Session.Sync.read_canceled` tells a shared session that its reader's failed read was that task's cancelation.
- **2026-11-21** — **FEATURE (h2 client, h2 upstream) + Behaviour change (reverse proxy):** `h2_client.Session.Sync` and `Session.share`: several tasks drive one session, each holding the `Sync`'s mutex per call, and a task that must wait for the peer reads the transport for all of them with the mutex released (Go's `http2.ClientConn` shape, leader/followers instead of a reader goroutine). `h2_upstream.Pool` drives its shared sessions this way, so tasks collect their streams on one upstream connection in parallel (collection was serialized per connection), and gains a streaming lifecycle: `beginStream`, `sendBody`, `awaitHead`, `readBody`, `trailers`, `finish`. The reverse proxy's h2 path now streams both bodies (it buffered them): `Config.h2_max_body_bytes` still caps each — a request body past it, or a response whose `content-length` is past it, answers 502; a response body crossing it mid-stream ends the response. Response trailers are relayed as Go's `ReverseProxy` does: the names the backend announced in `Trailer` (an unannounced trailer field is dropped).
- **2026-11-21** — **FEATURE (h2 server):** `Options.allow_connect` (`h2_server`) and `Server.Options.h2_allow_connect`: an HTTP/2 `CONNECT` (RFC 9113 §8.5) reaches the handler as a tunnel instead of being answered 501 (Go hands it to the handler). The handler sees `method == .connect`, `target` = the `:authority`, an empty `path` and the incremental request body (it runs at HEADERS); setting a 2xx status and flushing opens the tunnel, the client's DATA arrives through `req.reader()` until its END_STREAM, the handler's writes and flushes are the other direction. `:scheme` or `:path` on a CONNECT, or no `:authority`, is a stream error. Default off: 501 as before. Extended CONNECT (RFC 8441) is not offered.
- **2026-11-21** — **Behaviour change (reverse proxy):** a response trailer section from an h2 upstream (`h2_upstream.Pool`) is now relayed to the client (advertised with `Trailer`, sent after a chunked h1 body or as h2 trailers), minus fields no trailer may carry; before, it was dropped.
- **2026-11-21** — **FEATURE (client):** `Client.Options.round_tripper` (`Client.RoundTripper`, `RoundTripRequest`: Go's `http.RoundTripper` as `Client.Transport`) answers every hop of `request` / `requestPlain` (the first request and each redirect followed) instead of a connection, so a test or an in-process backend needs no socket; and `Client.synthetic(SyntheticOptions)` builds a `Response` that owns no connection (status, headers, body; `Content-Length` added; no body for 204/304) for a round tripper or an interceptor that answers by itself. Default null: the real exchange, nothing changes. Not applied to `requestStreaming*` and `putFile*`.
- **2026-11-21** — **FEATURE (server):** `Options.tls` (`Server.tls_listener.Options`, new dependency on `tlsserver`): the listener terminates TLS itself (Go's `ServeTLS`). Each accepted connection runs a `tlsserver` handshake (a per-connection CSPRNG replaces `Config.random`), then the HTTP/1.1 loop, or the HTTP/2 loop when ALPN chose `h2`, with the server's handler and every timeout, cap and hook as for plain HTTP. The loops read and write through adapters that cross TLS record boundaries (`tlsserver`'s zero-copy reader and writer cannot). Default null: plain HTTP as before. Tests: HTTP/1.1 and h2 over TLS with a body of several records in both directions.
- **2026-11-21** — **Behaviour change (h2 server, dispatcher mode):** a worker whose handler returned `.close` (`Connection: close`, a 413 over the cap) now shuts the socket's receive side down (`ConnControl.wakeRead`, new), so the connection task leaves its blocking read and the connection closes at once, as Go closes after GOAWAY; before it waited for the peer's next frame or the read timeout. A connection served over a BYO transport (`serveStream`) has no socket to shut down and keeps the old behaviour. Test: a silent peer after a `.close` response, over loopback.
- **2026-11-21** — **FEATURE (server):** `Options.proxy_protocol` (`Server.ProxyProtocol`, new dependency on `proxyproto`): reads the HAProxy PROXY v1/v2 header a balancer sends first and serves the connection as the real client's, so `Request.peerAddress` (and `ratelimit`, `abuseguard`, `accesslog`) see the address in the header. Headers are honored only from `trusted` peers (empty trusts nobody) and required by default; an untrusted peer, a missing or a malformed header drops the connection and reports `on_error` `request_refused` with the `proxyproto` error. LOCAL, UNSPEC and non-TCP headers keep the socket peer. `on_connect`, `on_conn_state`, `on_conn_closed` keep the socket peer. Default null: nothing is read, nothing changes.
- **2026-11-21** — **FEATURE (server):** `ResponseWriter.on_head` (`Server.HeadHook`): a callback fired once, right after the response head is written (h1 text or h2 fields), with the final status readable on the writer; Go's `WriteHeader` moment, for instrumentation (`metrics`' time-to-write-header histogram). Default null, no cost on the hot path beyond one branch.
- **2026-11-19** — **Fix (server):** with `verify_inbound_trailer` on, a VALID gzip request body read through `Request.reader().readSliceShort` (or any read that polls the reader again after its first `EndOfStream`) failed with `ReadFailed` and a 500: `GunzipBody` re-ran the trailer check over the already consumed trailer. The end state is now latched (ended: every later read is `EndOfStream`; failed: `ReadFailed`, the source is not touched again). Same on h2. New test-only fuzz harness `http-gzip-body` (a drawn plaintext, compressed, damaged and cut, served with the trailer check on and off: a 200 must carry exactly the plaintext) and regression tests h1 (sizes 0..119, three shapes, check on and off) and h2.
- **2026-11-19** — **FEATURE (multipart):** `multipart.StreamPart.body` has a 64-octet buffer (`Reader.body_buf_len`), so `peek`, `take`, `takeByte` and `takeDelimiter` work on a part body up to that size (they used to reach std's assert on the zero-capacity reader); a longer `peek`/`take` is std's assert as for any reader of that capacity. Octets buffered but not taken are dropped when `nextPart` moves on. `Reader` grew by 64 bytes.
- **2026-11-19** — **Behaviour change (h2 client):** `h2_client.Session` refuses a final response head carrying a field name with an uppercase letter or a byte outside a token, or a value with CR, LF or NUL (RFC 9113 §8.1.1/§8.2.1): the stream is reset with RST_STREAM(PROTOCOL_ERROR), the other streams of the connection carry on, and the waiting call (`awaitHead`, `readBody`, `awaitResponse`) fails `error.MalformedResponse`; a trailer block with such a field is dropped like one carrying a pseudo-header. `Client`'s h2 path already refused them, so only direct `h2_client` users see a change. Tests: four invalid shapes with a second stream on the same connection, `readBody` on a refused head, valid and invalid trailers.
- **2026-11-19** — **Behaviour change (h1 server):** a handler that fails while the request body's FRAMING is broken — a refused chunk line, a trailer section past its cap, a body cut short of its Content-Length or chunk — and has sent nothing yet is answered **400** (was the generic 500), and the connection closes as before. nginx answers 400 for a malformed chunked body; the framing failure is the client's, like the 413 for a body over its cap. A handler's own failure over a well-framed body stays 500; h2 has no chunked framing and is unchanged.
- **2026-11-19** — **FEATURE (server):** `Request.bodyOverCap()`: true once a body read failed because the body crossed `max_body_bytes` (chunked h1, streaming h2) or the gzip decoder crossed `max_decompressed_request_bytes` — the cases where the serving loop answers 413 instead of the handler's own error, so a middleware (an access log) that sees the handler fail can log what the server answers. Additive (two pointer fields on `Request`, null on a hand-built one). Tests: h1 chunked over / at the cap, a handler failure of its own, gzip over / within the cap; h2 streamed and gzip both ways.
- **2026-11-18** — **Behaviour change (h2 server):** a handler run by `Options.h2_dispatcher` on OS threads (no `Dispatcher.io`) that waits for send credit or for request body now parks its thread on a futex instead of yield-spinning (one core per waiting handler, up to `max_concurrent_handlers` per connection), and gives up after the new `Dispatcher.stall_timeout_ms` (default 60 s, nginx's `send_timeout`/`client_body_timeout`; null = no deadline) without its stream moving: a response write ends the stream with RST_STREAM(CANCEL) and fails, a body read fails. The connection stays up; the connection task's final drain parks too. And received-data credit is coalesced: WINDOW_UPDATE goes out per window once the returned credit reaches half the window or the peer's remaining room (nghttp2, h2o, Go `x/net/http2`), not once per DATA frame on each window — 40 000 one-octet DATA frames draw 2 updates instead of 80 000; small credit stays owed until more joins it. The `Dispatcher.io` path is unchanged.
- **2026-11-17** — **FEATURE (server):** `Server.RewindableBody` (new `src/rebody.zig`): a re-readable request body for a middleware that must read the body before the handler does (`idempotency`'s fingerprint). Memory up to `RewindableBodyOptions.memory_limit` (default 30 KiB, ASP.NET Core's threshold), then a caller-supplied `BodySpool` via `SpoolSource`, `max_total` → `error.BodyTooLarge`; `reader()` rewinds, `install(req)` uses the `Request.decoded` seam; optional `RequestBodyTap` hashes in the same pass. `FileSpool` spools to a caller-opened file and truncates it on `deinit`. Additive and opt-in: no server path, `Request` field or buffer changed.
- **2026-11-17** — **PERFORMANCE (h2):** the HPACK `Encoder` remembers, per block position (first 32), where the previous block's field was found or inserted and checks that one candidate (one compare against the table entry) before the hashed search: 5 565 → 2 867 instructions per block of `:status` + 11 security headers (−48 %); +10.5 % when every position changes every block. Output byte-identical (differential test against the old scan; RFC 7541 vectors and h2spec unchanged). `Encoder` grows by 256 bytes. No API change.
- **2026-11-17** — **Behaviour change (server):** `ResponseWriter.setHeader` (and every other replace-by-name path through `putHeader`, the `Trailer` advert included) now rewrites a replaced header's own copy in `header_buf` when the new value fits there or that copy is the last one in the store, instead of appending a second copy; a header set again no longer spends the 4 KiB `header_copy_bytes` budget twice. Responses that used to fail with `HeaderBytesExhausted` on a replacement may now succeed; the wire bytes are unchanged. A slice from `getHeader` is now valid until that header is set or removed again (it was valid for the whole response). The copy is never rewritten while another table entry borrows its bytes.
- **2026-11-15** — **FEATURE (server):** `ConnSummary.timeout_phase: ?TimeoutPhase` (new `pub enum { idle, head, body, write }`), set when `end == .timed_out` and null otherwise, so an `on_conn_closed` observer can tell which deadline ended the connection without joining it to `on_error`'s timeout through a thread-local. Additive; the `on_error` error names are unchanged (both now come from one helper).
- **2026-11-15** — **FEATURE (server):** `Options.on_conn_closed` (+ `on_conn_closed_ctx`) — one `ConnSummary{peer, requests, duration_ns, end}` per admitted connection, fired after `.closed` and after the cause is known (`ConnEnd`: `normal`, `timed_out`, `errored`, `refused`), h1, h2c and the two early-refusal paths; `ConnStateFn` is unchanged. `requests` counts h1 requests and h2 streams served. Consumer request 2026-11-15. Tests in `Server.zig` (3 keep-alive requests, every timeout phase, a reset, h2c silence, the no-task refusal) and `h2_server.zig` (3 h2 streams).
- **2026-11-15** — **perf (h2): an h2 stream without a request body no longer zeroes `body_scratch`.** The 4 KiB wipe ran on every stream, GET included, although `body_scratch` is written only by a streaming or buffered request body; it now runs only when one exists. The wipe of a stream that had a body is unchanged.
- **2026-11-15** — **SECURITY (defence in depth, h1): request bytes are zeroed when a request ends.** `Server.serveStep` (so `serveStream`, the socket loop and every `buffers_provider`, `PooledBuffers` included) now zeroes the used prefix of the head buffer (request line, `Authorization`, cookies), of the request-body scratch (a Content-Length body: at most its length; chunked: all of it) and of the trailer capture buffer through `zeroize.zeroize`, on every exit of the request (early 4xx, handler error, detached or upgraded response, close) and before the slab goes back to the pool or the caller reuses its buffers; a plain GET costs the length of its head, not the head buffer. Until a head has been read in full the whole head buffer is wiped. Not covered: the gunzip scratch and the caller's own `Reader` buffer. New tests `S4:` in `Server.zig` (pooled slab after a Content-Length and a chunked request, caller-owned buffers after `serveStep`, a 400 answered early).
- **2026-11-13** — **FEATURE (client):** `Client.Options.interceptors` — application interceptors around `request` and `requestPlain` (Go `RoundTripper` / OkHttp `Interceptor` shape): `Interceptor{ctx, intercept}`, `Chain{client, method, url, options}` with `proceed()`, first in the list outermost, 0..n `proceed` calls (short-circuit, retry), redirects and the stale-connection retry inside one call, `total_timeout_ms` over the whole chain. New `Error.Intercepted` for an interceptor to refuse with. `requestStreaming*`/`putFile*` are not intercepted. Tests in `interceptor_test.zig`.
- **2026-11-13** — **TESTS (HPACK wipe, delta mutation run result):** 31 mutants (ReleaseFast schemata over the new wipe sites of `hpack.zig` and the two `zeroize` helpers) plus baseline: 25 killed, 6 equivalent (cost-only growth boundaries, the `len == capacity` fast path, a double wipe for an empty result, `alloc(u8, 0)`), 0 undecided; two survivors of the first pass (the hand-built name wipe, an empty result handed to `resize(block, 0)`) got their tests. No production change.
- **2026-11-13** — **TESTS (HPACK wipe, delta mutation run):** the hand-built `HeaderList` test puts the marker in the name as well as the value, and `toOwnedSliceWiped` of an emptied list is pinned to wipe the block it gives back (`Allocator.resize(block, 0)` frees it). Delta run over the new wipe sites and helpers: 31 mutants, see the commit for the verdicts; no production change.
- **2026-11-13** — **TESTS (HPACK wipe):** an allocation failure at any point of `decodeBlock` frees only zeroed blocks, and storage growth through name references, inside a raw string literal and inside a Huffman literal frees clean blocks (ReleaseFast, `wipe:` in `hpack.zig`).
- **2026-11-13** — **SECURITY (defence in depth): decoded HPACK header bytes are zeroed before they go back to the allocator.** `hpack.Decoder.decodeBlock`'s string storage (every decoded name and value, `Authorization` and cookies included) grows and shrinks through new `zeroize.ensureUnusedCapacityWiped` / `toOwnedSliceWiped` (a growth or a shrink that moves zeroes the old block; an in-place shrink zeroes the released tail first), `HeaderList.deinit` zeroes the storage (and the strings of a hand-built list), and the dynamic table zeroes an entry when it is evicted, when it is dropped on the error path of an insert and at `deinit` (the encoder shares the table, so its indexed values are covered too). No behaviour change besides the wipe; on the decode path a shrink that cannot be done in place is one allocate-and-copy (the old `toOwnedSlice` remap could move as well). `appendSliceWiped` now sits on `ensureUnusedCapacityWiped`. New ReleaseFast tests (`wipe:` in `hpack.zig`, `ScrubAlloc` in `zeroize.zig`) watch the allocator for freed blocks that still hold a marker; all nine fail without the fix.
- **2026-11-12** — **TESTS (mutation run, delta over the client-half changes since 2026-11-07: `h2` raw-buffer wipes, `client_proxy` wipes, `url.hexVal`):** a ReleaseFast-only test (`h2.zig`) watches the allocator for freed blocks that still hold a request header's wire bytes: the raw frame buffer regrowing, the CONTINUATION block growing, and the finished header block are all zeroed before they are freed (it fails if `appendSliceWiped` is replaced by `appendSlice` at either growth site or the zero before the free is dropped; a safe build clobbers freed blocks first, so it checks nothing there); the proxy credential stack wipes are pinned by the existing stack probe. Boundary tests for `Connection.recv`: the frame size, CONTINUATION count and header block limits are inclusive, a DATA frame on the stream whose header block is open is a connection error, a failed connection refuses every later byte; `Endpoint.parse("[::1]:8")` reads a one-digit port. 45 mutants (the touched functions `recv`, the assembly guard and CONTINUATION arm of `handleFrame`, `beginAssembly`, `writeAuthorization`, `hexVal`, the wipe sites): 44 killed, 1 equivalent (the `appendSliceWiped` in `beginAssembly` starts from an empty list, so there is no old block to wipe). No production code changed.
- **2026-11-12** — **TESTS (mutation run, client half, partial):** 5200 mutants (mutant schemata, one ReleaseSafe build) were generated over `Client`, `h2_client`, `h2`, `hpack`, `proxy`, `h2_upstream`, `client_proxy`, `url`, `gzip`, `sniff`, `conneg`, `conditional`, `range`, `helpers` and `root`; 1635 were run to a decision so far (`url`, `sniff`, `client_proxy`, `helpers`, `range`, `conditional` complete, most of `gzip`, the first ~230 of `Client`): 1533 killed, 35 equivalent, 10 comptime-only constants the switch cannot reach, 3 unobservable zeroing defers, 2 test-support constants, 52 open. 12 new tests in `mutation_b_test.zig`: redirect statuses (307/308 without `Location` come back to the caller, 301-303 are `BadRedirect`, the body is re-sent on 307/308 and dropped on 301-303, an unparsable absolute `Location` is `BadRedirect`), a stale pooled connection whose retry fails too frees the new connection, `poolSweep` against `idle_timeout_ms`, `cleanPath` on Go's `path.Clean` table and its buffer bound, `redirectLocation` (relative joins, `//host`, `//?x`, `///x`, escapes, the 2047/2048/2049-byte limits), the 512-byte sniff window, lowercase proxy variables, the 512-byte proxy credential limit, bracketed and bare proxy ports, the first of a repeated precondition header decides, `If-Range` with a missing or odd entity-tag. The other files (`conneg`, `h2_upstream`, `h2_client`, `hpack`, `proxy`, `h2`, `root`, most of `Client`) are not run yet. No production code changed.
- **2026-11-12** — **TESTS (mutation run, server half, round 3):** the buffer-overlap, vectored-body and `Upgraded.shutdown` integration tests and the head-deadline-ends-with-the-head test as separate deterministic tests; `Expect: 100-continue` reaches the client before the body; an upgraded connection is exempt from the write stall timeout; connection-state events once per connection; a keep-alives-off head flushed early says `Connection: close`; a handler failing after its head is reported with status 0; `writeError`/`tunnel` on a sent head leave the writer untouched; a HEAD response's declared length reaches a streamed head; `bind` clears a stale bind error; h2: a request without `:scheme` or with an empty `:path` is reset, and SETTINGS goes out as soon as the preface is read.
- **2026-11-12** — **TESTS (mutation run, server half, round 2):** tests for the ResponseWriter head writers (Vary and ETag on both the text and the h2 sink path, lowercased-name store, upgrade/tunnel gates and hand-over, HEAD/204 framing, provider and encoder negotiation, `reset()` completeness, `failed` on every framing error, vectored writes through every sink), the serving loop (absolute-form Host, Connection: close against a handler, detach flush, 503 vs 400 error kinds, pooled-buffer layout, keep-alives switched off mid-handler), deadlines (`earliestDeadlineNs`, response vs write timeout, no stale write deadline, upgraded connections out of reach of the request and response deadlines, head deadline ends with the head, graceful shutdown stops the accept loop), `h2_server` (`Job.consume`/`deinit` wipe, connection-state events, one GOAWAY), and the parsers (`parseOrigin`, `partialDelimiterSuffix`, multipart EOF after a delimiter, `validSequenceLen`, `splitHost`, chunk-extension whitespace, bare-LF chunk size lines, empty first head line, form declared-length refusal).
- **2026-11-12** — **TESTS (mutation run, server half, ReleaseSafe schemata over Server, h2_server, h1, body, form, multipart, servecontent, sse, problem, crossorigin, hostguard, bufpool, zeroize):** 3731 mutants run (3280 killed, 58 equivalent), new tests for survivors in `Server.zig` (absolute-form authority and Host clash, asterisk-form, handler-closed connection, no 500 after the head went out, upgrade/tunnel refusals, `setHeader("Trailer")` error mapping, `reset()`), `body.zig` (media-type parameters and duplicate comparison), `form.zig` (read/allocation error mapping) and `h1.zig` (version bytes); no production change.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written hex-digit switch is replaced by `std.fmt.charToDigit(c, 16)` (same digits accepted, both cases, same results).
- **2026-11-07** — **TEST:** `h2_client.Session.readBody` with an empty buffer returns `EmptyBuffer` (the former contract panic, pinned).
- **2026-11-07** — **Tests (mutation run wave 4, the cut ids of wave 3):** a raw h2 peer (`RawH2Peer`, an `h2.Connection` in server role behind a TCP socket, its second half released by the test) pins an h2 stream reset after the head as `StreamReset` on the first and every later body read, and a HEAD response that a hostile peer follows with DATA as bodyless; cancel rigs pin `Canceled` (not `ConnectionClosed`) for a canceled h2 head read and (not `WriteFailed`) for a canceled head write on the redialed connection of `requestStreaming`; dispatcher tests on `h2_server` pin `on_error` silence after a peer reset mid-response, a streaming body read failing at once on a reset, and the connection task leaving after a worker's `.close`; `h2_upstream` tests pin session retirement (kept after a lone stream reset, retired under a latched GOAWAY) and one dial for a burst against a cold backend; `ResponseWriter` trailer table limits. Of the 16 ids, 14 are killed by these tests and two are equivalent by invariant (the finish-time dead check of the h2 framer, and the trailer-table guard in `setTrailer`). No library change.
- **2026-11-07** — **Fix (mutation run wave 3, CLIENT finding 1, LOW):** `client_proxy.Endpoint.writeAuthorization` wiped the decoded `user:password` but not its base64 form, which is password-equivalent and stayed on the dead stack (6 needle hits in a ReleaseFast probe). It is zeroed now, and the stack probe checks the encoded form as well (it fails without the wipe).
- **2026-11-07** — **Fix (mutation run wave 3, F1–F4):** `ResponseWriter.delHeader("Trailer")` now also withdraws trailer values already set with `setTrailer` (they were still sent after the last chunk, with no `Trailer` advert, and their slots stayed taken). Request bytes no longer reach the allocator unzeroed when a buffer grows or is freed: the h2 raw frame buffer, the HEADERS+CONTINUATION assembly (zeroed before its free too; it carries Authorization) and the buffered h2 request body grow through the new `zeroize.appendSliceWiped` (allocate and copy first, then zero and free the old block). Tests.
- **2026-11-07** — **Tests (mutation run wave 3, server side):** socket tests for the timeout edges (`request_timeout_ms = 0`, the idle deadline replacing the stall timeout, the first head deadline from the connection's start, a response deadline under a longer write stall, `shutdownGraceful(0)`, `max_h2c_connection_ms = 0`, h2c `Date`, gzip request decoding on the socket path, `setReadDeadline`/`setWriteDeadline` without a reaper); unit tests for `reaperTickMs`, `pinToCpu`, `detectH2Preface` on partial and short buffers, the `serveStream` argument checks, trailer declaration limits, head writing (Date/Server, 204, HEAD, Content-Length enforcement, `min_size`, h2 field-sink lowering and the weak ETag); ReleaseFast ScrubWatch tests for the h2 header block, a header block cut mid-assembly, the streaming body scratch, the gzip decoder scratch and `Job.consume`. No library change.
- **2026-11-07** — **Tests (mutation run wave 3, Client side):** the 62 undecided `Client.zig` mutants plus `root.zig`/`client_proxy.zig` and a strict re-run of the 89 mutants the wave-2 runner had counted on "more than 2 failed tests" now have a decision (71 of 93 killed on a clean baseline, 16 equivalent, 6 cut for want of a cancel or raw-h2 rig). New tests: the https→http redirect gate end to end against a real `tlsserver` origin, the TLS dial (ciphertext flush, ALPN offer and selection, strict vs `insecure_no_verify` CA loading), `Pool` bookkeeping (eviction order and origin filters, idle reaping and its exact boundary, slot accounting, release under allocation failure), CONNECT status range and bracketed IPv6 authority, streaming uploads (cookie-jar capture, chunked framing, no retry of a fresh connection, connection closed on allocation failure), the gzip decoder's sticky failure and zero-limit read, h2 `:authority` defaulting, a stack probe for the proxy credentials (`stackprobe_test.zig`). INFO finding: `Endpoint.writeAuthorization` leaves the base64 of `user:password` on the dead stack (`client_proxy.zig` `b64`, not wiped). No library change.
- **2026-11-07** — **Internal:** `tlsserver` joins http's test dependencies, so the https→http redirect gate can be tested against a real TLS server inside this module. No library change.
- **2026-11-07** — **Fix (mutation run wave 2, INFO findings):** `h2.Connection.sendGoaway` never raises the last-stream-id an earlier GOAWAY announced (§6.8; refused streams still raised the high-water mark, so `h2_server`'s cap/hook GOAWAY after a drain could announce more); `h2_client` takes a second HEADERS block as trailers only with END_STREAM (§8.1), a block without it is dropped. Tests.
- **2026-11-07** — **Fix (mutation run wave 2, MED):** a streaming h2 request body (`Options.stream_request`) reclaimed its buffer only when the handler had read everything received; a peer that kept the window full meant the cursor rarely met the end, so the buffer grew with the whole upload (unbounded with `max_body_bytes = null`) although the window bounds only the unread part. `Job.consume` now also moves the unread tail to the front once the read prefix is at least 16 KiB and half the buffer (amortized O(1) per octet, vacated bytes zeroized). Test: 8 MiB through a full 64 KiB window stays under 144 KiB.
- **2026-11-07** — **Fix (mutation run wave 2, LOW):** `h2_server.Detached.push` on a detached stream already closed (by `close(id)` or a peer RST_STREAM) returned `error.WouldBlock`, so an embedder that did not drain `takeClosed` waited forever for credit; it now returns `error.StreamGone`, as documented. Test.
- **2026-11-07** — **Fix (no-consumer-panic, BREAKING in API):** the remaining caller-contract `@panic`s in production code are gone. `Server.init`/`Client.init` keep their signatures: options no connection can use (zero `read_buffer_size`, overflowing buffer sums, `pool.max_idle_total` over 4096) are refused by `Server.bind` / every `Client` request (`request`, `requestPlain`, `requestStreaming*`, `connectH2c`) with the new `error.InvalidOptions`. `BindError` gains `InvalidOptions`, `AlreadyBound`; `ServeError` gains `NotBound`; `boundAddress` before `bind` returns the unspecified IPv4 address with port 0. `Client.Error` gains `InvalidOptions` and `BodyNotAllowed` (`requestStreaming*` with `options.body`). `serveStream`/`serveStep` with an empty `request_body`/`chunk` (or a `chunk` under 9 bytes with compression) answer 500 and close; a reader without a buffer closes. `PooledBuffers.provider` returns `error{SlabSizeMismatch}!` (`slabSize` saturates); `bufpool.BufferPool.init` returns `error{InvalidSlabSize}!`; `cleanPath` returns `error{NoSpaceLeft}!`; `h2_client.Session.readBody` with an empty buffer returns the new `Error.EmptyBuffer`; `client_proxy.Endpoint.writeAuthorization` returns `error.InvalidCredentials` for malformed hand-built userinfo; `ResponseWriter.init` with `accept_gzip` but no `gzip_scratch` does not compress. Tests.
- **2026-11-07** — **Fix (no-consumer-panic, BREAKING in API):** nine caller-contract `@panic`s found by the 2026-11-06 mutation run are errors at the API boundary now. `h2.FrameHeader.encode` returns `error{FrameTooLarge}!`; the variable-length encoders (`encodeRawFrame`, `encodeData`, `encodeHeaders`, `encodePushPromise`, `encodeGoaway`, `encodeContinuation`) return the new `h2.EncodeError` and refuse a payload over 2^24-1 before writing (before, `@intCast` or the header encoder panicked); `parseFrame` answers a payload/header length mismatch with `FrameSizeError`; `encodeWindowUpdate` returns `WindowUpdateError` (`InvalidIncrement` for 0); `Connection.SendError` gains `WrongRole` (`startStream` on a server), `InvalidIncrement` and `WindowOverflow` (`sendWindowUpdate`, nothing written and no state change) and `FrameTooLarge`; `Connection.sendGoaway` returns `EncodeError`; a hand-set zero `remote_settings.max_frame_size` no longer spins `sendData`/`sendHeaders` forever. `h1.ChunkedWriter.init` returns `error{EmptyBuffer}!`; `proxy.ProxyHandler.init` returns `error{InvalidConfig}!` and `ProxyHandler.handler` without a context returns `error.MissingContext`; `Server.normalizePathInto` returns `error{NoSpaceLeft}!` (internal callers answer 414, unreachable after `checkOriginPath`); `gzip.initCompress` and `gzip.Scratch.begin` return the new `gzip.InitError` (`BufferTooSmall`). Tests.
- **2026-11-07** — **TEST:** wave-2 mutation run, second pass (h2 side): the drain test now also pins a single GOAWAY whose last-stream-id never grows, the detached-stream test keeps the stream across a hook round while the server drains, and a new test shows the server closes on its own after answering the peer's GOAWAY instead of reading again. No production code changed.
- **2026-11-07** — **TEST:** whole-module mutation run, wave 2 (h2 side; 420 mutants in one ReleaseSafe schemata build: the wave-1 survivors of `h2_server`/`h2_upstream`/`hpack` and every "survivor + new test" id re-placed, a full condition pass over `h2_client`, and hand mutants for switch arms, window/length arithmetic, error maps and state assignments in `h2`/`hpack`/`h2_server`). New tests: §8.2.1 edge bytes, empty trailer names, connection-specific response fields, `te`, detach (exact credit, unknown/closed ids, refusals, a reset of another stream, peer GOAWAY and own drain), server drain (refused newer stream, close without waiting), dispatcher (handler cap, `.close`, worker released at exit, request index), `on_error` kinds, `Connection: close` as GOAWAY, `BodyLimit` seeing the h2 content-length, response octet order past the hold buffer, streaming budget edges, a HEADERS flood on a reset stream, the §7 error-code table, conn WINDOW_UPDATE as progress, `crossorigin` CTL/0x80 edges, `h2_client` (shutdown, TE/User-Agent, shut window, headerless response, 1xx, GOAWAY edges, stream errors, buffer reclaim) and `h2_upstream` (max_backends, TLS without dialer, re-dial after GOAWAY, non-dead errors). No production code changed.
- **2026-11-07** — **TEST:** whole-module mutation run, wave 2 (REST side: proxy, Client, Server outside the wave-1 ranges, root, helpers, client_proxy, gzip, servecontent, problem, burn calls): 854 mutants in one ReleaseSafe schemata build (+10 burn mutants in a ReleaseFast build); 619 killed (114 of them only by the new tests), 43 argued equivalent, 24 panic-contract guards left to the no-panic work, 168 undecided. New tests: proxy setXForwarded / rewrite hook origin-form / Via and Content-Length on the backend wire / upgrade token / post-head failure / h2 backend target, method, scheme and hostile response fields / allocation failure is no 502 (a raw TCP and a raw h2 backend); helpers redirect limits, hidesAuthority, isRelativePath, validEscapes, cleanPath, basicAuth boundaries; root Url ports and resolveLocation limits; Client redirect loop, stale-retry boundary, pool origin isolation, keep-alive eligibility, getAlloc status range, truncated gzip bodies; Server redirect status range, header table cap, Trailer lists, drain cap, tunnel status; client_proxy and gzip PaddedSource edges.
- **2026-11-06** — **TEST:** whole-module mutation run over 25 production files (2251 mutants in one ReleaseSafe schemata build; 1832 killed, 93 survivors got a new test, 58 argued equivalent, 36 comptime-only, 11 panic-contract guards, 25 open, 195 not yet decided -- mostly `h2_server`, `helpers`, `Server` outside the request head, `Client`, `h2_upstream`, `gzip`): new tests for h1 (bare-LF two-byte line, quoted-pair bytes, empty chunked drain, status digits), body (trailing backslash), form (cap boundary, empty boundary, gunzipped body), multipart (next after done), hpack (Huffman limit and EOS in both nibbles, NUL, hand-built list free), h2 (padded frames, max frame length, recv compaction, preface, PRIORITY scope, window boundary, retired-stream sends, request-head rules), hostguard ports, HTTP-date separators, conneg weights and bare `q`, proxy `Headers`/`buildAuthority`/`originForm`, absolute-form targets, `validateOrigin`. No production code changed.
- **2026-11-06** — **Fix (delta audit G):** a body drain whose sink fails part-way (socket, chunker, gzip) now marks the `ResponseWriter` `failed`. Before, a `BodyTap` had been shown bytes that also stayed in the buffer, so `idempotency` recorded a doubled body after a client drop (4096 + 1 + 4096 bytes replayed). Such a connection now always closes. Test.
- **2026-11-06** — **TEST:** delta audit of `ResponseWriter.BodyTap` (audit G): 8 mutants over `tapDrain`/`bufferedBody`, all killed; new test: a multi-slice drain (`writeVecAll`) and a zero-splat drain (`writeSplatAll(.., 0)`) are observed exactly, splat 3 included.
- **2026-11-06** — **Added:** `ResponseWriter.BodyTap` and the `body_tap` field (default null): an observer shown, in order, the plain body bytes the writer drains out of its buffer (before content coding and framing), on h1 and h2 alike; `ResponseWriter.bufferedBody()` returns the bytes still buffered. The interposition seam for `idempotency`'s transparent response capture. Unused it costs one null check per drain (a response that fits the buffer never drains before `end`) and 8 bytes of writer.

- **2026-10-31** — **CONSUMER-VISIBLE (behaviour, from the network-monitor consumer's move to `http.Server`):**
  - `reuse_address` defaults to **true** and means SO_REUSEADDR only (Go's listener): a restart binds over TIME_WAIT, a second instance still gets `AddressInUse`. On Linux `bind` makes the socket itself, since std's `listen(.reuse_address)` sets SO_REUSEPORT too. New `reuse_port` (default false) is the old `reuse_address = true`; `accept_threads > 1` forces it.
  - `idle_timeout_ms` no longer bounds the wait for the first request: that wait is bounded by `read_timeout_ms`, and `read_header_timeout_ms` runs from the connection's start (Go's `IdleTimeout` / `ReadHeaderTimeout` split).
  - A connection whose task cannot be spawned (`Io.Group.concurrent` fails) is dropped and reported as `server_failed` with the error, no longer served on the accept loop (one keep-alive client held the only accept thread). `serve_inline_without_concurrency = true` keeps the old behaviour for an `Io` with no concurrency.
  - **`ErrorKind` gained `timed_out`** (an exhaustive `switch` must add it): a connection a deadline ended is reported once through `on_error`, with the peer and the phase as `err` (`NoRequestTimeout`, `IdleTimeout`, `HeadTimeout`, `BodyTimeout`, `WriteTimeout`, `ResponseTimeout`, h2 `ReadTimeout`).
  - Additive: `HostGuard` — a `Host` allowlist against DNS rebinding (Django `ALLOWED_HOSTS`; IP literals and `localhost` pass by default, `.example.org` allows subdomains, `deny` answers 421).
  Five SPEC backlog entries closed.

- **2026-10-28** — **Fix (no-panic sweep, BREAKING in behaviour):** no consumer-reachable panic or unbounded buffer (sweep of every pub entry point). Peer data: `conneg.negotiateLanguage` overflowed a `u8` on an `Accept-Language` range with ≥ 255 `-` (now saturating); `ResponseWriter.setHeader` (and `setHeaderStatic`/`HeaderValue`/`addSetCookie`) now refuses EVERY control byte, not only CR/LF/NUL — a reflected `%01`/DEL tripped the h2 framer's assert (panic in ReleaseSafe), the same predicate as the inbound parser (Go's rule), so the proxy answers such a backend field with 502; concurrent dispatched h2 streams shared one gzip deflate state (data race) — each compressing stream now gets its own from its arena; `h2_server.Options.max_body_bytes` defaults to `1 << 20` (was unlimited: buffered h2 bodies grew until OOM on a BYO-TLS server); new `h2_client.Options.max_response_body_bytes` (default 64 MiB, `Session.awaitResponseCapped`, `h2_upstream.RequestParts.max_response_body_bytes`, the proxy passes `h2_max_body_bytes`) → `error.BodyTooLarge`; `h2.Connection.startStream` returns `error.StreamIdsExhausted` instead of overflowing the u31 id (h2_client maps it to `GoawayReceived`, the upstream pool redials); the request counter saturates; the client gives up after 8 interim 1xx heads (`MalformedResponse`); the proxy relays only statuses 200–599 (h1 101 as before); a zero-length END_STREAM DATA passes a non-positive send window; a HEADERS refused with a stream error is still HPACK-decoded (RFC 9113 §4.3); dynamic tables clamped to `hpack.max_table_size_limit` (1 MiB); `form` reads a declared body as it arrives. Caller contract (asserts → checked `@panic` with a message): zero `read_buffer_size` (Server, Client) or overflowing buffer sums, empty `StreamBuffers.request_body`/`chunk` (or < 9 bytes with compression), `PooledBuffers` over a pool of another slab size, `bind` twice / `serve` before `bind`, `normalizePathInto`/`cleanPath` short output, `ChunkedWriter`/`initCompress` buffers, h2 encode/window/settings contracts, `ProxyHandler.init`/`handler` misconfiguration, `requestStreaming` with a body, `Pool.init` idle cap, hand-built `client_proxy.Endpoint`; `MultipartRanges.writeBody` refuses `start > end`, `ResolvedRange.len`/`bodyLen` saturate; a failed encoder `begin` no longer leaves an undefined sink behind.

- **2026-10-25** — **Fix:** `h1.ChunkedReader` answers a zero-limit read (`stream(w, .nothing)`) with 0. It called the connection reader with that limit, which a fixed source answered with EndOfStream (reported as a truncated body) and a source returning 0 left spinning forever inside the chunk body (audit 2026-10-25 L1; std's own callers never pass a zero limit, so no wire input reached it). Test: "audit h1: a zero-limit read of a chunked body returns 0 instead of spinning (L1)".

- **2026-10-25** — **Added:** `h1.RequestHead.http2` (default false), set by the h2 server, so a handler or middleware can tell an HTTP/2 request from an HTTP/1.1 one (`accesslog` logs `HTTP/2.0` from it). Additive; no behaviour change.

- **2026-10-25** — **Added:** `ResponseWriter.HeaderValue` (a header value checked once for CR/LF/NUL) and `ResponseWriter.setHeaderBorrowed(comptime name, value)` — `setHeaderStatic` for a run-time value the caller keeps alive until the response ends: no per-response check, no copy into `header_buf` (first user: `aaa-gate`'s 401 challenge and media type). **Faster, same bytes:** `writeHead` writes each header line with four `writeAll`s instead of `print`, and `validHeaderValue` checks 16 bytes at a time. Tests: borrowed replace/no-copy/HeadersSent, every bad byte at every position of lengths 0..40.

- **2026-10-23** — **Added:** `Response.readAllAllocTimeout(gpa, max_len, timeout_ms)` — `readAllAlloc` under a deadline (`error.Timeout`), enforced like the client's other budgets (a concurrent task canceled at the deadline; unbounded without concurrency). For a caller that cannot let a peer that sent its head and stalls park the thread — `total_timeout_ms` ends with the head by design (first user: `acme`). Test against a peer that sends a head and goes silent.

- **2026-10-23** — **Fix (performance):** `h1.ContentLengthReader` and `h1.ChunkedReader` (every h1 request/response body, also under `Server.BodyLimit` and `RequestBody.Capped`) refill the connection reader's buffer before serving a read smaller than it. Before, a handler reading a body in small slices (`readSliceShort(&buf)` with a 512-octet `buf`) made one `recv` of that size per call: Zig 0.17's `Reader.stream` hands a request straight to the inner vtable when nothing is buffered. h2 `StreamBody` gets the refilling `readVec` too (a lock pair per small read before). Regression tests count the source's reads (negative control: they fail without the fix). No API change.

- **2026-10-20** — **CONSUMER-VISIBLE (behavior change, security):** `Client.request` now
  refuses a redirect hop from `https://` to `http://` with `error.RedirectRefused`, before the
  `http://` target is dialed. New `RequestOptions.allow_https_to_http_redirect` (default
  `false`) restores the old behavior (that of Go `net/http`, curl `-L`, Python `requests`).
  Credentials were already stripped on that hop; the response body and a replayed 307/308
  request body were not protected. `requestPlain` is unchanged (it refuses `https://` on every
  hop). Audit 2026-10-19 S4, owner decision 2026-10-20.

- **2026-10-19** — **Fix:** (audit S11) two low-severity fixes, each with a regression test. (1) `redirectLocation` / `ResponseWriter.redirect`: a location that a browser reads as `//host` after dropping leading C0 controls/spaces and tab/CR/LF (`/<TAB>/evil.example`, `<0x01>//evil.example`) passed through unchanged (Go's `url.Parse` rejects it, so it counted as "absolute"); it is now `error.InvalidLocation`, like `/\evil`. A literal `//host` is still passed (the caller's explicit choice). **BEHAVIOURAL:** those inputs were accepted before. (2) `range.applyBounded`: the byte-sum guard added with `+=`; 16 ranges over a total near 2^64 wrapped (ReleaseFast) or panicked (safe modes); it saturates now.

- **2026-10-19** — **Fix:** (audit O1) four h1 defects, each with a regression test. (1) `h1.ChunkedReader`: a failure is now final -- every later read repeats `error.ReadFailed`. Before, the reader resumed parsing behind the refused line, so after a handler `try`-propagated a body error into the automatic 500 the post-response drain decoded on (`40 \r\n0\r\n\r\nGET /x …` served `/x` as a pipelined request a front end had read as chunk data): request smuggling, also through `proxy` (its body relay fails the same way). (2) `h1.ChunkedReader`: a trailer field line ended by a bare LF is `malformed_chunk` (the head reader already refused it); accepted, `0\r\nX\n\r\n` ended the body where a CRLF-only parser is still in the trailer section. (3) `Server` h1: two `Content-Encoding` lines are one coding list and answer 415, as h2 already did; only the first line was read, so `identity` + `br` reached the handler as opaque coded bytes and `gzip` + `gzip` still gzipped once. (4) `Server.BodyLimit`: a body ending exactly at the cap is no longer refused when the reader's probe first reports no progress (a discard of 0 is asked again, as `RequestBody.Capped` does). **BEHAVIOURAL:** (2) and (3) refuse requests that were accepted before.

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0. `std.ascii.indexOfIgnoreCase` -> `findIgnoreCase` (Server.zig, gzip_interop.zig); `problem.write` and `Method.fromToken` iterate `field_names`/`field_values`; `gzip.initCompress`'s layout tripwire reads `@typeInfo(flate.Compress).@"struct".field_names` (std's field list is unchanged in 0.17); two chunked-body tests make their `chunk` constant `comptime`. SILENT: `Reader.allocRemaining(.limited(n))` now accepts exactly `n` bytes (0.16 failed at `n`), so `form.readBody` passes `cap` instead of `cap +| 1` (same accepted sizes as before); `Response.readAllAlloc` and the h2 proxy body cap now accept exactly `max_len` bytes, as their docs say (was one less).
- **2026-10-18** — **Constant time, HPACK:** the encoder sends `authorization`, `proxy-authorization` and a `cookie` under 20 octets never-indexed by default (nghttp2's policy plus the proxy credential; `Encoder.Options.default_sensitive = false` restores indexing, as in Go's x/net/http2). A `sensitive` field's value now goes as raw octets even under `.auto`, because the Huffman encoder indexes its code table by each octet. Its name index is found by name alone, so the value never picks a hash bucket. Wire change: a repeated `Authorization` on one connection is no longer a 1-octet table hit, and a credential is sent ~25 % longer than its Huffman form. The decoder still walks what the peer Huffman-coded (documented).
- **2026-10-18** — **Constant time, h1:** `isValidFieldValue` (every header value the client sends and the server and h2 paths accept) no longer indexes a 256-entry table by each byte. It uses 16-byte vectors plus overlapping SWAR words, and the path is chosen by the public length only. It is 1.5–7× faster than the table from 5 octets up and ~4 cycles slower below that (standalone A/B, ReleaseFast). A test checks every byte at every position for lengths 0–47 against the RFC 9110 rule.
- **2026-10-18** — Backlog: header-value table and HPACK Huffman over credential headers are not constant-time (owner decision; pre-tag sweep).
- **2026-10-18** — **Constant time:** `basicAuth` and `basicAuthHeader` use the constant-time `b64ct` module (new dep) instead of `std.base64.standard`: the Basic credentials carry the client password, and std's codec indexes its alphabet/decode table by each secret character. Results and the `null`/error returns are unchanged. Same for the outbound proxy credentials in `client_proxy.zig`: `Proxy-Authorization` base64 via `b64ct`, the `%XX` userinfo decode via a branch-free hex nibble (technique of `sessions/src/idhex.zig`, local copy), and the decoded password buffers are zeroed after use. The `secret-api-ok` note on `basicAuthHeader` stays (it excuses the missing burn, not the codec).
- **2026-10-17** — sizeprobe: wires the root build's `zl_options` into its by-path `rsa` (`-Dprofile`, `-Drsa-max-modulus-bits`), so the probe measures a consumer's size profile too. Tool only.
- **2026-10-17** — `error_headers`: the cap (`max_error_headers`, now 32) counts usable entries only — skipped ones no longer use slots; connection-specific headers HTTP/2 forbids (`keep-alive`, `upgrade`, `proxy-connection`, `te`) are skipped; `usableErrorHeaders` is an iterator.

- **2026-10-17** — ADDED: `Options.error_headers` (and `StreamOptions` / `h2_server.Options`): headers on every response the server writes itself — its 4xx/5xx answers and the 500 that replaces a failed handler's response, h1 and h2 — so security headers reach them too (`security-headers` `SecurityHeaders.staticHeaders`). Managed/invalid entries are skipped; `max_error_headers` = 16; `errorHeaderUsable`.
- **2026-10-17** — **BEHAVIOURAL, not breaking:** `application/openmetrics-text` is on the default gzip allowlist (`Compression.content_types`), so a `metrics` OpenMetrics scrape is compressed like a text-format one (promhttp gzips both).
- **2026-10-17** — New public `writeHtmlEscaped` (re-export of the helper `http.Redirect` already used), so `staticfiles` stops carrying its own copy.
- **2026-10-17** — `If-Modified-Since`/`If-Unmodified-Since` date parsing (`conditional.zig`) uses `datefmt.daysInMonth`/`ymdToEpochDay` instead of its own copies of the civil-calendar helpers. No behaviour change (same Hinnant algorithm; the HTTP-date grammar stays here).
- **2026-10-12** — **Go's `ServeContent`, `DetectContentType`, `CrossOriginProtection` and
  `ServeTLS`'s protocol choice, additive.** `http.serveContent(req, rw, bytes, opts)` answers an
  in-memory representation the way `ServeContent` does (preconditions, `If-Range`, single and
  multipart ranges, a range set larger than the body served whole, sniffed or given
  `Content-Type`, exact `Content-Length`, HEAD). `http.detectContentType` is the WHATWG MIME
  Sniffing algorithm with Go's result strings (`http.sniff`). `http.CrossOriginProtection` is Go
  1.25's token-free CSRF guard (`check`, `deny`, trusted origins, a bypass predicate in place of
  `ServeMux` patterns; `http.validateOrigin`). `http.serveByAlpn` hands a TLS-terminated connection
  to the h2 or the h1 loop by its ALPN result. New Go oracle areas `sniff` and `crossorigin`; the
  `serve` area also runs through `serveContent`. New fuzz harness `http-sniff`.

- **2026-10-12** — **Client: HTTP/1.1 response trailers, Go's `Response.Trailer` on h1 too,
  additive.** A chunked body's trailer section was read and discarded; `Response.trailer(name)`
  now answers it once the body is read to its end, as it already did over h2. The section is
  captured in what `max_head_bytes` leaves after the head (no new memory); lines past it are
  dropped, still read off the wire, and flagged by the new `Response.trailersTruncated()`.

- **2026-10-12** — **`http.httptest`: Go's `httptest.ResponseRecorder`, socket-free (S2 survey
  R10), additive.** `httptest.record(gpa, opts, wire, .{})` serves canned request bytes through
  `Server.serveStream` and returns a `Recording`: every response parsed (status, head, decoded
  body, trailers, its raw bytes, `complete`), `only()` for the one-request case, `tunnel` for the
  bytes after a 101 or a CONNECT 2xx. Output bounded by `Config.max_output_bytes`
  (`error.OutputTooLarge`).

- **2026-10-12** — **Every method token reaches the handler, Go's `Request.Method` (S2 survey R9).
  BREAKING (enum):** `http.Method` gains `.connect`, `.trace` and `.other` — an exhaustive
  `switch` over it needs the new arms (every in-repo one had an `else`). An unknown method is no
  longer 501 on h1 or h2: it is `.other`, named by the new `Server.Request.method_token` /
  `methodName()`; `Method.fromToken`. h1 CONNECT in authority-form (`CONNECT host:port`, no Host
  needed, `path` empty) and the new `ResponseWriter.tunnel(status)`: a 2xx without framing headers,
  then `Request.upgraded` is the connection (Go `Hijack`). Authority-form for any other method,
  `CONNECT *`, a path or userinfo in the authority: 400. h2 CONNECT: 501. Client:
  `RequestOptions.method_token` sends `.other` (h1 and h2); `.connect` and a token on a standard
  method are `InvalidHeader`. `h2_client` options and `h2_upstream.RequestParts` carry
  `method_token`. Reverse proxy: relays an extension method, answers CONNECT 501
  (`ForwardError.MethodNotSupported`). New fuzz harness `http-server-dispatch`.

- **2026-10-12** — **Client: HTTP/2 over TLS by ALPN, Go's `Transport` with `ForceAttemptHTTP2`
  (S2 survey R8), opt-in, additive.** `Client.Options.http2 = .alpn()` (null, the default, offers
  no ALPN and links no h2 code): every `https://` dial offers `h2` and `http/1.1`, and where the
  server picks h2, `request`, redirects, `requestStreaming`, `decompress`, the cookie jar,
  `max_conns_per_host` and the timeouts run over it with the same header rules as HTTP/1.1. New
  `Client.Proto` / `Response.proto()` (`.text()` = Go's `HTTP/2.0`), `Response.trailer` (the h2
  trailer section, after the body's end), `error.StreamReset`. A body left unread resets its
  stream; the connection is pooled. One exchange per connection — no multiplexing yet (SPEC
  Backlog). A request asking to upgrade always goes over HTTP/1.1. A response field that is not a
  lowercase token, or carries a byte HTTP/1.1 cannot, is `error.MalformedResponse`. `h2_client`:
  `Session.unreadLen`. Interop lane: phase `alpn` (Go net/http over TLS, needs `go`).

- **2026-10-12** — **Fix, `h2.Connection` (client and server): frames in flight for a stream we
  reset stalled the connection.** DATA for a stream we had reset was answered with one more
  RST_STREAM per frame, and its connection-window charge was never given back: one abandoned h2
  response shut the connection window for every other stream, until the peer's stall timeout cut
  the connection. Now, per RFC 9113 §5.1 and §6.9, frames for the last 32 streams we reset
  (`sendRstStream`, or a stream error answered after `recoverStreamError`) are ignored. A trailer
  block on such a stream is still HPACK-decoded, so the shared table stays in step. DATA that is
  thrown away on any path is credited back with a connection WINDOW_UPDATE at once. h2spec stays
  145/145.

- **2026-10-12** — **Client: `pool.max_conns_per_host`, Go's `Transport.MaxConnsPerHost` (S2 survey
  R8b), additive.** 0 (default) = unlimited as before. Set, an origin's h1 connections — dialing,
  in use and idle, with pooling on or off — stay at or under the cap: a request at the cap takes a
  connection released to the pool or dials once one closes, waiting at most `total_timeout_ms`
  (`error.Timeout`). An upgraded (`101`) connection counts until `Response.deinit`; h2 sessions
  are not counted. Held to Go by the oracle area `max_conns`.

- **2026-10-12** — **Client: transparent gzip, Go's default `Transport` behaviour (S2 survey R8a),
  opt-in, additive.** `Client.Options.decompress = .gzip(max_bytes)` (null, the default, keeps
  `Accept-Encoding: identity` and links no decoder): a request without a caller `Accept-Encoding` or `Range`, not HEAD,
  asks for gzip, and a `Content-Encoding: gzip` answer that may have a body is decoded —
  `Response.reader` yields the plain bytes, `Response.header` no longer shows `Content-Encoding`/
  `Content-Length`, `Response.uncompressed` is set. Every member's CRC-32/ISIZE is checked and
  concatenated members are decoded; a corrupt, cut or trailing-garbage body reads as the new
  `error.CorruptGzip`, a body past the cap as `error.BodyTooLarge`. `requestStreaming`'s `Upload`,
  `getAlloc`, `getToFile` decode too. Doc fix, `gzip.skipGzipHeader`: Go's reader does check the
  header CRC-16 (FHCRC), which this one skips. Fix, `sizeprobe/build.zig`: it no longer built
  (tlsclient and x509 had gained `p256`), so `check-http-sizeprobe` failed on any run.

- **2026-10-12** — **Reverse proxy: Go's `ReverseProxy` hooks, streaming flush, Upgrade passthrough
  (S2 survey R7); fixes.** `proxy.Config.rewrite` / `modify_response` / `error_handler` with
  `ProxyRequest` (backend, path, query, `headers`, `setXForwarded`), `ProxyResponse` (status, `rw`,
  body), `Failure` and `ForwardError`; with `rewrite` set the client's `Forwarded`/`X-Forwarded-*`
  are removed and only `setXForwarded` adds them (Go's `Rewrite` rule). `Config.flush` (`Flush.auto`
  = Go: SSE and undeclared-length responses flushed per read; `.immediate`). A request asking for an
  upgrade (WebSocket, …) is carried to an h1 backend and the connections spliced after its `101`.
  New in `Server`: `Request.upgraded(rw)` / `Upgraded` (Go `Hijack`: the connection after a 101,
  HTTP timeouts lifted). New in `Client`: a caller's `Connection: Upgrade` + `Upgrade` are sent
  (they used to be dropped), `Response.upgraded()` / `Upgraded`. **Fix, `proxy`:** a streaming
  response (SSE, chunked) used to wait in the writer's buffer until it filled or ended; a client's
  own `X-Forwarded-Proto`/`X-Forwarded-Host` used to ride in front of the proxy's (a backend
  reading the first line took the client's claim). **Behaviour change, `proxy`:** gateway failures
  now `reset` the response before answering (they did only for unrelayable headers).

- **2026-10-12** — **Request forms, Go's `ParseForm`/`FormValue` family (S2 survey R4), additive;
  fix in `multipart`.** New `http.form`: `Form.parse(arena, req, limits)` reads the query, an
  urlencoded body (POST/PUT/PATCH) or a multipart body (any method) by Go's rules and precedence,
  with `value`/`postValue`/`values`/`file` and a `malformed` flag where Go's `ParseForm` returns an
  error; `form.encode`/`encodeAlloc`/`escape` write a form body as Go's `Values.Encode`/`QueryEscape`.
  New `body.checkMediaType` (Go's strict `mime.ParseMediaType` verdict). **Fix, `multipart`:** a
  `Content-Disposition` with a valueless or unterminated parameter now loses its `name`/`filename`
  (Go reads no parameters from it; we used to take the name), and one repeating a parameter with
  the same value keeps them (Go accepts it; we used to drop them).

- **2026-10-12** — **Graceful shutdown, Go's `Shutdown`/`Close` (S2 survey R1), additive.**
  `Server.shutdownGraceful(timeout_ms)` (idle connections closed, requests in flight finished with
  `Connection: close`, HTTP/2 GOAWAY NO_ERROR and its open streams finished; `error.DeadlineExceeded`
  when connections outlive the timeout), `Server.close`, `isDraining`, `setKeepAlivesEnabled`,
  `registerOnShutdown`. `Server.Deadlines` (R2, unreleased) is now `Server.ConnControl` and
  `StreamOptions.deadlines` is `StreamOptions.control`. **Fix, h2:** a stream opened above the
  last-stream-id of a GOAWAY we sent is refused (REFUSED_STREAM, §6.8); it used to be served,
  so a peer could hold a closing connection open. `shutdown()` keeps its meaning (stop accepting).

- **2026-10-12** — **Go's server timeouts (S2 survey R2).** New `Options.read_header_timeout_ms` (Go
  `ReadHeaderTimeout`), `idle_timeout_ms` (Go `IdleTimeout`) and `response_timeout_ms` (Go
  `WriteTimeout`), all absolute and off by default; `Request.setReadDeadline` / `setWriteDeadline`
  (Go `ResponseController`) for a handler that needs more or less time; `StreamOptions.deadlines` /
  `Server.Deadlines` carry them (null socket-free). **Behaviour change:** `request_timeout_ms` now
  starts at the request's first byte instead of before the keep-alive wait, as Go's `ReadTimeout`
  does. The wait is still bounded by `read_timeout_ms` (10 s default) or `idle_timeout_ms`; a server
  that relied on `request_timeout_ms` to close idle connections sooner than `read_timeout_ms` should
  set `idle_timeout_ms`.

- **2026-10-12** — **`on_error` failure observer (Go `ErrorLog`, S2 survey R5), additive.**
  `Server.Options.on_error` / `StreamOptions.on_error` / `h2_server.Options.on_error` with
  `Server.ErrorKind` (`handler_failed` with the handler's error, `request_refused` with the status
  answered, `server_failed`, `accept_failed`). h1 and h2 report the same request the same way (a body
  over a cap is `request_refused` 413 on both). Null by default: nothing changes for existing callers.

- **2026-10-12** — **Handler helpers at Go parity (S2 survey R3), additive.** `ResponseWriter.addHeader`
  / `getHeader` / `delHeader` (Go `Header.Add/Get/Del`), `redirect` (Go `http.Redirect`: relative
  locations joined to the request path and cleaned as `path.Clean`, non-ASCII percent-encoded in the
  header, the HTML body on GET; stricter than Go: a location resolving to `/\host` is
  `error.InvalidLocation`), `writeError` / `notFound` (Go `http.Error`/`NotFound`),
  `Request.headerAll` (Go `Header.Values`), `Request.basicAuth` + `http.basicAuth` /
  `http.basicAuthHeader` (Go `BasicAuth`/`SetBasicAuth`), `Server.BodyLimit` (Go `MaxBytesReader`).
  New Go oracle area `helpers` (`tools/go_oracle/helpers.go`), new fuzz harness `http-helpers`.

- **2026-10-12** — **Behaviour change + source break, Go parity (S2 survey R6).** (1) `multipart`: a
  `Content-Disposition` that names any parameter twice (case-insensitive) is dropped as a whole — the
  part has no `name`/`filename` — as Go's `mime.ParseMediaType` refuses it; two parsers can no longer
  read two field names out of `name="email"; name="admin"`. A form that sent such a header now loses
  that field's name. (2) `multipart`: a quoted `name`/`filename` has its quoted-pairs unescaped
  (`name="a\"b"` → `a"b`; a backslash before a non-tspecial stays, as in Go). It is done in place, so
  **`multipart.parse` takes `source: []u8`** (was `[]const u8`); a caller with a read-only buffer
  copies it first. The streaming `Reader` is unchanged for callers. New
  `body.ContentType.paramUnescaped(name, out)`. (3) server: an HTTP/1.0 request with `Connection:
  keep-alive` keeps the connection (RFC 9112 §9.3), and the response says `Connection: keep-alive`;
  a body with no known length still closes. Docs: the client cookie jar, `addSetCookie` and the lazy
  `100-continue` were described as missing/eager; corrected.

- **2026-10-11** — fix: a truncated gzip request body (inbound decoding, opt-in via `max_decompressed_request_bytes`) no longer aborts the process. std 0.16's `flate.Decompress` hits `unreachable` when its input ends inside a block — any proper prefix did it. The decoder now reads the body and then zeros (`gzip.PaddedSource`), and `GunzipBody` refuses (500, as for any undecodable body) a read whose decoding used a byte past the body, withholding its bytes; a body missing only (part of) its trailer is refused too, also with `verify_inbound_trailer` off. h1 and h2. `DecodeScratch` grows by 1 KiB (`DecodeScratch.start`).
- **2026-10-11** — perf: `gzip.initCompress` resets the 64 KiB deflate hash head with a volatile 32-byte vector loop instead of `@splat`, which Zig 0.16 lowered to its byte-wise compiler_rt memset (~16 % of a websocket permessage-deflate message's compression). State is byte-identical to std's `Compress.init` (existing field-by-field test).
- **2026-10-10** — Comparative benchmark `tools/bench.zig` (`zig build bench-http`, kept instrument kind 3): card Performance 0.13–0.32× Go net/http, measured on a quiet host. Tooling only, no code change.

- **2026-10-09** — tests: deterministic fuzz driver `HTTP_FUZZ` over the existing harnesses (range, content-type,
  urlencoded, h1 request/response head and chunked, multipart parse/stream, hpack block/huffman, h2 parseFrame/recv).

- **2026-10-09** — **Fix, https dial: no copy of the TLS session keys on the dead stack.** The dial
  now uses `tlsclient.Client.initInto`, which writes the established session (application traffic
  keys) straight into the connection; `init`'s by-value return left a copy in dead frames
  (tlsclient stack probe). No API or behaviour change.

- **2026-10-07** — **Fix (behaviour change), `h1.ChunkedReader` reads chunk extensions.** Everything
  after the first `;` on a chunk-size line used to pass unread, so a bare CR, a control byte or an
  unterminated quoted-string inside an extension decoded clean -- room for a parser in front to read
  the same line differently. The rest of the line must now be RFC 9112 §7.1.1 `chunk-ext` (token
  names, token or quoted-string values, BWS inside), or the body fails `malformed_chunk`.
  Whitespace between the size and the first `;` stays refused, as Go's server refuses it (go oracle
  `chunk-ext-ws` agrees). Extensions are still ignored once valid.

- **2026-10-06** — The CPython / sseclient-py / httpx-sse anchors moved out of the module (CONVENTIONS §9:
  a module spawns no foreign toolchain — `check-module-purity` was red on `main` from `7af4c581`):
  they are now `zig build interop-http -- --phase problem|sse` (`tools/oracles.zig`), which freeze what
  the oracles accepted into `src/problem_oracle_vectors.zig` / `src/sse_oracle_vectors.zig`; the module
  replays those bytes (`src/problem_oracle.zig`, `src/sse_oracle.zig`) with no Python. The LIVE gzip
  test keeps curl and gzip(1) (peers, not toolchains) and drops its CPython decoder. Tests only.
- **2026-10-06** — **Evidence MIXED → EXTERNAL.** SSE gained a LIVE anchor (`src/sse_interop.zig`: our
  server's event stream, fetched by curl, dispatched by sseclient-py and httpx-sse and held to the
  WHATWG §9.2.6 parsing rules over 27 events — CR/CRLF normalisation, leading spaces, NUL, 10 KiB
  data, sticky ids, retry; no defect; httpx-sse's dispatch of comment-only blocks listed as its
  own departure). With the conneg, gzip, problem and reverse-proxy anchors above, no path of the
  module is judged by itself alone any more.
- **2026-10-06** — **`reasonPhrase` covers the IANA HTTP Status Code Registry**, found by the new LIVE
  CPython check of `problem` (`src/problem_interop.zig`: 625 documents `json.loads`-parsed with
  RFC 9457 member types, `detail` decoded exactly as CPython's `decode("utf-8", "replace")` across
  Unicode table 3-8 / overlongs / surrogates / every C0 control / 600 random byte strings — no
  defect there; teeth: CPython must refuse a raw control character and raw invalid UTF-8). 21 codes
  had no phrase, six of them RFC 9110's own (203, 205, 300, 305, 402, 407): their status line went
  out as `HTTP/1.1 402 ` and an `about:blank` problem carried no `title`. **BEHAVIOURAL:** those
  status lines now carry the registry phrase. 418 and 510 stay phrase-less (registry: unused /
  obsoleted).
- **2026-10-06** — **`proxy`, from the Go oracle's new `rproxy` area** (37 cases: Go's
  `httputil.ReverseProxy` and `ProxyHandler` between a raw client and a raw backend; what reaches
  the backend and what reaches the client compared after normalisation). **BEHAVIOURAL fixes:**
  (1) a repeated backend response field kept only its LAST line (`setHeader` replaces by name) —
  two `Set-Cookie` lines reached the client as one; now `Set-Cookie` lines are relayed each
  (`addSetCookie`) and other repeated fields joined with commas, on the h1 and h2 paths;
  (2) only the first `Connection` line was honoured, so a field named in a second one leaked
  through (both directions); (3) the client's `X-Forwarded-For` line was forwarded AND folded into
  the new chain (two fields upstream), and only its first line was folded; now every line joins
  the one chain; (4) an `X-Forwarded-For` the client listed in `Connection` still seeded the chain.
  Judged divergences: no `TE: trailers` upstream (this proxy relays no trailers), every `Proxy-*`
  dropped.
- **2026-10-06** — **`conneg`, from a new Werkzeug + python-mimeparse oracle** (`src/conneg_oracle.zig`,
  `tools/conneg_oracle/gen.py`; 66 Accept, 20 Accept-Language, 18 Accept-Encoding cases, every
  divergence judged against RFC 9110). **BEHAVIOURAL:** (1) a comma inside a quoted-string parameter
  value no longer ends an `Accept` element (`foo="a,b"` was split in two); (2) a media range's
  parameters must be on the offer — `text/html;level=1` no longer admits a bare `text/html`, and a
  range with parameters outranks the same range without (`MediaRange.specificity` can now return 3),
  exactly RFC 9110 §12.5.1's example table; offers may carry parameters; (3) `*/subtype` is refused as
  a media range. No in-repo or known consumer negotiates media types (the web-server consumer uses `encodingQuality` only).
  `body.indexOfUnquoted` is now public. Gzip responses gained a LIVE anchor
  (`src/gzip_interop.zig`: curl/zlib, gzip(1), CPython decode levels 1/6/9 on HTTP/1.1 and h2c, and
  refuse a flipped CRC-32 or ISIZE).

- **2026-10-05** — **Client cookie jar seam** (`Options.cookie_jar`, `Client.CookieJar`, Go's
  `http.CookieJar` shape): the jar is asked for every request's cookies and handed every response
  head, redirect hops included (a session cookie set on a 302 rides the next hop); a caller's own
  `Cookie` header is kept and the jar's cookies appended to it in one field. `cookies.Jar` is the
  implementation (in the `cookies` module, which depends on this one). Default: none.
- **2026-10-05** — **Client outbound proxy** (`Options.proxy`, `Client.Proxy`, `Proxy.fromEnviron`):
  `http://` through a forwarding proxy in absolute form, `https://` through a `CONNECT` tunnel, Basic
  `Proxy-Authorization` from the proxy URL's userinfo, Go's `ProxyFromEnvironment` selection rules
  (checked against Go by the oracle's new `proxy` area, 63 cases). New `Error` members `BadProxy`
  and `ProxyRefused` -- an exhaustive `switch` over `Client.Error` needs the two arms. Default
  unchanged: no proxy.
- **2026-10-05** — **Client, from the Go oracle's new `client` area** (64 responses against Go's
  `http.Transport`; `src/go_oracle.zig`). **BEHAVIOURAL, not breaking:**
  - `Client` refuses (`error.MalformedResponse`) a response whose `Transfer-Encoding` is not the sole
    `chunked` on one field line (`gzip, chunked`, `chunked, gzip`, `chunked, chunked`, two field
    lines, `identity`, unknown codings), and any HTTP/1.0 response with `Transfer-Encoding` (RFC 9112
    §6.1/§6.3). It used to frame `chunked`-anywhere as chunked and hand over a body still coded,
    and to decode chunked on HTTP/1.0 -- a desync shape for anything that relays it (`proxy`).
  - `Client` unfolds obs-fold in a response head instead of refusing it (RFC 9112 §5.2: a user agent
    MUST replace it with SP). New `h1.unfoldObsFold` (in place, length-preserving); the server side
    still refuses obs-fold in requests.
  - `h1.ResponseHead`: new `has_transfer_encoding`; `chunked` now means the sole token on the only
    line, as in `RequestHead`.
- **2026-10-05** — Go's standard library as a differential oracle (`tools/go_oracle/`, replayed by
  `src/go_oracle.zig`; `zig build interop-http -- --phase go` re-takes it). Fixes it found:
  - **h1, request smuggling:** `Transfer-Encoding` over two field lines is the same list as on one
    line (RFC 9110 §5.3) and is now refused the same way; `gzip` + `chunked` on separate lines used
    to be framed as chunked.
  - **h1:** an HTTP/1.0 request with `Transfer-Encoding` is answered 400 (RFC 9112 §6.1: faulty
    framing) instead of being decoded as chunked.
  - **conditional:** entity-tag lists split between tags, not on every comma (a comma is a legal
    opaque-tag byte); `If-Match: "x,"v1"` no longer matches `"v1"`.
  - **conditional:** `*` asks whether the representation exists. New `Validators.exists` (default:
    a validator was given) -- a resource with only `last_modified` now passes `If-Match: *` and
    fails `If-None-Match: *`; `.{}` still means "does not exist". **Behaviour change** for callers
    that pass only `last_modified`.
  - **conditional:** HTTP-dates check the month's length (`31 Feb` was 2 March).
  - **multipart (both `parse` and `Reader`):** a part header line that is not `token ":" value`
    (no colon, a folded continuation, whitespace before the colon) refuses the body with
    `MalformedBody`; it used to be skipped, so a folded `Content-Disposition` lost its `name`.
    **Behaviour change** for senders that fold part headers (no browser does).

- **2026-10-04** — Fix (h2, found by h2spec 3.8/1 + 7/1): after a client's GOAWAY the session now
  answers with its own GOAWAY(NO_ERROR) once the client's streams are served (RFC 9113 §6.8), and
  `Server` closes h2c connections lingering (write side shut, at most 64 KiB of further input read
  and dropped, then close). Before, a client that sent anything after its GOAWAY got a TCP reset,
  which can discard frames it had not read yet. `h2_server.serveStream` callers own their transport
  and its close; the doc now says to linger the same way. New `tools/interop.zig`: h2spec against
  the shared h1/h2c `Server` and against `serveStream` alone, 145/145 both.

- **2026-10-01** — **The two `live:` tests left `test-http` for `tools/live.zig` (`zig build
  live-http`).** A GET of https://example.com and a plaintext request that may redirect. Without a
  route to the internet both timed out and SKIPPED, so `test-http` was green while doing less —
  measured in a private network namespace, where they were the only difference in 631 tests.
  `check-interop` compiles the program; no lane runs it (`CONVENTIONS.md` §9, as `dns` did on
  2026-09-09).
- **2026-10-01** — **Fix: `h2_upstream.Pool` waits on its session and dial locks through the
  `Io`.** They are held across socket I/O (`awaitResponse`, a send, a dial) and were
  thread-yielding spinlocks: under an `Io` that runs several tasks on one thread a waiter never
  let the suspended holder run again. They are now `std.Io.Mutex` (the pool's `Client` always has
  an `Io`). Found by the spinlock audit that followed the simio kv pilot.
- **2026-10-01** — **Server timeouts are enforced through `std.Io`, not `poll(2)`.** The
  read/write stall timeouts and the request/connection deadlines used to `poll` the raw socket
  and read `clock_gettime` before every refill and write: invisible to any `Io` but the OS one
  (under a simulator the poll saw an invalid descriptor and the server ran with no timeouts at
  all), and not a cancelation point. Now each blocking read or write arms an atomic deadline and
  one `Reaper` task per `serve` shuts down the sockets whose deadline passed, at most one tick
  late (a tenth of the shortest timeout, 1..100 ms). One `poll` syscall per refill and per write
  is gone; the price is one task per server. An `Io` without concurrency serves without timeouts
  (it already served such connections inline). New tests: the reaper's sweep (expired vs. not
  yet), a stalled write, and an integration test for `write_timeout_ms`, which had none. Piloted
  under simio (`simio/src/pilots/http.zig`). Behavioural edge: a timeout now fires up to one tick
  later than its nominal value.
- **2026-09-30** — **h2: a stream's `ResponseWriter` lives in the stream's arena, not on the
  serving task's stack.** `Session.serveJob` built it with `init` (return by value), so its frame
  held the ~6 KB writer (`header_buf` alone is 4 KiB) twice -- the local and the temporary it was
  copied from -- and was 15,064 bytes. It is now cut from the front of the per-stream slab the
  scratch buffers already come from (no extra allocation) and initialised in place (`initAt`);
  the frame is 2,664 bytes. On a fiber-per-connection server every connection kept the stack
  pages that frame had touched, dead between requests: measured in the web-server consumer's h2 saturation lane,
  anon memory 49.2 -> 37.4 KiB per connection, requests/s +15.6 % (cycles/request -13 %, the
  6 KB copy and its cache footprint gone). No API change.

- **2026-09-29** — **HPACK encoder: the dynamic-table search is two hash probes, not a scan.**
  `Encoder.findField` compared every dynamic entry's name with `mem.eql` for each field (2.8 % of
  the h2 saturation lane). The encoder's table now keeps two maps, name hash -> newest entry and
  (name, value) hash -> newest entry, keyed by a per-entry sequence number (so §2.3.3 index
  shifts and evictions need no re-numbering); a hit is verified against the entry's bytes and a
  64-bit collision falls back to the old scan. The chosen indices, and so the encoded bytes,
  are identical: exact match in the static table first, else the newest dynamic exact match,
  name index = the static one, else the newest dynamic entry with that name. The decoder's table
  is not indexed. No API change. Pinned by a differential test that keeps the old `findField` and
  `encodeField` as oracles over random field sequences (evictions, table-size updates, sensitive
  fields, Huffman on/off) and compares indices, table state and encoded bytes.

- **2026-09-29** — **h2 DATA of 2 KiB or more is written to the connection's writer uncopied.**
  New `h2.Connection.writeData(w, stream_id, data, end_stream)`: `sendData`'s checks, frame
  split and flow-control/state accounting (one shared implementation), with each frame written
  to a `std.Io.Writer` as its 9-octet header followed by the caller's own slice instead of being
  appended to a list. `h2_server` uses it for a DATA payload of `direct_data_min` (2 KiB) or
  more, after spilling the staged `wire` into the writer in the same critical section, so frame
  order is unchanged; smaller payloads are staged as before. Frames on the wire are identical;
  what changes is one `memcpy` of the payload fewer (the copy into `wire`), and over a buffered
  TLS writer the payload now reaches the record body from the handler's bytes directly.

- **2026-09-29** — **h2 decodes a gzip request body, as h1 does.** `h2_server.Options` gained
  `max_decompressed_request_bytes` and `verify_inbound_trailer` (same meaning as on
  `Server.Options`, which `connMain` now forwards to h2c): a `Content-Encoding: gzip` (or
  `x-gzip`) request body reaches the handler's `req.reader()` decompressed through the same
  `Server.GunzipBody`, buffered and `stream_request` bodies alike, with the same cap (over it:
  413) and the same optional trailer check. Every other coding is still 415. The decoder's
  ~68 KiB of working memory comes from the stream's arena, only for a gzip request, and is zeroed
  after it. Behaviour change for a `Server` with decoding on: the gzip request h2 answered 415
  since the entry below is now decoded, as h1 always did.

- **2026-09-29** — **h2 refuses a request `Content-Encoding` it cannot decode, as h1 does.**
  `h2_server` never looked at the request's `Content-Encoding`: a gzip PUT was a 415 on h1 and
  reached the handler over h2 as the compressed bytes with the header attached — two protocol
  front-ends, two meanings for the same request (found from the web-server consumer, research register H9). Now any
  non-identity coding, a coding list, or two `content-encoding` fields answer 415 before the
  handler. h2 decodes nothing inbound, so `gzip` is refused there even where h1 would decode it
  (`max_decompressed_request_bytes`) — a refusal, never opaque bytes. Behaviour change for a
  client that sent compressed bodies over h2.

- **2026-09-28** — **Inbound gzip trailer verification, opt-in.** `Options.verify_inbound_trailer`
  (mirrored on `StreamOptions`, off by default): checks the RFC 1952 trailer's CRC-32 and ISIZE of
  a decompressed request body against the plain bytes actually produced, failing the body read on
  a mismatch or a truncated trailer. std's `flate.Decompress` reads the trailer but never compares
  it, so a corrupt-trailer body was accepted before this as long as the deflate stream itself
  parsed — zlib, Go's `compress/gzip` and Python's `gzip` all refuse it. When on,
  `Server.GunzipBody` decodes `.raw` deflate instead of `.gzip` and parses the header itself
  (`gzip.skipGzipHeader` — FEXTRA/FNAME/FCOMMENT/FHCRC skipped in RFC order, a reserved FLG bit or
  bad magic/CM refused) and checks the trailer once decoding ends (`gzip.checkTrailer`), CRCing the
  plain bytes with the same `crc32` module the encoder side already uses. A behaviour change
  (refuses bodies accepted before), hence off by default; no dedicated status for the refusal — it
  falls through to the same generic 500 any other undecodable body already got. Additive.

- **2026-09-28** — **Faster gzip, same bytes.** Response compression now runs std's deflate in
  its `.raw` container and writes the gzip header and CRC-32/ISIZE trailer itself
  (`Scratch.begin` / `Scratch.finish`, new), with the CRC from the new `crc32` module instead of
  std's bytewise CRC (~14 % of deflate time at 16 KiB). The output is byte-identical to the old
  `.gzip`-container encoder (tested over inputs, levels and write patterns). `Scratch` gains a
  `member` field; code that drove `scratch.compress` with `initCompress(…, .gzip, …)` directly
  still works unchanged. New dependency: `crc32`. The inbound decoder is untouched: std's
  `flate.Decompress` never verified the gzip CRC, so there was nothing to speed up there.

- **2026-09-28** — **Fix: `Options.inline_blocking` now keeps name resolution on the calling
  thread too** (found by the web-server consumer). std's `HostName.connect` starts the lookup and the connects as
  tasks of the `Io`, so with `std.Io.Threaded` they ran on the pool — outside a per-thread sandbox
  — even with the option set. The client now resolves with `HostName.lookup` directly and tries
  the addresses one after another (no parallel connect in this mode). No API change.
- **2026-09-28** — `Client.loadCaBundle()` (eager CA load), `Client.CaBundle` shared between
  clients via `Options.shared_ca` (borrowed), and `Options.inline_blocking` (blocking phases on
  the calling thread, not the `Io` pool — for per-thread sandboxes; timeouts then only between
  phases). The module doc now warns that those phases run on pool threads. Additive. Wanted by
  the web-server consumer M11.8, which moved `ca_bundle`/`ca_scanned` between clients by hand.

- **2026-09-28** — `ResponseWriter.bodyBytesSent`: body octets on the wire after any content
  coding, without chunk framing (`%b`), for every body mode incl. chunked, compressed and
  until-close; `h1.ChunkedWriter.payload_len` counts chunk payload. Additive. For accesslog and
  metrics, which logged no size for streamed bodies.

- **2026-09-28** — New `http.url`: query-string parameters (`param`, `paramRaw`,
  `QueryIterator`, `decodeComponent`) and strict path percent-decoding (`decodePath` refuses
  `%2F`, `%00` and malformed escapes), over `Request.query`/`.path`, into caller buffers.
  Additive only. Wanted by the web-server consumer, which wrote its own (`src/inputs.zig`).

- **2026-09-27** — **`multipart.Reader`: `multipart/form-data` streamed part by part.** Over a
  `*std.Io.Reader` instead of a whole body in memory: `nextPart` yields the part's `name`,
  `filename`, `content_type` and `headers_raw` (in a caller's `header_buf`, `header_buf_len` for the
  default limits) and a `body` reader that ends at the next delimiter; `nextPart` again skips what
  was left unread. Memory is one header block plus the underlying reader's buffer, which must hold a
  delimiter (`boundary.len + 4`; `init` refuses a boundary it cannot hold, or one RFC 2046 forbids).
  Same grammar, `Limits` and refusals as `parse`, plus `ReadFailed` for the underlying reader
  (`StreamError`); a failed body read sets `Reader.err`. Failures are sticky. `parse` is unchanged.
  Found by the web-server consumer (streamed form uploads, plan M11.5b).
- **2026-09-27** — **h1 answers `Expect: 100-continue` lazily.** The interim `100 Continue` goes
  out on the handler's first `Request.reader()` call, not before the handler runs (Go's
  `expectContinueReader`), so a handler that refuses on its own terms -- a route's smaller body cap,
  auth, a media type -- answers without having invited the body. A handler that never asks for the
  body gets no 100 and its response closes the connection (`Connection: close`): the client may
  still send the body, or may not. No 100 after the final head; none for HTTP/1.0 or a request
  with no body. New `ResponseWriter.initAt` (in-place `init`; the serving loop uses it -- `init`'s
  result went through a 6,192-byte temporary copy once the new state was added). Serving-frame
  budget 16 → 20 KiB: ReleaseSafe measured 16,384 B before (exactly on the line) and 16,400 B after.
  Found by the web-server consumer (per-route body caps, plan M11.5a).
- **2026-09-26** — **`EncoderProvider` negotiates through its own `prefers` pointer; build one with
  `EncoderProvider.init`.** The serving loops called `preferredBy` directly, which linked
  `conneg` into every server that uses them, provider or not -- the web-server consumer's precompressed absence check
  found it in a bare build. The rule is now a field set by `init` (no default: a default value is
  compiled with the type, which the same check caught too). **BREAKING** for a provider built as a
  struct literal an hour after it shipped: add `.prefers = EncoderProvider.preferredBy`, or use
  `init`.

- **2026-09-26** — **The serving loops negotiate a second coding next to gzip: `encoder_provider`.**
  New `Server.EncoderProvider` (a `Content-Encoding` token, `acquire(ctx) ?Encoder`,
  `release(ctx, Encoder)`) as `Options.encoder_provider`, `StreamOptions.encoder_provider` and
  `h2_server.Options.encoder_provider`: `serve`, `serveStream` and h2 pick it per request when
  `Accept-Encoding` gives it at least gzip's q-value (tie → it; absent header → nothing), acquire an
  encoder only for a response past the eligibility gate, fall back to gzip or identity when none is
  free, and release it when the request is over. Rides on `compression` (inert without it). No codec
  is linked here. `ResponseWriter.InitOptions` gains `encoder_provider` and `accept_encoding`, and
  `ResponseWriter.releaseEncoder` for an embedder driving the writer by hand. Not breaking.

- **2026-09-26** — **`ResponseWriter.encoder`: a caller's content-coding in place of gzip.** New
  `Server.Encoder` (a `Content-Encoding` token, `begin(ctx, dst, plain_len) -> *Writer`,
  `finish(ctx)`) and `InitOptions.encoder`: an embedder that negotiated zstd or br itself gets the
  gzip pipeline's gate, chunked framing, length enforcement, weak `ETag` and `Vary` for it. No codec
  is linked here. ⚠ Breaking for code that touched the writer's fields directly:
  `content_encoding_gzip: bool` is now `content_encoding: ?[]const u8`, the `body` tag `.gzip` is
  `.encoded` (accesslog and metrics switch on it; updated), and `init` asserts
  `accept_gzip ⇒ gzip_scratch` instead of `compression ⇒ gzip_scratch`.

- **2026-09-25** — **`h2_server`: the codec's own error answers carry `date` and `server`.** The
  400/413/500/501 an h2 stream gets without reaching a handler went out with `:status`,
  `content-type` and `content-length` only, while h1's (`writeErrorResponse`) carry `Date` and
  `Server` -- RFC 9110 §6.6.1 wants `Date` on a 4xx from a server with a clock. Both now come from
  `Options.now` / `Options.server_name`, as on a handler's answer. Found by an embedder's h1-vs-h2
  differential test.

- **2026-09-25** — **`h2_server`: a handler's waits are cancelable with `Dispatcher.io`.** A handler
  parked for flow-control credit or for more of its request body now returns on its `Io`'s
  cancelation (e.g. an embedder's handler deadline) instead of waiting for the peer or for the
  connection to end. A response already started is ended with `RST_STREAM(CANCEL)` and the
  handler's write fails; a body read fails with `error.ReadFailed`. The connection stays up. The
  session lock and the connection task's own waits stay uncancelable.

- **2026-09-25** — **gzip responses no longer put the deflate state on the stack.** `flate.Compress`
  is ~225 KiB and std's `Compress.init` returns it by value in an error union, so
  `ResponseWriter.beginGzip`'s assignment was a stack temporary: 97 KiB of its frame in ReleaseFast
  (now 88 bytes), and in Debug enough copies to overflow a 512 KiB fiber stack -- an HTTP/2
  response through an embedder's fiber-per-connection server segfaulted inside `Compress.init`. New
  `gzip.initCompress(c, output, buffer, container, opts)` builds it in place (std 0.16's `init`,
  copied; the field list is checked at compile time and a test compares the result with std's
  field by field). API otherwise unchanged.

- **2026-09-25** — **https dials verify the server chain by RFC 5280.** The TLS client is now
  `tlsclient` (std's `std.crypto.tls.Client` with the Certificate-message handling replaced by
  `x509.verifyChain`), not std's own: std checks no basicConstraints (ziglang/zig #35877), so
  anyone holding one valid certificate could impersonate any host to `http.Client` -- and to
  `acme`, which dials through it. A chain std accepted is now refused
  (`error.TlsCertificateNotVerified`) when an issuer is not a CA, a pathLen/keyUsage/
  nameConstraints rule is broken, or the leaf's extKeyUsage excludes serverAuth. API unchanged;
  the plaintext entry points still link no TLS (`check-http-sizeprobe`: 0 crypto symbols after,
  193 before).

- **2026-09-24** — **New `ResponseWriter.upgrade(protocol)`: `101 Switching Protocols` from a
  handler.** `Connection` is a managed header `setHeader` swallows, so no handler could answer an
  HTTP Upgrade before. `upgrade` writes the 101 with `Connection: Upgrade` + `Upgrade: <protocol>`
  (plus the headers already set), flushes, and the h1 loop stops (`.close`) without reading
  another request — the embedder then speaks the new protocol on the same reader, which may
  already hold bytes the client pipelined behind its request. `error.Unsupported` on HTTP/2,
  HTTP/1.0, HEAD, a request with a body and any writer the h1 loop did not build (new
  `InitOptions.upgradable`, default false), leaving the response usable for an ordinary answer;
  `error.InvalidHeader` for a protocol that is not `token ["/" token]`. Additive.

- **2026-09-23** — **New `h2_server.Dispatcher.io`: concurrent h2 handlers on fibers of one
  thread.** Without it the dispatcher mode's session lock and its two waits (flow-control credit,
  the drain before the connection ends) yield-spin, which is right for OS-thread pools and a
  deadlock when the tasks are fibers sharing the connection's thread (a fiber spinning on the lock
  never hands the thread back to the fiber holding it across a socket write). With `io` set the
  lock is a `std.Io.Mutex` and the waits a `std.Io.Condition`, so they park through that `Io`;
  `spawn` may then start the task as a fiber of the calling thread. Every such wait is
  uncancelable. `io = null` (the default) is unchanged.

- **2026-09-22** — **New `http.problem`: RFC 9457 problem details**
  (`application/problem+json`). `problem.write(w, Problem, extensions)` writes the
  five standard members and then the fields of any struct value as extension
  members, allocation-free, into a `std.Io.Writer`. `about:blank` with no `title`
  takes the status code's reason phrase (§4.2.1); absent members are omitted;
  an extension named like a standard member is a compile error. `type`, `title`,
  `detail` and `instance` are written as valid UTF-8 whatever they hold — each
  maximal invalid subpart becomes U+FFFD — because `detail`/`instance` routinely
  carry request bytes and a client must be able to parse the error it gets
  (`std.json` passes invalid UTF-8 through verbatim). `problem.Problem` is also
  the `std.json` parse target on the client side. Anchored on the RFC's §3
  example, byte for byte. Also removed a duplicated, detached copy of the `gzip`
  doc comment from `root.zig`.

- **2026-09-21** — **FIX (perf): the 60a08442 body-zeroing above used
  `std.crypto.secureZero`, whose `@memset` over a `[]volatile T` cannot
  lower to the ordinary `memset` intrinsic and so stores one byte at a
  time — 5657 instructions to zero 4096 B in ReleaseFast. One of the six
  call sites, `h2_server.zig`'s per-stream `body_scratch`, runs on *every*
  h2 stream, GET included, and regressed a downstream server's h2 GET path
  (no body to protect at all) by +13% total instructions, measured in a
  same-day the web-server consumer perf audit (F1). Replaced with this module's own `zeroize`
  (`src/zeroize.zig`): the same volatile, non-elidable stores, but 32
  bytes at a time — 169 instructions for the same 4096 B. No behaviour
  change; every site still zeroes the whole allocation it zeroed before,
  verified by the same free-inspecting-allocator test from 60a08442.

- **2026-09-21** — **Request bodies are zeroed before the h2 codec frees them.**
  Three heap copies of a request body went back to the allocator intact: the
  job's buffered body, the request arena's body scratch, and the connection's
  raw frame buffer (`h2.Connection.recv_buf`, which also holds header blocks,
  credentials included). All three are now `secureZero`ed first. Invisible in
  a safe build, whose `free` clobbers the block anyway; in ReleaseFast the
  bytes stayed. Test with a free-inspecting allocator, each fix red on its own
  in ReleaseFast. ⚠ Not covered: copies an `ArrayList` leaves behind when it
  grows by reallocating (an upload arriving in many DATA frames).

- **2026-09-21** — **FIX (h2, crash): a header set with `setHeaderStatic` under a
  mixed-case name took the process down.** Since the 2026-09-20 re-frame the h2
  head lowers field names in the response writer's own storage, and asserted that
  every name lived there. `setHeaderStatic` stores the caller's string literal
  instead, so the first such header on an h2 response was an assert failure
  (Debug, ReleaseSafe) or a write into read-only memory (ReleaseFast). Found by
  the web-server consumer, whose GET-only server answers a POST 405 with `setHeaderStatic("Allow", …)`:
  one h2 POST from any client ended the process. A static name is now lowered
  into a copy in `header_buf`; a header table with no room left for it fails the
  head (`WriteFailed`) like the ETag weakening beside it. h1 is unaffected — it
  writes names as given. Regression test in `h2_server.zig`, red before the fix.
- **2026-09-20** — **NO CONSUMER-VISIBLE CHANGE (h2):** `server_name` is checked
  once per connection instead of once per field per response, and the per-field
  §8.2.1 walk the h2 field sink did is now an assert. Both answers were already
  settled by construction — `setHeader` is the only way into the header table and
  rejects a non-token name or a CR/LF/NUL value at set time, and
  `ResponseWriter.lowerName` lowercases what it forwards — so the walk was the
  same question re-answered for every field of every response. What remains is
  the one input that never passed through `setHeader`: a `server_name` that
  cannot go on the wire is dropped once, at `serve`, and the response is served
  without the banner rather than refused (a server that will not answer because
  its own banner is malformed helps nobody). Measured: −92 instructions per
  response; the assert block costs 15 in ReleaseFast, inside the instrument's
  noise. The test that covered this moved with the behaviour and was re-verified
  by mutation.
- **2026-09-20** — **The h2 response head no longer travels as HTTP/1.1 text.**
  `ResponseWriter` hands it to the h2 framer as (name, value) pairs through a new
  `FieldSink`, instead of formatting a head the framer parsed straight back. The
  wire is unchanged — the response heads of fourteen shapes (h2 and h1, HEAD,
  gzip, 404, five routes) are byte-identical, all 186 h2 tests pass, and the web-server consumer's
  conformance suite is 68/68 on both of its engines.
  - **Measured, per response:** h2 goes from 19,358 to 13,670 instructions of
    user-space code on a 480-byte body (**−29.4%**) and 25,094 → 19,123 on 32 KiB
    (−23.8%); h2/h1 falls from 2.90x to 2.05x. On the web-server consumer's `h2sat` lane (TLS, 256
    connections, saturating) the earlier prototype of this measured
    **−13.1% instructions per request and +5.5% throughput**, with kernel
    instructions per request unchanged, as expected — the work removed was all
    in user space.
  - ⚠ **A guard that used to be a side effect is now explicit.** `setHeader`
    rejects CR/LF/NUL at set time and is the only way into the header table, so
    nothing a handler sets can be malformed — but `server_name` comes from the
    caller's options and never went through it. Serialising the head and parsing
    it back used to catch that by accident. `sinkPut` now checks §8.2.1 for every
    field it forwards (a value with CR/LF, or a name that is not a lowercase
    token, refuses the head and closes), which costs 666 instructions per
    response of the 6,354 the change saves. Two tests hold it, both verified by
    mutation.
  - **API:** `ResponseWriter.InitOptions` gains `field_sink` (default null =
    today's text behaviour), and `ResponseWriter.FieldSink` is public. Nothing
    existing changes shape; the h1 path is untouched and measures unchanged.
  - Gone with it: the framer's staged-head buffer, `feedHead`, `max_staged_head`,
    and the straddle test that covered the terminator search — the property it
    tested no longer exists. Field names are lowered in `header_buf` by the
    writer that owns that memory, asserted in place, rather than in the framer.
- **2026-09-20** — **NO CONSUMER-VISIBLE CHANGE:** the h2 response path stops
  paying for allocator bookkeeping it does not need. `serveJob` cuts the body
  scratch, the response buffer and the framer's interface buffer from **one**
  arena block instead of four separate `arena.alloc` calls (which also made the
  arena take a second chunk from the gpa), the synthesized h1 request block is
  allocated at the size its fields already imply rather than rebased as it
  grows, and `hpack.Decoder.decodeBlock` sizes its two per-block lists from the
  block length instead of doubling up from empty. Measured under callgrind on
  the web-server consumer's h2 path, ReleaseFast, per response: **−1,000 instructions on a 480-byte
  response (−4.9% of the user-space cost of the request) and −532 on a 32 KiB
  one**; the h1 path is unchanged to within the instrument's ±0.2%.
  - A new test with it: **the CRLFCRLF that ends the staged response head may
    straddle two `feed` calls**, swept over every head length from 120 to 300
    octets so each of the four possible splits lands on the framer's buffer
    boundary in turn. Nothing covered that before — the default buffer hands the
    whole head over in one call, and a 1-byte `response_buffer_size` does not
    change that (measured; a mutant that dropped the carried state stayed green
    under it).
  - ⚠ Recorded because it was tried and is wrong: replacing the terminator
    search with a byte-at-a-time state machine carried across calls **cost +531
    instructions per response**. `indexOfPos` rescans from three octets back and
    runs one scan per CR in the staged head, but those scans are vectorised and a
    head is short enough that the vector wins outright.
- **2026-09-19** — **A head whose every line ends in a bare LF now gets a 400. Until
  now it got no answer at all.** `GET /q HTTP/1.1\nHost: x\n\n` has no CRLF anywhere.
  Since the A1 http F4 fix (2026-09-11), a bare `\n` line correctly stopped ending
  the head, but nothing rejected it either. `readHead` kept reading for a CRLF
  terminator that never came, so the server held the connection until a deadline.
  Found by the web-server consumer's conformance check `http/400-closes`, which is red on both of its
  engines. Nothing was ever served, so this is not a smuggling hole.
  - ⚠ **API: `h1.ReadHeadError` gains `MalformedHead`**, returned the moment a
    head line ends in a bare LF. A consumer with an exhaustive `switch` over
    `readHead`'s errors must add the arm. `Server` answers it with 400 and closes,
    and `Client` maps it to `MalformedResponse`, as each already did for a parse
    failure. It has to be an error because the alternative fails: if `readHead`
    returned the block for the parse to reject, a bare LF in the terminator's
    place leaves the block ending `\r\n\n`, and `ResponseHead.parse` accepts that.
    F4's own test caught exactly this during the change.
- **2026-09-18** — **NO CONSUMER-VISIBLE CHANGE:** `conneg`'s `Accept` and
  `TokenList` iterators gain a test-only element counter (`void` outside a
  test build, so the increment compiles to nothing there). The three G7
  regression tests were opt-in ReleaseFast wall-clock benches
  (`HTTP_BENCH_G7=1`) that the default gate never ran; they now assert that
  `negotiate`/`negotiateLanguage`/`negotiateEncoding` examine at most N+1
  elements of an N-element header (the old per-offer rescan examined
  offers x N) and run in every mode. `HTTP_BENCH_G7` no longer exists.
- **2026-09-18** — ⛔ **F14's per-connection arena pool is REVERTED.** `h2_server.serveJob`
  builds an arena per request again, as it did before 2026-09-15. No API or wire change;
  `Session` loses `spare_arenas`/`spare_arena_count`/`reuse_arenas`, and the F14 bench and its
  tests go with them.
  - **What it cost the only real consumer.** Measured 2026-09-18 on the web-server consumer's h2 saturation lane
    (480 B body over TLS, 256 connections, two samples per arm, product tree held constant and
    only the pool toggled): **+11.8 KiB of resident memory per connection** and **2.3× the
    memory still held three seconds after every connection closed** (2 304 → ~5 200 KiB).
    Throughput: no difference outside run-to-run spread, and the arm with the pool OFF was the
    faster of the two samples.
  - **What it bought, restated from the entry below.** 7 → 4 allocations per request, worth
    16.5× behind `DebugAllocator(.{})` and **within noise behind `smp_allocator`** — the
    original entry says so itself. `std.testing.allocator` IS a `DebugAllocator`, and
    `example-apps/http-service` constructs one as a leak assertion, so the beneficiaries were
    this repository's own test suite and demo apps. No deployed configuration reaches the fast
    row: a service built in ReleaseFast gets `smp_allocator` from `std/start.zig`.
  - **Why that is not a trade worth making.** A gate exists to test the product; it does not
    get to shape it. Carrying a pool in shipped code because the test loop runs under a
    debugging allocator charges every consumer for the convenience of this repository's own
    gate — and the charge was never measured before it was made (the 2026-09-15 entry has
    ns/req and no bytes). If the gate is slow, that is the gate's problem to solve in the gate.
  - ⚠ **Before reinstating this, measure the memory cost against a real consumer first.** The
    finding it came from stated no problem it solved: no gate timeout, no false failure, no
    user report — only that h2 cost more CPU per request than h1 in an in-memory benchmark with
    no syscalls and a debugging allocator underneath. The one full-gate timeout in that period
    is recorded as a test-scaffolding defect, explicitly "not the client and not F14".

- **2026-09-15** — A1 fix campaign, G13. Behavioural fix, no API change: the rest of the
  local file-system calls around a transfer reported a cancelation as a file-system
  failure, the same collapse G12 fixed for `putFile`'s file read. `putFile`/`putFilePlain`
  mapped a cancel in `openFile` or `stat` to `error.ReadFailed`; `getToFile` mapped one in
  `createFile`, in the file write inside `streamRemaining` or in the final `flush` to
  `error.WriteFailed`. All five now return `error.Canceled` (`fsFailure` for the calls that
  return their error, `fileWriteFailure` for the error parked on the `File.Writer`). Two
  new tests put the cancel inside each call deterministically through an `Io` double that
  parks one file operation; each site reverted on its own turns its case red.

- **2026-09-15** — A1 fix campaign, full-gate timeout disposition. Behavioural fix, no API
  change: `putFile`/`putFilePlain` reported a cancelation that landed in the upload's
  LOCAL file read (the upload alternates file reads with socket writes) as
  `error.ReadFailed`, i.e. as a file-system failure; the real error was parked on the
  `File.Reader`. Both now return `error.Canceled` for it (`fileReadFailure`, shared by
  the two). Found once the cancel tests stopped relying on a 300 ms sleep: with the cue
  moved to "the peer holds a request byte", 5/25 runs under CPU load were red, every one
  with `fr.err = Canceled` and `sw.err = null`. A new test puts the cancel inside the file
  read deterministically through an `Io` double; RED when either copy's arm is reverted.
  Test harness: when a cancel landed before the dial, the cancel tests' peer threads
  stayed blocked in `accept` and `join` hung — the 3-minute gate timeout in
  `request: a canceled request-head write …`. Peers are now released with a throwaway
  connection, and the head-write tests cancel on a received byte instead of a sleep.

- **2026-09-15** — A1 fix campaign, F14 (h2 per-request arena), internal change, no API
  or wire change. `h2_server.serveJob` built a fresh `ArenaAllocator` on every request
  and freed it at the end: 7 allocations per request against h1's zero. A finished
  request now hands its arena back, reset, to its own connection
  (`Session.spare_arenas`, at most 8, each trimmed to 32 KiB) and the next request takes
  it. ⛔ Deliberately NOT one arena per connection: with `Options.dispatcher` up to eight
  requests of one connection run on different threads, and a reset by the first to
  finish frees the others' memory. An arena is owned by exactly one `serveJob` from
  checkout to check-in (its last `defer`, where it used to be freed), so error, cancel
  and detach paths return it the same way. Measured (ReleaseFast, 20 000 GETs, 9
  interleaved A/B reps): 7.00 → 4.00 allocations per request; behind
  `DebugAllocator(.{})` 56 101 → 3 401 ns/req median (16.5×, per-rep ratio ≥ 15.7);
  behind `smp_allocator` within noise (median 1.01–1.08, per-rep minimum 0.87–1.01,
  h1 control 0.65–1.32). Cost: an idle connection keeps ~22 KiB per spare (one arena
  of a small request measured 22 860 B). New tests: allocation count (RED when spares
  are never kept), retention bounds (RED on `.retain_capacity`), and a content-checked
  4 connections × 240 streams × dispatcher run with error and RST paths, 25 rounds
  green in Debug, ReleaseSafe and ReleaseFast; RED on "one shared arena, reset after
  each request" (double free + SEGV), "arena returned before the response ends"
  (SEGV in `Framer.push`) and "pool without the lock" (SEGV in `Session.deinit`).
  Bench: `HTTP_BENCH_F14=1 scripts/modtest http -Doptimize=ReleaseFast -Dtest-filter=F14`.

- **2026-09-12** — A1 fix campaign round 2, fixer slot `c`, `netaddr` F8 (Q2-B):
  `netaddr.parseHostPort`'s port field now rejects a leading zero
  (`host:0080` -> null, was port 80), closing an asymmetry with the octet and
  bits fields the same audit found in `parseIp4`/`parsePrefix`. `Url.parse`'s
  own duplicate `parsePort` (the bracketed `[v6]:port` authority form only —
  the non-bracketed form already goes through `netaddr.parseHostPort`) is
  tightened the same way in the same commit, so the two authority-parsing
  paths agree again; without this, `http://[::1]:0080/` would have kept
  parsing while `http://host:0080/` started rejecting. **BEHAVIOURAL, not
  breaking:** no test in this module used a leading-zero port. RED (mutated
  the new `if` back out): new test fails, 2/2 -> 0/2 on the bracketed form.
  GREEN: full suite unaffected by the `parsePort` change (no existing
  fixture used one).

- **2026-09-11** — A1 fix campaign round 2, fixer slot `a`: six findings, all BEHAVIOURAL
  (hardening applied directly, no opt-in switch — round-2 user decision Q2-B/Q7).
  - **F16** — the h2 `.goaway` frame arm never called `noteUnproductive()`, unlike every
    sibling frame type (`.ping` twelve lines above it): a peer could stream GOAWAY frames
    past `max_unproductive_frames` for free on `h2.Connection` (the doc'd server itself
    was unaffected — the first GOAWAY already starts graceful shutdown there). One call
    added, same shape as `.ping`. RED (mutated back out): 523/527 (1 fail, new test) →
    GREEN 524/527.
  - **F4** — a bare LF (no preceding CR) was silently accepted as the head-terminating
    blank line, the post-chunk-data CRLF, and the chunk-size line's terminator — despite
    SPEC and doc comments claiming bare LF is rejected everywhere. `takeLineInto`'s
    `.blank` now requires the terminator to be exactly `\r\n` (not just "all `\r`/`\n`
    bytes"), and the chunk-size line is checked for a literal trailing `\r\n` instead of
    `trimLineEnd`'s lenient strip. A request smuggled behind a bare-LF "terminator" is now
    read on as more head and fails `parseHeaderLine` (400), rather than ending the head
    early and serving the tail as a second request. RED: 524/529 (2 fail) → GREEN 526/529.
  - **F5** — `max_body_bytes` bounded decoded body bytes but not the chunked trailer
    section at all: neither one line's length nor the number of lines, whether trailers
    were captured or discarded (they are consumed inside `ChunkedReader`'s own read loop,
    never crossing the `Reader` interface `RequestBody.Capped` counts against). New
    `ChunkedReader.max_trailer_bytes` (default 32 KiB), charged on every trailer line's
    full wire cost (`Line.raw_len`, which — unlike `bytes.len` — counts bytes dropped for
    overflowing an empty/small `dest` too) via new `FailReason.trailer_too_large`. RED:
    526/530 (1 fail) → GREEN 527/530.
  - **F7** — an `enable_h2c` connection had NO overall lifetime cap: `request_timeout_ms`
    is deliberately h1-only (no single "request" to hang it on for a multiplexed
    connection), so a peer that kept exactly one stream "productive" with occasional
    single-byte DATA frames — which resets every per-stall and no-progress budget in its
    path — could hold the connection (and its `max_body_bytes` of buffered memory) open
    indefinitely. New `Server.Options.max_h2c_connection_ms` (default 4 h), armed ONCE at
    connection start via `TimeoutReader.armConnection` (independent of, and checked
    alongside, the existing per-request `deadline_ns`). RED: 527/531 (1 fail) → GREEN
    528/531.
  - **F2** — `max_body_bytes` on h2 was enforced PER STREAM, not per connection: with
    `Limits.max_concurrent_streams` (100 default) buffered bodies live on one connection
    at once, a per-stream-only cap let one h2c connection hold up to
    `max_concurrent_streams × max_body_bytes` at once (150 MB at the shipped defaults),
    against an h1 connection's single ~46 KiB slab for the identical configured number —
    exactly what the doc claimed could not happen ("hardened identically on both
    protocols"). `onData` now checks the connection-wide buffered total
    (`Session.totalBufferedBodyBytes`, summed fresh from the jobs map rather than kept as
    a counter that every job-removal path would need to remember to decrement) instead of
    just the receiving job's own bytes; the now-subsumed per-job comparison is gone.
    Two doc corrections that were themselves wrong before this fix: h1's `max_body_bytes`
    doc claimed "bodies are never buffered either way" (h2's default surface DOES buffer
    until END_STREAM), and h2_server's claimed a plain per-body cap achieved parity with
    h1 (it didn't, until now). RED: 528/532 (1 fail, `expected 413, found 200`) → GREEN
    529/532.
  - **G5** — the redirect destination gate (`RequestOptions.redirect_filter`, added
    2026-09-06) covered only hop-to-hop: its own doc said outright "the first hop is the
    caller's own URL and is not gated here". A consumer that lets a user supply the
    request URL directly had no gate on THAT, only on where a later 3xx might send it.
    `requestInner`/`requestInnerPlain` now consult the filter once more, before the very
    first dial, with `from == to` (the same `Url` value passed for both) as the signal a
    filter uses to tell "this is the original destination" apart from "this is where a
    redirect wants to send you". Changes the observable call count and refusal behavior of
    an already-shipped opt-in (round-2 Q7: allowed when the change closes a real gate, no
    consumer in this repo sets `redirect_filter` yet). RED: 528/533 (2 fail) → GREEN
    530/533.
  - Consumer sweep: representative sample of `http`'s 27 in-repo dependents —
    `router`, `metrics`, `grpc`, `rdap`, `websocket`, `llmclient`, `ocspcache`, `jwt`,
    `aaa-gate` — each `scripts/modtest <m>` green; none touch `redirect_filter`,
    `ChunkedReader.FailReason`, or send malformed bare-LF/oversize-trailer traffic, so a
    full 27-module sweep was not run (this batch is pure hardening + additive fields/enum
    members, not a signature or default-value change any of them could observe).
- **2026-09-10** — A1 fix campaign, fourth wave on `http`, five findings:
  - **G7 remainder** — `negotiateLanguage`/`negotiateEncoding` had the identical
    O(tags/codings × header length) shape `negotiate` was fixed for last wave, flagged
    then as "not touched this session". Same fix, same shape:
    `negotiateLanguageFast`/`negotiateEncodingFast` walk the header exactly once for up
    to 32 tags/codings, scoring every one as they go; above that bound the original
    per-tag/per-coding rescan (`*Slow`) still runs. Differential tests pin fast == slow
    on every case, plus the >32 fallback. Opt-in bench (`HTTP_BENCH_G7=1`): language
    ~95-100 µs/call fast vs. ~523 µs/call slow (~5.3×); encoding ~79-81 µs/call fast vs.
    ~583 µs/call slow (~7.3×) — same order as `negotiate`'s own 6.5×. Verified with the
    same mutant-on-the-tracker-condition technique as G7: RED (existing tests crash/fail)
    → revert → GREEN.
  - **G6** — `range.apply` bounded the NUMBER of ranges (`default_max_ranges`, 16) but
    not the bytes they cover: a handful of overlapping/repeated ranges still multiplies
    the served representation (audit measured 16× from 53 request bytes). New
    `range.applyBounded(req, rw, total, out, max_bytes: ?u64)` adds an opt-in byte-sum
    cap on top of `apply`'s existing behavior — `apply` itself is unchanged (calls
    `applyBounded(..., null)` internally, reproducing its exact historical behavior). A
    set whose summed byte length exceeds the cap falls back to `.no_range` (plain 200,
    whole representation) rather than 416. RED (cap check forced to `false`): the new
    "falls back" test fails; GREEN after revert.
  - **F11** — a stream with HEADERS but no END_STREAM (no body, never dispatched to a
    handler) occupied its `max_concurrent_streams` slot forever; 100 such streams on one
    connection permanently refused every new request. New opt-in
    `Limits.evict_idle_streams_on_capacity` (default `false` = today's exact behavior):
    when the jobs map is full and a new stream arrives, evict the OLDEST job that has
    made no progress at all (no body bytes, never dispatched, not complete) with
    RST_STREAM(REFUSED_STREAM) — retryable per §8.7, since nothing was processed on it —
    before refusing the new stream. A stream that received even one body byte, or is
    already dispatched, is never a candidate. Three new tests: default-false is
    unchanged, eviction picks the oldest idle stream (not just any), and a stream with
    body progress is never evicted in favor of a genuinely idle one. Each RED (mutating
    the opt-in gate, then the candidate filter) → GREEN on revert.
  - **G10 — REFUTED, not a defect.** The prior pass worried (from memory; network was
    unavailable then) that a conformant `EventSource` silently drops an event whose
    `data` is empty. Verified against the live WHATWG HTML spec, "server-sent events"
    §9.2.6 (fetched 2026-09-10, network available this session): the `data` field's
    processing step unconditionally appends a LF to the client's data buffer, even for
    an empty field value — so a lone `data:\n` line (what `writeDataLine` already emits
    for `Event{ .data = "" }`) makes that buffer `"\n"`, not the empty string, so the
    dispatch algorithm's actual empty-buffer early return never fires. Added two tests:
    a small reference re-implementation of the client's dispatch bookkeeping shows an
    empty-data event DOES dispatch (data == ""), and that the early return is for a
    DIFFERENT shape this module cannot even produce (zero `data:` lines at all).
    Demonstrated the tests are meaningful by mutating `writeDataLine` to skip the empty
    line entirely (i.e. reproducing the shape the audit worried about) — RED, 2 failures
    including a pre-existing golden test — then reverting to GREEN.

  `scripts/modtest http`: 523/526 (3 skip = opt-in G7 benches), Debug;
  `scripts/modtest http -Doptimize=ReleaseSafe`: 523/526;
  `HTTP_BENCH_G7=1 scripts/modtest http -Doptimize=ReleaseFast`: 518/518 (benches unlocked).

- **2026-09-10** — A1 fix campaign, third wave on `http`: `conneg.negotiate` (G7),
  performance only, no observable change. It used to re-walk the WHOLE `Accept` header once
  PER offer, so one call cost O(offers × header length) — measured by the audit at
  ~550-598 µs/call for an 8-offer server against a 1000-range header (~550× a 1-range
  header), scaling linearly in offer count (8.0-9.1× between 1 and 8 offers) at flat
  per-(range × offer) cost. Since `offers` is the server's own short, code-defined list
  (unlike the header, which is attacker-sized), the header is now walked EXACTLY ONCE for up
  to 32 offers, scoring every offer per range as it goes (`negotiateOffersFast`); above that
  bound, the original per-offer rescan (`negotiateOffersSlow`) still runs, so correctness
  never depends on the bound holding — same winner, same weight, in every case, just fewer
  header parses. Opt-in `HTTP_BENCH_G7=1 scripts/modtest http -Doptimize=ReleaseFast`
  measured on this machine (1000 ranges, 8 offers, 22 779 B header): 136 µs/call fast path
  vs. 884 µs/call slow path — 6.5×, same order as the audit's own ~8× on a shorter header.
  Verified with a mutant (the fast path's tracker-update condition forced to `false`): 7
  crashed + 1 failed of the existing `negotiate*` test suite, plus the new differential test
  added alongside this fix; reverted, 511/512 (1 skip = the opt-in bench). `negotiateLanguage`
  and `negotiateEncoding` have the identical shape (flagged by the audit as such) and were
  NOT touched this session — same fix applies, left for a future pass.

- **2026-09-10** — A1 fix campaign, second wave on `http`: three shipped resource-limit
  defaults had their VALUE pinned by a test for the first time (G8) — `range.default_max_ranges`
  (16), `multipart.Limits.max_parts` (1000) and `.max_header_bytes` (16 KiB), and
  `Client.Options.max_redirects` (10). Each had its enforcement MECHANISM already tested with an
  explicit override, but no test exercised the actual shipped default, so mutating the literal by
  4-8 orders of magnitude (verified against each: `default_max_ranges` -> 32, `max_parts` ->
  100_000_000, `max_header_bytes` -> 1 TiB, `max_redirects` -> 255) left the whole suite green.
  No behavior changed — this only adds coverage.
- **2026-09-10** — A1 fix campaign, first wave on `http`: four previously-unguarded
  guards now have regression tests (request_timeout_ms's whole-request deadline, F6;
  chunk-size overflow guard, F9; h2's strict content-length parse, F10; per-stream
  flow-control window ceiling, F12 — each pinned RED→GREEN against the exact mutation
  the audit described), `gzip` is reexported from the module root alongside every
  other codec (G9), and two doc comments that overclaimed what a guard covers are
  corrected: `Client.Options.buffer_pool` bounds the *idle* reserve, not checked-out
  slabs (G11), and SPEC.md's "write timeout" line now says what `TimeoutWriter`
  already documented — it resets per write, so it does not cover a RUDY-style trickle
  reader (F15). No observable behavior changed. Two findings from the audit turned out
  to already be fixed in-tree and are closed as refuted, not as new work: F3 (h2
  `:authority`/`Host` mismatch) by `a4c1ab95`, and F8 (all twelve fuzz harnesses replaying
  one empty input) by `5929cc81`.
- **2026-09-09** — Docs: `sizeprobe/build.zig` had no `SPDX-License-Identifier`; added.
  `zig build check-catalog` now enforces the header on every shipped `.zig`/`.c`/`.h` under
  `modules/**`.
- **2026-09-07** — **All twelve fuzz harnesses were replaying an EMPTY input, and now
  each has a corpus with a measured reach guard.** Every one of them opened with
  `smith.bytes(&buf)` followed by `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes`
  consumes `min(buf.len, in.len)` octets and a ranged draw then reads eight *more* as a
  little-endian u64, returning the range minimum when fewer remain — so the drawn length
  was 0 for every input a seed can carry, and the parser under test was handed a
  zero-length slice while the frame sat unread in `buf` (measured with the seed
  `"GET / HTTP/1.1\r\n\r\n"`: `buf[0] == 'G'`, `len == 0`). Outside `--fuzz` the lane
  replays a target's corpus and then one round of `in = ""`, and none of these had a
  corpus, so each of the twelve had executed exactly one input for its whole life.
  Each now draws with a single `smith.slice(&buf)` and carries a corpus quoted from the
  module's own value tests — h1 request/response heads and chunked streams, HPACK blocks
  and Huffman strings from RFC 7541 Appendix C, whole §6 HTTP/2 frames and both sides of
  the §3.4 handshake, media types, urlencoded bodies, multipart bodies and `Range` sets —
  plus one `corpus:` test per harness pinning what was reached. Measured before → after,
  non-empty seeds and the second number each guard pins: `ContentType` 0→12 seeds,
  0→11 parameters walked; `urlencoded` 0→12, 0→18 pairs; `RequestHead.parse` 0→27,
  0→24 headers walked; `ResponseHead.parse` 0→24, 0→13; `ChunkedReader` 0→16, 0→67
  octets decoded; `parseFrame` 0→28, 0→197 payload octets (its header WAS drawn, but
  `h.length` was forced to 0, so every §6 payload branch was unreachable);
  `Connection.recv` cold 0→9 seeds / 0→4 events, warm 0→15 / 0→10; `decodeBlock` 0→27,
  0→22 fields; the Huffman differential 0→15, 0→171 octets (it had been asserting that
  two decoders agree on the empty string); `multipart` 0→15, 0→10 parts; `Range` 0→26,
  0→28 specs. ⚠ Each guard pins a number an *empty* input cannot produce, not
  "something was accepted": an empty HPACK block, an empty urlencoded body and an empty
  multipart part list are all legal or silent here, so an acceptance count would have
  stayed green through the whole collapse.

- **2026-09-06** — **A cross-origin redirect hop no longer carries the caller's `Host` or
  `Proxy-Authorization`, and `RequestOptions.redirect_filter` is the destination gate** (A1
  G3, G4, G5). Measured over two loopback hops: `Host: vhost.internal` and
  `Proxy-Authorization: Basic SECRET` both arrived at the second origin while
  `Authorization`/`Cookie` were correctly gone — the strip list had two names and the
  caller's `Host` was computed once for every hop. Now the hop's own authority is the
  `Host`, and the strip list is three names; same-origin hops keep all four.
  `redirect_filter` (`ctx` + `allow(ctx, from, to) bool`) is consulted with the URL being
  left and the resolved target before any dial; refusing is the new
  **`Client.Error.RedirectRefused`** and sends nothing. **Unset, every redirect within
  `max_redirects` is still followed** — a recorded default (SPEC "Redirect hops"), so a
  consumer that accepts user-supplied URLs owes its own gate. `Error` gained one member;
  every in-tree consumer switches with `else`.

- **2026-09-06** — **An h2 request is held to RFC 9113 §8.2.1/§8.3.1 before
  it is turned into the handler's h1-shaped head, and `:path` gets the h1
  path guard.** The h2 serving loop rebuilds the decoded fields into a CRLF
  header block for `Request.header`/`iterateHeaders` and hands `:path` to the
  handler as `req.path`; the only field check on that path was "no uppercase
  in a name", and `:path` was checked for a leading `/` and nothing else. So a
  value of `"v\r\nx-injected: PWNED"` came out of the block as a real
  `x-injected` header, and a `:path` of
  `"/a\r\n…\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n"` reached a
  `proxy.ProxyHandler` and — the request line being built from `req.path` —
  the backend's wire as a complete second request, answered 200 to an
  unauthenticated h2c client (measured end to end, 2026-09-04). HPACK frames
  every field by length, so nothing on the h2 wire stops those bytes.

  Now, before anything is rebuilt: a regular field name must be a lowercase
  token and its value free of CR/LF/NUL and every other control byte, with no
  leading/trailing SP/HTAB; `:method`/`:scheme` are tokens, `:path` a
  request-target (ASCII, no whitespace or control byte), `:authority` a
  host — the SAME predicates the h1 parser applies to its own request line
  (`h1.isToken`, `h1.isValidRequestTarget`, `h1.isValidHost`,
  `h1.isValidFieldValue`, all newly `pub`); a `host` field must agree with
  `:authority` (§8.3.1) and is written into the block once. A violation is a
  malformed request: RST_STREAM(PROTOCOL_ERROR), as for the §8.3 violations
  already handled. Then `:path` passes exactly the guard the h1 request line
  has always passed — over `max_normalized_path` → 414, NUL/`%00` → 400,
  `.`/`..` segments collapsed, `*` outside OPTIONS → 400 — through
  `Server.checkOriginPath` / `pathHasDotSegments` / `normalizePathInto`,
  which the h1 loop now calls too, so the two cannot drift. A request
  trailer block with a §8.2.1-invalid field is dropped whole, as one with a
  pseudo-header already was.

  **The outbound side got the matching rule.** `Client.request` /
  `requestPlain` / `requestStreaming` / `requestStreamingPlain` refuse a
  header whose name is not a token or whose value carries a CR/LF/NUL/control
  byte with the new **`Client.Error.InvalidHeader`**, before any dial;
  `Url.parse` refuses a URL containing whitespace, a control byte or a byte
  ≥ 0x80 (**`BadUrl`** — a redirect `Location` with one is now
  `BadRedirect`); `h2_client.Session.request`/`openStream` refuse the same
  shapes, plus a non-target `:path` and a non-host `:authority`, with the new
  **`h2_client.Error.InvalidHeader`**, framing nothing. Both error sets
  gained one member; every in-tree consumer switches with `else`.

  Regression: `h2_server.zig` (§8.2.1 fields, pseudo-header values, the
  path guard, `host` vs `:authority`, trailers), `Client.zig`, `h2_client.zig`,
  `root.zig` (`Url.parse`), and `proxy.zig`'s "A1 G1" test, which drives a raw
  `h2.Connection` through an `enable_h2c` proxy and reads the backend's wire.

- **2026-08-28** — **An h2 connection no longer grows by a stream table entry
  per request served.** `Connection.streams` kept every stream ever created,
  because presence in the table was how a *closed* stream was told apart from
  an *idle* one (§5.1). On a long-lived connection that is an entry per
  request, held until the peer hangs up: measured at ~48 B of requested memory
  per request and, with the map's doubling and the pages behind it, **106 KiB
  of resident memory per connection at a thousand connections serving ~600
  requests each**.

  Closed streams are now retired from the table, and closed-vs-idle is derived
  from `next_local_stream_id` and `highest_remote_stream_id` — both already
  maintained for §5.1.1, so nothing new is tracked. `stream()` answers for a
  retired id from the same arithmetic, reporting `.closed` with zero windows
  because nothing can be spent on a closed stream.

  End to end, on a server holding 1000 saturated TLS h2 connections: **176.8 →
  70.8 KiB per connection**, and per-connection memory is now **flat in the
  number of requests** (208 requests per connection: 69.8 KiB; 825: 69.7 —
  it was 150.3 and 180.6 before).

  **One wire-visible change:** HEADERS on a stream closed by END_STREAM is now
  a connection `PROTOCOL_ERROR` rather than a stream `STREAM_CLOSED`. Without
  the table entry, a stream closed by END_STREAM cannot be told from one
  implicitly closed by §5.1.1, and §5.1.1 answers the latter with exactly that
  error. It is the stricter of the two, §5.1 asks for a connection error in
  both cases, and no legal flow reaches it — trailers arrive *before*
  END_STREAM, not after. RST_STREAM on a retired stream stays legal and
  ignored (§5.1 grace) but now burns the unproductive-frame budget, so a flood
  of them still meets a ceiling.

- **2026-08-25** — **h2 responses no longer take a socket write each.** A
  multiplexed protocol whose every response pays its own kernel transition
  throws away most of what multiplexing is for, and this server was paying two:
  `sendHead` flushed the HEADERS frame and `emit` flushed the DATA frame, so a
  112-byte answer left as a 13-byte `sendmsg` followed by a 26-byte one.
  Measured against `hyper` on the same machine and the same load, it wrote 0.16
  times per request where this wrote **2.04**.

  Frames now stage in `wire` and `stageWire` writes only past
  `wire_flush_threshold` (8 KiB), with `pump` flushing everything staged
  **before** its blocking read — which is the half that makes staging safe: the
  peer never waits on bytes sitting in `wire` while we wait on the peer. `run`
  flushes once more on the way out, after the worker drain, so a response
  staged in the last round cannot die with the session.

  **Who flushes differs by mode, deliberately.** Without a dispatcher the task
  that stages is the task that next reaches `pump`, so staging is safe. With
  one, a worker can finish a response while the connection task is already
  blocked in that read, and nothing would push the bytes out until the peer
  spoke unprompted — which, for a peer waiting on this very response, is never.
  So `stageWire` flushes immediately when threaded and only accumulates on the
  single-task path.

  Measured after: **1.02 writes per request** (from 2.04, reads unchanged at
  0.16), h2c throughput **+66%** at one stream per connection and **+87%** at
  eight, and p99 at eight streams from **25.1 ms to 2.3 ms**. Against `hyper`
  in the same run the gap narrowed from 3.9x to 2.26x.

  **Then the rest of it, found by counting rather than reading.** Responses
  still refused to coalesce with each other, and the ready loop was not to
  blame — instrumented, it drained 4.9 streams per pump round exactly as
  intended, and `serveJob` flushed zero times. The socket writes were all
  coming from `removeJob`, which flushed **unconditionally** after handing
  back a retired stream's uncredited window octets. Retiring a job is the last
  thing that happens to every response, and a GET owes nothing and stages
  nothing there — so the flush had no WINDOW_UPDATE to deliver and simply
  pushed out whatever response was staged, one per stream. It was 400 of 416
  socket writes on a 400-request run. Now the credit return is guarded on
  there being credit, and uses `stageWire` when there is; `grantJob` likewise.

  End to end on one core, h2c, eight streams per connection: writes per request
  **2.04 → 0.30** (a single 312-byte `sendmsg` carrying eight responses where
  there were sixteen), throughput **47,899 → 197,301 req/s**, p99 **25.1 ms →
  1.0 ms**. Against `hyper` measured in the same run it went from **3.9x
  behind to 6% ahead** (185,370). One stream per connection is unchanged at
  about 17% behind, which is the per-request cost rather than batching: with
  one response per round there is nothing to coalesce.

- **2026-08-25** — `h2.Connection.sendHeaders` no longer allocates the HPACK
  block for every response. It built the block in a fresh `ArrayList` and freed
  it again on each call; the buffer now lives on the `Connection` beside
  `recv_buf` and is cleared rather than freed. Capacity settles at the largest
  header block the connection has sent, which `max_header_block` already
  bounds, so nothing new is unbounded, and it is safe for the same reason the
  encoder's dynamic table is: `sendHeaders` already mutates `hpack_enc` on
  every call, so it has always required exclusive access to the connection.

  **Measured, and smaller than it looks:** on a server answering a fixed
  112-byte body, allocator work fell by 239 instructions per request but the
  total fell by only 66 — about **0.26%** — because most of what the h2 path
  allocates is not this list. Throughput moved +2.1% against a run-to-run
  spread of ±12%, i.e. not measurably at all. Kept because removing a
  per-response allocation from a hot path is right on its own terms, not
  because it bought speed.

  For anyone tempted to chase the rest: with 400 requests profiled under
  callgrind, allocation is about 12% of the h2 path's instructions and the
  serialise-and-reparse round trip (the handler writes an HTTP/1.1 response
  and `Framer.feed` parses it back with `h1.HeaderIterator` to re-emit it as
  HPACK) is about another 12%. HPACK encoding of the response is ~12% more.
  h2 costing roughly 2.3x h1 in this server is spread across framing, HPACK in
  both directions, per-stream state and flow control — it is not one hotspot,
  and no contained change will close it.

- **2026-08-23** — **`Client.Options.user_agent` now reaches HTTP/2 too; it was
  silently dropped there.** Every one of the option's call sites flowed into the
  HTTP/1 head writer and nowhere else, so the same `Client` with the same
  options sent `User-Agent` over h1 and nothing at all over h2c — on one route,
  ours reported `user-agent: null` while curl reported `curl/8.x`. A caller
  could not tell: nothing errored, and only the peer could see it. `connectH2c`
  now passes it down as the h2 session's connection-wide default (new
  `h2_client.Options.user_agent`, `null` by default, so the engine used
  directly behaves exactly as before). Precedence is h1's: a `user-agent` in the
  request's own `headers` wins, matched case-insensitively even though the name
  goes on the h2 wire lowercased (RFC 9113 §8.2.1). Set
  `h2_client.Options.user_agent` yourself on the BYO-TLS `connectH2Over` path,
  which has no `Client` to read it from. `Options.user_agent` also gained the
  doc comment it never had. New loopback test *"h2c dogfood: a client-wide
  `user_agent` reaches HTTP/2, and a per-request one still wins"* asserts what
  the SERVER received on both protocols in one test, so the two cannot drift
  apart again; the example's self-demo asserts the same thing from outside the
  module. `zig build test-http` — 454/454 (was 453). Mutation-checked twice:
  renaming the `ua_header` constant and reverting `connectH2c` to pass the
  caller's options through unchanged each turn the new test red and nothing
  else.
- **2026-08-23** — `example/main.zig`: the no-argument self-demo — the run
  automation performs — now covers h2c and the cancelation seam, and asserts
  their outcomes. It hard-coded `.h2c = false` and only ever drove HTTP/1.1;
  the h2c half needed `server --h2c` + `client --h2c` and the cancelation half
  needed `client --cancel-after`, so the file's own two most valuable pieces
  ran only when a human typed them. Four legs now: h1 `/hello`, `/truncate`
  (whose `readFailure()` must NOT say `Canceled` — the control), h2c with two
  streams opened before either is collected, and `/slow` with the body read
  canceled mid-flight (`reader()` says `ReadFailed`, `readFailure()` recovers
  `Canceled`, both asserted). Module code untouched; runs in ~0.3 s on
  loopback with no network. The `⚠ MODULE GAP` note about `user_agent` on h2
  is rewritten as the closed finding it now is.
- **2026-08-22** — **Public API addition.** New `Response.readFailure() Error`:
  recovers the same `error.Canceled`-vs-`error.ReadFailed` distinction
  `Conn.readFailure` already gives `readAllAlloc` internally, but for a caller
  driving `reader()` directly. Before this, `Response.conn`'s field was public
  but its type (`Conn`) is private to `Client.zig`, so nothing outside this
  file could ask the question at all — closing that gap needed a new seam, not
  a fix, which is why it waited for explicit approval rather than shipping with
  the rest of this campaign. `Conn` itself stays private; only the one
  accessor is exposed. Consumed immediately by `llmclient`'s
  `EventIterator.next` (see that module's changelog).
  No new test in this module — the mutation proof lives in `llmclient`, the
  first real consumer of the new accessor (reverting it there turns
  `llmclient`'s `EventIterator.next` cancelation test red).
  `zig build test-http` — 453/453 (unaffected; existing internal call sites
  are unchanged).
- **2026-08-22** — Closed the remaining cancelation collapses in `Client`: three
  more `else`-shaped body-transfer catches, and a distinct, sharper bug in the
  request-head write that `readAllAlloc`'s fix (entry below) did not touch.
  **Body transfer.** `getToFile`, `putFile` and `putFilePlain` had the identical
  shape `readAllAlloc` did — `res.reader().streamRemaining(...)` /
  `fr.interface.streamExact64(...)` caught with `error.WriteFailed => ...,
  else => error.ReadFailed`. Each stream pairs a network endpoint with a local
  file endpoint, so only one arm of each was actually the network side: the
  `else` in `getToFile` (reading the response body) and the named
  `error.WriteFailed` in `putFile`/`putFilePlain` (writing the request body).
  Those now route through `Conn.readFailure`/`writeFailure`; the local-file arms
  (`getToFile`'s file write, `putFile`'s file read) are unchanged; local I/O
  errors were already documented to collapse and ordinary files do not block
  indefinitely the way a silent network peer legitimately can, so there was no
  cancelation there to recover. In `putFile`/`putFilePlain`, recovering the
  cause has to happen **before** `Upload.abort()`, which destroys the
  connection `writeFailure` needs to read — reordered accordingly.
  **Request-head write.** A layer under all of the above: `writeRequestHead`'s
  own `w: *std.Io.Writer` parameter has nowhere to carry `Canceled` (like every
  `std.Io.Writer` call, a cancelation reaches it as bare `error.WriteFailed`),
  and every call site — `sendAndReadHead` (used by `request`/`requestPlain`) and
  both attempts in `requestStreaming`/`requestStreamingPlain` — used a bare
  `try`/`catch return error.WriteFailed` instead of asking `conn.writeFailure()`
  first. This one is worse than the body-side collapses: `error.WriteFailed` is
  exactly what `isStaleConnError` treats as a dead pooled connection worth a
  transparent retry, so a task-level cancelation landing during the head write
  of a *reused* connection used to be silently retried with the cancelation
  already spent, per the exact failure mode `Conn.readFailure`'s doc comment
  warns about — just reached from an angle that fix did not cover. All four
  call sites now consult `conn.writeFailure()` before `isStaleConnError` looks
  at the result.
  Four new tests, each confirmed to fail with its own fix reverted and to pass
  restored: `getToFile`/`putFile` reuse the same silent-peer shapes `readAllAlloc`
  and the two `Server` cancelation tests established; the two head-write tests
  pad a header past the kernel's `tcp_wmem` autotuning ceiling (this client has
  no seam to shrink its own `SO_SNDBUF`, unlike `Server`'s tests, which own both
  ends of the loopback pair) against a peer that never reads a byte.
  `putFilePlain`'s and `requestStreamingPlain`'s fixes are structurally identical
  to `putFile`'s/`requestStreaming`'s and share `Conn.writeFailure`; not
  separately mutation-tested.
  Examined and left alone: `h2_client.Session.init`'s own `flushWire` (called
  from `Client.zig`'s h2 dial paths) already collapses any writer failure,
  `Canceled` included, one layer below where `Client.zig` could recover it —
  naming the variant at the call site here would be cosmetic; the actual fix
  belongs in `h2_client.zig`, out of this sweep. `dir.createFile`/`openFile`/
  `file.stat` fold `File.OpenError`/`StatError` (which carry `Io.Cancelable`
  directly, no `err`-field recovery needed) into one arm too, but that is a
  documented, deliberate mapping ("File-system failures map to
  `error.WriteFailed`/`error.ReadFailed`") predating this sweep, not an
  oversight — left as documented.
  `zig build test-http` — 453/453.
- **2026-08-22** — `Response.readAllAlloc` stops laundering a canceled body read
  into `error.ReadFailed`. `std.Io.Reader.LimitedAllocError` (`allocRemaining`'s
  error set) is exactly `{OutOfMemory, ReadFailed, StreamTooLong}` — no
  `Canceled` variant to switch on — but the `else` arm that used to catch
  `ReadFailed` threw away the real cause a call after `Conn.readFailure` had
  already recovered it from `conn.sr.err`/`.sw.err` (the same recovery every
  other read/write site in this file already uses, see its doc comment at
  `Client.zig:1039`). The switch is now exhaustive over the three actual
  variants (`error.ReadFailed => res.conn.readFailure()`), so the next variant
  `LimitedAllocError` grows is a compile error here too, not a silent
  mis-map. Pinned by a new loopback test whose peer sends a `Content-Length: 5`
  head and then no body at all, so the read is genuinely parked when a
  concurrent task cancels it; confirmed to fail (`expected error.Canceled,
  found error.ReadFailed`) with the fix reverted to the old `else` arm, and to
  pass restored. `zig build test-http` — 449/449.
- **2026-08-22** — `Server`'s per-connection reader and writer stop reporting a
  canceled connection as a stalled peer. Internal change, no API surface moved:
  `Client` already carried `Canceled` in its `Error` set and already recovered it
  from `Conn.sr.err`/`Conn.sw.err`, and `BindError`/`ServeError` already carried it
  for the listener — the connection path was the half that did not. Two distinct
  blind spots.
  **(1) The stall timeouts are raw `poll(2)`, which is not a `std.Io` cancelation
  point at all.** `std.posix.poll` restarts itself on `EINTR`, and a thread parked
  in a syscall `std.Io` never registered is not signalled in the first place — so a
  `Group.cancel` over the connection tasks (the shutdown a consumer running `serve`
  on its own task performs) left every idle keep-alive connection sitting out its
  full `read_timeout_ms`, and then filing itself as `timed_out`: a slowloris, by the
  server's own account. `TimeoutReader.streamFn` and `TimeoutWriter.pollOut` now ask
  `Io.checkCancel` once the wait ends, on the timed-out **and** the poll-failed path.
  **(2) Past the poll, the reason was flattened.** `Reader.StreamError` /
  `Writer.Error` cannot carry `error.Canceled`, so std parks the real cause on the
  concrete `net.Stream.Reader.err` / `.Writer.err`; both wrappers now take the
  concrete socket reader/writer instead of a bare interface and consult that field
  in `readFailure`/`writeFailure` before mapping.
  Because neither vtable's error set can be widened, the recovered verdict is
  recorded out of band in `canceled`, beside the existing `timed_out` and for the
  same reason std does it — and deliberately *beside* it, not folded into it: a peer
  that stopped talking and a connection its own server abandoned are different
  events. Four tests, one per fixed path (read/write × poll/socket), each confirmed
  to fail with its own fix reverted and to pass with it restored.
  `h2_server.serve`/`serveStream` are untouched: they take a caller-supplied
  `*Reader`/`*Writer` and own no fd, so they have no concrete reader to ask. Served
  over `Server`'s own socket (`enable_h2c`) they get the fixed wrappers for free;
  used as the BYO-TLS entry point, recovery belongs to whoever owns the transport.
- **2026-08-22** — `proxy` sizes its address-formatting buffer as
  `netaddr.max_ip_text_len` rather than a hand-picked 64, following `netaddr.formatIp`'s
  new fixed-size parameter.
- **2026-08-18** — test/tooling only, no API change. Closed two gaps an audit of the
  two entries below found.
  **(1) Regression tests for the Plain-side `owned` double-free fix.** The entry below
  added dedicated crash-reproducing tests for `requestInner`/`requestStreaming`
  (`"pool: stale-conn retry whose redial ALSO fails does not double-free conn"` and the
  `requestStreaming` counterpart); `requestInnerPlain`/`requestStreamingPlain` got the
  identical `owned`-boolean fix one commit earlier (caught pre-commit when it segfaulted
  a test during development) but shipped with no test of their own that would catch a
  regression. New tests `"requestPlain: pool: stale-conn retry whose redial ALSO fails
  does not double-free conn"` and `"requestStreamingPlain: pool: stale-conn retry whose
  redial ALSO fails does not double-free conn"` mirror the existing pair exactly, reusing
  the same raw-socket origins (`staleConnNoRedialOrigin`/`staleConnRstNoRedialOrigin` —
  already TLS-free, so nothing about the origin changes) — the streaming one needs the
  same treatment its TLS-side counterpart did: `staleConnRstNoRedialOrigin`'s hard
  `SO_LINGER{onoff=1,linger=0}` RST plus `write_buffer_size = 8`, because
  `requestStreamingPlain`'s retry fires only off a **write** failure and a plain FIN
  close does not fail a small buffered write. Verified in both directions, the way the
  entry below did: reverting each `owned = false;` alone reproduces the exact
  double-free — a segfault inside `Conn.destroy`, called a second time from
  `errdefer if (owned) conn.destroy();` — and restoring both is green.
  `zig build test-http` — 444/444 pass, native, `-Doptimize=ReleaseFast` and
  `-Doptimize=ReleaseSafe` both included.
  **(2) `modules/http/sizeprobe/` is now gated.** It is the only proof of the plaintext
  split's central claim (zero TLS symbols, ~325 KB saved — see the split's own entry
  below) and had its own standalone `build.zig` that nothing in the repo referenced: not
  the root `build.zig`, not `scripts/test.sh`, not CI — an artefact whose check never
  runs is worse than none, because it still looks authoritative. `scripts/
  check-http-sizeprobe.sh` wires it into `scripts/test.sh` beside the other `check-*`
  steps (all three call sites: `harness_smoke`, `cmd_changed`, `cmd_all`/`cmd_build`).
  Chosen level: build BOTH probes (catches rot in either) for `x86_64-linux-musl` only,
  and assert `probe_after_syms` links **zero** TLS/certificate/curve/hash symbols — the
  property that actually matters and is stable under unrelated code churn, not an exact
  byte count that drifts for reasons unrelated to this property and gets disabled once it
  starts failing. One target, not the two `sizeprobe/run.sh` cross-builds for the
  measured size delta: the property under gate is a Sema *reachability* fact (does the
  plaintext call graph name a TLS/crypto decl at all), which does not vary by
  architecture the way the 32-bit/big-endian bugs `check-portable` hunts for do, so a
  second cross-compile would double this gate's wall time for zero additional coverage
  of what it asserts; the mips-linux-musleabi leg and the byte-count table stay in
  `run.sh`, run by hand before a tag. ~30s when `Client.zig` (or anything it pulls in)
  actually changed content, near-instant otherwise (Zig's own build cache); silent on
  success, since `scripts/test.sh`'s `step` treats any stderr as a FAIL even at exit 0.
  Verified it fires: temporarily made `dialPlain` reach `ensureCaBundle()` behind a
  runtime `url.scheme == .https` check (mirroring the original bug's shape — a *runtime*
  branch Sema cannot prove dead) — the gate failed, listing the linked `Certificate`/hash
  symbols by name; reverted, gate green and silent again.
- **2026-08-18** — **BEHAVIOURAL, not breaking** — fixed the double-free the entry
  below left in place in the shipped `requestInner`/`requestStreaming`: a dial
  failure immediately after the stale-connection retry's `conn.destroy()` left
  `errdefer conn.destroy()` armed over an already-freed `conn`, so the errdefer
  fired again on the same pointer. Reproduced directly for both functions
  (not just reasoned from the shape): a raw-socket test origin serves one
  request then hangs up, so the pool hands the next call a stale connection;
  the listener is then closed before the retry's redial, forcing that redial
  to fail too. Against the pre-fix code this segfaulted inside `Conn.destroy`
  — called a second time from the `errdefer` — in both `requestInner` (via
  `client.request`) and `requestStreaming` (which needed a tiny
  `write_buffer_size` to force the request head's buffered write to actually
  hit the socket, since the ordinary 4 KiB buffer never drains for a head
  that small). Fixed with the same `owned`-boolean idiom the plaintext path
  already used (`errdefer if (owned) conn.destroy()`, `owned` toggled around
  each explicit `conn.destroy()`), so the module now has one double-free-safe
  idiom instead of two. While re-reading `requestInner`'s redirect branch for
  the same shape, found a second, independent instance: `conn.destroy()` ran
  *before* `url = http.Url.parse(resolved) catch return error.BadRedirect;`,
  so a redirect `Location` header that resolves to text `Url.parse` rejects
  (a live, peer-controlled input — `resolveLocation` copies an absolute
  `http(s)://` Location through verbatim, only length-checked) hit the same
  bare-errdefer-over-a-freed-`conn` bug. Reordered to parse before
  destroying, matching the ordering `requestInnerPlain`'s redirect branch
  already used. Swept the rest of the module for the same
  `conn.destroy(); … try …` shape (`connectH2c` and everywhere else that
  dials): no other instance found — every other fallible dial in the module
  is a first-ever dial with nothing already destroyed to double-free.
  **What changes for a caller of `Client.request`/`requestStreaming`:** in
  the narrow case of a redial-after-stale-detect failing, or a malformed
  absolute-URL redirect target, the call now returns the ordinary typed error
  (e.g. `error.ConnectFailed`, `error.BadRedirect`) instead of the process
  crashing or corrupting the allocator via a double-free — no API/signature
  change, and every other path is untouched. Pinned by two new regression
  tests (`"pool: stale-conn retry whose redial ALSO fails does not
  double-free conn"` and the `requestStreaming` counterpart); `zig build
  test-http` — 442/442 pass, `-Doptimize=ReleaseFast` included.
- **2026-08-18** — **ADDITIVE** — `Client` gains a plaintext-only call graph:
  `requestPlain`/`requestStreamingPlain`/`putFilePlain` mirror
  `request`/`requestStreaming`/`putFile` exactly (redirect/retry/pooling
  behavior unchanged) but return `error.UnsupportedScheme` for any
  `https://` URL — direct or via a redirect hop — instead of dialing TLS.
  `request`/`requestStreaming`/`putFile` themselves are **source- and
  behavior-unchanged**; `dialConn` is now a two-line dispatcher onto two new
  private decls, `dialPlain` and `dialTls` (split out of its former single
  body), and those two existing entry points still go through `dialConn`
  exactly as before.
  - **Why:** a consumer (a device agent on an 8 MB router overlay)
    measured `http.Client` at **+351 000 B (+49%) on x86-64
    musl/ReleaseSmall and +607 200 B on big-endian MIPS32** for two
    plaintext one-shot operations (a `putFile` upload, a `request` +
    `streamRemaining` fetch, both to an IP literal, no TLS/redirects/reuse).
    A follow-up measurement attributed 89.8% of that (325 760 B) to one
    cause: `dialConn` computed `tls_needed` from a *runtime* URL value, so
    its `if (tls_needed)` branch forced Sema to analyse the whole TLS client
    (handshake state machine, X.509 parse/verify, every hash/curve/AEAD it
    pulls in) for every caller regardless of which branch ever actually ran.
    Refactoring the branches *inside* `dialConn` was tried first and does
    not help — a dispatcher that still names both `dialPlain` and `dialTls`
    keeps both reachable from anything that calls it. Only a caller that
    never mentions the TLS-side decl at all — the new entry points — drops
    the reference; this is the same mechanism that already gives HTTP/2
    (`connectH2c`, its own entry point `dialConn` never calls) zero cost
    when unused.
  - **Measured:** `modules/http/sizeprobe/` (a standalone probe, not wired
    into `zig build` — see its README) builds static `ReleaseSmall`
    executables performing the same two call sites that consumer measured, once
    through the TLS-capable entry points and once through the new
    plaintext-only ones: **324 888 B saved on x86-64-linux-musl** (within
    1 KB of the 325 760 B predicted for "the TLS reference" alone) and
    **685 328 B saved on mips-linux-musleabi** (big-endian MIPS32). `nm` on
    an unstripped build of the plaintext-only probe shows **zero**
    `tls.Client`/`Certificate`/curve/hash symbols on either target (the same
    grep matches 196 symbols on the TLS-capable probe, proving the grep
    itself is not vacuous).
  - **A real bug found and fixed along the way, scoped to the new code
    only:** the naive port of `requestInner`/`requestStreaming`'s
    stale-connection-retry shape (`conn.destroy(); conn = try
    c.dialPlain(url);` inside a scope still covered by `errdefer
    conn.destroy()`) double-frees `conn` if the redial fails, or — new to
    the plaintext path — if a same-scope scheme check on a redirect target
    returns an error after the old connection was already destroyed. Fixed
    in `requestInnerPlain`/`requestStreamingPlain` with an explicit `owned`
    boolean guarding the `errdefer`, and the redirect-scheme check was
    reordered to run *before* `conn.destroy()` rather than after. **The
    same latent shape exists in the shipped `requestInner`/
    `requestStreaming`** (a dial failure immediately after the
    stale-connection retry's `conn.destroy()`) — left untouched per this
    change's no-behavior-change constraint on existing callers; narrow and
    only reachable when a redial right after a stale-pooled-connection
    failure itself fails.
  - **Regression guard, honestly scoped:** a Zig test
    (`"requestPlain/requestStreamingPlain/putFilePlain: https:// is
    rejected before any dial"`) proves the *behavioral* half —
    `error.UnsupportedScheme` and `dialCount() == 0`, i.e. no socket ever
    opens — plus loopback functional tests prove the plaintext path
    actually works (GET/POST/PUT-a-real-file, pooling). No Zig test can
    prove a symbol's *absence* from a differently-scoped binary — that is
    what `sizeprobe/` is for, and it is not part of `zig build test-http`.
  - Docs: README.md gains a "Plaintext-only client" subsection under
    "Client API" plus a bullet in "Client behavior notes"; SPEC.md's design
    section and Verification section both gain an entry.

- **2026-08-18** — **BREAKING (narrow)** — three fail-open `std.debug.assert` guards on
  caller-supplied sizing became checked errors / a defensive restructure, the same
  `reset()` shape as the 2026-08-13 entry below: `assert` is `if (!ok) unreachable;`,
  compiled to nothing in `ReleaseFast`/`ReleaseSmall`, so each was a precondition that
  held only in the modes nobody ships.
  - `range.zig`'s `MultipartRanges.writeBody` — this morning's `7dff02d` added
    `std.debug.assert(r.end < data.len)` ahead of `data[r.start..r.end+1]` as a guard
    against a caller passing `data`/`ranges` resolved against different `total`s (R2 and
    R3 are deliberately decoupled — a `ResolvedRange` set can be resolved long before the
    `data` it is later served against is even chosen). `writeBody` now returns
    `WriteBodyError!void` (`std.Io.Writer.Error || error{RangeOutOfBounds}`), pre-checking
    every range against `data.len` **before** writing anything, so a mismatch fails
    atomically rather than emitting a truncated multipart body. Verified no in-repo caller
    reaches the old bug: `staticfiles` (the module's only in-repo consumer) never calls
    `writeBody` — it falls back to a full 200 on multi-range requests — so this was an
    unsound public API with no live blast radius yet, not a shipped defect.
  - `bufpool.zig`'s `BufferPool.release` — `std.debug.assert(slab.len == p.slab_size)` was
    the only guard against a caller returning a wrong-sized slab into the shared idle
    pool. Restructured instead of erroring: a mismatched `slab` is now freed rather than
    pooled, so `acquire`'s "always exactly `slab_size`" postcondition holds
    unconditionally rather than by caller cooperation — no signature change, `release`
    still never fails. Matters because a bad slab re-entering the pool would surface
    downstream, at `Client.connectH2c`, which trusts an acquired slab's length without
    re-checking.
  - `Client.zig`'s `connectH2c` — `std.debug.assert(bp.slab_size == slab_len)` guarded
    `slab[0..read_buffer_size]` / `slab[read_buffer_size..]`, a fixed-offset split with no
    length check of its own. `Options.buffer_pool` and `read_buffer_size`/
    `write_buffer_size` are two independently caller-supplied config points with no
    type-level link, so a checked error is the right shape here (not a restructure): the
    check now runs before any allocation or I/O and returns the new `Error.
    BufferPoolSizeMismatch`.
  Swept the rest of `modules/http/` for the same shape (an `assert` immediately guarding
  an index/slice/cast of caller-supplied data) and found nothing else load-bearing: every
  other `std.debug.assert` in the module either guards a pure state-machine/protocol
  invariant with no adjacent unchecked memory op (`Server.zig`'s `bind`/`beginGzip`/
  `beginStreaming`, `h2.zig`'s role/window-sign/assembly checks, `h2_server.zig`'s
  `removeJob`, `proxy.zig`'s backend-XOR), or sits ahead of an operation that is
  independently self-bounded regardless of the assert (`h2_client.zig`'s `readBody` uses
  `@min(buf.len, src.len)`; `Client.zig`'s pool reap loop guards `reap_n < max_reap_batch`
  in the loop condition itself; `h2.zig`'s `parseFrame` validates `payload.len` per frame
  type independently of the `payload.len == h.length` assert). Two are flagged for a
  follow-up, not fixed here (out of proportion for this pass — both ripple through
  multiple call sites' signatures/error sets): `h2.zig`'s `FrameHeader.encode`
  (`std.debug.assert(h.length <= max_allowed_frame_size)` ahead of three `@intCast`s that
  shift-and-narrow `h.length` into wire bytes — `encodeRawFrame`, the public primitive
  every frame encoder calls, does not itself bound `payload.len` before handing it to
  `FrameHeader.length`, so a payload over 16 MiB reaches the narrowing casts unchecked in
  `ReleaseFast`); and `Server.zig`'s `ResponseWriter.init`
  (`std.debug.assert(opts.compression == null or opts.gzip_scratch != null)` ahead of
  `beginGzip`'s `rw.gzip_scratch.?` — the one in-repo caller, `serveOne`, already computes
  the safe combination before calling `init`, so this is reachable only via direct
  `ResponseWriter` construction outside `serveStream`, but `init` is `pub` and the two
  `InitOptions` fields have no type-level link either).
  `zig build test-http` — 436/436 pass, native, `-Doptimize=ReleaseFast` included (the
  mode all three old asserts vanished in). Three new tests pin the fixes; each is
  meaningful in every optimize mode, unlike the assert it replaces, because each now
  exercises real control flow rather than a safety check.
- **2026-08-18** — `check-portable` (wasm32-wasi 32-bit probe) fixes, 10 sites across 3
  files, none behavior-changing on a 64-bit host. `http` is a hub dependency (19 `.any`
  modules import it — acme, cookies, cors, grpc, health, idempotency, jwt, mcp-http,
  openapi, ratelimit, requestid, router, security-headers, sessions, staticfiles,
  tracecontext, validate, webhooksig), so `Server.zig:2696`'s `day_names[day.day % 7]`
  (`day.day` is `u47`, indexing wants `usize`) alone was blocking the wasm32 compile of
  all of them. Fixed, plus everything else the wasm32 test-binary compile turned up once
  that first error stopped hiding the rest:
  - `Server.zig:2696` — index with `@intCast(day.day % 7)`. `day.day` stays `u47` (a
    deliberately wide day counter); the `% 7` bounds the *result* to 0..6 before the cast,
    so the narrowing can never truncate real bits regardless of target width — casting the
    bounded result, not the wide field, is the safe direction.
  - `Server.zig:4595`/`:4610`, `h2_server.zig:3218` — `Reader.take()` wants an exact
    `usize`; the caller had a `?u64` `content_length`. `content_length` itself stays `u64`
    (RFC 9110 puts no bound on it, and `ContentLengthReader` streams it rather than
    materializing the whole body) — only these three test call sites, which read a short
    literal body straight into memory, cast down at the call.
  - `range.zig:462` (`MultipartRanges.writeBody`, the only production-code site) + 3
    mirrored test sites — `data[r.start .. r.end + 1]` wants `usize` bounds;
    `ResolvedRange.start`/`.end` stay `u64` (a representation's byte offsets are not bounded
    by any one host's address space per RFC 7233). The doc'd invariant (`data.len == total`
    used to `resolve()` the ranges) is what makes the cast safe — `resolve` clamps every
    range to `total`, and `data` is an actual in-memory slice, so `r.end` can never exceed
    `data.len - 1`. `writeBody` also gained a `std.debug.assert(r.end < data.len)` ahead of
    the cast as a guard against a caller passing mismatched `data`/`ranges`.
  - `h2_server.zig`: `FrameWatcher.data_bytes` and the `StagedReader`/`awaitAtLeast` plumbing
    around it narrowed from `atomic.Value(u64)`/`u64` to `atomic.Value(usize)`/`usize`. Both
    are private test-harness types tallying bytes already sitting in an in-memory
    `ArrayList`, so `usize` is the *correct* width, not just a target-compatible one; this
    also sidesteps wasm32-baseline's lack of 64-bit atomic load/RMW support.
  Verified: `zig build portable-http` no longer reports any `modules/http/src/*` error (the
  25 that remain are `[wasi-surface]` gaps in `lockfree`/`workerpool`, both fixed by other
  work, plus `http`'s own `std.Thread.spawn`/`clock_gettime` wasi-surface findings, which a
  real-threads 32-bit target would not hit). `zig build test-http` — 433/433 pass, native,
  unchanged. Cascade check: `zig build portable-acme` and `zig build portable-staticfiles`
  both now fail only on their own `[wasi-surface]` thread-spawn/libc findings — the
  `day.day`-cascade error is gone from both, confirming the fix clears the shared blocker.
  Compile-only fixes (provably safe by a bound already in the value — modulo or an
  in-memory-slice invariant — not independently testable without a >4 GiB buffer this host
  cannot allocate): the `Server.zig`/`range.zig` `@intCast` sites. Has behavioral coverage
  from pre-existing tests (the atomic narrowing changes what the existing flow-control
  tests already assert byte-for-byte): the `h2_server.zig` `usize` narrowing.
- **2026-08-18** — **BREAKING (narrow) + additive** — three fixes from the same audit report,
  landed together: this module has the most consumers in the collection (three, two outside
  the repo), so every change was checked for "does an existing caller passing no new options
  still get the same bytes on the wire".
  **(1) `Options.server_name`/`Date` can now be suppressed through `Server`, not only through
  `serveStream`.** `StreamOptions.server_name` was always `?[]const u8` and `.now` was always
  `?Now` (null = omit), because `serveStream` is the composable codec layer meant to be driven
  with no `Server` at all — but `Server.Options.server_name` was a non-optional `[]const u8` and
  `connMain` always synthesized a non-null `Now`, so a caller going through `Server` (the entry
  point almost everyone uses) had no way to reach the header-free state the socket-free path
  always could. `Options.server_name` is now `?[]const u8` (default unchanged: `"zig-libs-http/0.1"`;
  null = omit `Server`) and `Options.emit_date: bool = true` governs `Date` the same way `false` =
  omit, matching `StreamOptions.now = null`'s effect without spending the `Now` type on a surface
  that only ever wants "the server's own clock or nothing". Pinned by three new `serveStream`
  goldens (each suppression alone, then both together) and two live-loopback `Server` tests, one
  of which asserts the socket path's suppressed head is byte-identical to the socket-free one —
  that agreement is the fix. **Source-breaking, narrowly:** any caller constructing `Options` with
  a string literal or a `[]const u8` value for `server_name` is unaffected (still coerces); a
  caller that *reads* `options.server_name` back out and treats it as non-optional (e.g. passes it
  directly where `[]const u8` is expected) stops compiling. No in-workspace consumer does this —
  verified before landing — and none sets `server_name` at all today.
  **(2) `Server.bind` no longer discards the underlying `std.Io.net` error.** `BindError` stays the
  same two-tag shape (`BadAddress`/`ListenFailed`/`Canceled` — no exhaustive `switch` breaks), but
  the real error each collapsed (`IpAddress.parse`'s `ParseError`, or `IpAddress.listen`'s
  `ListenError` such as `AddressInUse`/`AddressUnavailable`) now survives in the new
  `bindErrorName()` accessor (`@errorName`, a static string — same shape `probe.ConnectOutcome`
  uses for the same reason: `std.Io.net` reports an `anyerror` here, not an errno, so there is no
  numeric code to carry). Purely additive. Pinned by two new tests: a forced `AddressInUse` (a
  second listener on an already-bound port, no `SO_REUSEADDR`) asserts the exact tag survives; a
  forced address-parse failure asserts *a* name survives without pinning which std parse-error tag
  produced it.
  **(3) Documentation only, no code change:** `Options.max_body_bytes` defaults to 1 MiB — any route
  that streams or accepts real uploads must set it to `null` or every body over 1 MiB gets a 413
  before the handler runs, now stated in README where a new consumer meets the option, not only in
  SPEC. Its struct-level asymmetry with `h2_server.Options.max_body_bytes` (`null`) is now documented
  rather than left implicit: `connMain` forwards `Options.max_body_bytes` verbatim into
  `h2_server.Options` for an `enable_h2c` connection, so a `Server`-based consumer gets the same
  hardened default on both protocols — the null default only matters for a caller invoking
  `h2_server.serve`/`.serveStream` directly (BYO-TLS, same permissive-by-default reasoning as
  `StreamOptions.max_body_bytes`). Both defaults are unchanged; nothing was silently uncapped or
  capped as part of this. Also documented: a response over `response_buffer_size` (default 4 KiB)
  switches to chunked framing silently, which has bitten a consumer whose own minimal HTTP client
  does not decode chunked — it now sets an explicit `Content-Length` on every such reply, and the
  README says so next to the option instead of only in a SPEC bullet.
- **2026-08-13** — **BEHAVIOURAL, not source-breaking** — `Client`'s two timeout
  options now bound blocking I/O. Neither did before: `connectTimeout()` was
  `_ = c; return .none;` (the real body commented out behind a
  `TODO(zig-0.16.0)`, because `Io.Threaded` **panics** — "TODO implement
  netConnectIpPosix with timeout" — on a non-`.none` `ConnectOptions.timeout`),
  so `connect_timeout_ms` was read by nothing while being advertised and
  defaulted to 5000; and `total_timeout_ms` had exactly one enforcement site,
  `checkDeadline` at the top of the *redirect* loop, so nothing checked it
  inside the dial, the TLS handshake or any read. Measured against a peer that
  accepts and then says nothing, a request hung indefinitely (>25 s, killed) in
  Debug, ReleaseSafe and ReleaseFast alike — over TLS and over plain http, so
  not a handshake quirk — and the same held for a connect the peer never
  accepted. No option value avoided it.
  The fix does not wait for std to grow a per-read deadline; it uses the
  mechanism std already has. Each blocking phase runs on a concurrent task
  (`runBounded`), and blowing the deadline **cancels** it: `Io.Threaded`
  implements cancelation by signalling the task's thread until the in-flight
  syscall returns `EINTR`, so a blocked `readv`/`connect` unwinds with
  `error.Canceled` instead of never returning. `connect_timeout_ms` now bounds
  name resolution + `connect` (`ConnectOptions.timeout` stays `.none`
  forever — that is the field that panics); `total_timeout_ms` bounds a whole
  `request` and, from the call, an `Upload.finish`. All four scenarios now
  return `error.Timeout` at 300–301 ms against a 300 ms budget in all three
  optimize modes, pinned by four tests that each run the call under a hard
  8 s watchdog so a regression is RED rather than hung, plus a fifth that
  drives the no-concurrency fallback on an `Io` with `concurrent_limit =
  .nothing`.
  Two consequences worth naming. Response **body** reads are still unbounded
  (the caller drives them), as is an `H2Session` past its dial and *everything*
  on an `Io` with no unit of concurrency to give — all three are now stated in
  `Options`, the module doc and the README instead of being implied by a knob
  that did nothing. And cancelation had to be made visible to the client:
  `std.Io.Reader`/`Writer` collapse it into `ReadFailed`/`WriteFailed`, which
  `isStaleConnError` treats as a dead pooled connection worth retrying — the
  retry would have absorbed the one cancelation the task gets and blocked
  again, with `Future.cancel` waiting on it forever. `Conn.readFailure` /
  `writeFailure` recover `error.Canceled` from the socket reader/writer, and
  the retry site now re-checks the deadline before starting fresh work.
- **2026-08-13** — *no behaviour change* — two paths that had never been executed are
  now covered. (1) `proxy.relayFailed`'s **h2** arm (`forwardH2`, `:347`/`:350`/`:351`):
  the existing 502-instead-of-mutilated-200 test drove the h1 forward path only,
  so the second relay loop was asserted by shape alone. The new h2c integration
  test reaches it with a real `http.Server` backend — which cannot overrun the
  copy-store *byte* budget (it has the same one) but can overrun the *field
  count*, because the backend's managed `Date`/`Server`/`Content-Length` cost it
  no table slot yet arrive at the proxy as ordinary headers that do, and the
  proxy adds `Via` on top. Restoring the old `catch {}` on the h2 arm alone
  turns it red (`expected 502, found 200`) while the h1 test stays green.
  (2) `Client`'s `error.EntropyUnavailable` (`dialConn:1099`) is now driven by a
  fault-injected `Io`. Replacing `try io.randomSecure` with the `io.random` that
  line rejects reports `expected error.EntropyUnavailable, found error.TlsFailed`.
- **2026-08-13** — **BEHAVIOURAL, not breaking** — a **failed** `declareTrailers` /
  `declareTrailer` no longer leaves the trailer half-declared. Both
  `trailer_decl_len` and `declared_trailers_len` were advanced *before* the
  `Trailer` advert was re-registered through `putHeader`, and that call can
  fail on the copy-store budget; neither error arm restored either counter.
  The consequence was not counter hygiene. `declared_trailers` **is**
  `setTrailer`'s allow-list, so after a refused declaration `declaredTrailer`
  answered *true*: the caller's retry short-circuited as "already declared"
  and never re-advertised the name, yet `setTrailer` accepted it — putting a
  trailer field on the wire with no `Trailer` header naming it (**RFC 9110
  §6.6.2**), after a call that reported failure. The stuck counter also
  committed the response to chunked framing (`end` branches on
  `declared_trailers_len` alone) and made `setHeader("Content-Length", …)`
  return `InvalidHeader`, both for a trailer that was never declared. The
  second counter had its own effect: the refused name stayed in the generated
  advert text, so it reappeared in — and inflated the byte cost of — every
  later declaration, which could then fail for a budget it was not spending.
  Both are now rewound with an `errdefer`, the same shape `setHeader`'s
  `Trailer` branch already used; the two no longer disagree about what a
  refused declaration costs. Pinned by two tests (allow-list + framing, and
  advert poisoning). No error set or signature changed.
- **2026-08-13** — **BREAKING** `ResponseWriter.reset` returns `ResetError!void` (`error{HeadersSent}`)
  instead of `void`. Callers must `try` it or handle the error; `rw.reset();`
  stops compiling. It was made public earlier today guarded only by
  `std.debug.assert(!rw.sent_head)` — **which is compiled out in ReleaseFast
  and ReleaseSmall**, i.e. a fail-open precondition on a public API in the
  modes people deploy. Measured: an A/B probe whose two arms differed only by
  the `reset()` call put **two complete response heads on one connection** in
  ReleaseFast (`HTTP/1.1 200 OK … Transfer-Encoding: chunked\r\n\r\nHTTP/1.1
  200 OK\r\nContent-Length: 2\r\n\r\nbb`), with the first, chunked body never
  terminated — a response-splitting shape reached by ordinary API misuse, not
  by hostile input. `reset` clears `ended` and sets `body = .buffering` while
  leaving `sent_head` true, so the next `end()` calls `writeHead` again. Worse,
  `setHeader` still returned `HeadersSent` throughout, so a caller checking its
  return values saw nothing wrong. Debug and ReleaseSafe panicked instead. The
  precondition is now a returned error, so it holds in every optimize mode, and
  is pinned by a test that counts status lines on the wire.
- **2026-08-13** — **BEHAVIOURAL, not breaking** — a header or trailer rejected for
  byte exhaustion no longer keeps its name's bytes. `putHeader` and
  `setTrailer` dupe the name and *then* the value into a bump allocator that
  never rewinds, so a rejected pair permanently cost `name.len` of the copy
  store: a handler that retried with a shorter value had strictly less room
  than before it asked. Both now rewind to a mark on failure. This budget is
  what decides `proxy`'s relay-versus-502, so leaking it changed answers.
- **2026-08-13** — **BEHAVIOURAL, not breaking** — `declareTrailers` reports a byte-budget
  exhaustion as `error.HeaderBytesExhausted` rather than flattening it into
  `error.TooManyTrailers`. `TrailerError` carries both members precisely so the
  two limits can be told apart, and `setTrailer` already kept them apart; this
  one call site collapsed them and told a caller that declared ONE trailer that
  it had declared too many. No error set changed, so no exhaustive `switch`
  breaks — only the value a caller receives.
- **2026-08-13** — `Server.header_copy_bytes` (4096) is now **public**, and pinned by value.
  It was a private `const`, which meant `cookies.max_set_cookie_bytes` could
  not import it and the documented "same size as `http`'s copy store" coupling
  was a duplicated literal maintained by a comment in each file. `cookies` now
  imports it and asserts the relation at comptime. The value itself was
  unpinned downward: measured, 4096 → **2048 left the whole http + cookies
  suite green, 451/451, exit 0** — the only test that spends the budget is
  written as `header_copy_bytes / 4` and so follows the constant wherever it
  goes. Since `proxy.relayFailed` this number decides whether a proxied
  response relays or answers 502, so it is now pinned in both directions.
  Purely an addition.
- **2026-08-13** — **BEHAVIOURAL, not breaking** (`proxy`) — a backend response header the
  proxy cannot put on its own response is no longer dropped silently. Both
  relay loops (h1 and h2) used `catch {}`, so once the writer's copied-header
  budget or its 32-field table ran out, the client received a response that
  *looked* complete while missing whatever came after the limit: the
  `Location` of a redirect, the `WWW-Authenticate` of a 401, the `Set-Cookie`
  of a login, the `Content-Encoding` of a compressed body (which the client
  then decodes as plaintext). Neither end could tell. Such a response now
  answers **502** with the body `Bad Gateway: backend response headers could
  not be relayed`, carrying `Via` so the failing hop is identifiable; the
  half-relayed header set is discarded first, so nothing the backend sent
  rides along on the 502. **What changes for a consumer:** a backend whose
  response headers exceed this proxy's limits used to yield a mutilated 200
  and now yields a 502. Everything inside the limits is byte-for-byte
  unchanged. The injected response-side `Via` is treated the same way (an
  over-long `Via` chain is a 502, not a silently omitted hop); the *request*
  side keeps omitting it, since a header the backend never sees does not
  change what the client believes.
- **2026-08-13** — **BEHAVIOURAL, not breaking** (`proxy`) — the forced early
  `ResponseWriter.end()` at the end of both forward paths is gone. It existed
  so `writeHead` read the relayed header slices before the deferred
  `res.deinit()` freed the backend head buffer they pointed into; those bytes
  are copied now. **What changes for a consumer:** the response head reaches
  the wire when the serving loop ends the response rather than inside the
  handler, so middleware wrapped *around* the proxy can still touch headers
  after it returns — which is a gain (`sessions` saves its cookie there,
  `csrf` issues its token there, and both were silently losing the write on a
  proxied response), but it is an observable change of ordering. **Two halves
  of that this entry originally left out.** First, the same window lets a
  wrapping middleware `setStatus` over the *backend's* status and `setHeader`
  over a relayed backend header; those writes were previously inert
  `HeadersSent` no-ops, so a middleware that always sets a header now silently
  overrides the origin instead of losing to it. Second, the gain is
  conditional: it holds only while the proxied body fits the response buffer.
  A larger body trips `beginStreaming` → `writeHead` inside `streamRemaining`,
  so the head goes out inside the handler exactly as before and the
  post-proxy middleware write is lost again — on precisely the large
  responses where it is least likely to be noticed.
- **2026-08-13** — `ResponseWriter.reset` is now **public**. It discards everything composed so
  far — status, header table, copied bytes, declared trailers, buffered body —
  and is legal only while nothing is on the wire. A handler that composes a
  response and only then discovers it cannot finish it (`proxy` above)
  otherwise has no way to stop the half-built answer from riding along with
  the error status that replaces it. Purely an addition.
- **2026-08-12** — Docs: `setTrailer`'s doc still claimed name and value are stored **without**
  copying and must stay valid until `end`. They have been copied since the
  fix below; the doc was describing the defect it repaired.
- **2026-08-12** — **BREAKING** `Client.Error` gains `error.EntropyUnavailable`. An exhaustive
  `switch` over it stops compiling until it handles the new case; a `catch |e|
  switch (e) { ... else => }` is unaffected, and every in-repo consumer
  (`proxy.statusForBackendError`, `llmclient.mapHttpError`, `h2_upstream`)
  already uses `else`. It exists because `dialConn` now draws TLS key material
  with `io.randomSecure` instead of `io.random`. `std.Io.random` is a CSPRNG
  whose contract permits a silent fallback to a weaker seed
  (`std/Io.zig:2462`), and the default `Io.Threaded` takes it — seeding from
  pid + wall clock + an ASLR pointer. This is the one place in the library
  where that mattered most: the caller hands over `io` because they want
  **sockets**, and the ClientHello random and key share for every HTTPS
  request were being drawn from that same capability with no signal at the
  call site. Now it fails closed instead.
- **2026-08-12** — **BREAKING** `SetHeaderError` and `TrailerError` gain
  `error.HeaderBytesExhausted`. An exhaustive `switch` over either set stops
  compiling until it handles the new case; a `catch |e| switch (e) { ... else
  => }` is unaffected. It exists because header and trailer name/value bytes
  are now COPIED into the response writer rather than borrowed from the
  caller, which buys a byte budget the borrowing version did not have.
- **2026-08-12** — Header and trailer bytes are copied at `setHeader` / `setTrailer` /
  `addSetCookie` time. **This fixes a use-after-scope**: `writeHead` runs
  inside `end()`, which both servers call after the handler returns, so a
  handler that formatted a value into a stack buffer had those bytes read
  after its frame was gone. The old contract ("name/value slices must outlive
  the response") was documented and unmeetable. Callers that worked around it
  with `threadlocal` buffers, or by forcing an early `end()`, no longer need
  to. Debug and ReleaseFast passed the defect by luck; only ReleaseSafe
  exposed it.

- **2026-07-29** — Response **trailers** — the write side, which was previously documented
  as out of scope. `ResponseWriter.declareTrailers` + `setTrailer` emit a
  trailer section after the terminating chunk on HTTP/1.1 (RFC 9112
  §7.1.2) and as a trailing HEADERS frame carrying END_STREAM on HTTP/2
  (RFC 9113 §8.1 — the last DATA frame therefore does not carry it), from
  the same handler code. Declaring trailers commits the response to
  chunked framing, so `Trailer` and `Content-Length` can never coexist,
  and every framing that cannot carry a trailer section (HTTP/1.0 peer,
  declared `Content-Length`, HEAD/1xx/204/304) is a typed error at set
  time rather than silently dropped output. Field policy is **deny-list ∧
  allow-list**: the RFC 9110 §6.5.1 forbidden set (framing, routing,
  request modifiers, auth, response control data, payload processing,
  plus connection-specific fields, `Cookie`/`Set-Cookie` and any `:`
  pseudo-header) is refused unconditionally, *and* a field must have been
  advertised in `Trailer` first — unconstrained trailers are a
  request-smuggling and cache-poisoning vector because intermediaries
  handle them inconsistently. The h2 **read** gaps closed with it: request
  trailers now reach the handler through the same `Request.trailer`
  surface as h1, and `h2_client.Response.trailers`/`.trailer(name)`
  surfaces response trailers (a trailer block containing pseudo-headers is
  dropped whole, §8.1). Anchored against **live curl 8.18 / nghttp2 1.68**
  on both protocols (`src/curl_interop.zig`), not only against our own
  client.
- **2026-07-19** — Security audit: hardened against HTTP request-smuggling (part of the
  collection-wide CRIT/HIGH audit; the root changelog records no further
  detail than this).
