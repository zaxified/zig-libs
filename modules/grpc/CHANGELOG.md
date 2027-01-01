# grpc — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **BEHAVIOURAL, SECURITY (server):** the request of a unary or server-streaming call has a deadline, `Router.options.request_timeout_ns`, a minute by default: a call whose one request message and end of stream are not here by then is answered DEADLINE_EXCEEDED at its next read (a client that has gone silent is still `http`'s to end, as a failed read). **To migrate:** the whole message has to arrive in that time whatever the client's `grpc-timeout`, which is about 70 kB/s for 4 MiB, so a server that raised `max_recv_message_size`, or has clients on slow links, raises `request_timeout_ns` with it. Before, a client without `grpc-timeout` that sent its message a few octets at a time kept a handler for as long as it liked, since every octet began `http`'s clock for a silent client again. 0 is the old behaviour. **NEW API:** `Router.options.max_call_ns` (the longest a call may last; its deadline is the earlier of this and the client's `grpc-timeout`, and `Call.remaining` reports that one), `Router.options.max_request_messages` (RESOURCE_EXHAUSTED at the message after), both off by default, and `Call.setReceiveDeadline(ns)` for a handler that reads a stream of requests. A method that reads a stream still has no clock unless one of these is set: a stream may be meant to stay open.
- **2026-12-31** — **BEHAVIOURAL (security fix, `health`):** `Watch` ends, with CANCELLED, within a second of its client resetting the stream or closing the connection. It waited for the next status change, a shutdown or the call's deadline; a client without `grpc-timeout` that went away left the handler for good, and under a `HandlerPool` as many such calls as the pool has workers stopped every other RPC. **New:** `Call.clientGone()`, the question a handler asks when it waits for an event of its own (`http.Server.PeerWatch` behind it; false where that cannot watch: HTTP/2 without a pool or dispatcher).
- **2026-12-25** — **Fix (`grpc.Client`, in `http`):** a call that the server refuses with a GOAWAY while its message waits for the flow-control window is made again on another connection then; it waited until that one was closed or its deadline passed.
- **2026-12-25** — **BUG FIX (`HandlerPool`):** when all handlers of the pool are busy, a call that waits on its connection gets the place of the one that ends. The pool counted that one still and refused the call (`REFUSED_STREAM`, UNAVAILABLE at the client after its retries). Since the pool exists; seen with a grpc-go client and as many handlers for the pool as for a connection.
- **2026-12-25** — **BEHAVIOURAL (fix, server):** `Call.sendInitialMetadata` sends the response head at once, as documented; it waited for the first message or the end of the call. Doc of `Interceptor.after`: what `messages_sent` says of a single reply.
- **2026-12-25** — **BEHAVIOURAL (server):** the reply of a method made with `Methods.unary` or `Methods.clientStreaming` leaves in one write with the status that follows it; it was flushed on its own before. Replies of a stream, and those a handler sends with `Call.send`, still leave one by one, now also over a server without an `h2_dispatcher`, where they waited until the handler returned or read (fixed in `http`).
- **2026-12-25** — **Fix (`grpc.Client`):** a call whose request still waited behind another call's write when the connection was lost is made again on its own, as gRFC A6 has it for a call that never left the client; it ended UNAVAILABLE without a retry policy. A wait of the client that runs out no longer takes a wake-up along that was another waiter's (`std.Io.Condition`, 0.17.1), which could hold a dial up for up to `min_connect_timeout_ms`, also when the wait returns as one that was woken; by reading, not seen. A call that the server refuses while the client closes ends CANCELLED like every other then, not UNAVAILABLE. New since the last release.
- **2026-12-25** — **BEHAVIOURAL (fix, server):** `Router.httpOptions` and `Router.h2ServerOptions` set `max_body_bytes` to null, whatever `base` says. It counts all messages of a request stream together, and its default of 1 MiB ended a client that streamed more with INTERNAL, "RequestFailed". `max_recv_message_size` bounds each message as before. For a limit on the whole stream, or for other handlers beside this one, set it in the options the two return. A request that is not gRPC is answered with 415 without waiting for its body.
- **2026-12-25** — **BUG FIX (in `http`):** calls that wait for a handler no longer hold up the ones that have one (`http`, CHANGELOG of the same day): a connection with more concurrent calls than handlers could stand still until the client's deadline.
- **2026-12-25** — **Added:** `grpc.Client` (new `src/client.zig`, `conn.zig`, `target.zig`, `retry.zig`), a client of a target beside `Channel`, for calls of any number of tasks at once. It finds the addresses (`Resolver`, a list, or `updateAddresses`), dials with gRPC's connection backoff over cleartext or TLS (ALPN `h2` required), balances (`pick_first`, `round_robin`), moves new calls away from a connection that got GOAWAY, and ends in good order (`close`). A `ServiceConfig` gives each method its deadline, message limits, wait-for-ready and retry policy (gRFC A6 with throttling and pushback; what a server says it did not process is sent again without one). Typed calls: `Client.unary`, `ClientStream`; untyped: `ClientCall`. New dependencies: `deadline`, `tlsclient`.
- **2026-12-25** — **Added:** keepalive for `grpc.Client` (`ClientOptions.keepalive`, gRFC A8): a PING after `time_ms` without a byte from the server, at least 10 s; no answer within `timeout_ms` ends the connection and its calls with UNAVAILABLE; a server that says `too_many_pings` doubles the interval. `ClientOptions.write_timeout_ms` (20 s) ends a connection whose socket takes nothing any more, keepalive or not.
- **2026-12-25** — **Added:** `Channel.sync`: calls of several tasks on one session shared by `h2_client.Session.share`; each step of a call then takes the session's lock. `Call.reset_code`: the code behind an `error.StreamReset`. `Timeout.toMillis`. Without `sync` a `Channel` does what it did.
- **2026-12-25** — **BUG FIX:** a `Call` whose `sendMessage` ended in `error.Canceled`, `error.Timeout` or `error.OutOfMemory` is over: the stream is reset, `finish` has CANCELLED, DEADLINE_EXCEEDED or INTERNAL, and later sends are `error.SendClosed`. A part of the message could be out, and the server read the next one as its rest: a message nobody had sent. Affected before: `error.OutOfMemory`, in every tag; the other two need `Channel.sync`, which is new. `Call.deinit` resets the stream (NO_ERROR) when the response ended before the request: against a server that does not reset it itself each such call kept a stream of the connection's limit.
- **2026-12-25** — **BREAKING (behaviour):** `grpc-previous-rpc-attempts` in a caller's metadata is `error.ReservedMetadata`; the client writes it itself.
- **2026-12-25** — **BUG FIX:** after the server reset the stream of a call whose response head had arrived, `Call.initialMetadata`, `metadataValue` and the status details of `Failure` read memory the session had already freed. They answer null (no details) now, and the doc says how long what was returned stays valid. Affected: every tag from 2026-08-14 on.

- **2026-12-23** — **BUG FIX:** a status message that begins or ends with a space arrives whole: that space goes out as `%20` (`encodeMessage`, `encodedMessageLen`). As white space around a field value it was dropped on the way, or refused by a strict peer.
  Affected: tags 2026-08-14 to 2026-12-19.
- **2026-12-23** — **BEHAVIOURAL (server):** SP and HTAB around the value of custom metadata are taken off before it is sent (`http` does it for every header and trailer; they are not part of a field value). Metadata that needs them goes under a `-bin` name.

- **2026-12-23** — Docs: the buffer contracts of `metadata.encodeValue` and `web.Decoder.push`.

- **2026-12-22** — **BREAKING (no-panic sweep):** `frame.encodeInto(out, message)` returns `error{ MessageTooLarge, WrongBufferSize }!void` (was `void`, with an `assert` on the buffer size and an unchecked `@intCast` of the length), and `frame.encodeAlloc` gains `error.MessageTooLarge` (a message over 4 GiB - 1 no longer fits the 4-byte prefix). **BEHAVIOURAL:** `Timeout.fromNanos` / `fromMillis` no longer overflow for a count near `maxInt(u64)` (rounding up is `ns / scale + 1` when there is a remainder); `Timeout.write` clamps a value above `Timeout.max_value` and returns the empty string for a buffer that cannot hold the wire form; `statusToError(.ok)` is `error.Unknown` and `ServerCall.fail(.ok, …)` records `.unknown` (was `unreachable` / an assert); `compression.compress` / `decompress` with `.identity` copy (were an assert); `statusDecodeMessage` / `statusEncodeMessage` fill a too-short `out` with what fits instead of asserting. Tests: the `sweep …` tests in `call.zig`, `status.zig`, `compress.zig`, `frame.zig`, `server_test.zig`. Delta mutation: see SPEC.

- **2026-12-15** — **NO CONSUMER-VISIBLE CHANGE:** whole-module mutation run, 359 of 405 killed, 30 equivalent or unobservable, 16 open; about 30 tests added at the edges of the frame limits, the gzip/zlib trailers, the reserved metadata names, the status-message escaping, the handler pool admission, the deadline checks and the content-type and timeout parsers. No source line of the module changed.

- **2026-11-21** — **Added, with a behaviour change:** gRPC-Web on the server (`application/grpc-web`, `grpc-web-text`, `+subtype`; new `src/web.zig`): the status in a trailer frame, base64 for `-text`. Behaviour change: such a request used to be answered `415`; `grpcContentType` now accepts those content types (and `streamRequest` routes them to the incremental body).

- **2026-11-21** — **Added:** `grpc-status-details-bin` as raw bytes: `ServerCall.setStatusDetails` (sent as a header on a Trailers-Only response, as a trailer otherwise) and `Failure.details` (owned, freed by `Failure.deinit`). The trailer name is now declared with the other status trailers.

- **2026-11-21** — **Added:** call-level interceptors: `grpc.Interceptor` (`before`/`after`) in `Router.interceptors` for the server, `grpc.ClientInterceptor` (`on_start`/`on_finish`) in the client `Options.interceptors`, `grpc.ClientOutgoing`. Defaults (none) change nothing.

- **2026-11-21** — **Added:** `grpc.HandlerPool` (new `src/pool.zig`, over `workerpool`; new dependency) and `Router.pool`: `httpOptions`/`h2ServerOptions` install it as the HTTP/2 dispatcher, so one connection's streams run concurrently on a bounded pool instead of one after another. Default (`pool = null`) unchanged.

- **2026-11-21** — **Added, with a behaviour change:** message compression (`gzip`, `deflate`; `grpc.compression`, new `src/compress.zig`). Request messages are inflated against `max_recv_message_size` while inflating (`RESOURCE_EXHAUSTED` past it, `INTERNAL` for a corrupt stream or checksum); `Server.Options.accept_encodings` and `send_encoding`, `Options.request_encoding` on the client, `Deframer.last_compressed`. Behaviour change: the client now advertises `grpc-accept-encoding: gzip,deflate,identity` (was `identity`) and the server answers with the same list, and a `grpc-encoding: gzip` or `deflate` request that used to be `UNIMPLEMENTED` is now served; a client that must stay identity-only sets `accept_encoding = "identity"`, a server `accept_encodings = .{ .gzip = false, .deflate = false }`. Nothing is compressed unless asked for.

- **2026-11-16** — New: standard `grpc.health.v1.Health` service (`Check`, `Watch`) with the `grpc.Health` status registry (`set`/`remove`/`get`/`shutdown`), `grpc.health.Service(getFn)` and `grpc.health.service_from_context` (new `src/health.zig`).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private monotonic OS read behind `Clock.monotonic` (duplicate-code pass) is replaced by the `clock` module: `Clock` is now `clock.Clock` (same fields, `.monotonic`, `now()`; additionally `.coarse` and `since()`). A failed read still gives 0; a negative timespec field now maps to 0 instead of tripping `@intCast`. New dependency: `clock`.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written hex-digit switch is replaced by `std.fmt.charToDigit(c, 16)` (same digits accepted, both cases, same results).

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0. test/`status` enum and error-set reflection use `field_values` / `error_set.error_names`. No behaviour change.
- **2026-10-18** — Constant time: `-bin` metadata encode/decode use `b64ct.standard_no_pad` instead of `std.base64` (new dep `b64ct`; padded and unpadded still accepted on receive).
- **2026-10-18** — Backlog: `-bin` metadata is std base64 (low; pre-tag constant-time sweep).
- **2026-10-10** — tests: deterministic fuzz driver `GRPC_FUZZ` over the existing harnesses (now generic over their choice source; the driver draws a corpus entry with 0-3 octets damaged, maybe truncated) with an in-suite reach test per harness. Harnesses: `deframerNeverPanics`, `fieldValuesNeverPanic`, `responseShape`. Verdict: 200,000 runs each, ReleaseSafe, clean.
- **2026-09-15** — **BEHAVIOURAL (new memory cap on receive, on by default):** audit `protobuf`
  F1, round-2 decision Q4 (cross-module, fixed together with `protobuf` in one commit). Both
  `Stream(Req, Rep).receive` (client) and `Methods(Req, Rep).Stream.receive` (server) used to
  call `pb.decode` with bare `protobuf.DecodeOptions{}` — no bound on decode-arena memory, only
  on wire length (`max_recv_message_size`, checked by `frame.Deframer` before `pb.decode` is
  even reached). `protobuf` measured a legal message 3.68 MiB on the wire, well inside this
  module's own 4 MiB default `max_recv_message_size`, driving `pb.decode`'s arena to 501.4 MiB.
  Both `decode_options` defaults now set `.max_arena_bytes = frame.default_decode_arena_bytes`
  (new constant, 8× `default_max_recv_message_size` = 32 MiB): generous for any realistic
  decode, but small enough that the F1 shape hits it at a small fraction of the wire-size limit.
  A caller that already overrides `decode_options` gets the new default too unless it also
  overrides `max_arena_bytes`, same as any other option field. `scripts/modtest protobuf` and
  `scripts/modtest grpc` both green, unchanged pass counts — the new coverage lives in
  `protobuf`'s own regression test, since the cap is enforced there; this side changes only the
  default value two call sites pass in.

- **2026-09-07** — Fuzz reach: all three harnesses ran on a single fixed input, and one of
  them never called the code it names. `adversarial.fuzzDeframerNeverPanics` and
  `fuzzFieldValuesNeverPanic` opened with `smith.bytes(&buf)` followed by a ranged length
  draw; a ranged draw reads eight octets as a little-endian u64 and returns the range MINIMUM
  when fewer than eight remain, and `bytes` had already eaten the seed, so `len` was **0 on
  every input**. In the deframer harness that `len` bounds the loop that pushes into the
  deframer, so `push` was **never called at all** — the harness fed the deframer nothing while
  its name promises "however they are chopped". Its `chunk` was a second casualty: drawn after
  the bytes, it was always the range minimum **1**, the one chopping that never puts a header
  boundary anywhere interesting. Both now draw with one `smith.slice(&buf)`, the chunk travels
  in the seed as a `value(u64)` word, and each has a corpus with a guard pinning measured
  numbers. Before → after: `fuzzDeframerNeverPanics` 0/11 seeds reaching `push` and 0 messages
  deframed → 11/11 and 109; `fuzzFieldValuesNeverPanic` 0/20 non-empty with 0 statuses, 0
  timeouts and 0 binary values resolved → 20/20 with 3, 2 and 6, and 92 octets percent-decoded.
- **2026-09-07** — `call_test.fuzzResponseShape` moved off scalar `Smith` draws onto
  `testkit.fuzz.Cursor`. Its corpus was a list of u64 words built by `shapeSeed`, which worked
  — the words were `& 0x07` so ranged draws survived — but was unreadable: no reviewer could
  tell which response shape a seed scripts, and no guard could be written against it. The
  choices now come out of one `smith.slice` as a byte script, so the harness is byte-first and
  a seed is a reviewable line. ⛔ Writing the guard immediately found a defect in the harness
  that the u64 corpus had hidden: the per-DATA-frame "keep the whole body" fraction was drawn
  **inside the `else` branch**, so a cursor read that only happened on one path shifted every
  later octet — the second DATA frame read the first frame's unused fraction as its own message
  number and was truncated by an octet meant for something else. Two whole messages scripted,
  one delivered. Every knob is now read unconditionally. Guard pins 11 of 11 seeds non-empty,
  4 Trailers-Only decisions, 4 DATA frames and 3 messages deframed.

- **2026-09-06** — **The external anchor moved out of the module and its evidence moved in.**
  `src/reference_interop.zig` spawned Python `grpcio` from inside `test-grpc` and
  `@embedFile`d `src/testdata/reference_server.py` / `reference_client.py` into module
  source. Two things were wrong with that. A `zig-libs` module is standalone Zig with no
  external dependency, and this one shipped 16 KB of foreign-driving Python to every
  consumer. Worse, the 13 live tests **skipped loudly** when the interpreter was missing —
  and a skip is a pass, so on any host without `grpcio` the module's strongest evidence
  evaporated without a sound.

  The split:

  - `tools/interop.zig` is now a standalone PROGRAM (`zig build interop-grpc`). It spawns
    `tools/reference_server.py` / `tools/reference_client.py` **from their own path** — no
    `@embedFile` — compares live in both directions, and is never compiled into `test-grpc`
    or into `zig build`. `zig build check-interop` compiles it and runs no peer. A missing
    `grpcio` exits 2 with instructions, never a silent pass.
  - `zig build interop-grpc -- --capture` records **every byte the reference put on the
    wire** into `src/testdata/grpcio/*.bin`, with the manifest `src/testdata/grpcio_capture.zig`
    naming the implementation (`Python grpcio 1.83.0 / protobuf 7.35.1`), the date, the exact
    command, and what had to be pinned for replay to be deterministic (one connection per
    forward case so stream ids and the HPACK dynamic table restart; the reference's own
    `grpc-timeout` rendering; the reverse direction's advertised SETTINGS).
  - `src/reference_replay.zig` replays it inside the ordinary test lane: pure Zig, no child
    process, no socket, no foreign source. Both directions are covered — the reference
    server's bytes parsed by our client, and the reference client's bytes fed to our server
    through the same `h2_server.serve` entry point the capture ran on. The reverse
    assertions are checked against `grpcio`'s own readings, captured alongside as
    `src/testdata/grpcio/reverse_report.txt`, so they are the reference's numbers and not
    hand-typed ones.

  **Coverage did not shrink.** Every one of the 15 old tests has a replay: 12 forward
  interactions (the three `grpc-timeout` calls, previously three calls on one connection,
  are now three recordings — see the note in `tools/interop.zig` on why a recording of
  sequential calls cannot be replayed on one connection; `multiplex` keeps the
  several-calls-one-connection coverage), the 28-observation reverse run, and the two frozen
  byte constants from 2026-08-08. `test-grpc` went from **15 tests of which 13 skipped
  without `grpcio`** to **119 tests, 0 skipped**, verified on a `PATH` with no `python3`,
  no `go` and a `HOME` without the virtualenv.

  What replay cannot carry, stated rather than papered over: `grpcio`'s *parser* running on
  freshly produced bytes. A genuinely NEW divergence in the reverse direction is still only
  findable by `zig build interop-grpc`, which is now a pre-release check.

  **No API change.** `src/testdata/reference_{client,server}.py` are gone from the module;
  `zig build interop-grpc` and `zig build check-interop` are new entry points.

- **2026-08-21** — Published `statusParse` and the `grpc-message` percent-codec
  (`statusDecodeMessage`, `statusDecodeMessageAlloc`, `statusEncodeMessage`,
  `statusEncodedMessageLen`). They existed and were `pub` inside the module, but the
  root re-exported only `Status`, `StatusError`, `statusToError`, `statusFromError`
  and `statusFromHttpStatus` — so a consumer taking `frame.Deframer`'s own invitation
  to read this envelope from elsewhere (gRPC-Web, a proxy, a capture) could not parse
  the status trailer without reimplementing the one validation this module calls
  safety-critical: never letting a leading `+`, whitespace or trailing junk read as
  `.ok`. Additive; nothing existing changes. Found by writing `example/main.zig` —
  the first code ever to consume this module from outside.

- **2026-08-13** — **BEHAVIOURAL, not breaking** (server) — response metadata that cannot be
  written now turns the RPC `INTERNAL` (13) instead of passing as OK. `Call.finish`
  wrote `initial_md` / `trailing_md` with a bare `catch {}`, so once the
  response writer's 4 KiB header/trailer copy store ran out, the metadata the
  handler promised was dropped and the client was told `grpc-status: 0` — a
  successful RPC that silently lost part of its answer, invisible to both ends.
  `commitHead` already treats the SAME failure on the SAME `initial_md` as
  `error.BadMetadata`, so which of two identical failures a client heard about
  depended only on whether the head had been committed yet. `finish` returns
  `void` and is the last exit, so the status is the only channel it has, and it
  now uses it (with `grpc-message: response metadata could not be written`).
  **What changes for a consumer:** an RPC whose metadata exceeds the writer's
  copy budget used to report success and now reports INTERNAL; everything
  inside the budget is unchanged. `grpc-message` itself stays best-effort and
  is now documented as such — it is optional, and `grpc-status` is already on
  the wire by the time it is attempted.
- **2026-08-13** — **BEHAVIOURAL, not breaking** (server) — `handleRequest` no longer calls
  `ResponseWriter.end()` itself. It did so to beat the per-call arena's
  `deinit` to the metadata `Call.finish` had just handed `setHeader` /
  `setTrailer` — the status digits, the percent-encoded `grpc-message`, the
  trailing metadata — which `http` copies into the writer now, so the arena
  dying with the frame no longer reaches them. **What changes for a consumer:**
  the response head (and, on the Trailers-Only path, the whole response) is
  committed by the serving loop after the handler returns rather than inside
  it, so a middleware wrapped around the gRPC router can still touch the head.
  The frames on the wire are unchanged.

- **2026-08-06** — Security audit: five findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Verified: live
  bidirectional interop against a real Python `grpcio` server and client.
- **2026-07-30** — New module: a gRPC **client** over HTTP/2, per the `grpc-over-http2`
  specification — the layer between the `http` module's multiplexing h2
  client and the `protobuf` codec, with no code generation (a method is a
  path, its messages are Zig structs with a `pb_fields` descriptor).
  Length-Prefixed-Message framing where "several messages in one DATA
  frame" and "one message across many DATA frames" are both the normal
  case; Trailers-Only responses detected as such (the common error path,
  and what hangs a client that only looks for trailers after a body);
  status 0-16 as one Zig error per code with the percent-encoded
  `grpc-message` decoded; `-bin` metadata base64-coded in both directions;
  all four call shapes from one engine. The LPM length is read from the
  wire, so the invariant is stronger than "check before allocating" — *the
  declared length never sizes an allocation at all* — and
  `max_recv_message_size` (4 MiB, gRPC's own default) is enforced the
  instant the 5-byte header completes. Anchored live on Python `grpcio`:
  all four shapes, a real Trailers-Only failure, metadata both ways, a
  deadline the reference reads back, a 256 KiB reply reassembled across
  DATA frames — which also makes it the first third-party HTTP/2 peer our
  h2 client has faced. 14 mutations run; three of them (little-endian
  length, compressed flag misplaced, `-bin` sent raw) stay consistent
  between our framer and our parser and so survive every self round trip,
  dying only to the reference. **Client only**: the sibling `http`
  module's h2 server buffers each request to END_STREAM before dispatch
  and stages the whole response before framing it, so three of the four
  call shapes cannot be built on it today (`SPEC.md`).
