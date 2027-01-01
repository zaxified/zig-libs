# websocket — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **BREAKING, SECURITY:** an accepted WebSocket over HTTP/1.1 has clocks, on by default. Before, nothing bounded it after the 101: a client that sent nothing, or read nothing, or answered a close with pings, held its connection and the task serving it for ever. `ServerAcceptOptions` gains `idle_timeout_ms` (120 s: no octet from the client for that long ends the read with `error.ReadFailed`), `write_timeout_ms` (10 s: a write the client takes nothing of ends with `error.WriteFailed`) and `close_timeout_ms` (5 s, for the new `Accepted.close(&conn, code, reason)`: the client's time to answer a close, whatever it sends meanwhile); `accept` sets the first two. `conn.Options` gains `max_octets_after_close` (64 MiB): the octets of frames `readMessage` takes after this side's own close before `error.TooManyFramesAfterClose`, on every transport and in both roles. To migrate: a server whose clients are silent for more than two minutes sets `idle_timeout_ms` higher, or to 0 for the old behaviour, or pings them from a second task (`Conn.ping`; the pong renews the clock; see `idle_timeout_ms` for what a second task needs); close through `Accepted.close`, from the task that reads, to get the close clock. Over HTTP/2 and HTTP/3 the three clocks do nothing; the count holds there too. Not in it: a ping schedule and a clock for one message (SPEC, Backlog).
- **2026-12-25** — **BEHAVIOURAL (client):** `ClientRequestOptions.target` with a `#` in it is refused (RFC 6455 §3: no fragment in a WebSocket
  URI, `%23` for the character), through `http.h1.isValidRequestTarget`.
- **2026-12-25** — Internal: the check of `Sec-WebSocket-Key` is `http.h1.isWebSocketKey`; what is accepted and refused did not change.
- **2026-12-25** — **Added: one handler and one client call for a WebSocket over HTTP/1.1, HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220).** `accept(req, rw, options)` validates and accepts in a handler of `http` over any of them and returns the reader and writer for `conn.Conn`; `connect(client, url, options)` opens one through `http.Client` (over HTTP/2 or HTTP/3 where the server offers it, else HTTP/1.1). For who brings another HTTP: `handshake.acceptExtended`, `respondExtended`, `verifyExtended`, `Negotiated`. `acceptHandshake` / `respond` / `respondUpgraded` are unchanged, for HTTP/1.1; over the other two `acceptHandshake` says `error.MissingUpgrade`, so a handler of theirs answers with a status.
- **2026-12-25** — **Fix:** `Conn.readMessage` answers a ping received after our close frame and before the peer's (RFC 6455 §5.5.2); it was dropped.
- **2026-12-13** — **Feature: permessage-deflate context takeover (RFC 7692 §7.1.1, §7.2.1), opt-in, both directions, both roles.** New `deflate.Takeover`, `deflate.Inflater`, `deflate.ContextCompressor` (+ `compressBound`, `inflater_size`, `context_compressor_size`), `deflate.selectOfferWith`, `verifyResponseWith`, `responseValueFor`, `offerValueFor`, `Params.weKeepContext` / `peerKeepsContext`; `ServerAcceptOptions.deflate_takeover`, `ClientRequestOptions.deflate_takeover`, `ClientVerifyOptions.deflate_takeover`; `Connection.enableDeflateParams` (+ `inflater`); `conn.Deflate` gets `params`, `inflater`, `context_compressor`. **Behaviour with every default is unchanged** (both directions no context takeover; the handshake bytes, `selectOffer`, `verifyResponse`, `Compressor`, `inflate`, `enableDeflate` are as before). **Type changes** a caller can notice: `conn.Deflate.window` and `.compressor` are optional (`?*…`, default null; a literal that sets them compiles as before, but omitting one is now `error.MissingWindow` / `error.MissingCompressor` from `Conn.init`); `conn.InitError` gains `MissingInflater`, `MissingWindow`, `MissingContextCompressor`, `MissingCompressor`; `conn.WriteMessageError` gains `ContextBroken` — an exhaustive `switch` over these error sets needs the new names. Security note (CRIME/BREACH across messages in one context) in `deflate.zig`, README and SPEC; ratio and cost unmeasured. Evidence: python-websockets 15.0.1 and zlib 1.3.1 streams frozen under `src/testdata/takeover/` (`tools/takeover_oracle.py`), live rows `takeover` / `frag-takeover` against coder/websocket (captured, replayed), two fuzz harnesses (`takeover-roundtrip`, `takeover-hostile`).
- **2026-11-07** — **API change (no consumer-reachable panic):** the four caller-contract checked panics are errors. `conn.Conn.init` returns `conn.InitError!Conn` (`error.MissingMaskRandom`: a client without `opts.mask_random`; `error.BufferTooSmall`: `opts.deflate.compressed_buf` not longer than `deflate.inflate_tail.len`) — call it with `try`. `Conn.writeMessage` returns the new `conn.WriteMessageError` (`WriteError || error{InvalidOpcode}`) for a control or continuation opcode, writing nothing; `conn.WriteError` / `frame.WriteError` are unchanged. `connection.Connection.enableDeflate` returns `error{BufferTooSmall}!void` (deflate stays off). `deflate.inflate` returns `error.BufferTooSmall` (new in `InflateError`) for a `buf` without `len + inflate_tail.len` bytes; `Connection.Error` is unchanged (the case cannot arise inside `Connection`). Callers in this module updated; no other module calls these.
- **2026-11-07** — **FIX (mutation run F1, LOW):** `Connection.receive` of a partial text continuation no longer overflows (integer-overflow panic in safe builds) once `fragment_count` has saturated at `maxInt(u32)` — reachable with `max_fragments = maxInt(u32)` after 2^32 − 1 frames of one message; `checkPartialText` now adds with `+|` like every other counter use. Test.
- **2026-11-07** — **Tests:** whole-module mutation run (425 mutant schemata over `frame`, `connection`, `conn`, `deflate`, `handshake`, one ReleaseSafe binary): 400 killed, 23 equivalent, 2 unobservable (`ZeroPadded.stream`, which std's raw `flate.Decompress` never calls). 20 new tests in `audit_test.zig` for the survivors: `pongFor`'s opcode, `encodeCloseBody`'s short out, a compressed message's first frame counted toward `max_fragments`, a first fragment / partial text frame exactly the size of `message_buf`, a compressed text message cut mid-code-point, the automatic pong and close echo flushed, `peer_close`'s reason outliving the reader's buffer, `min_size - 1` sent uncompressed, `close`'s `ReasonTooLong`, the extension grammar (no space after a comma, a malformed first element, quoted-string edge cases, window-bit values), `inflate` refusing padding consumption and padding with zeros, `compressMessage`'s no-room case and closing byte after a stored block, a request without `Sec-WebSocket-Version`, `respond` naming permessage-deflate, `generateKey`'s randomness, `writeRequest` without protocols. No production change.
- **2026-11-07** — **Tests:** `proxy_e2e` follows `http.proxy.ProxyHandler.init` returning `error{InvalidConfig}!` (http no-panic fix). No production change.
- **2026-11-05** — **Tests:** delta audit of the control-frame hooks (mutant schemata, 8/8 killed): a 125-byte ping through the hook, a hook that sends from inside the call, no pong after our own close, an oversize control frame never reaching a hook.
- **2026-11-05** — **Added:** `conn.Options.hooks` (`conn.Hooks`): `on_ping` (return false to skip the automatic pong), `on_pong` and `on_close` see the control frames `Conn.readMessage` handles by itself, gorilla's `SetPingHandler`/`SetPongHandler`/`SetCloseHandler` and coder's `OnPingReceived`/`OnPongReceived`. Default none, behaviour unchanged. Grade probe core gap.

- **2026-10-28** — **Fix (no-panic sweep):** no consumer-reachable panic or UB (sweep of every pub entry point; no peer-reachable one found). Caller-contract checks that were `std.debug.assert` (UB in ReleaseFast) are checked panics with a message: `Conn.init` of a client without `mask_random`, `Conn.writeMessage` with a control or continuation opcode, `deflate.inflate` with `buf` shorter than `len + inflate_tail.len`, `Connection.enableDeflate` with a buffer not longer than `inflate_tail.len`. `Connection.receiveFrame` of a frame the caller parsed with `allow_rsv1` while deflate is off returns `error.ReservedRsvBits` (it unwrapped a null `compressed_buf`). `max_fragments` / `max_frames_after_close` of `maxInt(u32)` no longer wrap their counters. `Conn.close` documents that an invalid close code goes out as given. Tests.

- **2026-10-26** — **`conn.Conn` reads a frame larger than its reader's buffer.** An uncompressed
  text/binary/continuation payload that does not fit goes straight into `message_buf` (64 KiB
  steps, unmasked and UTF-8-checked as it arrives); before, it was `FrameExceedsBuffer` (1009), so
  behind `http.Server`'s 16 KiB default buffer every larger frame was refused. New public
  `Connection.directPayload`, `Connection.receiveFrame`, `Connection.discardMessage` (additive).
  **Behaviour changes:** `Conn.readMessage` now returns the same error again after a protocol
  error (and after a transport error that cut a frame read straight in) — new field `Conn.sticky`;
  such a frame over the buffer fails with its own error (`MessageTooLarge`, `InvalidFragmentation`,
  `TooManyFragments`, …) instead of `FrameExceedsBuffer`; `writeRequest` refuses `extra_headers`
  naming a field it writes itself (`InvalidRequestField`); a text continuation over
  `max_fragments` is `TooManyFragments` however it was chopped (it could be `InvalidUtf8`).
  Live oracle `zig build interop-websocket` (coder + gorilla, 136 rows), replayed captures in
  `src/interop_replay_test.zig`; fastest-in-field bench sides (gorilla, fastwebsockets,
  tungstenite).



- **2026-10-18** — Ported to Zig 0.17.0. **Fixed a latent dangling slice:** `deflate.ParamIterator.next` returned a `Param` whose quoted-value slice pointed into the `Param`'s own `value_buf` (invalid once the struct is copied out; 0.16 survived by result-location luck, 0.17 panicked in `windowBits`). The unescape buffer now lives in the `ParamIterator`; `Param.value_buf` is gone (value valid until the next `next`).
- **2026-10-12** — **`handshake.respondUpgraded`: run the WebSocket inside an `http.Server`
  handler, additive.** `respond` plus `http.Server.Request.upgraded`: the connection's reader and
  writer for `conn.Conn`, with the HTTP timeouts lifted (gorilla's and coder's `Accept` hijack the
  same way). Before, a socket-served handler could answer the 101 but not read a frame. New
  loopback test: this module's client against its server directly and behind `http.proxy`; the
  module's test lane now runs in the private network namespace (`.loopback`).

- **2026-10-11** — Docs: owner accepted the bench installing `fastmem` as the measurement behind P2
  (`write_deflate` 0.93× with it, 2.0× with compiler_rt's byte-wise memset).

- **2026-10-11** — **Feature: permessage-deflate (RFC 7692) and a `Conn` read/write loop** (scope
  core → parity with coder/websocket). New `deflate` (offer/response grammar, `Compressor`, bounded
  `inflate`; no context takeover both ways) and `conn` (`readMessage` with automatic pong, close
  echo and failing close codes; `writeMessage` with masking and compression). Opt-in everywhere:
  `ServerAcceptOptions.permessage_deflate`, `ClientRequestOptions.permessage_deflate`,
  `verifyResponseWith`, `Connection.enableDeflate`. New fields with defaults (`ServerAccept.deflate`,
  `ClientVerifyResult.deflate`, `Frame.rsv1`, `Header.rsv1`, `WriteOptions.compressed`) and new
  functions (`parseFrameWith`, `parseHeaderWith`); existing calls behave byte for byte as before.
  ⚠ Error sets grew: `frame.WriteError` + `CompressedNonDataFrame`, `Connection.Error` +
  `InvalidCompressedData` (close 1007) — an exhaustive `switch` over either needs the new arm.
  A std 0.16 `flate.Decompress` defect (an integer-overflow panic when its input ends with bits
  already dropped, `tossBitsShort`) is kept out of reach by feeding the decoder zero padding
  (`deflate.ZeroPadded`; found by `WEBSOCKET_FUZZ` `inflate`). Bench `zig build bench-websocket`
  against coder/websocket.
- **2026-10-09** — **SECURITY FIX (server DoS / stack overflow write):** `acceptHandshake`
  accepted any 24-character `Sec-WebSocket-Key` and decoded it into a 16-octet buffer; 24
  base64 characters without `==` padding decode to 18 octets, so a client could panic the
  server in Debug/ReleaseSafe and write 2 octets past the buffer in ReleaseFast. The
  decoded size is now checked first (`error.InvalidKey`). Found by the new `WEBSOCKET_FUZZ`
  driver (`request-mutated`); regression test.
- **2026-10-09** — tests: deterministic fuzz driver `WEBSOCKET_FUZZ` over the existing harnesses (`response`, `request`, `frame`, `close`, `connection`; the two handshake ones with a `-mutated` twin, because random octets never parse as an HTTP head).
- **2026-10-04** — Fix (behaviour change, not breaking API): `Sec-WebSocket-Protocol` is now
  matched **exactly** (byte for byte) on both sides. The server (`acceptHandshake`) used to select
  case-insensitively and answer with its own spelling, so a client that offered `chat` to a
  server configured with `Chat` got `Chat` back — a subprotocol "not present in the client's
  handshake", which RFC 6455 §4.1 makes the client fail (gorilla/websocket, python-websockets and
  browsers compare exactly). Now such a peer gets no subprotocol negotiated; and `verifyResponse`
  fails the handshake (`error.UnexpectedSubprotocol`) on a differently-cased answer instead of
  accepting it. Also tests from a mutation schemata run (69 mutants, 68 killed, 1 equivalent).
- **2026-09-28** — **BEHAVIOURAL, not breaking** (found by the web-server consumer's Autobahn lane): invalid UTF-8 is
  now refused **within one frame** that has not fully arrived. When `Connection.receive` returns
  `.need_more` for an incomplete text frame (or a continuation of a text message), the payload
  bytes that did arrive have been validated; an invalid one is `error.InvalidUtf8` (close 1007) at
  that read, not after the rest of the frame is in — Autobahn §6.4.3-4, previously NON-STRICT. The
  caller's buffer is not modified; progress is kept per frame (`Connection.partial_text`, keyed by
  the header bytes), so a growing-buffer retry scans each byte once. Every message keeps the
  verdict it had: the complete frame is still validated in full, the partial check can only fail
  earlier. New public `frame.parseHeader` / `frame.Header` / `frame.HeaderResult` (the header
  half of `parseFrame`, payload untouched).

- **2026-09-28** — **BEHAVIOURAL, not breaking** (found by the web-server consumer's Autobahn lane, 2026-09-26):
  `Connection.receive` now validates a text message's UTF-8 (§5.6) incrementally, per fragment, via
  the new `IncrementalUtf8` (`connection.zig`) — invalid UTF-8 in an early fragment is now refused
  (`error.InvalidUtf8`, close 1007) at that fragment, not only once the whole message has been
  reassembled at `FIN`. Before this, Autobahn|Testsuite scored §6.4.1-4 NON-STRICT: RFC 6455 §8.1
  requires the failure, not its timing, but every other library checked (autobahn-python, gorilla,
  tungstenite) fails at the fragment. A code point legitimately split across fragments (§5.4) is
  still accepted; a message that ends (`FIN`) with a multi-byte sequence still pending is now also
  refused, which it previously was not by construction (there was no cross-fragment state to notice
  it). `IncrementalUtf8` is `std.unicode.utf8ValidateSlice`'s own algorithm decomposed into one
  state transition per byte, not a second implementation — proven equivalent to it over the frozen
  Kuhn corpus and 500 fixed-seed-random byte strings, at every possible fragment split point
  (`connection.zig`'s new equivalence tests). The single-frame (unfragmented) text path is now
  routed through the same validator for the same reason (`utf8ValidateSlice` survives only as a
  `std.debug.assert` cross-check on the accept path, compiled out in ReleaseFast). **Behavioural,
  not breaking:** no signature changed, and every message that was already accepted or already
  rejected keeps that same verdict (proven by the new equivalence tests) — the only observable
  difference is *when* a message that was always going to be rejected gets rejected: at the
  fragment carrying the offending byte instead of only once `FIN` arrives. A message ending
  mid-code-point was already caught at `FIN` by the old whole-message check and still is; that case
  is unchanged. See SPEC.md's "Connection" paragraph for the design and equivalence argument.

- **2026-09-28** — **BEHAVIOURAL, not breaking** (requested by the web-server consumer security review M6.2,
  2026-09-24): `acceptHandshake` now checks the request's `Origin` header.
  `ServerAcceptOptions` gains `origins: []const []const u8 = &.{}` (new field with a default, so
  every existing call site — including `bacnet`'s `sc_ws.serverAccept`, which never sends an
  `Origin`, and this module's own `example/main.zig` — keeps compiling and behaving unchanged for
  requests with no `Origin` header). The default policy: no `Origin` header is allowed (RFC 6455
  requires browsers to send one, so its absence means a non-browser caller); an `Origin` whose
  authority matches the request's `Host` header, case-insensitively and byte-for-byte (no
  default-port guessing — this module never learns the transport, so it cannot assume a scheme's
  default port), is allowed; anything else is the new `error.OriginNotAllowed` (a typical caller
  maps it to HTTP 403). Passing a non-empty `origins` list replaces the same-host default with an
  explicit allow-list (`"*"` = any origin), the same shape as gorilla's `Upgrader.CheckOrigin`. A
  duplicated `Origin` header is `error.DuplicateHeader`, same as the other handshake-critical
  headers this module already checks. **Behavioural, not breaking, because no signature changed**
  — but a caller whose clients send a cross-origin `Origin` header and relied on it being ignored
  will now see `acceptHandshake` reject those requests; pass `.origins = &.{"*"}` to keep the old
  "don't check" behavior explicitly. See SPEC.md's "`Origin` allow-list" for the full design and
  matching rule, and `handshake.zig`'s `ServerAcceptOptions.origins` doc comment for the exact
  API. Fixes the one case flagged stale in `tools/README.md`'s differential-oracle result (the
  module now diverges from python-websockets' bare `ServerProtocol`, which enforces no `Origin`
  policy of its own — a deliberate, documented divergence, not a regression).

- **2026-09-24** — **New `handshake.respond(rw, accept)`**: answers a validated handshake from an
  `http.Server` handler — `Sec-WebSocket-Accept` (+ `Sec-WebSocket-Protocol`) and the 101 through
  `http`'s new `ResponseWriter.upgrade`. `writeResponse` stays for callers that own the raw writer.
  `error.Unsupported` (HTTP/2, a body, HEAD) sets no header, so the handler can still answer an
  error. Tested end to end through `http.Server.serveStep` on the RFC §1.3 example, including the
  client's first frame left in the reader. Additive.

- **2026-09-14** — **BREAKING (error set):** A1 F6, round-2 decision Q7 (API change allowed, consumer
  fixed in the same batch). `writeFrame` guarded the control-frame invariants (`fin`, payload ≤ 125)
  with `std.debug.assert`: in ReleaseFast a 200-byte ping went out as `89 7e 00 c8`, which this
  module's own parser rejects, and in Debug/ReleaseSafe the same call panicked the process — while
  `pongFor` builds `WriteOptions` from a received payload. `writeFrame` now returns the new
  `frame.WriteError` (`std.Io.Writer.Error || error{FragmentedControlFrame, ControlFrameTooLarge}`)
  and refuses such a frame before writing a byte. Consumer `bacnet` (`sc_ws.writeMessage`, always
  one binary frame) keeps its signature and maps the two new variants to `unreachable`.

- **2026-09-11** — A1 fix campaign, F5's second half (test-only, no
  production behavior change): `connection.zig` and `handshake.zig` had zero
  fuzz harnesses, and the `.client` role had none anywhere in the module, so
  `error.MaskedServerFrame` (the one rule that only exists for that role)
  was never exercised by anything adversarial. Three new fuzz targets, each
  with a paired `corpus: ...` reach test that replays the same corpus
  deterministically (no `--fuzz` needed) and pins how many seeds produce
  each class of outcome -- the discipline this campaign's `opaque` module
  needed and didn't have, where three harnesses never got past `fromBytes`
  and so could never have found anything:
  - `Connection.receive`, `.client` role: fragment reassembly across two
    frames, the close handshake, `MessageTooLarge` mid-reassembly,
    `TooManyFragments`, `DataAfterClose`, and -- the named gap --
    `MaskedServerFrame` (a masked frame is illegal from a server).
  - `handshake.verifyResponse`, `.client` role: fuzzes
    `h1.ResponseHead.parse` and `verifyResponse` together (the real
    attacker-controlled input is the raw bytes, not the pre-parsed head),
    covering every one of its seven error variants including
    `AcceptMismatch`, the core anti-cache-poisoning check.
  - `handshake.acceptHandshake`, `.server` role: same shape, the other
    direction, covering all eight of its error variants.

  scripts/modtest websocket: 85/85 (Debug and ReleaseFast); consumer
  `bacnet` unaffected (257/260, 3 pre-existing environment-gated skips).

- **2026-09-10** — **BEHAVIOURAL, not breaking:** `verifyResponse` now rejects a `101` response
  that carries a `Sec-WebSocket-Extensions` header (`error.UnexpectedExtension` — this module
  never offers an extension, so any value there is unrequested per RFC 6455 §4.1 point 5) or a
  duplicated `Upgrade`/`Sec-WebSocket-Accept`/`Sec-WebSocket-Protocol` header
  (`error.DuplicateHeader`, mirroring the server side). `acceptHandshake` now also rejects a
  duplicated `Sec-WebSocket-Protocol`. `writeRequest` now validates `host`/`target`/`key`/
  `protocols`/`extra_headers` for CR/LF/NUL injection before writing anything
  (`error.InvalidRequestField` — new member on `writeRequest`'s return type, additive). A caller
  passing well-formed fields (the only kind a conforming implementation sends) sees no change.
  `connection.Connection` gained `max_fragments` (default 65536, new field with a default) —
  `error.TooManyFragments` once a single reassembled message exceeds it — and any error from
  `receive` now resets in-progress fragmentation state instead of leaving it for a later,
  unrelated frame to splice onto.
- **2026-09-07** — Fuzz reach: both `frame.zig` harnesses ran on an empty input, and one of
  them never called the parser at all. Each opened with `smith.bytes(&buf)` followed by a
  ranged length draw; a ranged draw reads eight octets as a little-endian u64 and returns the
  range MINIMUM when fewer than eight remain, and `bytes` had already eaten the seed, so `len`
  was **0 on every input**. In `fuzzParseFrameServer` that `len` is the bound of the
  parse-and-advance loop, so `parseFrame` was **never invoked** — while the comment above it
  promised multi-frame streams and `.need_more` retries. In `fuzzDecodeCloseBody` the collapse
  looked healthy instead: `decodeCloseBody("")` succeeds by design (§5.5.1), so the harness
  returned a `CloseInfo` on all 19 rounds without ever reading a close code. Both now draw with
  one `smith.slice(&buf)` and carry a commented corpus with a guard pinning measured numbers.
  Measured 2026-09-07, before → after: `fuzzParseFrameServer` 0/18 seeds reaching `parseFrame`
  and 0 frames parsed → 18/18 and 7; `fuzzDecodeCloseBody` 19/19 "accepted" with 0 close codes
  read → 11 accepted, 10 codes and 131 reason octets validated.

- **2026-08-06** — Security audit: six findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against RFC
  6455 §5.7's published test vectors.
- **2026-07-22** — New module: RFC 6455 WebSocket — opening handshake + frame layer
  (masking direction enforced, fragmentation, control frames, UTF-8 validation, close
  codes, per-frame + aggregate size caps), transport-agnostic.
