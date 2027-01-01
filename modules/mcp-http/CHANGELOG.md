# mcp-http — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **BREAKING (security):** `Transport.lock` has no default any more. The default was `Lock.none`, and
  behind `http.Server`, which serves from several threads, that let two requests into one `mcp.Server` at once: a
  data race any two clients can cause. New `IoLock`, a ready `Lock` over `std.Io.Mutex`. **To migrate:** a
  transport that set `.lock` needs nothing. One that did not: `var mutex: mcp_http.IoLock = .{ .io = io };` and
  `.lock = mutex.lock()`; or `.lock = .none` where one task at a time uses the transport.
- **2027-01-01** — **BEHAVIOURAL (security) + ADDITIVE:** one client address (an IPv4 address or an IPv6 /64, from `Request.peerAddress`) has a share of the two tables all clients use. `Sessions.max_sessions_per_address` (null, the default: a quarter of `max_sessions`, 2500; 0: no bound): an `initialize` from an address that has its share takes the place of that address's own least recently used session if it has been idle past `max_idle_ns`, and is answered 429 otherwise; before, one client that kept `max_sessions` sessions alive had 429 answered to everybody else. `Listens.max_per_address` (null: a quarter of `mcp.max_listens`, 1024; 0: no bound): a `subscriptions/listen` or `events/stream` past it is answered 429 before `mcp` sees it; before, one client could hold all of the server's listens. New: `Sessions.perAddress`, `sessionsOf`, `refusedForAddress`, `Listens.perAddress`, `listensOf`, `refusedForAddress`. **A server behind a proxy that does not pass the client's address on sees one address for all clients and must set both options** (`http`'s `proxy_protocol` passes it on). Requests without an address (socket-free serving) are counted for nobody.
- **2026-12-31** — **SECURITY, fix:** an `initialize` that finds the server's peer table full (`mcp.Server.max_peers`, 4096) evicts the session idle the longest, when it has been idle past `max_idle_ns`, as a full session table (`max_sessions`, 10,000) always did; with no idle session it is refused with 429. With the defaults the peer table filled first: 4096 `initialize` requests whose sessions were never ended with `DELETE` (no attacker needed, clients that just go away do it too) left every later `initialize`, from anyone, answered with the JSON-RPC error "too many peers" until the process restarted, because the session table never reached its own bound and so never evicted. Needs `mcp` with `Server.peersFull`.
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** tests only: the guards of the events work that a mutation run found unchecked (held listens, the response and SSE writers, the feeder).
- **2026-12-26** — **SECURITY, fix:** the registry of held `subscriptions/listen` streams (`Listens`) had the same defect as the session registry: a tombstone for every closed stream, so in time each peer without a stream walked the whole table under its lock. It is an array hash map with `swapRemove` now. No API or behaviour change.
- **2026-12-26** — **SECURITY, fix:** the session registry (by id and by peer handle) grew slower without limit under churn: `std.HashMap` leaves a tombstone for every removed key and never rehashes, so in time each lookup that found nothing walked the whole table under its lock, and a stranger can cause it by opening and ending sessions. It is an array hash map with `swapRemove` now, which leaves nothing behind. No API or behaviour change.
- **2026-12-25** — **Fix (not in a release yet):** with `post_keepalive`, a cancelation of the request's task that came while it waited for the task that writes the comments was lost.
- **2026-12-25** — **BEHAVIOURAL:** the last event of an SSE answer to a POST leaves together with the end of the response, in one write to the socket, not two. An answer that is one event and fits the server's response buffer has a `Content-Length` and is not chunked. (The answer to an `initialize` in the session era is flushed as before.)
- **2026-12-25** — **Fix:** a 2026-07-28 SSE answer whose response could not be queued for want of memory after progress had gone out ended like a whole one; the stream breaks off now, as in the session era.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** against any tag: the task that writes a running tool's progress (new since the last one, below) could miss the end of the request, which then never finished; it reads that end under a lock now.
- **2026-12-25** — **SECURITY, Fix:** a client that asked for an SSE answer and did not read it kept `Transport.lock`, and with it every other client, waiting until the server's write timeout (10 s by default over HTTP/1.1), again and again if it repeated the request. Affected: the answer to any POST with `Accept: text/event-stream` larger than what the sockets take, or with progress (since `v0.1.0`), and the acknowledgment and the end of a held `subscriptions/listen`, over HTTP/2 with a stream window of zero (since tag `2026-11-25`). Nothing is written to a client under the lock any more. A server with the default `Lock.none` on one thread is not helped by this: it serves one connection at a time.
- **2026-12-25** — **BEHAVIOURAL:** a running tool's progress is written by a task on the server's `Io` (new `Transport.stream_io` to choose another). While `listen_queue_bytes` of it wait for a slow client, only the newest progress message is kept of those that follow. Where there is no such `Io` (HTTP/3, `serveStream` without a socket, an `h2_dispatcher` whose handlers are fibers), progress arrives together with the response unless `stream_io` or `post_keepalive` is set, and the bound is for the whole call.
- **2026-12-25** — **ADDITIVE, Beta:** the MCP Events extension of an attached `mcp.events.Events` over HTTP: `events/stream` is held open like a listen (needs `Transport.listens`; without it the stream is opened and closed at once), `Transport.runEvents(io)` is the loop that calls `Events.tick` under the lock, and `Mcp-Name` and the type's `Mcp-Param-*` headers are checked on the four methods that name a type. Follows `mcp.events`, which may break in a later release (ext-events commit 537c03d, stage Beta). `tools/interop.zig --events` runs the TypeScript SDK 2.6.0 events client against it.
- **2026-12-25** — **SECURITY, Fix:** a 2026-07-28 `subscriptions/listen` that is not held open (`Transport.listens` null, `stream = .off`, or a client that does not accept SSE) stayed registered in a server with `mcp.Server.push` on. Any client could send 1024 of them; from then on every such listen was refused with "Too many subscriptions" until a restart, and each kept up to 256 KiB. A denial of service since tag `2026-11-02`. Such a listen now ends at once with the graceful-close result, as documented; it used to end without one.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** live tests for `Transport.post_keepalive` over HTTP/2 (comments reach the client, a reset stream cancels the tool) and under a server `response_timeout_ms` that ends the stream while the tool runs.
- **2026-12-25** — **ADDITIVE (opt-in):** `Transport.post_keepalive` writes SSE comment lines on the response stream of a POSTed request while it is silent, so an intermediary does not cut a long tool call that reports no progress. Once a comment has gone out, the answer is an SSE event with status 200.
- **2026-12-25** — **SECURITY, BEHAVIOURAL:** an integer `Mcp-Param-*` header is compared exactly (above 2^53 a disagreeing header passed); a body integer outside ±(2^53 - 1) and non-decimal header spellings (exponent, hex) are `HeaderMismatch`.
- **2026-12-25** — **BEHAVIOURAL:** the `Origin` allowlist ignores ASCII case, and a request with two `Origin` headers gets 403.
- **2026-12-23** — **BEHAVIOURAL:** a request with an object over the server's member bound is answered 413 with an `invalid_request` error (was `HeaderMismatch` for a 2026-07-28 request, a parse error otherwise).
- **2026-12-23** — **SECURITY, BEHAVIOURAL:** `modern.classify` no longer parses a body that `mcp` refuses for its object members (`Server.max_object_members`); an unauthenticated POST could cost minutes of one core through keys chosen to collide.
- **2026-12-08** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation run over the `Sessions.create` reserve-before-evict change (14/16, 1 equivalent, 1 unobservable); 3 tests (a full table refuses before any allocation, a zero-capacity table refuses, idle time saturates).
- **2026-12-08** — **FIX:** a `create` on a full table evicts the idle session only after every allocation of the new one succeeded; an OOM no longer frees a session whose peer handle no caller saw (so `mcp.Server.forgetPeer` never ran for it). 1 test (every allocation index failed in turn: the table is unchanged on each OOM).
- **2026-12-08** — **FIX:** an `initialize` that fails on the SSE POST path (the stream had already sent the new `Mcp-Session-Id`) now releases its session at once, as the JSON path does; the announced id answers 404 afterwards, so failed handshakes no longer hold a `max_sessions` slot until idle eviction.
- **2026-12-05** — **Behaviour change (additive field):** `Sessions.replay_max_bytes` (default 8 MiB, 0 = none) caps the payload bytes buffered per session (oldest events drop first; an event larger than the cap is delivered live only and its id is skipped). `evictIdle` takes the head of a touch-ordered list instead of scanning the table (same choice of victim, same idle rule). On the JSON path a session minted for an `initialize` that fails (JSON-RPC error answer, or OOM) is released at once and no `Mcp-Session-Id` header is sent; the SSE path still announces it. 3 tests.
- **2026-12-03** — **NO CONSUMER-VISIBLE CHANGE:** the SDK transcript check (`tools/interop.zig --check`) puts the held `GET` after its session's `notifications/initialized` also when the `GET` arrived after a later `POST` (the 2026-11-29 fix moved it only forward); this race failed the scheduled release of 2026-12-01.
- **2026-11-29** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation run over the socket-free held GET fix (12/13, 1 unobservable); 3 tests.
- **2026-11-29** — **FIX (consumer-visible):** a held `GET /mcp` without a real connection (a test, `router`'s in-memory runs) failed with `StreamFailed` since `http`'s `Hold.begin` commits the response head (2026-11-28): the drain-and-close fallback started a second event stream on a committed response. It now drains and closes on the stream `heldGet` opened.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation run over auth, HostGuard, held GET/listen and cancellation (207/227, 20 eq); 26 tests; the auth module doc states that every challenge carries `scope` when scopes are required.
- **2026-11-25** — **Behaviour change and Fix (no-panic sweep):** `Transport.allowed_hosts` (added earlier the same day) is replaced by `host_guard: ?http.HostGuard` (names without the port, subdomain entries, IP literals and `localhost` allowed), and new `localhost_protection: bool = true`: a request from a loopback peer whose `Host` is not a loopback name is **403** (the Go SDK's default DNS-rebinding protection; a same-host reverse proxy forwarding a public `Host` needs a `host_guard` or `false`). With `Auth.scope_for` set, a POST body that is not one readable JSON object is 400 `invalid_request` (it was classified as no operation, so a long key could hide the real one from the scope check: sweep HS-2); `auth.operationOf` returns `error{OutOfMemory, Unreadable}`. Sweep fixes: `modern.classify` refuses JSON nested past `mcp.max_json_depth` before it parses (an unauthenticated 4 MiB run of `[` built a 4M-level tree under the lock, HS-1); `Sessions.replay_depth = 0` no longer panics on the first event (HS-3); a `Headers` whose `count` and `get` disagree is a header mismatch, not a null unwrap (HS-4); `Sessions.pushTag`/`hasTag` are a map lookup, not a scan of every session (HS-5). New dependency `netaddr`.
- **2026-11-25** — **New (additive):** MCP authorization, resource-server side (`mcp_http.auth`, `Transport.auth`), as the official SDKs have it (TypeScript `requireBearerAuth` + `mcpAuthMetadataRouter` + `scopeChallenge`, Python `TokenVerifier`, Go `RequireBearerToken`): the RFC 9728 Protected Resource Metadata document at `/.well-known/oauth-protected-resource<path>`; `Authorization: Bearer` read on every request to the endpoint and handed to the caller's `Auth.verify`; 401 with `WWW-Authenticate: Bearer … resource_metadata="…"` (no error code without a token, `invalid_token` for a malformed, unknown, expired, unbounded (`require_expiry`) or wrong-audience (`expected_resource`, RFC 8707) one), 403 `insufficient_scope` with the missing `scope` for `required_scopes` and for the per-operation `scope_for` hook, 500 when the verifier fails; the token's `mcp.AuthInfo` reaches every handler as `call.auth` (an `AuthInfo` a caller's own middleware stores with `ctx.setTyped` is forwarded the same way). New dependency `aaa-gate` (`bearerTokenOf`).
- **2026-11-24** — **Behaviour change (every session-era client):** the session `GET /mcp` stream is held open, as the Python and TypeScript SDK servers hold it, instead of drain-and-close. Over a real connection `GET` replays the events after `Last-Event-ID`, then stays open on an `http.Server.Hold` and carries every message enqueued for the session at once (`Sessions.push`/`pushTag`, `mcp` notifications) with an `id:`; a second `GET` while one is open is 409; it ends on client leave (the session stays), `DELETE`, `Sessions.close`, eviction, server shutdown or queue overflow (`listen_queue_bytes`; the client reconnects and replays). New `Transport.hold_get: bool = true` (false = the previous drain-and-close); socket-free `serveStream` and a refused hold (`max_held_responses`, h2 without a dispatcher) still drain and close. A client that reconnects after every drain now holds one stream instead of polling.
- **2026-11-24** — **Behaviour change:** a 2026-07-28 `tools/call` whose client left between the transport-lock check and the call's registration inside `mcp` is no longer lost: the disconnect now fires `mcp.Server.cancelInflightSticky`, which remembers the cancel until the call registers (closes the residual window).
- **2026-11-24** — **Behaviour change:** a 2026-07-28 `tools/call` whose client closed the connection while the request waited for `Transport.lock` is no longer run (the watch had fired when no call was in flight yet, so the cancellation was lost and the tool ran to completion for nobody).
- **2026-11-24** — **NO CONSUMER-VISIBLE CHANGE:** test-only `src/sdk_oracle_catalog.zig` / `sdk_oracle_vectors.zig` / `sdk_oracle.zig`: the official Python SDK 2.3.0 client's exchanges over HTTP (both revisions, taken by `zig build interop-mcp-http`) replayed byte for byte.
- **2026-11-24** — **FEATURE:** held-open `subscriptions/listen` (2026-07-28) and cancellation of a running tool. `Transport.listens` (new `Listens` registry; default null keeps the old ack-and-close) holds a listen's POST open on an `http.Server.Hold` when `mcp.Server.push` is on; `Transport.pushSink()` is the `mcp.PushSink` that writes a listen's notifications onto its SSE stream (and a session peer's onto its `GET` queue, new `Sessions.pushTag`); the client closing it drops the subscription, a server shutdown, `Listens.finishAll`, `listen_hold.idle_timeout_ms` or a burst past `listen_queue_bytes` (64 KiB) end it with the graceful-close result. A 2026-07-28 `tools/call` is watched while it runs (`http.Server.PeerWatch`): the client closing the connection calls `mcp.Server.cancelInflight`, so `ToolCall.cancelled()` turns true at once; such a call and a held listen are served on a private peer handle (2^62 up) instead of the shared peer 0. Session-era requests are unchanged (a disconnect is not a cancellation there).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private monotonic OS read behind the session registry (duplicate-code pass) is replaced by `clock.monotonicNs()`. New dependency: `clock`.
- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0 (`std.ascii.indexOfIgnoreCase` -> `findIgnoreCase`). `max_body` boundary: 0.17 `allocRemaining(.limited(n))` accepts exactly n bytes = the documented "largest POST body accepted"; call unchanged, new test pins n accepted and n+1 -> 413.
- **2026-10-10** — **Security (pre-auth panic): a POST body with a member that has no value (`{"a":}`) crashed the server.** `isInitialize` and `correlatableResponse` call `Scanner.skipValue` for members they do not read; its `peekNextTokenType` does not consult the grammar, so the value of `{"a":}` is an object end and `skipValue` meets it with `unreachable` (panic in Debug/ReleaseSafe, undefined behaviour in ReleaseFast), before any authentication or the authoritative parse. New `skipOneValue` refuses the non-value tokens first; regression tests on both scanners and over HTTP. Found by the new fuzz driver `MCP_HTTP_FUZZ` (`mcp-http-pre-parse`: the scanners on damaged corpus bodies; `mcp-http-wire`, `.scale` 2: damaged raw HTTP requests against two live sessions — a one-octet-off session id is 404 on POST/GET/DELETE, a foreign Origin 403, DELETE leaves the other session alive, no event leaks across sessions). 200,000-run (wire: 100,000) verdicts clean after the fix.
- **2026-10-10** — Constant time: `Sessions.create` hex-formatted the 128-bit CSPRNG session id, the only gate on a session's GET/POST/DELETE, with `std.fmt` `{x}`, a digit table indexed by the secret nibble. A new private `src/sidhex.zig` encodes branch- and table-free, with the same lowercase text (tested against std). New `src/ctgrind_harness.zig` (target `sid`, ReleaseFast): 0 in-file contexts. The registry lookup of a presented id (a hash map) is unchanged, as in `sessions`. No API change.
- **2026-10-02** — `x-mcp-header` annotations are read to `mcp`'s
  `header_annotations.max_chain` (32 `properties` levels; was an off-by-one 33),
  the depth `mcp.Server.addTool` now enforces, so a registered tool can carry
  no annotation this transport would miss. Tests no longer register a tool
  with an annotation under `items` (`addTool` refuses it); `paramHeaders`
  ignoring one is checked directly. The example shows the refusal.

- **2026-09-30** — **The 2026-07-28 stateless transport** (plan M5 in `mcp`'s SPEC), next to the
  session-era one, decided per POST by the body's `_meta` protocol version (new `src/modern.zig`).
  Modern requests need no session and get none; `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`
  (Base64 sentinel decoded) and `Mcp-Param-*` (`x-mcp-header`) must agree with the body, else 400 +
  `HeaderMismatch` -32020; -32022/-32021 answers are 400, -32601 is 404; under SSE a lone answer is
  sent as `application/json`; a closed stream is cancellation, not an error. `subscriptions/listen`
  and multi round-trip requests come from `mcp`. Session-era behaviour unchanged (all earlier tests
  and oracle replays pass as they were); the catalog line and `meta.model_after` now name both
  revisions.

- **2026-09-07** — **Test-only: all twelve real JSON-RPC bodies in the fuzz
  corpus reached the pre-parse scanners as the EMPTY body**, including the
  `initialize` request the scanners exist to recognise. `buildJsonRpcish`
  opened with `smith.valueRangeAtMost(u8, 0, 5)` to choose between "arbitrary
  bytes" and "assemble a JSON object". A ranged `Smith` draw reads EIGHT
  octets as a little-endian `u64` and returns the range MINIMUM unless that
  whole word already lies inside the range — `{"jsonrpc` is nowhere near 0..5
  — so every seed took the arbitrary-bytes branch, `smith.bytes(&raw)` ate the
  rest of the body, and the ranged length after it found nothing left and
  returned 0. Measured 2026-09-07: **0 of 12 seeds carried an octet, and
  neither scanner ever got past `object_begin`** — so the hand-written scan
  loop, the whole reason this target exists, had never run. One `smith.slice`
  draw now, read as a script whose first octet selects "the rest is the body
  verbatim" or "the rest assembles a JSON object" through
  `testkit.fuzz.Cursor`. Corpus 12 → 18, adding a string `id`, the `method`
  key repeated, and the empty object. Measured after: **17 of 18 seeds
  non-empty over 1129 octets, 3 `initialize` requests recognised and 2
  correlatable responses found.** ⭐ The guard pins those two decisions rather
  than "the scanner returned without an error": `{}` is legal JSON with no
  keys, so an error-free return would have read green on a corpus that walked
  nothing.

- **2026-09-02** — Follow-on from the `mcp` drift re-audit: `mcp.Server` now keeps handshake state
  **per peer**, and a peer handle is this transport's session tag — so the server has to be told
  when a session ends or its peer table only grows, and past `Server.max_peers` it starts refusing
  new handshakes outright. Session teardown now writes back: `destroy` and `evictIdle` report the
  freed session's tag (`bool` → `?u64`, `Created` gains `evicted`), and every teardown path —
  `DELETE`, a `close()`d session's final `GET`, and eviction under `max_sessions` — calls
  `Server.forgetPeer` under the transport lock.


- **2026-09-02** — Drift re-audit (W2, window `0575340..HEAD`). Three findings, all fixed:

  - **HIGH, broken isolation:** session ids were **guessable**, and possession of an id is the
    entire gate on `GET`/`POST`/`DELETE` for that session — so the peer-scoping property this
    module advertises ("a response POSTed on session B can never resolve a request issued to
    session A") rested on it. An id was `monoNs() ^ (@intFromPtr(store) *% K)` in the high 64 bits
    and a plain incrementing counter in the low 64, under a comment calling that "hard to guess".
    Bracketing a victim's `initialize` with two of your own pins the counter exactly, and XORing
    two of your own ids cancels the process-constant `K` completely — leaving the monotonic-clock
    delta between two closely-spaced calls, **≈2^20 candidates**, each testable over the wire as
    one `GET`. Reproduced end to end: read another session's pending `sampling/createMessage` and
    answer it with forged content. Ids are now 128 bits from `getrandom(2)`.
    ⚠ Note the prior audit's `session-id-not-a-secret: PASS` was written **before** the
    peer-scoping work made unguessability load-bearing — a PASS that went stale without the code
    it was about changing.
  - **MEDIUM, availability:** `max_sessions` had no expiry and no eviction. Nothing but an explicit
    `DELETE` ever freed a session, so `max_sessions` abandoned `initialize`s pinned the table full
    **forever** and every later client got 429 indefinitely — the cap that fixed an unbounded-memory
    DoS had turned it into a permanent lockout. `create` may now reclaim the least-recently-touched
    session once it is idle past the new `max_idle_ns` (30 min). Deliberately not a plain LRU:
    evicting a live session to admit a new one would turn a flood into a cross-client denial.
  - **LOW:** `Sessions.close()` was inert. It set a `closing` flag that nothing read — `handleGet`
    discarded `drainAfter`'s bool — so after `close` the session still accepted `push`, still
    existed, and was never torn down, against its own doc ("its next `GET` drains what is queued
    and ends"). `handleGet` now honours it. The regression test drives the wire, not `drainAfter`:
    a test that asserts the flag comes back passes with the wiring removed.

- **2026-08-14** — `zig build check-fuzz` coverage: a `testing.fuzz` harness on
  `isInitialize`/`correlatableResponse`, the hand-written single-pass `std.json.Scanner`
  walk that pre-parses a POST body BEFORE `mcp.Server.handleMessageFrom`'s authoritative
  parse. Generates both arbitrary bytes and JSON objects built from the field names the
  scanners branch on, with scalar/nested/long/escaped values so the forced-allocation
  paths (`.allocated_string`/`.allocated_number`) are exercised, run under
  `std.testing.allocator` so a leak on any error path fails loudly. No panic, hang or
  leak found. `mcp.Server.handleMessageFrom` itself is `mcp`'s own decode surface, not
  this module's.
- **2026-07-29** — Carries the transport half of `mcp`'s new server→client requests
  (`sampling/createMessage`, `elicitation/create`; see the sibling `mcp`
  changelog for the protocol-level design). Because this transport
  receives the client's answer on a *separate POST* rather than on a
  held connection, the request/response pair is issue-now /
  correlate-later, and correlation is scoped **per session** — one
  session's answer cannot resolve another session's pending request.
  **Fix:** the `application/json` response body previously concatenated
  every line the server wrote instead of emitting just the response.
- **2026-07-19** — Security audit: two findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on the
  official MCP Streamable HTTP transport implementations (TypeScript SDK, `mcp_dart` —
  cited in the module's own `model_after`) (design reference, not a test anchor).
