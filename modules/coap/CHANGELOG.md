# coap — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **BREAKING, SECURITY (`echo.RequestTagTracker`):** `onBlock` takes the time, `onBlock(peer, resource, tags, b1, now_ms)`, and an operation that saw no accepted block for `lifetime_ms` (a new field, default `reliability.exchange_lifetime_ms`, 247 s) is forgotten. Before, an entry stayed until its last block came or the caller dropped its peer: as many uploads started and abandoned as the table holds, from any addresses, made it answer `full` (5.03) to every new block-wise upload for good. A block accepted (a retransmission of the previous one too) gives its operation the whole lifetime again; a refused block renews nothing; a block of an operation that was forgotten is `no_operation` (4.08). New `expire(now_ms)` for a caller that wants `count` current between blocks. A live operation is still never put out for a new one. To migrate: pass the clock the rest of the module gets (`Dedup.check`); `lifetime_ms = maxInt(u64)` is the old behaviour. Test: "RequestTagTracker: an operation without a block for lifetime_ms is forgotten, and its place is free again".
- **2026-12-31** — **Fix, SECURITY + ADDITIVE (Observe):** `Registry.tryRegister` keeps one subscription per `(source_id, token, resource)`, as RFC 7641 §4.1 identifies an observation (endpoint and token). It looked the entry up by token and resource alone: a second client that registered with the same token (each client chooses its own; the empty one is common) was handed the first client's entry, and its deregistration removed the first client's subscription, before any authentication. New `cancelFrom`, `notificationTypeFrom`, `confirmableSentFrom`, `acknowledgedFrom(source_id, ...)` work on one source's subscription; the plain functions are unchanged and take the first entry for `(token, resource)` of any source, so a server with more than one client moves to the `...From` ones. `register` (source 0) no longer refreshes an entry that `tryRegister` made for another source.
- **2026-12-23** — **Fix, SECURITY (32-bit targets):** A peer could crash a 32-bit receiver with one CoAP over TCP length header. Affected: tags 2026-11-25 to 2026-12-19. `tcp.frameLen` no longer overflows on a 32-bit target for a 4-octet length near 2^32.

- **2026-12-22** — **BEHAVIOURAL (no-panic sweep):** `reliability.Retransmit.init`, `Retransmit.poll` and `Dedup.check` add the caller clock and the caller lifetime / window with a saturating `+|` instead of `+`. Before, `Dedup.init(storage, maxInt(u64))` ("remember forever") or a `now_ms` near `maxInt(u64)` panicked on integer overflow in Debug / ReleaseSafe and wrapped in ReleaseFast, which made every recorded message id expire at once (a retransmission was reprocessed). Now the deadline / expiry stops at `maxInt(u64)`. Test: `reliability.test.sweep: a clock or lifetime near maxInt(u64) saturates instead of overflowing`. Delta mutation over the three sites: see SPEC.
- **2026-12-15** — Whole-module mutation of all twelve source files (743 mutants, 727 killed, 16 EQUIVALENT/UNOBSERVABLE; replaces the 2026-11-17 run). 15 tests added for what the first run left alive: plain `serialize` refuses extended-length tokens, the big-endian Len extensions and exact-fit buffers of `tcp.serialize`/`frameLen`, 4-octet Max-Message-Size and Bad-CSM-Option values, the Echo value layout against an independent HMAC, Request-Tag limits and `dropPeer`, Observe FIFO order, the dispatcher's block-wise edges (size floor, exact fit, empty body, end of body, a handler's own Block2, error answers), the streamed discovery's block cap, hidden resources and Size2. No behaviour changed.

- **2026-11-23** — **Changed (unreleased API, new on 2026-11-21):** `echo.EchoVerifier.init(out: *EchoVerifier, key: *const [32]u8, lifetime_ms)` replaces `init(key, lifetime_ms) EchoVerifier`, which copied the MAC key through the caller's frame and result slot. Never in a tag.
- **2026-11-21** — Observe: `Registry.acknowledged` now takes the acknowledged Message ID, `acknowledged(tok, resource, mid, now_ms)`, and resets the RFC 7641 §7 budget only for the id of the outstanding confirmable notification; new `Registry.confirmableSent(tok, resource, mid)` records it, `Entry.con_mid`. **Source-breaking and behaviour change:** callers add the id argument and call `confirmableSent` after sending a CON notification; an ACK for any other id returns false and changes nothing.
- **2026-11-21** — Block-wise: `block.Sender`, `block.Transfer` (combined Block1+Block2 client exchange, RFC 7959 §3.3), `Assembler.nextNum`; SZX renegotiation: `Assembler.accept` takes a *smaller* SZX mid-transfer (**behaviour change:** it used to refuse every SZX change; a larger one is still `error.SzxChanged`).
- **2026-11-21** — Resources: `Reply.observe/block1/block2/size2`, `Resource.blockwise` and `Resource.observe_hook` (`ObserveHook`, `ObserveAction`), `DispatchOptions.max_payload` and `scratch`; `/.well-known/core` is answered block-wise. **Behaviour change:** a discovery document or `blockwise` payload over `max_payload` (default 1024) is now answered as Block2 block 0 with Size2 where it was one datagram, and a malformed or out-of-range Block2 option on discovery is 4.02. `ReplyBuf` grew (`opts` is 6 long).
- **2026-11-21** — New `coap.tcp` (RFC 8323 framing, CSM, Ping/Pong, Release, Abort, `Session`), `coap.echo` (RFC 9175 `EchoVerifier`, `challenge`, `RequestTagTracker`) and `coap.multicast` (RFC 7252 §8 rules); the datagram codec's option/payload loops are shared as `coap.parseBody` / `serializeBody` / `bodyLen` (same behaviour). Capture recipe of the external goldens: `tools/capture_goldens.py`.

- **2026-11-17** — Whole-module mutation of all nine source files (644 mutants, 632 killed, 12 EQUIVALENT/UNOBSERVABLE; the card now carries whole-module counts). 34 tests added (boundary and exact-fit buffers for `parse`/`serialize`/`encodedLen` and the extended token lengths, option-array and scratch capacity of `optionsFromUri`/`buildRequest`, the percent-encoding sets byte by byte, `Dedup` tie/compaction/slot eviction, `Assembler` gaps, Observe half-space edges and `cancel`, link-format writer/parser character sets, the method matrix and path rules of the resource registry); no behaviour change.

- **2026-11-13** — scope S4 → S3: new `coap.linkformat` (RFC 6690 `Writer`/`Parser`/§4.1 `Filter`) and `coap.resource` (`Registry`, `Resource`, `Registry.dispatch`: routing by Uri-Path, 4.04/4.05, `/.well-known/core` discovery with `rt`/`if`/`ct`/`sz`/`obs`/`title` attributes and query filtering, RFC 7967 No-Response, multicast no-match silence). Named RFC extras: `Code.fetch/patch/ipatch/conflict/precondition_failed/unprocessable_entity` (RFC 8132), option numbers + typed accessors for Echo/Request-Tag (RFC 9175) and No-Response (RFC 7967), content formats 51/52, RFC 8974 extended tokens via the opt-in `parseExtended`/`serializeExtended`/`encodedLenExtended` (plain `parse`/`serialize` unchanged). Two new fuzz harnesses (`coap-linkformat-parse`, `coap-resource-dispatch`).


- **2026-10-10** — tests: deterministic fuzz driver `COAP_FUZZ` over the existing harnesses (now generic over their choice source; the driver draws a corpus entry with 0-3 octets damaged, maybe truncated) with an in-suite reach test per harness. Harness: `parse` (round-trips every accepted datagram byte-for-byte). Verdict: 200,000 runs, ReleaseSafe, clean.
- **2026-10-06** — Review: adversarial re-review of the code after the 2026-09-03 audit (the
  RFC 7641 §7 notification budget and the `fuzzParse` rewrite). No code change, no behaviour
  change. 4 findings, 2 fixed in docs: `server.Server.init` now states that `seed_mid` must come
  from a CSPRNG — the empty ACK that resets the §7 budget echoes only the notification's Message
  ID, and SPEC/`Client.init` had credited the client's token seed instead; `Registry.acknowledged`
  states it must be bound to the outstanding CON's Message ID; README's `tryRegister` signature
  gains `now_ms`. Not fixed, recorded in SPEC: `acknowledged` does not verify a CON was
  outstanding (needs an API change); an over-long caller-supplied token is truncated into an
  entry nothing can match (not reachable from `parse`).

- **2026-09-13** — A1 finding "notification volume" (RFC 7641 §7 MUST). Additive API:
  `observe.Registry.notificationType(token, resource, now_ms)` tells the push path whether the
  next notification must be confirmable, and `Registry.acknowledged(token, resource, now_ms)`
  reports an ACK. New `Registry.max_non_between_acks` (default 5, libcoap's `COAP_OBS_MAX_NON`;
  `null` = off, for authenticated clients only) and the §4.5 24-hour confirmable rule
  (`observe.max_con_interval_ms`). `Registry.Entry` gains `non_since_ack` and `last_ack_ms`;
  existing calls behave as before.

- **2026-09-07** — **`fuzzParse` replayed an EMPTY datagram for every input it was
  ever given, and had no corpus at all.**

  It opened with `smith.bytes(&buf)` followed by
  `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` consumes `min(buf.len, in.len)`
  octets and a ranged draw then reads eight *more* as a little-endian u64, returning
  the range minimum when fewer remain — so the drawn length was 0 for every input a
  seed can carry, and `parse` was handed `buf[0..0]` while the datagram sat unread in
  `buf`. With no corpus the lane ran that one empty input and nothing else, so the
  delta-encoded option decoder — the reason this harness exists, and the place an
  off-by-one walks past the buffer — had never been entered.

  One `smith.slice(&buf)` draw, an 18-entry hex corpus lifted from the value tests
  (the hand-built CON GET, the payload-marker frame, the option-number accumulator
  from the TEETH test, every refusal `parse` names, and the 337-octet
  extended-nibble message — the largest frame this module builds), and a guard test
  pinning what it produced. The harness now also asserts what `parse` promises:
  non-decreasing option numbers, and `serialize` reproducing the exact input octets.

  Measured 2026-09-07, before → after: **0 of 18 seeds non-empty → 18 of 18**,
  0 parsed → 6, and **0 options walked → 9**. The options column is the
  discriminating one: a bare four-octet CoAP header parses fine and yields zero
  options, so an `accepted > 0` guard would have reported health over a corpus that
  never reached the option loop.

- **2026-09-03** — Drift re-audit (last audited `e5594e8`; the codec's byte handling came back
  PASS then and still does — what changed is that the state machines and the resource surfaces got
  looked at). Six fixes, nine mutations, nine red.
  - **`observe.isNewer` implemented two of RFC 7641 §3.4's THREE freshness conditions.** The
    missing one, `T2 > T1 + 128 seconds`, is the recovery path — and without it the comparison
    WEDGES: a notification carrying `2^23 - 1` is "newer" than every value in `[0, 2^23)`, so it
    needs no knowledge of the current sequence, and one spoofed datagram makes every genuine
    notification that follows read as stale, permanently. `Registry.find` keys on `(token,
    resource)` and never on a source address, so on plain UDP that is one packet. Measured:
    1998 of 1998 genuine notifications rejected after a single injection. The benign version is
    just as real — a server restart resets `Sequence` to 0 and stays blind until it climbs back.
    The third condition was not merely unimplemented but **structurally unimplementable by a
    caller**: `Entry` had no timestamp, so nobody could have added it on top. `Entry.last_ms` and
    a `now_ms` argument on `register`/`tryRegister`/`notify` (source-breaking) now express it, with
    `isNewerAt` beside `isNewer`. The 128 s constant is the RFC's, and the test pins it as a
    literal — written as `t0 + reordering_window_ms + 1` the test scaled with the constant it was
    meant to guard and stayed green with the window widened to four years.
  - **`observe.decodeValue` accepted an over-long option value and kept its LAST three bytes.**
    Worse than truncating: the attacker chooses the outcome with padding — `{0,0,0,1}` decoded as
    `deregister` and `{1,0,0,0}` as `register`, the same four bytes in the other order, while a
    conformant peer rejects both. `coap.parse` puts no length limit on an option value, so this is
    straight off the wire. Now `error.OptionValueTooLong`, matching `Block.decode`'s `TooLong` and
    the `FormatError.OptionValueTooLong` that commit `4ba6317d` added to `contentFormat`/`accept`
    in this same window — with the reason already written in its source ("rejecting is safer than
    silently `@truncate`-ing an attacker-supplied over-long value to a plausible-looking
    identifier"). That argument had been applied to the two options it was found on, not to the
    rule; this is the third decoder.
  - **The CON backoff wrapped `u32` and collapsed to a ZERO-length window.** `max_retransmit` is a
    public `u8` documented as tunable; at the 2000 ms base the window leaves `u32` at retransmit
    #22 and reaches 0 by #28, after which `poll` answers `.retransmit` on every call — a
    self-inflicted packet storm exactly when the network is worst (and an integer-overflow panic in
    Debug). Now saturating. The suite's schedule test only ever ran the default 4.
  - **`Retransmit.init` died on an ACK_RANDOM_FACTOR below 1.** RFC 7252 §4.8 requires it above 1
    and nothing validates `Params`; both obvious spellings of "no jitter" (`0`, and `1` meaning
    1.0) underflowed `factor - 1000` on a `u32`. Debug panicked, ReleaseFast was UB — observed as
    both a SIGSEGV and a runaway, which is what UB looks like. Clamped to 1000, which IS "no
    jitter", keeping `init` infallible.
  - **Three checks in the client's correlation path had no teeth.** Deleting the piggybacked-ACK
    token check, or the Reset message-id check, or the `token_len` clamp each left all 73 tests
    green: the match test's two "unrelated" cases are a wrong-mid ACK and a wrong-token CON, so
    neither reaches a right-mid/wrong-token ACK or a wrong-mid RST. Tests added for both. The
    `token_len` clamp is now a **rejection** (`error.BadTokenLength`) — silently shrinking a token
    is the wrong direction on the field that carries this client's anti-spoofing entropy, and the
    clamp was also the only thing between a caller's `token_len = 16` and an out-of-bounds slice of
    an 8-byte array.
  - **The token is a counter, and that is now stated where a reader will meet it.** `Client`
    advances `next_mid` and `next_token` by one per request, so the token carries exactly the
    unpredictability of its seed. RFC 7252 §5.3.1 asks for "a nontrivial, randomized token" and
    §11.4 rests its whole anti-injection argument on an attacker having "to guess both the Message
    ID and the Token"; seeded with a constant, every later exchange's pair is arithmetic. Measured:
    five requests from `Client.init(0x1000, 0x40)` give tokens `00000040`..`00000044`, and a
    forged ACK built from the *predicted* pair alone matched as `.piggybacked` without the attacker
    ever seeing the real exchange. `RequestOptions.token_len` and `Client.init` now say this, and
    `example/main.zig` — which hard-coded both seeds and is what a consumer copies — draws them
    from `io.randomSecure`.
  - Two guards that had never been reached now have tests: the accumulated option number's u16
    bound (reachable in a 10-byte datagram; past it the `@intCast` truncates silently in
    ReleaseFast) and the block assembler's coverage monotonicity (a re-sent short block used to be
    able to shorten what was already assembled).
- **2026-09-03** — Docs: SPEC.md's threat model enumerated two attacker-triggerable UDP items and
  called them addressed, which reads as an enumeration of the UDP surface. It was not one. Added
  RFC 7252 §11.3 response amplification and RFC 7641 §7's Observe notification MUST, both marked
  **not bounded by this module**. Also corrected the anchor's framing: "two independent real
  endpoints" is two endpoints of ONE implementation (`aiocoap-client` + `aiocoap.resource.Site`),
  no golden exercises a refusal path, and the "full capture recipe" SPEC.md pointed at is a
  narrative with no command in it — so the goldens cannot currently be re-taken. Recorded, not
  fixed. The §3.4 reordering rule was also cited throughout as §4.4.
- **2026-09-03** — ⛔ **Recorded, NOT fixed.** RFC 7641 §7's notification-volume MUST: `Registry`'s
  `admit_fn` and `max_per_source` both bound table SLOTS, and a registration's cost is the
  notification stream that follows it, unbounded in time. `Entry` has no unacked-notification
  counter and no last-ACK timestamp, so a caller cannot implement the MUST on this API either. The
  fix is a per-entry budget plus a CON-interspersal point in the push path, changing `Entry` and
  the caller's loop together. Separately, `test "fuzz: parse never panics on arbitrary bytes"` runs
  as a single degenerate iteration under `zig build test-coap` — the command SPEC.md names as this
  module's verification — so a `@panic` planted inside `parse` at a TKL reachable by ~6% of random
  4-byte datagrams survives all 73 tests; and the harness covers `parse` only, while
  `block.Block.decode`, `observe.decodeValue`, `options.decodeUint` and `options.optionsFromUri`
  have none. `zig build --fuzz` does not compile on this toolchain at all, which is why every new
  oracle in this repo runs only in the deterministic lane.

- **2026-07-19** — Security audit: one finding fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Verified against RFC 7252.
- **2026-07-08** — New module: CoAP (RFC 7252) — a full client/server stack: message
  codec (header/token/delta-encoded options/payload), `options` (registry, CoAP uint,
  URI ↔ options §6), `reliability`.
