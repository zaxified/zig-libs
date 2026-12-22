# dnp3 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **BEHAVIOURAL (fix):** no-panic sweep. `master`, `outstation`, `link_session` and `sa.KeyExpiry` add timeouts to the caller's u64 clock with saturation (`+|`): a poll period, response timeout or key lifetime of `maxInt(u64)` ("never"), or a clock near the top, panicked in Debug/ReleaseSafe and wrapped to "due at once" in ReleaseFast. `transport.Segmenter.next` no longer asserts on `out.len`: an empty buffer gives null and a buffer shorter than a full segment gets a shorter segment (it used to be undefined behaviour in ReleaseFast). `EventBuffer.markInFlight`/`confirmOf`/`releaseOf` on the `none` channel are no-ops instead of asserts.
- **2026-12-17** — **BEHAVIOURAL (fix):** SELECT / OPERATE / DIRECT_OPERATE check before running any command that the echo fits after the response header in `min(out.len, max_tx_fragment)`; when it does not, nothing runs and the reply is a header-only PARAMETER_ERROR (as opendnp3). Before, the commands ran one by one and `BufferTooSmall` could come after some had executed, leaving a command executed without a reply; the fragment limit was not applied to command replies at all. DIRECT_OPERATE_NR no longer writes an echo it never sends, so it runs whatever room `out` has. Found by the mutation campaign (mutants 1627/2047). Tests extended.
- **2026-12-17** — **BEHAVIOURAL (fix, minor):** an event with an index above 255 reserved one octet more than its object header uses (6 for g/v/qualifier/2-octet count, which is 5; the index prefix is counted with the record), so an event that fit a fragment exactly was deferred to the next one. Found by the mutation campaign. 1 test.
- **2026-12-17** — **BEHAVIOURAL (fix):** a static READ whose requested variation cannot carry one point's value (a counter above 0xFFFF as g20v2, an analog outside i16 as g30v2) wrote the run's object header for every point that fit and then stopped at the bad point, so the header's count exceeded the records after it (a malformed fragment). The header now ends at the last point written, and a run whose first point is the bad one gets no header; the bad point is still stepped over with PARAMETER_ERROR. Found by the mutation campaign. 1 test.
- **2026-12-17** — **BEHAVIOURAL (fix) + ADDITIVE:** the outstation's in-flight event bookkeeping. `EventBuffer.in_flight` counted a prefix of the buffer, but the events a response carries are not always the oldest, which gave three defects found by the mutation campaign: an unsolicited response repeated events a solicited response still had in flight (and `in_flight` exceeded `len`); after the CONFIRM of the first fragment of a multi-fragment event response the next fragment skipped events that were never sent and ended the series; and the CONFIRM of a class poll retired older events of other classes that were never sent. Each event now records the response that carries it (`Event.in_flight: Channel`, default `.none`); a CONFIRM retires only its own response's events (by the UNS bit), a new request un-marks a solicited response's events, and `confirmTimedOut()` un-marks all. New: `Channel`, `EventBuffer.markInFlight`, `confirmOf`, `releaseOf`; `EventBuffer.confirm()` retires every in-flight event. 4 tests.
- **2026-12-15** — **NO CONSUMER-VISIBLE CHANGE (tests only):** whole-module mutation run (2209 schemata mutants over all ten source files, score 1906 killed / 30 equivalent or unobservable / 273 open). 49 new tests pin what the surviving mutants showed unpinned: the IIN and quality-octet bit tables, the group/variation layout table, exact output-buffer and minimum-length bounds of every g120 object and fixed-size record, little-endian field offsets, the 16-bit size limits, `FunctionSet` word/bit arithmetic, the g121 statistics index table, key-length and key-expiry limits, the aggressive-mode path with no payload, link-session frame-count and timer state, master `Session` address filtering, link ACK/NACK and CONFIRM framing, the `Measurements` iterator and the outstation's WRITE, range and analog-command bounds. Expected values come from IEEE 1815, the McGrew and Viega GCM vectors and hand-built wire bytes. No production line changed.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE (constant-time):** the private byte-slice comparison (an xor loop with no barrier) is replaced by a length check and `std.crypto.timing_safe.compare(u8, a, b, .big) == .eq` (duplicate-code pass); same verdicts.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep, wave 3: a `testkit.stackprobe` probe of the public secret entry points no probe called — `mac.verify` / `verifyTwo`, `computeReplyMac` / `verifyReplyMac` (appended to `src/stackprobe_test.zig`). Clean. Test only.
- **2026-11-21** — **ADDITIVE (object codecs, statistics) + Behaviour change with SA attached:** Secure Authentication security statistics on the wire. `objects.g121.V1`, `g122.V1/V2` codecs (opendnp3's layout), `secure_auth.Statistics.statistic(index)` (the 18 indices of the g121 table) with new `messages_sent` / `messages_received` counters, and READ of g121 (all, start-stop, count) answered by the outstation when SA is attached (before: object unknown). Not part of the class 0 scan; no g122 events. 2 tests.
- **2026-11-21** — **ADDITIVE (object codecs, point field) + Behaviour change with a non-zero deadband only:** analog deadbands. `objects.g34.V1/V2/V3`, `objects.g50.V4` (time and long interval) and `objects.g110`/`g111` (octet strings: the variation is the length) codecs. `outstation.AnalogInput` gains `deadband` (default 0 = every change is an event, unchanged) and `reported`; READ and WRITE of g34 work on the analog inputs, and `reportChange` suppresses an event for a change within the deadband of the value last reported. 3 tests.
- **2026-11-21** — **ADDITIVE (new layer `master`, `objects.g41.V4`):** the stateful master session. `master.Master` (task queue: startup disable-unsolicited / integrity / enable-unsolicited, periodic integrity and class polls, IIN-driven clear-restart, class event polls and LAN / non-LAN time sync, direct and select-before-operate CROB and analog commands; CONFIRM of responses and unsolicited responses with unsolicited duplicate suppression; response timeout with retries), `master.Measurements` (decoder of a response's points, g51 relative times) and `master.Session` (transport + link framing). `objects.g41.V4` (double-precision analog output block). Behaviour change: none for existing callers. 12 tests, most against the real `outstation.Outstation`.
- **2026-11-21** — **ADDITIVE (`objects.g51`) + Behaviour change:** relative-time event variations. A point configured with `event_variation = 3` (g2v3 / g4v3 and the other 16-bit-offset variations) is now reported with a g51v1 (synchronised clock) or g51v2 (NEED_TIME set) common time-of-occurrence object before it and a real millisecond offset, restarted when an event is earlier than the CTO or more than 65535 ms after it. Before, the offset was 0 and no g51 was written. 2 tests.
- **2026-11-21** — **ADDITIVE (new layer `link_session`, `Config` fields) + Behaviour change:** data-link confirmed delivery. `link_session.Secondary` (frame-count bit: reset, FCB expectation, duplicate suppression, NACK) is now applied by `Session.feedFrame`: a repeated confirmed frame is ACKed and not executed twice, and confirmed data before a RESET_LINK_STATES, or without FCV, or a TEST_LINK_STATES out of count, is NACKed (before, every confirmed frame was delivered and no ACK was sent). New opt-in `Config.link_confirms` (+ `link_response_timeout_ms`, `link_retries`): the response is sent as RESET_LINK_STATES then one CONFIRMED_USER_DATA frame per ACK (`link_session.Primary`), `Session.pollLink` / `nextLinkDeadline` retransmit. `Session.feedFrame` may now return an ACK frame ahead of the response. 8 tests.
- **2026-11-21** — **BREAKING (enum values) + Behaviour change:** `sa.ErrorCode` renumbered to the IEEE 1815-2012 error-code table as opendnp3's `AuthErrorCode` lists it (1 authentication_failed, 4 aggressive_mode_unsupported, 5 mac_algorithm_not_supported, 6 key_wrap_algorithm_not_supported, 7 authorization_failed, 8 update_key_method_not_permitted, 9 invalid_signature, 10 invalid_certification_data, 11 unknown_user, 12 max_session_key_status_requests_exceeded). Only `authentication_failed` (1, unchanged on the wire) is emitted by the outstation; every other former name and number is gone, and a code outside the list decodes as a raw value. 1 test.
- **2026-11-19** — Behaviour change (review MEDIUM-1, open question (a) decided): a Secure Authentication key change (g120v6) must now wrap the key-status message that opened its window. New `sa.wrapSessionKeysWithStatus` / `sa.unwrapSessionKeysWithStatus` (SAv5 layout: key length u16 LE ‖ control ‖ monitoring ‖ g120v5 body as sent ‖ zero padding; constant-time status compare; every wire failure, and an expected status shorter than `sa.min_wrapped_status_len`, is one `Unauthentic`), used by the outstation. This closes the replay of a recorded g120v6 after a restart with the KSQ stepped by unauthenticated g120v4s (regression test). The keys-only `wrapSessionKeys` / `unwrapSessionKeys` pair is unchanged and documented as not the SAv5 layout. Layout not checked against the standard's text (SPEC caveat). Also: `dnp3-sa` fuzz harness extended to the new unwrap; new ctgrind target `keys5` (native in-file 6 = aeskw's verdict per call site; x86_64 121 / control 4 / trap 61, cause in SPEC); hand-derived KAT recipe and vectors regenerated for the new layout; delta mutation 36/38 + 2 eq.
- **2026-11-19** — Behaviour change (review LOW-2, `outstation` with SA attached): Secure Authentication screens a request BEFORE the outstation abandons its response series, clears the await-confirm state or records the sequence number, so a request SA only challenges, refuses or ignores no longer aborts a multi-fragment response or an event report awaiting CONFIRM. Without SA the order of effects is unchanged. SPEC security notes now cover forged CONFIRM, the freezes, aggressive-mode age and the missing failed-MAC lockout (review LOW-1/LOW-2, documented).
- **2026-11-19** — Behaviour change (review MEDIUM-2, `secure_auth`): a g120v2 reply that does not name the outstanding challenge (another CSQ, application sequence number or peer, or undecodable) is now ignored and counted, and leaves the challenge in place, so the master's genuine reply still goes through. Before, it consumed the challenge and was answered with g120v7. A reply that names the challenge still consumes it whether its MAC verifies or not. SPEC gains "Security notes" on what unauthenticated traffic can still disturb.
- **2026-11-19** — Behaviour change (review LOW-3, `secure_auth`): a key change whose confirmation MAC cannot be computed (a non-HMAC `mac_algorithm`) is refused with g120v7 before any key is installed, instead of being confirmed with an empty MAC; `challenge_len` is clamped to 4..64 where it is used, not only in `init`; a g120v4 for an unknown user is answered with a g120v5 NOT_INIT like a known user without keys (and its key-change window refuses every change) instead of a g120v7, so the status request no longer reveals which users exist.
- **2026-11-19** — Tests: delta mutation of the Secure Authentication integration (68 mutants over `secure_auth.zig` and the outstation hook): 50 killed first, 12 tests added for the survivors (an empty-key MAC from a user without keys, a reply with no peer named, a zero expiry limit, expiry found by a status request, old key bytes wiped, short wrapped key data, an undecodable key change closing its window, an update key that does not fit the key-wrap algorithm, a body-less critical request, a leading g120 that is not v3, the storage boundary, challenge-data clamping, a challenge that could not be sent, an aggressive request cancelling the outstanding challenge); 66 killed and 2 equivalent after. No library code changed.
- **2026-11-19** — New: Secure Authentication integrated into the outstation (IEEE 1815-2012 §7, SAv5 symmetric procedures over the `sa.zig` g120 codecs), opt-in through `Outstation.setSecureAuth` and the new `secure_auth` module (`SecureAuth`, `Config`, `User`, `FunctionSet`, `Statistics`). With SA attached, critical requests (default set or caller override) are challenged with g120v1 and run only after a g120v2 reply whose MAC verifies in constant time; aggressive mode (g120v3 … g120v9) is accepted with a strictly increasing CSQ; g120v4/v5/v6 session-key status and change are handled with one key-change window per status; failures answer g120v7 (code 1) within an error budget and never execute. One outstanding challenge, reply timeout, session-key expiry by time and count. Without SA nothing changes (goldens unchanged). Tests pin a whole exchange against vectors derived outside the module (Python `hmac` + `cryptography` AES-KW); no live SA peer exists.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private CRC-16 table and byte loop are replaced by `std.hash.crc` (`CRC-16/DNP` resp. `CRC-16/MODBUS`); same checksums (reveng check values and the module vectors are unchanged).
- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Secure Authentication AES-GMAC now runs on the zig-libs `aesgcm` module instead of `std.crypto.aead.aes_gcm` (std AES-GCM is 2.6x slower on Zig 0.17, #36256). Same bytes on the wire; new dependency `aesgcm` in `meta.deps`. Bulk path not re-measured yet.

- **2026-10-10** — tests: deterministic fuzz driver `DNP3_FUZZ` (`outstation.zig`, `src/fuzz_test.zig`). `dnp3-fragment` / `dnp3-session`: the existing structured hostile-field generator (boundary ranges, command objects, narrow variations) now generic over its source of choices, into `Outstation.handle` (also damaged genuine class reads and a reply buffer too small) and, wrapped in data-link frames to our / a neighbour's / broadcast addresses with damaged CRCs, into `Session.feedFrame`; the response series terminates and everything emitted decodes. `dnp3-sa`: a wrapped session-key pair unwraps and a flipped octet, another update key or a truncation does not; a reply MAC verifies and a flipped MAC, challenge, ASDU, key or short MAC does not; the g120 objects round-trip and never panic on damage. 200,000-run verdicts clean. No code change.
- **2026-10-10** — Constant time: new `src/ctgrind_harness.zig` (targets `mac`, `keys`, ReleaseFast). `mac` taints the Secure Authentication session key through `sa.mac.compute`/`verify` (every HMAC truncation and AES-GMAC) and `computeReplyMac`/`verifyReplyMac`: 0 in-file contexts. `keys` taints the update and session keys through `wrapSessionKeys`/`unwrapSessionKeys`: 2, `aeskw`'s integrity verdict. No code change.
- **2026-10-09** — Dead-stack burn: `sa.mac.compute` / `computeTwo` (and so `verify`, `verifyTwo`, `computeReplyMac`, `verifyReplyMac`; 4 KiB, per ASDU) and `sa.wrapSessionKeys` / `unwrapSessionKeys` (8 KiB, session-key change) run their bodies under `burn.run`; new `stackprobe_test.zig` on `testkit.stackprobe`. No signature change.

- **2026-10-05** — Mutation run: 28 of 38 killed, 1 equivalent; 3 tests added
  and 6 existing tests extended (second start octet, continuation after FIN,
  the top bit of a MAC octet, session keys of the wrong unwrapped length, the
  g120 qualifier, read/freeze ranges one past the end, `update` one past the
  database, a SELECT of exactly `max_select_bytes`). 37 of 38 killed after.
  No library code changed.
- **2026-09-07** — Fuzz reach: all three harnesses ran on one fixed input. `link.fuzzDecodeFrame`
  opened with `smith.bytes(&frame)` followed by `smith.valueRangeAtMost(u16, 0, frame.len)`; a
  ranged draw reads eight octets as a little-endian u64 and returns the range MINIMUM when
  fewer than eight remain, and `bytes` had already eaten the seed, so `len` was **0 on every
  input** and `decodeFrame` answered `ShortFrame` on its first line. The CRC block loop its own
  comment calls "the primary untrusted-wire surface (the classic block-runs-past-end attack)"
  was never entered. It now draws with one `smith.slice`, over a corpus built by this module's
  own `encodeFrame` — every frame carries a CRC-16/DNP over the header and one more per
  16-octet block, so a hand-written frame is a `BadHeaderCrc` and nothing else, which is also
  why random octets could never have reached the loop. Measured: **0 of 13 seeds non-empty, 0
  decoded, 0 user octets → 12/13, 5 decoded, 288 user octets.**
- **2026-09-07** — `outstation.fuzzStructuredHandle` and `fuzzStructuredSession` moved off
  `smith.index(n)` onto `testkit.fuzz.Cursor`. `index` reads eight octets as a u64 and returns
  the range MINIMUM unless the whole word falls below `n`, so for `n` of 4 or 16 or 256 every
  draw was **0** — `drawRequest` was a constant function, drawing one fragment from the first
  entry of every hostile table, for ever. ⛔ The two shapes the F4 and F5 findings came from
  (`full_width_range`, `index_past_u16`) were therefore unreachable, which is precisely what
  the in-tree `Xorshift` loops assert must not happen; and in the Session harness every frame
  went to `dests[0]` from source 0, so the master-address filter dropped all of them and the
  outstation behind it was never fed. Both now draw one `smith.slice` and read the choices as a
  byte script. ⭐ The corpus needed **two hand-written scripts**: eight generated ones reach
  `full_width_range` between them but never `index_past_u16` — 8 x 32 fragments against a
  conjunction of six table choices, where the in-tree loop needs 20 000 draws — so that shape
  is written down as a reviewable 35-octet script instead. The guard pins both shapes, pins 32
  frames past both address filters, and pins that the all-zero script (what the collapsed
  harness ran on every input) reaches neither shape and no frame.

- **2026-09-02** — **Audit (drift campaign): 1 CRITICAL, 2 HIGH, 2 MEDIUM, 1 LOW fixed.** All in
  the read/command path, and none of them needed a malformed request.
  **CRITICAL — a legal request drove a response series that never ended.** `emitRun` returned a
  bare count, and a zero meant either "no room in this fragment" (retry; the cursor must not move)
  or "this point cannot be encoded in the requested variation" (step over it; the cursor must
  move). `emitStatics` assumed the first, so a `READ g20v2` against a counter above `0xFFFF` --
  or `g30v2`/`g30v4` against an analog outside `i16`, or a class-0 poll of any point whose
  declared variation is narrower than its value -- left `item_pos` unchanged and emitted identical
  empty non-FIN fragments for ever (measured: 50 000 frames, 1.1 MB, still going, from one 20-byte
  link frame). `emitRun` now reports WHY it stopped; the caller steps over an unencodable point and
  sets `parameter_error` so the master learns the response is not everything it asked for.
  **HIGH — the value's shape came from the point's configured variation, the layout from the
  master's requested one.** Nothing bound the two together, so a float-configured analog read as
  `g30v1` reached `records.encode`'s `.i32` arm holding `.analog_float`: a panic in Debug, and in
  ReleaseFast the f64's low four bytes reinterpreted -- a reading of `12.3` arriving at the master
  as `-1717986918`. The encoder now converts between the analog shapes (`Value.analogAsInt`,
  refusing NaN/inf/out-of-range) and `analogValue` no longer guesses a shape at all.
  **HIGH — a NaN setpoint defeated the analog-output limits.** `value < min or value > max` is
  false for a NaN, so a `g41v3` carrying `00 00 C0 7F` returned `.success`, was stored, and was
  handed to the caller's hook and its actuator past a declared `[-100, 100]`. Phrased as the
  positive property now.
  **MEDIUM — the shape picker hard-coded group 30's float variation numbers** (5, 6) and was
  applied to g40 (3, 4) and g32/g42 (5..8) as well, so a g40v3 point was rounded to an integer
  before the encoder saw it: `3.25` arrived as `3`. Gone with the guess.
  **MEDIUM — the fuzz harness could not report any of this.** `checkDrawnFragment` drained with an
  unbounded `while (station.cursor != null)`: fed the wedging fragment it HUNG rather than failed
  (`timeout 60` → exit 124). It is bounded now, and exceeding the bound is an error rather than a
  `break`. Two further blind spots closed with it: the hostile-object pool named only variations
  wide enough to carry any value (`{20,2}`, `{30,2}`, `{30,4}`, `{30,5}` added), and the fixture
  held no value that a narrow variation refuses -- an input that asks for the class is not enough
  if no STATE makes it happen.
  **LOW — `parseReadHeader`'s empty-database guard had no test behind it.** Disabling
  `if (n == 0) return error.UnknownObject` left the whole suite green, while a `READ g21` against
  a database with no frozen counters computes `stop = n - 1` on an unsigned zero: `integer
  overflow` in Debug, a ~2^32-point walk in ReleaseFast. Pinned.
  Every fix carries a regression test that goes red when the fix is reverted; `Value.asInt`'s
  unguarded `@intFromFloat` (a public entry point reachable from decoded wire bytes) saturates
  instead of being undefined.

- **2026-08-18** — Portability fix (`check-portable`), and a latent 32-bit correctness
  bug it uncovered: `Cursor.item_pos` and the class-0 static-scan's `scan_stride`
  constant (`1 << 32`) were typed `usize`. The `1 << 32` literal doesn't fit `usize` on a
  32-bit target, so this was first a compile error there — but retyping only the literal
  would have left a real defect: the class-0 scan packs `kind_index * scan_stride +
  point_index` into `item_pos`, and DNP3 object headers carry a full 32-bit range
  qualifier, so a point index can itself approach `2^32`. On a 32-bit host a `usize`
  `item_pos` would silently overflow as soon as the resumable scan crossed from the
  first `PointKind` into the second, not merely fail to compile. Retyped `item_pos`
  (the `Cursor` field and `emitStatics`'s parameter) and `scan_stride` to fixed-width
  `u64`, narrowing back to `usize` only at the one point that indexes the (seven-entry)
  `kinds` array. Compile-only on every target that already built (64-bit); on a 32-bit
  target this also fixes a real overflow, though no 32-bit CI lane exercises it yet, so
  no new behavioural test was added — the fix is verified by inspection plus the
  existing native suite. Verified: `zig build portable-dnp3` and
  `zig build test-dnp3 --summary all` (142/142) both green. `fleetsim` shares this exact
  defect (it reaches this same `outstation.zig:1160`) and its portable gate is fixed
  transitively by this change — no `fleetsim` source changed, so no entry there.
- **2026-08-12** — **BEHAVIOURAL, not breaking** — the outstation's select-before-operate
  interlock is now bound to the peer that issued the SELECT, and `Session.feedFrame`
  filters the data-link **source** by default. Previously the arming bound sequence number,
  byte-identical objects and a timeout but carried no peer identity, so on a link where
  more than one station can transmit, station A could SELECT and station B could OPERATE
  and the physical output actuated. New `Outstation.handleFrom(request, peer, now_ms, out)`
  carries the peer; `Outstation.handle` remains as a wrapper passing `null`, and `null`
  matches only `null`, so a point-to-point caller keeps its previous behaviour exactly.
  `Config.require_master_source` (default `true`) can turn the source filter off — the same
  escape hatch both reference stacks ship — while the peer-bound SELECT has no opt-out,
  since one would be an opt-in to "A arms, B fires". (Re-audit F6(b).)
- **2026-08-11** — Security re-audit of the outstation: three HIGH and one MED fixed. Two
  reproduced **remote panics** on the control path, both reachable from a single
  unauthenticated ~15-byte fragment: `doCommand` computed the object-instance count in
  `u32`, and the prefix-less point index was `@intCast` into a `u16`. Both now compute in
  `u64` and answer with the protocol's own `PARAMETER_ERROR` — widening the types alone was
  rejected deliberately, as it would have traded a panic for a 2³²-iteration loop, and
  truncating the index would have actuated the wrong output point. `Session.feedFrame` never
  filtered the data-link **destination**, so a frame addressed to a different outstation was
  executed here, output actuation included; frames for another station are now dropped
  before reassembly, while a broadcast (`0xFFFD`–`0xFFFF`) is executed and never answered,
  its reply state cleared so `nextFrames` cannot leak it. And the fuzz harness could not
  reach the shapes the two panics lived in — 20 000 uniform-random draws never found either
  — so it was replaced with a structured generator over each field's boundary values, whose
  loops assert they actually produced those shapes.
- **2026-08-03** — New `Range.objectSpanBytes(bytes_per_object)`. Both factors of an object
  block's size come off the wire, and `start = 0, stop = 0xFFFFFFFF` is a legal encoding for
  2³² objects, so the natural consumer loop `rest = rest[count * each ..]` overflows `u32`
  and slices past the end — no allocator involved. `objectSpanBytes` computes the span in
  `u64` so a caller can reject such a header with one comparison against the bytes it
  actually has. This is the remaining half of the audit finding about decoded counts; the
  count itself is deliberately **not** capped, because a decoder's job is to return what
  arrived on the wire and large ranges are legal.
- **2026-07-20** — Security audit, two lower-severity items. `wrapSessionKeys` built both
  DNP3-SA session keys in cleartext in a stack scratch buffer and never wiped it; the
  scratch is now `secureZero`'d on every exit, and `unwrapSessionKeys` — which returns
  slices into the caller's own buffer and so cannot wipe what it hands back — documents that
  the caller must `secureZero` that buffer once the keys are installed. Separately, the
  link-layer frame decoder, the module's primary untrusted-wire surface, gained a
  `std.testing.fuzz` harness.
- **2026-07-19** — Security audit. `Range.objectCount()` computed `stop - start + 1` in
  `u32` on values read straight off the wire, so an object header with `start = 0,
  stop = 0xFFFFFFFF` panicked in Debug/ReleaseSafe and wrapped silently to zero in
  ReleaseFast — reachable through a public helper a consumer naturally calls to size the
  loop after a header. The arithmetic is widened, and with it the signature: `objectCount`
  returns **`?u64`** where it used to return `?u32`. A second finding — whether the
  DNP3-SA reply-MAC transcript binds everything an attacker could vary — was adjudicated
  **SOUND** with no logic change, since modern opendnp3 dropped Secure Authentication and no
  external vector exists to diff against; the field-by-field verdict and the load-bearing
  contract (the verifier must never derive the challenge message's length from wire bytes)
  are recorded as a doc-anchor with a regression test pinning the boundary property.
