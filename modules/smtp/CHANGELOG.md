# smtp — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: `Session` keeps the wire size computed by `beginTransaction` and announces that; a body the caller changed before `MAIL FROM` no longer reaches an `unreachable`.

- **2026-12-22** — **BEHAVIOURAL (no-panic sweep):** `reply.Limits.max_line = maxInt(usize)` no longer overflows in `Parser.next` (`+| 1`); `Client.init` with a `body_chunk` near `maxInt(usize)` fails with `OutOfMemory` instead of overflowing `body_chunk * 4`; `RenderOptions.boundary_entropy` near `maxInt(usize)` is refused (`BoundaryCollision`) instead of overflowing. `mime.writeEncodedWords` (display names, `Subject`, …) is linear in the text length: it re-scanned the whole remaining text for every encoded word (a 512 KiB text took tens of seconds); the bytes it writes are unchanged. Tests: the `sweep …` tests in `reply.zig`, `mime.zig`, `message.zig`, `client.zig`. Delta mutation: see SPEC.

- **2026-12-04** — **FIXED (allocation failure, consumer-reachable):** `Session.feedReply` released the recorded reply and the capabilities (`deinit()` leaves them undefined) before the `clone` / `parse` that replaces them; when that allocation failed, `Session.deinit` freed garbage. Each is reset to null / empty first. Test: an allocation-failure sweep through a BDAT transaction and the HELO fallback.
- **2026-12-04** — **FIXED (consumer-reachable panic):** `writeDate`/`formatDate` trapped in safe builds (silent wrap in ReleaseFast) for an instant within a day of the `i64` range: `unix + offset * 60` overflowed near `maxInt`, and `local - days * 86400` overflowed at `minInt`. The sum now saturates and the remainder is `@mod`, so such an instant is `error.WriteFailed` / the empty string from `formatDate` (its year is far past 9999), never a printed date. Test: `formatDate: four-digit years ...`.
- **2026-12-04** — **FIX (behavioural, RFC 5322 §3.3):** `writeDate`/`formatDate` write the date through `datefmt.bufRfc2822`: a year under 1000 is padded to four digits (`0999`, it was `999`), and a date it cannot represent (year outside 0..9999, an offset of a day or more) is `error.WriteFailed` / an empty `formatDate` result instead of a malformed Date.
- **2026-12-04** — `oauthbearerRawLen` is `sasl.oauthbearer.initialResponseLen` (no private GS2 length copy); same values.
- **2026-12-03** — **BEHAVIOURAL:** SCRAM takes a server nonce with no server part added (RFC 5802's `s-nonce` is optional; was `UnexpectedChallenge`); from `sasl`.
- **2026-12-03** — **BEHAVIOURAL:** the SASL messages and the SCRAM client come from the new `sasl` module (new dependency; `src/burn.zig` goes, the burn is `sasl`'s, 16 KiB). SCRAM credentials are now SASLprep'd (RFC 4013: the user name as a query string, the password as a stored string) instead of refused when not ASCII: **`AuthError.NonAsciiCredential` is removed**, and a credential SASLprep refuses is `InvalidCredential`. A server-first that is not RFC 5802's shape (missing or reordered attributes, an iteration count that is `0`, has a leading zero or is not a number) is `MalformedChallenge` (was `UnexpectedChallenge`, and leading zeros were accepted); a count past u32 is `ScramIterationsOutOfRange`. `ScramClient.verifyServerFinal` takes `*ScramClient` and answers once per exchange (new `verified()`); `clientFinal` can return `OutOfMemory` (SASLprep). PLAIN refuses an empty user name or password (`InvalidCredential`).
- **2026-11-23** — **Fix (dead stack), NO API CHANGE:** `ScramClient.clientFinal` ran PBKDF2 over the password and the SCRAM key derivation with no stack burn, and std's HMAC frames kept the salted password and the client/server keys below it (new probe `src/stackprobe_test.zig`: 6 needles, 471..487 B deep, with the burn disabled). It now runs one frame down under `scram_burn` (8 KiB, `src/burn.zig`); the probe is clean. ctgrind counts unchanged, digests re-pinned.
- **2026-11-16** — **ADDITIVE:** SCRAM-SHA-256 (RFC 5802/7677), client side, no channel binding: `auth.ScramClient` (+ `scram_min_iterations` 4096, `scram_max_iterations` 600000, `scram_max_salt_len`), `Mechanism.scram_sha_256`, `AuthSet.scram_sha_256` (was `other`; `-PLUS` and SCRAM-SHA-1 still are), `Options.scram_random` (CSPRNG for the client nonce; without it the AUTH fails `error.ScramNoRandomSource` before any byte is sent) and the test seam `Options.scram_nonce`, `AuthError.NonAsciiCredential`/`ScramIterationsOutOfRange`/`ServerSignatureMismatch`, `State.auth_scram_final`/`auth_scram_ack`. No SASLprep: non-ASCII user name or password is refused. The server signature is verified in constant time and a wrong or missing one fails the AUTH. BDAT/CHUNKING (RFC 3030): opt-in `Options.bdat` and `bdat_chunk` (default 64 KiB), used when CHUNKING is advertised; `command.bdat`, `data.Stuffer.initChunked`/`finishChunked`, `State.bdat`/`bdat_rset`; one reply per chunk, a refused chunk stops the stream and RSET follows. Over-long lines are refused before MAIL FROM.
- **2026-11-16** — **ADDITIVE:** SASL XOAUTH2 and OAUTHBEARER (RFC 7628): `auth.xoauth2Response`/`oauthbearerResponse` (+ `*RawLen`, `oauthbearer_error_ack`), `Mechanism.xoauth2`/`.oauthbearer`, `AuthSet.xoauth2`/`.oauthbearer` (these were `other` before; `AuthSet.any()` now counts them), `Credentials.token` (`password` now defaults to empty). Opt-in via `Credentials.mechanisms`, offered only when advertised; refused on a plaintext link like PLAIN; token buffers wiped; AUTH line ceiling 12288 for long tokens; on a 334 error challenge the empty/`\x01` response is sent and the JSON is kept (`Session.authErrorJson`, `Client.authErrorJson`). DSN (RFC 3461): `Envelope.dsn` (`session.Dsn`: `RET`/`ENVID`/`NOTIFY`/`ORCPT`), `command.MailParams.ret/envid`, `RcptParams.notify/orcpt`, `command.xtext`, `CommandError.InvalidDsnParameter`, `SessionError.DsnNotSupported`; sent only when DSN was advertised, validated before MAIL FROM.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** `auth`'s credential scan takes its zero-byte mask from `b64ct.eqMask`.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE** (but see the extreme-range note): `Date` header calendar (`civilFromUnix`) comes from `datefmt` (new dependency) instead of a private copy; only `|unix|` beyond ~9.5e13 s (year > 3 million, never a real date) now saturates the year at the `i32` range instead of printing it exactly.
- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0. comptime `strRepeat` helper: larger `@setEvalBranchQuota` (0.17 counts more branches per iteration).
- **2026-10-17** — The private `src/b64ct.zig` is gone: AUTH PLAIN/LOGIN encode the credential with the new `b64ct` module (`standard.encode`), byte-identical output. No API change.
- **2026-10-10** — tests: deterministic fuzz driver `SMTP_FUZZ` (`client.zig`, plumbing in `src/fuzz_test.zig`). `smtp-client`: the `Client` against the scripted `FakeServer` over four conversations (plain; STARTTLS + AUTH with `tls = .required`; STARTTLS stripped by the peer; opportunistic without TLS and credentials), one server reply damaged / dropped / re-coded / replaced by garbage / doubled, delivered in random-sized pieces. Undamaged: the message arrives dot-unstuffed, a stripped STARTTLS and plaintext AUTH are refused. Whatever the server says: a typed error or a finished transaction, and neither the AUTH command, the credentials nor (TLS required) MAIL FROM ever reach the wire before the TLS upgrade, or at all if it never came. 200,000-run verdict clean. No code change.
- **2026-10-10** — Constant time: AUTH PLAIN and AUTH LOGIN base64-encoded the password through `std.base64`, which indexes its alphabet by the secret. `checkCredential` also branched on every password byte (NUL/CR/LF). New private `src/b64ct.zig` encodes branch- and table-free, byte-identical to std (tested over every length 0..300 and every byte value). `checkCredential` now ORs a borrow-derived match bit per byte and branches once. New `src/ctgrind_harness.zig` (target `auth`, ReleaseFast): 312 -> 6 in-file contexts, the one validity verdict per call. No API change.

- **2026-09-13** — **BEHAVIOURAL:** A1 findings F2, F6, F8.
  F2 (Q1): with `UnstuffOptions.allow_bare_lf = true`, a `.` line with a bare LF on either side
  ended the DATA stream — CVE-2023-51764 SMTP smuggling. The terminator is now only
  `CRLF "." CRLF` in every mode; tolerance only stops a bare LF from being an error.
  F6 (Q5): `SIZE=` and the SIZE check used `body.len` while LF endings were sent as CRLF
  (RFC 1870 §3 counts CRLF pairs); both now use the new `data.messageSize`. New
  `session.Options.data` (reachable from `Client` through `ClientOptions.session`) lets a caller
  choose `.newline = .strict`, which refuses a bare LF/CR in `beginTransaction` instead of
  rewriting the bytes.
  F8 (Q8): new `message.Header.verbatim` (and `mime.writeVerbatimHeader`) writes a value exactly
  as given — pre-folded only as CRLF + SP/HTAB, lines within the limit — for a DKIM signature
  produced elsewhere; `raw` keeps folding, and its doc no longer claims the DKIM case.

- **2026-09-10** — **BEHAVIOURAL, not breaking:** `render` now rejects a `RenderOptions.
  max_depth` above 512 with `error.DepthExceeded` (previously unbounded — a caller-set
  value above ~16,384 segfaulted rather than returning an error), and `Text.subtype`/
  `Text.charset`/`Attachment.content_type` now reject `"`/`;` and `message_id`/
  `in_reply_to`/`references`/`Attachment.content_id` now reject `<`/`>`, both previously
  accepted and able to inject an extra MIME parameter or a second msg-id into a header a
  caller only partly controls. `reply.Parser` no longer re-compacts its buffer on every
  line (amortized instead), fixing an O(lines^2) cost on a single large read of many short
  replies. No public API changed shape.
- **2026-09-08** — Test-only, no production change: `message.fuzzRender`'s corpus carried a
  24-octet tail for the three draws behind the blob, but sixteen of those octets were
  literally `[_]u8{0} ** 16` on all ten seeds. A tail that exists is not a tail that
  carries anything. Measured: the PRNG seed was **0 on 10 of 10 seeds**, so every render
  produced the SAME MIME boundary — **1 distinct boundary for the whole corpus** — and the
  harness's own `count(boundary) == 4` assertion, the one that checks a boundary never
  appears inside the parts it delimits, had only ever been evaluated against one string.
  `date.unix` was likewise 0 on all ten, so the Date header was 1970-01-01T00:00:00Z every
  time and **0 seeds** rendered a pre-epoch date. `seedSplit` now takes the PRNG seed and
  the timestamp per seed, covering the 1901 and 2038 edges, a leap day and four pre-epoch
  values; the corpus guard pins **8 distinct boundaries and 4 pre-epoch dates**. ⚠ The
  timestamp word must be the zero-extended 32-bit pattern: `value(i32)` reads eight octets
  as a little-endian u64 and a sign-extended negative falls outside the type's weight range,
  coming back as 0.


- **2026-09-07** — **All seven fuzz harnesses now receive their input; none of
  them did before.** Every one opened `smith.bytes(&raw)` and then drew the
  length with a ranged draw. `bytes` takes `@min(raw.len, in.len)` octets, so
  the ranged draw found fewer than the eight it needs and returned the range
  MINIMUM — the length was **0**, and the parser/builder/renderer was called
  with an empty string while the input sat unread in the buffer. Measured
  directly across every buffer size this module uses (200/300/400/512/1100)
  against frames from 3 to 1003 octets: the drawn length is 0 in all of them.
  Each now draws with one `smith.slice` and carries a corpus taken from this
  module's own value tests — the RFC 5321 §4.1.1.1 EHLO reply, both RFC
  4616/4954 AUTH worked examples, the address-grammar table, the injection
  attempts, and one frame per typed refusal each parser names.
  ⭐ **The wave-2 F2 fix in `data.fuzzDots` had bought nothing.** Its comment
  records raising the buffer from 256 to 1100 octets so the harness could reach
  the 1000-octet `max_line` where the stuffer/unstuffer asymmetry lived — but
  the length drawn from that buffer was 0, so the harness fed the stuffer an
  EMPTY body regardless of how large the buffer was. The boundary is reached
  now, and only because four of the sixteen seeds sit either side of it (999
  and 1000 source octets, with and without the leading transparency dot that
  doubles on the wire).
  ⭐ **Two more collapsed draws that `check-fuzz-reach` does not look for.**
  `command.fuzzCommands` drew `smtputf8` and `data.fuzzDots` drew
  `allow_bare_lf` with `smith.value(bool)` *after* the length draw. Any draw
  taken after the input is exhausted returns its weight minimum — `false` — so
  neither harness could ever enter its SMTPUTF8 or its bare-LF-tolerant mode on
  a corpus replay, and `poštovní@example.com` was unreachable. Both now try
  both values, the way `reply.fuzzReply` already did. `message.fuzzRender` has
  the same shape in its subject/body split point; there the fix is in the
  corpus, whose entries carry a 24-octet tail for the three draws that follow
  the blob (without it the Subject would be empty for every seed, in a harness
  named "any body and subject").
  ⭐ The seven corpus guards are the part worth keeping. Each asserts every seed
  reads back non-empty (a seed longer than the harness's buffer silently reads
  back EMPTY), and each pins **two or three counts rather than one
  "accepted"** — because "accepted" is nearly worthless in this module:
  `capabilities.parse("")`, `data.stuffAlloc("")`, `auth.decodeChallenge("")`
  and rendering an empty Subject all succeed, so the collapsed harnesses'
  single empty execution looked healthy. The second number is the one that says
  work happened: capability lines recognised (20), RFC 2047 encoded words
  emitted (7), LOGIN challenges classified (3), seeds with a non-empty Subject
  (9), streams the receiver saw terminated (3). Measured: reply 6 of 17
  accepted, capabilities 12 of 13, auth 12 of 15 credentials and 9 of 15
  challenges, command 4 of 19 as an EHLO argument and 4/5 of 19 as a RCPT
  argument without/with SMTPUTF8, data 14 of 16 stuffed, mime 14 of 17
  rendered, message 8 of 10 rendered.
- **2026-08-06** — Security audit: five findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this).
- **2026-07-23** — New module: SMTP client (RFC 5321) — ESMTP EHLO capability
  negotiation, STARTTLS seam, AUTH PLAIN/LOGIN, pipelining, and MIME message composition
  (RFC 5322/2045).
