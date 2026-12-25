# cookies — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — BEHAVIOURAL: the `__Http-` and `__Host-Http-` name prefixes (layered cookies draft) are enforced: `__Http-` needs `Secure` and `HttpOnly`, `__Host-Http-` also what `__Host-` needs. `SetCookie.check` (so `write`/`bufPrint`/`set`) returns `error.CookiePrefixViolation` for such a name without them, and `Jar` ignores such a `Set-Cookie` (and such a `cookies.txt` line); names are matched without regard to case.
- **2026-12-24** — Fix: arm64 ReleaseSmall left AES-256-GCM key octets below the 4 KiB clearing of the private cookie calls (4.4 KiB measured); that build now clears 7 KiB. Other builds are unchanged.
- **2026-11-21** — `psl.toAscii` (and so `PublicSuffixList.parse`) now punycodes the list's Unicode rules through `unitext.idna.toAscii` (UTS #46: mapping and validation) instead of a private RFC 3492 encoder; new dependency `unitext`. Behaviour change: a rule label of more than 64 code points, which the private encoder refused, is now kept (it can never match a host); a rule UTS #46 rejects is skipped as before.

- **2026-11-21** — **Behaviour change:** `Jar.writeCookiesAt` (and with it `cookieJar().write_cookies`) no longer holds the jar's lock while it calls the caller's writer: the header is rendered first (stack buffer, heap copy past 2 KiB) and written after unlocking, so a slow socket no longer stalls other threads; the cookies' `used` time is now stamped when the header is rendered, not as each is written. Only if the heap copy cannot be allocated does the writer still run under the lock, as before.

- **2026-11-21** — **Added:** `Jar.saveNetscapeAt`/`saveNetscape`, `Jar.loadNetscapeAt`/`loadNetscape` and `Jar.netscape_header`: persistence of the non-session cookies in the Netscape `cookies.txt` format (curl, wget, Python `MozillaCookieJar`; `#HttpOnly_` lines). A loaded line is stored through the same checks as a `Set-Cookie` from its host. Additive.

- **2026-11-19** — Behaviour change (code landed in the previous commit of this module): `private.seal`/`sealTimedNonce` (and so `sealRandom`/`sealTimed`) return the existing `error.InvalidValue` for a plaintext longer than AES-GCM's message limit (`aesgcm.max_message_len`, about 64 GiB) instead of reaching the cipher's length panic; no new error variant. Test with fabricated slices (nothing allocated).
- **2026-11-19** — Behaviour change: the `Cookie`-header scanner (`parse`/`find`) splits on EVERY `;`, quoted or not (RFC 6265 §4.1.1/§5.4: a sent cookie-value never contains `;`; Go's `readCookies` and the browsers do the same), then strips one matching pair of surrounding DQUOTEs per value as before. The quote-aware split (`s="x;y"` read as one value) is gone: with it `a="start; session=S; z=end"` parsed as ONE pair `a`, so a cookie could be hidden from or smuggled past this parser while a proxy that splits on `;` saw it. `writeCookiesAt` finds the last-in-order slot again only after a replacement (top-256 selection no longer O(n x 256)). Tests.
- **2026-11-19** — Behaviour change: `Jar.writeCookiesAt` with more than 256 matching cookies now sends the 256 that come first in RFC 6265 §5.4 order (longest path, then oldest), not the first 256 in storage order; the longest paths can no longer be the ones left out. The expired-cookie purge is one compaction pass instead of an `orderedRemove` per entry (O(n) instead of O(n^2) with a raised `max_cookies`); the surviving order is unchanged. Tests.
- **2026-11-19** — Behaviour change: `Jar.setCookieAt` enforces the RFC 6265bis §4.1.3 name prefixes on ingest, ignoring the cookie entirely: `__Secure-` without `Secure`; `__Host-` without `Secure`, not host-only (a `Domain` for a parent), or without an explicit `Path=/` attribute. Names match without regard to case, as `SetCookie.check` does.
- **2026-11-12** — **TEST:** whole-module mutation run over the current source (987 mutants over `root`, `jar`, `psl`, `secure`): new tests for what survived the first pass (a one-byte `Cookie` header, every weekday and month of `Expires`, `percentDecode` with one bad hex digit, tab trimming and an empty `Domain` in `jar.SetCookie.parse`, every month name in the cookie-date, a host over 256 bytes, `cookieJar` clock use on write and store, three punycode vectors that separate damp/adapt bound/tmax by one, DEL in `toAscii`, `Key.generateInto` filling both halves, `private.openBufLen` tightness, an independent-construction known-answer for `sealTimedNonce`, a 7-byte plaintext under the timed associated data). No production code changed.
- **2026-11-07** — **TEST:** whole-module mutation run closed (757/806 killed, 49 equivalent, grade 2 → 1): new ctgrind target `verify2` (a two-key rotation list whose first key matches; 0 in-file contexts) kills mutant 676, the short circuit on the running verdict that the one-key `verify` row cannot see; a test pins `private.seal`/`sealTimedNonce`'s `NoSpaceLeft` for a value overlapping the record's tail by one byte (mutants 723/742). No production code changed.
- **2026-11-07** — **API change:** no consumer-reachable panic left (owner rule 2026-10-28; found by the whole-module mutation run): `percentDecode` returns `error{NoSpaceLeft}![]u8` for an `out` shorter than `in`; `private.seal`/`sealTimedNonce`/`sealTimed`/`sealRandom` return `error.NoSpaceLeft` when `value` overlaps the tail of `out` where the raw record is assembled (a value before that tail stays legal; no new error, so exhaustive switches over `SignError` are unaffected). Both were checked panics.
- **2026-11-07** — **TEST:** whole-module mutation run (schemata, 807 mutants over `root`, `jar`, `psl`, `secure`): 21 new tests for what survived the first pass (`=` in values, attribute-named cookies, invalid Path resets, SameSite and Max-Age junk, the cookie-date delimiter set byte by byte, first-token-wins, Max-Age overflow both ways, cross-host shadowing and replacement, IP host-only replacement, `cookieJar` store/clock, PSL CRLF/tab/merge/unencodable/64-vs-65 code points, punycode reference vectors, non-canonical base64 trailing bits for `signed` and `private`, exact-size seals, signTimed in-place move, adjacent-not-overlapping seal values, openTimed truncations, zero residue after `open`, plaintext needle in the stack probe). No production code changed.
- **2026-11-05** — **TEST:** delta audit of `Partitioned`: a line with every attribute and a 20-character Max-Age fits a buffer of exactly its length, one byte less fails with `BufferTooSmall` (pins `max_attribute_text`, which the in-place fast path trusts).
- **2026-11-05** — **Added:** `SetCookie.partitioned` writes the CHIPS `Partitioned` attribute (last, after `SameSite`) and requires `secure`, else the new `error.InsecurePartitioned` (a consumer switching exhaustively over `WriteError` needs the arm). `jar.SetCookie.parse` reads it into `partitioned`; the jar does not partition storage. Grade probe core gap, cookie-rs and Go `net/http` parity.
- **2026-10-28** — **Fix (no-panic sweep):** no consumer-reachable panic or UB (independent sweep of every pub entry point; no peer-reachable one found). `percentDecode` with `out` shorter than `in` and `private.seal`/`sealTimedNonce` with a `value` inside `out` were `std.debug.assert`s (UB in ReleaseFast) and are checked panics with a message. `Jar.setCookieAt` refuses a cookie whose default path (from the request URL, no `Path` attribute) is longer than `max_attribute_bytes`, so a stored cookie never costs more than the caps say. Test.

- **2026-10-24** — **Faster `SetCookie.write`** (847 → 529–540 ns for the bench's 8 specs, 1.59× →
  1.11–1.13× valyala/fasthttp): the line is filled in place in the writer's buffer when an upper
  bound of it fits (else written part by part, as before), validation runs in its own out-of-line
  function, and name, value and Path are checked 16 bytes at a time. Same accepts, refusals and
  bytes; nothing is written on a `WriteError`. Tests: every byte at every position of 15–33-byte
  fields, every buffer size around the line, a writer already holding bytes. **Card: grade 1**
  (P1): Sonnet review (no HIGH/MED; its two test gaps closed), 18 mutants of the new code all killed.

- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the all-module `strRepeat` rewrite (`571bf09e`) is reverted here: this module's calls are small (seconds of Sema at most), and the change would have made its fresh audit's `src` hash stale for nothing.

- **2026-10-23** — valyala/fasthttp 1.76.0 joins the fastest-in-the-field figure (its go-brrr
  dependency swept first): parse rows unchanged, but `build` is 1.59× fasthttp, which writes
  without validating. **Card: grade 2** (P2); the slice-append route is in SPEC Backlog.

- **2026-10-23** — **SECURITY (client jar, MED):** a `Domain` attribute with a trailing dot passed the
  Public Suffix List check (`co.uk.`'s last label is empty), so a fully qualified host
  (`http://bank.co.uk./`) could set a cookie that every `*.co.uk.` host then received. Such a Domain
  is now dropped. Also fixed: an expired, not yet purged `Secure` cookie blocked a plain-origin
  store of the same name. **Card: grade 1** (S1 E1 A1 H1 P1): independent review + 126 mutants
  (121 killed, 5 equivalent; 37 new tests), Go `net/http` writing five cookies browsers drop
  (`tools/lead_probe`), server-side expiry in signed/private values. ctgrind digests re-pinned,
  counts unchanged.
- **2026-10-23** — **Faster `SetCookie.write`** (999 → 757–836 ns for the bench's 8 specs, 1.35× →
  1.08–1.10× cookie-rs): name, value, Path and Domain are checked against 256-entry tables built at
  compile time (one load and an OR per byte, no branch), and `Max-Age` is written without the
  generic formatter. Same accepts and refusals. **Card:** fastest in the field measured
  (`bench-cookies` also times cookie-rs 0.18.2, `tools/rust_fast_bench`, and can time fasthttp,
  `tools/go_fast_bench`, with `BENCH_FASTHTTP=1`).
- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0. No source change beyond the mechanical codemod.
- **2026-10-18** — Backlog: percent/hex helpers and `isCookieValue` are not constant-time (low; pre-tag constant-time sweep).
- **2026-10-17** — cookie-date (`jar.zig`, RFC 6265 §5.1.1) uses `datefmt.daysInMonth`/`ymdToEpochDay` (new direct dep `datefmt`, already in the closure via `http`) instead of its own copies of the civil-calendar helpers. No behaviour change.
- **2026-10-12** — **Server-side expiry for signed/private values.** `signed.signTimed`/`verifyTimed`, `private.sealTimed`/`sealTimedNonce`/`openTimed` (`timedLen`, `max_timed_name`): issue time inside the MAC/ciphertext under a `timed1` domain, verifier takes `now_s`/`max_age_s`. Tests, fuzz, ctgrind rows, stack probe extended.
- **2026-10-12** — **Signed and encrypted cookie values + percent-encoding (S3 → S2).** `secure.zig`: `private` (AES-256-GCM, name as AD, cookie-rs `PrivateJar` format), `signed` (HMAC-SHA256; name-bound by default, cookie-rs `SignedJar` format as `.cookie_rs`), `Key` (`fromBytesInto`, `deriveInto` = cookie-rs `derive_from`, `generateInto`), key rotation in `verify`/`open`; `percentEncode`/`percentDecode` (cookie-rs `encoded()` set). New dep `aesgcm`. Vectors from pyca/cryptography, fuzz harness `secure` (found and fixed an out-of-bounds write on an unpadded tag before release), ctgrind harness, dead-stack probe.
- **2026-10-10** — Comparative benchmark `tools/bench.zig` (`zig build bench-cookies`, kept instrument kind 3): card Performance 0.29–0.64× Go net/http, measured on a quiet host. Tooling only, no code change.

- **2026-10-09** — docs: ct axis recorded as n/a: values are opaque bearer strings that are framed, validated and copied; no key, MAC or crypto (code review; value validation branches per byte, the HTTP parser already did).
- **2026-10-09** — tests: deterministic fuzz driver `COOKIES_FUZZ` over the existing harnesses (`jar`, `parse`).
- **2026-10-06** — **Anchoring: Set-Cookie BUILD direction against headless Chrome + Go**
  (`tools/setcookie_oracle.js`, `tools/go_setcookie`, `src/setcookie_oracle_test.zig`): 65 cases,
  each line served to Chrome 154 and read by Go 1.26's `ParseSetCookie`; `write` must produce the
  line Chrome stores as meant and refuse the rest. **Fixes:**
  - **BEHAVIOURAL:** `set` appends (`http.ResponseWriter.addSetCookie`) instead of `setHeader`, which
    replaced by name — a second `set` in one response silently dropped the first cookie.
  - **BEHAVIOURAL:** `expires` is checked (IMF-fixdate only). It was written verbatim:
    `"<date>; Domain=evil.example"` injected an attribute, `"tomorrow"` made a session cookie.
  - **BEHAVIOURAL:** Path must be absolute, ≤ 1024 bytes, printable ASCII (Chrome ignores a relative,
    empty or longer Path; Go drops a non-ASCII one). Domain must be a host name (labels of
    letters/digits/`-`/`_`, one leading dot allowed, ≤ 253 bytes): a space, a trailing dot, a
    non-ASCII byte or an empty value made Chrome drop or ignore it. Name + value ≤ 4096 bytes
    (Chrome drops more). All `error.InvalidCookie`.
  - **BEHAVIOURAL:** the `__Secure-` / `__Host-` prefix rules apply without regard to case, as Chrome
    applies them (`__secure-a=1` without `Secure` is `CookiePrefixViolation` now).
  - **BEHAVIOURAL (looser):** a quoted value (`"x"`), which the RFC 6265 grammar allows, is written.
  Evidence MIXED → EXTERNAL.

- **2026-10-05** — **Client side: `Jar` and `PublicSuffixList`** (new, nothing existing changed).
  `Jar` is a thread-safe cookie jar (RFC 6265 §5.2-§5.4 + 6265bis Secure rules) that plugs into
  `http.Client` (`.cookie_jar = jar.cookieJar()`); `jar.SetCookie.parse` parses a `Set-Cookie`
  field; `parseCookieDate` is the §5.1.1 algorithm. `PublicSuffixList` runs the PSL algorithm over
  a list the caller loads (no list data shipped); without one the jar keeps host-only cookies.
  Anchored to libpsl (hermetic over our own mini list; `zig build interop-cookies` over the full
  system list: 40 476 hosts agree) and to Go's `net/http/cookiejar` (54 scenarios, 8 judged
  divergences). `meta.concurrency` is now `.threadsafe`.
- **2026-10-04** — Tests: mutation schemata run (32 mutants, all killed). One new test:
  `find` matches cookie names case-sensitively. No behaviour change.
- **2026-09-07** — Fuzz reach: `fuzzParseNeverPanics` only ever ran `parse("")`.
  `buildCookieHeader`'s first act was `smith.valueRangeAtMost(u8, 0, 9)`, the harness's
  FIRST draw; a `Smith` ranged draw reads eight octets as a little-endian `u64` and
  returns the range MINIMUM when fewer remain, and the target had no corpus, so outside
  `--fuzz` the one input it ever ran was empty and that draw was 0 every time — which is
  exactly the "one draw in ten is pure arbitrary bytes" branch. Inside it, `smith.bytes`
  filled 512 zeroes and the length draw right after also returned 0, so the header was
  empty. The `name=value` segment generator never ran, and the DQUOTE-toggle state
  machine it exists to reach — the branch a naive scanner gets wrong, per the
  python-oracle test — was never entered. Measured 2026-09-07: 1 round, 0 cookies
  yielded. The generator is gone; the header is drawn byte-first with one `smith.slice`
  and the grammar shapes are 15 written seeds that each name the branch they are for. ⚠
  The corpus guard pins values that survive the DQUOTE toggle, not "did not panic":
  `parse` is infallible and yields nothing on an empty header, so there was no refusal a
  guard could have counted. Pinned: 14 non-empty, 79 cookies yielded, 3 quoted values.

- **2026-08-14** — `zig build check-fuzz` coverage: a `testing.fuzz` harness on `parse`
  (the `Cookie`-header decode entry point), generating both arbitrary bytes and
  cookie-shaped input assembled from the grammar's own alphabet (`=`, `;`,
  `"`), so the DQUOTE-toggle branch is actually exercised rather than only
  reachable by chance. `parse`/`Iterator.next` are allocation-free, so this is
  a never-panics harness, not a leak oracle. No panic, hang or leak found.
- **2026-08-13** — **BREAKING** `SetError` gains `error.HeaderBytesExhausted`, by inheritance
  from `http.Server.ResponseWriter.SetHeaderError`. An exhaustive `switch` over
  `cookies.SetError` stops compiling until it handles the new case; a `catch
  |e| switch (e) { … else => }` is unaffected. This shipped in the same release
  as the `set` signature change below and only `http`'s changelog mentioned it,
  so it is recorded here as the second, independent source-level break it is.
- **2026-08-13** — `max_set_cookie_bytes` is now pinned by value AND to `http`'s copy store,
  instead of being asserted by comment. The doc-comment grounded 4096 in two
  authorities — RFC 6265 §6.1's "at least 4096 bytes per cookie" and `http`'s
  `header_copy_bytes` — but `header_copy_bytes` was a private `const` this
  module could not import, so the "same size" property was a duplicated
  literal, and the constant was unpinned upward: measured, 4096 → **8192 left
  38/38 green in Debug and ReleaseSafe**. `header_copy_bytes` is public now and
  imported here, with a comptime floor (the RFC minimum) and ceiling (the
  writer's store) so the two cannot drift apart in either direction, plus a
  test that states the value. Note the RFC basis is exact but the fit is not:
  a maximal conforming cookie is 4096 bytes of `Set-Cookie` VALUE and the
  header name costs 10 more, so such a cookie does not fit a 4096-byte copy
  store — which is what the "refused, not truncated" test observes. Recorded
  rather than silently rounded up; growing it is a per-response memory
  decision. Purely an addition.
- **2026-08-13** — **BREAKING** — `set` no longer takes a caller-supplied buffer.
  **What a consumer must change:** drop the third argument, and the local it
  came from.

  ```zig
  // before
  var buf: [256]u8 = undefined;
  try cookies.set(res, sc, &buf);
  // after
  try cookies.set(res, sc);
  ```

  The parameter existed for exactly one reason: the response head is not
  serialized until the serving loop calls `end()`, *after* the handler returns,
  and `http`'s response writer used to store the caller's slices — so a value
  formatted on the handler's frame was read once that frame was gone, and the
  buffer had to be pushed up into a longer-lived one. `http` copies header
  bytes into the response's own storage at `setHeader` time now, so the
  parameter bought nothing; `set` formats into a buffer of its own.

  That buffer is `max_set_cookie_bytes` (new, public) = 4096 bytes, from RFC
  6265 §6.1's "at least 4096 bytes per cookie, as measured by the sum of the
  length of the cookie's name, value, and attributes" — the largest cookie a
  conforming user agent must keep, so no cookie that would have worked is
  refused here. It is also the size of `http`'s entire per-response header copy
  store, which makes it a bound rather than a second budget to get wrong: any
  value this buffer would reject, `setHeader` rejects first (the header name
  costs bytes too). A cookie past either limit fails — `error.BufferTooSmall`
  or `error.HeaderBytesExhausted` — and is **never truncated**, because a
  truncated `Set-Cookie` still parses and would be stored silently corrupted.

  The module's own test used to thread a buffer through `req.context` to fake a
  frame that outlives the handler. It is replaced by the anchor that shape was
  standing in for: a `noinline` helper sets the cookie from its own frame,
  returns, and a second `noinline` deliberately clobbers that frame before
  `end()` runs. That test fails if the copy in `http` is ever removed — the old
  suite did not.
- **2026-07-19** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on RFC 6265 §4.2/§5.4
  behavior (no single reference implementation named; anchored to the RFC text
  directly).
