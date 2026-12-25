# whois — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **Fix, BEHAVIOURAL:** a cancel that arrives while `TcpTransport` connects is `error.Canceled` at once. Before, the next address was tried (waiting up to the system's connect timeout) and the request was gone. Since release `2026-09-19`.
- **2026-12-23** — Fix: `Chain.get` answers an empty name for an index at or past `count` (out of bounds before).

- **2026-12-03** — Internal: the deadline on a blocking call now comes from the new `deadline` module (`deadline.run`) instead of this module's own copy of the helper; same outcomes, plus: when the caller's own task is canceled and the call still succeeds in the cancelation window, the success is returned and the cancel is re-armed for the caller's next cancelation point (before, it was lost).
- **2026-11-21** — **Behaviour change:** `LookupOptions.idna` now defaults to `.{}` (was `null`): `lookup` converts a Unicode domain query to its A-label form by default, as the reference `whois` client does, and a query with ill-formed UTF-8 now fails with `InvalidQuery` instead of being sent. `idna = null` keeps the old verbatim behaviour.
- **2026-11-21** — ADDED opt-in IDN: `idnQuery` and `LookupOptions.idna` (UTS #46 `toAscii` over a one-token Unicode query; default `null` leaves queries as given). New dependency on `unitext`. ADDED `denicDomainQuery` (`-T dn,ace <name>`) and `jpnicEnglishQuery` (`<ip>/e`), used by `serverQuery` for `whois.denic.de` and `whois.nic.ad.jp`: **Behaviour change:** a `lookup` that reaches those two hosts now sends the flagged query. Netaddr conversion of a resolved address uses `Ip.fromStd`.
- **2026-11-17** — Whole-module mutation of `src/root.zig` (224 mutants, 213 killed, 11 EQUIVALENT/UNOBSERVABLE; the card now carries whole-module counts). 14 tests added: a real loopback exchange, injected cancel and concurrency faults, and the edges of the caps, the numeric host forms and the documentation prefixes (see SPEC § Audit 2026-11-17). No source change, no behaviour change.
- **2026-11-16** — **BEHAVIOUR CHANGE:** `lookup` now formats each hop's query with that server's syntax (new `serverQuery`, `LookupOptions.per_server_syntax = true`): `whois.arin.net` gets `n <ip>` for an IP literal, `whois.verisign-grs.com` gets `domain <name>` for a domain name; every other hop and query kind still gets the bare query. Set `per_server_syntax = false` for the old send-verbatim behaviour.


- **2026-10-18** — Ported to Zig 0.17.0. test-only `ReadCueIo` hooks `Io.VTable.operate` and counts `Operation.net_read` (`netRead` left the vtable). Also: comptime `strRepeat` helper quota raised.
- **2026-10-10** — **SECURITY (Fixed): a trailing dot hid a numeric host from the special-use guard.** `127.0.0.1.`, `127.1.` and `2130706433.` are now read as the address they denote (ONE trailing dot is stripped before the `inet_aton` analysis); two trailing dots leave an empty part and are refused as an invalid numeric form.
- **2026-10-10** — **SECURITY (Fixed): the special-use destination guard let `inet_aton` numeric spellings of non-routable addresses through.** ``isSpecialUseHost`` classified only canonical IP literals, so `127.1`, `2130706433`, `0x7f.0.0.1`, `017700000001`, `10.1` and the like returned false although a resolver that takes them as IPv4 dials 127.0.0.1 / 10.0.0.1. The host is now read as an `inet_aton` form (1-4 dot-separated parts, decimal, octal or hex; the last part fills the remaining bytes) and the address it denotes is classified; a numeric-shaped host that is not a valid form (a part that overflows, an empty or malformed part) is refused outright. Public numeric spellings (`134744072` = 8.8.8.8) stay allowed. Found by the `WHOIS_FUZZ` oracle.
- **2026-10-10** — tests: deterministic fuzz driver `WHOIS_FUZZ` over the referral harness (generic over its choice source) plus a referral/query roundtrip oracle and an SSRF oracle (`isSpecialUseHost` refuses every private, loopback, link-local and IPv4-mapped spelling, with trailing dots and upper case). No code change.

- **2026-09-15** — **NO CONSUMER-VISIBLE CHANGE:** the audit F17 regression
  test now counts response lines scanned instead of timing `nextServer`
  (flaky under full-gate load, unrelated to any real defect). Adds two
  test-only functions, `resetLinesScannedForTesting`/
  `linesScannedForTesting`, and a `builtin.is_test`-gated counter incremented
  once per line visited by `fieldValue`/`nextServer`'s scan loops; the
  counter is zero-sized and the increment compiles to nothing outside a test
  build, so referral-chasing behaviour is unchanged.
- **2026-09-10** — **BEHAVIOURAL, not breaking:** `TcpTransport` gains
  `timeout_ms: ?u32 = null` (default `null` preserves today's unbounded
  behaviour) and `TransportError` gains `Timeout`. Bounds the whole
  connect+write+read exchange by running it on its own concurrent task and
  canceling at the deadline -- the same construction `dns.Resolver` and
  `http.Client` already use for the identical gap (std 0.16.0 has no
  per-read deadline on a `net.Stream`). Before this, nothing in the module
  could stop a slow-but-live peer; only the caller's own outside cancel
  could. `nextServer` also rewritten from one full-response scan per
  referral key (up to 4 passes) to one pass over the lines that tests all
  four keys per line -- same observable priority (lowest-index key in
  `referral_keys` that matches anywhere still wins), measured ~2x-4x fewer
  ns/byte depending on shape. Both internal: no consumer-visible change to
  arguments or return types beyond the two additive members above. Audit
  F4/F17, plus test-only closures for F8 (an unmasking unit test on
  `Chain.append`), F11 (a scheme-rejection positive test slash-truncation
  can't save), and doc-only closures for F14/F15/F16.
- **2026-09-10** — **BEHAVIOURAL, not breaking:** `isSpecialUseHost` now
  normalizes a trailing root dot before classifying (`"localhost."` is
  `"localhost"` to every resolver, and used to slip past the SSRF guard as
  unclassified). `TcpTransport` gained a `deny_special_use: bool = true`
  field and now refuses to connect to any address a referral host RESOLVES
  to when that address is special-use, not just a host string classified as
  such -- closing the gap where an IPv4 literal spelled in an encoding
  `netaddr.parseIp` does not recognise (`0177.0.0.1`, `2130706433`, `127.1`)
  passed the string-level guard yet could still resolve into loopback/private
  space. Set `deny_special_use = false` to point `TcpTransport` at a
  loopback/private server on purpose (a local mirror, or a test peer) --
  same shape as `rdap`'s `DestinationPolicy.deny_special_use`. Audit F1/F2.
- **2026-09-07** — **Tests:** `fuzzParseServerRef` fetched its input and threw
  it away. It opened `smith.bytes(&buf)` and then drew the length with
  `valueRangeAtMost(u8, 0, buf.len)`; a ranged `Smith` draw reads eight octets
  as a little-endian u64 and returns the range MINIMUM when fewer remain, so
  the length was 0 on every input a corpus can carry and `parseServerRef` was
  handed `""` for the life of the harness. It also had no corpus, so that empty
  slice was the only input it ever ran. Second defect: the buffer was 128
  octets against this module's own `max_host_len` of 255, so the over-length
  refusal its value test exercises with `"x" ** 256` could never have been
  reached through the harness -- a seed longer than the buffer reads back
  EMPTY. Now one `smith.slice(&buf)` draw over a `max_host_len * 2` buffer, a
  17-seed corpus, and `nextServer` fed the same bytes. Measured: 0 referrals
  extracted before, 4 after (303 host octets, 4 replies chased); the corpus
  guard pins all three, because `parseServerRef("")` returns null rather than
  erroring and an "it did not panic" guard reads 100% on a harness parsing
  nothing.

- **2026-08-23** — **Behavioural:** `TransportError` gains `Canceled`, and
  `TcpTransport` recovers it from the concrete reader and writer instead of
  folding every failure into `TransportFailed`. A canceled lookup was
  indistinguishable from a dead WHOIS server, so a consumer retried a query
  its own caller had already abandoned. `whois` was the one module with this
  shape that the cancelation campaign missed -- its sibling `rdap`, shipped in
  the same commits, was fixed. Covered by a loopback test that parks a real
  read against a peer that never answers; mutation-confirmed by folding the
  reader check back and watching the test report `TransportFailed`.

- **2026-07-19** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on GNU `whois`
  (Debian), BSD `whois` (design reference, not a test anchor).
- **2026-07-07** — New module: RFC 3912 whois client — query format + referral chasing
  (IANA→registrar) + field extraction, transport-agnostic seam.
