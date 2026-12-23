# rdap — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY, BEHAVIOURAL:** `parseResponse` and `parseBootstrap` refuse, as `InvalidJson` and before parsing, an object of more than 1000 members or a sum of members² over `jsontext`'s budget: a server's colliding keys cost the square of their number (220 KB: 1.6 s). New dependency `jsontext`.
- **2026-12-23** — Docs: the memory a hostile body can make `parseResponse` / `parseBootstrap` use.

- **2026-12-22** — **BEHAVIOURAL (no-panic sweep):** `Client.query` with `follow_related = true` no longer swallows `error.Canceled` or `error.OutOfMemory` from the related hop: it frees the first document and returns the error (the cancel was lost, an allocation failure answered with the less specific registry document). Any other failure of the hop still falls back to the first document. Tests: `sweep: a cancel or an allocation failure on the related hop is returned, not swallowed`, `sweep: an allocation failure on the related hop is never reported as a degraded success`. Delta mutation: see SPEC.

- **2026-11-17** — Whole-module mutation of `src/root.zig` (462 mutants incl. the 19 earlier delta, 452 killed, 10 EQUIVALENT/UNOBSERVABLE; card now carries whole-module counts). 30 tests added, no behaviour change; test-only `FetchCancelPeer` gained a `response` field.
- **2026-11-17** — **FEATURE:** `BootstrapCache` (+ `RegistryKind`): a caller-driven cache of the four IANA bootstrap files over the existing `Fetcher` — fetch on first use, fresh for `ttl_s` (default 24 h, as openrdap) against a caller-supplied `now_s`, refresh when expired, expired copy kept when the refresh fails, `load` to prime from the caller's disk cache, `lookupDomain`/`lookupIp`/`lookupAsn` conveniences. `Bootstrap` gained `publication: ?[]const u8` (the file's `publication` member; additive, defaults to null). No HTTP client, clock or file I/O inside. Delta mutation 19 mutants, 19 killed.

- **2026-11-16** — New typed `secureDNS` (RFC 9083 §5.3): `Object.secure_dns: ?SecureDns` (`zone_signed`, `delegation_signed`, `max_sig_life`, `ds_data: []DsData`, `key_data: []KeyData`; records carry optional `events`/`links`). Lenient like the other mappers (wrong types -> null, bad entries skipped); each record list capped at `max_secure_dns_records` (64). Additive: `Object` gained one defaulted field.
- **2026-11-16** — New `QueryType.help` (`buildPath`/`buildUrl` give `help`, value ignored) and `QueryType.tld` (`domain/<tld>` for a root RDAP server, one leading dot dropped). Additive: the five existing variants and their outputs are unchanged; `QueryType` gained two members, so an exhaustive `switch` over it in caller code needs two new arms.
- **2026-10-18** — Ported to Zig 0.17.0. Test-only `ReadCueIo` overrides `vtable.operate` and counts `.net_read`. No behaviour change.
- **2026-10-10** — **SECURITY (Fixed): a trailing dot hid a numeric host from the special-use guard.** `127.0.0.1.`, `127.1.` and `2130706433.` are now read as the address they denote (ONE trailing dot is stripped before the `inet_aton` analysis); two trailing dots leave an empty part and are refused as an invalid numeric form.
- **2026-10-10** — **SECURITY (Fixed): the special-use destination guard let `inet_aton` numeric spellings of non-routable addresses through.** ``isSpecialUseHost` (behind `checkDestination`)` classified only canonical IP literals, so `127.1`, `2130706433`, `0x7f.0.0.1`, `017700000001`, `10.1` and the like returned false although a resolver that takes them as IPv4 dials 127.0.0.1 / 10.0.0.1. The host is now read as an `inet_aton` form (1-4 dot-separated parts, decimal, octal or hex; the last part fills the remaining bytes) and the address it denotes is classified; a numeric-shaped host that is not a valid form (a part that overflows, an empty or malformed part) is refused outright. Public numeric spellings (`134744072` = 8.8.8.8) stay allowed. Found by the `RDAP_FUZZ` oracle.
- **2026-10-10** — tests: deterministic fuzz driver `RDAP_FUZZ` over the response and bootstrap parser harnesses (generic over their choice source) plus roundtrip oracles (response / bootstrap / URL percent-encoding built from known values map back) and a destination-gate oracle (`checkDestination` refuses every private, loopback, link-local, documentation and IPv4-mapped spelling, userinfo URLs and plaintext http). No code change.

- **2026-09-07** — Both fuzz targets had been running on the empty document, and the response
  target's document generator was stuck on one shape. `fuzzParseResponse` and
  `fuzzParseBootstrap` drew their payload with `smith.bytes(&buf)` and then took a length from
  `smith.valueRangeAtMost(u16, 0, 512)`; a ranged `Smith` draw reads eight octets as a
  little-endian `u64` and returns the range MINIMUM when fewer remain, and `bytes` had already
  consumed them — so `len` was 0 every time. `assertMapperReached` kept the target honest
  about the mapper being *reachable*, but nothing the fuzzer produced ever got there.
  ⛔ **`buildFuzzedResponse` drew its member name, its JSON shape and its nesting depth with
  `smith.index`/`smith.valueRangeAtMost` AFTER the byte draw**, so on every replay they were
  all the range minimum: one member (`handle`), one shape (a JSON string), depth 0 — one
  wrapper document for the whole corpus. Those knobs now come out of the payload's own bytes
  via `testkit.fuzz.Cursor`, which keeps them alive on a replay and still lets `--fuzz` drive
  them. ⛔ **The harness buffers were 512 octets while `domain_json` — the module's own RFC
  9083 §5.3 reference document, the one `assertMapperReached` parses — is 1549**, and a seed
  longer than the buffer reads back EMPTY rather than truncated, so that document could never
  have passed through the module's own harness; buffers raised to 2048. Measured: **response 0
  of 12 seeds non-empty, 0 mapped, 0 entities, 1 distinct wrapper document → 11/12 non-empty,
  8 mapped, 2 entities, 5 distinct wrappers; bootstrap 0 of 12 non-empty, 0 parsed, 0 services
  → 11/12, 7 parsed, 5 services.** The bootstrap guard pins `services`, not just `parsed`,
  because a registry file with an empty `services` array is legal.
- **2026-09-02** — Drift re-audit (window `becadd6..HEAD`, +1876/-46). The 2026-07-19 audit closed
  an SSRF on the `related`-link follow; this pass found its guard bypassable two ways, found the
  half of the same finding that was never fixed, and found a third dialing path with no guard at
  all. **BREAKING (minor):** `Client` gains `destinations: DestinationPolicy` (both terms default to
  deny) and `QueryError` gains `BadDestination`/`BlockedDestination`; `HttpFetcher` gains
  `destinations` and `max_redirects`. A caller talking to a plaintext or loopback RDAP server on
  purpose must now say so.

  - **HIGH, the guard checked the address it ASKED for, never the one it REACHED.** `http.Client`
    follows up to ten `Location` hops itself and accepts an absolute cross-origin one verbatim, so
    any server able to send one response bounced the client anywhere it liked — which made the
    whole deny-list decorative and applied to the **primary** fetch too. `HttpFetcher` now follows
    redirects itself, putting every hop through the gate, and bounds the chain at `max_redirects`
    (5) rather than inheriting the client's 10. SPEC's "capped at one hop" was true only of RDAP
    hops.

  - **HIGH, `localhost.` was not `localhost`.** The guard compared the raw string and
    `netaddr.parseIp` rejected the dotted form, so the absolute spelling of the one hostname it
    exists to deny returned false and the hop was dialed — verified reachable on the machine this
    was found on (`getent hosts localhost.` → `::1`). Hosts are now normalised before the compare.

  - **MEDIUM, the scheme-downgrade half of the 2026-07-19 finding was never fixed.** That finding
    named the `http` downgrade in the same sentence as the address SSRF; the fix added the address
    guard alone, and the other half stayed open and recorded nowhere. `require_https` closes it: a
    `related` href cannot walk an exchange whose trust rests on TLS onto plaintext.

  - **MEDIUM, bootstrap-supplied base URLs had no destination check at all.**
    `Bootstrap.lookupDomain` returns service URLs parsed straight out of an untrusted registry file,
    and the module's own example feeds `urls[0]` to `query`. A bootstrap naming
    `http://169.254.169.254/` sent every query there. The primary URL is now gated like any other.

  - **LOW, both fuzz harnesses held nothing.** 512 uniform random bytes never form JSON, so the
    tolerant mapper — the actual untrusted-input surface — was never reached, and `catch return`
    turned every outcome into a pass. Each harness now runs an aim canary that fails if the mapper
    stops being reached, switches on the declared error set instead of swallowing, and feeds the
    fuzzer's bytes *inside* a well-formed RDAP/bootstrap document.

  Doc corrections: SPEC claimed `goldens.zig` carries "the real IANA bootstrap file" (it holds
  exactly one constant, and its own comment says the bootstrap file was checked rather than
  captured), and "no test touches the network" while three tests bind a loopback socket.


- **2026-08-22** — Competitive-survey gaps (vs. `icann-rdap`/`openrdap`), **BREAKING**:
  `Entity` gained `entities: []const Entity` — its own nested `entities[]` (RFC 9083
  §5.1, e.g. registrar → abuse contact), previously silently dropped; recursion is
  bounded by the new `max_entity_depth` (8), past which deeper nesting is dropped
  rather than erroring (this module's tolerant-parsing policy). `Client.query` gained
  a trailing `status_out: ?*u16` parameter — every call site needs updating — filled
  with the real HTTP status when (and only when) `error.HttpStatus` is returned, so a
  caller can finally tell a 429 rate limit from a 500 server error (previously
  indistinguishable, and this module has no client-side rate limiting of its own to
  compensate). Sweep of the real captured golden (`goldens.zig`) against the model
  turned up four more silently-dropped or never-modeled fields, all fixed the same
  way: `Object`/`Entity.public_ids` (`publicIds[]`, RFC 9083 §4.8), `Object.redacted`
  (`redacted[]`, RFC 9537 GDPR disclosures), `Object.rdap_conformance`
  (`rdapConformance[]`, RFC 9083 §4.1), `Entity.links`, and `Nameserver.handle` +
  `.status` + `.ipv4_addresses`/`.ipv6_addresses` (a nameserver is itself an RDAP
  object with its own handle, RFC 9083 §5.2). `secureDNS`/`dsData` was found and
  dismissed — see SPEC.md's Backlog section for why. All additions proven against the
  real golden fixture where it exercises them; every new/changed behavior has a
  mutation proof (revert → red, restore → green). 29 tests before, 33 after.
- **2026-08-22** — `HttpFetcher.fetchFn` no longer folds a canceled body read into
  `error.FetchFailed`: `FetchError` gained a `Canceled` variant, and the request +
  both `readSliceShort` sites now consult `http.Client.Response.readFailure()`
  (added in `2c03d99` for exactly this) via a new `mapFetchError` widener. Public
  API addition — a caller matching exhaustively on `FetchError`, `QueryError`, or
  any error set built from them needs a new arm. Proven by mutation: reverting the
  widener to always return `FetchFailed` fails the new cancellation test.
- **2026-07-19** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on ICANN RDAP
  tooling, `python-whois`/`rdap` libs, ARIN/RIPE RDAP servers (design reference, not a
  test anchor).
- **2026-07-07** — New module: RDAP client (RFC 7480–7484) — JSON-over-HTTPS whois
  successor: query URLs, typed response model, IANA bootstrap, fetch seam.
