# ocsp — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BEHAVIOURAL:** `parseResponse` / `parseRequest` refuse an input of 4 GiB or more with `error.Malformed` (a panic, or undefined behaviour in ReleaseFast, before).

- **2026-12-22** — **BEHAVIOURAL (no-panic sweep):** `verify` / `verifyMany` add `VerifyOptions.max_age_seconds` to a response's `thisUpdate` with a saturating `+|` instead of `+`. Before, `max_age_seconds = maxInt(i64)` ("never stale") panicked on integer overflow in Debug / ReleaseSafe and wrapped to a negative horizon in ReleaseFast, which refused a fresh response that carried no `nextUpdate` as `ResponseStale`. Now the bound stops at `maxInt(i64)`. Test: `goldens.test.sweep: a max_age_seconds near maxInt(i64) is never-stale, not an overflow`. Delta mutation: see SPEC.
- **2026-12-14** — ADDED (additive): signed requests, RFC 6960 §4.1.2. `RequestOptions.signer: ?RequestSigner = null` (`RequestSigner` = { `key: SigningKey`, `cert_der`, `embed_signer = true`, `extra_certs` }) makes `buildRequest` / `buildRequests` write `requestorName` (the signer certificate's subject as a `directoryName`, as OpenSSL) and an `optionalSignature`; without a signer the bytes are unchanged. `parseRequest` now decodes both instead of skipping them: new `Request.requestor_name` (`RequestorName`), `Request.signature` (`RequestSignature`, `CertIterator`), and the `Signature` is held to the strict DER of a response's (a request that used to parse with a malformed signature body now is `Malformed`). New `verifyRequestSignature(request, signer_cert_der)` with `RequestVerifyError`; chain validation of the requestor certificate stays with the caller. Response signing and request signing share one private `signMessage` (same burn / wipe). RSA output is byte-identical to `openssl ocsp -signer`; goldens for RSA, P-256, P-384 and recipe in `tools/`. ECDSA P-521 (OpenSSL has it, we refused it): responses and requests signed with a P-521 key verify with SHA-256/384/512, and `SigningKey.ecdsa_p521` signs with SHA-512 (new dependency `p521`; a consumer's `switch` over `SigningKey` needs the new case).
- **2026-12-14** — **SECURITY (dead stack): `createResponse` with an Ed25519 key left the expanded private key and the signature's nonce on the dead stack** (std's signer wipes nothing); either one gives the key to whoever reads that memory later. The signature now runs under a burn, held by a stack probe. Same bytes. RSA and ECDSA keys were not affected.
  Affected: tags 2026-10-07 to 2026-12-11.
- **2026-12-13** — **SECURITY (timing): `createResponse` signs ECDSA P-384 through the `p384` module, not std** (P-256 already used `p256`). In a program whose only point multiplications are base-point ones, LLVM compiles std's (Zig 0.17.1) field addition to a branch on one borrow bit, in every addition of the still unblinded intermediate point; seen in ReleaseFast and ReleaseSafe, on skylake and baseline x86_64, 18 to 20 such jumps per module and curve. It matters to whoever lets an attacker time many responses closely (the same host, or a shared CPU). Affected: the tag 2026-12-11 and earlier. No key recovery was attempted. **The bytes of a P-384 response signature change** (RFC 6979's nonce; std's was a variant); OpenSSL 3.5.5 verifies the new golden. **Added:** `p384PairFromScalar(&pair, &scalar)` builds the std key pair `SigningKey.ecdsa_p384` takes; a caller that uses std's `KeyPair.fromSecretKey` / `generate` keeps the branch in its own program. New dependency `p384`.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** killing tests for the responder side (delta mutation run 2026-11-25).
- **2026-11-21** — ADDED (additive): the responder side. `parseRequest` (an `OCSPRequest` into views: `Request`, `CertId`, `CertIdIterator`, `CertId.namesIssuer`), `createResponse` (a signed successful `OCSPResponse`: `ResponseEntry`, `SigningKey` = RSA PKCS#1 v1.5 SHA-256/384/512, ECDSA P-256 SHA-256, ECDSA P-384 SHA-384, Ed25519; `ResponseOptions` for the responder id by name or key hash, the echoed nonce and embedded certificates; `CreateResponseError`, `ResponderIdKind`) and `errorResponse` (the five-byte error `OCSPResponse`). `verify` accepts the result; two responses are byte-anchored by OpenSSL 3.5.5.
- **2026-11-17** — Whole-module mutation of `src/root.zig` (368 mutants, 343 killed, 25 EQUIVALENT / UNOBSERVABLE, each argued in SPEC.md; card now carries whole-module counts). Tests only: the test response builder gained knobs (CertID hash, decoy entries, pluggable signer, raw single / status / responses, version / trailer / critical extension, signed identifier flips) and about 20 tests were added to `ocsp_test.zig` plus 2 private-function tests to `root.zig`. No behaviour change, no source change outside tests.

- **2026-11-16** — ADDED (additive): `buildRequests` (one `OCSPRequest` with several `Request`s), `verifyMany` (several `CertPair`s looked up in one response; per pair a `CertOutcome`: `.verdict`, `.absent` or `.failed: VerifyError`; new `CertPair`, `CertOutcome`, `VerifyManyError`). `verify` / `buildRequest` behave and encode as before (`verify`'s steps are now shared private helpers).
- **2026-11-16** — Ed25519 responder signatures (id-Ed25519, OID 1.3.101.112) for both the response signature and a delegated responder certificate's issuer signature; the responder key must be Ed25519 and the signature algorithm must agree, otherwise `UnsupportedSignatureAlgorithm`. Previously every Ed25519 response was `UnsupportedSignatureAlgorithm`. No external vector (round trips with in-test keys).

- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the prime256v1 / secp384r1 / rsaEncryption OID byte constants are `x509.safe`'s instead of private copies.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private strict DER signature decoder (`derToRawStrict`, `derLen`) is gone; ECDSA verification calls `p256.sign.derToRawN`.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private `daysFromCivil` is a thin wrapper over `datefmt.ymdToEpochDay` (new dependency `datefmt`; the digit fields are still not validated, months past 14 still wrap as before).

- **2026-10-18** — Ported to Zig 0.17.0 (no source change needed).
- **2026-10-17** — **BREAKING (test-fixture API):** `der_writer` is now `rsa.der_writer` (the shared encoder; `src/der_writer.zig` removed). Renamed: `octet` → `octetString`, `seqOf` → `seq`, `setOf` → `set`, `integerU8` → `integerU64` (now adds the sign octet at ≥ 0x80), `enumerated` takes a `u64`; `implicitConstructed` removed (same octet as `explicit`). `buildRequest` output byte-identical.
- **2026-10-09** — tests: deterministic fuzz driver `OCSP_FUZZ` over the existing harnesses (`parse`, `verify`); `verify` checks the genuine delegated response is accepted and a flipped one refused.
- **2026-09-30** — **ECDSA P-384 responders, and SHA-384/512 with either curve.** The responder's
  curve is read from its SPKI `namedCurve` (RFC 5480); P-256/SHA-256 keeps the `p256` verifier, every
  other pair (P-384 with SHA-256/384/512, P-256 with SHA-384/512) goes to `std.crypto.sign.ecdsa`
  after a strict DER decode (`derToRawStrict` — std's `Signature.fromDer` accepts short negative and
  non-minimal INTEGERs). ECC-issued certificates whose responder signs with P-384 used to fail with
  `UnsupportedSignatureAlgorithm`. Anchored on three OpenSSL-made and -verified responses (direct
  SHA-384, direct SHA-256 on P-384, delegated P-384 `revoked`).

- **2026-09-14** — **BEHAVIOURAL (refuses more):** audit `x509` X5, handed over from this module's
  F1 and handed back: the certificate is parsed here, not in `x509`. A delegated response whose
  embedded responder certificate had its outer `signatureAlgorithm` NULL parameters (`05 00`)
  rewritten still verified `good` — all 16 single-bit flips of the two octets. Those octets sit
  outside the issuer's signature. `parseCert` now requires the outer `AlgorithmIdentifier` to be
  byte-identical to `tbsCertificate.signature` (RFC 5280 §4.1.1.2), refusing with
  `error.Malformed`. The single-bit sweep test and the `verify` fuzz harness both dropped their
  exemption for the embedded certificates, which had blamed `x509`; the sweep measured 16
  survivors before the fix.

- **2026-09-07** — **Test-only, two harnesses.** (a) `fuzzParseResponse` drew
  `smith.bytes(&buf)` and then `smith.valueRangeAtMost(u16, 0, buf.len)`;
  `bytes` consumes `@min(buf.len, in.len)` octets, so the ranged draw found
  fewer than the eight it reads as a little-endian `u64` and returned the
  range MINIMUM — `len` was 0 and `parseResponse` was handed the empty slice
  for every input the ordinary test lane can carry. ⭐ Its buffer was also
  **512 octets against a delegated response of over 800**, so even with the
  draw fixed no response carrying its own responder certificate — the shape a
  real responder returns — could have passed through, since a seed longer than
  the buffer reads back EMPTY rather than truncated. One `smith.slice` now,
  buffer 512 → 4096, and a 13-seed corpus whose accepting entries are built at
  run time from this module's own DER writer. Measured 2026-09-07: **0 of 13
  seeds non-empty, 0 octets and 0 responses parsed before; 12, 2172 octets, 4
  parsed and 3 carrying a decoded BasicOCSPResponse after.**
  (b) `fuzzVerify` was a structured harness whose choices came from a chain of
  ranged `Smith` draws with a `verifySeed(mode, bits, n)` helper writing each
  as its own little-endian `u64` word. That worked, but every seed was an
  opaque word list, and widening any range past a word hand-chosen for the old
  one would silently collapse that draw with the suite still green. The
  choices now come out of one `smith.slice` read through
  `testkit.fuzz.Cursor`, so a seed is a reviewable octet script.
  ⭐⭐ Fixing the draw exposed a second dead knob of the same family as the
  `now_unix` one this harness already carries a warning about: `damage` drew
  its offset with `smith.index(buf.len)`, **one octet**, so it could only ever
  damage the first 256 octets of a response over 800 — the whole
  `tbsResponseData` past that, and the signature over it, were out of reach of
  the `DamagedResponseAccepted` assertion. Offsets are 16-bit now, and one
  corpus seed damages at offset 320 deliberately. A new deterministic guard
  pins the number of rounds on which that assertion is ARMED (mode 1 **and**
  `damage` actually changed an octet): **5 of 12 seeds**, with one seed
  flipping the same octet twice on purpose so the guard measures `damage`'s
  return value and not the seed count.

- **2026-09-03** — Drift re-audit (695 lines since the last one). The drift's own
  security work holds: five one-line mutants against the `IssuerMismatch` check,
  the anyEKU strictness, `DigestCache` algorithm keying, `unknown` vs `good` and
  the `issuerNameHash` conjunct all die. What follows is what it did not cover.
  - **A verified response was not byte-unique.** A single bit flipped at each
    offset in turn over an 848-byte response: **14 offsets still verified
    `good`**. All of them lie outside `tbsResponseData`, so the signature cannot
    object — only the parser can, and it did not. Ten were this module's:
    container LENGTH octets never checked for exact closure (the `[0] EXPLICIT`,
    `ResponseBytes`, the response OCTET STRING, `BasicOCSPResponse`, the `certs`
    wrapper), the `05 00` NULL parameters of the response's own
    `signatureAlgorithm`, and the signature BIT STRING's unused-bits octet, which
    DER requires to be zero and which was never read. All fixed, with a test that
    re-runs the whole sweep and pins the boundary.
  - **The fuzz harness asserted exactly this and the assertion was DEAD.** Its
    comment reads "a response altered anywhere must not verify", but the damage
    mode also randomized `now_unix`, so the freshness check rejected nearly every
    damaged input before the assertion could be reached. Pinning the clock — one
    change — made it fire in 287 coverage-guided runs, on the real defect above.
    The clock is pinned for that mode now, and the assertion is scoped to what
    this module is answerable for.
  - ⛔ **Recorded, not fixed:** the remaining malleable octets are the `05 00`
    NULL parameters inside the embedded delegate CERTIFICATE, parsed by
    `x509`/`std.crypto.Certificate`. The fix belongs there. The new test excludes
    exactly that range and says so, so closing it will make the test red and it
    can then be tightened to zero.
  - Docs: SPEC.md's generated Anchoring line said "responses self-signed
    fixtures" two lines above the record that real DigiCert and GoDaddy captures
    had landed; its mutation-teeth paragraph carried stale counts ("exactly the
    three … all nineteen"; measured: 5 and 25 — the claim survives, the numbers
    did not); and this changelog credited "a live capture from OpenSSL
    `OCSP_basic_verify` / `OCSP_check_validity`", which are functions, not a
    capture.

- **2026-08-06** — Security audit: seven findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). ⚠ This entry used to
  end "Verified against a live capture from OpenSSL `OCSP_basic_verify` /
  `OCSP_check_validity` (`crypto/ocsp/`)" — those are OpenSSL *functions*, and nothing
  was captured from them; the audit ledger names them as the C-reference **competitor**
  for the algorithm-parity comparison. The real anchors are live DigiCert and GoDaddy
  responses plus OpenSSL-signed fixtures. The same template sentence appears in at least
  three other module changelogs, so the generator is what needs fixing, not just this line.
- **2026-07-22** — New module: RFC 6960 OCSP — build an OCSPRequest and parse +
  cryptographically verify an OCSPResponse.
