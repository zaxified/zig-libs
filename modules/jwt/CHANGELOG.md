# jwt — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-30** — **NO CONSUMER-VISIBLE CHANGE** (secrets): the EdDSA signer hands its nonce to `ct25519` by pointer (`mulBaseInto`), so the by-value argument, which a build for size kept as a copy of it in the signer's frame, is gone. Same signatures.
- **2026-12-29** — **Fix** (secrets, no API change): signing with ML-DSA-44 clears 176 KiB of stack instead of 112 KiB, and with ML-DSA-65 224 KiB instead of 192 KiB, in
  every build mode. How deep std's frames reach depends on the mode (x86_64, ML-DSA-44: 96,416 octets in ReleaseFast, 124,512 in ReleaseSmall, 132,256 in ReleaseSafe;
  ML-DSA-65: 165,920, 176,736 and 206,912), and its polynomials were left below the cleared part in ReleaseSmall and ReleaseSafe (ML-DSA-44) and in ReleaseSafe (ML-DSA-65);
  whether secret ones were among them was not shown, and only a reader of the process's memory could have seen them. The size is now one for every mode, the largest any of
  them needs. **A thread that signs needs that much stack:** about 183 KiB for ML-DSA-44 and 231 KiB for ML-DSA-65 below the call, where ReleaseFast used 120 and 199 KiB
  before. The clearing costs about 1.6 µs more per ML-DSA-44 signature and 0.8 µs per ML-DSA-65 one (25 ns per KiB, measured alone). ML-DSA-87 is unchanged (288 KiB holds
  in every mode). Tests: a stack probe judges the three ML-DSA clearings in ReleaseSafe too; one more `key_ops` test case (`verify` listed first).
- **2026-12-26** — **Fix** (secrets, no API change; since the change of 2026-12-25, in no release): in ReleaseFast for x86-64-v3 `parseJwks` left about
  100 bytes of its frames below the stack it overwrites, where an `oct` secret is decoded. RSA and EC keys are built in frames of their own now, so it stays well above.
- **2026-12-25** — **NEW (additive):** `jwt.dpop`, DPoP (RFC 9449). Client: `createProof`, `authorizationValue`, `responseNonce`, `challengeWantsNonce`, `oauthErrorWantsNonce`, `NonceJar`, `thumbprint` (RFC 7638), `generateEs256`, `generateEd25519`.
  Server: `Verifier` (every check of §4.3 and the replay check; `Options.replay` has no default), `ReplayStore` and the bounded `MemoryReplayStore` (full refuses), `StatelessNonces`, `oauthErrorCode`, `boundThumbprint`, `writeChallenge`, and `Guard` with a `router` middleware, whose `origin` the consumer states; it answers 400 to a request-target with a `#` or a dot segment, and a `Request.url` with a `#` matches no proof.
  In `jwt` itself: `Header.raw` and `Header.param`, `jwkFromValue` and `JwkError` public, `Guard.verifyToken`, `Protect.covers`, `AuthorizationRequest.dpop_jkt`. `Guard` and `ResourceServer` behave as before and do not look at `cnf`.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** follows `http.Method.query`: with only mutations protected a `QUERY` request (RFC 10008) still needs a credential, as when it was an extension method.
- **2026-12-25** — **BEHAVIOURAL:** a JWK whose `key_ops` (RFC 7517 §4.3) is present and does not list `verify` is no longer selected to verify a token;
  one whose `key_ops` is not an array of strings is skipped like any other unusable key. New field `Jwk.may_verify` (default true). As jwx 4.8.0.
- **2026-12-23** — **SECURITY, BEHAVIOURAL:** every JSON parse of outside text (token header and claims, JWKS, discovery document, token and error responses) refuses an object of more than 1000 members, or a sum of members² over `jsontext`'s budget, before parsing: `InvalidJson` (`DiscoveryFailed` for discovery). `std.json`'s maps have a fixed hash seed; `parseJwksSource` on a large text cost the square of the member count. New dependency `jsontext`.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** the token-request and authorization-URL builders percent-encode with `http.form.escapeComponent` instead of a private copy (duplicate-code pass); the output bytes are identical (unreserved-only, space `%20`, uppercase hex).
- **2026-11-28** — **BREAKING (source):** `Key`'s ML-DSA variants are borrowed pointers (`ml_dsa_44/65/87: *const MlDsa*.PublicKey`), like `.hmac`'s slice: std's expanded key is up to 67 KB, which by value made every `Key` (and `Jwk`) 68 KB and `parseJwks` take ~680 KiB of stack. `mlDsa44FromBytes`/`mlDsa65FromBytes`/`mlDsa87FromBytes` take the destination first (`(&out, bytes)`), and `Key.fromPem`/`Key.fromSpki` take a `*Key.Storage` (`(&storage, text)`), which an ML-DSA result borrows; a `JwkSet` keeps its AKP keys in its arena. Literal keys: `.{ .ml_dsa_65 = &kp.public_key }`. Expanding at verify time instead was measured at 1.4-2.1x a verification and refused. `parseJwks` now dirties 28.9 KiB of stack (`jwks_burn` 768 → 32 KiB). No module outside jwt uses these variants or constructors. Tests: `Key`/`Jwk` size bound, an AKP set verifying after the parse returns.
- **2026-11-27** — **HARDENING (secrets, no API change):** `parseJwks` (a local set, which may hold `kty:"oct"` HMAC secrets) runs its body one frame down under a dead-stack burn (`burn.jwks_burn`), and `JwkSet.deinit` wipes a parsed set's `oct` secrets before the arena frees them (a hand-built set, `id == 0`, is left to its builder: it may borrow read-only memory). The stack probe's residue rule now judges `parseJwks oct` (it was exempt as "no burn by design"); a 16 KiB burn left 547 B unburned ~680 KiB down, where `jwkFromValue`'s frame of 68 KB `Key` temporaries puts the `k` decoder, so the burn is 768 KiB — SPEC Backlog has the frame-size fix. Test: the wipe over a fixed-buffer heap (`audit_test.zig`). Owner's choice: the safer variant over the compared libraries, which keep the key until GC.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — Behaviour change: `identityOf` reads the middleware's own typed `router.Ctx` slot instead of casting `ctx.data`; stacked behind another identity-attaching middleware it is no longer overwritten or confused with it. The middleware still also sets `ctx.data` (restored afterwards), so code that read the raw slot keeps working. A request already carrying four other typed values fails with `error.TypedSlotsFull`.
- **2026-11-20** — **BREAKING (source):** `VerifiedCache` `Config.context`, `max_context_len` and `InitError.ContextTooLong` are removed. The field never had an effect (each instance has its own table and random MAC key, so a per-instance constant in the key separated nothing); callers whose derive steps differ keep using separate instances, as fast-jwt's per-verifier cache does. Drop `.context = …` from `init` calls; an exhaustive `switch` over `InitError` loses one arm. No hit/miss behaviour changes.
- **2026-11-12** — **Fix (OOM path):** `encodeJson` (and `encode`, which calls it) no longer returns a token shorter than its allocation when the final shrinking `realloc` fails — the documented `gpa.free(token)` then freed with the wrong length (a panic under std's safe allocators, UB elsewhere). The token is now shrunk in place or copied into an exact block; if that copy fails the call is `error.OutOfMemory`. Test: every allocation index failing once with every resize refused, each success freed (red before the fix).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** `Clock.system` (duplicate-code pass) now reads the wall clock through `clock.realtimeS()` (floored Unix seconds, same value as before); `Clock.boot` keeps its own BOOTTIME read (`clock` has no suspend-counting clock). New dependency: `clock`.
- **2026-11-07** — **API change:** no caller-contract panic left (owner rule 2026-10-28; from the whole-module mutation run): `Provider.init` returns `error{NoKeySource}!Provider` when neither `issuer` nor `jwks_uri` is set; `Provider.refresh` returns the new `RefreshError.NoKeySource` if the public `options` were changed to that state after `init`; a `VerifiedCache` used after `deinit` acts as no cache (lookup misses, insert does nothing) instead of panicking. No module outside jwt uses `Provider` or `RefreshError`.

- **2026-11-05** — **New:** keys from PEM over the new `keycodec` module (golang-jwt's `Parse*FromPEM`): `PrivateKey.fromPem` (PKCS#8, SEC1, PKCS#1; EC P-256/384/521, Ed25519, RSA ≥ 2048 bits, ML-DSA `both`/`seed` — the expanded-only form and a `both` key whose halves disagree are refused) with `signingKey`, `rsaSigningKey(alg, random)` for RS*/PS*, `verificationKey`, `deinit`; `Key.fromPem` (SPKI, PKCS#1 `RSA PUBLIC KEY`) and `Key.fromSpki`. Every refusal is `InvalidKey`. New dependency `keycodec`. Anchored on OpenSSL 3.5.5 keys: a token signed with the loaded key verifies under OpenSSL's public key.
- **2026-10-28** — **Fix (no-panic sweep):** no consumer-reachable panic or UB left (sweep of every pub entry point). Consumer-visible: `parse` (so every verify path) refuses a token longer than the new `max_token_len` (16 KiB) with `error.MalformedToken` before allocating; a `crit` list of more than 16 entries is `error.InvalidCrit` (bounds the quadratic duplicate scan); a FAILED `Provider` refresh is no longer retried by every `verify` -- within `min_refresh_interval_s` of the failed attempt `verify` returns the same error without a fetch -- still fail closed, no stale keys (new `Provider.last_refresh_err`). `Claims.claim*` and `scopeGranted` are total on a hand-built `Claims` whose `raw` is not an object. Caller-contract `std.debug.assert`/`.?` (UB in ReleaseFast) are checked panics with a message: `Provider.init` with neither `issuer` nor `jwks_uri`, `VerifiedCache` used after `deinit`. Docs: a refreshing `.provider` under a threaded server needs a real `lock`.

- **2026-10-26** — Delta audit of the HS* move to `sha2` and the verify-side key floor (A2 → A1, grade 1). 11 mutants, all killed (452/487, 35 eq overall). New test pins the floor at exactly the hash size for HS256/384/512 on both sides (a single 32-byte floor and an off-by-one survived before). The stack probe now also looks for the ipad/opad message schedule (`W`, `W + K`), which the CRYPTOGAMS assembly spills: it finds it when the burn is skipped or 512 B deep, and none with the shipped 4 KiB (2 KiB still passes). No API change.

- **2026-10-26** — HS256/HS384/HS512 compute std's `Hmac` over the `sha2` module (new dependency) instead of `std.crypto.hash.sha2`. The bytes are the same (RFC 7515/7520 vectors, 81-row golang-jwt oracle). On an x86-64 CPU without SHA-NI it is faster: hs256_sign 1.32× → 1.05× jsonwebtoken, hs256_verify 1.23× → 1.07×. Card: fastest 1.21× (P1). No API change.

- **2026-10-25** — **BREAKING (consumer-visible):** `verify` — so `parseAndVerify`, JWKS `oct` keys, `Provider`, `Guard`, `acceptIdToken*` — refuses an HMAC secret shorter than the hash output (32/48/64 bytes for HS256/384/512) with `InvalidKey`, as `encode` already did (RFC 7518 §3.2; owner decision on audit F3). Before, any non-empty secret verified. Test fixtures with short secrets were lengthened.

- **2026-10-25** — **Fix (consumer-visible, one second):** a token was accepted at exactly `exp + leeway`; RFC 7519 §4.1.4 requires the current time to be *before* `exp`, and golang-jwt refuses it there. `validateClaims`, `VerifiedCache` hits and every entry point built on them now return `Expired` at `now == exp + leeway` (found by the new `interop-jwt`, case exp-equals-now). Four tests moved one second. Also `encodeJson` reports an allocation failure inside its claims check as `OutOfMemory` (it said `InvalidClaims`; audit F6).

- **2026-10-25** — **Faster EdDSA verification, same verdicts:** `verify`'s EdDSA arm runs `ed25519.zig` — std's checks and cofactored equation, over a width-5/width-7 wNAF double-scalar multiplication on ref10's point representations — instead of `std.crypto.sign.Ed25519.Signature.verify` (bench-jwt: 79.7 → 67.1 µs per token, 1.44× → 1.21× jsonwebtoken/ring). Held to std on valid, corrupted, torsion-shifted and small-order inputs (tests in `ed25519.zig`). Also `encodeJson` builds the header on the stack and `parse` sizes its arena once (HS256 sign 2.69 → 2.35 µs).

- **2026-10-25** — **Added (tools):** `zig build interop-jwt` — golang-jwt v5.3.1 judges 81 tokens (every algorithm both ways, alg none/confusion, crit, exp/nbf edges, claim types, base64url padding and unused bits, ECDSA/EdDSA/RSA signature encodings) and each verdict is compared with `parseAndVerify`'s; `--write` freezes the table into `src/go_oracle_vectors.zig`, replayed by `test-jwt`. `bench-jwt` gains Keats/jsonwebtoken 9.3.1 as the fastest-in-the-field side (`tools/rust_fast_bench`, `BENCH_FAST=0` skips).


- **2026-10-20** — **Fix:** RS256/384/512 and PS256/384/512 verification read the RSA modulus through a dangling pointer (`rsaKey` took the `Key` by value and returned a pointer into that parameter), so optimized builds refused valid tokens — our own and golang-jwt's — depending on code layout (found by `bench-jwt`'s interop check on Zig 0.17, ReleaseFast and ReleaseSafe; Debug passed). `rsaKey` now takes `*const Key`. Since 2026-10-13 (`0517cb9b`).

- **2026-10-19** — **Fix:** `HttpFetcher` (discovery and JWKS fetches) refuses a redirect from an `https://` URL to `http://`; the https-only key-source check covered only the configured URL, a redirect bypassed it. Test: `refuseSchemeDowngrade` truth table.

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0. Non-mechanical: `cache.zig` reflection over `Options`/`Value` uses `field_names`/`field_types` (struct `.fields` is gone); the `ReadCueIo` test seam counts `Operation.net_read` through `vtable.operate` (`netRead` slot is gone).
- **2026-10-18** — **Constant time:** `parseJwks` key material (`oct` `k` and every other base64url member, RSA/EC private components included) decodes with `b64ct.url_safe_no_pad` instead of `std.base64` (new dep). Same acceptance and `InvalidBase64` errors.
- **2026-10-14** — follows rsa's 8192-bit cap: RS*/PS* keys up to 8192 bits are accepted (was 4096; golang-jwt has no upper bound below Go's). Test boundary moved to `rsa.max_modulus_len + 1`.
- **2026-10-13** — ES384 runs on the new `p384` module (new dep) instead of std's P-384: sign 4.21× → 0.52×, verify 2.80× → 0.59× golang-jwt. `EcdsaP384Sha384` is now `p384.EcdsaP384Sha384` (std's surface; `KeyPair` methods take `*const KeyPair`, `fromSecretKey` refuses d ≥ n). Verification accepts what std's did; ES384 signature BYTES change, because p384's nonces are RFC 6979 exactly — a test pins that std and jwt accept each other's ES384 tokens. Card Performance measured again (ref 0.20–0.99×, P2); ctgrind ec 18 → 10 (std's 8 ES384 contexts gone).
- **2026-10-13** — PS256/384/512 verification and RS256/384/512 + PS256/384/512 signing through the `rsa` module (new dep; `jwt.rsa` re-exported); `SigningKey.sign` for a raw signing input; RFC 7520 §4.1 (RS256, byte-exact signer) and §4.2 (PS384) vectors. BREAKING: `RsaPublicKey.inner` is now `rsa.VerifyKey` (was std's `Certificate.rsa.PublicKey`, whose PSS verify asserts on 8k+1-bit moduli) and RSA keys are accepted from 2048 to 4096 bits (were 256/384/512-byte moduli, i.e. 2041+). EdDSA signing takes `R = r·B` from the `ct25519` comb (new dep): byte-identical to std, ~1.6× faster. OAuth2 error responses: `parseOAuthError` (RFC 6749 §5.2), `parseAuthorizationError` (§4.1.2.1), `parseTokenEndpointResponse`. `bench-jwt` covers ES384/ES512/RS256/PS256 too. Card Scope core → parity.
- **2026-10-12** — `http.Method` grew `.connect`, `.trace`, `.other` (http R9): under
  `ResourceServer` `protect = .mutations` TRACE is a read (RFC 9110 §9.2.1), CONNECT and any
  extension method need a token (fail closed).

- **2026-10-10** — tools: comparative benchmark `tools/bench.zig` + `tools/go_bench/` (`zig build bench-jwt`) against golang-jwt v5.3.1 on Go 1.26.0 (HS256/ES256/EdDSA sign + verify, cross-verified tokens); card Performance filled (0.40–1.63×), SPEC "Performance — bench-jwt" section and the levers in Backlog.
- **2026-10-10** — ES512 (ECDSA P-521 + SHA-512): verify (`Key.ecdsa_p521`, `Key.ecdsaP521FromCoords`), sign (`SigningKey.es512`), and JWK `kty:"EC"`, `crv:"P-521"` with exact 66-byte coordinates, through the new `p521` module (new dep). `ES512` tokens no longer return `UnsupportedAlg`. Anchored to RFC 7515 A.4 (known-answer signature; the A.4 JWK through JWKS; `d` derives `x`/`y`).
- **2026-10-09** — tests: deterministic fuzz driver `JWT_FUZZ` over the existing harnesses (`parse`, `parseJwks`, `parseTokenResponse`, plus a new sign/verify oracle: a token this module issued is accepted, a flipped one, a truncation and a wrong key are refused).
- **2026-10-09** — dead-stack lint: `SigningKey.alg` / `verificationKey` / `encode` / `encodeJson` (the key is a union of borrowed slices and pointers) and `buildTokenRequest` (string assembly into a heap body) are marked as reviewed false positives. No code or signature change; no new probe needed (signing is probed in `stackprobe_test.zig`).
- **2026-10-09** — **BREAKING (HIGH, secret residue): token signing and HS\* verification left keys,
  nonces and keyed HMAC state on the dead stack; `SigningKey` now borrows its key pairs.**
  Found by a new stack probe (`src/stackprobe_test.zig`, ReleaseFast, 16-byte windows of every secret
  image, 2 keys × 5 `encodeJson` / `verify` calls each; BEFORE counts are over those 10 calls).
  Before: ES256 `d` 40 (by-value key copies; the nonce was already burned inside p256); **ES384** `d` 60 (std P-384, no burn);
  **Ed25519** seed 20; **ML-DSA**
  (44 / 65 / 87): `K` 20, the NTT-domain `s1`/`s2`/`t0` copies 2560 / 3200–3840 / 4480–5120
  windows each, `ρ'` 40 (ML-DSA-87 reached past the 256 KiB probe window; its `SigningKey` copy is
  ~100 KiB per pass, three passes deep); **HS256/384/512 verification**: the `key ⊕ opad` block 30 /
  55 / 60 and the inner hash state 10 / 40 / 40 on every verify (success or not); HS signing showed 0
  in this run (luck of what the base64 step overwrote afterwards, not a guarantee). After: 0 for every
  needle, NEG 0, POS ≥ 1, in all of them.
  - `SigningKey` key-pair variants are pointers: `es256`, `es384`, `ed25519`, `ml_dsa_44/65/87` are
    `*const …KeyPair` (borrowed for the call, never copied into a frame of ours). HMAC variants
    stay `[]const u8`. Migrate `.{ .es256 = kp }` to `.{ .es256 = &kp }` (the pair must outlive the
    call, so keep it in a `var`/`const` of its own, not a temporary).
  - Signing runs one frame down per algorithm family (`src/burn.zig`) and the stack that frame dirtied
    is zeroed afterwards: HMAC 4 KiB (body dirties 2.4 KiB), ES256/ES384/Ed25519 16 KiB (9.6 / 5.5 /
    4.2 KiB), ML-DSA 112 / 192 / 288 KiB for set 44 / 65 / 87 (96.6 / 166.2 / 262.9 KiB) — sized per
    set because a burn deeper than the body is stack the caller may not have. ML-DSA signs through
    the streaming `signer` on the borrowed pair (std's `KeyPair.sign` copies the ~100 KiB pair by
    value, twice). The HMAC compare of `verify` (HS256/384/512) runs the same way, 4 KiB.
  - ⚠ Out of reach here, in the caller: the caller's own key storage and anything it copies the pair
    into; std's `EcdsaP384Sha384` / `Ed25519` / `MlDsa*` key generation (not part of this module).

- **2026-10-04** — Tests: first dated mutation run (111 mutants, 105 killed, 6 equivalent;
  `SPEC.md` § "Mutation run 2026-10-04"). No defect; 12 new tests close the 29 test gaps it found
  — case-sensitive `alg`, inclusive `nbf`/`iat` edges, exact `iss`/`aud`/scope matching, exact
  signature lengths for every alg, exact JWK material lengths, the discovered-issuer spelling,
  DELETE under `protect = .mutations`, strict `Bearer SP` extraction, CR/LF in a realm, the
  one-element `aud` array, `acceptIdTokenProvider`'s audience, NumericDate at ±2^63. No source
  change.
- **2026-09-29** — **`Provider` can measure its refresh intervals on a clock that never steps.**
  `ProviderOptions.interval_clock` (default null: the intervals follow the caller's `now_s`, as
  before) and `Clock.boot` (seconds since boot counting suspend: CLOCK_BOOTTIME on Linux,
  CLOCK_MONOTONIC on other POSIX, QueryPerformanceCounter on Windows). With it a wall-clock step
  forward no longer expires the JWKS TTL early and a step back cannot touch the intervals at all;
  `ttl_s` and `min_refresh_interval_s` both run on it, the claims (`exp`/`nbf`/`iat`) stay on
  `now_s`. Additive, no behaviour change unless set.

- **2026-09-29** — Fixed: `Provider` froze both JWKS refreshes after a backward clock step.
  One wall-clock `now_s` drives the claims and the `ttl_s` / `min_refresh_interval_s`
  bookkeeping, so after a step back of Δ (NTP, a VM restored from a snapshot) `now_s -
  fetched_at_s` stayed negative for Δ: no TTL re-fetch, no unknown-`kid` refresh, and a key
  the issuer rotated inside that window was `NoMatchingKey` (a 401) for Δ. A `now_s` before a
  recorded mark now counts as the interval having passed; the refresh re-bases the mark.
  Found from the web-server consumer (research register H6), which had the same bug in its own refresher.

- **2026-09-28** — **Verified-token cache** (opt-in): `VerifiedCache(Value)` remembers a token
  that verified until its `exp`, keyed by a SipHash-2-4-128 MAC (random per-cache key from
  `io.randomSecure`, so `init` takes an `Io`) over the exact token bytes and the claim policy,
  bound to the key set it verified under, re-checking `exp`/`nbf`/`iat` on every hit and storing
  only successes; `verifyJwks` puts it in front of `parseVerifyJwks`, `lookup`/`insert` are the
  halves. New `JwkSet.id` (process-unique, stamped by `parseJwks`/`fetchJwks`; 0 on a hand-built
  set, which is never cached) is what invalidates entries when a set is replaced. Additive:
  `validateClaims` behaves as before (its time checks moved into a shared helper). Wanted by
  the web-server consumer, whose ES256/RS256 verification capped a JWT API at a few thousand requests/s per core.

- **2026-09-28** — ⚠ **Plain-HTTP key sources are refused**: `discover`, `fetchJwks` and
  `Provider.refresh` return `error.InsecureKeySource` for an `http://` (or scheme-less) issuer or
  `jwks_uri`, including a `jwks_uri` named by an https discovery document. Opt out with the new
  `discoverWith`/`fetchJwksWith` (`KeySourceOptions.allow_plain_http`) or
  `ProviderOptions.allow_plain_http`. Signatures unchanged; the error sets gain
  `InsecureKeySource`. Wanted by the web-server consumer M11.8, which checked the scheme itself.

- **2026-09-28** — `Guard` over a static `JwkSet`: `Guard.Options.jwks` as an alternative to
  `provider` (now optional; exactly one must be set, `error.InvalidKeySource` otherwise). The
  guard's `provider` field became `source: Guard.KeySource`. `Guard.InitError` gains
  `InvalidKeySource` and `IssuerNotConfigured` (static set + `issuer = .provider`). Existing
  `.provider = &p` callers compile unchanged. Wanted by the web-server consumer.

- **2026-09-28** — **Token issuance**: `encode` (claims serialized by `std.json`) and `encodeJson`
  (a JSON object verbatim) over a new `SigningKey` (HS256/384/512, ES256, ES384, EdDSA,
  ML-DSA-44/65/87) whose variant fixes `alg`; `EncodeOptions` sets `typ`/`kid`. Short HMAC
  secrets are refused (RFC 7518 §3.2). Additive. Wanted by the web-server consumer, whose tests hand-rolled tokens.


- **2026-09-09** — Licensing: added `NOTICE` (kind `third-party attribution`). No code
  changed. `src/rfc9964_vectors.zig` reproduces RFC 9964 Appendix A.1's JOSE examples
  verbatim, which the module's `Provenance:` statement never mentioned — it lists the
  eleven RFCs the code implements. The record rests on the IETF Trust's written grant,
  TLP 5.0 §4.c Revised BSD, reproduced in the new file.
- **2026-09-07** — **All three fuzz harnesses were replaying an EMPTY input; each now
  has a corpus and a measured reach guard.**

  `fuzzParse`, `fuzzParseJwks` and `fuzzParseTokenResponse` all opened with
  `smith.bytes(&buf)` followed by `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes`
  consumes `min(buf.len, in.len)` octets and a ranged draw then reads eight *more* as
  a little-endian u64, returning the range minimum when fewer remain — so the drawn
  length was 0 for every input a seed can carry, and `parse`, `parseJwksSource` and
  `parseTokenResponse` were each handed a zero-length slice while the token sat unread
  in `buf` (measured on `rfc7519_example_token`: `buf[0] == 'e'`, `len == 0`). All
  three now take the bytes in one `smith.slice(&buf)` draw, and all three have a
  corpus: 27 compact tokens, 28 JWK Sets, 13 token-endpoint bodies.

  Each corpus has a guard test that runs in the ordinary lane and pins numbers that
  were measured, not guessed: 27/28/13 seeds non-empty (0 before), 7 tokens accepted
  carrying 102 signature octets and 16 typed registered claims, 21 key-set documents
  accepted yielding 7 usable keys and 14 recorded skip reasons, 4 token responses
  accepted with 5 typed optional members. Acceptance alone would not have been reach —
  an unsecured JWT has a legitimately empty signature, `{"keys":[]}` is a legal key
  set, and a two-member token response parses — so each guard pins a second number the
  empty input cannot produce.

  ⭐ The `.network` column of the JWKS guard came out **1 against 7**: every symmetric
  seed the module's own value tests supply is refused as `oct_from_network`, so the
  second trust source — the reason `fuzzParseJwks` calls `parseJwksSource` twice —
  converted nothing until an EC key was added to the corpus.

- **2026-09-01** — **Security audit: the ML-DSA signature-length guard was blind, and
  a published private key was served happily.**

  `verifyMlDsa`'s length check sits in front of a slice-to-array coercion of
  2420/3309/4627 bytes. Deleting it left the whole suite green — ML-DSA was
  the only signature family without the wrong-length test its siblings have
  had all along. The guard was correct as shipped; nothing stopped a future
  edit from removing it. In Debug that regression is a remote panic; in
  ReleaseFast, which this suite also builds, there is no bounds check and it
  becomes a silent read of adjacent heap fed into `Signature.fromBytes`. Now
  pinned, including the two sizes a real mix-up produces — the other
  parameter sets'. The same blindness covered the AKP `pub`-length guards for
  ML-DSA-44 and -87 (only -65 was pinned); both now have tests.

  A JWKS fetched over the network whose key carries its PRIVATE component —
  `d` for RSA/EC/OKP, `priv` for AKP — is now skipped as `priv_from_network`,
  alongside the existing `oct_from_network`. RFC 7517 §4 and RFC 9964 §3 both
  say MUST NOT. The module never reads the private half, which is why this
  looked harmless; but a published one means the issuer's signing key is
  readable by anyone who can GET the document, so every token it "verifies"
  is forgeable and trusting it authenticates forgeries as genuine. A
  locally-configured set may still carry private material.

- **2026-09-01** — **Half of `fuzzParseJwks` never ran, and its comment claimed
  otherwise.** The harness opened with
  `parseJwksSource(…, .local) catch return`, and nearly every random byte
  string is a parse error — so the `.network` call after it was unreachable,
  and `std.testing.fuzz` without `--fuzz` runs the body once with an all-zero
  smith, which does not parse either. The comment above it claimed the
  harness proved the no-panic property "for both `.local` and `.network`
  trust sources (the latter has an extra oct-key rejection branch `.local`
  never takes)" — the branch it named was the one that never executed.

  This module already carries the lesson: `fuzzParseTokenResponse` has a
  comment warning that an early return is the skip-as-pass shape. The fix
  landed only where it had bitten. A probe placed after the `.network` call
  fires with the fix and never fires without it.

- **2026-09-01** — Docs and the outside caller caught up with RFC 9964:
  `SPEC.md` had no mention of ML-DSA, AKP or RFC 9964 anywhere, and its
  Anchoring inventory omitted the module's strongest external anchor (the
  three published Appendix A.1 vector pairs); README's API table listed
  neither the `.ml_dsa_*` `Key` variants nor their constructors; `meta.doc`,
  which is the source of truth for the generated catalog row, still described
  the module as "HS/ES/EdDSA/RSA". The example — the only thing that crosses
  the published-module boundary — was HS256-only, so the new family had zero
  outside-caller coverage; it now mints an ML-DSA-65 token, verifies it
  through a `kty:"AKP"` JWKS by `kid`, and demonstrates the published-private-key
  refusal.

  The audit verified the RFC 9964 vectors against the RFC itself
  (character-by-character, plus recomputing each `kid` as the RFC 7638
  thumbprint over `{alg, kty, pub}`) — **they are genuine**. That check
  mattered: the RFC's private seed is 32 zero bytes, so the module can
  regenerate all three public keys, and internal evidence alone could not
  have distinguished a real vector from a self-generated one.


- **2026-08-22** — `HttpFetcher.fetchFn` no longer folds a canceled body read into
  `error.FetchFailed`: `FetchError` gained a `Canceled` variant, and the request +
  both `readSliceShort` sites now consult `http.Client.Response.readFailure()`
  (added in `2c03d99` for exactly this) via a new `mapFetchError` widener. Public
  API addition — a caller matching exhaustively on `FetchError`, `DiscoverError`,
  `FetchJwksError`, or any error set built from them needs a new arm.
  `RefreshError`'s own `discover`/`fetchJwks` catches stay unaffected: they already
  widen with `else`, so a cancelation lands as `DiscoveryFailed`/`JwksFetchFailed`,
  consistent with `RefreshError`'s documented collapsing of the detailed sets.
  Proven by mutation: reverting the widener to always return `FetchFailed` fails
  the new cancellation test.
- **2026-08-22** — ML-DSA (FIPS 204) verification per RFC 9964: `alg` values
  `ML-DSA-44`/`-65`/`-87`, `kty:"AKP"` JWKs (`pub` + a REQUIRED `alg`), and the
  matching `Key` variants and constructors. Pure ML-DSA with an empty context
  string, which is what the RFC requires; HashML-DSA is not offered because the
  RFC does not specify it. The parameter set is read from `alg` and never
  inferred from the key length, even though the three lengths differ — the
  inference would accept a key whose `alg` and bytes disagree.

  Anchored on RFC 9964 Appendix A.1 rather than on a round trip: all three
  published (JWK, JWS) pairs verify, and because the RFC publishes the
  all-zero FIPS-204 seed, its public keys are also reproduced byte-exactly
  from `generateDeterministic` — so key generation is pinned by an outside
  authority too, not just verification. The vectors are JWS over plain text,
  so they cannot go through `parse` (a JWT payload must be JSON); that is
  asserted rather than glossed, and a JWT signed with the RFC's own key
  exercises the full `parse` -> `verifyWithJwks` path.

  Signature sizes are worth planning for: an ML-DSA-65 signature is 3309 bytes
  (~4.4 kB of base64url in the token) against Ed25519's 64.
- **2026-08-11** — Security audit: the `crit` header extension (RFC 7515 §4.1.11) was
  neither parsed nor rejected, so a token declaring a critical parameter this module
  does not understand was accepted anyway; fixed, along with an OIDC `azp` check that
  was only enforced for multi-audience tokens (RFC 8725 §4 requires it whenever `azp` is
  present at all), a CSRF/nonce generator whose own test asserted length and alphabet
  but not entropy, and 5 further findings.
- **2026-07-08** — New module: JWT/JWS + OIDC resource-server validator (RFC
  7515/7519/7517/8725).
