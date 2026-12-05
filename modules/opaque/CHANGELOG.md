# opaque — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-05** — **PERFORMANCE (no API change):** register / login / login_server go from 1.29-1.35× to 0.92-1.04× opaque-ke 4.0.1, because `ct25519.mulRistretto` of a runtime point now runs on its 4×64 ADX/MULX field (ct25519 SPEC § P13; one variable-base multiplication 60 → 38 µs, equal operation counts on both sides). `tools/rust_bench` gains `mul`/`h2g`/`codec` per-operation workloads (direct `curve25519-dalek =4.1.3` dependency, same crate and features opaque-ke already builds; the Cargo.lock edit adds only that edge). Outputs unchanged (RFC 9807 KATs).
- **2026-12-05** — **NO CONSUMER-VISIBLE CHANGE:** `tools/bench.zig` against `tools/rust_bench` (opaque-ke 4.0.1) ran for the first time, `Cargo.lock` committed: ours is 1.29-1.35x opaque-ke on register / login / login_server (ristretto255-SHA512 / 3DH, Identity KSF), about 77% of it in std's Edwards25519 point arithmetic. The card gets its `**Performance:**` line.
- **2026-12-04** — **New:** `ScryptKsf` — opt-in RFC 9807 §7 scrypt `Ksf` (`S = zeroes(16)`, `N = 2^15`, `r = 8`, `p = 1`, `len = Nh`; `rfc9807_params`), the third §7 row, through the caller's allocator; any failure is `KsfFailed`. **Behaviour (panics):** `expandMulti`, `i2osp2` and `deriveSecret` check their caller-contract bounds with a message-carrying `@panic` instead of `std.debug.assert` (which was undefined behaviour in ReleaseFast); no entry point reaches them. **Fix:** `expandMulti` at exactly 255 hash blocks overflowed its `u8` block counter after the last block (a panic in safe builds; unreachable from an entry point, whose longest request is `masked_response_length`); found by the new boundary test. Tests: `src/config_test.zig` (every configuration's wire sizes, fake record end to end, HKDF-Expand agreement, scrypt, invalid KSF parameters, a 70,000-byte `credential_identifier`). Tools: `tools/bench.zig` + `tools/rust_bench` (opaque-ke draft, not yet run). No P-384/P-521 configuration: see SPEC *What is deliberately not done*.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep, wave 3: a `testkit.stackprobe` probe of the public secret entry points no probe called — `randomizedPassword` and `fakeRecord` (in `src/stackprobe2_test.zig`'s registration run). Clean. Test only.
- **2026-11-23** — **Added:** `wide_length` on every configuration (`scalarFromWideBytes`'s input length: 64 for ristretto255, 48 for P-256; the doc said 64 for all). The P256-SHA256 and curve25519-3DH configurations get ctgrind rows (`register_p256`/`login_p256`/`serverke2_p256` 17/31/15 in-file, `_x25519` 3/5/1; outputs are RFC 9807 C.1.5 / C.1.3 byte for byte) and fuzz harnesses (`opaque-login-p256`, `opaque-hostile-p256`, `opaque-login-x25519`, `opaque-hostile-x25519`; 10,000 / 40,000 runs each clean, ReleaseSafe). The hostile harness now also drives KE2 with a valid client key half the time. Test-only `test_shim.ShimFor(O)`.
- **2026-11-23** — **BREAKING (internal steps only):** the unburned bodies of every entry point (`generateKE1Body`, `generateKE2Body`, `generateKE3Body`, `serverFinishBody`, `createRegistrationRequestBody`, `createRegistrationResponseBody`, `finalizeRegistrationRequestBody`, `deriveAkeKeyPairBody`) and the protocol-internal steps `akeKeyPair`, `deriveOprfKey`, `envelopeAuthTag`, `runKeySchedule` are no longer `pub`: a caller reached the secret paths without their dead-stack burn through them. Use the entry points. The RFC steps the module's own KATs call (`expandMulti`, `deriveSecret`, `diffieHellman`, `recover`, `credentialResponsePad`, the AKE groups' `dh`) stay public with a `secret-api-ok` reason.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack probe `src/stackprobe2_test.zig` for the `P256Sha256` and `Ristretto255Sha512X25519` configurations (registration pair, `generateKE1/2/3`, `serverFinish` on RFC 9807 C.1.5 / C.1.3); clean, and red with `generateKE2`'s burn removed. Test only.
- **2026-11-21** — New configuration `Ristretto255Sha512X25519`: ristretto255-SHA512 OPRF with the curve25519 3DH group (RFC 9807 §6.4.1.3; private key = seed, public key `X25519(sk, 9)`, raw X25519 DH on `ct25519`; an all-zero shared secret is `InvalidPublicKey`). `Opaque(C)` takes an optional `C.Ake` (`X25519Ake`, or `OprfAke(C.Oprf)` when absent, which keeps the two existing configurations byte-identical). Byte-exact against RFC 9807 C.1.3, C.1.4 and C.2.2. Additive.
- **2026-11-20** — **New:** `fakeRecord(key_seed, masking_key, &out)` — the §6.3.2.2 fake `RegistrationRecord` (public key from `DeriveDiffieHellmanKeyPair(key_seed)`, zero envelope), like bytemare/opaque's `GetFakeRecord`; and `Argon2idKsf` — opt-in RFC 9807 §7 Argon2id `Ksf` over a zero 16-byte salt with `rfc9807_params` / `rfc9807_low_memory_params`, like opaque-ke's `argon2` feature (the caller's allocator and `Io`). Both on every `Opaque(C)` configuration. No existing behaviour changes.
- **2026-11-17** — Whole-module mutation of `src/protocol.zig` and `src/burn.zig` (271 mutants, 247 killed, 24 EQUIVALENT wipes measured by the ReleaseFast stack probe; card now carries whole-module counts). 5 tests added (`src/mutation_test.zig`: wire regions with non-repeating bytes, `I2OSP`, identity/context bound at its edge, KE3 identity check, malformed evaluated element is `InvalidMessage`); no behaviour change. ctgrind source digests re-pinned (counts 4/11/2 and output digests unchanged).

- **2026-11-13** — **P256-SHA256 configuration** (`opaque.P256Sha256`): RFC 9807 §7's NIST configuration — OPRF P256-SHA256 (`voprf.P256Sha256`), HKDF/HMAC/SHA-256, 3DH over P-256 (§6.4.1.2), `Npk = 33`, `Nh = Nm = Nx = 32`. The protocol is now one generic `Opaque(C)` in `src/protocol.zig`; the top level of `root.zig` is the ristretto255 instance re-exported (source-compatible). `expandMulti` handles any output length (the P-256 `masked_response` needs four HMAC-SHA-256 blocks). Tests: RFC 9807 C.1.5, C.1.6 (registration + login, both sides) and C.2.3 (fake KE2) byte-exact (`src/kat_p256_test.zig`, vectors generated from the RFC text by `tools/gen_p256_vectors.py`).

- **2026-11-13** — **Error-set change:** `FinalizeRegistrationError`, `GenerateKE1Error` and `GenerateKE3Error` gain `InputTooLong`, and `createRegistrationRequest` (through `voprf.BlindError`) can return it: a password longer than RFC 9497's `2^16 - 1`-byte OPRF input bound. Before, such a password hit an assert in `voprf` (a panic in safe builds, UB in ReleaseFast). The internal `deriveKeyPair` calls (constant info strings) map voprf's new `InputTooLong` to `DeriveKeyPairFailed`; it cannot occur there.

- **2026-10-18** — Ported to Zig 0.17.0. Test: `@typeInfo(error set)` is `.error_set.error_names.?` (plain names).
- **2026-10-10** — tests: deterministic fuzz driver `OPAQUE_FUZZ` (`src/fuzz_test.zig`): `opaque-login` (registration + login with knob-chosen keys: the genuine KE3 is accepted and both session and export keys agree; a wrong password or context, one flipped bit in KE1, KE2, KE3 or the stored record, and a damaged KE2 are refused) and `opaque-hostile` (random fixed-width wire messages into `createRegistrationResponse` / `generateKE2` / `generateKE3`: never a panic, a KE2 nobody made never opens). ReleaseSafe, clean.
- **2026-10-09** — **Breaking:** dead-stack burn for every secret-handling entry
  point (`stackprobe_test.zig`: 7 of 8 probed calls left key / password / blind /
  DH / session-key residue before; 0 after). Follows `voprf`'s breaking change
  (same commit): secrets in by `*const`, secret results through `out`:
  `deriveAkeKeyPair(&seed, &out)`, `createRegistrationRequest(pw, &blind)`,
  `createRegistrationResponse(.., &oprf_seed)`,
  `finalizeRegistrationRequest(.., ksf, &out)`,
  `generateKE1(pw, &blind, nonce, &seed, &out)`,
  `generateKE2(&server_sk, .., &oprf_seed, .., &keyshare_seed, &out)`,
  `generateKE3(&state, .., ksf, &out)`, `serverFinish(&state, ke3, &out)`;
  `scalarFromWideBytes(&wide, &out)`. Migrated: tests (via `src/test_shim.zig`),
  the ctgrind harness, example, README. No other consumer in the tree.

- **2026-09-15** — First ctgrind harness, `src/ctgrind_harness.zig` (A1 M5); no library code
  changed. Targets `register` (client: password, blind), `login` (client: password, blind,
  keyshare seed) and `serverke2` (server: private key, `oprf_seed`, keyshare seed,
  `masking_key`), one party's secrets each, over the RFC 9807 C.1.1 vector. In-file 4 / 11 / 2;
  every context itemised in `SPEC.md` § Constant time. Two of them are one real branch on derived
  secret-key bytes inside `voprf.deriveKeyPair` (`std.mem.allEqual` compiled to a per-byte
  early exit), recorded as a finding, not fixed here.

- **2026-09-15** — **BREAKING (API):** M6 follow-up, same day. The `KsfOptions{ ksf: Ksf =
  .identity }` wrapper below shipped with a default, which is exactly the weakness M6 is about:
  a caller passing `.{}` gets Identity silently. Q8's "safe default" rule applies here too —
  there is no safe *value* default (a real KSF needs an `Allocator`/`Io` this module refuses to
  acquire, so the only concrete default this module could pick is the insecure one), so the fix
  is no default at all. `finalizeRegistrationRequest`/`generateKE3` now take a plain **required**
  `ksf: Ksf` (the one-field `KsfOptions` wrapper added nothing once there's no default — removed
  rather than kept as pointless indirection). `.{}` at a call site is now a **compile error**
  ("missing struct field: stretchFn" at the call site, not inside `Ksf`) — verified with a probe
  (`.zig-cache/probe/`, `scripts/modtest --file`) run against both the previous commit (compiles,
  1/1) and this one (fails to compile, same needle both times: `\.zig:\d+:\d+: error:`). Every
  call site now passes `.identity` explicitly (`kat_test.zig`, `example/main.zig`, two internal
  `root.zig` test helpers) — `Ksf.identity`'s doc comment is now explicit that it exists for RFC
  9807 Appendix C reproduction only, never for a real registration.

- **2026-09-15** — **NEW, additive (trailing options parameter):** audit M6, round-2 Q5 framing
  (norm wins: RFC 9807 §7 leaves the KSF to "the application" and only recommends Identity for
  Appendix C reproducibility, not production — see `SPEC.md`). Added `Ksf` (a context-pointer
  callback, `stretchFn(ctx, in, out) error{KsfFailed}!void`) and `KsfOptions{ ksf: Ksf = .identity
  }`, a new trailing parameter on `finalizeRegistrationRequest` and `generateKE3` (0 consumers,
  P1/P3 apply — this **is** a signature change, `.{}` at every call site reproduces prior
  behavior exactly). `FinalizeRegistrationError`/`GenerateKE3Error` gain `KsfFailed`, additive.
  This module still has no `Allocator`/`Io` dependency anywhere — a real KSF like Argon2id needs
  both (`std.crypto.pwhash.argon2.kdf`'s own signature), so it lives on the caller's side of
  `Ksf.ctx`, never inside this module. Two new tests (`kat_test.zig`, `Argon2Ksf`) plug in a real
  `std.crypto.pwhash.argon2` KSF: one shows matching Argon2id on both sides still logs in and
  agrees, and that the derived `session_key`/`export_key` differ from the Identity-KSF baseline
  with everything else held fixed (the seam is live, not dead code) — and that a MISMATCHED KSF
  between registration and login fails exactly like a wrong password (`EnvelopeRecovery`, not a
  new failure mode); the other proves a failing KSF surfaces as `error.KsfFailed`, not swallowed.

- **2026-09-14** — **BREAKING (error sets narrowed):** audit L2, round-2 decision Q3 (signature
  change allowed, no consumers). Three public error sets named variants their functions can never
  return, so a caller's exhaustive `switch` had to handle them: `InvalidSecretKey` in
  `CreateRegistrationResponseError` and `GenerateKE2Error` (`voprf.blindEvaluate` returns no
  error) and `InvalidBlind` in `GenerateKE1Error` (`voprf.blind` returns only `InvalidInput`).
  All three are removed. `InvalidBlind` stays in `FinalizeRegistrationError` and
  `GenerateKE3Error`, where `voprf.finalize` can return it. A test pins the narrowed sets; the
  compiler now refuses any future path that would return a removed variant.

- **2026-09-11** — A1 fix campaign: `A1/opaque.md` L4 (0 consumers, P1
  applies; test-only, no production code, wire format or API change).
  - **L4**: the AKE transcript's seven-piece preamble (context,
    client_identity, KE1, server_identity, credential_response,
    server_nonce, server_public_keyshare) was checked ONLY by the RFC
    KATs — the live end-to-end tests could not see a dropped or
    reordered piece, because both sides call the same `runKeySchedule`.
    Added a SECOND, independently-written implementation of RFC 9807
    §6.3.3's `Preamble` and the `Derive-Secret`/`HandshakeSecret` half of
    §6.4.2.2 (`independentHandshakeSecret`, sharing no code with
    `runKeySchedule`/`deriveSecret`/`expandMulti`/`i2osp2` — built
    directly from `std.crypto.hash.sha2.Sha512` and
    `std.crypto.kdf.hkdf.HkdfSha512`, with its own I2OSP-2 and
    CustomLabel encoding copied from the RFC text). Fed with `ikm`
    obtained by reusing the module's own (not-in-dispute) DH/envelope-
    recovery code — reimplementing ristretto255 DH independently was
    judged out of scope and unnecessary risk for what L4 actually
    disputes — it reproduces RFC 9807 Appendix C.1.1's AND C.1.2's
    published `handshake_secret` exactly. A companion test proves the
    independent construction has teeth: dropping any one of the seven
    pieces to empty changes the result (all seven, not assumed).
    `scripts/modtest opaque`: **29/29 → 31/31** (Debug and ReleaseFast).

- **2026-09-10** — A1 fix campaign, dojezd wave: `A1/opaque.md` M4 (0 consumers, P1
  applies; no wire/API change).
  - **M4**: the module's three fuzz harnesses only ever exercised `fromBytes` (plain
    field slicing, nothing to reject); `generateKE2`, `generateKE3`, and
    `createRegistrationResponse` — the functions that actually validate a peer's wire
    bytes — had no fuzz target at all. Added three permanent fuzz harnesses for them
    (configuration pinned to a real KAT vector, only the wire message itself is
    fuzzed), plus three deterministic tests (each hands the validating function one
    concrete non-canonical 32-byte string inside an otherwise-real KAT flow and
    requires the function's own typed error, not a panic or a silent accept). The
    deterministic tests exist because a single default fuzz invocation without
    `--fuzz` fills its buffer with zero bytes, which decode as ristretto255's
    identity element — a *valid* canonical encoding — so it alone would never reach
    the rejection branch. Measured: mutating `createRegistrationResponse`'s
    `catch return error.InvalidMessage` to `catch unreachable` crashes 2 of the 6 new
    tests (27 pass, 2 crash out of 29); reverted after measurement, 29/29 (Debug and
    ReleaseFast).
  - Still open: M5 (needs the shared ctgrind/valgrind lane), M6 (KSF pluggability —
    named question to the user), L2 (removing two unreachable error-set members —
    P3, needs asking), L4 (preamble coverage rests entirely on the two RFC vectors —
    closing it needs a hand-built independent construction of the preamble from
    RFC §6.3.3, not attempted this wave).
- **2026-09-10** — A1 audit fix campaign, `A1/opaque.md` H1/H2/M1/M2/L1/L3/L5 (0 consumers
  in this repo, P1 applies). None of these change the wire protocol or existing test
  vectors.
  - **H1**: the MAC/tag comparison tests (`kat_test.zig`) only ever tampered byte 0 or
    the last byte of `server_mac`/`client_mac` — a comparison narrowed to a range that
    happened to include those positions would still pass 17/17 green (measured in the
    audit: a `server_mac[0..1]`-only comparison accepted 25 of 4096 fully forged MACs).
    Added three full-width tests that flip every one of the 64 bytes of the envelope
    `auth_tag`, `server_mac`, and `client_mac` individually and require every position
    to be caught. Confirmed the tests have teeth: a scratch mutant weakening `server_mac`
    to `[1]u8` still passes the *old* byte-0 tamper test but fails the new full-width one
    at the first byte beyond 0.
  - **H2**: added `defer std.crypto.secureZero` on secrets that never leave their
    function (`store`'s AKE private key, `createRegistrationResponse`/`generateKE2`'s
    per-client OPRF key, `generateKE2`'s ephemeral server keyshare private key,
    `generateKE3`'s recovered client private key and local copy of the ephemeral client
    secret). Measured with a stack-scan probe (paint + victim call + dead-stack search,
    same method as the audit): `generateKE2`'s OPRF key went from 1 hit to 0;
    `createRegistrationResponse`'s went from 2 hits to 1. The ephemeral keyshare private
    key stayed at 4 hits before and after — the residual copies are made by argument
    passing into `diffieHellman`/`ct25519`, the same class of issue tracked separately
    as `zig_std_crypto_leaves_key_schedules_on_stack`, and a single-module `defer` cannot
    reach them.
  - **M1**: the "Fake" credential-response doc comment said "random `client_public_key`"
    (implying 32 uniform random bytes); RFC 9807 §6.3.2.2 says "randomly generated public
    key" (a canonically-encoded group element). 93.754% of the former are rejected by
    `generateKE2`'s peer-element check, defeating the user-enumeration defense the fake
    record exists for. Doc corrected to point at `deriveAkeKeyPair` instead.
  - **M2**: `i2osp2`'s 2-byte length prefix (binding `identities`/`context` into the
    envelope MAC and AKE transcript) asserted `len <= 0xffff` — a panic in Debug/
    ReleaseSafe, a silent wraparound in ReleaseFast, on an application-controlled
    identity or context string. Added `checkIdentities`, called at every public entry
    point that accepts these values (`finalizeRegistrationRequest`, `generateKE2`,
    `generateKE3`), returning the new `error.IdentityTooLong` instead. Verified in both
    Debug and ReleaseFast (23/23).
  - **L1**: added `RegistrationRecord.validate()` (canonical `client_public_key` check,
    the same one `diffieHellman` would perform anyway) so a server can reject a malformed
    upload at registration time instead of discovering it as `error.InvalidPublicKey` on
    the client's first login — indistinguishable from a wrong password.
  - **L3**: added RFC 9807 Appendix C.2.1 (the ristretto255 FAKE/unregistered-user
    vector) as a KAT test — the only vector in this suite that exercises the
    user-enumeration defense end-to-end; SPEC.md previously said it had "nothing new to
    pin", which this closes as incorrect.
  - **L5**: NOTICE claimed "11/11 tests"; the suite has had more than that since
    `cc73521` and now has 23 (17 original + 6 from this fix).
  - **M3 (audit finding, no code change here)**: already fixed by `d5bdf8d7` before this
    session — the example's five `std.debug.assert` calls (which compile out in
    ReleaseFast, so the example kept printing "session_key independent" while comparing
    a mutated constant to itself) are now `must()`, which panics unconditionally.
    Verified: `d5bdf8d7^:modules/opaque/example/main.zig` has the asserts,
    `d5bdf8d7` is an ancestor of the tip this session started from.
  - Open: M4 (fuzz harnesses only exercise `@memcpy`-shaped decoders), M5 (no ctgrind
    harness — needs the shared valgrind lane, a full-repo gate, deferred), M6 (KSF is
    hardwired to Identity — a policy/API decision, not a mechanical P1–P6 fit), L2 (two
    unreachable `error` variants — removing them is a signature change, not covered by
    P1's "additive only"), L4 (preamble mutation coverage — test-writing debt). See
    `A1/opaque.md` dispozice for the numbers and reasoning on every item.
- **2026-07-18** — Security audit: no findings. Byte-exact against RFC 9807 Appendix
  C.1's published test vectors.
- **2026-07-12** — New module: OPAQUE — an asymmetric PAKE (RFC 9807),
  ristretto255-SHA-512 + 3DH + internal envelope (Identity KSF).
