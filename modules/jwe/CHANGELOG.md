# jwe — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY, BEHAVIOURAL:** `decryptJson` and `header.parse` refuse a document or header with an object of more than 1000 members (or over `jsontext`'s work budget) as `MalformedToken` / `InvalidJson`, before parsing it. `std.json`'s maps have a fixed hash seed: colliding keys in an unauthenticated JWE cost the square of their number (220 KB: 1.2 s; the 8 MiB cap: many minutes). New dependency `jsontext`.
- **2026-12-16** — **SECURITY fix (RSA-OAEP decoy):** a failed RSA-OAEP / RSA-OAEP-256 key unwrap replaced the CEK with a decoy keyed on nothing (`SHA-256(domain || Encrypted Key)`), which any sender can compute: a token sealed under it opened exactly when OAEP decoding of a chosen Encrypted Key failed, an OAEP validity oracle (RFC 7516 §11.5 asks for an unpredictable CEK). The unwrap is now `rsa.decryptOaepHNoFail` (padding and CEK length in one constant-time verdict) and the decoy is keyed on the raw RSA block, as for `RSA1_5`. Both RSA arms pick the CEK or the decoy by a mask behind an empty-asm barrier, not by `if (ok)` (one SHA-256 on the reject side only); ctgrind `rsa` row 20 → 4 in-file contexts, none in jwe. **Behaviour change:** a valid OAEP wrap of a CEK of the wrong length is no longer `InvalidKey` from the unwrap but the same `AuthenticationFailed` as every other bad Encrypted Key (it already was at `decryptCompact`, through the §11.5 collapse).
  Affected: tags 2026-09-19 to 2026-12-16.
- **2026-12-16** — **New:** `Alg.RSA1_5` (RSAES-PKCS1-v1_5, RFC 7518 §4.2), **decrypt only and off by default**: `DecryptOptions.allow_rsa1_5` (default `false`); without it a token naming `RSA1_5` is refused with `error.UnsupportedAlg` before any key work, and `encryptCompact` / `encryptJsonRecipients` always refuse it. With it, bad padding and a CEK of the wrong length are implicitly rejected (decoy CEK keyed on the private key, same `AuthenticationFailed` as a wrong tag). RFC 7516 A.2 KAT, go-jose interop (go-jose encrypts, we decrypt).
- **2026-12-15** — **NO CONSUMER-VISIBLE CHANGE:** whole-module mutation run (323 mutants, 294 killed): new tests in `src/audit_test.zig` (header, `epk`, recipient limits, JSON bounds, CEK draw order) and a dead-stack probe of the encrypt / decrypt entry points in `src/stackprobe3_test.zig` (clean; no source change).
- **2026-11-26** — **Security (dead-stack):** `alg.gcmkwWrap` / `gcmkwUnwrap` pass the 16- and 32-byte KEK to aesgcm by pointer (`encryptInto` / `decryptInto`, as the 24-byte path already did): the `kek[0..n].*` argument left a by-value copy of the KEK in their own frame, above aesgcm's burn (6 needle hits, ~120 B deep). `enc.cbc_hmac.encrypt` / `decrypt`, public and keyed, now burn `content_burn` like `enc.encrypt` (they had no burn: the HMAC state and the CBC frames stayed); `enc.encrypt` / `decrypt` call their unburned bodies, so nothing burns twice. Found by a dead-stack coverage sweep; new probe `src/stackprobe3_test.zig` (`dirCek`, the RSA-OAEP and GCMKW wrap/unwrap, `enc.encrypt` / `decrypt` for GCM and CBC-HMAC, `cbc_hmac.*`) fails without the fix and passes with it. Same bytes, same errors; ctgrind `content` 18 → 16 in-file (the same CBC-HMAC tag verdicts, on fewer stacks), portable row 487 → 488 (soft-AES schedule).
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — **Behaviour change:** `decryptJson` ignores a top-level `header` / `encrypted_key` next to `recipients` instead of refusing the document as `MalformedToken` (go-jose writes one in every multi-recipient document; RFC 7516 §7.2.1 forbids producers to; panva/jose, nimbus-jose-jwt and jwcrypto read `recipients` only). The stray members never enter the header union, the AAD or the key attempts; flattened documents are unchanged.
- **2026-11-21** — ADDED `encryptJsonRecipients` (`JsonRecipient`, `JsonEncryptOptions`): a JWE JSON serialization for one or several recipients (one CEK wrapped per recipient, per-recipient `header`) with the `aad` member; `InvalidRecipients` joins `EncryptError` (source-breaking for an exhaustive `switch` over it). `header.EncodeParams.enc` is now optional (`null` leaves `enc` out of a per-recipient header). `encryptCompact`'s output is unchanged (its key-wrapping arms moved into a shared `wrapKey`).
- **2026-11-21** — ADDED the JSON serialization: `decryptJson` (Flattened and General, multiple recipients, `aad`, shared unprotected header; `max_json_len`, `max_json_recipients`) and `encryptJson` / `JsonForm` (one recipient). The compact path's key-unwrap tail is now shared with it (`unwrapAndFinish`), no behaviour change there.
- **2026-11-21** — ADDED ECDH-ES on P-384 and P-521: `ecdhes.Curve.p384` / `.p521` (JWK `crv` "P-384" / "P-521", full-width coordinates of 48 / 66 bytes), `PublicKey` / `PrivateKey` variants, `Curve.coordinateLen`. **Source-breaking:** `ecdhes.Coordinates` is now `{x, y, len}` over 66-byte arrays (use `xSlice()` / `ySlice()`), `ecdhes.max_z_len` is 66, and an exhaustive `switch` over `Curve`, `PublicKey` or `PrivateKey` needs the new arms. New dependencies on `p384` and `p521`.
- **2026-11-19** — **Behaviour change (via `rsa`):** an RSA public key under 1024 bits is refused (`rsa.PublicKey.fromBytes`). Test fixture modulus widened to 1024 bits.
- **2026-11-13** — **Fix (no-panic sweep):** `header.encode` (and so `encryptCompact` with an `apu`/`apv` over `header.max_member_len` = 128 bytes) overran its base64 scratch buffer — now `BufferTooSmall` / `HeaderTooLarge`; `ecdhes.concatKdfSha256` accepts an empty output (it asserted) and panics with a checked message instead of an `@intCast` on a 2^29-byte output or 2^32-byte input; `enc.encrypt` of a GCM message past 2^36 - 32 bytes is `BufferTooSmall` instead of an `aesgcm` panic. Tests in `src/sweep_test.zig` ("sweep JWE-1..3").
- **2026-11-10** — **NO CONSUMER-VISIBLE CHANGE** (Zig 0.17.1 migration): the `p2c` header narrowing is `std.math.cast(u32, i)` again; the i64 → u64 → u32 detour was the Zig 0.17.0 `trunc nsw` workaround (ziglang/zig#37131, fixed in 0.17.1; `build.zig` now refuses older compilers).

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** A128GCM/A256GCM and A128GCMKW/A256GCMKW now runs on the zig-libs `aesgcm` module instead of `std.crypto.aead.aes_gcm` (std AES-GCM is 2.6x slower on Zig 0.17, #36256). Same bytes on the wire; new dependency `aesgcm` in `meta.deps`. Bulk path not re-measured yet.
- **2026-10-19** — **Fix (Zig 0.17.0 optimized builds only):** a JSON-integer header field (`p2c`) in 2147483648..4294967295 was narrowed with `std.math.cast(u32, i64)`, which zig 0.17.0 lowers to `trunc nsw` (poison for the upper half of u32), so a consumer's iteration bound on it could be folded away. Now narrowed non-negative i64 → u64 → u32. Same accepted values as before.

- **2026-10-18** — Ported to Zig 0.17.0. `X25519.recoverPublicKey` no longer returns an error (ecdhes.zig `generateEphemeral`: the resample-on-error `catch continue` is gone); test reflection on `Entropy` uses `field_names`.
- **2026-10-10** — AES-192 everywhere: `A192GCM` and `A192GCMKW` on `aesgcm.Aes192Gcm`, `A192CBC-HS384` on `aes192.Aes192` through `aescbc` (RFC 7518 B.2 now byte-exact both directions), `A192KW`/`PBES2-HS384+A192KW`/`ECDH-ES+A192KW` through `aeskw`'s new 24-byte KEK arm. New deps `aes192`, `aesgcm`. The tests that pinned these as an AES-192 std gap now check McGrew–Viega 10 (A192GCM), 8 (as a GCMKW wrap) and a full-token round trip of every A192 `alg` × `enc` pair; the fuzz round trip draws the A192 algorithms too. A 24-byte key no longer returns `UnsupportedKeyLength`.
- **2026-10-10** — `ECDH-ES+A192KW` (and every A192KW key wrap passed through to `aeskw`) now works: `aeskw` accepts a 24-byte KEK over the new `aes192` module. The test that pinned it as an AES-192 std gap is now a P-256 round trip. Docs and the remaining A192 algorithms follow in the jwe AES-192 wiring.
- **2026-10-09** — tests: deterministic fuzz driver `JWE_FUZZ` over the existing harnesses (`decryptCompact` over flipped tokens, the header parser, plus a compact encrypt/decrypt round trip (`dir`, AES-KW, AES-GCM-KW with the 128/256-bit content encryptions): genuine opens, a flipped octet refused).
- **2026-10-09** — **BREAKING:** `KeyMaterial.rsa_private` is now `*const rsa.SecretKey` (borrowed, like `ec_private`; was a by-value copy of the whole RSA key per frame): `.{ .rsa_private = &sk }`. `decryptCompact`, `alg.pbes2DeriveKek` and `alg.rsaOaepWrap` now run under a burn (`content_burn`, `kdf_burn`, `rsa_wrap_burn`; `burn.run` added). `enc.gcm` is no longer `pub` (only `enc.encrypt` / `decrypt` used it). `encryptCompact`'s by-value `KeyMaterial` is marked (it holds only borrowed slices and pointers now). Probe: `src/stackprobe2_test.zig`.
- **2026-10-08** — **BREAKING + FIX (secrets on the dead stack, HIGH):** a ReleaseFast stack probe
  (`src/stackprobe_test.zig`, new) found, 5 calls each, after: `ecdhes.generateEphemeral(.p256)`
  the ephemeral scalar x40 (up to 1 KiB deep); `deriveZ(p256)` `d` x20, `Z` and the shared y
  (594 B deep); `encryptCompact` ECDH-ES the scalar x20 and, for direct mode, the CEK x35 up to 24.5 KiB
  deep (std AES-GCM frames); `decryptCompact` ECDH-ES direct the CEK x25 (2.6 KiB) and `d` x10.
  (The Concat KDF alone was not measured BEFORE: the first probe version's control was unarmed.)
  Now 0 residues in all. API: `ecdhes.generateEphemeral(out: *EphemeralKeyPair, curve, entropy)`,
  `ecdhes.deriveZ(private: *const PrivateKey, peer, out)`, `KeyMaterial.ec_private` is
  `*const ecdhes.PrivateKey` (borrowed). P-256 goes through `P256.mulInto`, the shared point is
  wiped, `generateEphemeral`/`deriveZ`/`concatKdfSha256` run one frame down and are burned
  (`src/burn.zig`: 8 KiB, 8 KiB, 4 KiB); the ECDH-ES arm of `encryptCompact` is its own noinline
  helper burned afterwards, `enc.encrypt`/`enc.decrypt` burn 32 KiB (CEK in std key schedules),
  and `encryptCompact` now wipes its CEK buffer on return (it did not). X25519 shows no residue
  with the same wrapper (std takes the scalar by value; the copy lives in the burned body).

- **2026-10-08** — **BREAKING:** `alg.rsaOaepUnwrap(sk: *const rsa.SecretKey, …)` takes the key by
  pointer, following rsa's 2026-10-08 API: by value, the 11.8 KiB key was copied into the
  caller's frame on every call, where nothing wipes it. Internal callers and tests updated.
- **2026-10-05** — **Fix (RFC 7516 §5.2 step 10):** `decryptCompact` with `alg: dir` now refuses a
  non-empty Encrypted Key segment (`error.MalformedToken`), as the ECDH-ES branch already did.
  The segment is outside the AAD, so before this a `dir` token could be altered there and still
  decrypt. Behaviour change for malformed tokens only. Tests: first dated mutation run (35
  mutants, 32 killed, 3 equivalent; `SPEC.md` § "Mutation run 2026-10-05") — 8 new tests incl.
  the first PBES2 KAT (RFC 7517 Appendix C), `expect_alg`/`expect_enc`, the decoy CEK, exact
  tag/CEK/`iv` lengths and the `max_p2c`/`p2s` edges.

- **2026-09-07** — **Test-only: both fuzz harnesses had already been "fixed"
  once, and both fixes bought nothing, for the same reason.**
  (a) `header.fuzzParse` carried a comment recording the earlier repair —
  "build a syntactically valid header and let the fuzzer choose its member
  VALUES instead" — but every knob that repair added was a
  `smith.value(bool)` drawn AFTER `smith.bytes(&raw)`. `bytes` consumes
  `@min(buf.len, in.len)` octets, so on the one input the ordinary test lane
  runs, `n` was 0 and every `bool` was false: the header actually parsed was
  `{"alg":"PBES2-HS256+A128KW","enc":"A128GCM"}` with **no optional members at
  all**, so `optionalBase64`, `optionalUint` and `optionalEpk` — named in that
  same comment as the paths where the parse errors live — were still never
  entered. Measured 2026-09-07: 0 of 1 inputs carried a `p2c`, `p2s`, `kid` or
  `epk`. Now one `smith.slice` draw whose first octet is a bitmask over the
  optional members, with a 15-seed corpus. After: **14 of 15 seeds non-empty,
  15 headers parsed, 4 with `p2c`, 4 with `p2s`, 2 with `kid`, 2 with `epk`,
  and 1 blob parsed as a header in its own right.**
  (b) `root.fuzzDecryptCompact` carried the same shape of record — the
  measured "0 of 200,000 uniform-random inputs got past
  `MalformedToken`/`InvalidBase64`" that motivated corrupting a genuine token
  instead — and then made `n_flips` its FIRST ranged draw. So on the one input
  the lane runs, `n_flips` was 1, `smith.index(token.len)` was 0 and
  `smith.value(u8)` was 0: **one input for ever, the genuine token with its
  first octet zeroed, refused by `InvalidBase64` before `header.parse`.** The
  flips now come from one `smith.slice` read as a script, with a **16-bit**
  offset — a one-octet offset could not reach the authentication tag of a
  ~180-octet token at all. After: **10 of 11 seeds non-empty, 11 distinct
  damaged tokens, 8 refused at the framing and 3 reaching the header parse and
  key unwrap, where that count had always been 0.** The guard also pins
  `accepted == 0`: a damaged token that authenticated would be the defect.

- **2026-09-03** — Drift re-audit (706 lines since the last one). ⚠ **BREAKING**
  in three ways: `DecryptError` gained `WorkFactorTooHigh`; `header.ParseError`
  gained `UnsupportedCrit`; and several decrypt failures that previously
  surfaced as `InvalidKey`/`UnwrapFailed`/`BufferTooSmall` now surface as
  `AuthenticationFailed` or `MalformedToken`.
  - **RFC 7516 §11.5, verbatim: "the recipient MUST NOT distinguish between
    format, padding, and length errors of encrypted keys."** One RSA-OAEP
    decryption returned three distinguishable values — an unwrap error for
    junk, `InvalidKey` for a *valid* OAEP wrap of a wrong-length message (the
    "length error" the sentence names), and `AuthenticationFailed` once both
    passed. That is Manger's oracle read straight off the return value, with no
    statistics required; `AxxxKW` and `AxxxGCMKW` had the same shape. Collapsing
    the VALUE alone would not have sufficed — the early returns also skipped the
    content decryption, so the arms did different amounts of WORK. Fixed the way
    §11.5 recommends: substitute a decoy CEK the peer cannot compute and proceed,
    so every path runs the AEAD and fails there. Structural checks that happen
    before any secret is touched (a missing `epk`, a curve that is not the
    recipient's, a non-empty Encrypted Key under a direct-agreement `alg`) stay
    distinguishable as `MalformedToken`/`CurveMismatch` — collapsing those would
    leak nothing and would hide the confusion and malleability defenses.
  - **`p2c` was an attacker-chosen work factor with no ceiling**, obeyed before
    anything was authenticated. Measured at ~1 µs/iteration: a 192-byte token
    declaring `p2c=100,000,000` costs 99.75 s of CPU and then returns
    `AuthenticationFailed`; at `u32` max, ~71 CPU-minutes. SPEC.md's
    "header-size-bounded decode" bullet was read as covering this; it bounds the
    header's BYTES, and what grows is the WORK its contents command. New
    `default_max_p2c` (1,000,000) and `DecryptOptions.max_p2c`.
  - **`crit` was parsed past and ignored** (RFC 7516 §5.2 step 5: a recipient
    MUST understand and process every parameter listed, and MUST reject the JWE
    otherwise). Six shapes were accepted on genuine tokens, including the
    spec-forbidden `crit:["alg"]` and a malformed `crit:"notanarray"`. This
    module implements no extensions, so any `crit` is now `UnsupportedCrit`.
  - The `dir` arm accepted a **non-empty Encrypted Key segment**, which is
    outside the AAD — unbounded token malleability with no key at all. RFC 7516
    §5.2 step 10 names Direct Encryption alongside Direct Key Agreement; only
    the ECDH-ES arm implemented it. Its comment cited "§5.2 step 5" — the `crit`
    step, i.e. the one step the module skipped, quoted as authority for the one
    it kept.
  - RFC 7518 §4.8.1.1's "A minimum salt length of 8 octets MUST be used" is now
    enforced on `p2s`; the encrypt-side doc had called that MUST a
    recommendation.
  - **Both fuzz harnesses reached nothing.** `decryptCompact`'s fed uniform
    random bytes, of which **0 of 200,000** got past `MalformedToken`/
    `InvalidBase64` into the header parser — so the entire surface the findings
    above live on was unfuzzed while `check-fuzz` reported the module covered.
    And outside `--fuzz` an empty corpus is exactly one input, with
    `valueRangeAtMost` falling back to its LOWER bound, making that one input
    `len = 0`. Both now start from a well-formed artifact and corrupt it, with a
    test asserting the corruption reaches the parser.
  - Docs: `KeyMaterial` was described as four arms in both README and SPEC — in
    the sentence stating the algorithm-confusion defense — when it has six.
  - ⚠ This changelog also had **no entry for the breaking `std.Random`→`Entropy`
    signature change** (`c36f2cac`). `snmp`, changed by the same commit for the
    same reason, carries a dated `**BREAKING:**` entry; `jwe` carried nothing,
    and `check-changelog` structurally cannot see the difference.

- **2026-07-18** — Security audit: two findings fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Byte-exact against RFC 7518's published
  test vectors.
- **2026-07-11** — New module: JSON Web Encryption (RFC 7516/7518) compact
  serialization.
