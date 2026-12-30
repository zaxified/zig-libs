# ecvrf — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-30** — **NO CONSUMER-VISIBLE CHANGE** (secrets): the secret scalar and the proof nonce go to `ct25519` by pointer (`mulBaseInto`, `mulInto`) for every multiplication of the edwards25519 suites, so the by-value argument, which a build for size kept as a copy of them in this module's frames, is gone (other copies of the two, under the entry point's own clearing, were not looked at). Same keys and proofs.
- **2026-12-23** — **Performance:** the TAI suites hash `alpha` once per `encodeToCurve`, not once per counter tried.
  Same bytes. A sender who searched for inputs with a high counter could multiply the hashing of a long `alpha`.
- **2026-12-22** — **BREAKING, MED (P-256 suites):** `p256_sha256_tai` / `p256_sha256_sswu` `KeyPair.prove` returns `KeyError!Proof` instead of `Proof`: write `try kp.prove(alpha)`. A key pair whose public fields were filled in by hand with `SK` of 0 or `>= q`, or one already wiped, hit `catch unreachable` (a panic in safe builds, undefined behaviour in ReleaseFast); it is now `error.InvalidSecretKey`. After `KeyPair.init` the call cannot fail, and the proofs are the same bytes. The edwards25519 suites are unchanged. README: draw the secret key with `io.randomSecure`, not `io.random`. No-panic sweep of the whole module recorded in SPEC.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-23** — **BREAKING (P-256 suites only, unreleased since 2026-11-21):** `p256_sha256_tai` / `p256_sha256_sswu` `KeyPair.init(out: *KeyPair, sk: *const SecretKey) KeyError!void` replaces `init(sk) KeyError!KeyPair`: the by-value result left a copy of `SK` in `init`'s frame above its burn, found by the new dead-stack probe `src/stackprobe3_test.zig` (needles `SK`, `k`, `k*B`, `k*H`, `c*x`; both suites, `init` and `prove`). A refused key leaves `out` untouched. ctgrind counts unchanged (10 in-file each), source digests re-taken.
- **2026-11-21** — Added: ECVRF-P256-SHA256-TAI and -SSWU (RFC 9381 `suite_string` 0x01/0x02), `ecvrf.p256_sha256_tai` / `p256_sha256_sswu`: `KeyPair.init` (`error.InvalidSecretKey` for `SK` outside `[1, q-1]`), `KeyPair.prove`, `verify`, `proofToHash`, `encodeToCurve`; byte-exact against RFC 9381 Appendix B.1/B.2 (`H`, `k`, `U`, `V`, `pi`, `beta`, SSWU `u`). New dependencies: `p256` (curve, RFC 6979 nonce) and `voprf` (the P-256 SSWU map). ctgrind rows `p256_tai`/`p256_sswu`. The edwards25519 API is unchanged.
- **2026-11-21** — Added: ECVRF-EDWARDS25519-SHA512-ELL2 (RFC 9381 `suite_string = 0x04`), `ecvrf.ell2.prove` / `proveKeyPair` / `verify` / `proofToHash` / `encodeToCurve`, byte-exact against RFC 9381 Appendix B.4. New dependency: `sha2` (`expandMessageXmd`). The TAI API is unchanged.
- **2026-11-17** — Cleanup, **NO CONSUMER-VISIBLE CHANGE:** `ExpandedSecretKey.prefix` (written, wiped, never read; the nonce re-derives it from the seed) removed with its three wipes; mutation counts on the card are now 88/110 (22 eq). ctgrind counts unchanged, source digests re-taken.
- **2026-11-17** — Whole-module mutation of `src/ecvrf.zig` and `src/burn.zig` (114 mutants, 88 killed, 26 EQUIVALENT/UNOBSERVABLE; card now carries whole-module counts). 1 test added (a low-order Gamma answers `InvalidProof`). No source change, no behaviour change.
- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** Ported to Zig 0.17.0. Test only: std 0.17 `Edwards25519.fromBytes` itself now rejects x = 0 with the sign bit set, so the kat_test control expects rejection; `decodeProof` result unchanged.

- **2026-10-10** — tests: deterministic fuzz driver `ECVRF_FUZZ` (testkit) over `decodeProof` (accepted proofs re-encode canonically), `verify` on damaged key/proof pairs, and prove/verify (genuine proof accepted and hashes agree; a flipped bit, another alpha or another key refused). No change to the library code.
- **2026-10-09** — **BREAKING:** `secretScalar`, `nonceGenerationString`, `nonceGeneration` and `KeyPair.fromSecretKey` no longer take the seed by value or return the secret: `secretScalar(out *[32]u8, sk *const SecretKey)`, `nonceGenerationString(out *[64]u8, sk *const, h_string)`, `nonceGeneration(out *[32]u8, sk *const, h_string)`, `KeyPair.fromSecretKey(out *KeyPair, sk *const)` (all `void`). The first three now burn their stack (`burn.zig`). Probe: `src/stackprobe2_test.zig`; README example, KAT test, old probe and ctgrind harness migrated.
- **2026-10-08** — **BREAKING + FIX (secrets on the dead stack, HIGH):** the A1 E4 hand probe was not
  kept; its durable form (`src/stackprobe_test.zig`) found the nonce `k` after `prove` and
  `KeyPair.prove` (with the proof's public `c` and `s` it yields `x`) and the seed after `prove` and
  `KeyPair.fromSecretKey` — the per-frame wipes of E4 do not reach the callees' frames. `prove`,
  `KeyPair.prove` and `publicKey` now burn their stack (`burn.zig`), and `prove`, `publicKey` and
  `KeyPair.fromSecretKey` take `sk: *const SecretKey` (by value, the caller's frame kept the seed).
  0 residues after, caller's frame included.

- **2026-09-16** — documentation only, no code and no gate data changed (A1 E15
  closed). The audit recorded that nothing anywhere caught replacing `verify`'s
  `std.crypto.timing_safe.eql` with `std.mem.eql` — true when it was written
  (2026-09-06), and untrue three days later, when `scripts/checks/check-ct-compare.py`
  was added with a row for this file. Measured on that mutation: the suite is
  31/31 green in both release modes, both ctgrind rows keep every count
  (`prove` 2/0/2/0, `verify` 7/7/0/0), and `check-ct-compare` fails naming the
  file and the direction. SPEC.md and the harness now say which gate holds this
  decision, and what it does not do: the pin is a count per file, so it cannot
  see which values are compared.

- **2026-09-15** — ctgrind harness only, no library code changed (A1 E15 and the
  `prove` 3 → 5 re-pin question). `prove` now taints the secret key alone: it derives the key
  pair with `KeyPair.fromSecretKey`, declassifies the published `Y`, and proves with
  `KeyPair.prove`. In-file contexts 5 → **0** (total 9 → 2, both the hex witness); the five were
  branches on `H`, a public function of `Y` and `alpha`, counted only because the one-shot
  `prove` gave no seam to declassify `Y`. Positive control: a branch on the nonce `k` → 1 at the
  inserted line. New target `verify` (taints the public `alpha`, 7 in-file) is documentary: it
  does not catch E15's `timing_safe.eql` → `std.mem.eql` mutation (7 / 7 either way).

- **2026-09-14** — **BEHAVIOURAL + NEW API:** A1 E14, E16, E10 (KeyPair half), E4 (documented).
  E14/E16: `string_to_point` now decodes strictly per RFC 8032 §5.1.3 (new `stringToPoint`):
  a `Gamma` or public key with `y >= p`, or with a sign bit on a point whose `x` is 0, is refused
  (`error.InvalidProof` / `error.InvalidPublicKey`); `std`'s `fromBytes` had accepted both as a
  second spelling of an existing point. Used for the TAI candidate too. `verify` hashes
  `point_to_string(Gamma)` as RFC 9381 §5.3 step 10 writes it — byte-identical to the input after
  strict decoding, so honest proofs verify exactly as before.
  E10: new `KeyPair.fromSecretKey` / `KeyPair.prove` derive the public key once; measured
  ReleaseFast median 228 380 → 176 229 ns per proof (−22.8 %), same bytes on every RFC 9381 vector.
  The precomputed-base half of E10 (`ct25519`) is left to the campaign's performance pass.
  E4: `prove`'s secrets now reach its steps by pointer and the SHA-512 states that absorb `sk` and
  the prefix are wiped; the dead-stack probe (ReleaseFast) went from `x=3 k=1 sk=0` to
  `x=0 k=1 sk=1`. The remainder lives in `std` and is documented in SPEC as a known limitation
  (owner's decision: no std patch); every remaining copy still recovers the key.

- **2026-09-10** — **NO CONSUMER-VISIBLE CHANGE:** `verify`'s last step used
  to call `proofToHash(pi)`, which re-decoded `pi` (re-checking `s`'s
  canonicity and re-parsing `Gamma`'s point encoding) purely to reach the
  hash tail `verify` had already done that work for a few lines above.
  Factored the tail into a private `hashOutputFromGamma`, called from both
  `proofToHash` (after its own `decodeProof`) and `verify` (with the
  `gamma_point` it already has). Same bytes out, bit-for-bit (existing
  round-trip test unchanged, still passes). Measured (ReleaseFast, 400
  iters): 167,788 ns/op after vs. 182,163 ns/op with the old re-decode
  restored, +8.6% (A1 E10 point 3; points 1-2 — a `KeyPair`-shaped `prove`
  API and a precomputed base in `ct25519` — remain open, real API
  decisions).
- **2026-09-10** — A1 fix campaign: `prove` now zeroes its own copy of the
  secret nonce `k` and `expandSecretKey`'s own dead-frame copy of `x`
  (E4, partial — residual copies of both remain, traced to std's own
  `scalar` arithmetic, out of this module's reach); five new
  `kat_test.zig` regressions close the untested half of `validateKey`
  (order-4/order-8 points, E3), add an existential-forgery check against
  a narrowed challenge comparison (E2), and pin `decodeProof`'s Gamma
  structural check against the two `catch unreachable`s downstream (E5);
  `SPEC.md` corrected — no `@panic` on a degenerate secret scalar/nonce
  since the move to `ct25519` (E11), and the constant-time table's
  "nine" secret-scalar multiplications corrected to five (E12);
  `proofToHash`'s doc comment now carries RFC 9381 §5.2's warning against
  calling it on unauthenticated `pi` (E13). No public API change. See
  `A1/ecvrf.md` for the full disposition, including what was found
  already fixed and what stays open.
- **2026-07-18** — Security audit: no findings. Byte-exact against RFC 9381 Appendix
  B.3's published test vectors.
- **2026-07-16** — New module: ECVRF-EDWARDS25519-SHA512-TAI — RFC 9381 Verifiable
  Random Function (suite_string `0x03`) over `std.crypto.ecc.Edwards25519` + SHA-512 — a
  VRF is the public-key analogue of a keyed hash.
