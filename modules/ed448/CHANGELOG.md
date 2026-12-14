# ed448 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-14** — **Constant time (hardening, same results):** the mask of the scalar reduction's conditional subtraction (`condSubBy`) goes through `field.blackBox`, as the field's does. In a ReleaseSafe build with `valgrind = true` LLVM had compiled the select to a jump that depended on the scalar; ReleaseFast showed none.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** `h2c.expandMessageXof` now calls `sha2.expandMessageXof` (SHAKE256, k = 224) instead of its own copy; same bytes (RFC 9380 J.7 and the oversize-DST tests unchanged). New dependency `sha2`.

- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep, wave 3: a `testkit.stackprobe` probe of the public secret entry points no probe called — `SecretKey.fromBytesInto` / `toBytesInto` (appended to `src/stackprobe2_test.zig`). Clean. Test only.
- **2026-11-24** — **SPEED + CONSTANT TIME (no API change, same results):** `Fe.mul` and `Fe.square` use a Karatsuba split on the Goldilocks halves (`φ = 2^224`, `φ² ≡ φ + 1`): three 4-limb products (48 instead of 64 multiplications; 30 instead of 36 for the square), recombined column by column before the unchanged fold. Shield A/B against the schoolbook: verify 279 → 234 µs (1.11× → 0.93× OpenSSL), sign 110 → 91 µs, X448 212 → 184 µs. The `std.crypto.ff` oracle tests and the RFC/Wycheproof vectors pass; ctgrind counts unchanged (digests re-pinned).
- **2026-11-24** — **SPEED + CONSTANT TIME (no API change, same results):** `scalar.reduceWide`/`mul`/`mulAdd` reduce by folding the part above bit 448 with `2^448 ≡ 4δ (mod L)` and three branch-free conditional subtracts, instead of a 912-step bitwise long division. `sign` 130 → 107 µs (1.2×) in the shield; verify is unchanged within spread. New test against a `u1024` remainder on structured and pseudo-random digests and on the multiples of `L` at the top of the 912-bit range.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — **New build option:** `-Ded448-base-comb=false` (picked by `-Dprofile=small`) drops the 344 KB fixed-base comb; `mulBasePoint` then uses the constant-time `Point.mul(basePoint, s)` (same points, slower keygen/sign). `use_base_comb` is public. Size probe `tools/sizeprobe.zig`: 410 416 → 74 544 B at ReleaseSmall. Default unchanged.
- **2026-11-21** — **New:** `ed448.h2c` (`h2c.zig`): RFC 9380 hash-to-curve for edwards448 — `hashToCurve`/`hashToCurveParts` (`edwards448_XOF:SHAKE256_ELL2_RO_`), `encodeToCurve` (`_NU_`), the stages `hashToField`, `mapToCurve` (Elligator 2 + RFC 7748 4-isogeny) and `expandMessageXof` (SHAKE256, any DST length). Tests: RFC 9380 J.7.1/J.7.2 (`u`, `Q`, `P`, five messages each). Additive.
- **2026-11-20** — **BREAKING + FIX (secret scalar on the caller's dead stack):** `Point.mul(p, s)` and `Point.mulBasePoint(s)` take the scalar by pointer, `s: *const scalar.CompressedScalar` (was by value): the by-value copy lived in the caller's argument area, above the burn, where no `burn.stack` could reach it (found by the needle probes in `src/stackprobe2_test.zig`). Migrate with `Point.mul(p, &s)` / `Point.mulBasePoint(&s)`; the result is unchanged. `KeyPair.createInto` (and so `create`, `generateInto`, `generate`) burns 56 KiB (`burn.create_burn`) instead of 48 KiB: the probe showed 49 B of residue at the end of the old burn when it ran alone.
- **2026-11-17** — **TESTS (no src change):** all 11 RFC 8032 §7.4/§7.5 vectors (9 Ed448 incl. the 1023-octet message, 2 Ed448ph; `rfc8032_vectors.zig`) and the 87 Wycheproof `ed448_test.json` cases (`wycheproof_vectors.zig`; 17 valid, 70 invalid, 0 acceptable) are asserted in `kat_test.zig`; `verify` agrees with Wycheproof on every case (12 wrong-length, 16 non-canonical `S`, 42 rejected by the verification/small-order check). Wycheproof attribution added to `NOTICE`.
- **2026-11-16** — `x448.KeyPair.fromEd448` and `x448.publicKeyFromEd448` (libdecaf's Ed448 → X448 conversion, std's
  `X25519.KeyPair.fromEd25519` analogue): u = y²/x² through RFC 7748's 4-isogeny, the secret the first 56 bytes of
  SHAKE256(seed); the converted public key equals X448(secret, 5) and two converted pairs agree on DH (tests).
- **2026-11-13** — **HARDENING (no-panic sweep, no API change):** `Point.toBytes` of a `Point` with `z == 0` (only a hand-built struct, or `add`/`dbl` on off-curve fields, can make one) was `catch unreachable`; it is total now (57 zero bytes). `Fe.random` redraws at most 64 times and then returns a canonical element with the top bit cleared, where an `io` whose `random` is broken hung the caller. `Fe.limbs` documents its contract (every limb `< 2^57` for a hand-built `Fe`). Every other pub entry point (`Point.fromBytes`, `verify`/`verifyPh`, `sign`/`signPh`, `Signature.fromBytes`, `scalar.*`, `x448.*`) is total or returns an error on any input. Tests `(sweep E448-1)`, `(sweep E448-2)`; probes fail without the fixes.
- **2026-11-13** — **SPEED + CONSTANT TIME (no API change):** `Fe.mulI`/`Fe.squareI` (forced-inline `mul`/`square`) in `Point.add`/`Point.dbl` and the X448 ladder step: verify 1.27× → 1.03–1.07×, X448 1.05× → 0.78× OpenSSL; card ref 0.47–1.07×. **FIX:** the select masks of `Fe.ctSelect` and `Fe`'s conditional subtraction of `p` now go through an asm barrier (`field.blackBox`): ReleaseFast had compiled `Fe.ctSelect` to a conditional jump, reached with secret operands through decaf448's `Element.encode`/`oneWayMap` (ctgrind, found via voprf's rows).
- **2026-11-13** — **SPEED (no API change, same results):** `Fp448` is weakly reduced internally (limbs `< 2^57`; `add`/`sub`/`mulSmall` one parallel carry step, `mul`/`square` the Goldilocks fold on the columns plus one carry pass) and canonical only in `toBytes`/`isOdd`/`isZero`/`eql` (new `pub fn canonical`). `invert` and `sqrt` use fixed addition chains (455/451 squarings, 13/11 multiplications) instead of square-and-always-multiply over 448 bits. New `Fe.sqrtRatio(u, v)` (RFC 8032 §5.2.3's combined power) makes point decoding one exponentiation instead of an inversion plus a square root. `verify`'s double-scalar pass is a width-7/width-5 NAF Straus with a comptime table of 32 odd multiples of `B`. `bench-ed448` against OpenSSL 3.5.5: sign 0.74× → 0.43×, verify 3.21× → 1.27×, X448 2.15× → 1.05×. New tests check the field against `std.crypto.ff` on edge values and 3000-step chains that never canonicalize, the addition chains against `pow`, `sqrtRatio` against `sqrt(u/v)`, and the NAF pass against the constant-time `[s1]B + [s2]P`.
- **2026-10-09** — **Additive API:** pointer twins beside the std-shaped by-value surface: `KeyPair.createInto(out, seed)`, `KeyPair.generateInto(out, io)` (burned; `create` / `generate` now call them and keep their signatures), `SecretKey.fromBytesInto` / `toBytesInto` (plain codecs, no burn). No signature changed. Probe: `src/stackprobe2_test.zig`.
- **2026-10-08** — **BREAKING + FIX (secrets on the dead stack, HIGH):** the new ReleaseFast stack
  probe (`src/stackprobe_test.zig`) found the seed, the clamped `s`, `prefix`, the nonce `r` (digest
  and scalar) and `k·s` in dead frames after every `sign`/`signPh` — the bodies' `secureZero` defers
  wipe their own frame only, not the callees' — the seed and `h` after `KeyPair.create`, and the
  clamped scalar after `x448.scalarmult`. `r` beside the signature is the key. `sign`/`signPh`,
  `KeyPair.create`, `Point.mul`, `Point.mulBasePoint` and `x448.scalarmult` now burn their stack
  (`burn.zig`), and secrets cross the API by pointer with secret results in out-params, so no copy
  lands in the caller's frame either: `sign`/`signPh(kp: *const KeyPair, …)`,
  `KeyPair.create(seed: *const [57]u8)`, `x448.scalarmult(out, k: *const, u) !void`,
  `x448.recoverPublicKey(k: *const)`, `x448.KeyPair.generateDeterministic(out, seed: *const) !void`,
  `x448.KeyPair.generate(out, io)`. 0 residues after, caller's frame included.
- **2026-10-04** — Fix (BEHAVIOURAL): `verify`/`verifyPh` now reject `S >= L` themselves
  (`error.InvalidScalar`). Before, only `Signature.fromBytes` checked it, so a `Signature`
  built field by field with `S + L` (or bits 448..455 set) verified — a malleable second
  encoding (RFC 8032 §5.2.7 step 1). Signatures parsed with `Signature.fromBytes` are
  unaffected. Found by a mutation run (58 mutants, 56 killed, 2 equivalent); tests added
  for `Point.mul` (against the RFC 8032 public keys), the cofactored equation, the
  public-key guard on its own, small-order X448 inputs, a 255-octet context and limb-wide
  `Fe.isZero`/`Fe.eql`.
- **2026-08-13** — Test-only, neither BREAKING nor BEHAVIOURAL: both `x448.zig` and
  `ed448.zig` gained a seam test proving their `KeyPair.generate`'s
  `entropy.fill` draw is actually read (two key pairs from the same `io`
  must differ) and that the production path still round-trips end to end
  (X448: a two-sided DH shared-secret agreement; Ed448: sign/verify).
  Before this, either curve's signing/DH key draw could be replaced by a
  constant and the suite stayed green — confirmed by mutating both draws
  simultaneously (`@memset(&seed, 0x42)`) and watching both new tests fail,
  each on its own file's distinctness assertion (`x448.test...`/
  `ed448.test...`, 54 pass, 2 fail), then reverting to green (56/56). Does
  not distinguish real entropy from a varying-but-weak PRNG; see the tests'
  own comments.
- **2026-08-12** — Both `KeyPair.generate` entry points — `x448.KeyPair.generate` and
  `ed448.KeyPair.generate` — draw their seed through the new `entropy`
  module (`entropy.fill`, i.e. `std.Io.randomSecure`) instead of
  `io.random`. Not breaking: `fill` returns `void`, so both still read
  `generate(io: std.Io) KeyPair` and no caller changed. `std.Io.random` is
  a CSPRNG whose contract permits a silent fallback to a weaker seed
  (`std/Io.zig:2462`) and the default `Io.Threaded` takes it, seeding from
  pid + wall clock + an ASLR pointer. The seed *is* the private key in both
  cases (X448's scalar; Ed448's `s` and nonce `prefix` are both derived
  from it), so a degraded draw is a recoverable DH secret or a forgeable
  signature. `generateDeterministic` / `create` are untouched — a
  caller-supplied seed stays a caller-supplied seed.
- **2026-07-18** — Security audit: six findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against RFC
  8032 §7.4's published test vectors.
