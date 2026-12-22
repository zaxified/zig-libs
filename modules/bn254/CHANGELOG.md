# bn254 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **BEHAVIOURAL, SECURITY (fix):** Without system entropy, secret scalars (Groth16 randomizers
  and setup secrets) came from a guessable seed. Affected: tags 2026-08-15 to 2026-12-19.
  `scalar.Fr.random` and `Fr.randomInto` draw through `entropy.fill` (`io.randomSecure`) and abort the process
  when the system has no entropy. They used `io.random`, which falls back to a guessable seed without an
  error; Groth16 prover randomizers and setup secrets come from here. Signatures are unchanged. An `Io` that
  fakes only `random` must now fake `randomSecure` and `swapCancelProtection`. New dependency: `entropy`.
- **2026-12-22** — **BEHAVIOURAL (fix):** `scalar.Fr.reduceWide` takes a string of any length (it asserted at most 64 bytes: undefined behaviour in ReleaseFast); same scalars for the lengths that worked.
- **2026-12-22** — **Fix:** `pairing.multiMillerLoop`, `pairing` and `pairingCheck` never trap. An off-curve `Q` (a hand-built `g2.Affine`; no decoder returns one, and no point of the twist, inside `G2` or not, does this) met a `std.debug.assert` (undefined behaviour in ReleaseFast) in the Miller steps; now the product is `Fp12.zero` and `pairingCheck` false. Every other value is unchanged. The doc comment of `pairingCheck` says that the subgroup check is the caller's.

- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing test from the 2026-11-25 delta mutation run (`isSquareFp(0)` in hash-to-curve).
- **2026-11-24** — **Faster, same results:** the Miller loop is one shared walk per batch of up to 8 pairs, over `6x+2` in NAF, with `T` in Jacobian coordinates (no `Fp2` inversion per step) and sparse line products. 2-pair Miller loop 0.23×, 2-pair pairing check 0.35× (in-process A/B); against gnark-crypto v0.19.2 3.49–4.95× → 1.84–1.93× (new `tools/bench.zig` + `tools/go_bench`, `zig build bench-bn254`). Pairings unchanged (py_ecc KATs; the old per-pair binary affine walk is the test oracle).
- **2026-11-21** — **New:** hash to `G1` in `hash_to_curve`: `hashToCurveG1(msg, dst)` (`BN254G1_XMD:SHA-256_SVDW_RO_`, gnark-crypto `HashToG1`), `encodeToCurveG1(msg, dst)` (`..._NU_`, `EncodeToG1`) and the stages `hashToFieldFp`, `mapToCurveG1` (SVDW, `Z = 1`; `G1` has cofactor 1). Tests: gnark-crypto v0.19.2's published `G1` vectors for both suites (`u`, `Q`, output), the SVDW constants re-derived, exceptional inputs, a DST over 255 bytes. Additive.
- **2026-11-21** — **New:** `hash_to_curve` (`hash_to_curve.zig`): RFC 9380 hash-to-curve onto `G2` with the SVDW map, gnark-crypto's suites — `hashToCurveG2(msg, dst)` (`BN254G2_XMD:SHA-256_SVDW_RO_`, gnark-crypto `HashToG2`) and `encodeToCurveG2(msg, dst)` (`..._NU_`, `EncodeToG2`), and the stages `hashToFieldFp2`, `mapToCurveG2`, `clearCofactorG2`. Moved here from `groth16` (it is the curve's operation); the expander is `sha2.expandMessageXmd` (new dependency `sha2`). Tests: gnark-crypto v0.19.2's published vectors for both suites (`u`, `Q`, output), SVDW constants re-derived, exceptional inputs, cofactor clearing. Additive.
- **2026-11-19** — **BEHAVIOURAL, not breaking:** `Fr.randomInto` runs its body in a burned frame (new `src/burn.zig`, `random_burn` 2 KiB): the by-value `fromBytes` argument and the Montgomery conversion temporaries it left on the dead stack (the drawn bytes and the scalar, found by the dead-stack probe in `groth16`) are zeroed before it returns. Same values drawn; only what stays behind changed.

- **2026-11-17** — **NEW (public multi-scalar multiplication):** `bn254.msm` (`msm.zig`): `g1Msm(allocator, points, scalars)` / `g2Msm` / `msm(G, ..)`, Pippenger's bucket method, the shape and names of `bls12_381`'s (`MsmError` = `LengthMismatch` or `OutOfMemory`), plus `addVartime` / `mixedAddVartime`. Public data only: variable-time in the scalars, nothing wiped (use `Jacobian.scalarMul` for a secret scalar). The Groth16 verifier keeps its own allocation-free loop. Delta mutation 36/39 killed, 3 equivalent (card: no whole-module count, unchanged).

- **2026-11-16** — Compressed `G1`/`G2` points in gnark-crypto's convention: `g1`/`g2` `toBytesCompressed`/`fromBytesCompressed` (32/64 bytes; flag bits `0b10` smaller `y`, `0b11` larger, `0b01` infinity; `G2` decode subgroup-checked and refuses non-canonical `x`, off-curve `x`, bad flags, stray infinity bytes). arkworks' convention is not offered. Additive; existing encodings unchanged.
- **2026-11-16** — `Fr.randomInto(out, io)`: a random scalar written into the caller's slot, the drawn bytes wiped, so a
  nonce or key is never returned by value through the caller's frame.


- **2026-10-10** — tests: deterministic fuzz driver `BN254_FUZZ` (testkit) over ecAdd/ecMul/ecPairing on damaged genuine calldata (results canonical) and the group laws (distributivity, order wrap, inverse, bilinearity of the pairing check). No change to the library code.
- **2026-10-09** — Dead-stack sweep (wave 6): **no secret-holding entry point** — no
  key generation, signing, ECDH or prover here (the Groth16 prover is `groth16`'s, and
  is swept there); `ecMul` takes a public scalar. The curve layer keeps its value API.
  SPEC records the finding and the one follow-up (`Fr.randomInto`). Docs only.
- **2026-10-03** — **Fast `G2` subgroup check:** `g2.Jacobian.subgroupCheck` is
  `ψ(Q) == [6x²]Q` after the twist equation — one variable-time multiplication by
  a public 127-bit constant instead of the 254-bit constant-time ladder by `r`
  (the old check stays as the test-only reference). Proof in the doc comment;
  premises (`t − 1 = 6x²`, ψ's characteristic polynomial on points outside `G2`,
  cofactor `2p − r`) and a differential against `[r]P == O` are tests. `pairing`
  takes its twist-Frobenius coefficients from `g2` (`psi_gamma_x`/`psi_gamma_y`).
- **2026-10-03** — **BREAKING (behaviour): `g2.fromBytes` checks subgroup
  membership** (`error.NotInSubgroup`, new in `G2Error`); `g2.fromBytesUnchecked`
  keeps the old on-curve-only decode for trusted bytes. `g2.Jacobian.subgroupCheck`
  now checks the twist equation first, so it is `true` exactly for members (an
  off-twist image of a member passed `[r]P == O`). `ecPairingCheck` relies on the
  decoder; `PrecompileError` gets `NotInSubgroup` through `G2Error`.
- **2026-10-02** — **`Fr` is constant-time now: `montint.Field` replaces
  `std.crypto.ff`.** The open SPEC item ("closing it means giving `Fr` the same
  hand-written Montgomery backend `Fp` has") is closed, and it was wider than
  `toBytes`: ff's `montgomeryMul` branches on its extra-reduction bit and its
  secret-exponent pow on the exponent windows in ReleaseFast, so `mul`/
  `square`/`pow` over a Groth16 witness leaked. API unchanged; the field is now
  `v`, not `fe`. New dependency: `montint`. `Fp2.isZero` no longer
  short-circuits (`and` → one accumulator), as in `bls12_381`.

- **2026-09-10** — **NO CONSUMER-VISIBLE CHANGE:** `Fr.toBytes` no longer calls
  `std.crypto.ff`'s `Modulus.fromMontgomery`. That call's internal `shrink`/
  `montgomeryMul` branch on the secret value in this build, reachable from
  `G1.Jacobian.scalarMul`'s scalar-to-bytes conversion; measured under valgrind
  (ad hoc `ctgrind_harness.zig` build), the scalarmul target dropped from 9
  memcheck contexts to 6, with the 3 removed ones all inside `ff.zig` via
  `scalar.zig:113`. `toBytes` now removes the Montgomery factor with this
  module's own CIOS + `blackBox`-barrier reduction (same technique `fp.zig`
  already uses for `Fp`), parameterized by `r`'s modulus. Output is
  byte-identical to before (differential-tested against the old
  `std.crypto.ff`-derived path across zero/one/r-1/a `reduceWide` output/30
  random draws); the wire format and every public signature are unchanged.

- **2026-09-07** — The three precompile fuzz targets ran exactly one input each, for ever.
  Each drew `smith.bytes(&buf)` and then a ranged length, which returns the range minimum
  when fewer than eight input octets remain, so the length was 0 on every input; with no
  corpus the lane replayed `ecAdd("")`, `ecMul("")`, `ecPairing("")`. ⛔ All three of those
  **succeed** — EIP-196 right-pads short calldata so empty input decodes `p = q = O`, and
  EIP-197's empty product is `true` — so no crash and no "nothing accepted" could ever have
  reported it. ⛔ The `ecPairing` buffer was also 416 octets against this module's own
  1920-octet `ten_point_match_*` vectors, and a seed longer than the buffer reads back
  EMPTY: the largest calldata bn254 owns could not have passed through the harness meant to
  fuzz it. The draw is now one `smith.slice(&buf)`, the `ecPairing` buffer is
  `10 * pair_encoded_bytes + 32`, and each target's corpus is the full official
  go-ethereum vector table plus the refusals that table has none of (a nibble off a real
  point, a coordinate above the field modulus, an off-multiple length). Measured: 18/19,
  22/23 and 16/17 non-empty seeds reach the decoder where 0 did; 16, 21 and 14 accepted,
  of which **10** and **18** results are not the point at infinity and **2** pairing checks
  return `false`. Those second numbers are pinned precisely because the empty input cannot
  produce them, and an accepted count here would have been satisfied by it.

- **2026-09-03** — Drift re-audit. **`bn254` is now on the constant-time
  gate.** `1892c814` replaced `Fp`'s `std.crypto.ff` backend with ~450 lines
  of hand-written constant-time Montgomery arithmetic and the module was not
  on the ctgrind list, so none of it had ever been measured -- the same
  structural gap that let `p256`'s HIGH survive an audit.
  `modules/bn254/src/ctgrind_harness.zig` plus recipes in `scripts/checks/ctgrind.sh`
  and rows in `scripts/checks/ctgrind-expected.tsv` close it, and the first run found
  something: **`Fp.ctSelect`'s mask was not laundered through `blackBox`**,
  although that barrier's own doc comment describes exactly this pattern and
  names its consequence as "a secret-dependent branch on the Groth16 prove
  path" -- and `ctSelect` in the `G1` ladder is where a SECRET bit is selected
  on. Adding it removes one memcheck context (6 -> 5), so it changes real
  codegen. ⚠ **Recorded, not fixed:** three of the five remaining contexts are
  `std.crypto.ff` reached through `Fr.toBytes`, i.e. the conversion that feeds
  the branchless ladder is itself not branchless. Closing that means giving
  `Fr` the hand-written backend `Fp` has. See SPEC "Constant time".
- **2026-09-03** — `Fp.fromInt` no longer has illegal behaviour on a caller's
  choice of `T`. The `std.crypto.ff` path it replaced returned
  `error.Overflow` for a negative value and rejected `@bitSizeOf(T) > 256` at
  compile time; the rewrite's bare `@intCast` dropped both, so
  `fromInt(i32, -1)` was a caught panic in ReleaseSafe and a **SIGSEGV in
  ReleaseFast**, while the declared error set still promised a reported
  rejection. Latent -- no in-repo call site passes a signed or oversize `T`.
- **2026-09-03** — Test teeth for `geP`, the sole enforcement of EIP-197's
  "an encoding value of `p` or larger is invalid" for every coordinate of
  every precompile call. It was pinned at `p` and `p - 1` only, so a
  compiling FALSE-ACCEPT mutation (skipping one limb of the comparison)
  shipped with all 163 tests green -- the 49 official Ethereum vectors
  included, since every one of them is a SUCCESS case and none can express a
  non-canonical coordinate. Now exercised at every limb in both directions,
  with `p_int` rather than `geP` as the oracle.
- **2026-09-03** — Documentation caught up with `1892c814`/`a1d72299`, six
  weeks late. `SPEC.md`, `README.md`, `root.zig`'s `meta.model_after` (the
  catalog's source of truth) and `fp6.zig` all still said `Fp` rides on
  `std.crypto.ff` and is "canonical at rest" / "deliberately left alone";
  the tier assessment rested on it, and the Backlog still listed persistent
  Montgomery storage and precomputed Frobenius tables as future work after
  both had shipped. A contributor following the sentence would have produced
  byte-wrong `toBytes`. Also: `montSqr`'s doc named `montMul(a, a)` as its
  correctness oracle when the differential test uses `std.crypto.ff`'s
  `Modulus.sq` (an EXTERNAL oracle, which is the stronger claim), and
  README's Verify block labelled the default lane "Debug" when `heavy: true`
  forces ReleaseSafe.
- **2026-09-03** — Recorded, not fixed: the three `testing.fuzz` harnesses
  reach their target exactly once, with the empty input, because they carry
  no corpus and `zig build --fuzz` does not complete on this toolchain. Give
  them the hostile shapes (63/64/65/96/128/191/192/193-byte lengths, a
  coordinate of `p`, a non-subgroup `G2`) when the fuzzer is usable again.


- **2026-08-22** — Re-export `EcPairingError` at the module root. `ecPairing` and
  `ecPairingCheck` return it, but only `PrecompileError` — a strict subset, missing
  `error.OutOfMemory` — was aliased there, so a caller naming either function's error
  set from outside got a set that does not compile. Found by the module's first
  outside consumer (`example/main.zig`), not by any test in here.
- **2026-07-18** — Security audit: five findings fixed, four documented as accepted (not
  defects) — part of the collection-wide audit. Modeled on gnark-crypto (Go+asm) /
  arkworks (Rust) / libff (C++); py_ecc = correctness oracle only (design reference, not
  a test anchor).
- **2026-07-15** — New module: BN254 / alt-bn128 curve — Parts 1-6 COMPLETE: field tower
  + G1/G2 + optimal-ate pairing + EIP-196/197 precompiles + Groth16 verifier.
