# bls12_381 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **Fix:** `kzg.loadTrustedSetup` frees the parsed setup when the allocation after it fails.
- **2026-12-22** — **BEHAVIOURAL (fix):** `scalar.Fr.reduceWide` takes a string of any length (it asserted at most 64 bytes: undefined behaviour in ReleaseFast); same scalars for the lengths that worked. `fp.Fp.fromInt` returns `error.Overflow` for a negative value and for one wider than 384 bits (an `@intCast` before).
- **2026-12-22** — **BEHAVIOURAL (fix):** `pairing.multiMillerLoop`, `millerLoop`, `pairing`, `pairingCheck` and `finalExponentiation` never trap. A `Q` on the twist but outside `G2` with a component of order 13 (the `*Unchecked` decoders and `mapToCurveG2` return such points), or off the curve, met `T == ±Q` in an addition step and there a `std.debug.assert` (undefined behaviour in ReleaseFast); now the product is `Fp12.zero` and `pairingCheck` false. `finalExponentiation(0)` is 0 (was `unreachable`). Members of `G1`/`G2` and identities give the same values as before. This is not a subgroup check: the doc comment of `pairingCheck` says what the caller owes.
- **2026-12-22** — **BREAKING (error sets) + BEHAVIOURAL:** the `kzg` helpers check their lengths with an error instead of `std.debug.assert` (undefined behaviour in ReleaseFast, e.g. an out-of-bounds read when `roots` is shorter than `values`). `fft`, `ifft`, `bitReversalPermutation` and `computeRootsOfUnity` gain `error.LengthMismatch` (new `kzg.DomainError`): lengths that differ, a length that is not a power of two, an order above `2^32`. `g1Msm` and `evaluatePolynomialInEvaluationForm` return the `error.LengthMismatch` their set already had. `reverseBits` is total (0 for `order == 0`, else `floor(log2(order))` bits). A hand-built `TrustedSetup` without the 4096 Lagrange points (committing, proving) or without `[s]G2` (verifying) is `error.UnexpectedSetupShape`. Migration: handle `error.LengthMismatch` where the four functions' errors are switched on.
- **2026-12-22** — **BEHAVIOURAL, SECURITY (fix):** A verification vector of four zero bytes from a dealer or
  a relay crashed the receiver or made it read out of bounds. Affected: tags 2026-08-15 to 2026-12-19.
  `threshold.VerificationVector.fromBytesAlloc` refuses a commitment count of 0 (`error.InvalidEncoding`).
  Four zero bytes decoded to a vector without commitments, and `groupPublicKey`/`derivePublicKeyShare` then
  read `commitments[0]` out of bounds (a panic in checked builds, undefined behaviour in ReleaseFast). Both
  are now total for a hand-built empty vector: the identity, which every verifier refuses. The length check no
  longer overflows a 32-bit `usize`, and `splitSecretKey` no longer overflows its counter at `n = 2^32 - 1`.

- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** the generic `expandXofParts` engine moved to `sha2.expandMessageXof`; `expandMessageXof`/`expandMessageXofParts` keep their signatures and bytes. The K.4/K.5 SHAKE128 engine vectors now live in sha2's tests; the K.6 and oversize-DST tests stay here.

- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation run over the code since the 2026-11-20 card (157/165, 8 eq); one new test in `src/msm.zig` (batch-affine rounds with `min_pairs = 0`). Test only.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep, wave 3: a `testkit.stackprobe` probe of the public secret entry points no probe called — `bls_sig.keyGenV4` (`src/stackprobe2_test.zig`). Clean. Test only.
- **2026-11-24** — **Faster, same results:** `msm` (`g1Msm`/`g2Msm`, KZG) accumulates each window's buckets with batch-inverted affine additions from 512 points on (Montgomery's trick: one inversion per round of pairwise bucket additions, Jacobian mixed additions for what is left): `n = 4096` 0.74x (G1) / 0.70x (G2), `n = 65536` (G1) 0.67x, in-process A/B ReleaseFast; neutral at 256. Tests: equal to the Jacobian-only accumulation for `n = 1..70` with every round forced and up to 8192, with identity points, edge scalars, repeated and negated points.
- **2026-11-24** — **Behaviour change:** `g1.Jacobian.clearCofactor` and `g2.Jacobian.clearCofactor` return `[h_eff]P` (RFC 9380 §7/§8.8, what blst's hash-to-curve, zkcrypto's `clear_cofactor` and gnark-crypto's `ClearCofactor` compute) instead of `[h]P`: still a point of `G1`/`G2` for every curve point, but a different one. Computed by the fast methods — `P + [|z|]P` for `G1` (Scott), RFC 9380 Appendix G.3's ψ chain for `G2` (Budroni-Pintore) — constant time in the point. Test: equal to the plain `[h_eff]P` on points outside the subgroup.
- **2026-11-24** — **Faster, same results:** `hashToCurveG1`/`G2` and `encodeToCurveG1`/`G2` run the isogeny maps inversion-free (Jacobian output), take SSWU's `-B'/A'` from a precomputed constant and clear the cofactor by the fast methods above: `hashToCurveG2` 0.38×, `hashToCurveG1` 0.60× (in-process A/B, ReleaseFast). Every RFC 9380 vector unchanged.
- **2026-11-24** — **Faster, same results:** `g1`/`g2` `scalarMul`/`scalarMulBytes` use a constant-time fixed 4-bit window (16-entry table, full `ctSelect` scan per nibble) instead of double-and-add-always: 256-bit scalar 0.44–0.46× in both groups (in-process A/B). Same points; the binary ladder stays as the test oracle.
- **2026-11-24** — **Faster, same results:** the Miller loop folds each line with a sparse multiply (`mulByLine`, 13 `Fp2.mul` instead of 18): 2-pair Miller loop 0.81–0.83×, 2-pair pairing check 0.88–0.93× (in-process A/B). Same raw Miller value as the dense fold (tested).
- **2026-11-24** — **Faster, same results:** `msm` (`g1Msm`/`g2Msm`, KZG) uses signed window digits (`2^(c-1)` buckets, `c` one larger, fewer windows). Tests: digit reconstruction at every window width, equality with the unsigned Pippenger.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — **Fix:** `hash_to_curve.expandMessageXof`/`expandMessageXofParts` (SHAKE-256) accept a DST over 255 bytes: it is reduced per RFC 9380 §5.3.3 (`SHAKE256("H2C-OVERSIZE-DST-" || DST, 32)`, `k = 128`) instead of reaching `std.debug.assert(dst.len <= 255)` (undefined behaviour in ReleaseFast: a truncated `@intCast` length byte). Every output for a DST of up to 255 bytes is unchanged (K.6 still passes); new tests: RFC 9380 K.4 and K.5 (SHAKE128, K.5 with a 256-byte DST) through the same engine.
- **2026-11-21** — **New:** `g1.Jacobian.scalarMulInto(p, out, s: *const Fr)` and the `g2` twin: `scalarMul` with the scalar by pointer and the product into `out`, in a burned frame (`burn.sign_burn`), the scalar's encoding wiped — for a caller multiplying by a secret nonce or blinding factor who does not burn its own frame. Added to the ReleaseFast stack probe. Additive.
- **2026-11-21** — **Behaviour change (fix):** `hash_to_curve.expandMessageXmd`/`expandMessageXmdParts` are now `sha2.expandMessageXmd` over std's `Sha256` (new dependency `sha2`). A DST over 255 bytes is reduced per RFC 9380 §5.3.3 (`SHA-256("H2C-OVERSIZE-DST-" || DST)`, as blst does) instead of reaching a `std.debug.assert` (undefined behaviour in ReleaseFast, a truncated `@intCast` length byte). Every output for a DST of up to 255 bytes is unchanged (K.1 and the J.9.1/J.10.1 suites still pass); new test: K.2's long-DST vector.
- **2026-11-20** — **New:** `Fp12.pow(exp: *const Fr)` — constant-time `Gt` exponentiation for a secret exponent (4-bit fixed window, full-table `ctSelect` scan), moved here from `tlock` and `ibe`, which each carried a copy; plus `Fp12.ctSelect` and `Fp6.ctSelect`. Tests: bitwise reference for every window digit, `base^0`/`base^1`, exponent additivity, pairing bilinearity.
- **2026-11-19** — **BEHAVIOURAL, not breaking:** `Fr.randomInto` runs its body in a burned frame (`burn.random_burn`, 8 KiB): the by-value `fromBytes` argument and the conversion temporaries it left on the dead stack (the drawn bytes and the scalar) are zeroed before it returns. New stack-probe case `Fr.randomInto` (a fake `Io` replays known bytes); without the burn it finds both images. Same values drawn.
- **2026-11-17** — `threshold.Threshold(variant, scheme)`: trusted-dealer threshold BLS for min-sig too (`threshold.MinSig`, keys and Feldman commitments in `G2`, partial and combined signatures in `G1`), Basic or ProofOfPossession; MessageAugmentation is a compile error (a share would sign its own key's bytes). The file-level `threshold.*` names are the unchanged min-pk POP instance `threshold.MinPk`. A combined min-sig signature equals `MinSigPop.sign` under the reconstructed key.
- **2026-11-16** — `keyGen` / `keyGenV4` take a `key_info` of any length: HKDF-Expand is written out so `key_info`
  streams into the HMAC. Before, a `key_info` over 254 bytes hit a `std.debug.assert` (a consumer-reachable panic, UB in
  ReleaseFast). Same keys for every length that worked before (differential test against std's HKDF).
- **2026-11-16** — `bls_sig.keyGenV4(out, ikm, key_info)`: the draft -04-compatible KeyGen (salt hashed before the first
  round), blst's default `key_gen` and EIP-2333's `HKDF_mod_r`; checked byte for byte against blst's `sk` vectors.
- **2026-11-16** — `Fr.randomInto(out, io)`: a random scalar written into the caller's slot, the drawn bytes wiped, so a
  nonce or key is never returned by value through the caller's frame.

- **2026-10-10** — tests: deterministic fuzz driver `BLS12_381_FUZZ` (testkit) over secret/public-key/signature decoders (canonical re-encode, damaged genuine encodings refused) and sign/verify, fast and distinct-message aggregation and proof of possession (flipped, wrong message/key, swapped messages refused). No change to the library code.
- **2026-10-09** — **BREAKING, HIGH: every entry point that holds a BLS secret left it on the dead
  stack.** New ReleaseFast stack probe (`stackprobe_test.zig`), 5 calls each, before → after:
  `keyGen` the IKM 10, PRK 20, OKM 30 and the key 40; the `SecretKey`/`SecretKeyShare` codecs the
  scalar 25–70; `skToPk`/`sign`/`popProve` (min-pk, min-sig, augmented) and `partialSign` the
  scalar 10; EIP-2333 the master/child/path keys 45–75 and the compressed Lamport public key (the
  child's IKM; the Lamport secret keys themselves were already wiped); `splitSecretKey` the key,
  the coefficients and a share — all now 0. Secrets in by pointer, out through an out-param
  (zeroed on error), bodies one frame down and burned (`burn.zig`):
  - `keyGen(out: *SecretKey, ikm, key_info)`; `SecretKey.fromBytes(out, *const [32]u8)`,
    `sk.toBytes(out: *[32]u8)`; `skToPk(*const SecretKey)`, `sign(*const SecretKey, msg)`,
    `popProve(*const SecretKey)` in all six suites;
  - `eip2333.deriveMasterSk(out, seed)`, `deriveChildSk(out, *const parent, index)` (`out` may
    alias `parent`), `derivePath(out, seed, path)` — intermediates never leave `out`;
  - `threshold.splitSecretKey(allocator, *const SecretKey, …)`, `partialSign(*const
    SecretKeyShare, msg)`, `SecretKeyShare.fromBytes(out, *const bytes)`, `share.toBytes(out)`.
  - `splitSecretKey` also wipes the shares before freeing them when its second allocation fails.
  - The curve arithmetic (`G1`/`G2` `scalarMul`, `msm`, `Fr`) keeps its value API: it serves public
    and secret scalars alike, and the secret entry points above burn around it. Consumers' own
    secret paths (bbs, coconut, ibe, tlock) are swept in their own modules.
- **2026-10-06** — **API ADDED, NO BEHAVIOURAL CHANGE:** `hash_to_curve.expandMessageXof` /
  `expandMessageXofParts` (RFC 9380 §5.3.2 with SHAKE-256; byte-exact against Appendix K.6 at
  0x20 and 0x80), `hash_to_curve.Expander` (`.xmd_sha256` / `.xof_shake256`),
  `hashToFieldFpPartsWith` and `hashToCurveG1PartsWith` — the `BLS12381G1_XOF:SHAKE-256_SSWU_RO_`
  suite `bbs`'s SHAKE-256 ciphersuite needs (draft-irtf-cfrg-bbs-signatures-12 Appendix A.1; same
  map, isogeny and `h_eff`). No RFC 9380 vector exists for that G1 suite; it is anchored in `bbs`,
  whose SHAKE-256 generators and `P1` (hash-to-curve outputs) reproduce draft-12 §8.3 byte-exactly.
  The existing XMD functions are unchanged wrappers over the new `…With(.xmd_sha256, …)`.
- **2026-10-06** — Scope mvp → core. **New:** all six ciphersuites of
  draft-irtf-cfrg-bls-signature-05 §4.2 through `bls_sig.Bls(variant, scheme)`
  (`scheme.zig`): min-pk and min-sig, times Basic, MessageAugmentation and
  ProofOfPossession, with the instances `MinPkBasic`, `MinPkAug`, `MinPkPop`,
  `MinSigBasic`, `MinSigAug`, `MinSigPop`. The file-level `bls_sig` names (`sign`,
  `verify`, `PublicKey`, …) are now aliases of `MinPkPop` and behave as before.
  **New:** `verifyBatch` (random-linear-combination batch verification of independent
  signatures, every suite); `eip2333` (`deriveMasterSk`, `deriveChildSk`,
  `derivePath`, `parsePath`); `msm` (`g1Msm`, `g2Msm`, Pippenger, public data only —
  `kzg.g1Msm` delegates to it); `hash_to_curve.hashToCurveG{1,2}Parts` and the
  `…Parts` variants of `expandMessageXmd`/`hashToFieldFp{,2}` (hash a message given as
  parts without concatenating). Evidence: all six suites byte-exact against blst run as
  a black box (`tools/blst-vectors`), `keyGen` against blst's `key_gen_v5` (its first
  KAT; blst's default `key_gen` is the draft -04 variant), live drand beacons for both
  Basic layouts, EIP-2333 against the EIP and blst. Mutation run over the new code:
  32 of 36 killed, 4 equivalent.
- **2026-10-05** — Mutation run: 39 of 43 killed, 4 equivalent; 8 tests added
  and 1 extended (infinity encodings of `G1`/`G2`, on-curve refusal of the
  uncompressed decoders, `eqlPoints` on the identity, `Fp.fromInt(p)`,
  identity key + identity proof in `popVerify`, a Python-recomputed KeyGen
  vector, trailing bytes after a verification vector). No code change.
- **2026-10-03** — **BREAKING (behaviour): the point decoders check subgroup
  membership.** `g1`/`g2` `fromBytesCompressed`/`fromBytesUncompressed` now
  return `error.NotInSubgroup` for an on-curve point outside `G1`/`G2`; the
  old behaviour is `fromBytes*Unchecked`, for bytes the caller already trusts.
  The signatures did not change, so a caller that relied on decoding a
  non-member gets the error at run time, not at compile time. `bls_sig`,
  `threshold` (`PublicKeyShare`, `PartialSignature`, `VerificationVector`) and
  `kzg` inherit the check; `kzg` keeps `PointNotInSubgroup` and decodes a
  commitment once instead of twice. Reason: coconut forgot the separate check
  and accepted a cofactor-order credential (relation audit).
- **2026-10-02** — **`Fr` is constant-time now: `montint.Field` replaces
  `std.crypto.ff`.** ctgrind showed ff's `montgomeryMul` branching on its
  extra-reduction bit and its secret-exponent pow on the exponent windows in
  ReleaseFast, so `Fr.mul`/`square`/`pow` over a secret key, share or blinding
  scalar leaked — while SPEC said the secret paths touch `sk` only through
  "constant-time" `Fr` arithmetic (the module's ctgrind pattern left `ff.zig`
  out, so its rows could not see it). API unchanged; the field is now `v`, not
  `fe` (no caller outside the module used it). New dependency: `montint`.
- **2026-10-02** — **The scalar-multiplication ladders are branch-free now.**
  `Fp.ctSelect`'s mask had no `blackBox`, and once inlined into
  `G1`/`G2.scalarMulBytes` LLVM turned the select into a conditional jump on the
  scalar bit (ctgrind, ReleaseFast) — `skToPk`, `sign`, `popProve`, threshold
  shares, every consumer's secret multiplication. `Fp2.isZero` short-circuited
  (`and`) inside `G2.add`'s identity checks; now one accumulator. ctgrind
  `g1_scalarmul` 5 → 2, `g2_scalarmul` 8 → 2 (the result's `toAffine`). The
  consumer rows (bbs, coconut, ibe, tlock) rose: the old branch had dropped the
  taint, so their downstream contexts were invisible — see
  `scripts/checks/ctgrind-expected.tsv`.

- **2026-09-16** — **NO API CHANGE, NO BEHAVIOURAL CHANGE + ⚠ large performance change:** A1 `drand` F4. The Miller loop kept its accumulator `T` in AFFINE coordinates and computed the slope `λ` explicitly, paying one `Fp2.inv` per step per pair — and `Fp.inv` is Fermat's `a^(p-2)`, a full 381-bit exponentiation. Measured on `drand`'s 2-pair beacon check (ReleaseFast, process CPU time): **136 inversions at 42.8 µs = 5.82 ms of a 10.01 ms verification**, 78 % of the Miller loop. `T` is now `g2.Jacobian` — this module's own audited, complete group law, reused rather than a second copy — and each step multiplies its line through by the factor that clears the denominators (`2YZ³` doubling, `Z·h` addition), so no step inverts. That is free for the same reason the twisted-image evaluation's `w^3` factor always was, in a stronger form: the final exponentiation's easy part raises to `p^6−1` and `Frobenius^6` fixes `Fp6` — hence `Fp2` — elementwise, so `c^(p^6−1) = 1` for every `c ∈ Fp6*`. A new test pins that lemma, with a control (squaring the raw Miller value DOES change the pairing) so it cannot pass by the final exponentiation collapsing everything. ⚠ A `w`-component factor is NOT a valid control — it is killed too, because `p^2+1` is even. **7 interleaved paired reps, both arms in one binary: `multiMillerLoop` (2 pairs) 6.92 → 1.94 ms (3.6×), `drand.verifyRoundPoints` 9.27 → 4.28 ms (2.17×)**, new faster in 7/7 with non-overlapping ranges. The pairing VALUES are unchanged: the byte-exact `e(G1, G2)` KAT did not move, and a new randomized differential runs 12 random point pairs through both the retained affine reference (`millerLoopAffineRef`, test-only — the same role `subgroupCheckByOrder` plays for the subgroup checks) and the new steps. Raw Miller values DO differ, by the `Fp2` scale factor, by design. 220/220 tests in ReleaseFast and ReleaseSafe (was 218/218), consumers green: `drand` 61/61, `tlock` 36/36, `poseidon` 65/65, `coconut` 26/26, `ibe` 45/45, `bbs` 45/46 (1 unrelated skip). No ctgrind re-pin this time — the rows pin `fp.zig`/`fp2.zig`/`g1.zig`/`g2.zig`/`scalar.zig`, and this change is confined to `pairing.zig`.

- **2026-09-15** — **BEHAVIOURAL (stricter only on invalid input) + ⚠ large performance change:** A1 `drand` F4. `g1.Jacobian.subgroupCheck` and `g2.Jacobian.subgroupCheck` no longer compute `[r]P == O`; they check the curve equation and then the endomorphism membership tests `φ(P) == [−x²]P` (`G1`) and `ψ(P) == [x]P` (`G2`, untwist-Frobenius-twist) — Scott, ePrint 2021/1130 §6/§4; proof and conditions from El Housni–Guillevic–Piellard, ePrint 2022/352 §4.3 Propositions 4/5, whose gcd conditions the new "F4 subgroup" tests re-derive for this curve. ReleaseFast, 7 interleaved reps: `G1` **0.774 → 0.123 ms**, `G2` **2.41 → 0.175 ms**; `drand.verifyRoundPoints` 10.34 → 9.72 ms median. Verdicts are unchanged for every point ON the curve (differential tests against the kept reference `[r]P == O` over members, random non-members, `[r]R` torsion, points of order 3/11/13/23, RFC 9380's pre-`clear_cofactor` `Q0/Q1`, and 60 live drand signatures); the one difference is deliberate: an OFF-curve point of order `r` — e.g. the image `(a²x, a³y)` of a member on an isomorphic curve — used to pass and is now refused. Every decoder already required `isOnCurve`, so only a caller that builds a raw `Affine` sees it. `kzg`'s trusted-setup loader now uses `subgroupCheck` for `G1` (faster than its own variable-time `[r]P`, which stays as a test reference). `scalarMulBytes`/`scalarMul` (the secret-scalar engine) are untouched; `g1.zig`/`g2.zig` digests changed, so the ctgrind rows `g1_scalarmul`/`g2_scalarmul` need a re-pin.


- **2026-09-09** — `NOTICE` becomes a third-party attribution instead of a provenance note,
  for the 807 177-byte `data/trusted_setup.txt` and the KZG vectors reproduced from
  `ethereum/c-kzg-4844` (Apache-2.0). The existing argument that ceremony output is
  public-domain data is not withdrawn and may well be right — but the file arrives from an
  Apache-2.0 repository whose LICENSE is what a recipient finds, and one copy of a permissive
  licence is cheaper than the argument. Apache-2.0 reproduced in full per §4(a); §4(b) records
  that the setup file is byte-identical to upstream and unmodified.

- **2026-08-18** — Portability fix (`check-portable`), three sites:
  - `computeRootsOfUnity`'s `std.debug.assert(order <= (@as(usize, 1) << 32))` failed to
    compile on a 32-bit target: the `32` shift doesn't fit `Log2Int(usize)` (`u5`) there.
    The `2^32` bound is a property of BLS12-381's `Fr` group order (its largest
    power-of-two root of unity), not of the host pointer width, so compared in fixed-width
    `u64` instead of `usize`. Compile-only, identical semantics — the assert is a debug
    invariant check, and on a 32-bit target `order: usize` can never exceed `2^32 - 1`
    anyway, so the comparison stays trivially true there exactly as it always was.
  - `scalarWindowDigit`'s `digit |= bit << @as(u6, @intCast(i))` and `g1Msm`'s
    `n_buckets = (@as(usize, 1) << @as(u6, @intCast(c))) - 1` both hardcoded the
    shift-amount cast to `u6` while shifting a genuine `usize` (`digit`, a window value;
    `n_buckets`, a bucket-array length). Retyped both casts to
    `std.math.Log2Int(usize)` — the values actually shifted are memory-sized quantities,
    so the shift type should track the target rather than hardcode 64-bit width; `i` and
    `c` here are both small (`c = msmWindowBits(...)` tops out at 8), well inside `u5`.
    Compile-only, identical semantics on every target that already builds.
  Verified: `zig build portable-bls12_381` — the `u5`/`u6` diagnostics these fixes
  targeted are gone; one unrelated wasi-surface failure remains (`std.Thread.spawn`
  under single-threaded wasm32, reached via `loadTrustedSetup`) — out of scope for this
  fix. `zig build test-bls12_381 --summary all` still 209/209 (ReleaseSafe, heavy
  module).
- **2026-08-12** — `scalar.Fr.random` draws through the new `entropy` module
  (`entropy.fill`, i.e. `std.Io.randomSecure`) instead of `io.random`. Not
  breaking: `fill` returns `void`, so the signature still reads
  `random(io: std.Io) Fr` and no caller changed. `std.Io.random` is a
  CSPRNG whose contract permits a silent fallback to a weaker seed
  (`std/Io.zig:2462`) and the default `Io.Threaded` takes it, seeding from
  pid + wall clock + an ASLR pointer. This is not an abstract concern for a
  field element: `ibe.Scheme.setup` mints its **master secret key** from
  this exact call, so a degraded seed forfeits every identity key that
  authority will ever issue. The rejection-sampling loop is unchanged; only
  the source of each candidate is.
  ⚠ Not covered: the sibling `fp.Fp.random` and the other generic field /
  group primitives still use `io.random`. They were left deliberately —
  they are general-purpose arithmetic helpers with no secret-bearing caller
  in this repo, and `Fr.random` was migrated because it has one.
- **2026-07-18** — Security audit: five findings fixed, four documented as accepted (not
  defects) — part of the collection-wide audit. Byte-exact against RFC 9380's published
  test vectors.
