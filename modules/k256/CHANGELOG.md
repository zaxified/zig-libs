# k256 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-11** — **Faster, same results:** `Secp256k1.mulMultiBasePublic` (the Straus multi-base multiply) takes a scalar below 2^128 as one half-length wNAF string (`s + 0·λ`) instead of GLV-splitting it; the lattice split rounded about half of such scalars into two ~128-bit halves. Helps bip340's 128-bit batch randomizers (`verifyBatchLifted` ~−13 %). Public scalars only; `splitToSignedHalves` (the oracle of the constant-time `splitCt`) is unchanged. Tests: the split test and the multi-base differential now include 128-bit scalars.
- **2026-12-10** — **Faster, same results (O4):** `Secp256k1.mul` (secret scalar, the ECDH path of `sphinx`, `bolt8`, …) runs the GLV endomorphism: a constant-time split of the scalar into two ~128-bit halves (`splitCt`), then the same w = 4 signed-digit recoding and masked gather over `(1..8)·P` and its `λ` image — half the doublings (new `Secp256k1.mulGlvWithTable`; `mulWithTable` stays as its oracle). ECDSA verify inverts `s` with the new variable-time `scalar.invertPublic` (the field's safegcd, now generic as `field.Safegcd62`, over `n` with libsecp256k1's limbs) and compares `x(R) mod n` with `r` projectively, without a field inversion; `recoverPubkey` inverts the public `r` the same way. G's verify table is wNAF width 12 (was 10; 128 KiB .rodata, was 32 KiB). New comparative bench `zig build bench-k256` against libsecp256k1 v0.8.0 (pubkey, ECDSA sign/verify/recover, ECDH; interop and byte-equal RFC 6979 signatures first). Shield, ours/libsecp256k1: ECDH 1.87× → 1.26×, ECDSA verify 1.10× → 0.99×, recovery 1.09× → 1.02×, BIP340 verify 1.00× → 0.97×. ctgrind: k256 and its nine dependents' counts unchanged in both lanes (k256 source digests and the `mul` output pin re-pinned — another projective representative of the same point); stack probe green.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 delta mutation run (`modinv`, blinded signing, recovery).
- **2026-11-24** — **Faster, same results:** new `scalar.invert(s)`, a constant-time safegcd inverse mod `n` (the new generic `modinv.zig`, Bernstein–Yang divsteps), ≈ 2.4 µs against ≈ 20–40 µs for std's `Scalar.invert` (in-process A/B, ReleaseFast); ECDSA sign, verify and recovery use it. The scalar type is still std's, so std's method keeps working and is unchanged. Results identical (differential against std on edge and random scalars); ctgrind k256 counts unchanged, digests re-pinned.
- **2026-11-23** — **Fix + changed (unreleased API, new on 2026-11-21):** `Blinding.fromSeedInto` ran with no dead-stack burn and left the seed, `b` and `f` below its frame (new testkit probe `src/stackprobe2_test.zig`: 12 needles, 439..692 B deep, before the fix). It now runs one frame down under `blinding_stack_burn` (8 KiB). `Blinding.fromSeed(seed) Blinding` (the state through a result slot) is gone; `Blinding.random(out: *Blinding, io)` replaces `random(io) Blinding`. Never in a tag. ctgrind counts unchanged (`combblind`/`signblind`/`ecdsablind` 1/11/10), source digests re-pinned.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — New blinding of the fixed-base multiply, libsecp256k1's `secp256k1_context_randomize`: `k256.Blinding` (`fromSeed(?*const [32]u8)`, `fromSeedInto`, `random(io)`, `wipe`), `Secp256k1.combMulBaseBlinded(&blinding, s, endian)` (the comb on `s − b`, a rescaled first entry, `b·G` added back), `sign.bip340SignBlinded` and `ecdsa_recover.signBlinded`. Same points and signatures as the unblinded calls; ctgrind rows `combblind`/`signblind`/`ecdsablind` read the unblinded counts; the stack probe covers them. Additive: every existing call is unchanged. `Secp256k1.mul`'s scalar copy moved into an inline helper so a test can see its wipe (same code).
- **2026-11-18** — **NO CONSUMER-VISIBLE CHANGE:** constant-time: on baseline x86-64 (`-mcpu=x86_64`) LLVM compiled the closing `rejectIdentity` of the variable-base `mul` (`mulWithTable`) into two jumps instead of one (ctgrind `mul` 2 in-file instead of the pinned 1; also +1 in bolt8 `dh`/`act3` and +2 in sphinx `construct`). It now uses `rejectIdentityOneBranch`, as the comb already did; the verdict is the public identity outcome. Native counts unchanged, results bit-identical. ctgrind source digests re-pinned. Delta mutant (the plain form back) killed by the portable ctgrind run.
- **2026-11-14** — **TESTS ONLY (no code change):** mutation re-run over the production code changed since the 2026-10-08 audit asked for 13 new tests: `normalize`'s second fold, `reduceLimbsLazy`'s carry into limb 1, `Fe.isZero`/`equivalent` over all four limbs, `safegcd.updateDe`'s (−2p, p) range invariant, `divsteps59` against a textbook divstep from δ = 1/2 (zeta and the scaled matrix), every identity encoding through `rejectIdentity`/`affineCoordinates*`/`fromAffineCoordinates`, `mulInto` zeroing `out`, the public multiplies' identity results and inputs, the exact-limbs G dispatch of `mulDoubleBasePublic`, `F.isZero` per limb, `splitToSignedHalves` reduction and zero, and `ecdsa_recover` refusing r = 0 and s = 0 through the signing seam.
- **2026-11-13** — **NO CONSUMER-VISIBLE CHANGE** (same results, faster): the variable-time double-base multiply (`mulDoubleBasePublic` with `basePoint`, `mulMultiBasePublic`; `ecmult.zig`) now works on WEAK field elements — values `< 2^256`, not reduced below `p` between operations: add/sub/mulSmall fold only the carry out of 2^256, and its multiply (`field.mulWeak`/`sqWeak`) stops after the two Solinas folds instead of the canonicalising four-limb select; branch-free (the rare second folds are masked, zero tests are one verdict), public data only. Doubling switched from dbl-2009-l (2M + 5S, eleven additions) to libsecp256k1's `gej_double` (3M + 4S, six additions and one halving). BIP340 verify 41.4–41.8 → 35.4–35.6 µs (`zig build bench-bip340`, 0.99–1.01× libsecp256k1 v0.8.0, was 1.12–1.16×); batch verify ~40.8 → ~39 µs per signature. The constant-time paths (`Fe`, `mul`, comb, sign) are unchanged: `reduceLimbs` was split into `foldLimbs` + finish without changing what it computes. ctgrind: k256 rows unchanged (source pins re-pinned); `adaptor/presign`, whose self-check runs this multiply on secret-derived values, reads 80 within its `<=90` bound. New test: the weak ops against integer arithmetic mod p on edges that reach every rare branch.
- **2026-11-13** — docs: SPEC notes for the safegcd `invert`, the limb multiply, the w = 6 affine comb, and the verify gap still open (lazy reduction, G window, multiply instruction count). No code change.
- **2026-11-13** — **PERF (verify):** `ecmult.splitToSignedHalves` (the GLV split under every variable-time multiply) computes both halves over the integers from the lattice basis (`splitInteger`: `k2 = −c1·b1 − c2·b2`, `k1 = k − c1·a1 − c2·a2`) instead of through std's Montgomery scalar field; tested equal to the old route on edges and 4 000 random scalars, plus reconstruction. `wnafDigits` skips each run of zero bits in one shift. `scalar.glv_g1`/`glv_g2` are `pub` for it. The ctgrind harness doc and `ctgrind-expected.tsv` carry the re-measured pins of this wave (counts unchanged).
- **2026-11-13** — **PERF (field multiply):** `Fe.mul`/`Fe.sq` run a limb-level Zig form of the same schoolbook product + two-fold Solinas reduction (`mulLimbs`/`sqLimbs`, `u128` products) and are `inline`, instead of dispatching to the amd64 asm block, whose `memory` clobber and fixed registers spilled every neighbouring field element. Measured (`zig build bench-bip340`): BIP340 verify 52.8 → 41.9 µs. Branch-free like the asm (one laundered mask select); pinned to the portable reduction by a new differential (edges incl. the fold-2 carry, 100 000 random pairs). The asm core stays, with its differential, but is no longer dispatched; non-x86 targets get the limb form too.
- **2026-11-13** — **PERF (constant-time k·G) + BREAKING (minor):** `combMulBase` is now `p256`'s fixed-base layout: w = 6, an AFFINE table (`43 · 32 · 64 B = 88 KiB` of `.rodata`, was 49 KiB projective w = 4), a Jacobian accumulator with the incomplete constant-time mixed addition on windows 0..41 (exceptional inputs ruled out by the window bound, proof at `combMulBaseWithTable`) and the complete RCB mixed addition (new `Secp256k1.addMixed`, algorithm 8) on the top window — 43 additions instead of 65. `CombTable` is now `[43][32]AffineCoordinates` (only `combMulBaseWithTable`'s positive-control test passes one). The endpoint check is `rejectIdentityOneBranch` (one jump; the plain form compiled to two after the rewrite). ctgrind: comb 1, sign 11, ecdsa 10 in-file, as before; the comb row's output pin changed (another projective representative of the same point). With the inversion change: bip340 keypair 27.3 → ~14 µs.
- **2026-11-13** — **PERF (constant-time inversion):** `Fe.invert` is now libsecp256k1's constant-time safegcd (`secp256k1_modinv64`: a fixed 10 × 59 divsteps, masks laundered through `blackBox`) instead of the Fermat addition chain (kept as `invertChain`, the test oracle beside `powConst`). `affineCoordinates` on every secret path (key derivation, signing) pays it; ctgrind rows unchanged (field 0, mul 1, comb 1, sign 11, ecdsa 10 in-file). Same results for every input, `invert(0) == 0`. No API change.
- **2026-10-19** — **BREAKING (minor) + FIX (secrets on the dead stack, ReleaseSmall):** `Secp256k1.combMulBase` is now an `inline fn`. In ReleaseSmall it was not inlined, so the by-value scalar was a copy in the CALLER's frame, above the burn (`stackprobe_test.zig`: BE=5 of 5 at 127 B; pre-existing, same on Zig 0.16). Inlined, the copy is the zeroed local inside the caller. Consumer-visible only if you take `combMulBase` as a function value (an `inline fn` has no runtime address): wrap it in a plain `fn`, as `ecdsa_recover.sign` now does (`combMulBaseCommit`). No repo caller did. k256 ReleaseSmall: 82 pass, 5 skip (was 1 fail).
- **2026-10-19** — **FIX (secrets on the dead stack, Zig 0.17 ReleaseFast):** `combMulBase` left the big-endian secret scalar in its caller's frame on every call (`stackprobe_test.zig`: BE=5 of 5, 111 B below the region top; bip32 `neuter` the same). Zig 0.17 passes a by-value `[32]u8` to a non-inline function by reference to a copy in the calling frame (0.16: in four GPRs), so the copy made for `combMulBaseInner` sat above the burned region. `combMulBase` and `mul` now copy the scalar into a local they zero and pass it down by pointer; the inner bodies take `*const [32]u8`. No API change.
- **2026-10-18** — Ported to Zig 0.17.0: `Fe.field_order` added (std `Ecdsa` reads `Curve.Fe.field_order`, comptime_int); tests: `Endomorphism` spelling, std identity point built directly (std rejects (0,0) in `fromAffineCoordinates`).
- **2026-10-10** — tests: deterministic fuzz driver `K256_FUZZ` (testkit) over `fromSec1` (canonical re-encode), `Fe.fromBytes` (accepted exactly below p), a differential between mulPublic/mulPublicDoubleAdd/mulPublicGlv/combMulBase, and ECDSA (with pubkey recovery) and BIP-340 sign/verify (flipped signature, digest/message, wrong key refused). No change to the library code.
- **2026-10-08** — **BREAKING + FIX (secrets in the caller's frame):** the dead-stack probe (`src/stackprobe_test.zig`) moved to the direct-region
  engine (p256's, 2026-10-08): the call runs under a `PAD`-deep shim, the region is painted and read
  through a pointer, callee-saved registers are scrubbed first. The old "claim an uninitialised
  buffer" engine could not see the top ~250–450 B of the call — the caller's and the wrappers'
  frames. It found the key in the
  caller's frame after `ecdsa_recover.sign` and `sign.bip340Sign` (by-value argument) and the scalar
  after `Secp256k1.mul`. `ecdsa_recover.sign(privkey: *const [32]u8, …)` and
  `sign.bip340Sign(secret_key: *const [32]u8, …)` take the key by pointer (the burned bodies make
  their own copy); `Secp256k1.mul` keeps std's curve shape and gets an additive twin,
  `Secp256k1.mulInto(p, out, s: *const, endian)`. 0 residues after.
- **2026-10-08** — **FIX (secrets on the dead stack):** the dead-stack burn's buffer is now
  16-aligned instead of the vector type's natural 32. At 32 the burn's frame was realigned, and
  the up to 56 bytes between its saved frame pointer and the buffer — the top of the frame the
  burned body had used — stayed unzeroed (found by `threshold_ecdsa`'s stack probe: half of a
  secret survived there). No API change.
- **2026-10-08** — **NO CONSUMER-VISIBLE CHANGE (speed):** every dead-stack burn (`ecdsa_recover.sign`,
  `sign.bip340Sign`, `mul`, `combMulBase`) zeroes with volatile 32-byte vector stores instead of
  `secureZero` (a volatile byte memset, ~3 B/ns without libc). Measured: ECDSA sign −5.6 %,
  BIP340 sign −9 %, `mul` −7 % (SPEC § "Secret residue on the dead stack").
- **2026-10-08** — **FIX (secret on the dead stack; NO API CHANGE):** `Secp256k1.combMulBase`
  left the little-endian image of its SECRET scalar on the dead stack once per call — under
  every public-key derivation built on it (bip32, taproot, frost, dkg). It now runs one frame
  down and zeroes 8 KiB at that depth (~0.3 µs), like `mul`; a new ReleaseFast stack probe
  covers it.
- **2026-10-08** — **FIX (secret on the dead stack; NO API CHANGE):** `sign.bip340Sign` (the
  README's Schnorr example) left the effective scalar `d` and the nonce `k'` on the dead stack —
  a nonce next to its signature is the private key. It now runs one frame down and zeroes
  16 KiB at that depth, like `ecdsa_recover.sign`; the ReleaseFast stack probe covers it.
- **2026-10-07** — **NEW API:** `Fe.invertPublic` (VARIABLE-TIME safegcd inversion for public
  values; Bernstein–Yang divsteps in libsecp256k1's `modinv64_var` form, signed 62-bit limbs)
  and `Secp256k1.affineCoordinatesPublic` on top of it. The verifiers (`bip340Verify`,
  `ecdsaVerify`, and `bip340.verify`) convert `s·G − e·P` with it: bench-bip340 verify 59.2 →
  53.2 µs (1.57× libsecp256k1), sign 96.8 → 90.1 µs (3.99×, its self-check verifies). Held by
  equality with `invert` on edge elements and `a·a⁻¹ = 1` on 30,000 random/sparse/near-p
  values (ReleaseSafe count), `p⁻¹ mod 2^62` equal to libsecp's constant, and
  `affineCoordinatesPublic == affineCoordinates` incl. the identity.
- **2026-10-07** — **NEW API:** `Secp256k1.mulMultiBasePublic(g_s, points, scalars, endian)`,
  VARIABLE-TIME `g_s·G + Σ s_i·P_i` for public data: `ecmult`'s Straus core generalised to up
  to `ecmult.multi_max_points` (16) bases per pass — every point's odd-multiple table brought
  into one common frame `S = Π s_j` by prefix/suffix products (no inversion), one doubling
  chain, G once — chunked beyond that. `mulDoubleBasePublic`'s G path is now its one-point
  case. Held by a differential vs a per-term double-and-add sum (1–16 random points, z ≠ 1,
  duplicates; 37 points across three chunks), exact cancellations and a BIP340-shaped
  relation summing to O. First consumer: `bip340.verifyBatch`.
- **2026-10-07** — **NO CONSUMER-VISIBLE CHANGE (same values, faster):** `mulDoubleBasePublic`
  with `basePoint` as one base (every BIP340/ECDSA/adaptor verifier) runs the new
  `ecmult.zig`: Jacobian coordinates with incomplete formulas (public data only), mixed
  additions against P's odd multiples brought to one common Z, and a comptime affine
  G/φ(G) table at wNAF width 10 (32 KiB .rodata). bench-bip340 verify 74.0 → 59.2 µs
  (2.20 → 1.76× libsecp256k1). GLV split/wNAF moved from `group.zig` into `ecmult.zig`
  (wNAF now generic in its width). Held by a differential vs the double-and-add oracle
  and std (random, 23 edge scalars × G/−G/2G/φ(G)/projective, exact cancellations to the
  identity) and a corrupted-table negative control; ctgrind counts unchanged, digests
  re-pinned.
- **2026-10-07** — **NO CONSUMER-VISIBLE CHANGE (same values, faster):** `Fe.invert` and
  `Fe.sqrt` use the run-of-ones addition chain (255 S + 15 M / 253 S + 13 M, libsecp256k1's
  chain) instead of square-and-multiply over the whole exponent; the amd64 field core finishes
  its Solinas reduction with ONE conditional subtraction after fold 2 (the value is then
  `< 2^256 + 2^67 < 2p`) instead of two more `c·carry` folds plus a separate canonicalise.
  bench-bip340, same host: verify 87.7 → 74.0 µs (2.62 → 2.20× libsecp256k1), sign 164 →
  140 µs, keypair 33.0 → 27.1 µs. Held by the tests vs std, a new chain-vs-`powConst` test on
  edge elements, the asm edge differential (whose `(p−1)²` reaches the CF2 = 1 case: a mutant
  dropping it FAILS), and ctgrind: counts unchanged (field 0), digests re-pinned. The k256
  micro-bench row "field sq" now says "sq+mul", which is what it always timed.
- **2026-10-07** — **NO CONSUMER-VISIBLE CHANGE (same values, faster):** `Fe.add` reduces
  with two carry chains and one masked select instead of the general `normalize` (three chains,
  two selects), and the curve formulas' `3b = 21` multiple is one `Fe.mulSmall(21)` (256×64
  product + one fold) instead of four adds. Measured, same host, A/B interleaved: BIP340 verify
  107 → 85 µs, sign 195 → 155 µs; comb `k·G` 34 → 23 µs. Per-limb `@addWithOverflow` chains
  were tried first and were 30 % SLOWER (LLVM emits setc/or, not adc) — `add` stays on `u256`.
  Held by the module's tests vs std, a 5,000,000-case random+edge differential of
  add/sub/dbl/mulSmall vs `u512` (negative control fails), and ctgrind: in-file counts and
  output pins unchanged, source digests re-pinned. New `Fe.mulSmall(a, comptime k)` (k < 32).
- **2026-10-05** — Tests: first dated mutation run (62 mutants, 47 killed, 15 equivalent or
  unobservable; `SPEC.md` § "Mutation run 2026-10-05"). No defect; 5 new tests close the 7 test
  gaps it found — `ecdsaVerify` refuses the `00` (infinity) public key even for a pair that
  solves the key-free equation, `mulDoubleBasePublic` refuses an identity base, `fromSec1`
  refuses trailing bytes and the hybrid `06`/`07` tags, `sign` refuses keys 0 and `≥ n`,
  `recoverPubkey` refuses recid bit 1 with `r + n ≥ p`. No source change.

- **2026-09-15** — **NO API CHANGE (secret hygiene), re-audit of F5:**
  `Secp256k1.mul` — the constant-time ECDH multiply (`sphinx`, `bolt8`,
  `bolt3`, `frost`) — left the u256 image of its SECRET scalar on the dead
  stack twice per call at ReleaseFast after the windowed rewrite (the ladder
  before it: once). The copies are compiler-made temporaries of the recoding,
  not a named local: zeroing `k` itself changed nothing (measured). `mul` now
  runs in a `noinline` `mulInner` and zeroes 16 KiB at that depth, the shape
  `ecdsa_recover.sign` uses (G2). New probe in `src/stackprobe_test.zig`
  ("A1 R1"): 10 copies over 5 calls before → 0 after; with the burn call
  removed 10 again (the call tree dirties 2 744 B). Cost, interleaved A/B in
  one process against the tree without the burn (ReleaseFast, 9 rounds × 1000):
  127.5 vs 124.2 µs median, per-round ratio 1.025 [0.925 .. 1.058] — inside
  the spread. The ctgrind harness's
  `mul` target now multiplies a point decoded at run time instead of the
  comptime base point, which let LLVM fold the per-call table (A1 R2).
- **2026-09-15** — **BEHAVIOURAL (a case no real nonce reaches):**
  `ecdsa_recover.sign` now derives `r = x(R) mod n`, as ECDSA and std's signer
  do. It used `Scalar.fromBytes(x(R))`, which rejects `x ≥ n`, so a nonce with
  `R.x` in `[n, p)` (probability ~2^-128) returned `error.InvalidNonce`
  instead of a signature, and the recovery-id bit-1 line after it was dead
  (A1 G7). Every signature with `R.x < n` — all of them in practice, the
  BOLT#11 anchor included — is byte-identical. New tests pin recid bit 1 on
  both sides: `recoverPubkey` on a genuine `R.x ≥ n` signature built from
  public values and verified by std's ECDSA verifier (both parities, plus the
  `r + n ≥ p` refusal), and `sign` through a comptime commitment parameter of
  its inner function that the test uses to inject such an `R`.
- **2026-09-15** — **PERFORMANCE, same results; API addition:** `Secp256k1.mul`
  (constant-time, secret scalar, arbitrary point — the ECDH path of `sphinx`,
  `bolt8`, `bolt3`, `frost`) is now a 65-window signed-digit multiply over a
  per-call table of `(1..8)·P` instead of a 256-bit ladder (A1 F5, under
  DECISIONS P5). Results are identical at the affine level, error for error;
  the projective `(X:Y:Z)` of a returned point differs, which no in-repo
  consumer reads. Interleaved A/B, ReleaseFast: **1.80× faster than the
  ladder** (114.7 vs 203.6 µs median), **2.26× faster than std**. New public
  names: `mulLadder` (the previous ladder, kept as the differential oracle),
  `mulWithTable` and `varBaseTable`/`VarBaseTable` (the seam its positive
  control uses). `combMulBaseWithTable`'s recoding and masked gather moved into
  the shared `signedDigit`/`gatherSigned` helpers; its ctgrind row is
  unchanged at 7/1.
- **2026-09-15** — **NO API CHANGE, secret hygiene:** `ecdsa_recover.sign` now
  zeroes 16 KiB of the stack its signing computation used before it returns
  (A1 G2, MED). Measured with the new `src/stackprobe_test.zig` (ReleaseFast):
  the RFC 6979 nonce survived on the dead stack six times per signature — `k`
  big-endian ×1, the scalar field's Montgomery image of `k` ×3, of `k⁻¹` ×1,
  of `d` ×1 — all compiler-made copies inside by-value callees that no named
  `secureZero` can reach; nonce plus published signature is the private key.
  After: 0 in every representation over 5 repeats, with the probe's positive
  control still finding a parked nonce. The probe asserts that and runs in the
  ReleaseFast lane (it skips in Debug and ReleaseSafe, where `undefined` is
  filled and the scan is blind — its positive control is what showed that).
- **2026-09-15** — **API addition, no behaviour change:** new `sign.ecdsaVerifyPrehashed(pubkey_sec1,
  digest, sig_rs)` — `ecdsaVerify`'s exact arithmetic, factored out to take an
  already-computed 32-byte digest instead of hashing a message internally.
  `ecdsaVerify` itself is now `Sha256.hash(msg)` + a call to this. A1 G4 (perf
  pass, round-2 decision Q4, `k256` G4 × `bitcoinscript`, both sides one
  commit): `bitcoinscript/src/sigcheck.zig` carried a byte-for-byte copy of
  this exact arithmetic (its own `reduceToScalar` + `ecdsaVerifyDigest`)
  because Bitcoin's OP_CHECKSIG digest is already-hashed and calling
  `ecdsaVerify` on it would hash a third time. It now calls
  `k256.sign.ecdsaVerifyPrehashed` instead — a fix to the verify core (e.g.
  a future Wycheproof-anchored `r`/`s ≥ n` guard, G3) no longer has to be
  made in two places.
- **2026-09-11** — **BREAKING:** `Fe`'s backing field renamed `limbs` ->
  `_limbs` (audit F8, LOW). The old name was a plain public struct member,
  so any code could construct `Fe{ .limbs = raw }` and bypass every
  canonicalizing constructor (`fromBytes`, `fromInt`, arithmetic ops),
  silently violating `Fe`'s own documented invariant ("always canonical
  between operations") — measured: `isZero()`/`isOdd()` gave the wrong
  answer for a raw, non-canonical value. Zig has no field-level privacy, so
  this is the same leading-underscore "internal, don't construct directly"
  convention already used elsewhere in this repo, not a compiler-enforced
  guarantee — but it does mean any code (in or out of this repo) spelling
  `Fe{ .limbs = ... }` will now fail to compile. No in-repo consumer of the
  11 that depend on this module ever touched the field directly (verified
  by grep, before and after); all 11 re-run green.

- **2026-09-09** — Licensing: added `NOTICE` (kind `third-party attribution`). No code changed,
  but a source comment was corrected. This module reproduces two bodies of published values and
  had a record for neither: BIP340's own test vectors (`src/kat_vectors.zig`, BSD-2-Clause,
  author Pieter Wuille) and BOLT#11's first worked example (`src/ecdsa_recover.zig`'s
  `spec_privkey`/`spec_node_id`/`spec_hash`/`spec_r`/`spec_s`, `lightning/bolts`, CC-BY 4.0).
  The only statement about the first was a `see ../../NOTICE` that resolved to a file which has
  never existed. ⛔ The second was described in-source as "a test oracle under NOTICE policy §0";
  it is not — §0's carve-out is for a program that was RUN, and it says explicitly that numbers
  read out of an upstream source file are reproduced data. That reading also put this module on
  the opposite side of `lnwire`'s and `lninvoice`'s answer about the identical upstream. Both
  licences are now reproduced or linked as their terms require, and the comment says so.
- **2026-09-08** — Test-only follow-up to the 2026-09-07 entry below, which
  fixed one knob per harness and left a second one dead. `fuzzFromSec1`'s tag
  selector has a `4 =>` branch that draws an ARBITRARY octet with
  `smith.value(u8)`, and no seed carried the word that draw reads — so it read
  an exhausted input and returned the range minimum, `0x00`, on every replay.
  The seed labelled "an arbitrary tag octet" was therefore byte-identical in
  effect to the `tag == 0` seed beside it, while the guard test recorded the
  branch as taken, because `tags_seen[4]` says the branch RAN and says nothing
  about what it drew. Two seeds now carry that word (`0x99`, and `0x02` over a
  body that matches it), and the guard pins the number of distinct octets the
  branch actually wrote. `fuzzFeFromBytes`'s two inner boundary knobs
  (`offset`, `plus`) were already alive but only pinned indirectly through
  `accepted`; they are now counted and pinned in their own right. No API,
  wire or production change.

- **2026-09-07** — Test-only, no production change: all three fuzz targets ran one input,
  and two of them had branches that had never executed. `fuzzFromSec1` and
  `fuzzBip340Verify` each opened `smith.bytes(...)` and then drew a length with
  `smith.valueRangeAtMost`; a ranged `Smith` draw reads eight octets as a little-endian
  `u64` and returns the range MINIMUM when fewer than eight remain, and `bytes` had already
  eaten them - so `fromSec1` was handed a zero-length slice every round with the point
  unread in `buf`, and `bip340Verify`'s message, which participates in the challenge hash
  and which the harness's own comment says is "fuzzed independently", was the empty string
  every round. Both now draw with `smith.slice`. `fuzzFeFromBytes` was the sharper one: its
  four knobs are all drawn AFTER `smith.bytes`, so with the input exhausted every
  `smith.value(bool)` returned false - the `p` / `p-1` / `p+1` boundary bias the harness's
  comment is entirely about had **never run once**, and neither had the little-endian
  loader. Corpora added for all three, built from the module's own
  `toCompressedSec1`/`toUncompressedSec1`/`bip340Sign` (a secp256k1 point or a verifying
  Schnorr signature is not reachable from arbitrary bytes), each seed carrying the `u64`
  tail its knobs read. Measured by the three new `corpus:` guards - SEC1: 9 non-empty
  seeds, 4 accepted, **3 distinct points**, four of the six tag branches exercised; BIP340:
  1 signature accepted and **188 message octets entering the challenge hash** (0 before);
  `Fe.fromBytes`: **3 boundary inputs and 2 little-endian loads** (0 and 0 before), 4
  accepted. A note for the next author: the `Fe` seeds were first written with
  `testkit.fuzz.seed`, which prepends the `u32` length `Smith.slice` reads - but that
  harness opens with `smith.bytes`, which reads no header, so the prefix shifted the whole
  payload and every knob still read false. The guard's `boundary` count is what caught it.

- **2026-08-13** — Neither BREAKING nor BEHAVIOURAL: **no shipped code path changed**,
  and every number the module publishes about itself is the same as before. What
  changed is the evidence. (a) A test with teeth for the deterministic nonce:
  `ecdsa_recover.zig` now pins BOLT#11's first worked example byte-exact
  (`sign` → the published `(r, s, recid)`). Until now, replacing `rfc6979Nonce`
  with a constant — private-key recovery from any two signatures — left all 34
  of this module's tests green at exit 0; the only red in the repository was the
  consumer `lninvoice`. Measured: that mutation now fails this module's own
  suite, and nothing else in it. (b) A fifth ctgrind target, `ecdsa`, for
  `ecdsa_recover.sign` — a shipped secret path that had no target and was not on
  the harness's "deliberately not pinned" list either. It measures 15 contexts /
  10 in-file, all itemised in `SPEC.md`; the RFC 6979 §3.2 nonce-retry branch
  among them is now documented at the source with its ≈2^-127 probability
  instead of being invisible. (c) `SPEC.md` and the harness doc comment
  corrected where they disagreed with what the harness actually prints: the
  group contexts are at `group.zig:277`/`:346`, not `:75`; 9 of `sign`'s 11 are
  not `rejectIdentity`; and `bip340Sign` never calls `Secp256k1.mul`, so its two
  group contexts are `group.zig:346` twice. (d) `normalize`'s `blackBox`
  barriers are now shown load-bearing by measurement (28 new contexts when they
  alone are removed); `Fe.sub`'s single barrier is recorded as having **no**
  such measurement behind it.
- **2026-07-28** — New `k256.ecdsa_recover` — RFC 6979 deterministic-nonce ECDSA signing
  and public-key recovery (`Q = r⁻¹(sR - eG)`), moved here from the
  sibling `lninvoice` module, which had implemented them locally because
  `k256` shipped only Schnorr and ECDSA *verify*. `lninvoice` re-exports
  them, so its callers are unaffected; the algorithm is unchanged.
- **2026-07-21** — Security audit: three findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against
  BIP340's published test vectors.
- **2026-07-18** — Performance: gained an asm/Montgomery core (part of a collection-wide
  performance campaign that also covered the sibling `p256`/`montint`
  modules; the root changelog records no further detail than this).
