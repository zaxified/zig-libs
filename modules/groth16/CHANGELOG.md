# groth16 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY, BEHAVIOURAL:** `snarkjs_import.parseProof` / `parseVerifyingKey` / `parsePublic` refuse a file with an object of more than 1000 members (or over `jsontext`'s work budget) as `InvalidJson`, before parsing it: keys chosen to collide made a parse cost the square of their number (220 KB: 1.1 s). New dependency `jsontext`.
- **2026-12-23** — **BREAKING, SECURITY (forged proofs):** Whoever supplied a verifying key file could have proofs of false statements accepted. Affected: tags 2026-10-07 to 2026-12-19 (`zkey.parse`; `parseVerifyingKey` since 2026-11-21). `zkey.parse` and `snarkjs_import.parseVerifyingKey` refuse a key whose γ or δ is the point at infinity (new `error.DegenerateKey` in `zkey.Error` and `ImportError`): such a verifying key accepts proofs of false statements. No honest key has one.
- **2026-12-22** — **BREAKING, no-panic sweep:** `prove`, `zkprove.prove` and `zkprove.proveWith` take `rand: *Randomizers` (was `*const`) and consume it: once the arguments are accepted both scalars are zeroed before the call returns, and a pair with a zero in it is `error.InvalidRandomizers`. A second proof with the same `r`, `s`, which would leak the difference of the two witnesses, is therefore refused. Callers pass a `var`. New `Randomizers.wipe` and `hasZero`. Proofs for given values are unchanged.
- **2026-12-22** — **BREAKING, no-panic sweep:** wrong lengths and indexes are errors instead of asserts. `prove`: `error.WitnessMismatch`, `error.InvalidKey`; `zkprove`: `error.InvalidKey` for a `ZKey` changed by hand (sections, coefficients, domain size); `setup`: `error.InvalidCircuit` (more public inputs than variables, a term over a missing variable, which used to be left out of the key silently), and `error.DegenerateToxicWaste` also for a `tau` on the domain; `qap.checkDivisible`: `error.InvalidCircuit`. `r1cs.System.evalConstraint` writes into an `out: *Eval` argument and returns `error{InvalidCircuit}!void`, `evalUnburned` returns an error union, `isSatisfied` is false for a wrong witness, new `isWellFormed`. `msm.msmG1` / `msmG2` / `pippengerG1` / `pippengerG2` and `poly.add` / `sub` / `mulSchoolbook` / `divByVanishing` return `error.LengthMismatch`, `fft.ntt` / `intt` / `nttOverDomain` / `mulViaFFT` `error.InvalidLength`, `domain.rootOfUnity` `error.DomainTooLarge` (callers add `try`).
- **2026-12-22** — **BREAKING, no-panic sweep:** `solidity.verifier` / `writeVerifier` return `error.InvalidName` for a contract name that is not an identifier (it went into the source as it was) and `error.InvalidKey` for a key without `ic[0]`, as does `snarkjs_export.verifyingKeyJson`; `Ptau.lagrangeG1(.tau_g2, …)` is `error.BadIndex` instead of an assert. Fix: `circom.parseWitness` wipes the partly decoded witness when it refuses a file.
- **2026-11-28** — NO CONSUMER-VISIBLE CHANGE: the 2026-11-28 delta mutation run adds tests for the Powers-of-Tau reader, the snarkjs/Solidity export and the phase-2 scratch wipe.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — **Source-breaking (never tagged):** the `hash_to_g2` namespace (`hash_to_g2.hashToG2(msg, comptime dst)`), added earlier today, is removed: hash to G2 now lives in `bn254` as `bn254.hash_to_curve.hashToCurveG2(msg, dst)` (any DST length). `phase2.hashToG2` and `phase2.hash_to_g2_dst` are unchanged and produce the same points.
- **2026-11-21** — **Behaviour change:** `phase2.hashToG2` (and so a contribution record's `g2_sp`) is now RFC 9380 `hash_to_curve` with the SVDW map, the `BN254G2_XMD:SHA-256_SVDW_RO_` suite of gnark-crypto's `bn254.HashToG2`, under the new tag `phase2.hash_to_g2_dst`, instead of try-and-increment over blake2b. Records written by an earlier version fail `verifyContribution` (`phase2.verify`, which checks the key, is unaffected); the transcript is unchanged. New `hash_to_g2.hashToG2(msg, comptime dst)` for any tag; it reproduces gnark-crypto's published vectors.
- **2026-11-21** — New `ptau.readCut(allocator, io, file, power)`: reads a `.ptau` by position (`std.Io.File`) and returns only the bytes of a `.ptau` of the smaller `power` (each section's prefix, the shape of snarkjs's `powersoftau truncate` minus the contribution chain), checked by `Ptau.parse`. A circuit no longer needs the whole ceremony file in memory. New error set `ptau.ReadError` (`ParseError` plus allocation, read errors and `PowerTooLarge`).
- **2026-11-21** — On-chain verification. New `solidity.verifier(allocator, vk, name)` / `writeVerifier`: a Solidity contract for a verifying key with snarkjs's `verifyProof(uint256[2], uint256[2][2], uint256[2], uint256[N])` entry point over the EVM's BN254 precompiles, returning `false` (never reverting) on bad input. New `snarkjs_export.solidityCalldata` / `writeSolidityCalldata`: the `zkey export soliditycalldata` line, byte for byte as snarkjs prints it. Anchored by an EVM run (solc + @ethereumjs/evm, `tools/solidity/run.sh`) and the contract's hash pinned in the tests. `tools/snarkjs/g16` gains `solidity` and `calldata`; its build recipe passes montint's `zl_options`.
- **2026-11-21** — `phase2.contribute` rescales C and H about 2x faster (1.83-2.29x over five alternating rounds of 2 048 points, ReleaseFast): new `phase2.scaleAll` (4-bit fixed-window constant-time multiply by the shared secret `1/x`, one inversion per `scale_batch` = 256 points, heap `ScaleScratch` wiped after use), with `phase2.scaleAllRef` kept as the reference. Same output bytes; `contribute` now allocates one 32 KiB scratch. Opt-in `src/bench.zig` (`GROTH16_BENCH=1`).
- **2026-11-21** — **Behaviour change:** a contribution record is now a proof of knowledge. `phase2.contribute` derives `g2_sp` with the new `phase2.hashToG2(msg)` (try-and-increment over Fp2 under a module tag, cofactor `2p − r` cleared: a point of the order-r subgroup with unknown discrete log) instead of `[h]₂`, so `[x]₂` can no longer be read off a record. `verifyContribution` checks the new form only: a record written by an earlier version fails it (`phase2.verify`, which checks the key, is unaffected).
- **2026-11-21** — The witness helpers that ran in the caller's frames now burn their stack like the entry points: `r1cs.System.isSatisfied`, `evalConstraint`, the divisibility check `checkDivisible`, `msm.msmG1`/`msmG2` and `circom.writeWitness` run one frame down and zero what they dirtied (`burn.helper_burn`, 20 KiB; plus 512 B per domain point for `checkDivisible`). New `r1cs.System.evalUnburned` (the per-row form for a body already under a burn; the provers use it) and the named result type `r1cs.System.Eval` (`evalConstraint` returned the same fields as an anonymous struct; field access is unchanged). Results are identical; each call costs one stack wipe. New stack-probe case over the six helpers (0 residues; every one leaves residue with the burn cut to 16 bytes).
- **2026-11-19** — New `Randomizers.randomInto(out: *Randomizers, io)`: draws `r` and `s` straight into `out` through `bn254.Fr.randomInto` (burned body), so the secret randomizers are never returned by value and no copy stays in the caller's frame. Additive; the by-value `Randomizers` literal form is unchanged. New stack-probe case `Randomizers.randomInto` (a fake `Io` replays known bytes; it found the draw in `bn254.Fr.randomInto`'s dead frame before that was burned) and a unit test.
- **2026-11-17** — **NO CONSUMER-VISIBLE CHANGE:** whole-module mutation audit (566 mutants, 517 killed, 49 argued equivalent or unobservable; SPEC "Mutation audit"). New tests: `src/audit_test.zig` (domain root of unity pinned to the ark-bn254 / snarkjs constant, `poly`/`r1cs`/`ptau`/`zkey`/`wtns`/JSON-importer refusals, `newZkey` on a circuit with coefficients, `phase2.verify` verdict per field, circuit hash pinned, ReleaseFast heap-wipe checks), `phase2.zig` (transcript pinned by an independent derivation, single-guard forged records), `qap.zig`, `msm.zig` (Pippenger window widths 2..11). The only source change: `msm`'s `Pippenger.run` hands its bucket loop to a new private `runWindow(.., c)` (behaviour identical, so a test can drive widths no input size reaches); `ctgrind --check groth16` counts unchanged (`zkprove_ct` 6 in-file, `zkprove_vt` 54 against the `>=10` pin), source digests re-pinned.

- **2026-11-17** — **NO CONSUMER-VISIBLE CHANGE:** `msm.pippengerG1`/`pippengerG2` use `bn254.msm.addVartime`/`mixedAddVartime` (public in `bn254` since today) instead of a private copy of the same two formulas; the bucket loop, its wipes and the small-MSM path are unchanged. `ctgrind --check groth16`: counts unchanged (`zkprove_ct` 6 in-file, `zkprove_vt` 54 against the `>=10` pin), source digests re-pinned.

- **2026-11-16** — New `snarkjs_import`: `parseProof`, `parseVerifyingKey` (+ `freeVerifyingKey`) and `parsePublic` read snarkjs's `proof.json`, `verification_key.json` and `public.json` (the shape `snarkjs_export` writes). Refuses wrong protocol/curve, non-canonical numbers, off-curve points and `G2` points outside the subgroup, all as errors. Additive.

- **2026-10-09** — **NO CONSUMER-VISIBLE CHANGE:** `prover.setup` / `prover.freeKeyPair` carry `secret-api-ok` markers for the dead-stack lint: the `KeyPair` they return/take is the public CRS (`ProvingKey` + `VerifyingKey`, curve points), not key material. The secret input (`ToxicWaste`) was already by pointer and `setup` already burned.

- **2026-10-09** — **Fix: the small dead-stack burns left up to 63 bytes unzeroed.** With 32-byte
  vector stores LLVM realigned the frame of a burn of 2 KiB or less (`and $-32, %rsp`), and the 32..63
  bytes between the zeroed buffer and the saved frame pointer kept whatever a callee had left there
  (a 32-byte scalar survived in `voprf`'s probe). Here that was `per_point_burn` (512 B). Every burn now uses 16-byte
  stores, which need no realignment. No API change.

- **2026-10-09** — **Constant-time prover option + first ctgrind record.** New
  `zkprove.proveWith(gpa, z, witness, rand, .{ .msm = .constant_time })` runs the
  naive MSM (one constant-time `scalarMul` per term) instead of Pippenger, which is
  variable-time in the witness (SPEC.md § 5b item 4). Same proof byte for byte
  (test on the snarkjs fixture). `zkprove.prove` is unchanged (Pippenger, the
  default every other prover has) and its doc comment now says it is
  variable-time. New `src/ctgrind_harness.zig` (private witness + `r`/`s`
  tainted): `zkprove_ct` 6 in-file contexts, all `toAffine` on the published
  proof points; `zkprove_vt` (Pippenger, positive control) 26. Cost ~21×: 34 s
  against 1.6 s at 10 000 constraints, one core, ReleaseFast — via the new
  `tools/snarkjs/g16 prove-ct`; snarkjs `groth16 verify` accepted that proof and
  rejected it with `pi_a.x + 1`. The stack probe covers the new path (0).
  `tools/snarkjs/gen.sh` built `g16` without `montint` (bn254's dependency since
  `Fr` became `montint.Field`) — fixed.
- **2026-10-09** — **BREAKING, HIGH: dead-stack sweep of the prover's secret entry
  points.** A new ReleaseFast stack probe (`stackprobe_test.zig`, engine of
  `bls12_381`'s) found every one of them leaving its secrets in dead frames. Before
  (per 5 calls, 2 key sets): `prover.setup` left α, β, γ, δ, γ⁻¹, δ⁻¹, `Z(τ)`, the
  `τ` powers, `uᵢ(τ)`/`wᵢ(τ)`, the combined `β·uᵢ+α·vᵢ+wᵢ` (+ its `/γ`, `/δ` forms) and
  an `H` scalar (≈190 windows over a 12.4 KiB-deep body); `prover.prove` the witness,
  `r`, `s`, `r·s`, a QAP evaluation and the Jacobian/affine images of `r·δ`, `s·δ`
  (G1, G2) and `r·s·δ` (≈130, 12.7 KiB); `zkprove.prove` the same plus the coset
  quotient `H` and C evaluations, and 80 windows of freed heap (the Pippenger limbs
  and buckets went back to the allocator unwiped; ≈190 + 80, 14.8 KiB);
  `phase2.contribute` `x`, `s`, `s·x` (30, 10.1 KiB). After: 0, NEG=0, POS≥1. The
  `r·δ`-type points are recomputable through the public API (`scalarMul` of the
  key's δ) and are needles: knowing `r·δ·G1` next to `πA` hands out `α+L`.
  - **API (BREAKING):** secrets by pointer — `prover.setup(…, tw: *const ToxicWaste)`
    (no longer copies and wipes its own copy; the caller's `tw.deinit()` is the only
    wipe), `prover.prove(…, rand: *const Randomizers)`, `zkprove.prove(…, rand: *const
    Randomizers)`, `phase2.contribute(gpa, z, x: *const Fr, s: *const Fr, name)`.
    Call sites: `&.{ .r = …, .s = … }`, `&tw`, `&x`. New `circom.freeWitness(gpa, w)`
    wipes a `parseWitness` result before freeing it.
  - **Burns** (`src/burn.zig`, bodies one frame down + zeroing after): setup 32 KiB
    (body depth 12.3 KiB), prove 32 KiB (14.8 KiB), zkprove 40 KiB (17.6 KiB),
    contribute 24 KiB (10.8 KiB), parseWitness 4 KiB (1.3 KiB); setup/prove add 512 B
    per domain point (their arrays sit in the body's frame).
  - **Heap:** `msm.pippengerG1/G2` wipe the scalar limbs and the buckets (which of
    the bases sit in which bucket is the scalars' digits) before freeing them.
  - Not covered (SPEC § Backlog): the generic helpers that take a witness slice
    (`r1cs.System.isSatisfied`/`evalConstraint`, `qap.checkDivisible`, `msmG1/G2`,
    `circom.writeWitness`) run in the caller's frames un-burned; `Fr.random` returns
    its scalar by value (bn254 backlog).
- **2026-10-05** — Re-survey: scope mvp → core. Since the 2026-09-30 survey, A8
  (2026-10-02) made the main use case work and checked it against snarkjs in both
  directions — circom `.r1cs`/`.wtns` and snarkjs `.zkey`/`.ptau` readers, `zkprove`
  (Pippenger MSM), phase-2 `newZkey`/`contribute`/`verify` — so the Compared-with row
  "we prove only a hand-built R1CS against a toy CRS" was stale. Compared-with
  re-verified (arkworks-rs/groth16 is at 0.6.0, bellman 0.15.0; `ark-circom` added);
  Backlog re-ranked: multithreading, Solidity verifier/calldata export, reading
  snarkjs's proof/vk JSON, snarkjs `zkey verify` interop, hash-to-G2, positional file
  source. README's `msm.zig` row now names Pippenger. Docs only.
- **2026-10-03** — **`zkey.parse` checks the verifying key's G2 points (β, γ, δ) and every
  contribution's `g2_spx` in `G2`** (`error.NotInSubgroup`, new in `ParseError`), so
  `verifyingKey()` of a parsed file is safe for `bn254.groth16Verify` and a torsion
  `g2_spx` cannot help a forged contribution pass `verifyContribution`.
  `snarkjs_bin.g2FromBytes` checks the subgroup now; the old on-curve-only decoder is
  `g2FromBytesUnchecked` and `g2Slice` became `g2SliceUnchecked` (bulk `b_g2` and the
  trusted `.ptau`, BREAKING rename).
- **2026-10-02** — Provenance check (clean room). `snarkjs_export.zig`'s doc said
  its JSON shape was read out of snarkjs's bundled source and called snarkjs
  Apache-2.0; snarkjs and ffjavascript are GPL-3.0. An isolated reviewer read
  the GPL source and the module and returned verdicts only: the code is
  behaviour-only or independent everywhere (a few weak, format-forced
  structural matches); the defect was the comments. Every rule of the JSON
  shape is now backed by a run — snarkjs's own output files, its verdict on our
  proof, and the new `tools/snarkjs/gen.sh json` (ffjavascript serialising its
  own identity points); the comments citing internals are rewritten, two
  helper names that coincided with the reference's renamed (`ratioMatches`,
  `b_in_g1`), and the derived-never-observed `.ptau` power-28 branch marked as
  such. No behaviour change.

- **2026-10-02** — A8: the snarkjs ecosystem, both directions.
  - **New:** `zkey` (snarkjs `.zkey` reader/writer, round-trips snarkjs's files
    byte for byte), `circom` (`.r1cs`, `.wtns` reader/writer), `ptau`
    (powers-of-tau reader), `snarkjs_bin` (container and encodings),
    `zkprove.prove` (proof from a `.zkey` + witness — snarkjs's verifier
    accepts it, at 10 000 constraints too), `phase2.newZkey`/`contribute`/
    `verifyContribution`/`verify` (the circuit-specific ceremony over a
    `.ptau`; `newZkey` equals `snarkjs groth16 setup` outside the 64-byte
    circuit hash), `msm.pippengerG1`/`pippengerG2` (variable-time — SPEC § 5b
    item 4), `domain.rootOfUnity` (runtime-sized domains).
    Formats established black-box (SPEC § 4a); limits of snarkjs
    compatibility in SPEC § 4b. `tools/snarkjs/` holds the recipe and a CLI.
  - ⛔ **Found by the new fuzz harness:** `.r1cs` took its wire count from the
    header unchecked — a 400-byte file could announce 2³² wires and make the
    caller allocate a 128 GiB witness. Section 3 (8 bytes per wire) is now
    required and bounds it. `zkey` checks every section size before allocating
    from a header count.
  - Fuzz exemption EMIT-ONLY retired: there is a decode surface now.
  - `test_deps = testkit` (fuzz driver) in the root `build.zig`.

- **2026-09-03** — Drift re-audit (last audited `b199192` — a *Sonnet light confirmation
  pass*, while the ledger records the module's own tier call as Opus, so the previous
  ground was thin). Six mutations, six red.
  - ⛔⛔ **A constraint system larger than the evaluation domain was SILENTLY TRUNCATED.**
    Every walk over the constraints stops at the domain size — `columnEvalAtTau` `break`s at
    `j >= n`, `prove` and `qap.checkDivisible` fill `for (0..n) |j| if (j < constraints.len)`
    — and the only thing in the way was `std.debug.assert(constraints.len <= n)`, compiled
    out in the very mode README.md and SPEC.md tell you to run. The CRS is then built from
    the truncated circuit, so the dropped constraints are not merely unproven: **they are
    absent from the statement the verifier checks**, and nothing at any layer reports it.
    `r1cs.zig`'s own module doc says `isSatisfied` here and the divisibility test there
    "must always agree"; above the domain size they could not.
    Measured on a 3-constraint circuit at `n = 2` whose third constraint the witness
    violates: `r1cs.isSatisfied` correctly answers `false`, Debug panicked, and ReleaseFast
    ran on into undefined behaviour — observed here as SIGSEGV inside `checkDivisible`, and
    on another run of the same code as the QAP oracle answering `true` with
    `bn254.groth16Verify` ACCEPTING the proof. Undefined is undefined; the missing check is
    the same. `n` is a plain comptime constant a caller picks once, so the ordinary way in
    is a circuit that grew past it. Now `error.DomainTooSmall` from `setup`, `prove` AND
    `checkDivisible` — three places because the truncation was in three, and because `prove`
    takes the `System` separately from the `ProvingKey`, so a caller can hand it a circuit
    that grew since the key was made. **Source-breaking:** `prove` and `checkDivisible` now
    return error unions, and `SetupError` has a new variant.
    ⚠ Worth keeping: a first version of the regression test reached only `setup`'s refusal,
    and deleting `prove`'s left the suite green.
  - ⛔ **`poly.divByVanishing`'s size cap was a debug-only assert** in front of an
    `@memcpy` into a fixed 917 KB stack array: a measured SIGSEGV in ReleaseFast at
    `p.len = 20480`. The in-module route is real — `prove(comptime n, …)` builds a `p` of
    length `2n − 1`, so any `n >= 8193` crosses it — and the constant's own doc invites
    exactly that ("bump if a larger circuit needs it") without saying the check evaporates.
    Now `error.PolynomialTooLarge`.
  - ⛔ **`snarkjs_export.decimalBytes` documented "any length"** while copying into a private
    32-byte buffer behind two `std.debug.assert`s: a 48-byte input was a measured SIGSEGV in
    ReleaseFast. Both bounds are typed refusals now, and SPEC's **fuzz exemption** — argued
    from every byte-accepting `pub fn` only ever seeing "field elements THIS module just
    computed" — now says out loud that such an argument holds only while the published
    signature agrees with the call graph.
  - `writeG2`'s point-at-infinity branch had **no test**: replacing its literal with garbage
    left the whole suite green, while `writeG1` has both a generator and an infinity case.
    The frozen snarkjs KAT carries only finite points, so a valid-output corpus could not
    reach it.
- **2026-09-03** — SPEC.md gained the **threat model** its own first line has promised since
  the file was written. Three things a Groth16 consumer must be told and none of which was
  anywhere in SPEC or README: proofs are **malleable** (measured — `πA ← [k]πA`,
  `πB ← [k⁻¹]πB` with `k = 1234567` produces different bytes that also verify, so proof
  bytes must never be a nullifier or replay key); `verify` **does not validate the verifying
  key** (it validates the untrusted proof, including a real G2 subgroup check — the classic
  Groth16 bug is not present — but the `vk` is trusted verbatim, a boundary `bn254` states
  and this module's re-export repeated none of); and the evaluation domain is part of the
  statement.
- **2026-09-03** — Docs. `prover.zig`'s header still said both `setup` and `prove` "`@panic`
  until the core lands" and that `brokenProof` was what was real "before `prove` exists";
  `harness_test.zig` still said its core tests SKIP until the gate flips. The commit that
  stopped 25 modules describing finished work as unimplemented fixed `root.zig`, `gate.zig`,
  README and SPEC, and missed these two. And `example/main.zig`'s headline — "what a
  consumer of this module alone cannot do: check its own output" — was falsified by the very
  next commit, which added `groth16.verify` (whose own doc says "Found by writing
  `example/main.zig`"); the example now verifies its own proof before serialising it. Its
  "no private wire leaked" check was `indexOf(public_json, "13")`, which cannot fire on
  `["91"]` and would have fired FALSELY on a public input of 130 or 913; it now asserts the
  published inputs structurally.
- **2026-08-02** — ⏪ *Backfilled 2026-09-03; this entry was missing.* **BREAKING:**
  `pub const prover` was demoted to a private `const prover` in `root.zig`, removing
  `groth16.prover.*` (`brokenProof`, `bogusVerifyingKey`, `SetupError`) from the public
  surface. Added in the same commit: the whole `snarkjs_export` namespace
  (`max_decimal_digits`, `decimalBytes`, `fpDecimal`, `frDecimal`, `writeG1`, `writeG2`,
  `verifyingKeyJson`, `proofJson`, `publicJson`) plus its frozen snarkjs KAT — a foreign
  verifier accepting a proof this module produced.
- **2026-07-21** — ⏪ *Backfilled 2026-09-03; this entry was missing.* Added the public
  `ToxicWaste.deinit()` and secret zeroization in `setup` and `prove`.

- **2026-08-23** — Added `Groth16Error`, the error set `verify` returns. The
  2026-08-22 entry below re-exported the function and left its error set
  behind, so a caller that wanted to handle `error.WrongPublicInputCount` by
  name still had to reach through `groth16.bn254.Groth16Error` — half a
  publication. Same omission `bn254`'s own root fixed one commit earlier
  (`a2bdcb33`). Pinned by a test that names the set through this root, from a
  file outside it.

- **2026-08-22** — Added `verify`, an alias for `bn254.groth16Verify`. It was already
  reachable as `groth16.bn254.groth16Verify` (the namespace is re-exported), so this is
  symmetry rather than a fix: the module published `Proof` and `VerifyingKey` but not the
  one function that judges them, which sent a first-time consumer looking. Found by writing
  `example/main.zig`.

- **2026-08-14** — Docs-only: `SPEC.md` gained a `**Fuzz exemption:** EMIT-ONLY`
  entry — this module is the Groth16 PROVER (the verifier, and its fuzz
  coverage, live in the sibling `bn254` module); its own only byte-accepting
  functions (`snarkjs_export.zig`) convert proofs/keys THIS module just
  computed into decimal-ASCII JSON, never parse foreign bytes. No production
  or test code changed; **neither breaking nor behavioural**.
- **2026-07-18** — Security audit: two findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on `snarkjs`
  (JS) / `libsnark` (C++) / `bellman` (Rust); anchored by sibling `bn254.groth16Verify`
  (design reference, not a test anchor).
- **2026-07-17** — New module: Groth16 zk-SNARK PROVER over BN254 (Groth 2016, "On the
  Size of Pairing-based Non-interactive Arguments").
