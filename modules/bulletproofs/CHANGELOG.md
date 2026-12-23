# bulletproofs — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BEHAVIOURAL:** a generator set of 256 bits or more per value is refused: `error.InvalidGenerators` from the prover, `false` from `verify`, `verifyMultiple` and `verifyBatch`. Every scalar has a 256-bit representation, so such a proof said nothing. Widths of 1 to 128 are unchanged. **Performance:** `Generators.initParties(gpa, 0, parties)` returns at once instead of deriving one empty chain per party.
- **2026-12-22** — **BREAKING, SECURITY, FIX (HIGH, `mpc`: a party's value and blinding were not protected
  from the dealer):** A dealer that does not follow the protocol could learn an `mpc` party's value and
  commitment blinding. Affected: tags 2026-11-25 to 2026-12-19.
  `mpc.Party` checks the dealer's challenges and answers each round once. Before, `applyPolyChallenge`
  accepted `x = 0`, for which the share carries no blinding, and both rounds could be asked again with other
  challenges while the blinding drawn in `init` stayed the same. A dealer that does not follow the protocol
  could so learn a party's value and commitment blinding, although the module says the dealer is not trusted.
  Every party that ran `mpc` with a dealer it does not control is affected, in releases 2026-11-25 to
  2026-12-19; `prove` / `proveMultiple` and all verifiers are not. A zero or non-canonical `y`, `z` or `x` is
  now `error.MaliciousDealer` (dalek refuses `x = 0` with the same name), a repeated or out-of-order round
  `error.WrongStage`; both wipe the party's secrets and end its run, and the secrets are wiped after the share
  as well. `applyBitChallenge` returns an error union (callers add `try`), `applyPolyChallenge` and `MpcError`
  gain the two members, `Party` a `stage` field. Messages and proofs are unchanged. Derived from the code and
  the algebra; no working attack was built.
- **2026-12-22** — **BREAKING, no-panic sweep:** a hand-built `Generators` (width zero or not a power of two, vectors too short, no party) is `error.InvalidGenerators` from `prove`, `proveMultiple`, `mpc.Party.init` and `mpc.Dealer.init` instead of an `assert` or `unreachable`; `ProveError` and `MpcError` gain the member. `mpc.Dealer` refuses rounds out of order (`error.WrongStage`), and `auditShare` is false before the commitments are in and for an index no party has. `RangeProof.toBytesAlloc` and `InnerProductProof.toBytesAlloc` return `error.InvalidEncoding` for a proof whose `L` and `R` vectors differ in length. New `rangeproof.generatorsCover`.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** killing tests for `mpc.zig` from the 2026-11-25 delta mutation run.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-23** — **BREAKING (`mpc` only, unreleased since 2026-11-21):** `mpc.Party.init` takes `gamma: *const [32]u8` (was by value), and `init`, `applyBitChallenge` and `applyPolyChallenge` now zero the stack their body used (`prove`'s 128 KiB burn): the new dead-stack probe `src/stackprobe2_test.zig` found `gamma` and the blinding scalars on the dead stack after `init`. New ctgrind row `party` (0 in-file).
- **2026-11-21** — New `bulletproofs.mpc`: dalek's dealer/party multi-party aggregation (`Party`, `Dealer`, `BitCommitment`, `BitChallenge`, `PolyCommitment`, `PolyChallenge`, `ProofShare`, `MpcError`): `m` parties build one aggregated `RangeProof` (verified by `verifyMultiple` before the dealer returns it); a failing proof audits every share and reports the culprits (`error.MalformedProofShares`). `rangeproof.randomScalar` is now `pub` (the parties draw their blinding with it). Additive.

- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** Ported to Zig 0.17.0. Test only: `IntegerBitSet(N).initEmpty()` -> `.empty`. Examples/tools ported to Zig 0.17.0 (dalek proof emitter passes `io` to `prove`/`proveMultiple` (pre-existing drift)).

- **2026-10-10** — tests: deterministic fuzz driver `BULLETPROOFS_FUZZ` (testkit) over range-proof and inner-product-proof decoders (canonical re-encode; a decodable damaged proof does not verify) and prove/verify (wrong commitment, wrong domain, flipped bit and out-of-range value refused). No change to the library code.
- **2026-10-08** — **FIX (secrets on the dead stack):** the dead-stack burn's buffer is now
  16-aligned instead of the vector type's natural 32. At 32 the burn's frame was realigned, and
  the up to 56 bytes between its saved frame pointer and the buffer — the top of the frame the
  burned body had used — stayed unzeroed (found by `threshold_ecdsa`'s stack probe: half of a
  secret survived there). No API change.
- **2026-10-08** — **NO CONSUMER-VISIBLE CHANGE (speed):** the dead-stack burn zeroes with
  volatile 32-byte vector stores instead of `std.crypto.secureZero` (a volatile byte memset,
  ~3 B/ns without libc): ~30× faster per KiB burned. Same size, same depth; the ReleaseFast stack
  probe still reads 0.
- **2026-10-02** — **Batch verification: `verifyBatch`.** Several independent
  proofs (single or aggregated, mixed `m`) checked with one vartime MSM, each
  proof's two checks folded into one identity equation with two fresh random
  weights from the caller's `std.Io` (dalek's construction). The IPA
  transcript replay moved into `ipa.replayChallenges`/`challengeProducts`,
  shared with `equationSides`. New `BatchEntry`, `VerifyBatchError`.

- **2026-10-02** — **BREAKING: `prove` and `proveMultiple` take an `io: std.Io`**
  (after the allocator) and draw their blinding randomness from
  `io.randomSecure`. The module builds and proves on every target now; it
  was a compile error outside Linux (a direct `getrandom(2)`). An entropy
  failure is `ProveError.EntropyUnavailable` (or `Canceled`), not a panic.
  `meta.platform` `.linux` → `.any`. No consumer outside the module.

- **2026-10-02** — Aggregated range proofs (paper §4.3): `proveMultiple`/
  `verifyMultiple` put `m` values (a power of two) in one proof of
  `log2(n*m)` IPA rounds, wire-compatible with dalek's `prove_multiple`/
  `verify_multiple`; `Generators.initParties(n, parties)` derives dalek's
  per-party generator chains (party 0 is `init(n)`'s set, so existing
  callers and proofs are unchanged); new `deltaYZMultiple`,
  `appendDomainSepMultiple`, `verifyMultipleTraced`, `ProveMultipleError`
  (`InvalidAggregation`). `Generators` gained a `parties` field (default 1).
  `prove`/`verify` are now the `m = 1` case of the same body; their output
  and verdicts are unchanged (`verify_b8_diff_test.zig` still byte-exact,
  dalek's single proofs still verify). Anchored both ways: 6 dalek
  aggregated proofs verified here, 5 of ours accepted by dalek. Scope mvp ->
  core.
- **2026-09-30** — ⚠ **Breaking (wire format): now wire-compatible with
  dalek-cryptography/bulletproofs 4.0.** The Fiat-Shamir transcript is Merlin
  v1.0 (`Transcript` gains `appendMessage`, `challengeBytes`,
  `validateAndAppendPoint`), the transcript labels and order are dalek's, the
  generators are dalek's (`h` = SHA3-512 of the base point, `g_vec`/`h_vec`
  from dalek's SHAKE256 `GeneratorsChain`), and the byte layout is dalek's
  (`t_hat, tau_x, mu` in that order; the IPA tail lost its 4-byte round
  count). The verifier now refuses an identity `A`/`S`/`T1`/`T2`/`L`/`R`, as
  dalek's does. Proofs and commitments made by earlier revisions do not verify
  any more (no consumer existed). New `interop_test.zig` anchors the module on
  merlin and dalek run as black boxes (`tools/dalek/`): 8 merlin challenges,
  14 dalek proofs accepted here, 16 proofs from `prove` accepted by dalek.
  Oracle SELF -> EXTERNAL. The Debug wire-flip test in
  `verify_b8_diff_test.zig` now proves with the seeded `forge` instead of the
  getrandom prover: which flipped points still decode depends on the bytes,
  and a random proof made it flaky.
- **2026-09-15** — Audit finding B12. Security fix, no API change: `prove` left
  secrets on the dead stack that `secureZero` on its named locals could not
  reach. Measured at ReleaseFast after `prove(n=64)` returned: `v_bytes` ×1 on
  the audited tree; `v_bytes` ×1, `z²·γ` ×1 (with the public challenge `z`
  that is the blinding factor, and with `V` the witness) and 6 of the 132
  random blinding scalars on the tree before this change. `prove` now runs its
  computation one frame down (`proveInner`) and zeroes 128 KiB of stack below
  it before returning, on the error path too; the call tree reaches 46 856 B for
  every `n` from 8 to 128. `stackprobe_test.zig` used to print one count for
  `v`; it now asserts zero residue for `v`, `v_bytes`, `γ`, `z²·γ` and every
  random scalar `prove` drew (recorded by a test-build-only hook in
  `randomScalar`), beside a negative and a positive control.

- **2026-09-15** — **NO CONSUMER-VISIBLE CHANGE (prover performance):** audit
  finding B9. The prover's constant-time MSMs (`A`, `S`, every IPA `L`/`R`)
  ran one full ladder per term; `multiScalarMul` now calls
  `ct25519.mulMultiRistretto`, Straus's interleaved window with the doublings
  shared across terms — still constant-time in every scalar, zero included.
  Same group element as the old loop, which is kept verbatim as the
  reference of the new `B9 diff` test; the `ipa` ctgrind output digest is
  unchanged. ReleaseFast A/B: `prove` n=64 47.3 → 34.6 ms (1.37×), n=32
  23.4 → 15.7 ms (1.50×); `verify` (untouched) 0.99×/1.00×.

- **2026-09-15** — **NO CONSUMER-VISIBLE CHANGE (verifier performance):**
  audit finding B8. `verify` no longer materialises the rescaled generators
  `h'_i = y^{-i}*H_i` — `n` constant-time ladders over data with no secret in
  it. `y^{-i}` is folded into the coefficients of the two MSMs `h'` fed
  instead (`(c*s)*H == c*(s*H)`, exact in the prime-order group for every
  scalar, zero included). Measured A/B against the previous verifier, same
  process, ReleaseFast, CPU time, 9 interleaved rounds, median µs per
  verify: n=8 2394 → 2048 (1.17×), n=32 4950 → 3305 (1.50×), n=64 7887 →
  4720 (**1.67×**); the paired per-round ratio never fell below 1.12, 1.45
  and 1.44 respectively. `prove` is untouched (its `h'` feeds the recursive
  IPA fold as real points). `verify`'s and `verifyIpa`'s signatures and
  verdicts are unchanged; new internal decls, not re-exported from `root.zig`:
  `ipa.equationSides`/`ipa.EquationSides` (`verifyIpa`'s body with an
  optional per-index H scale) and `rangeproof.verifyTraced`/`VerifyTrace`.
  The previous verifier is kept verbatim in `src/verify_b8_diff_test.zig`,
  which requires `P` and both IPA equation sides to be byte-identical between
  the two on honest proofs at n=1..64 and on every forgery class listed
  there; see SPEC.md "B8".

- **2026-09-11** — **API CHANGE:** `prove`'s secret witness parameter changes
  from `v: u64` to `v: *const u64` (audit finding B12). The old by-value
  parameter left a copy on the caller-owned argument-passing stack slot that
  `prove`'s own `secureZero` calls (already covering `v_bytes` and every
  other witness-derived scratch buffer) could not reach; `prove` also now
  reads `v.*` into a local it owns exactly once and `secureZero`s that
  local, rather than dereferencing the pointer 64 times across the
  bit-decomposition loop (measured: doing so gave the optimizer room to
  spill the value to an equally uncleaned second copy). `Q3` of
  `QUESTIONS-ROUND-2.md`: a signature change forced by a measured leak is
  free on a module with zero consumers in this repository (confirmed:
  `rg -n '"bulletproofs"' build.zig` names only the module's own entry, and
  no `example-apps/*/build.zig` references it). ⚠ **Not fully closed**: a
  dead-stack scan (`src/stackprobe_test.zig`) still measures 1 residual copy
  of `v` after both changes above, traced to a second materialization of
  `v_bytes` around the `commit(gens, v_bytes, gamma)` call that the same
  `secureZero` does not reach — see `A1/bulletproofs.md` B12 and the probe's
  doc comment. All call sites in this module (`kat_test.zig`,
  `ctgrind_harness.zig`, `example/main.zig`) and the README snippet are
  updated to pass `v` by pointer.



- **2026-09-07** — **Test-only: both proof decoders were only ever handed the
  empty slice.** `ipa.fuzzFromBytesAlloc` and `rangeproof.fuzzFromBytesAlloc`
  opened with `smith.bytes(&buf)` and then drew
  `smith.valueRangeAtMost(u16, 0, buf.len)`; `bytes` consumes
  `@min(buf.len, in.len)` octets, so the ranged draw found fewer than the
  eight it reads as a little-endian `u64` and returned the range MINIMUM.
  `len` was 0 for every input the ordinary test lane can carry, and both
  decoders refused it on their length guard (`bytes.len < 4`,
  `bytes.len < 32*7`) without reading an octet — **`Ristretto255.fromBytes`
  had never been called from either target, nor had the attacker-declared
  `rounds` field ever been read.** Both now draw with one `smith.slice(&buf)`
  over hand-written corpora built around that field. Measured 2026-09-07:
  **IPA 0 of 13 seeds non-empty and 0 proofs decoded before, 12 and 4 after,
  over 17 decoded rounds; range proof 0 of 12 and 0 before, 11 and 3 after,
  over 7 nested IPA rounds.** ⭐ `accepted > 0` would have been a weak guard
  in both: a `rounds = 0` inner-product proof is legal and carries no points
  at all, so the guards pin the rounds decoded — the attacker-declared work
  the decoder actually performed — beside the accepted count. The corpora
  include `rounds = 0xffffffff`, whose `expected_len` is 274 GB and which must
  be refused before any allocation.

- **2026-07-18** — Security audit: three findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on
  dalek-cryptography/bulletproofs (Rust) / libsecp256k1-zkp (design reference, not a
  test anchor).
- **2026-07-16** — New module: Bulletproofs — zero-knowledge range proofs over
  Ristretto255 (Bünz/Bootle/Boneh/Poelstra/Wuille/Maxwell, IEEE S&P 2018, eprint
  2017/1066) — prove a Pedersen-committed value.
