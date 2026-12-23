# bbs — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING:** `proofGen` refuses `disclosed_indexes` that are not strictly ascending with the new
  `error.DisclosedIndexesNotAscending`. Before, an unordered list gave a proof that only this module verified, and only
  with the same order (draft §3.5.3 asks for ascending order); a duplicate index was `error.RandomScalarCountMismatch`.
  `proofVerify` is unchanged. Sort the indexes before the call.
- **2026-12-22** — **BREAKING, no-panic sweep:** `proofGen` takes `random_scalars: []Fr` (was `[]const Fr`) and consumes it: the slice is zeroed once the arguments are accepted, on error paths too, and a zero at any position is `error.RandomScalarCountMismatch` (before: only `r1` and `r2`). A second proof from the same draw, which would reveal the signature and the undisclosed messages, is therefore refused. Callers pass a `var` array; output for given scalars is unchanged (draft-12 vectors).
- **2026-12-22** — **BEHAVIOURAL, no-panic sweep:** `verify` and `proofVerify` return false for the identity as a public key. `PublicKey.fromBytes` always refused it; a `PublicKey` built from a point or from a zero secret key could still carry it, and any message set has a passing signature under it. `Proof.encodedLen` and `randomScalarCount` saturate instead of overflowing.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** two tests only (a `keyGenWith` suite whose hash gives 0, a `Scheme` suite whose `B` is the identity), killing the last two mutants of the audit; nothing in the published API changed.
- **2026-11-24** — **BEHAVIOURAL, not breaking:** `skToPk` / `SecretKey.fromBytes` / `toBytes` zero 56 KiB of stack after their body (were 24 KiB) and `sign` 32 KiB (was 8 KiB): bls12_381's fixed-window scalar multiply (2026-11-24) deepened the bodies to 26.8 / 15.1 KiB, and the ReleaseFast dead-stack probe's residue rule found secret-dependent bytes below the old burns. Same results; a few microseconds more per call.
- **2026-11-23** — **BEHAVIOURAL, not breaking:** `skToPk` / `SecretKey.fromBytes` / `toBytes` and `proofGen` zero 24 KiB of stack after their body (were 4 KiB and 8 KiB): the dead-stack probe's new residue rule (`testkit.stackprobe.residueOf` over its snapshots) found 6.8 KiB of `skToPk`'s G2-multiply frames and 3.9 KiB of `proofGen`'s below the old burns, intermediates the needle model does not name.
- **2026-11-18** — **NO CONSUMER-VISIBLE CHANGE:** `burn.WipeAllocator` is replaced by the shared `wipealloc` module's `WipingAllocator` (same code; new dependency `wipealloc`); the stack-burn helpers in `burn.zig` are unchanged. The moved code has its own whole-module mutation run (8/8 killed).
- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-18** — Ported to Zig 0.17.0. `strRepeat` helper is now `inline fn` (a non-inline call made the `++` result a dangling stack temporary).
- **2026-10-10** — tests: deterministic fuzz driver `BBS_FUZZ` over the three decoders (`bbs-signature`, `bbs-public-key`, `bbs-proof`; what decodes also re-encodes to the same octets) plus two new oracles, `bbs-sign-verify` (SHA-256 and SHAKE-256 suites: a signature this module issued verifies; a flipped octet, another message, another header and another key do not) and `bbs-proof-verify` (random disclosed subsets of three messages: the proof verifies; a flipped octet, another disclosed message and another presentation header do not). No change in `src/` outside tests.
- **2026-10-09** — **Fix: the small dead-stack burns left up to 63 bytes unzeroed.** With 32-byte
  vector stores LLVM realigned the frame of a burn of 2 KiB or less (`and $-32, %rsp`), and the 32..63
  bytes between the zeroed buffer and the saved frame pointer kept whatever a callee had left there
  (a 32-byte scalar survived in `voprf`'s probe). Here that was `rng_burn` (2 KiB). Every burn now uses 16-byte
  stores, which need no realignment. No API change.

- **2026-10-09** — **BREAKING, HIGH: every BBS entry point left its secrets on the dead stack
  or in freed heap.** New ReleaseFast stack probe (`stackprobe_test.zig`: stack window plus a
  scanned heap arena), 5 calls each, before → after: `keyGen` SK 40, the key material 5 and the
  derive buffer 10; `sign` SK 10 and `1/(SK+e)` 10 on the stack, the message scalars 40 in freed
  heap; `calculateRandomScalars` the raw entropy 15 and the scalars 170; `proofGen` r1 15, r2 20,
  e~ 10, r1~ 20, r3~ 20, m~ 20, r3 = 1/r2 20, r1*r2 10, the signature's `e` 30 and `A` 75 on the
  stack, the undisclosed messages' scalars 20 in freed heap — all now 0 (`skToPk` was 0 before;
  its API follows the rule). Secrets in by pointer, out through an out-param, bodies one frame
  down and burned, scratch heap through a `WipeAllocator` (`burn.zig`):
  - `keyGen(out: *SecretKey, key_material, key_info, key_dst) KeyGenError!void` and
    `keyGenWith(Suite, out, ..)` (`out` zeroed on error); `skToPk(sk: *const SecretKey)`;
    `SecretKey.fromBytes(out: *SecretKey, bytes: *const [32]u8)` and
    `SecretKey.toBytes(self: *const SecretKey, out: *[32]u8)`.
  - `sign(allocator, sk: *const SecretKey, pk, header, messages)`; `proofGen(allocator, pk,
    signature: *const [80]u8, header, ph, messages, disclosed_indexes, random_scalars)` (the
    signature's `A` and `e` link presentations). Same shapes on `Scheme(Suite)`.
  - `ciphersuite.calculateRandomScalars(out: []Fr, io)` fills the caller's array (was a
    `comptime count` and a by-value return); the caller wipes it after `proofGen`.
    `mockedRandomScalars` still returns by value: its output is public by definition.
  - Not covered: the caller's own copies of `random_scalars` and of the messages, and
    `expand_message`'s internal hash blocks beyond the burn (not recomputable through the public
    API; the burn covers them, the probe has no needle for them).

- **2026-10-06** — **ADDED:** the draft's second ciphersuite, **BLS12-381-SHAKE-256**
  (`BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_`, draft-12 §7.2.1): `bbs.shake256.sign/verify/proofGen/
  proofVerify`, `bbs.Scheme(Suite)`, `bbs.sha256` (= the top-level functions), `keyGenWith(Suite,
  ..)`, `ciphersuite.Suite(.sha256 / .shake256)` with `ciphersuite.Sha256`/`Shake256` (the old
  top-level `ciphersuite.*` names stay, as the SHA-256 suite). Byte-exact on all of the draft's
  SHAKE-256 vectors (§8.3, Appendix D.1: keys, generators, `P1`, message scalars, mocked
  scalars, hash-to-scalar, 3 valid + 6 invalid signatures, 5 proofs), via the new
  `bls12_381.hash_to_curve.expandMessageXof`. The SHA-256 path's bytes are unchanged (ctgrind
  output pin did not move). Scope mvp -> core.
- **2026-10-06** — **BREAKING (wire format and signatures), API ADDED:** the pin moves from
  draft-irtf-cfrg-bbs-signatures-04 to **-12**, verified byte-exactly against the draft's own
  BLS12-381-SHA-256 vectors (§8.4, Appendix D.2: key pair, generators, message scalars, mocked
  random scalars, 3 valid + 6 invalid signatures, 5 proofs, hash-to-scalar), extracted by the new
  `tools/gen_kat_vectors.py`. Changes: `sign` hashes `e` over `(SK, msgs.., domain)` (domain
  last), so signatures differ from -04; `Proof` is `(Abar, Bbar, D, e^, r1^, r3^, m^.., c)` —
  fields `d`, `e_hat`, `r1_hat` replace `r2_hat`, 272 + 32·U octets (was 192 + 32·U) —
  and `proofGen` takes `5 + U` random scalars (was `3 + U`); new `randomScalarCount(U)`,
  `Proof.floor_bytes`. The challenge interleaves each index with its message. A -04 signature or
  proof does not verify any more. `proofGen` also refuses a zero `r1` (it already refused the
  zero scalar it inverts). ctgrind proofgen 9 -> 15 contexts, all on published values or the
  blinding scalars' zero-checks. Mutation run 19/19 killed (one test added).
- **2026-10-05** — Mutation run: 28 of 28 killed, 0 equivalent; 5 tests added
  (identity and out-of-subgroup points in every decoded slot, `proofGen`/
  `proofVerify` index and count edges, a duplicate index, a proof over a forged
  signature that only the pairing check refuses, `keyGen` length edges). No
  code change.
- **2026-10-03** — `PublicKey`/`Signature`/`Proof.fromBytes` rely on `bls12_381`'s checked
  decoders for the subgroup check (errors unchanged); one check per point instead of two.

- **2026-09-09** — `NOTICE` becomes a third-party attribution instead of a provenance note.
  `src/kat_vectors.zig` reproduces eleven Apache-2.0 fixture files from
  `mattrglobal/pairing_crypto` verbatim, and the old file argued they were "data, not source
  code subject to a nontrivial license obligation beyond attribution" — attribution IS the
  obligation. Sharper than "numbers": six entries carry the upstream suite's own English case
  names ("valid multi-message signature, multiple messages revealed proof"), which are
  authored prose, not a fact with one correct expression. Apache-2.0 is now reproduced in
  full per §4(a), with a §4(b) statement of what changed (JSON values to Zig declarations).
  §4(d) does not fire: the upstream ships no NOTICE.

- **2026-09-07** — Test-only, no production change: all three fuzz targets were
  replaying a single input. `fuzzProofFromBytes` opened `smith.bytes(&buf)` and then
  drew its length with `smith.valueRangeAtMost(u32, 0, 352)`; a ranged `Smith` draw
  reads eight octets as a little-endian `u64` and returns the range MINIMUM when fewer
  than eight remain, and `bytes` had already eaten them — so `len` was **0** on every
  round the ordinary lane ever ran, and `Proof.fromBytes` returned
  `InvalidProofEncoding` off the length check with the proof sitting unread in `buf`.
  Replaced with one `smith.slice(&buf)`. The other half was the corpus: none of the
  three targets had one, so outside `--fuzz` each executed exactly one input for ever
  (the all-zero buffer). A `bls12_381` point in the form these decoders accept is
  structurally unreachable from arbitrary bytes — a compressed G1/G2 string has to land
  on the curve AND in the prime-order subgroup — so the seeds come out of the module's
  own `sign`/`proofGen` with the draft's mocked scalars, plus targeted perturbations.
  Measured by the three new `corpus:` guards: Signature 5 non-zero seeds / 1 accepted,
  PublicKey 4 / 2 accepted / 2 distinct keys (the y-sign flip decodes to -P), Proof 9
  non-empty of 10 / 3 accepted / 4 `m_hat` scalars decoded. The `m_hat` and distinct-key
  counts are pinned deliberately: `accepted > 0` would survive a corpus that collapsed
  onto one frame, those numbers would not.

- **2026-08-18** — Portability fix (`check-portable`): `createGeneratorsWithSeed`'s
  generator-index loop counter `i` was `u64`, used both to index `out[i - 1]` and to
  serialize `I2OSP(i, 8)` into the wire format — the array index fails to compile on a
  32-bit target. `i` only ever ranges over `1..=count`, and `count` is already `usize`
  (it bounds the `allocator.alloc` call), so there was no actual need for `u64`; narrowed
  `i` to `usize` (`writeInt(u64, ...)` still accepts it via ordinary implicit widening).
  Pure type annotation, identical semantics on every target that already built — no new
  test. Verified: `zig build portable-bbs` no longer errors on this site (a separate,
  pre-existing `[wasi-surface]` gap — `clock_gettime`/`Environ.view`, unrelated to this
  fix — still blocks the module) and `zig build test-bbs --summary all` (42/43, 1
  pre-existing skip).
- **2026-08-13** — Test-only, neither BREAKING nor BEHAVIOURAL: `bbs.zig` gained a
  seam test proving `calculateRandomScalars`'s `entropy.fill` draw is
  actually read (two draws of the same count from the same `io` must
  differ) and that the production `sign`/`proofGen`/`proofVerify` path
  still round-trips with freshly drawn blinding scalars. Before this, the
  blinding-scalar draw could be replaced by a constant and the suite
  stayed green — confirmed by mutating the draw (`@memset(&buf, 0x42)`)
  and watching the new test fail (41 pass, 1 skip, 1 fail), then reverting
  to green (42/43, 1 skip unchanged). Does not distinguish real entropy
  from a varying-but-weak PRNG; see the test's own comment.
- **2026-08-12** — `ciphersuite.calculateRandomScalars` draws through the new `entropy`
  module (`entropy.fill`, i.e. `std.Io.randomSecure`) instead of
  `io.random`. Not breaking: `fill` returns `void`, so the signature still
  returns a plain `[count]Fr`. `std.Io.random` is a CSPRNG whose contract
  permits a silent fallback to a weaker seed (`std/Io.zig:2462`) and the
  default `Io.Threaded` takes it, seeding from pid + wall clock + an ASLR
  pointer. These are `proofGen`'s blinding scalars `r1,r2,r3,m̃ⱼ`;
  predicting them de-anonymises the proof and links presentations back to
  one credential, which is precisely what the scheme exists to prevent.
  `mockedRandomScalars` — the draft's deterministic mocked RNG — is
  untouched, and the KAT path never went near `io` in the first place.
- **2026-07-18** — Security audit: four findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Verified: byte-exact
  against `mattrglobal/pairing_crypto`'s official draft-irtf-cfrg-bbs-signatures-04
  fixtures.
