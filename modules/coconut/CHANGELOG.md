# coconut — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING, SECURITY (forged credentials by misuse):** A requester could forge a credential when a signer
  took the base `h` of `psSignWithSecret` from them. Affected: tags 2026-08-15 to 2026-12-19. `psSignWithSecret(sk, parameters, attributes)` computes the signing base itself; it was
  `psSignWithSecret(sk, h, attributes)`, and a caller that used one `h` for two attribute vectors gave out what forges a
  third (the hazard `signPartial` lost the same day; this is the single-key reference path). The credential is byte for
  byte the same for `h = parameters.commonBase(attributes)`. The form with a caller-chosen base is
  `credential.psSignWithBaseForTest`, for tests only.
- **2026-12-23** — **Performance:** `aggregateCredential` and `aggregateVerificationKeys` compare the authority indices
  once per call instead of once per index: quadratic, not cubic, in the number of partials or shares. New
  `lagrange.checkIndices` and `lagrange.coefficientChecked`; `coefficientAtZero` answers as before.
- **2026-12-23** — **BREAKING, SECURITY, FIX (forged credentials by misuse):** A requester could forge a credential when an authority took the signing base `h` of `signPartial` from them, and the documentation did not warn of it. Affected: tags 2026-08-15 to 2026-12-19. `signPartial(share, parameters, attributes)` computes the base itself (`parameters.commonBase(attributes)`); before, it was `signPartial(share, h, attributes)`. An authority that took `h` from the requester could be made to sign two attribute vectors on one base, and the two signatures combine into a valid credential on a third vector nobody issued. Callers drop their `commonBase` call and pass their own `Parameters`; the partial is byte for byte the same as before for a base that was computed that way. The share, the parameters and the attributes must agree on the attribute count (`error.MismatchedAttributes`); `error.InvalidEncoding` for a bad base can no longer happen here. A call costs the authority one attribute commitment (a G1 multiplication per attribute) and one hash-to-curve more, which it had to spend anyway to use the function safely. `psSignWithSecret`, the single-signer reference path, still takes `h`.
- **2026-12-22** — **BREAKING, SECURITY, FIX (forged credentials, HIGH):** A requester of blind issuance could
  forge a credential with public attributes that no authority had agreed to. Affected: tags 2026-11-25 to
  2026-12-19.
  `verifyBlindSignRequest` and so `blindSign` now check that the commitment holds the public attributes the
  authority is asked to sign. Before, they were only hashed into the challenge: a requester could commit to
  anything, get two requests with one commitment and different public attributes past the check, and combine
  the two signatures (both on the base `H(cm)`) into a valid credential on public attributes no authority had
  agreed to. Blind issuance with public attributes is affected since it was added (2026-11-21); publicly
  issued credentials and requests with private attributes only are not. The proof carries the fixed response
  `-c*m` for a public attribute, so the format and its length are unchanged and an old authority accepts a new
  request, but a request prepared by an older version is `error.InvalidProof`: update the requesters with, or
  before, the authorities.
- **2026-12-22** — **BREAKING, no-panic sweep:** a wrong attribute count is an error instead of an `assert`: `Parameters.commitAttributes`, `Parameters.commonBase`, `kappaPlain`, `signingExponent` and `psSignWithSecret` return `error.MismatchedAttributes` (callers add `try`; `psSignWithSecret` also refuses a base that is the identity or outside G1, as `signPartial` does), `psVerifyPlain` returns false. `ShowProof.toBytes` returns `CoconutError` and refuses more than 65535 attributes, which its two-byte count cannot hold, and a mask that does not fit the responses (`error.InvalidDisclosure`); `BlindSignRequest.toBytes` returns `BlindError` and refuses proof vectors of the wrong length. `dkg.part2` / `part3` gain `error.InvalidParameters` for a secret package no part wrote, `dkg.part1` returns it for a `(q + 1) * t` that overflows, `dkg.verifyProofOfKnowledge` is false for `t < 2`. Parameters whose `hs` is not `q` long are `error.MismatchedAttributes`. New: `Parameters.consistent`. Doc: an authority computes `h` for `signPartial` itself.
- **2026-11-28** — NO CONSUMER-VISIBLE CHANGE: the 2026-11-28 delta mutation run adds tests for blind issuance and the dealer-free key generation, and a stack-probe needle.
- **2026-11-24** — **BEHAVIOURAL, not breaking:** the key operations (`keygen`, `VerificationKey.fromSecret` / `fromShare`, `dkg.part1`/`part2`/`part3`'s share check) zero 52 KiB of stack after their body (were 24 KiB), the signing operations (`psSignWithSecret`, `signPartial`, `elgamalKeyGen`, `blindSign`, `unblind`) 32 KiB (were 12 KiB) and `proveCredential` / `prepareBlindSign` 60 KiB (were 32 KiB): bls12_381's fixed-window scalar multiply (2026-11-24) deepened them, and the ReleaseFast dead-stack probe's residue rule found secret-dependent bytes below the old burns. Same results.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — Added: dealer-free key generation, `coconut.dkg` (`part1`/`part2`/`part3`, frost-core's two-round Pedersen DKG per key component, Feldman commitments in G2): the output `SecretKeyShare` and `PublicKeyPackage` (group `VerificationKey`, every `VerificationKeyShare`) feed `signPartial`, `blindSign` and the aggregations unchanged; a bad proof of knowledge or share names the sender in `culprit`. Bodies burned and stack-probed.
- **2026-11-21** — **NO CONSUMER-VISIBLE CHANGE:** ctgrind harness targets for blind issuance (`blind_prepare`, `blind_sign`, `unblind`) in `src/ctgrind_harness.zig`; no library code moved.
- **2026-11-21** — Added: wire forms for blind issuance, `BlindSignRequest.toBytes`/`fromBytes` and `BlindSignature.toBytes`/`fromBytes` (exact length, G1 subgroup checks and canonical scalars on decode).
- **2026-11-21** — Added: blind issuance (paper §4.3, `blind.zig`): `ElGamalKeyPair`/`elgamalKeyGen`, `prepareBlindSign` (commitment, ElGamal ciphertexts of the private attributes, formation proof `π_s`), `verifyBlindSignRequest`, `blindSign` (refuses a failed proof with `error.InvalidProof` and any point outside G1), `unblind`; `BlindError`. Secret-touching bodies are burned and stack-probed.
- **2026-11-20** — **NO CONSUMER-VISIBLE CHANGE:** tests and test fixtures only (pinned show-challenge transcript, generator and common-base bytes, argument-error, torsion and aggregation-base cases), from the whole-module mutation run (143/145 killed, 2 equivalent); no production code moved.
- **2026-10-18** — Ported to Zig 0.17.0. Tests: `@typeInfo(fn)` uses `param_types` (`?type` elements).
- **2026-10-10** — tests: deterministic fuzz driver `COCONUT_FUZZ`: `coconut-credential-decode`, `coconut-partial-decode` (genuine encodings with 0-3 octets damaged; what decodes re-encodes to the same octets), `coconut-showproof-decode` (corpus entry damaged; same canonical round trip) and `coconut-protocol` (2-of-3 issuance, aggregation, show, verify; the wire form verifies; another context, key, mask or disclosed value and one flipped octet of the encoded proof are refused). No source change.
- **2026-10-09** — **Fix: the small dead-stack burns left up to 63 bytes unzeroed.** With 32-byte
  vector stores LLVM realigned the frame of a burn of 2 KiB or less (`and $-32, %rsp`), and the 32..63
  bytes between the zeroed buffer and the saved frame pointer kept whatever a callee had left there
  (a 32-byte scalar survived in `voprf`'s probe). Here that was `eval_burn` (2 KiB). Every burn now uses 16-byte
  stores, which need no realignment. No API change.

- **2026-10-09** — **BREAKING, HIGH: key generation, partial signing and the show left
  the authority and user secrets on the dead stack.** New ReleaseFast stack probe
  (`stackprobe_test.zig`: known randomness through the seeded path, the heap `keygen` and the
  prover used scanned too), 5 calls each, before → after: `keygen` the shares' `x` 30, `y` 20 and
  the Shamir coefficients 50; `VerificationKey.fromSecret` `x` 20, `y` 10;
  `VerificationKeyShare.fromShare` share `x` 20, `y` 10; `psSignWithSecret` `x` 10 and the
  signing exponent 10; `signPartial` share `x` 20 and the exponent 10; `proveCredential` a hidden
  attribute 5 and `r'`/`r`/`r~`/`m~_j` 30 — all now 0 (negative control 0, positive control found).
  Heap: 0 before and after. Secrets in by pointer, results out through an out-param,
  bodies one frame down and burned (`burn.zig`, 12-32 KiB):
  - `keygen(out: *ThresholdKeys, allocator, io, q, t, n)` and `keygenSeededForTest(out, …)`
    (`out` is written only on success); `Entropy.scalar(self, out: *Fr)`;
    `evalPoly(out: *Fr, poly, x)`;
  - `VerificationKey.fromSecret(allocator, *const SecretKey)`,
    `VerificationKeyShare.fromShare(allocator, *const SecretKeyShare)`;
  - `signingExponent(out: *Fr, *const SecretKey, attributes)`,
    `psSignWithSecret(*const SecretKey, h, attributes)`,
    `signPartial(*const SecretKeyShare, h, attributes)`;
  - `proveCredential` keeps its signature (the attributes were already a slice) but its body is
    burned now.
  - Also fixed: `keygen` freed the Shamir polynomial table twice (and its never-allocated slots)
    when an allocation failed part-way; now only what was allocated, wiped, once.
  - Not in the module: blind issuance (ElGamal key, blinding factors, unblinding), so there is no
    such secret to sweep (SPEC "Backlog / deferred" already tracks it).
  - ctgrind: `scripts/checks/ctgrind-expected.tsv` and the pinned source digests are not
    re-pinned here (outside the module); the harness calls follow the new API.
- **2026-10-05** — Mutation run: 30 of 36 killed, 6 equivalent; 7 tests added and
  1 extended (the σ₁' = 1 universal forgery, a ν and an `s` with an order-3
  component, the proof's own mask, extra disclosed values, a zero `r'` draw,
  every `ShowProof.fromBytes` refusal, `signPartial`/`aggregateCredential`
  input refusals, a zero Lagrange node, mismatched vk shares). No code change.
- **2026-10-03** — `decodeG1`/`decodeG2` rely on `bls12_381`'s checked decoders, which
  now refuse a point outside the subgroup themselves (the hole of `c8d601e7` closed
  at the source).
- **2026-10-03** — **BREAKING (API + transcript):** the show proof is bound to the
  verifier, and the verifier states what it asked for. `proveCredential` /
  `proveCredentialSeededForTest` take a trailing `context: []const u8` (the verifier's
  nonce, session id and name), hashed into the challenge right after the DST; the DST
  is now `…SHOW-V02_CHALLENGE_`, so V01 proofs no longer verify. `verifyCredential`
  takes `disclosed` (the mask the verifier asked for) before `disclosed_values` and
  `context` after it; a proof revealing a different set returns `false`. Before, the
  mask came from the proof: a gate expecting attribute 0 accepted a proof revealing
  attribute 2 with the same value, and any recorded show replayed to any verifier of
  the same authority set. Migration: add the two arguments at every call; issue a
  fresh nonce per show and refuse repeats. Relation audit MED items 1–2.

- **2026-10-03** — **⛔ Security fix: no subgroup check → universal forgery.** Every
  `G1`/`G2` point a credential or show proof carries was decoded with
  `fromBytesCompressed`, which checks the curve only. A point `T` whose order divides
  the `G1` cofactor is invisible to the pairing (the ate pairing is a power of the
  reduced Tate pairing, trivial on `[r]E`), so `σ = (T, 1)` passed `psVerifyPlain` for
  every key and every attribute vector, and a show proof built from public data alone
  (`σ₁' = T`, `σ₂' = ν = 1`, blinding `r = 0`) passed `verifyCredential` — no
  authority needed. Now `Credential`/`PartialCredential`/`ShowProof.fromBytes` refuse
  points outside the subgroup (`error.InvalidEncoding`), `psVerifyPlain` and
  `verifyCredential` check every point again (in-memory structs never pass a
  decoder), and `signPartial` refuses an `h` outside `G1` or the identity (`[e]T`
  would hand out the signing exponent mod the order of `T`). Regression test builds
  both forgeries; with the verify check removed it fails on `ShowForgeryAccepted`.
  Found by the 2026-10-03 relation audit. ⚠ Behaviour change: inputs that used to
  decode now return `error.InvalidEncoding`; none of them could come from an honest
  party.



- **2026-09-07** — `fuzzShowProofDecode` had only ever decoded the empty slice. It drew its
  bytes with `smith.bytes(&buf)` and then took a length from
  `smith.valueRangeAtMost(u16, 0, 1024)`; a ranged `Smith` draw reads eight octets as a
  little-endian `u64` and returns the range MINIMUM when fewer remain, and `bytes` had already
  consumed them — so `len` was 0 on every input and `ShowProof.fromBytes` refused on its
  `bytes.len < 2` line. The "attacker-controlled count vs. actual buffer length" surface the
  harness's own comment describes was never entered once. Now one `smith.slice(&buf)` call,
  plus an eight-seed corpus built through the module's own `toBytes` (a valid `ShowProof`
  carries four compressed group elements and three `Fr` scalars, so nothing hand-written gets
  past `g1.fromBytesCompressed`) covering the round-trip encoding, a short encoding, an
  out-of-range `disclosed` octet, a `q` of `0xFFFF` against the real length, `q = 0`, an extra
  scalar, an all-zero body and a two-octet stub. Measured: **0 of 8 seeds non-empty, 0 proofs
  decoded and 0 disclosure octets walked before; 8 of 8 non-empty, 1 decoded, 3 disclosure
  octets walked and 7 typed errors after.**

- **2026-08-12** — **BREAKING:** `keygen` and `proveCredential` take `io: std.Io` instead of
  `random: std.Random`, and draw from `std.Io.random` — contractually a
  CSPRNG. The old shape did not merely permit the mistake, it *taught* it:
  `keygen`'s doc comment said "seed it for deterministic tests" with nothing
  saying "and never in production". A consumer who followed that advice
  shipped an authority master secret `(x, y₁…y_q)` that is a pure function of
  the seed — anyone who recovers the seed issues arbitrary valid credentials
  for the whole system, and the `t`-of-`n` threshold split becomes decoration
  because the dealer's secret never had to be reassembled from shares. On the
  show side, witness nonces that repeat across two proofs let a verifier who
  sees both extract the HIDDEN attributes and the blinding `r` by the standard
  two-transcript Sigma-protocol argument, i.e. exactly the privacy selective
  disclosure exists to provide.

  The guarantee is now at the type: a `std.Random.DefaultPrng` is not
  expressible at a `std.Io` parameter. This is the `bbs`/`ibe`/`tlock` shape.

  **Migration:** obtain an `Io` (`std.Io.Threaded.init(gpa, .{})` then
  `.io()`) and pass it where the `std.Random` used to go. Coconut has no
  published byte-exact test vector (`SPEC.md` §3), so no consumer needs a
  deterministic issuance; test suites that do can call the new
  `keygenSeededForTest` / `proveCredentialSeededForTest`, whose names are the
  signal. New public `Entropy` union backs both paths.
- **2026-07-18** — Security audit: two findings fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Modeled on `asonnino/coconut` (Python) /
  `nymtech/coconut` (Rust/Go) — no byte-exact vector exists for Coconut; anchored
  internally on the deterministic PS pairing-verify identity (design reference, not a
  test anchor).
