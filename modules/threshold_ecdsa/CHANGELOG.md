# threshold_ecdsa — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY, BEHAVIOURAL: `interop.parse` refuses a JSON object of more than 1000 members** (`error.InvalidJson`), before the parse. The parser's object map has a fixed hash seed, so a co-signer could send about 90 000 colliding member names within the 1 MiB limit and hold a core for tens of seconds (extrapolated from a measured 28.5 s for 1.1 MB). The crate's own messages have a handful of members per object. New dependency: `jsontext`.
- **2026-12-22** — **BREAKING, no-panic sweep:** an abort is final in every party type. `signing.Signer`, `keygen.Party` and `aux_info.Party` now do what the README said and `refresh` / `reshare` already did: after a failed check of a peer's message the secrets are wiped, `stage` is the new `Stage.failed` and every further call is `error.WrongStage`. Before, the same round could be run again with other messages. Callers that retried a round start a new session instead; `error.InvalidInput`, `error.WrongStage` and `error.OutOfMemory` still leave the party as it was, and `Signer.finishSign` can still be repeated. An exhaustive `switch` over one of the three `Stage` enums needs the new member. `normalizeS` returns `error{InvalidInput}![32]u8`: an `s` that is not below the group order was `unreachable`. `Signer.verifyRound2` called before `round2` or with another number of messages than signers is `error.WrongStage` / `error.InvalidInput` (it read uninitialised or foreign memory). Also refused now: a hand-built presignature whose Γ is the identity (`error.InvalidInput`; its partial signature gave away `k`), a key share with more than 64 public shares in `refresh.Party.init`. `protocol.bit`, `lagrangeAtZero`, `lagrangeAt`, `interpolate`, `refresh.peerReuse` and `reshare.feldman.Params.oldN` bound an index out of range instead of overflowing. README: what a caller must do so that no nonce or presignature is used twice. Same messages, same signatures.
- **2026-12-13** — **SECURITY (timing, builds for baseline `x86_64`): secret point multiplications run on the sibling `k256`, not on std's secp256k1.** With `-Dcpu=x86_64` LLVM compiled std's constant-time table select into a branch taken by whether a nibble of the secret scalar is 1. It was in every multiplication by a key share, a nonce or a polynomial coefficient; builds for an AVX2 CPU did not have it (found with ctgrind, read in the disassembly). The tag 2026-12-11 makes the same std calls (the measurement was on later code). Same results: every committed `cggmp24` vector, and the crate accepts the messages of complete Zig runs. `protocol.Secp256k1` is now `k256`'s type, with std's API (the scalars stay std's); code that passes std points to `protocol` functions must convert them (`toCompressedSec1` / `fromSec1`). New dependency: `k256`. Speed: not measured.
  Affected: tags 2026-12-07 to 2026-12-11.
- **2026-12-13** — **SECURITY (dead stack):** `codec.encodeSecret` / `decodeSecret`, `interop.writeSecret` / `readSecret` and `presignature_store` zeroed 16 KiB of used stack, but validating a key share reaches 26 KiB. `codec` and `interop` left about 1,000 non-zero bytes below the zeroed region; they were counted, not identified, and no key share was found among them. The std-based code before this change had the gap too, and the tag 2026-12-11 has the same burns and the same validation. All of them zero 64 KiB now. Callers need that much free stack.
  Affected: tags 2026-12-07 to 2026-12-11.
- **2026-12-12** — **SECURITY, BREAKING: `refresh.Party` ends with a confirmation round, and resharing messages are bound to their run.** One malicious party could make a single victim abort a refresh while the others finished and erased their old shares. `refresh.Party.finish` now takes `random` and returns a `Confirmation` (was: the epoch id, now `party.rid`); the new `confirm` reaches `Stage.done` only with every party's, and the stage after `finish` is the new `.finished`. Persist the new share and the confirmation before sending it; erase the old share, and sign with the new one, only at `.done`. `Confirmation` (also `reshare.Confirmation`, was a 32-byte digest) is `digest`, `r`, `z`: a digest of the run plus a Schnorr proof of the sender's new share, so a copy forwarded by another party is as good. `reshare.Party.finish` takes `random`; new `reshare.Party.held` (what to persist before confirming), `refresh.checkConfirmations` and `reshare.checkConfirmations` (the verdict of `confirm` after a restart). A replayed complete set of an earlier resharing's dealings passed the new committee's checks: `reshare.feldman.Dealing` is now `{ session, commitments }` and `DealtShare` `{ session, s }`, `Dealer.init`, `Receiver.init` and `newPublicShares` take the `sid`, and a message of another run is `error.WrongSession` (nothing wiped, `finish` can be repeated; it names a slot, not a culprit). New `codec` kinds `confirmation`, `reshare_dealing`, `reshare_dealt_share`. The crates' own rounds keep their bytes.
  Affected: tags 2026-12-07 to 2026-12-11.
- **2026-12-12** — **SECURITY, BEHAVIOUR CHANGE: `reshare.Party.confirm` no longer aborts on `ConfirmationMismatch`.** It wiped the new share and aux info, so one malicious new party could send the right digest to the old dealers (which then erase) and a wrong one to an honest new party, and destroy that party's good share. Now the stage stays `.finished`, nothing is wiped, `blame_new` names the parties and `confirm` can be called again, as for `ConfirmationMissing`. **BREAKING:** `reshare.Part.confirmation` is gone (no abort carries it). **`interop.parse` refuses JSON nested deeper than the new `max_json_depth` (64)**: `deinitSecret` recurses over the tree, and 1 MiB of `[` overflowed the stack. Docs corrected: what a replay of a whole earlier resharing does, and that `refresh` needs the caller's acknowledgement from every party before anyone erases. Found by an independent review.
  Affected: tags 2026-12-07 to 2026-12-11.
- **2026-12-12** — **SECURITY (timing), no API change:** two secret-dependent branches removed. Every sampled secret scalar (nonces, polynomial coefficients, k, γ) and the share-refresh masks were tested for zero with an early exit, so the time told how many leading octets are zero. In signing round 3 the running sum of the MtA shares went through std's scalar addition, compiled here to a branch on the secret carry (with three or more signers it depended on the shares); the shares are now summed over the integers and reduced once. Outputs are unchanged. Also: `issuePartialSignature` burns 16 KiB of stack instead of 8, and ctgrind and dead-stack probes cover the keygen, aux-info, signing and share-refresh parties.
  Affected: tags 2026-12-07 to 2026-12-11.
- **2026-12-09** — **Tests only (no API or behaviour change): dead-stack probe rows for the key-maintenance parties.** `src/stackprobe_test.zig` now measures, in ReleaseFast and for every party of a three-party run, `refresh.shares.Party.init` / `round3` / `finish`, `refresh.Party.init` / `round3` / `finish` and `reshare.Party.init` / `round1` / `round3` / `finish` / `takeKeyShare`, with the residue rule and burn presence on each call (needles: old and refreshed shares, `y_ij`, coefficients, `tau`, DH points, masks, dealt shares, fresh and old Paillier / ring-Pedersen primes, the call's RNG stream). No residue found; sensitivity checked by cutting each burn to 256 B (the probes then fail). Entry points, needles and burn depths in SPEC § Verification; the keygen, aux-info and signing parties stay open.
- **2026-12-09** — **NO CONSUMER-VISIBLE CHANGE:** `aux_info.Primes.generate`'s body and burn take the prime size as a comptime parameter (`generateBits`; `generate` passes `params.prime_bits` as before), exposed to tests only as `Primes.testing_generate_bits` (`void` outside `zig test`). New `src/primes_stackprobe_test.zig`: a `testkit.stackprobe` case of that body + burn at 256 bits per prime (ReleaseFast; the four primes as needles, the residue rule for the rest); removing the burn fails it.
- **2026-12-08** — **NO CONSUMER-VISIBLE CHANGE:** `hd.derivePublicShift`'s accept-or-retry loop is a private `fromHmac` taking the first `I`, so tests reach the SLIP-10 retry (`I_L = q`, `I_L = 2^256 − 1`, an identity child `I_L = q − 1` on `K_par = G`) and the `I_L = 0` no-retry case; expected values from the SLIP-10 rule and std's base-point multiplication.
- **2026-12-08** — `aux_info.generateSafePrime` now calls `montint.prime.generateSafe` (the private search loop moved to `montint`, same draws and output); no behaviour change.
- **2026-12-08** — **Tests only (no API or behaviour change): negative tests from the whole-module mutation audit.** 94 tests in `audit_proofs_test.zig`, `audit_proofs2_test.zig`, `audit_proofs3_test.zig`, `audit_protocol_test.zig`, `audit_protocol2_test.zig` and `audit_refresh_test.zig`. Each one corrupts one field of an honest proof, message, share or presignature record, or gives a wrong length, a duplicate index or a stale stage. It then asserts the exact error and blame. They kill 330 mutants that the honest-run suites left alive. No defect was found.
- **2026-12-07** — **BREAKING: the GG18/GG20 layer is removed; CGGMP24 (cggmp24 0.7.0) is the module.** Gone with no replacement under the old name: the namespaces `mta`, `zkproofs`, `presign`, `ecproofs`, `aux_proofs`, `fac_proof`, `gate` and the old `aux_info` and `signing` (`signWithShares`, `presign.Party`, `Presignature.toBytesAlloc`, the GG20 identifiable-abort openings, the Ed25519 message keys and signed attestations); and every root declaration of that layer: `Secp256k1`, `Scalar`, `Ns`, `Ne`, `Element`, `ElementError`, `ShamirShare`, `FeldmanCommitments`, `SplitError`, `SplitResult`, `splitSecretKey`, `groupPublicKey`, `DerivePublicKeyShareError`, `derivePublicKeyShare`, `ReconstructError`, `reconstructSecret`, `aux_modulus_bits`, `aux_modulus_bytes`, `AuxModulus`, `AuxFe`, `AuxParams`, `min_aux_generate_bits`, `sieveRejects`, `isProbablePrime`, `isProbablePrimeBE`, `paillier_blum_prime_bytes`, `PaillierBlumKey`, `GeneratePaillierBlumError`, `generatePaillierBlum`, `PaillierBlumFromPrimesError`, `paillierBlumFromPrimes`, `paillierModulusAsAux`, `AuxTrapdoor`, `auxLogInverse`, `AuxParamsWithTrapdoor`, `auxParamsWithTrapdoorFromSafePrimes`, `generateAuxParamsWithTrapdoor`, `generateAuxParams`, `key_size_floor_bytes`, `nTildeMeetsFloor`, `paillierNMeetsFloor`, `paillierGeneratorIsStandard`, `PartyPublicKeys`, `decodeMessageKey`, `messagePublicKey`, `PublicKeys`, `KeyShare`, `KeygenError`, `keygenTrustedDealer`, `hardened_index_min`, `DeriveChildError`, `ChildTweak`, `childTweak`, `deriveChild`. Their successors: dealer-free keygen `keygen` + `aux_info` (no trusted dealer needed; `spof.TrustedDealer` imports a key), signing `signing.Signer` / `sim`, presignature persistence `presignature_store` (the store/pool contract carried over), BIP-32 `hd` + `SignOptions.derivation_path`, key export `spof.reconstructSecretKey`. The tss-lib anchor (`tools/tsslib`, its vectors) is gone with it: its 2048-bit moduli are below cggmp24's 3071–3072-bit range. The `paillier` dependency is dropped (`montint` only). The fuzz harnesses `tecdsa-feldman` … `tecdsa-combine`, the ctgrind targets `share` … `open7` and the old dead-stack probe went with the code.
- **2026-12-07** — **BREAKING: `threshold_ecdsa.cggmp24` is promoted to the module root; the `cggmp24` namespace is gone (no alias).** Mapping: `threshold_ecdsa.cggmp24.<name>` → `threshold_ecdsa.<name>` for `params`, `protocol`, `aux_info`, `keygen`, `signing`, `hd`, `spof`, `sim`, `presignature_store`, `codec`, `interop`. Internal now (no longer reachable from outside; nothing outside needs them): `num`, `encode`, `hashrng`, `common`, `pi_sch`, `pi_elog`, `pi_enc`, `pi_enc_elg`, `pi_aff_g`, `pi_mod`, `pi_fac`, `pi_prm`. New root aliases: `CoreKeyShare`, `AuxInfo`, `Blame` (from `protocol`), `Int` (the integer type of `aux_info.Primes` and `AuxInfo`), `DataToSign`, `PrehashedDataToSign`, `AnyDataToSign`, `Signature`, `verify`, `normalizeS` (from `signing`). Behaviour, wire formats and byte-exactness against cggmp24 0.7.0 are unchanged.
- **2026-12-07** — **BREAKING (moved): the `dkg` module is merged into this one as `refresh` and `reshare`.** Mapping: `dkg.share_refresh` → `refresh.shares` (`Party`, `Round1` … `Round3Unicast`, `upstream_rev`); `dkg.EcdsaRefresh` / `dkg.ecdsa_refresh` → `refresh.Party` / `refresh` (`Stage`, `Round1`, `Echo`, `Round2`, `Part`, `Error`, `OldModuli`, `keyDigest`, the sid labels); `dkg.EcdsaReshare` / `dkg.ecdsa_reshare` → `reshare.Party` / `reshare` (`Params`, whose Feldman part is now the field `feldman` (was `reshare`), `NewSeat`, `Round1`, `Confirmation`, `paramsDigest`, `Stage`, `Part`, `Error`); `dkg.reshare`, `dkg.ReshareParams`, `dkg.ReshareDealer`, `dkg.ReshareReceiver` → `reshare.feldman`, `reshare.feldman.Params`, `reshare.feldman.Dealer`, `reshare.feldman.Receiver`; `dkg.EcdsaRefreshStage` / `dkg.EcdsaReshareStage` → `refresh.Stage` / `reshare.Stage`. What they are: `refresh.shares` is the threshold share refresh of the UPSTREAM WORK-IN-PROGRESS crate `cggmp24-key-refresh` 0.7.0-alpha.4, byte-exact in both directions at the pinned commit `04e1dd42` (upstream: "Do not use it in production"); `refresh.Party` is OUR OWN COMPOSITION of it with `aux_info` on fresh primes and a refusal of reused moduli (new `CoreKeyShare` and `AuxInfo`, no confirmation round); `reshare.feldman` (Desmedt–Jajodia redistribution with Feldman commitments) and `reshare.Party` (tss-lib's shape: the new committee's aux info and a confirmation round) are OUR OWN COMPOSITIONS, `(t, n)` → `(t', n')` under the same key. The domain-separation labels are unchanged (`zig-libs dkg ecdsa_refresh …`, `zig-libs dkg ecdsa_reshare …`), so messages are byte-identical to the last `dkg`. Caller duties, as before: while a refresh or resharing runs nothing else uses the key; presignatures of the old shares are void (bind presignatures to `presignature_store.keyEpoch`); old holders erase their shares only after every party finished (`refresh`) or `reshare.Party.confirm` reached `.done`, and keep them on an abort; `Dealing` / `DealtShare` carry no session id, so the transport binds them to the run; dealt shares need a confidential channel, `refresh.shares.Round3Unicast` an authenticated one. Fuzz harness `dkg-reshare-receive` (driver `DKG_FUZZ`) → `tecdsa-reshare-receive` (`TECDSA_FUZZ`); the `reshare` ctgrind target and the dead-stack probe rows moved here.
- **2026-12-06** — **cggmp24 layer, review fixes to the presignature store and the codecs (unreleased API, breaking):** `presignature_store.presignatureId(public, binding)` now also hashes the key epoch and the signer position (one id per signer and session: the signers of one session can share a store; label v2), and `keyEpoch`/`presignatureId` hash counts as u64 (no narrowing). `MemoryPresignatureStore` is synchronised (spin lock; `take` atomic, `count` takes `*Self`); the `PresignatureStore` contract states the caller's duties (atomic `take`, durable removal before return, no rollback: there is no tombstone). `dangerousToBytes` refuses an identity or invalid shared key (`InvalidBinding`) and an invalid or identity Γ or non-canonical k̃/χ̃ (new `InvalidPresignature`); `PresignaturePool.put` also checks the presignature against the public data (`PublicDataMismatch`) before storing. `codec`: `KeyInfo.validate`, `PublicAuxInfo.validate`, `validatePresignaturePublicData` (run by `decode`, `encode` and, for the public data, `interop.read`; at least 2 commitments now); the encoders refuse invalid points, identity `NonZero` points and non-canonical scalars, and `encodeSecret` runs `decodeSecret`'s validation. `interop`: `"-0"` refused; `deinitSecret` wipes a parsed tree's strings before freeing. `protocol.interpolate` is `pub`.
- **2026-12-06** — **NEW (cggmp24 layer, unreleased API):** `cggmp24.codec`, the layer's own strict, versioned binary codec (`version ‖ kind ‖ fields` in the crate's field order; fixed-width big-endian integers sized by the crate's verifier bounds, signed fields with a sign octet; compressed SEC1 points; canonical scalars; u16 list counts within `max_parties`): `Kind` (21 kinds: aux info Round1/Echo/Round2/Round3, keygen Round1/Echo/Round2Broad/Round2Uni/Round3, signing Round1a/Round1b/Echo/Round2/Round3/Round4, `PresignaturePublicData`, `KeyInfo`, `PublicAuxInfo`, and the secret `CoreKeyShare`, `AuxInfo`, `Primes`), `encode`, `encodeAlloc`, `encodedLen`, `decode`, `encodeSecret`, `encodedSecretLen`, `decodeSecret` (validates; zeroes its output on error), `peekKind`, `maxLen` and the `max_*` constants (largest: aux info Round3 103 271 bytes), `KeyInfo` / `PublicAuxInfo` with `.of` views. `cggmp24.interop`, the crate's serde JSON written and read: `parse` (≤ `max_json_len` = 1 MiB, duplicate keys refused), `write` / `read`, `writeMessage` / `readMessage` / `messageVariant`, `writeSecret` / `readSecret` (`CoreKeyShare`, `AuxInfo`, `KeyShare{ core, aux }`). Verified on the crate's transcripts (`testdata/serde.json`, from `tools/cggmp24/emit_serde_fixture.py`): every message, key share and the presignature public data round-trip crate JSON → Zig → binary → JSON identical after sorting keys. Fuzz: 21 harnesses `tecdsa-cggmp24-<kind>`, verdict 21 × 20 000 runs clean.
- **2026-12-06** — **NEW (cggmp24 layer, unreleased API):** `cggmp24.presignature_store`, presignature persistence (the crate's `dangerous_to_wire` / `dangerous_from_wire`) with the GG20 layer's store/pool contract re-hosted. `dangerousToBytes(presig, binding, out)` writes a version-1 record bound to a `Binding{ shared_public_key, i, signers, derivation_path, key_epoch }` and consumes the presignature (wiped, `used`); `dangerousFromBytes(bytes, public, expected, out)` refuses a malformed record (`InvalidEncoding`), any binding field that differs (`BindingMismatch`) and a record that does not belong to the session's `PresignaturePublicData` (`PublicDataMismatch`: Γ, signer count, k̃_i·Γ = Δ̃_i, χ̃_i·Γ = S̃_i). `keyEpoch(share)`, `presignatureId(public)`, `recordLen`, `max_record_len` (1317). `PresignatureStore` (vtable; `take` removes durably before returning), `PresignaturePool.put` (encodes, files, wipes on every return) / `take` (at most once), `MemoryPresignatureStore`.
- **2026-12-06** — **cggmp24 layer, A5 (tests and oracle only; no API change):** coverage beyond n = 3, t = 2. `primes.json` holds parties 0..5 (0..2 unchanged). The oracle's `shapes` / `reverse-shapes` modes (and `hd-shape` in the hd build) cover (n, t) = (2, 2), (5, 3) with signers [1, 3, 4], and (6, 4) with signers [5, 2, 0, 3] (out of order), plus an hd (5, 3) shape. For each, presigning and full signing run over one transcript: the oracle asserts that the rounds 1–3 are identical and that Round4 = the issued partials. `src/cggmp24/shapes_test.zig` (committed `testdata/shapes.json`, 385 KB) checks the crate → Zig direction: every keygen view, the aux summary, both signing paths per committed view, blame. The full set (every view, aux proofs, hd) runs with `CGGMP24_SHAPES_FULL`. In the Zig → crate direction, `zig_run_test.zig` runs the shapes (the (5, 3) and (6, 4) runs only on request). The bounds tests cover a 64-party keygen, and refusals of n = 65, t = 1, t > n, and bad signer lists. The test helpers `signingViewAt` and `keygenView` take any t, n ≤ 8.
- **2026-12-06** — **NEW (cggmp24 layer, unreleased API):** `cggmp24.sim`, an in-process lockstep driver (the crate's `round_based::sim` analogue; tests, examples, simulations): `Sim{ allocator, random }` with `auxInfo(sid, primes, out)`, `keygen(sid, t, options, out)`, `presign(sid, signers, shares, aux, options, out_presigs, out_public)` and `sign(sid, signers, shares, aux, message: AnyDataToSign, options)`, plus `signWithPresignatures(presigs, public, data: DataToSign, blame)`; randomness from the caller's `std.Random` in party order; `Sim.failure` names the failing party and its blame, no output is left on error. Tests (`sim_test.zig`): (n, t) = (3, 2) and (2, 2) from aux info to verified presigned and fully signed signatures, trusted-dealer keys signing under a derivation path, failure reporting.
- **2026-12-06** — **NEW (cggmp24 layer, unreleased API):** prime generation and the crate's `spof` feature. `aux_info.Primes.generate(random, out)` draws four 1536-bit safe primes in the shape of the crate's `PregeneratedPrimes::generate` (x of 1535 bits, top bit set, p = 2x + 1; `montint.prime.sieveRejectsCt` on both, then 64 Miller-Rabin rounds each via `montint.DynModint` where the crate runs BPSW); `aux_info.generateSafePrime(bits, random, out)`, `Primes.wipe`; `aux_info.RingPedersen.generate(p̂, q̂, random, out)` (the crate's `generate_pedersen_params`, now shared by `Party.init`). New namespace `cggmp24.spof` (single point of failure, documented as such): `TrustedDealer{ n, t, shared_secret_key, hd_wallet }` with `generateCoreShares` and `generateKeyShares` (with `Primes` per party: `AuxInfo` too), and `reconstructSecretKey(shares, out)` with the crate's errors. KATs byte-exact against the oracle's new `--features spof` build, mode `spof-fixtures` (`testdata/spof.json`: four dealer cases on the same `rand_hash` byte stream, eleven reconstruct cases); the safe-prime shape at 256 bits and of `primes.json`; the 1536-bit search runs with `CGGMP24_PRIMES_GEN=1`.
- **2026-12-06** — **BREAKING (cggmp24 layer, unreleased API):** signing with a presignature takes a `signing.DataToSign` only, as cggmp24 0.7.0 prohibits "raw signing" with a presignature on API level (the eprint 2021/1330 §1.1.2 forgery). New `DataToSign` (`digest(message)` = SHA-256 mod q, `fromDigest(*Sha256)`, `fromDifferentDigest(H, *H)`, `toScalar`), `PrehashedDataToSign` (`fromScalar`, canonical, `error.InvalidScalar`) and `AnyDataToSign` (either). `issuePartialSignature(presig, data: DataToSign, out)` and `combine(partials, public, data: DataToSign, blame)` replace the `*const [32]u8` message; `Signer.init`/`initWith` take `message: ?AnyDataToSign`; `verify(pk, message: AnyDataToSign, sig)`. Migration: `&scalar` → `DataToSign.digest(message)` (presigning) or `.{ .prehashed = try PrehashedDataToSign.fromScalar(&scalar) }` (full signing, verify). KATs against the oracle's new `data-to-sign` mode (`testdata/data_to_sign.json`).
- **2026-12-06** — **NEW (cggmp24 layer, P5 hd wallets; unreleased API):** the crate's `hd-wallet` feature, chosen at run time. `cggmp24.hd` — SLIP-10 non-hardened derivation as cggmp24's secp256k1 suite does it (= BIP-32 CKDpub; `derivePublicShift`, `deriveShift`, `ExtendedPublicKey`, `hardened`). `keygen.KeygenOptions{ .hd_wallet = .off | .on | .off_with_field }` and `Party.initWith` (`init` = `.off`, byte-identical to before): `.on` commits a 32-byte chain-code contribution in the decommitment (`Round2Broad.chain_code`) and outputs the XOR as `CoreKeyShare.chain_code`; new error `MissingChainCode`; `hashCommitmentHd`. `CoreKeyShare.extendedPublicKey` / `deriveChildPublicKey`. `signing.SignOptions{ .derivation_path }` and `Signer.initWith` (`init` = no path): the additive shift on signer 0's share and X_0, `Signer.pk` = the child key; new errors `HdDisabled`, `InvalidDerivationPath`. Verified against cggmp24 0.7.0 with `hd-wallet` in both directions: crate → Zig (`hd_test.zig`, `testdata/hd.json`: keygen `.on` and `.off_with_field` from every party's view, derivations step by step, presign with path [7] and sign with [1, 999, 2^31−1] from both signers' views, blame for missing/altered chain codes and a wrong path) and Zig → crate (the oracle's new `--features hd` build, modes `hd-fixtures` / `hd-reverse`: the crate accepts the Zig hd runs and signs with the Zig hd key shares under a path). SLIP-10/BIP-32 test vector 1 KATs.
- **2026-12-06** — **cggmp24 layer, review fixes (unreleased API, breaking):** `signing.issuePartialSignature` now takes `*Presignature` and consumes it (wiped + `used` on every return, `error.PresignatureUsed` on reuse); `Signer.presign`'s `out_presig` is optional and must be null in full-signing mode (no presignature copy leaves the signer); `round4` consumes the signer's presignature. `Signer.init` validates the key share and aux info (new `CoreKeyShare.validate`, `AuxInfo.validate`, errors `InvalidKeyShare` / `InvalidAuxInfo`), wipes its secrets on every error path and wipes ν, ρ after round 1. `verify` refuses an identity key, r = 0 and a non-canonical message; `combine` takes a `?*Blame` naming the σ_j that fail their commitments and refuses a non-canonical message. `aux_info.Party.init` refuses primes that are not odd 1536-bit or with p = q; keygen reports an inconsistent own share as `InternalError` (was `ZeroShare`). Tests: presignature reuse refused and wiped, wipe after a failed init, validation rejects, forged-signature cases of `verify`.
- **2026-12-06** — **cggmp24 layer, P3c (tests and oracle only):** the Zig → crate direction. `src/cggmp24/zig_run_test.zig` runs aux info, keygen, presigning and signing with Zig parties only and serialises every message and output in the crate's serde format (written to `$CGGMP24_ZIG_TRANSCRIPT` when set); the oracle's new `reverse` mode deserialises them into the crate's types and checks HashCom, echo hashes, Feldman shares and every proof (ψ̂ included) with the crate's verifiers, accepts the Zig `AuxInfo` / key shares (`KeyShare::from_parts`), reproduces the Zig signatures with `PartialSignature::combine`, and signs with the Zig key shares. SPEC "cggmp24 layer" and `tools/cggmp24/README.md` § P3 describe both directions and the aux-info coverage choice.
- **2026-12-06** — **NEW (cggmp24 layer, P3b; unreleased API):** `cggmp24.signing` — presigning and full 4-round signing as cggmp24 0.7.0 runs them (t-out-of-n mapped onto t-out-of-t with Lagrange-weighted shares; `Signer.init`/`echo`/`round2`/`round3`/`presign`/`round4`/`finishSign`, Πenc-elg, Πelog, Πaff-g ψ/ψ̂, reliable broadcast enforced, no hd-wallet shift) plus `issuePartialSignature`, `combine`, `rerandomizer`, `normalizeS`, `verify`. Tested from both signers' views of the oracle's presign and sign transcripts: every proof accepted, δ_i/S_i/Δ_i, the presignature public data, μ, the partial signatures and the signatures byte-exact; tampered ψ̂ and partial signatures rejected.
- **2026-12-06** — **NEW (cggmp24 layer, P3a; unreleased API):** `cggmp24.aux_info` (aux-info generation: `Party.init`/`echo`/`round2`/`round3`/`finish`, hash commitment, ring-Pedersen generation, Πprm/Πmod/Πfac, reliable broadcast enforced) and `cggmp24.keygen` (threshold keygen without hd-wallet: Feldman VSS, Πsch, `CoreKeyShare`), caller-driven, as cggmp24 0.7.0 runs them; `cggmp24.protocol` holds the shared pieces (echo hash, Lagrange, Paillier decryption, `AuxInfo`). Tested as the receiving party against the oracle's transcripts (`src/cggmp24/testdata/protocols.json`): keygen from all three parties' views (key shares byte-exact), aux info from party 1's view (echoes, hash commitments, Πprm ×2, Πmod ×2, Πfac ×6, output byte-exact), plus tamper/blame cases.
- **2026-12-06** — **Fixed (cggmp24 layer, independent-review findings; unreleased API):** the shared-state builders in `cggmp24.encode` now return `error.SharedStateTooLong` instead of silently truncating a long execution id (`Buffer.slice` traps on overflow, `finish()` errors; `Encoder.len` traps above `u32`); every peer modulus is held to the crate's odd 3071–3072-bit range (`num.inModulusRange` in `PaillierKey.fromInt`, `Aux.init`, Πmod, Πprm, Πfac); Πfac's `Data.init` is fallible and `verify` takes `n_root` as trusted input (no per-verify `isqrt`; `num.isqrt` returns `error.Overflow` above 4096 bits); `num.powSecret` and `Aux.combineSecret` return an error for a non-unit base and Πaff-g's prover refuses a non-unit `C`; each proof validates its runtime `Security` (`valid()`); the KAT-only prover entry points are documented as such. Tests per entry point.
- **2026-12-06** — **NEW (cggmp24 layer, P2b):** `cggmp24.pi_mod`, `pi_fac`, `pi_prm` — Πmod (paillier_zk `paillier_blum_modulus`, m = 128), Πfac (`no_small_factor`, ℓ = 256, ε = 512) and cggmp24's own Πprm (`zk::ring_pedersen_parameters`, m = 128): `prove`, `verify`, the challenge, and `proveWithCommitment` (Πmod, given `w`) / `proveWithNonces` (Πfac). Πmod and Πfac prove byte-for-byte against the P0 oracle (every point `x, a, b, z`; every commitment and response), Πprm verifies the oracle's proof and reproduces its 128 challenge bits (its prover nonces are not in the fixture, so its prover is checked for completeness). Πmod regenerates the challenge stream point by point (no list of the 128 `y` is held); the prover's Legendre symbols, `N⁻¹ mod φ` and the fourth roots are constant time; the verifier rejects a probable-prime or even `N`, and every value outside `Z*_N` / `[0, N̂)` / the Πfac half-ranges before exponentiating. `num.isqrt` (public `⌊√N⌋` for Πfac) and `num.Int.select` are new.
- **2026-12-06** — **NEW (cggmp24 layer, P2a):** `cggmp24.pi_sch`, `pi_elog`, `pi_enc`, `pi_enc_elg`, `pi_aff_g` — Πsch, Πelog, Πenc, Πenc-elg and Πaff-g as cggmp24 0.7.0 / `paillier_zk` 0.7.0 define them (`prove`, `proveWithNonces`, `verify`, `challenge`), with `common` (the verifier's ring-Pedersen `Aux`, generic-ec point/scalar encoding, `to_scalar`, the `is_in_half_pm` bounds). Every untrusted value gets the crate's domain checks and the spec's upper bound before any exponentiation; witnesses and nonces are handled in constant time (fixed-width arithmetic, `powSecret`) and the provers burn their stack. Byte-exact against the oracle (commitment, challenge, proof from the fixture's nonces), verify accepts, tampered copies are rejected; the 23 proofs the oracle re-verified out of the keygen/presign/sign transcripts verify too.
- **2026-12-06** — **NEW (cggmp24 layer, P1):** `threshold_ecdsa.cggmp24` — the instantiation layer of the Dfns crate `cggmp24` 0.7.0: `encode` (the `udigest` 0.2.4 encoding, streaming into SHA-256, plus the cggmp24 shared-state structs), `hashrng` (the `rand_hash` challenge PRG, `num-bigint`-exact `random_below`/`from_rng_half_pm`/`sample_in_mult_group_of`, Πprm challenge bits, hash-to-scalar, `DataToSign::digest`), `num` (fixed-width constant-time signed integers, secret and public modular exponentiation, the Paillier operations as the crate defines them) and `params` (SecurityLevel128). KATs byte-exact against the P0 oracle: all 35 encoding cases, PRG blocks, hash-to-scalar, every sampling rule. The GG18/GG20 layer is unchanged.
- **2026-12-05** — NO CONSUMER-VISIBLE CHANGE: delta mutation audit of the `montint.prime` call sites and `deriveChild` (14 mutants, all killed, no test needed); card refreshed (567/635, 68 eq).
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** the sieve table, `bytesModCt` and `setBitBe` behind `generateSafePrime`/`generateBlumPrime`/`sieveRejects` are `montint.prime`'s now (shared with `rsa` and `paillier`); the remainders are computed by the shared 2^80-reciprocal multiplication instead of the module's own 2^32 masked-subtract variant (same values, both without a division instruction). A fixed seed yields bit-identical primes (golden tests); ctgrind counts unchanged.
- **2026-11-23** — **Changed (unreleased API, new on 2026-11-17):** `deriveChild(out: *KeyShare, &share, allocator, tweak) DeriveChildError!void` replaces the by-value `deriveChild(&share, allocator, tweak) DeriveChildError!KeyShare`: the returned share (secret share, Paillier secret key, message seed) sat in the caller's result slot and error-union temporary, above the burn. `out` is untouched on error (tested). Never in a tag.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-17** — **NEW:** BIP-32 non-hardened child derivation of shares: `childTweak(group_public_key, chain_code, index)` (CKDpub's HMAC step; `error.HardenedIndex` for `index >= 2^31`, `error.InvalidChildKey` for `IL >= n`, a zero tweak or an identity child key) and `deriveChild(&share, allocator, tweak)` (adds the public tweak to the share and `tweak*G` to the group key and every verifying share). Anchors: BIP-32 vectors 1 and 2 and signing under the derived key. Delta mutation 21/22 killed + 1 equivalent (SPEC; no whole-module baseline). The module's tests no longer read paillier's deleted `CrtParams.p_sq_fe` (rebuilt from `crt.p_sq`).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private `stripLeadingZeros` helper is gone; its call sites use `std.mem.trimStart(u8, bytes, &.{0})` (same result, including the empty result for all-zero input).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the six copies of `appendLenPrefixed` and `readLenPrefixed` (root, aux_info, aux_proofs, fac_proof, zkproofs, presign) are one pair in the new internal `src/wire.zig`; presign keeps a two-line `?[]const u8` wrapper. Same bytes, same errors.

- **2026-10-10** — **Fixed:** `MtaProofWc.fromBytesAlloc` accepted trailing octets after the final point
  (`bytes.len < offset + Ne`), so one proof had many encodings; it now requires the exact length, as
  `PdlProof` does. Regression test in the round-trip test.

- **2026-10-09** — **BREAKING:** dead-stack rule (CONVENTIONS §2.1.1). `messagePublicKey(seed: *const [32]u8)` takes the Ed25519 message-signing seed by pointer (was by value; it was already burned). `aux_proofs.deriveModChallenge` / `derivePrmChallengeBits` carry `secret-api-ok` markers: their `seed` is the public Fiat-Shamir digest, not a secret. Call sites in `aux_info`, `presign`, `tsslib_interop`, the old stack probe and `dkg` migrated.

- **2026-10-08** — **BREAKING + FIX (secrets on the dead stack, HIGH):** measured with the new
  ReleaseFast stack probe (`src/stackprobe_test.zig`), every entry point that touches a secret
  left it in dead stack frames although each named buffer was wiped: the presigning rounds
  (nonces `k`, `γ`, `σ`, `δ`, `ℓ`, `r_k`; round 3 the whole Paillier secret key, 21-23 copies per
  party), `finish`/`signShare` (`k`, `σ`, message seed), the MtA (`α`, `β`, `β'`, `r_a`, `r_b`, the
  Paillier key), the ZK and Sigma provers (witnesses), key generation and the codecs (`x_i`, the
  Paillier factors, `λ`, `μ`, the CRT block, the ring-Pedersen trapdoor) — 141 copies on the
  signing path and 354 over 28 building blocks before the fix, 0 after (61 calls, three tests).
  Fix as in `bip32`: each public entry point runs its body one frame down and burns the stack
  at that depth (`burn.zig`, sized from the measured depth), and secrets no longer cross an API
  by value — secret parameters are pointers, secret results go to an out-parameter:
  `Party.init(…, share: *const KeyShare, …, out: *Party)`, `Party.finish(inbox, out)`,
  `Presignature.fromBytesAlloc(…, out)`, `PresignaturePool.take(…, out) !bool`,
  `mta.*` (`a`/`b`/`alice_sk` by pointer; `mtaAliceInitChecked`, `mtaBobResponse*`,
  `mtaAliceFinalize*`, `decryptWithRandomness` write `out`), `zkproofs.prove*` and
  `ecproofs.prove*`/`pedersenCommit` (scalars and Paillier randomness by pointer),
  `splitSecretKey`/`keygenTrustedDealer` (`secret_key` by pointer), `reconstructSecret(…, out)`,
  `generatePaillierBlum`/`paillierBlumFromPrimes(…, out)`, `auxLogInverse(…, x: *const, out)`,
  `generateAuxParamsWithTrapdoor`/`auxParamsWithTrapdoorFromSafePrimes(…, out)`,
  `KeyShare.fromBytesAlloc(…, out)`, `aux_proofs` provers (`trapdoor` by pointer),
  `aux_info.LocalAux.generate(…, out)`, `LocalAux.fromParts` (moves: wipes its sources) and
  `assembleKeyShare(…, secret_share: *const, …, out)`. Callers: `dkg` (migrated).
  The burn's buffer is 16-aligned: 32-aligned, the frame realigned and up to 56 bytes between the
  saved frame pointer and the buffer stayed unzeroed — half of `α` survived there.
- **2026-10-04** — **BREAKING (API): review 2026-10-03 F5, F11, F13, F15.** The §4.3
  opening gains an echo round: `openAbort` → `echoOpenings(openings)` (returns the round-9 echo)
  → `identify(echoes)`; an opening shown two ways names its signer (`equivocation`).
  `Presignature.toBytesAlloc` now takes `*Presignature` and consumes it (marked used, `k`/`σ`
  wiped). New `Party.abandon` (wipe a pending opening now). `aux_info.Verified` can no longer be
  written by hand (its seal is a private address; `assembleKeyShare` refuses another). New
  `aux_info.reusesMaterial` (used by `dkg.EcdsaRefresh`).
- **2026-10-03** — Mutation audit of the 2026-10-03 additions (two rounds, schemata): tests
  only — Bob's non-unit MtA proof, lies in the last signer's opening section, opening-parser
  prefixes, wrong-kind signed messages, the session id's key-table hash, aux_info refusals.
  SPEC § Audit 2026-10-03.
- **2026-10-03** — **Review of the 2026-10-03 additions (BREAKING: fault set, session id).**
  F1/F2: see the §4.3 entry below. `Party.collect` and `PresignaturePublic.combine` check the
  signature first and drop what proves nothing about its claimed sender (garbage, forged headers,
  bad signatures, replays, other rounds, sessions or recipients); an identical copy is skipped,
  a second signed version is `duplicate_message`. Fault `bad_signature` is gone — such a sender
  ends up `missing_message`. `Presignature.fromBytesAlloc` checks the relations of a finished
  session (`r = R.x`, `ΣR̄ = G`, `ΣS = X`, `k·R = R̄_i`, `σ·R = S_i`). The presigning session id
  (`session/v2`) also hashes the public-key table. New `root.decodeMessageKey` refuses
  small-order message keys (codecs, `Party.init`); message signatures are checked with
  `verifyStrict`.
- **2026-10-03** — Key refresh: `dkg.EcdsaRefresh` gives every party a new share of the same
  key with new Paillier, ring-Pedersen and message keys (see `dkg`'s changelog).
- **2026-10-03** — Presignatures can outlive their process: `Presignature.toBytesAlloc`/
  `fromBytesAlloc` (secret bytes, a used presignature refused), `PresignatureStore` (whose
  `take` hands a record out at most once), `PresignaturePool` (`put` wipes the in-memory
  original, `take` restores once) and `MemoryPresignatureStore`.
- **2026-10-03** — **Identifiable abort for types 5 and 7 (GG20 §4.3).** A `r_bar_sum` or
  `s_sum` abort keeps the session's nonce material; `Party.openAbort` broadcasts the
  signer's opening and `Party.identify` checks everyone's and names the culprit. New:
  `ecproofs.DleqProof` (Chaum–Pedersen), `mta.decryptWithRandomness` (a decryption with its
  Paillier randomness, constant-time in λ). Tests: the δ and σ cheaters are named, and so is
  a signer lying in its opening (wrong γ, a round-2 message its sender never signed, a
  decryption lifted by `N`). A type-7 opening never contains a signer's Bob masks `ν'`
  (review 2026-10-03 F1: the first draft of this entry opened them, and with `k_j` and `μ'`
  public that revealed every honest key share; never released).
- **2026-10-03** — **BREAKING (wire v2, codecs, API): signed presigning messages, the
  equivocator is named.** `PartyPublicKeys.message_key` / `KeyShare.message_seed`
  (Ed25519); `keygenTrustedDealer` takes `message_seeds`, `aux_info.LocalAux` generates
  one and `Announcement` carries its public key (`findDuplicate` refuses a shared one).
  Every `presign` message is signed (`bad_signature`), and the running broadcast
  transcript is replaced by signed per-signer attestations: `equivocation` now names
  the signer who signed two versions of a broadcast, or the one who misquoted it.
  `PresignaturePublic` holds the Phase-6 attestations and message keys (`combine`
  checks shares the same way).
- **2026-10-03** — Constant-time key setup, the last two pieces: the ring-Pedersen
  derivation (`Ñ`, `ord`, `λ`) runs on montint limbs instead of `std.math.big.int`, and
  the prime searches' trial-division sieve multiplies by reciprocals instead of
  dividing (`sieveRejects`) and tests candidates from bytes (`isProbablePrimeBE`). New
  `auxParamsWithTrapdoorFromSafePrimes` (import a ring-Pedersen key from its safe
  primes). ctgrind: new target `auxgen`, `prime` now measures the search's path.
- **2026-10-03** — **BREAKING (wire + API): relation-audit and review LOWs closed.**
  Range/MtA/MtAwc proofs are bound to a caller `context` (new parameter on every
  prove/verify and on `mta.mtaAliceFinalizeChecked`; transcript domains `v3`). Bob's
  MtA proofs must have unit `c_B`/`s`. `mta.mtaAliceFinalizeVerified` (used by
  `presign` and the checked finalize) lifts the plaintext to its centered
  representative, so a negative `β'` cannot wrap and leak a bit through an abort.
  Πprm/Πmod run 128 rounds (was 80), Πmod refuses non-unit challenges and non-canonical
  roots, and their codecs accept exactly one encoding. `aux_info.assembleKeyShare`
  takes an `AnnouncementSet.verified()` instead of a plain slice; `verifyAnnouncement`
  requires a 2048-bit `Ñ`.
- **2026-10-03** — **NO CONSUMER-VISIBLE CHANGE:** the range proof's unit check (entry
  below) is now one constant-time inversion of `c_A·s mod N` (montint divsteps; `u` is
  a unit by equation 2 once `c_A` and `s` are) instead of three big-int gcds. The
  inputs are public, but the single-process ctgrind harness taints ciphertexts derived
  from `k_i`, and the variable-time gcd hit the 1000-context cap on the `nonce` row;
  now it is +1 (the verdict), pinned at `<=479`.

- **2026-10-03** — **⛔ Security fix: the range proof accepted non-unit `u`/`s`.** The
  verifier uses the inversion-free form `u·c^e == Γ^s1·s^N (mod N²)`; the paper's
  `u = Γ^s1·s^N·c^-e` presumes units, the rewrite dropped that. Alice, who knows
  `N = P·Q`, sends `u ≡ 0 (mod P²)` and `s ≡ 0 (mod P)` (multiply an honest `u` by
  `(P²)^N` and `s` by `P²`): equation 2 reads `0 = 0` mod `P²`, so only the `Q²` side
  still binds the plaintext. She encrypts `a = k·Q ≈ 2^1300` (zero mod `Q`, huge mod
  `P`), proves "plaintext 0", and Bob's MtA reply `a·b + β'` (no wrap, `β' < a`) gives
  her `b = ⌊Dec(c_B)/a⌋` — his `γ_i` or `w_i` in one session. `verifyAliceRange` and
  the PDL proof built on it now require `gcd(c_A, N) = gcd(u, N) = gcd(s, N) = 1`.
  Regression test runs the attack end to end (including recovering `b`); with the check
  removed it fails. Found by the 2026-10-03 relation audit.

- **2026-10-03** — **⛔ Security fix: Πprm proved the wrong direction.**
  Aux generation drew `h1` and set `h2 = h1^λ`, and Πprm proved that, i.e.
  `h2 ∈ ⟨h1⟩`. The commitment `h1^x·h2^ρ` hides `x` only if `h1 ∈ ⟨h2⟩`;
  a dishonest tuple owner could pick `h2 = h1^M` (smooth `M`, Blum primes
  pass Πmod) and read `x mod M` out of every commitment the other parties
  made under its tuple — their MtA witnesses, key shares included. Now
  `h2 = r²`, `h1 = h2^λ`, and Πprm proves `h1 = h2^λ` (CGGMP21 Fig.17's
  `s = t^λ`). **Breaking:** `AuxTrapdoor.lambda` is `log_{h2} h1`; Πprm
  proofs made before do not verify. Wire format unchanged. Also: `Pimod`
  verification refuses `Ñ` below 5 bits — `Ñ = 3` looped forever in the
  Miller-Rabin witness draw (both found by an independent review).

- **2026-10-03** — **Πprm's prover is constant-time in `p̃`, `q̃`, `λ`;
  Miller-Rabin lives in `montint`.** `φ` is a limb product, the responses
  `a_i + e_i·λ mod φ` one masked subtraction and the nonce draw's `a_i < φ`
  a borrow (was big-int `divFloor` and a byte compare); new ctgrind target
  `piprm` (3). `isProbablePrime` is now a wrapper over
  `montint.DynModint.isProbablePrime`, the recipe this module introduced
  (`prime` 4 → 3). Proofs and their wire format unchanged.

- **2026-10-03** — **Πmod's exponent `d = Ñ⁻¹ mod φ` is constant-time.**
  `φ = (p−1)(q−1)` is a limb product of the secret primes (`p − 1` = `p` with
  bit 0 cleared) and `d` comes from `montint`'s `inverseOfModulus` (an even
  modulus); the big-int copies of `p`, `q`, `φ` and the extended-Euclid
  `modInverse` are gone. ctgrind `pimod` 540 → 4 (two length verdicts, two
  blends on the published `a_i`/`b_i`). Proofs unchanged.

- **2026-10-03** — **Πmod's rounds and Miller-Rabin are constant-time in the
  secret factor.** The Πmod prover's Legendre symbols (Euler's criterion),
  4th roots (`v^((r+1)/4)`, the QR one of `±s` by a CT select), CRT and
  `q⁻¹ mod p` (Fermat) run on `montint.DynModint` modulo the secret primes
  (was big-int Jacobi/division and `std.crypto.ff` pow modulo the factor);
  `(a_i, b_i)` are picked with bit operations. `root.isProbablePrime(m,
  n_bits, random)` — now taking the candidate's known length — runs its ladder
  modulo the secret candidate with no length scan, no witness rejection and
  one combined round verdict. New ctgrind targets `pimod` (rounds: 0;
  `d = Ñ⁻¹ mod φ` by extended Euclid and the big-int setup remain, backlog)
  and `prime` (4, all verdicts). Proofs and keys unchanged.

- **2026-10-02** — **Πprm/Πmod over `Ñ` can be bound to the prover's
  context.** `Piprm.proveBound`/`verifyBound`, `Pimod.proveBound`/
  `verifyBound` and `proveWellFormedBound`/`verifyWellFormedBound` put the
  caller's `session id || index` into the Fiat-Shamir seed under domains of
  their own (`pi-prm-bound`/`pi-mod-bound`), so a bound proof never passes as
  an unbound one or under another context. `aux_info`'s announcement uses
  them: a party that copies another's `Ñ` with its proofs now fails
  `verifyAnnouncement` (`InvalidAuxParams`) instead of being caught only by
  `findDuplicate`. The unbound functions are unchanged. ⚠ Announcement wire
  compatibility: an announcement from an older build no longer verifies.

- **2026-10-02** — **Prover-side products and conversions of secrets are off
  `std.crypto.ff`.** `zkproofs`' private montint slot copy is replaced by
  `montint.DynModint`; new helpers `pedersenCt`/`mulCt`/`rebase`/
  `feFromSecretBytes` carry the ring-Pedersen commitments, the
  `c_A^α·Enc(γ)`/`r^e·β` products and every secret moved between moduli
  (range/MtA/Πfac provers, `mta`'s `b`, `β'` and encryption randomness), where
  `ff`'s `mul` (extra-reduction bit) and `fromBytes`/`toBytes` branched on the
  value. Together with paillier's move (decrypt's L-function and Garner,
  `addCiphertexts`) ctgrind falls `share` 394 → 244, `nonce` 669 → 478,
  `betaprime` 462 → 285, `fac` 17 → 5 in-file. Proof bytes unchanged.

- **2026-10-02** — **ADDITIVE:** the Paillier half of dealer-free keygen.
  - `fac_proof` — Πfac (CGGMP21 Fig.28, "no small factor"), one proof per verifier under its
    ring-Pedersen tuple; non-negative variant, `ℓ = 256`, `ε = 512`. A modulus `3·X` passes all
    three equations and is refused by the range check alone (test).
  - `aux_proofs.Pimod.provePaillier`/`verifyPaillier` — Πmod over a Paillier `N`, bound to the
    caller's `session id || index` in a domain of its own; the aux-bound Πmod is unchanged.
  - `root.generatePaillierBlum`, `paillierBlumFromPrimes`, `PaillierBlumKey`,
    `paillierModulusAsAux` — Paillier-Blum keys that keep their factors for the proofs.
  - `aux_info` — `LocalAux`, `Announcement` (codec), `verifyAnnouncement`, `verifyFactors`,
    `findDuplicate`, `assembleKeyShare`. The protocol run is `dkg.EcdsaKeygen`.
  - `zkproofs.Transcript.appendContext`, `zkproofs.powSecret`.
  - ⛔ **Fixed: secret exponents through `std.crypto.ff`'s pow.** ctgrind (new target `fac`)
    found its table select compiled to a branch in ReleaseFast; Πprm's commitments, Πmod's
    `y^d` and `generateAuxParams`' `h1^λ` (all pre-existing) now go through `powSecret`
    (montint) like Πfac. Πmod's 4th roots and the prime searches stay variable-time (backlog).

- **2026-10-02** — **ADDITIVE:** `presign` — GG20 signing as one state machine per signer.
  `presign.Party.init(allocator, share, signers, sid)` then six `advance(inbox, random)` calls
  (byte messages in, `Outbox` of broadcast/p2p byte messages out) and `finish(inbox)` give a
  `Presignature`; `Presignature.signShare(message)` is the one online round (used once, wipes
  `k_i`/`σ_i`), `PresignaturePublic.combine(message, shares, &abort)` checks every share with
  `s_j·R == m·R̄_j + r·S_j`, sums, normalises to low-S and verifies under the group key.
  `Message` takes raw bytes or a prehashed digest. Every check of GG20 §3.2 is made: the Phase 3
  Pedersen proof of `(σ_i, ℓ_i)`, the Phase 5 proof that `R̄_i = k_i·R` matches `Enc(k_i)`
  (`zkproofs.PdlProof`, new: the A.1 range proof plus `alpha·R`) and `Σ R̄_j = G`, the Phase 6
  proof that `S_i` and `T_i` share `σ_i` and `Σ S_j = X`. A failed check returns
  `error.ProtocolAbort` with `Party.abort = { culprit, fault }`; the culprit is named for every
  proof failure and every malformed, misaddressed, duplicate or missing message, and in combine
  for a wrong share — `null` only for the paper's types 5 and 7 (`r_bar_sum`, `s_sum`) and for
  `equivocation`: every message after round 1 carries the sender's running hash of all broadcasts,
  so a signer who shows different broadcasts to different peers stops the session before honest
  signers can blame each other. Every message and every new proof is bound to a session id derived
  from the caller's `sid`, the group key, `t` and the signing set. New `ecproofs`
  (`PedersenProof`, `StProof`, `SchnorrProof`, the NUMS generator `pedersenH`).
- **2026-10-02** — **BREAKING:** `root.PartyPublicKeys` gains `verifying_share` (`X_j`, which every
  signer needs for the MtAwc check against `W_j = λ_j·X_j`); `PublicKeys`' wire encoding appends it
  to every entry, and `KeyShare.fromBytesAlloc` refuses a share whose own entry carries a different
  `X_i`. `keygenTrustedDealer` fills it. Old encodings no longer decode. Both decoders now refuse
  trailing bytes, and every length-prefixed reader bounds lengths by subtraction (an `offset + len`
  could wrap on 32-bit targets). The range-proof verifiers cap the length of `s1`/`t1` (work bound).
- **2026-10-02** — **BREAKING:** `signing.signWithShares` is now a driver over `presign.Party` (one
  per share, messages routed by a loop) instead of its own implementation of the protocol — which
  made neither GG20 Phase 5/6 check. Same signature; `SignError` is now `OutOfMemory |
  InvalidParameters | SigningAborted`. `SignOptions` is `{ .threads }` (was `{ .pair_threads,
  .pair_scratch_bytes }`): per-party work per round on threads, per-party CSPRNGs seeded up front,
  worker allocations from per-party arenas over `page_allocator`. The round-message types
  `GammaCommitment`, `SchnorrProof`, `GammaReveal`, `DeltaShare`, `SigShare` and the
  `gamma_*_domain` constants are removed (the state machine has its own, session-bound ones).
  No in-repo consumer.
- **2026-09-30** — **BREAKING:** `signing.identifyAbortCulprit` is removed. It was a public
  `noreturn` function whose only behaviour was `@panic` (GG20 identifiable abort is not
  implemented), so a caller compiled and then crashed at run time. Identifiable abort stays a
  backlog item (SPEC.md); `signWithShares` is unchanged — it never returns an invalid signature
  and reports `error.SigningAborted` without naming a culprit. No in-repo consumer.
- **2026-09-15** — **NO CONSUMER-VISIBLE CHANGE:** A1 R2. `zkproofs.mulAddBytes` (private,
  the `e*x + addend` Sigma-protocol response arithmetic behind s1/s2/t1/t2) had a
  carry-propagation tail that exited as soon as `carry != 0` went false — a real branch on
  secret-derived partial sums (`cmp $0x100`/`jb`), contradicting its own doc comment. Now the
  tail always walks every remaining byte; the only branch left is on the public loop position.
  Bit-exact with the old shape (differential test, 200 random trials + boundary cases; ctgrind
  harness out_sha unchanged). `ctgrind-expected.tsv`: `share` `<=273`→`<=267`, `nonce`
  `<=400`→`<=378`, `betaprime` `<=313` now holds for real (was the intentionally-red R2 marker).
- **2026-09-15** — **ADDITIVE:** audit F6. `signing.signWithSharesOptions(allocator, shares, message,
  random, options)` with `SignOptions{ .pair_threads, .pair_scratch_bytes }` runs Phase 3's
  `t(t−1)` ordered-pair MtA/MtAwc conversions on OS threads. Each pair gets its own ChaCha seed
  drawn from `random` up front, each thread owns a disjoint scratch slice and writes only its own
  result slot, and `δ_i`/`σ_i` are summed on the caller's thread after the join — no shared mutable
  state between threads. `signWithShares` is unchanged (it calls the new function with defaults:
  sequential, same randomness order). Measured, ReleaseFast, 5 interleaved reps, median sequential
  → 8 threads: `t=2` 1109 → 570 ms, `t=3` 3275 → 865 ms, `t=4` 6683 → 1612 ms.


- **2026-09-15** — **SECURITY + BREAKING (signature) + BEHAVIOURAL:** audit F5. MtA drew Bob's
  blind `β'` from `Zq`, so the integer Alice decrypts, `α' = a·b + β'`, was `a·b` plus a blind
  `q` times too small to hide it: Alice (who knows `a`) recovered Bob's `b` from `α'/a` in 4/4
  semi-honest and 3/4 checked-path trials. In `signWithShares` `b` is `γ_j` and the
  Lagrange-weighted key share `w_j`, so every signer learned every other signer's `w_j`.
  `mtaBobResponse` now draws `β' ← Z_N` (GG18 §3); `mtaBobResponseChecked` draws `β' ← Z_{q⁵}`
  (tss-lib `BobMid`), returns it as the new field `BobResponseChecked.beta_prime`, and refuses
  `N <= q⁷` with the new `MtaError.PaillierModulusBelowFloor`. `zkproofs.proveBobMta`/
  `proveBobMtaWc` take `beta_prime: *const [beta_prime_bytes]u8` instead of a `Scalar`; new public
  `zkproofs.beta_prime_bytes` and `zkproofs.q5_bytes`. Signatures produced are unchanged in kind
  (MtA randomness never reaches `r`/`s`). Two checked-path tests moved from 1024- to 2048-bit keys.

- **2026-09-14** — **NO CONSUMER-VISIBLE CHANGE:** `paillier.PublicKey.fromBytes` and
  `SecretKey.fromBytes` now refuse an `n` below 512 bits (paillier audit F8). `PartyPublicKeys` and
  the keygen-output loader inherit that refusal for a toy key on the wire. The audit F3 (a) test
  built its 8-bit key through `fromBytes`; it now takes it from `fromPrimes` and swaps `Γ` in by
  hand. Nothing else here loads a key that small.

- **2026-09-14** — **BREAKING (signature):** audit F10, round-2 decision Q7. `aux_proofs.verifyWellFormed`
  verified Πprm and Πmod only and left `AuxParams.validate` — the structural floor, including
  `Ñ > q⁷` — to the caller by doc comment, although it is the function that makes a received tuple
  trustworthy and both proofs hold over a toy modulus. It is now `verifyWellFormed(aux, proof,
  random)`: `validate(random)` first, then both proofs; `VerifyError` gains `InvalidAuxParams`.
  No caller outside this module's tests. New tests: an honest 128-bit tuple with its honest proof is
  refused (`InvalidAuxParams`) although both proofs hold; a real 2048-bit safe-prime tuple (fixed
  primes, generated once with OpenSSL and checked) is accepted, and a tampered proof for it refused.


- **2026-09-10** — **DOC ONLY, no behavior changed:** this file's
  2026-07-15 entry below (and, independently, `paillier.decrypt`'s own doc
  comment) both described the variable-time Paillier `L`-function division
  as accepted because the value it divides is "masked by a fresh uniform
  `β'` and is therefore independent of the secret nonce." That is wrong as
  this module actually calls it: `mta.zig`'s `beta_prime` is drawn by
  `randomScalar`, uniform over `Zq` (the curve's ~256-bit scalar field),
  not over `Z_N` (this module's Paillier modulus, ~2048 bits) — a `Zq`-
  sized mask over a `Z_N`-sized value is not the independence case either
  sentence described. `SPEC.md`'s own "A5" section already had the correct
  accounting; nobody had checked the CHANGELOG/`paillier` comment against
  it. See `SPEC.md` A5 (this pass's addendum) for the measurement — an ad
  hoc `zig build-exe -fvalgrind` run over `paillier`'s own gated ctgrind
  harness confirms the L-function division IS reached by taint from the
  secret key (333/143 contexts, `crt`/`noncrt`, vs 0/0 untainted) — and for
  what remains genuinely open (whether it is *exploitable*, which no
  measurement in this pass answers). Not re-litigating the older entry's
  history below; recording the correction here instead.

- **2026-09-10** — **BEHAVIOURAL, not breaking:** `signWithShares` now builds
  Alice's Paillier encryption of her secret and its range proof ONCE per
  ordered `(i,j)` pair and shares it between the pair's γ- and w-conversions,
  instead of rebuilding an independent copy for each (audit F7, MED — the
  duplicate cost every existing consumer already paid silently). Output
  signatures are unchanged (still verify under standard ECDSA); what changes
  is that Alice now sends Bob one Paillier ciphertext + range proof per
  ordered pair instead of two, and per-pair wall time drops accordingly.
  Measured (ReleaseFast, `t=2`, mean of 3 reps): **1242 ms → 1024 ms, -17.6%**.
  Internal-only signature change (`runCheckedMtA`/`runCheckedMtAwc`, both
  file-private) — no public API touched.




- **2026-09-10** — **BEHAVIOURAL, not breaking:** `AuxParams.validate` now
  rejects an `h1`/`h2` of order 2 (audit F1, HIGH — an order-2 `h2` let a
  malicious counterparty defeat the Pedersen commitment's hiding via
  `z² = h1^(2m)`, independent of the blinding); this is the cheap
  always-enforced floor the user decided on (Πprm/Πmod stay a deferred,
  separate task). `KeyShare.fromBytesAlloc` now rejects a tuple whose own
  `index` is missing from `public_keys` (`error.InvalidEncoding`), and
  `signWithShares` fails closed with `error.InvalidParameters` on the same
  condition instead of panicking (ReleaseSafe) or hitting undefined
  behaviour (ReleaseFast) on a null-optional unwrap (audit F2, HIGH — a
  real caller, `dkg`, assembles `KeyShare`s from DKG output). Any genuinely
  well-formed tuple/share is accepted exactly as before; only the two
  malformed/degenerate shapes above are now rejected instead of silently
  accepted or crashing. Also fixes the Γ commit-reveal check inside
  `signWithShares`, which compared a value against itself and so could
  never reject anything (audit F3, MED) — internal-only, no observable
  signature-shape or API change for a well-behaved caller.



- **2026-09-07** — ⛔⛔ The harness written to guard the fixed ~29 TB over-allocation bug had
  never once produced the input that caused it. All three counted/length-prefixed fuzz
  targets ASSEMBLED their frame out of ranged draws, and a ranged draw returns the range
  minimum when fewer than eight input octets remain. With no corpus the lane runs one round
  on `in = ""`, so every draw took its minimum and each target ran exactly one input for
  ever: `FeldmanCommitments.fromBytesAlloc("\x00\x00\x00\x00")` (count 0, **accepted**, zero
  elements), the same for `PublicKeys`, and twelve zero octets for `AuxParams`. The
  `count = 0xFFFFFFFF` arm sits behind `valueRangeAtMost(u8, 0, 2)`, whose minimum selects
  the small-count arm instead. ⛔ The assembly buffers were also far too small for this
  module's own frames: a real two-party `PublicKeys` encoding is 1150 octets (each entry
  carries a `paillier.modulus_sq_bytes`-wide `g`) against 4 + 256, and a full
  `aux_modulus_bits` `AuxParams` is 780 against three fields of 64. All three targets now
  draw the message itself with one `smith.slice` into a buffer sized for the module's own
  frames (512 / 4096 / 1024), and carry a corpus: real frames from `splitSecretKey`,
  `keygenTrustedDealer` and `generateAuxParamsWithTrapdoor`, plus the hostile counts and
  lying length prefixes written out as bytes — reproducible where a draw is not. Measured:
  7/8, 6/7 and 7/8 non-empty seeds reach the decoder where 0 did; 3, 2 and 2 accepted,
  carrying **5** commitments, **2** party entries and **2** distinct Ñ bit-widths. Those
  second numbers are pinned because `00 00 00 00` is a *legal* frame for the first two
  decoders — an accepted count would have looked healthy on the collapsed harness.

- **2026-09-03** — Drift re-audit. **`mtaAliceFinalize` reduced only the LOW
  64 BYTES of the decrypted Paillier plaintext**, on the strength of a comment
  reading "α' = a·b + β' < q² + q < 2^512, so only its low 64 bytes are
  nonzero". That is true of an HONEST Bob, whose `β'` is a `Scalar`; it is not
  a fact about the protocol. `verifyBobMta`'s range check on `β'` is
  `t1 <= q⁷` — GG18 Appendix A.3's slack, ≈ 2^1792 — so a malicious Bob can
  prove a `β'` of `2^512 - X`, and whenever `a·b >= X` the plaintext crosses
  2^512, the high bytes were dropped, and the module's own invariant
  **α + β ≡ a·b (mod q) silently broke while every proof check passed**.
  Reproduced with `a·b = 1000`: at `X = 2000` the identity holds, at `X = 500`
  it does not — so Bob picks the outcome, and the resulting abort is one
  adaptively-chosen bit of `a·b`. `mtaAliceFinalizeChecked`'s doc named this
  exact attack class ("the Alpha-Rays/TSSHOCK failure class … is rejected
  here"). The reduction is now full-width (`zkproofs.scalarFromWide`, made
  public for it), which removes the precondition rather than asserting it:
  `q⁷ + q² < N` for any `N` meeting the module's key-size floor, so the
  identity holds for every `β'` the proof can accept.
- **2026-09-03** — **`s2`/`t2` are length-capped before they are used as
  exponents.** Both verifiers feed them straight to `powPub`, and nothing
  bounded them — the work is linear in a length the attacker picks. Measured
  against an honest `s2` of 352 bytes, on a proof the verifier then rejects
  anyway: 1 KiB → 44 ms, 64 KiB → 1.1 s, **1 MiB → 19 s**. One message, one
  core, nineteen seconds. The honest bound is `96 + |Ñ| + 1` bytes
  (`e·ρ + γ` with `e < q`, `ρ < q·Ñ`, `γ < q³·Ñ`), so the cap rejects nothing
  an honest prover can produce — asserted from both sides, and the 1 MiB case
  is now a test that runs in 0 ms.
- **2026-07-29** — The GG18 Appendix-A Fiat-Shamir transcripts now bind the Paillier
  **generator** `Γ`, not only the modulus `N` (audit F3 — an unbound
  public value in the verification equation is a value a prover can
  still vary after the challenge is fixed). A companion fail-closed
  check, `root.paillierGeneratorIsStandard`, rejects any received
  Paillier key whose `Γ != N+1` at every prove and verify entry point,
  alongside the existing F1/F2 gates. **BREAKING (wire):** absorbing a
  new value changes every challenge, so proofs minted before this change
  do not verify after it; the three Fiat-Shamir domain tags were bumped
  `…/v1` → `…/v2` so the break surfaces as a plain verification failure.
  No interop is affected — these proofs were never byte-compatible with
  any other implementation.
- **2026-07-28** — Fuzz harnesses over the three length-prefixed deserializers —
  `FeldmanCommitments.fromBytesAlloc`, `PublicKeys.fromBytesAlloc` and
  `AuxParams.fromBytesAlloc` — which had none, under the collection's "never panic and
  never over-allocate on arbitrary input" threat model. Tests only.
- **2026-07-21** — Security audit: `signWithShares` now `secureZero`s its `Ephemeral[]`
  scratch — every party's ephemeral nonce `k`, blinding `gamma`, weighted key share `w`,
  `delta` and `sigma` — before returning it to the allocator, instead of leaving that
  residue in freed heap. The ZK proofs' internal masks were already zeroed; this driver
  array was the one gap.
- **2026-07-18** — The ZK proofs' modular-exponentiation path was rewired onto `montint`:
  about **2.8× faster signing**, and it closed the audit's performance finding — the
  Paillier/ZK hot path had measured ~7–8× slower than an OpenSSL-class bignum on
  `std.crypto.ff`'s schoolbook Montgomery multiply, and after the rewire the 4096-bit
  modexp measures ~1.78×, below the finding bar. No API change.
- **2026-07-16** — Πprm/Πmod proofs of correct generation for the ring-Pedersen auxiliary
  parameters, so a receiver can check that a peer's aux params were honestly generated and
  not merely well-shaped. Closes the audit finding the structural validation below opened;
  the proofs are an out-of-band setup artifact, not auto-exchanged in the online flow, so
  the always-on floor is still what guards the signing path.
- **2026-07-15** — **BEHAVIOURAL, not breaking** — received ring-Pedersen auxiliary
  parameters are now validated, and a key-size floor is enforced, at **every** prove and
  verify entry point: `Ñ` must be composite, `1 < h1, h2 < Ñ`, the Jacobi symbol `(h/Ñ)`
  must be `+1`, and both `Ñ` and the Paillier `N` must exceed `q⁷` (≈2¹⁷⁹²). Without the
  floor the `t1 ≤ q⁷` / `s1 ≤ q³` range bounds inside the proofs were vacuous. Aux params
  and keys that previously went through are now rejected fail-closed with
  `error.InvalidAuxParams`. This is the first pair of findings from the module's Fable-tier
  security audit, which raised **six findings, all fixed** — these two, the perf rewire,
  the `Ephemeral[]` zeroization, the Paillier-generator transcript binding, and the
  variable-time Paillier `L`-function division, which was closed in the `paillier` module
  where the division actually lives (documented as accepted, since the value it divides is
  masked by a fresh uniform `β'` and is therefore independent of the secret nonce). A
  seventh — that the security-critical ZK reject tests were skipped in the default build —
  was **withdrawn**: measured rather than read, this module is `heavy`, so the default lane
  compiles it at ReleaseSafe and runs all fifteen of them.
