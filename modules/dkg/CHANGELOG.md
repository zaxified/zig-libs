# dkg — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-07** — **Breaking:** review fixes for the composed drivers. `EcdsaReshare.confirm`: a missing (null) confirmation is no longer an abort but the new error `ConfirmationMissing` (stage stays `.finished`, outputs kept, `blame_new` names the missing parties; call `confirm` again). Only a present but different digest is terminal (`ConfirmationMismatch`). Old dealers erase only at `.done`. New field `NewSeat.old_aux` (optional): a process in both committees refuses its own old Paillier primes as new primes. `reshare.newPublicShares` now validates `params` itself. `ecdsa_reshare.paramsDigest` hashes lengths as u64 (domain `params v2`; total over any input). `ecdsa_reshare.confirmationDigest` is no longer `pub`. `EcdsaRefresh`: the aux part's session id is now `aux_sid_label ++ keyDigest(share) ++ sid` (label `aux_info v2|`, new `ecdsa_refresh.keyDigest`); the share part's stays `share_sid_label ++ sid`. `round3` checks reused peer moduli before the share part writes anything (`out_*` invalid on any error). Docs: OOM is non-terminal and arises only in `init` / `finish`; `Dealing` / `DealtShare` carry no session id, so the transport binds them to the session; the caller wipes its `Primes` after `init`; caller duties repeated for `EcdsaReshare`.
- **2026-12-06** — **Breaking: `dkg` moves onto `threshold_ecdsa.cggmp24`; the GJKR DKG and every driver of the old GG18/GG20 layer are removed** (owner decision: cggmp24 0.7.0 is the reference, the old layer is deleted next). Dealer-free keygen is `threshold_ecdsa.cggmp24.keygen` + `aux_info`. **Removed public names:** `Participant`, `Phase`, `Dkg`, `BrokenDkg`, `Corruption`, `DriverError`, `Config`, `PedersenBroadcast`, `FeldmanBroadcast`, `ShareMsg`, `ScalarShareMsg`, `Complaint`, `DkgShareOutput`, `Scalar`, `Element`, `gate`, `commit`, `checks`, `core` functions (`verifyPedersenShare`, `verifyFeldmanShare`, `computeQual`, `deriveGroupPublicKey`, `combineKeyShare`), `wire` (`Outgoing`, `Target`, `MessageError`, `freeOutgoing`), `snapshot`, `echo` / `EchoBroadcast`, `ecdsa_keygen` / `EcdsaKeygen` / `EcdsaKeygenPhase`, `assembleKeyShares` / `AssembleError`, `ReshareConfig`, `ReshareSender`, `ReshareReceiverPhase`, `ReshareDealerPhase`, `EcdsaRefreshPhase`, `EcdsaResharePhase`; the old `EcdsaRefresh` / `EcdsaReshare` / `ReshareDealer` / `ReshareReceiver` APIs (frames, `handle` / `advance` / `takeOutgoing`, run tags, Ed25519 message keys, the refresh's key-confirmation round). **New / re-hosted:** `EcdsaRefresh` (`ecdsa_refresh.zig`) is now OUR OWN COMPOSITION of `share_refresh` (upstream WIP) and `cggmp24.aux_info` with fresh primes, refusing reused Paillier / ring-Pedersen moduli with blame (`ReusedModulus`), output `CoreKeyShare` + `AuxInfo`: `init`, `round1`, `echo`, `round2`, `round3`, `finish`, fields `stage`, `blame`, `failed_part`; `ecdsa_refresh.{Round1, Echo, Round2, Error, Part, Stage, OldModuli, share_sid_label, aux_sid_label, deriveSid, isOld, ownReuse, peerReuse}`, `EcdsaRefreshStage`. `reshare.zig` (own composition, Desmedt–Jajodia / Wong–Wang–Wing over `CoreKeyShare`): `ReshareParams` (= `reshare.Params`), `ReshareDealer` (`init`, `dealing`, `deal`), `ReshareReceiver` (`init`, `finish`, `toParams`, `blame`), `reshare.{Dealing, DealtShare, Error, DealerStage, ReceiverStage, newPublicShares}`; no complaint round — a bad dealer aborts with blame. `EcdsaReshare` (`ecdsa_reshare.zig`, own composition in tss-lib's shape): dealers + `cggmp24.aux_info` in the new committee (old moduli refused) + a confirmation round every process checks: `init`, `round1`, `echo`, `round2`, `round3`, `finish`, `confirm`, `takeKeyShare`; `ecdsa_reshare.{Params, NewSeat, Round1, Confirmation, Error, Part, Stage, paramsDigest, confirmationDigest, aux_sid_label}`, `EcdsaReshareStage`. `share_refresh.Party.abandon` (new). Presignatures of the old shares: bind to `presignature_store.keyEpoch(new share)`. `meta.deps` drops `paillier`. Removed with the code: `tools/gjkr_oracle.py`, `src/transcript_vectors.zig`, the old fuzz harnesses (`dkg-pedersen-decode`, `dkg-feldman-decode`, `dkg-sharemsg-decode`, `dkg-participant-handle`, `dkg-reshare-receiver-handle`, `dkg-snapshot-decode`, `dkg-ecdsa-reshare-handle`; new: `dkg-reshare-receive` on `ReshareReceiver.finish`, same `DKG_FUZZ` driver), the GJKR / old-layer stack-probe rows and the ctgrind targets `coeffs` and `combine` (target `reshare` rewritten). New test data `src/testdata/primes.json` (copy of `threshold_ecdsa`'s oracle primes).
- **2026-12-06** — `dkg.share_refresh` review fixes: an abort is final, as in the crate. Every protocol error wipes the party's secrets and moves it to the new `Stage.failed`, and a retry is `WrongStage`. `InvalidInput`, `WrongStage` and `OutOfMemory` stay retryable. **Source-breaking** only for an exhaustive switch over `share_refresh.Stage`, which is new today. Docs: bind presignatures to `presignature_store.keyEpoch` of the refreshed share. Blame is a local accusation. The aux info is not renewed. The DH mask protects only honest pairs.
- **2026-12-06** — **Added: `dkg.share_refresh` (`share_refresh.zig`), CGGMP24 threshold share refresh, labelled UPSTREAM WIP.** It refreshes the shares of a `threshold_ecdsa.cggmp24` key: all `n` parties take part and keep their indices. The public key, `t`, the share points, the chain code and the aux info stay the same; x_i, every X_k and the epoch id rid are new. Byte-exact in both directions against the unpublished upstream crate `cggmp24-key-refresh` 0.7.0-alpha.4 at the pinned commit `04e1dd42afe3` (spec § "Threshold Key Refresh"). Upstream says not to use that crate in production yet. Caller-driven rounds: `Party.init` / `round1` / `echo` / `round2` / `round3` / `finish`, errors named after the crate's abort reasons, and `Party.blame` naming the senders. Caller's duty: no presigning, signing or second refresh of the key while a refresh runs (SPEC § "Share refresh"). New public: `share_refresh.{Party, Round1, Echo, Round2, Round3Broadcast, Round3Unicast, Error, Stage, hashCommitment, echoHash, mask, schnorrChallenge, upstream_rev}`. New test data `src/testdata/share_refresh.json` (70 KB). The old `EcdsaRefresh` is unchanged.
- **2026-11-28** — NO CONSUMER-VISIBLE CHANGE: the 2026-11-28 delta mutation run adds tests for ECDSA key resharing, among them a ReleaseFast check that `deinit` of an untaken share leaves none of its secrets in the process's memory.
- **2026-11-24** — **NO CONSUMER-VISIBLE CHANGE:** test code only: a fuzz harness for `EcdsaReshare.handle` (frames from any `Member`, every round; refusals leave the state untouched) and dead-stack probe rows for `EcdsaReshare`'s init, start, handle, advance and `takeKeyShare`.
- **2026-11-24** — **Added: `EcdsaReshare` (`ecdsa_reshare.zig`), redistribution of a `threshold_ecdsa` key to a new committee `(t', n')`** — `EcdsaRefresh` with the committees apart, as tss-lib's resharing: the old committee deals its shares (`ReshareDealer`), the new committee runs keygen's proven aux rounds (announcements with Πprm/Πmod, Πfac, the old table's material refused) and receives (`ReshareReceiver`), then every new party confirms the same key table; old-only processes reach `.done` on those confirmations (the point to erase the old share). A process is old, new or both (`init(allocator, Params, session_id, ?*const KeyShare, ?NewSeat, random)`); newcomers need no `KeyShare`. Senders are `Member{ old, new }`, the frame kind choosing which id counts. New public: `EcdsaReshare`, `EcdsaResharePhase`, `ecdsa_reshare.{Params, NewSeat, Member, runTag, InitError}`. **Source-breaking:** `ecdsa_keygen.Protocol` gains `.reshare = 3` (exhaustive switches over it must add it). Test helper `quickLocal` moved to `src/testaux.zig` (one copy instead of two). New ctgrind target `reshare` (old shares and dealer randomness through `EcdsaReshare` to the new shares).
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-17** — audit: whole-module mutation (715 mutants incl. the snapshot delta; 605 killed, 110 equivalent / unobservable, 0 open; one kill by construction of a late test), card line updated; ctgrind source digests re-pinned (counts unchanged). tests: a missing confirmation names the silent party. No source change.
- **2026-11-17** — tests: ECDSA keygen / refresh killing tests from the whole-module mutation audit (start twice, frames before or outside their round, an empty frame, sender ids 0 / n+1 / ourselves, duplicate announcement and Πfac, the confirmation round's refusals, a second `takeKeyShare`, the abort phase, named culprits, no frame addressed to oneself, `untag` and `keygenContext` edges). No source change.
- **2026-11-17** — Hardening: `EcdsaKeygen.takeKeyShare` and `EcdsaRefresh.takeKeyShare` run their body one frame down and burn 2 KiB of stack afterwards, like every other secret entry point. The whole-module mutation build's ReleaseFast stack probe found `x_i` and the message seed of the moved `KeyShare` on the dead stack (the plain build was clean: codegen-fragile). No API or result change.
- **2026-11-17** — tests: killing tests from the whole-module mutation audit (computeQual id range and per-dealer dedup, empty / mismatched QUAL inputs, `initWithPolynomials` refusals, `start` addressing the last id, `allReceived` in every round for `Participant` and `ReshareReceiver`, over-long commitment vectors, complaint / defense / reveal id ranges, duplicate defenses and Feldman broadcasts, dealer 1 exposure, self-exposure, an absent-dealer run on dirty allocations, the receiver's last-round aborts, `ReshareConfig` and `ReshareDealer` refusals, lockstep-driver corruption outcomes, echo length limits, `assembleKeyShares` mismatches, the wiped `takeKeyShare` copy). No source change.
- **2026-11-17** — tests: the dead-stack probe (`stackprobe_test.zig`, ReleaseFast) also measures the snapshot entry points: `Participant.toBytes` / `fromBytes` of every party after round 1 and `ReshareReceiver.toBytes` / `fromBytes` of every receiver after the shares; no secret residue found. No source change.
- **2026-11-17** — audit: delta mutation of the snapshot codec (154 mutants, 128 killed, 26 equivalent / unobservable), card line and ctgrind source digests re-pinned (counts unchanged). No source change.
- **2026-11-17** — tests: snapshot breakage table gains the cases the mutation audit found missing (own `accepted_sp` after round 1, own exposure, `used` out of order / too long, a self-consistent result of another key). No source change.
- **2026-11-17** — tests: the per-field breakage table names its group in a failure message. No source change.
- **2026-11-17** — Snapshot decoder: a receiver snapshot's `used` list is checked against the included dealers by count first (no bounds-dependent loop). tests: a table of single-field breakages per round for `Participant` and `ReshareReceiver` snapshots, each demanded refused. No consumer-visible change.
- **2026-11-17** — tests: snapshot decoders refuse a claimed complaint / used-list count that does not fit the input before allocating for it (checked against a 64 KiB fixed buffer). No source change.
- **2026-11-17** — tests: fuzz harness `dkg-snapshot-decode` (`DKG_FUZZ`; real `Participant` and `ReshareReceiver` snapshots of every round, damaged, into both decoders; what decodes re-encodes to the same octets; 200,000 runs clean in 34 s). No source change.
- **2026-11-17** — New `dkg.snapshot` (`snapshot.zig`): `Participant` and `ReshareReceiver` gain `encodedLength()` / `toBytes(out)` / `fromBytes(allocator, bytes)`, a versioned byte format (version, kind and group tag; pending frames included) so a party that restarts mid-run resumes at any round boundary with the same group key. Fail-closed decoder (`error.InvalidState`): every length checked before allocation, trailing bytes, bad tags, non-canonical scalars, off-curve points and phase-inconsistent states refused, secrets wiped on every error path. The snapshot is plain secret bytes (the caller protects it), as in frost-core and tss-lib. No existing API changed.
- **2026-11-16** — New `dkg.echo` / `dkg.EchoBroadcast`: sans-I/O, allocation-free echo-broadcast helper (broadcast with abort) around the existing rounds; `addReceived`, `missing`, `digest`, `check`, `firstMismatch`. No existing API changed.
- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0. Enum/struct reflection moved to `field_names` / `field_values` / `field_types` (wire.zig `kindFromByte`, stackprobe_test.zig). No behaviour change.
- **2026-10-10** — tests: deterministic fuzz driver `DKG_FUZZ` (dkg now has `testkit` in `test_deps`; the local seed copies in `types.zig` are kept): `dkg-pedersen-decode`, `dkg-feldman-decode`, `dkg-sharemsg-decode` (corpus frame / genuine message with 0-3 octets damaged; what decodes re-encodes to the same octets), `dkg-participant-handle` and `dkg-reshare-receiver-handle` (captured real frames of every round, damaged, into a party brought to that round; a refused frame leaves the phase where it was; the party stays drivable). The two handlers run at their scale (5,000 of the 200,000 budget). No source change.
- **2026-10-09** — **NO CONSUMER-VISIBLE CHANGE:** follows `threshold_ecdsa.messagePublicKey` taking its seed by pointer (internal call site in `assembleKeyShares`).

- **2026-10-08** — **BREAKING + FIX (secrets on the dead stack, HIGH):** the new ReleaseFast stack
  probe (`src/stackprobe_test.zig`, five tests: every GJKR participant call, every reshare dealer
  and receiver call, every ECDSA keygen and refresh call, the commitment/share-check/driver
  functions) found the dealing polynomials, the shares and the output share in dead frames after
  `init`, `start`, `handle` and `advance`, and the new `KeyShare` (share, Paillier key, seed) after
  the last keygen/refresh round. Each entry point now burns its stack (`burn.zig`, sized from the
  measured depth — up to ~2 MiB for `EcdsaKeygen.start`, whose announcement runs the aux proofs),
  and secrets cross the API by pointer: `ReshareDealer.init`/`initWithCoefficients(old_share:
  *const DkgShareOutput)`, `EcdsaRefresh.init(current: *const KeyShare)`,
  `verifyPedersenShare`/`verifyFeldmanShare` (shares by pointer), `combineKeyShare(…, out)`,
  `commit.randomScalar(random, out)`, `commit.evalPoly(coeffs, x, out)`,
  `pedersenEvalShare`/`feldmanEvalShare` (shares by pointer). `takeKeyShare(out) bool` now also
  wipes the copy it keeps (setting the optional to null left it in the struct). 0 residues after.
- **2026-10-04** — `EcdsaRefresh` refuses new aux material that repeats a modulus or the
  message key of the old table — this party's own at `start`, a peer's in the announce round
  (`StaleAuxMaterial`; review 2026-10-03 F14).
- **2026-10-04** — **BREAKING (wire): run tag and key confirmation** (review 2026-10-03 F6,
  F7). Every `EcdsaKeygen`/`EcdsaRefresh` frame — the inner GJKR and reshare frames included —
  starts with a 16-byte run tag (`ecdsa_keygen.runTag`: protocol, session id, `t`, `n`); a frame
  of another run or of the other protocol is refused with the new `WrongSession`. `EcdsaRefresh`
  gains a final round `confirm` (new frame kind `ecdsa_confirm`): `.done` and `takeKeyShare` only
  after every party confirmed the same new key table (`ConfirmationMismatch` otherwise). Erase
  the old share only after `.done`.
- **2026-10-03** — Mutation audit of `EcdsaKeygen`/`EcdsaRefresh` (with `threshold_ecdsa`'s):
  tests only — refresh refusals, keygen frame checks, a duplicate Πfac frame.
- **2026-10-03** — **New: `EcdsaRefresh`**, proactive refresh of a `threshold_ecdsa` key as a
  sans-I/O state machine: new aux rounds (Paillier, ring-Pedersen, message keys, each
  proven), then the reshare within the same committee with every party as dealer and
  receiver, then a new `KeyShare` of the same group key. A dealer whose commitments are not
  its published share is excluded by everyone, itself included. `keygenContext` and
  `EcdsaKeygen.ctx_max` are public (the refresh binds its proofs the same way).
- **2026-10-03** — `assembleKeyShares` takes `message_seeds` (`threshold_ecdsa`'s
  Ed25519 message keys); `EcdsaKeygen`'s announcements carry each party's message key.
- **2026-10-03** — `EcdsaKeygen`: the per-party proof context starts with a form
  byte (0 raw session id, 1 its SHA-256 when longer than 64 bytes), so a raw 32-byte
  session id can no longer equal another session's digest (review F8); the
  announce/factor checks run through `threshold_ecdsa`'s `AnnouncementSet`, whose
  `verified()` is what `assembleKeyShare` now takes. Contexts changed: proofs from an
  older build do not verify.
- **2026-10-03** — `EcdsaKeygen` picks up `threshold_ecdsa`'s Πprm direction
  fix: the ring-Pedersen tuple is now `h1 = h2^λ` and Πprm proves `h1 ∈ ⟨h2⟩`
  (before, `h2 ∈ ⟨h1⟩`, which let a dishonest party's tuple leak the others'
  MtA witnesses mod a smooth factor). ⚠ Announcements from older builds fail
  verification.

- **2026-10-02** — `EcdsaKeygen`'s announcements carry Πprm/Πmod over `Ñ`
  bound to the sender's context (via `threshold_ecdsa.aux_info`): a copied
  `Ñ` with its proofs aborts the run naming the copier
  (`InvalidAnnouncement`), not only as a duplicate. ⚠ Not compatible with
  announcements from older builds.

- **2026-10-02** — **`ReshareReceiver.handle` takes a role-tagged sender
  (review F7).** `from` was a bare id — an OLD id for broadcast/share/defense,
  a NEW id for complaints — and the id spaces overlap, so on a transport that
  authenticates one id space for both committees new party `j` could pass a
  broadcast off as old dealer `j` (public `B_0 = X_j`), win first-wins and get
  the honest dealer excluded. Now `handle(from: ReshareSender, …)` with
  `.dealer`/`.receiver`; a kind/role mismatch is `UnknownSender`. ⚠ Breaking
  for callers of `ReshareReceiver.handle` (no consumer in the repo).

- **2026-10-02** — **ADDITIVE:** `EcdsaKeygen` — dealer-free keygen for `threshold_ecdsa` as one
  sans-I/O state machine per party: every party's Paillier key and ring-Pedersen tuple are
  broadcast with Πprm/Πmod(Ñ) and Πmod(N), each peer gets Πfac(N) under its own tuple, then
  GJKR runs and the result is a `threshold_ecdsa.KeyShare`. A failing or missing aux message
  aborts with the party named. New frame kinds `ecdsa_announcement` (32), `ecdsa_fac_proof`
  (33); `Participant`/`ReshareReceiver` refuse them as `UnknownKind`. End-to-end test: 2-of-3
  over frames → every signer pair signs → `std` ECDSA verifies.

- **2026-10-01** — ⚠ **Breaking: GJKR step 4 (public reconstruction) and an honest-majority
  check** (review of the 2026-09-30 per-participant layer). A QUAL dealer whose Feldman
  commitments failed a party's share used to make that party abort alone: a dealer bending its
  commitments through fewer than `t` honest shares left those parties `.done` with a key nobody
  can sign for while the others aborted, and withholding the commitments vetoed the run (a
  rushing dealer could redraw `Q` on a restart). Now the failure is a public
  `feldman_complaint` that opens the share (every party verifies it: Pedersen yes, Feldman no),
  every party `reveal`s its share of each exposed dealer, and the polynomial is rebuilt from
  `t` verified shares — the outputs equal a clean run. New `Phase.feldman_complaints` /
  `.reveals`, `wire.Kind.feldman_complaint` (6) / `.reveal` (7), `MessageError.Unverified`,
  `AdvanceError.ReconstructionFailed`, `Participant.exposedDealers()`; `MissingFeldman` and
  `FeldmanCheckFailed` are gone. A clean run takes five rounds (was four). `Participant.init`
  and `Dkg.run` refuse `n < 2t − 1` (`NoHonestMajority`, `Config.honestMajority`): below it one
  dealer can fit Feldman commitments with a free constant term and choose `Q` undetected.
  Any error from `advance` now leaves the party `.aborted` (a half-done transition was
  retriable and queued frames twice), the `x_j` summands and decoded share messages are wiped.
  The oracle transcript is regenerated as 3-of-5 (was 3-of-4). Mutation run: 29 of 31
  killed, 2 equivalent; tests added for a Feldman complaint about a non-QUAL dealer, an
  allocation failure inside `advance`, and both sides of resharing's `t'`-complaints rule.
- **2026-09-30** — **Per-participant API and resharing** (maturity task A12; scope `poc` -> `mvp`).
  New `Participant` (`participant.zig`): one GJKR party as a sans-I/O state machine (`start` /
  `handle(from, bytes)` / `advance` / `takeOutgoing`) with typed wire frames (`wire.zig`), full parsing
  validation (lengths, points on the curve, canonical scalars, ids in range) and typed refusals for a wrong
  round, an unknown/mismatched/duplicate sender and anything after completion. Complaints, defenses and QUAL
  are driven by messages (`core.computeQual`). The same seed gives byte-identical outputs to the lockstep
  `Dkg.run` (tested for n in 2,3,5,7). New `ReshareDealer` / `ReshareReceiver` (`reshare.zig`): proactive
  refresh or redistribution to a new `(n', t')` committee keeping the group public key (Desmedt-Jajodia
  1997 / Wong-Wang-Wing 2002 with Feldman commitments). `commit.zig` gains `randomScalar`, `lagrangeAtZero`,
  `scaleElement`; `types.zig` gains `ScalarShareMsg`. Independent check: `tools/gjkr_oracle.py` (plain-integer
  secp256k1, from the GJKR paper) recomputes every public value of a recorded transcript and a resharing; the
  committed `src/transcript_vectors.zig` is replayed by two Zig tests. Parser fuzz harnesses for both roles.
  Not done: GJKR's public-reconstruction branch (a QUAL dealer failing the Feldman check still aborts, now
  with `culprit()` set), distributed aux generation.


- **2026-09-07** — Test-only, no production change: both broadcast fuzz targets replayed a
  single input. `fuzzPedersenBroadcastDecode` and `fuzzFeldmanBroadcastDecode` each opened
  `smith.bytes(&buf)` and then drew `smith.valueRangeAtMost(u16, 0, 512)`; a ranged `Smith`
  draw reads eight octets as a little-endian `u64` and returns the range MINIMUM when fewer
  than eight remain, and `bytes` had already eaten them — so `len` was **0** every round
  the ordinary lane ran, and `fromBytesAlloc` returned `InvalidEncoding` off its
  `bytes.len < 8` check with the broadcast sitting unread in `buf`. Neither had a corpus
  either, so outside `--fuzz` the one input was the zero-length slice. Both now draw with
  one `smith.slice(&buf)`. The corpus is built from the module's own `toBytesAlloc` (a
  `secp256k1` point in the form `Element.fromBytes` accepts is not reachable from arbitrary
  bytes) and includes the attack this decoder's own comment is about: a frame whose `t`
  claims `2^32-1` commitments over 107 octets, which must be refused before the `alloc`.
  Measured by the new `corpus:` guard: 8 non-empty seeds of 9, 3 accepted, **11 commitments
  decoded off the wire**. The commitment count is pinned rather than `accepted > 0` because
  the header-only `t = 0` frame is accepted while decoding no point at all.

- **2026-07-18** — Security audit: two findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this).
- **2026-07-17** — New module: Secure Distributed Key Generation (GJKR) for
  `threshold_ecdsa` over secp256k1.
