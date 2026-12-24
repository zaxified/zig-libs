# psbt — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY, fix:** a PSBT whose record keys collide in `std`'s fixed hash made `parse` (and `combine`) cost the square of the record count (about a minute per MiB, estimated). Both now sort the keys and compare neighbours, O(n log n). Results and errors are unchanged.
- **2026-12-23** — Fix: `TapTree.next` returns null for an `offset` past the end instead of overflowing; the doc comments state the index contracts and that `v2.outputAmount` is not range checked.
- **2026-12-22** — **BEHAVIOURAL (no-panic sweep):** a hand-built `Psbt`/`Map` (both are plain public structs) no longer panics: `combine` of a version 0 PSBT without `UNSIGNED_TX` (or a VERSION that is neither 0 nor 2) returns `error.MissingRequiredField` instead of `unreachable`; `version()`, the sighash-type accessor and the BIP32 derivation decoder treat a record of the wrong length as absent instead of reading `value[0..4]` out of range; `extract` with more input maps than the transaction has inputs returns `error.MissingRequiredField`. `parse` output is unchanged.
- **2026-11-21** — **Behaviour change: `combine` of two version 2 PSBTs merges `PSBT_GLOBAL_TX_MODIFIABLE` as Bitcoin Core does** (bits 0, 1 and the undefined bits ANDed, an absent field counting as 0; bit 2, SIGHASH_SINGLE, ORed) instead of keeping the first PSBT's byte. BIP370 does not specify the Combiner's rule.
- **2026-11-21** — **NEW: BIP370 (PSBT version 2); source-breaking, behaviour change.** `parse` accepts `PSBT_GLOBAL_VERSION` 2 (the BIP's table of required and forbidden fields is enforced, counts are bounded by the bytes left), `Psbt.unsignedTx` builds the transaction from the version 2 fields, so `finalize`, `extract`, the Updater and `combine` (by unique id) work on both versions. New `psbt.v2`: typed readers, `lockTime` (BIP370 §"Determining Lock Time"), `uniqueId`, and the Creator / Constructor / Updater (`create`, `addInput`, `addOutput`, `setInputSequence`, `setFallbackLocktime`, `setTxModifiable`). New key constants for the 5 global, 5 input and 2 output fields. Source-breaking: `ParseError` gains `MissingRequiredField` and `FieldNotAllowedInVersion`, `RecordError` gains `InvalidLocktime`, `Psbt.unsignedTx` / `finalize` / `extract` / `UpdateError` / `CombineError` gain `UnsignedTxError` (`ConflictingLocktimes`, `MissingRequiredField`). Behaviour change: a version 0 PSBT carrying any BIP370 field (global keytypes 2-6, input 0x0e-0x12, output 0x03/0x04), which parsed as opaque passthrough, is now `FieldNotAllowedInVersion`; a version 2 PSBT, formerly `UnsupportedPsbtVersion`, parses; version 1 and 3+ stay `UnsupportedPsbtVersion`. Tests: all 48 vectors of the BIP, Core's 12 v0-with-v2-field and 14 pure-v2 vectors, the BIP174 finalize example rebuilt as version 2.
- **2026-11-21** — **BIP373 (MuSig2) fields; source-breaking: `RecordError` gains `InvalidPublicKey`; `bip340` is now a dependency.** `parse` and the Updater setters validate `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS`, `_PUB_NONCE`, `_PARTIAL_SIG` and `PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS` as Core does (key and value sizes, every key a curve point); before, they were opaque passthrough and a malformed one parsed. New `bip371` readers (`inputMusig2Participants`, `outputMusig2Participants`, `inputMusig2PubNonce`, `inputMusig2PartialSig`), setters (`setInputMusig2Participants`, `setOutputMusig2Participants`, `setInputMusig2PubNonce`, `setInputMusig2PartialSig`) and the key-type constants. Core's `rpc_psbt.json` `invalid_with_msg[2..19]` are now rejected with the specific error (they were accepted as out of scope). Behaviour change.
- **2026-11-21** — **Behaviour change: P2TR script-path `finalize` skips a leaf whose assembled witness does not verify** (a bad signature) and tries the next leaf; when none verifies, the first leaf's own error is reported as before.
- **2026-11-13** — **BEHAVIOURAL (`parse` is stricter):** the BIP371 taproot fields and the BIP174 hash-preimage fields are now validated structurally at parse time, so a PSBT that carried a malformed one (a 63-byte `TAP_KEY_SIG`, a 31-byte `TAP_INTERNAL_KEY`, a control block that is not `33 + 32m`, an incomplete `PSBT_OUT_TAP_TREE`, a preimage keyed by a hash of the wrong size) is now refused with `InvalidFixedFieldLength`, `UnexpectedKeyData`, `InvalidKeyDataLength` or the new `InvalidTapTree` instead of passing through opaquely. `TAP_KEY_SIG` with key data is refused too. Core's `rpc_psbt.json` BIP371 defects (`invalid[28-35,37,38,41]`, `invalid_with_msg[0,1]`) used to be asserted as accepts; they are rejects now. New `RecordError` set (included in `ParseError`).
- **2026-11-13** — **NEW:** Creator and Updater: `fromUnsignedTx`, `setGlobalXpub`, `setInput{NonWitnessUtxo, WitnessUtxo, PartialSig, SighashType, RedeemScript, WitnessScript, Bip32Derivation, Preimage}`, `setOutput{RedeemScript, WitnessScript, Bip32Derivation}`, `Map.put` (arena-like allocator contract as for `finalize`); the BIP174 Creator/Updater walkthrough reproduces byte-exact. Hash-preimage accessors (`inputPreimage`, `inputPreimages`, `preimageMatches`, `PreimageKind`) and Base64 I/O (`fromBase64` -> `OwnedPsbt`, `toBase64`).
- **2026-11-13** — **NEW:** BIP371 typed fields (`psbt.bip371`): readers and Updater setters for internal key, leaf scripts, script signatures, key derivations, merkle root, tap tree, and `finalize` for P2TR script-path spends of `<key> OP_CHECKSIG` and `multi_a` leaves (witness verified through `verifyScript`). The Finalizer now also clears `TAP_SCRIPT_SIG`, `TAP_LEAF_SCRIPT`, `TAP_MERKLE_ROOT` and the preimage fields. Tests: all BIP371 valid/invalid vectors, signed script-path round trips (build.zig: test-only deps `bip340`, `taproot`); fuzz harness drives the new parse paths.

- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** `root.zig` and `finalize.zig` call `bitcointx.tx.appendCompactSize` instead of their own copies.

- **2026-10-18** — Ported to Zig 0.17.0 (no source change needed).
- **2026-10-10** — tests: deterministic fuzz driver `PSBT_FUZZ`: the existing generator harness (`parse` / byte-exact `serialize` / `decodeWitnessStack` / `finalize` / `extract`) now also runs under the driver as `psbt-parse` (with well-formed witness stacks half the time), plus `psbt-damage` (a generated PSBT with 0-3 octets damaged and maybe truncated: never a panic, an accepted one re-serializes byte-exact and `combine` with itself is idempotent). ReleaseSafe, clean.
- **2026-10-05** — Mutation run: 56 of 58 killed, 2 equivalent; 12 tests added (map-value
  length edges, global `XPUB` shape, witness-program and multisig recognisers, empty witness
  stacks, sighash-type filtering in single-key and multisig paths, `SINGLE|ANYONECANPAY` and
  multisig SINGLE-bug refusals, out-of-range `NON_WITNESS_UTXO` prevout, v1 20-octet program).
  No code change.

- **2026-09-13** — **BEHAVIOURAL:** A1 findings F4 and F7. `finalize` now refuses to assemble a
  legacy input from a SIGHASH_SINGLE signature with no output at the input's index — it signs
  the constant `uint256(1)` and is replayable wherever the bug recurs under the same key — with
  the new `InputFinalizeError.SighashSingleBug`; `FinalizeOptions.allow_sighash_single_bug`
  (default `false`) restores consensus behaviour. P2PKH/P2WPKH now pick the `PARTIAL_SIG` whose
  pubkey hashes to the output's key hash instead of the first sighash-eligible record, so a
  signature under another key no longer makes the input unfinalizable; multisig pre-verifies
  each key's signature (at most one ECDSA check per script key) and skips invalid ones. New
  build dependency: `ripemd160` (hash160; already a transitive one).

- **2026-09-10** — A1 fix campaign, 8 of 11 open findings closed (F1, F2, F3, F5, F8, F9,
  F10, F11; F4, F6, F7 remain open -- see the audit record's disposition for why).
  - ⛔⛔ **F1 (HIGH):** `finalize` never checked the spent output's amount at all -- a
    `PSBT_IN_WITNESS_UTXO` (which carries no link to the real previous transaction) could
    claim any `i64`, including negative and multi-quadrillion-satoshi values, and `extract`
    would still hand back a "network-ready" transaction. Fixed per the user's named decision
    (A1 `DECISIONS.md` §2): amount range `0 <= v <= MAX_MONEY` is now checked
    unconditionally (`error.AmountOutOfRange`), and a new opt-in
    `FinalizeOptions.require_non_witness_utxo` (default off, so legitimate P2WPKH-only
    signing flows are unaffected) rejects any input resolved from `WITNESS_UTXO` alone
    (`error.MissingNonWitnessUtxo`). `finalize`'s signature gained a third `FinalizeOptions`
    parameter; every in-module call site updated to `.{}`.
  - ⛔⛔ **F2 (HIGH):** an input already carrying `FINAL_SCRIPTSIG`/`FINAL_SCRIPTWITNESS` was
    treated as "already verified" and returned success without looking at the bytes at all --
    an attacker who supplied those fields directly (no signature anywhere) sailed through.
    `finalizeOneInput` now runs the SAME `verifyScript` gate a freshly-assembled candidate
    goes through before accepting an already-present final field; idempotent success is
    preserved only for an input that still genuinely verifies.
  - F3 (MED): `decodeWitnessUtxoValue`'s two bounds checks (value shorter than 8 bytes;
    script-length claim exceeding the buffer) had no test -- removing either panicked
    (index-out-of-bounds / integer overflow) on attacker bytes rather than returning a typed
    error. Two hostile tests added; no code change (the checks were already correct).
  - F5 (MED): `combine`'s "different transactions" rejection had only one test that differed
    in BOTH txid and map count at once, so either of its two guards alone could be deleted
    and stay 49/49 green. Two isolated tests added (same map count/different txid; same
    txid/different map count); no code change.
  - F8 (MED): `requireFixedValueLen`/`requireBip32ValueShape` (SIGHASH_TYPE/VERSION/
    BIP32_DERIVATION value-shape guards, wired into `parse` since before this module was
    audited) had no test -- removing either was silent OR panicked (an untested
    `PSBT_GLOBAL_VERSION` of the wrong length reads 4 bytes out of a 2-byte value). Three
    hostile tests added; no code change.
  - F9 (LOW): `decodeWitnessStack`'s count-vs-remaining-bytes guard's existing test could not
    tell "rejected before any per-item allocation" (the documented promise) from "rejected by
    the per-item decode running out of bytes anyway" -- both produce `error.Truncated`. A
    `FailingAllocator`-based test added that fails on the very first allocation attempt,
    making the difference observable; no code change.
  - F10 (LOW): BIP174's own vector 19 ("invalid value data due to its size being not the
    stated size") does not actually exercise a value-length check -- measured, it dies on
    the same rule as vector 18. Pinned as such (was previously excluded from the
    per-vector-error test) and cross-referenced to F8's tests, which are the real coverage
    for this class.
  - F11 (LOW): no throughput numbers were published anywhere in `SPEC.md`. Added, from the
    A1 audit's own `ReleaseFast` measurements: 0.78-1.10 ns/byte sparse, 10.8-34.5 ns/byte
    dense (~n^1.15 over a 2000x range), peak/wire allocation amplification up to 15.91x.
  - Open: **F4** (legacy `SIGHASH_SINGLE` bug reproduction passes finalization silently --
    correct behavior for a consensus-following *verifier*, but whether this "verify-on-
    finalize" layer should flag or deviate from it is a policy call, not a bug fix).
    **F6** (the module's one fuzz harness barely gets past its own `parse` call under the
    default corpus-less draw -- a real fix needs either an explicit seed corpus or a
    hand-built skeleton input, out of scope for this pass). **F7** (`findMatchingPartialSig`
    takes the first sighash-matching `PARTIAL_SIG` and gives up if it doesn't verify, even
    when a later record in the same map would -- a naive "try every candidate" fix is
    correct but turns a hostile `combine`-merged PSBT with many decoy `PARTIAL_SIG` records
    into an unbounded number of `verifyScript` calls per input, which is a new amplification
    concern the audit didn't specify a bound for).
- **2026-09-09** — Licensing correction, no code change. `NOTICE` named BSD-2-Clause for
  the BIP174 worked-example data and reproduced none of it: no clauses, no disclaimer, no
  copyright line. All three are now present. Recorded rather than papered over: BIP174
  publishes no copyright line of its own and `bitcoin/bips` carries no `LICENSE` file
  (HTTP 404, verified 2026-09-09), so the rightsholder is named as the BIP's author and
  the absence is stated instead of an attribution being invented. The Bitcoin Core
  section's MIT text was likewise cited by copyright line only; MIT asks for the
  permission notice too, and it is now reproduced.
- **2026-09-07** — ⛔ `fuzzParse` never got past its own `parse` call. Every choice its
  generator made came from `smith` directly — the input/output counts, the record counts, the
  keytypes, the keydata and value lengths, `finalize_them`, the witness-stack bytes — and all
  of them collapse outside `--fuzz`, because a ranged `Smith` draw reads eight octets as a
  little-endian `u64` and returns the range MINIMUM when fewer remain, and `bool` is a 1-bit
  range. So the harness built exactly ONE PSBT for its whole existence: magic, an `UNSIGNED_TX`
  over a **0-input, 0-output** transaction, and a map terminator. ⛔⛔ And that document does
  not parse — a legacy-serialized transaction with zero inputs reads back as a BIP144 witness
  marker, so `parse` returned `error.InvalidWitnessFlag` and the `catch return` on the next
  line took the rest of the harness with it: `decodeWitnessStack`, `finalize`, `extract`, and
  all four invariant assertions (`FinalizeResultCountMismatch`, `ExtractChangedInputCount`,
  `ExtractChangedOutputCount`, `WitnessCountMismatch`) had never executed once. That includes
  the `finalize`/`extract` coverage the W2 A3 (F4) note in this file says was added — the
  obstacle was not the generator's keytype list, it was the first call. The generator now
  reads its choices from a `testkit.fuzz.Cursor` over one `smith.slice` draw, with an
  eleven-script corpus. Measured: **1 distinct PSBT, 0 input maps, 0 output maps, 0 records
  parsed and 0 finalizations before; 10 distinct PSBTs, 17 input maps, 13 output maps, 3
  records parsed and 2 finalizations after** — and the corpus reaches
  `InvalidPubkeyLength`, `UnexpectedKeyData` and `DuplicateKey`, three per-keytype validators
  that had no fuzz coverage at all.

- **2026-09-06** — **`finalize` builds the per-transaction sighash cache once, before its loop
  over the inputs, and hands it to every input's `TxContext`.** Each input built its own
  context with `precomputed = null`, so `bitcoinscript.verifyScript` recomputed BIP143's three
  and BIP341's five commitment hashes for every CHECKSIG — quadratic in the number of inputs,
  which is the consensus DoS those BIPs exist to remove. Measured (A1 P1, 2026-09-06): a 614 kB
  transaction of 8 192 inputs cost 25.9 s of sighashing on this path where the cache costs
  10 ms; `withPrecomputed`, the seam the 2026-08-11 audit added, had no production caller at
  all. The BIP341 half is built only when every spent output resolved (the placeholder for an
  unresolved input must not be baked into a cache); otherwise the BIP143 half alone, and
  taproot inputs — refused without all outputs anyway — take the uncached, byte-exact path.
  `FinalizeSetupError` gains `bitcointx.precomputed.PrecomputedError`. The regtest P2WPKH and
  P2WSH KAT tests now pin the commitment-hash count at 8 per `finalize` via
  `bitcointx.instrument` (it was 3 per signature).

- **2026-08-06** — Security audit: six findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against
  BIP174's published test vectors.
- **2026-07-21** — New module: BIP174 Partially Signed Bitcoin Transaction (PSBT) v0.
