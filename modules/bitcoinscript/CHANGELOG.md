# bitcoinscript — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — No behaviour change: the quadratic legacy sighash is consensus, recorded as a design decision.
- **2026-12-22** — **BREAKING + BEHAVIOURAL (no-panic sweep):** `SigCheckError` gains `WrongSigVersion` and `InputIndexOutOfRange` (flows into `EvalError`/`CheckSigError`). `eval` and `checkEcdsaSig` with `SigVersion.tapscript` return `WrongSigVersion` (was `assert`/`unreachable`); CLTV/CSV and a segwit-v0 `checkEcdsaSig` with `ctx.input_index` past `tx.vin`/`spent_outputs` return `InputIndexOutOfRange` (was an out-of-range index). `number.decode` of more than 8 bytes is `Overflow` whatever `max_size` (9 shifted past `u6`). `tapscript.verifyCommitment` is false for a program that is not 32 bytes or an invalid control block, and `checkSchnorrSig` returns `SchnorrSig` for a pubkey that is not 32 bytes (all were asserts). Consensus results for well-formed input are unchanged.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 delta mutation run (sigops, standardness); `witnessCount` doc comment now says, like Core, that `flags.p2sh` is not consulted.
- **2026-11-21** — **Fix (consensus: taproot key-path spend with an annex):** the key-path sighash ignored the annex, so a valid key-path spend whose witness is `[signature, annex]` failed with `InvalidTaprootSignature` (found by running Core's whole `script_assets_test.json` corpus: 31 entries). BIP341 commits the annex there (`spend_type = 1`, `sha_annex`); `verifyScript` now hashes it through the new `bitcointx.bip341.keyPathSighash`. Behaviour change: such spends now verify, as in Core.
- **2026-11-21** — **Behaviour change (witness data bound removed, source-breaking):** `verifyScript` no longer refuses a witness of more than 1000 items with `PushSize`, and `limits.max_stack_items_in_witness` is gone. Core has no such bound: an unknown witness version, a taproot spend that is an `OP_SUCCESSx` or an unknown leaf version, and a P2WSH stack of exactly 1000 items are all valid there (the corpus has spends with 1003 items and 34 KB items). Core's own limits stay: 520 bytes per executed stack item (`PushSize`), 1000 stack entries (`StackSize`).
- **2026-11-21** — **Behaviour change (error classes, both still fail the script):** `OP_IF`/`OP_NOTIF` on an empty stack is `InvalidStackOperation` (Core v31.1; v29.0 and earlier said unbalanced conditional), and a tapscript initial stack over 1000 entries is `StackSize` (Core `SCRIPT_ERR_STACK_SIZE`), no longer `CleanStack`.
- **2026-11-21** — **New public API: `sigops` and `standard`** (`sigops.zig`, `standard.zig`, re-exported from `root.zig`). `sigops` is Bitcoin Core's sigop counting: `countScript` (`GetSigOpCount`, accurate or inaccurate), `countP2sh`, `legacyCount`, `p2shCount`, `witnessCount` (`CountWitnessSigOps`) and `transactionCost` (`GetTransactionSigOpCost`, legacy and P2SH x 4, witness x 1). `standard` is `Solver` (`solve` returning a borrowing `Template`), `isStandard` (multisig up to 3 keys, `max_datacarrier_bytes`) and `extractDestination`. Tests: Core's `GetSigOpCount` unit test, every branch of the witness and P2SH counts, each template with its near misses.
- **2026-11-19** — **New public API: `ScriptBuilder` and `toAsm`** (`script.zig`, re-exported from `root.zig`). `ScriptBuilder` builds a script with `pushOpcode`, `pushData` (the shortest push Core's `MINIMALDATA` accepts: `OP_0` for empty, `OP_1..OP_16` / `OP_1NEGATE` for the one-byte special values, `OP_PUSHDATA1/2/4` at the boundaries) and `pushInt` (`OP_0` / `OP_1NEGATE` / `OP_1..OP_16`, else minimal `CScriptNum`); it refuses to grow past 10 000 bytes or push an element over 520 bytes (`Limits` raises both), leaving the script unchanged. `toAsm` / `toAsmAlloc` / `opcodeName` render Core's `ScriptToAsmStr` text (1 to 4 byte pushes as numbers, longer ones as hex, `[error]` after a truncated push, optional sighash decode); differences from btcd are in SPEC. `number.encode` is now total for `minInt(i64)` (it overflowed on that value; no script value reaches it). Tests: unit tests per push-length class and limit, `toAsm` over every pinned `script_tests.json` script, exact `toAsm` -> `asmparser.assemble` round trip for canonical scripts; delta mutation 65/67 killed, 2 equivalent.
- **2026-11-17** — **Fix (consensus: hybrid public keys without STRICTENC):** without `strictenc`, Bitcoin Core verifies against an X9.62 hybrid key (65 bytes, tag `0x06` = even y / `0x07` = odd y, matching parity, on the curve; libsecp256k1 `secp256k1_ec_pubkey_parse`), but `checkEcdsaSig` handed it to `k256`, which refuses hybrid keys, so a script Core accepts failed here. `sigcheck.hybridToUncompressed` now maps a matching hybrid key to its `0x04` form before verification; a mismatching or off-curve one still verifies false, and the `strictenc` `Pubkeytype` refusal is unchanged. Behaviour change: validation without `strictenc` now accepts the scripts Core accepts. Tests: 29 more rows of Core's `script_tests.json` (the hybrid 1-of-2 row and others exercising signature/pubkey parsing without strict flags) plus five hand-built hybrid cases, and a unit test; delta mutation 15/15 killed.
- **2026-11-17** — **Fix (consensus: was stricter than Bitcoin Core without DERSIG):** a signature that no flag forced through the strict BIP66 check was parsed by a loose DER parser that refused long-form lengths and a sequence length that overruns the data; Bitcoin Core's `ecdsa_signature_parse_der_lax` (which `CPubKey::Verify` applies) accepts both, so a script run without `dersig` rejected signatures Core accepts. `sigcheck.parseDerLoose` now follows Core's rules exactly (long-form lengths anywhere with leading zero length bytes skipped, sequence length never checked, unsigned integers with any leading zeros, trailing bytes ignored, more than 32 significant bytes is "does not verify"); the strict path under `dersig` / `low_s` / `strictenc` is unchanged.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** `tapscript.zig` calls `bitcointx.tx.append*` instead of its own copies of the CompactSize / little-endian appenders.

- **2026-10-18** — Ported to Zig 0.17.0. `ScriptFlags` reflection (`std.meta.fields` / `.fields`) moved to `@typeInfo(..).field_names` / `field_types` in flags.zig, verify.zig and four test files. No behaviour change.
- **2026-10-10** — tests: deterministic fuzz driver `BITCOINSCRIPT_FUZZ` over the `verifyScript` and tapscript-leaf harnesses (generic over their choice source; the driver draws fresh or damaged-corpus octet scripts). The tapscript harness now also requires that a damaged control block is always refused. No code change.

- **2026-09-15** — **Internal only, no behaviour change:** `sigcheck.zig`'s private
  `reduceToScalar` + `ecdsaVerifyDigest` (a byte-for-byte copy of
  `k256.sign.ecdsaVerify`'s arithmetic, minus the internal SHA-256, because
  Bitcoin's OP_CHECKSIG digest is already-hashed) are gone. `checkEcdsaSig`
  now calls the new `k256.sign.ecdsaVerifyPrehashed` (A1 `k256` G4, perf
  pass, round-2 decision Q4, both sides one commit) instead of carrying its
  own copy of the verify core — a future fix to that arithmetic (e.g. a
  Wycheproof-anchored `r`/`s ≥ n` guard, `k256` G3) now only has to be made
  once. `scripts/modtest bitcoinscript`: 91/91 before and after, Debug and
  ReleaseFast.

- **2026-09-09** — Docs: `NOTICE` named ONE vendored corpus; the module has **five**, and one
  of them comes from a repository the file had never heard of. Added:
  `src/script_tests_witness_vectors.zig` (the 107 witness-bearing rows of Core's
  `script_tests.json`), `src/tx_findanddelete_vectors.zig` and `src/tx_locktime_vectors.zig`
  (the `FindAndDelete`/`OP_CODESEPARATOR` and BIP65/BIP112 rows of `tx_valid.json` +
  `tx_invalid.json`), and `src/consensus_kat_vectors.zig` — which is from
  **`bitcoin-core/qa-assets`**, a separate MIT repository, not from `bitcoin/bitcoin`. Its
  upstream copyright line is literally `Copyright (c) 2018 ` with no holder after the year;
  the attribution names the project rather than inventing a person, and the absence is
  recorded. Two pins were branch names and are now the `v29.0` tag the generated files
  actually record. The MIT text is now reproduced. No code or data changed.
- **2026-09-07** — **Test-only, two harnesses, and two recorded audit fixes
  that had never executed.** (a) `verify.fuzzVerifyScript` had NO corpus, so
  the ordinary test lane ran exactly one round of `in = ""` and every `Smith`
  draw returned its minimum: `head_len` 0, `total` 0, `n_witness` 0, and all
  twenty `ScriptFlags` booleans `false` —
  `verifyScript(a, "", "", &.{}, .{}, ctx)`, one input, for ever. **Both fixes
  the comments there record — the `inline for` over the flag struct "so a flag
  added later is drawn without anyone remembering to come back here", and the
  long-script builder that walks the 201-opcode / 1000-element / 10 000-octet
  limits from both sides — sat behind draws that had already collapsed, and
  neither had ever run.** Measured 2026-09-07: 1 input, 0 script octets, 0
  witness items, 0 flags set. (b) `tapscript_test.fuzzTapscriptLeaf` had a
  corpus, built by `tapscriptSeed(bits, 512)` writing one little-endian `u64`
  per draw with every word masked to `& 0x0F`. That kept each word inside its
  range so the harness did run — but it capped **every** choice at 15: the
  leaf script was never longer than 15 octets against a 256-octet buffer, and
  any range later widened past 15 would collapse silently with the suite
  green. Both now read their choices from one `smith.slice` through
  `testkit.fuzz.Cursor`, so a seed is a reviewable octet script.
  Measured after: **verifyScript — 13 of 14 seeds non-empty, 39 141 script
  octets, 18 witness items, 102 flag booleans set, 8 seeds over 200 opcodes, 3
  at the 10 000-octet limit and 1 witness element past the 520-octet push
  bound, every one of which was 0 before. Tapscript — longest leaf 15 → 255
  octets, 404 leaf octets, 7 stack items, and 11 of 15 seeds on which the
  harness's own `TaprootCommitmentMismatch` assertion is armed.**

- **2026-09-02** — **Audit (drift campaign): 1 HIGH fixed, 2 LOW recorded.**
  **HIGH — the condition stack was scanned on every instruction, so a tapscript leaf was
  quadratic in its own length.** `allExecuting` walked a `bool` list end to end for each opcode,
  where Bitcoin Core's `ConditionStack::all_true()` is a single comparison. BIP342 removes both
  `MAX_OPS_PER_SCRIPT` and `MAX_SCRIPT_SIZE` for a leaf, so the nesting depth is whatever the
  spender wrote, and the work is spent before any verdict is reached. Measured in ReleaseFast on
  a leaf of `OP_1 OP_IF` repeated: 100 KB → 0.91 s, 200 KB → 3.68 s, 400 KB → 14.5 s, 800 KB →
  57.2 s, **1.6 MB → 237 s of one core** — ×4 per doubling. Isolated by a control that keeps
  length, opcode count and stack depth identical and only changes the condition VALUES
  (`OP_0 OP_IF`): 16.87 s vs 9.2 ms, a 1835× gap, so the cost is the scan and not the
  allocation. Replaced with Core's shape — depth plus the position of the first `false` — which
  makes `allTrue`, `push`, `pop` and `toggleTop` all O(1). Pinned by a differential against the
  naive scan over 20 000 random operations, and by a wall-clock ceiling on a 200 000-level leaf
  with three orders of magnitude of headroom (the mutation that restores the scan takes **282
  seconds** and fails it). ⚠ Not in the drift window: the shape is as old as the file, and the
  previous audit's B1 result ("no accidental quadratic in the dispatch itself") did not reach it.
  **Recorded, NOT fixed — two error-class divergences from Core**, both of which reject the same
  scripts and differ only in which error they name: a `CHECKMULTISIG` with a missing dummy
  element raises `SIG_FINDANDDELETE` here where Core is believed to raise
  `INVALID_STACK_OPERATION`, and `OP_VERIF`/`OP_VERNOTIF` are rejected before the op-count meter
  rather than after. ⛔ Left alone deliberately: both rest on Core's ordering as remembered
  rather than on `interpreter.cpp` (no network on the audit host), and changing the error
  ordering of a consensus interpreter on an unverified premise is worse than the divergence.

- **2026-08-06** — Security audit: the interpreter appeared to omit Bitcoin Core's
  legacy `FindAndDelete` sighash step for a class of legacy scripts, which looked like
  it could yield a different validity verdict than Core; investigation found the
  mechanism could not actually diverge in practice, but the code was still changed to
  mirror Core's exact behaviour, and 9 further findings were fixed.
- **2026-07-21** — New module: Bitcoin Script consensus interpreter (VM).
