# taproot — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — No behaviour change: the recorded `u32` cast in `huffmanLeaves` is unreachable past `max_leaves`.
- **2026-12-22** — **BREAKING + BEHAVIOURAL (no-panic sweep):** `SpendInfo.controlBlockLen(i)` now returns `error{LeafIndexOutOfRange}!usize`, `controlBlock(i, out)` returns `ControlBlockError![]u8` (`LeafIndexOutOfRange`, `BufferTooSmall`; both were an out-of-range index or a `debug.assert`, undefined behaviour in ReleaseFast) and `controlBlockAlloc` adds `LeafIndexOutOfRange`; add `try`. New `max_leaves = 1 << 16` and `TreeError.TooManyLeaves`: `buildFromLeaves`, `huffmanLeaves` and the `Node` walk refuse more leaves (a hand-built `Node` DAG sharing a child named `2^depth` leaves and grew a list until memory ended). Fix: `ControlBlock.merkleRoot` ignores a trailing partial node and `verifyCommitment` is false for a hand-built `path` that is not a whole number of nodes or longer than 128 (it read out of range).
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — **New public API: `ControlBlock` and `verifyCommitment`.** `ControlBlock.parse` splits a BIP341 control block (`33 + 32m` bytes, `m <= 128`) into leaf version, output parity, internal key and path; `merkleRoot(leaf_hash)` folds the path and `verifyCommitment(output_x, script)` is the script-path commitment check (Core `VerifyTaprootCommitment`, rust-bitcoin `ControlBlock::verify_taproot_commitment`); `taproot.verifyCommitment(output_x, control_block, script)` parses and checks, false for a malformed block. It is a second implementation beside `bitcoinscript`'s consensus one, and the two are cross-checked on every damaged variant.
- **2026-11-20** — New `nums_internal_x` / `numsInternalKey()`: BIP341's unspendable internal key `H` (test: `x = SHA256(04 || Gx || Gy)`, it lifts, it tweaks). No existing behaviour changes.
- **2026-11-19** — added `WeightedLeaf`, `huffmanLeaves` and `buildFromWeights`: Huffman tree layout from `(weight, script)` pairs, behaving as rust-bitcoin's `TaprootBuilder::with_huffman_tree` (two lowest weights joined, `u32` saturating sum, ties by larger node hash, empty input `EmptyTree`, depth > 128 `TreeTooDeep`). Additive; no behaviour change to existing functions.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private CompactSize encoder in `tree.zig` is replaced by `bitcointx.encodeCompactSize`; `bitcointx` is now a dependency (it only depends on `bip340`, no cycle).
- **2026-10-10** — tests: deterministic fuzz driver `TAPROOT_FUZZ` (testkit) over random complete script trees (every control-block path recomputes the Merkle root, a changed script does not, output key equals the tweak of the root) and tweakSecretKey/tweakPublicKey agreement. No change to the library code.
- **2026-10-08** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) moved to the direct-region
  engine (p256's, 2026-10-08): the call runs under a `PAD`-deep shim, the region is painted and read
  through a pointer, callee-saved registers are scrubbed first. The old "claim an uninitialised
  buffer" engine could not see the top ~250–450 B of the call — the caller's and the wrappers'
  frames. 0 residues, caller's frame included.
  Internal key derivation follows bip340's out-param `KeyPair.fromSecretKey`.
- **2026-10-08** — **FIX (secrets on the dead stack):** the dead-stack burn's buffer is now
  16-aligned instead of the vector type's natural 32. At 32 the burn's frame was realigned, and
  the up to 56 bytes between its saved frame pointer and the buffer — the top of the frame the
  burned body had used — stayed unzeroed (found by `threshold_ecdsa`'s stack probe: half of a
  secret survived there). No API change.
- **2026-10-08** — **NO CONSUMER-VISIBLE CHANGE (speed):** the dead-stack burn added earlier
  today zeroes with volatile 32-byte vector stores instead of `u64` stores (~4× faster per KiB).
- **2026-10-08** — **BREAKING + FIX (secrets on the dead stack, HIGH):** `tweakSecretKey` left
  the internal key ×2, its even-y normalisation ×2 and the tweaked key `q` ×3 per call on the
  dead stack (ReleaseFast stack probe). New signature
  `tweakSecretKey(&internal_sk, merkle_root, &out) TweakError!void`: the key by pointer, `q`
  through `out` (a returned `[32]u8` lands in a temporary of the caller's frame no wipe can
  reach), and the body is followed by a 16 KiB stack burn.
- **2026-10-05** — Tests: first dated mutation run (29 mutants, 21 killed, 8 equivalent or
  unobservable; `SPEC.md` § "Mutation run 2026-10-05"). No defect; one new test pins the leaf
  CompactSize edges (252, 253, 65535, 65536 bytes). Backlog: `tweakSecretKey`'s wipes are not
  observable without a stackprobe. No source change.

- **2026-09-30** — **New:** BIP341 script-tree construction (`src/tree.zig`, maturity task B6): `tapLeafHash`, `tapBranchHash`, `buildFromTree` (explicit `Node` shape) and `buildFromLeaves` (BIP371 depth list) returning a `SpendInfo` with the Merkle root, tweaked output key + parity and, per leaf, the Merkle path and `controlBlock` (`(version | parity) ‖ internal_x ‖ path`). Malformed depths, odd/`0x50` leaf versions and depth > 128 are typed errors. Byte-exact against all 12 `scriptPathControlBlocks` of BIP341's wallet vectors (recipe: `tools/gen_tree_vectors.py`); cross-checked against `bitcoinscript`'s consensus verifier (`taproot` is now a test-only dependency of `bitcoinscript`; its production code is unchanged). Scope `mvp` → `core`. Additive, no existing API changed.


- **2026-07-18** — Security audit: no findings. Byte-exact against BIP341's published
  test vectors.
- **2026-07-12** — New module: BIP341 Taproot key-path output-key tweaking.
