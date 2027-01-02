# chachapoly — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-02** — **Smaller, faster and cleaner on targets without vector registers** (MIPS, plain RISC-V or ARM, wasm
  without simd128; bytes unchanged): the 8-block group was expanded there into about 270 KB of scalar instructions
  whose frames were deeper than the stack clearing, so key octets stayed on the dead stack (MIPS32, measured under
  qemu). Every call is now std's on such a target, with this module's contracts (`m` zeroed on a failed open, panics on
  lengths and on a wrapping counter) and a 4 KiB clearing. A 1400-byte seal on emulated MIPS32, ReleaseSmall: 53 us,
  was 273. New: `vectors`, and the value `std_delegated` of `Path` for the AEAD. Targets with vectors: the same machine
  code as before (x86-64 compared).
- **2026-12-30** — **Speed (bytes unchanged):** a ChaCha20-Poly1305 seal or open of 193 B to 4 KiB on x86-64 with
  AVX2 is level with Go `x/crypto` v0.58.0 at 1420/1424 B (0.99–1.00×, was 1.02–1.03× on the same host and day):
  the entry points call the x/crypto engine from their own frame, the engine takes its arguments in registers, reads
  the key where the caller keeps it (no copy of it on the stack any more) and writes zeros over the 544 bytes of
  stack it used before it returns, so the 1 KiB burn after it is gone. The stack probes require the same as before
  (a run of zeros with nothing of the call below it, no secret anywhere in the window). **Removed:** the constant
  `xcrypto_burn` (nothing in the collection read it); new `xcrypto_cleared`. `XChaCha20Poly1305` is unchanged in
  what it clears (its own 4 KiB burn).
- **2026-12-25** — Fix: builds for AVX-512 (`x86_64_v4`, `znver4`) reached 2256 octets under the 2 KiB clearing of
  the short path and 4176 under the 4 KiB of the wide one; they clear 3.5 and 6 KiB now. The numbers come from the
  frames in the disassembly, not from a measurement. Other builds are unchanged.
- **2026-12-24** — Fix: arm64 ReleaseSmall left key-stream octets below the 2 KiB clearing of the short path (2368 octets reached); that build now clears 3.5 KiB. Other builds are unchanged.
- **2026-12-11** — **NO CONSUMER-VISIBLE CHANGE:** the x/crypto engine's dead-stack burn is 1 KiB instead of 1536 B (the stack probe measures the engine at 943-975 B below the burn's start); about 1 % off a 1420-byte seal/open. Every dependent module's stack probe re-run clean (ReleaseFast).

- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** test builds only: `test_hooks` gained `force_refuse`, which makes `refuseTooLong` refuse any length so a test reaches `decryptBody`'s counter-wrap refusal without a 256 GiB buffer (survivor triage; the refusal itself is unchanged).
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-20** — **NO CONSUMER-VISIBLE CHANGE:** removed `poly1305.zig`'s private `columns8` shuffle load and its branch in `loadBlocks`: `loadBlocks` is reached only through `loadBlocks64` when `!qwordLoad(W)` (a width other than 4/8, or a big-endian target), while the branch needed W = 8 on a little-endian target, so it was unreachable on every target. Same code generated.
- **2026-11-20** — **NO CONSUMER-VISIBLE CHANGE:** test builds only: `test_hooks` gained `takes` (the x/crypto routing predicate) and `xcrypto_calls` (a counter of calls that reached the engine) so the engine's routing is observable to tests. Nothing in a non-test build changes.
- **2026-11-08** — **Speed (no API change, bytes unchanged):** on x86-64 with AVX2/BMI2, ChaCha20-Poly1305 messages of 193 B..4 KiB run golang.org/x/crypto's amd64 assembly (BSD-3-Clause, translated by `tools/xcrypto_asm.py`; licence and changes in `NOTICE`): 1424 B open 1.11 → 1.08x x/crypto, -6..-14 % cycles at 256 B..1.5 KiB; past 4 KiB the Zig path stays (it is as fast or faster). Open writes the plaintext before the tag check and zeroes it on a mismatch, as x/crypto does. The engine's dead-stack burn is 1.5 KiB (4 KiB on the Zig wide path). **Security:** the by-value `encrypt`/`decrypt` wipe their own key copy (it could sit above the burn when not inlined). New `xcrypto_engine`, `xcrypto_max`, `xcrypto_burn` constants.
- **2026-11-04** — **Speed (no API change, bytes unchanged):** 1424 B open 1.17 → 1.09× x/crypto, seal 1.13 → 1.06×, 16 KiB level to 0.98×, every row at or under OpenSSL (0.37–0.98×). Poly1305's power table built in registers, the half engine's table only when used, ChaCha rounds grouped by operation on AVX2, the wide xor split in sibling frames so the dead stack is 1 KiB shallower. The wide-path burn went from 5 KiB to 4 KiB on that measurement, with more margin at the deepest row than before (848 B, was 816 B). 18 hand mutants of the new code, 17 killed, 1 equivalent; two tests added after three carry mutants survived the first set.

- **2026-11-03** — **Security (dead stack, no API change):** the wide-path burn went from 4 KiB to 5 KiB. At a full 16 KiB TLS record the wide AEAD's frames reach 4.5 KiB, past the old burn, so 256..288 B stayed unzeroed in every caller; no needle hit, but the needles do not cover the Poly1305 powers. Found by `tlsserver`'s record probe in full CI. Stack probes gained 1 KiB, 4 KiB and 16 KiB rows and `XChaCha20Poly1305`. About +1 KiB of `rep stosb` per wide call: card re-measured, `tools/count.tsv` rewritten (+1024 under valgrind, which counts it per byte).
- **2026-11-03** — **NO CONSUMER-VISIBLE CHANGE:** evidence for the short AEAD engine, from review. Stack probes at the largest short inputs (171+21, 192+0) measure the unburned body against the 1 KiB burn on native, `-Dcpu=baseline` and aarch64 (smallest margin 160 B; burn unchanged) and assert it, plus needles for the engine's duplicated key halves and keystream; a test-only `skip_aead_burn` makes that measurable. ctgrind's `aead`/`xaead` targets also run 150 B (the P = 2 path), expected in-file 4 -> 6 with the contexts named; a std differential sweep of the 192/448 seams (m 0..200 and 440..520 x 7 AD lengths, in place, XChaCha too); stale `aead_delegate_max` text fixed.

- **2026-11-03** — **Speed, second step (no API change):** a message of at most 64 B uses a 2-block short pass (one latency-bound chain, faster than 4 blocks there): seal/open 64 B 176 ns, level with Go `x/crypto` v0.58.0 (1.01-1.02x), from 331 ns. The Poly1305 lane engine builds its power table r^2..r^8 by doubling (3 dependent multiplies, not 7), and the dead-stack burn uses `rep stosb` on x86-64 LLVM builds (short AEAD burn 1 KiB). 1420/1424 B stays 1.15-1.21x x/crypto (see SPEC "Performance"). `ctgrind --check chachapoly` counts unchanged, source pins re-taken. Bench now measures x/crypto on every row.

- **2026-11-03** — **Speed (no API change):** the AEAD's short path is no longer `std`'s. For message + AD of at most 192 B (was 128, std's code) one pass of a new 4-block diagonal-layout core (`shortKeystream`, two blocks per 256-bit register, two interleaved chains) yields the Poly1305 key and the keystream, and std's scalar Poly1305 authenticates; above that the first 8-block group also serves block 0, so the key no longer costs a separate std ChaCha call. Output byte-identical. Seal/open 64 B 331 -> ~195 ns (x/crypto 175), 1424 B 1226 -> ~1150 ns (x/crypto 900), `bench-chachapoly`, this host. `xorTail` finishes its remainder in power-of-two pieces instead of bytewise. New `Path.short` in the test witness; the short AEAD burn is 1 KiB. `tools/bench.zig` now also measures golang.org/x/crypto v0.58.0 `chacha20poly1305` (`tools/go_bench`).

- **2026-10-30** — **CONSUMER-VISIBLE (fixes only):** no-panic sweep + blind review (§ GP). `assert(out.len == in.len)` in `xor` and in every AEAD encrypt/decrypt (ChaCha, XChaCha, Poly1305 variants) is now a checked panic in every build mode (was UB in ReleaseFast). `counterWouldWrap` no longer overflows on lengths near `maxInt(usize)`. AEAD decrypt of a ciphertext whose block counter would wrap (> 256 GiB) zeroes `m` and returns `error.AuthenticationFailed` before the MAC, instead of panicking after a verified tag. The aliasing rule of encrypt/decrypt is documented (same slice, disjoint, or the output starting before the input). Tests: `src/sweep_test.zig`.


- **2026-10-18** — **Fix (big-endian):** ChaCha20 keystream byte-reversed on big-endian targets under Zig 0.17. `blockWords` still byte-swapped the word vector before the vector -> bytes `@bitCast`, which 0.17 defines as little-endian on every target, so the swap now double-swapped. Swap removed. s390x (qemu, ReleaseSafe) modtest 27/55 -> 49/55 (6 skipped), as on 0.16; little-endian targets unchanged.
- **2026-10-18** — **Speed (Zig 0.17 regression):** zig 0.17 (LLVM 22) lowers a `@bitCast` between a byte array and a vector of wider lanes byte by byte through a wide integer; `loadBlocks64`'s `[16*W]u8 -> @Vector(2W, u64)` made `Poly1305` `update` 14.5x the instructions (seal 16 KiB 82757 -> 500614 instructions, ~5x OpenSSL's time). That load, `columns8`'s and the keystream stores now go through a `@Vector(n, u8)` and a vector -> vector `@bitCast` (same little-endian-logical meaning, same constant-time shape: plain loads/stores, no new branch or index). `scripts/count-insns` seal 16 KiB 82579.5 (-0.2 % vs the 0.16 baseline), 1 KiB 8059.1 (-2.2 %), 64 B 2044.0 (-15.6 %, std 0.17's short path; unchanged by this fix).
- **2026-10-18** — Ported to Zig 0.17.0: `Fn.params` -> `param_types` (test); `strRepeat` branch quota scaled with length.
- **2026-10-17** — Instruction-count baseline (`tools/count.tsv`) rewritten for the 2026-10-13 u64-lane Poly1305 (seal 64 B +5.2 %, 1 KiB +7.4 %, 16 KiB −9.3 % instructions). Tooling only.

- **2026-10-13** — **Scope → parity: every variant `std` has.** New types, std's shapes, each with `*Into` twins: `XChaCha20Poly1305`, `XChaCha12Poly1305`, `XChaCha8Poly1305`, `ChaCha12Poly1305`, `ChaCha8Poly1305`, streams `XChaCha20`/`12`/`8`, `ChaCha12`, `ChaCha8`, `ChaCha20With64BitNonce`/`12`/`8` (64-bit counter carried across words 12–13 inside a wide group), and `hchacha20` (Go `chacha20.HChaCha20`, libsodium `crypto_core_hchacha20`). `counterWouldWrap64` for the 64-bit counter. Anchored on Wycheproof `xchacha20_poly1305_test.json` (306 vectors), libsodium 1.0.18 goldens (`tools/libsodium_goldens.py`) and a std differential over all fifteen types; ctgrind `xaead` target; stackprobe needles for the XChaCha subkey. `tools/wycheproof.py` takes the nonce size as a second argument. Additive: `ChaCha20` and `ChaCha20Poly1305` keep their API.
- **2026-10-13** — Performance: Poly1305 keeps its accumulator in u64 lanes across the lane loop, with the 32-bit operand mask behind an asm barrier so LLVM selects `vpmuludq` instead of emulating 64×64; blocks split into limbs from 64-bit words. AEAD 16 KiB 1.10 → 1.03× OpenSSL 3.5.5, 1420 B 1.04 → 0.99–1.01× (card P3 → P2). The wide ChaCha path runs in a frame of its own (`xorWide`/`streamWide`), so std's short path stays inside its 2 KiB burn.
- **2026-10-13** — Performance: ChaCha20 8×8 transpose as register shuffles, an LLVM reassociation barrier on the 16/8 rotates, `chachaCore` inlined; Poly1305 on AVX2 now 8 lanes (two chains) with a 4-lane half engine for 192–383 B runs and a shuffle load of the 8 blocks. AEAD 16 KiB 1.32 → 1.10× OpenSSL 3.5.5, 1420 B 1.08 → 1.04× (card P3 still, by 0.001). `poly1305.Path` gains `.wide_half` (test witness only).
- **2026-10-10** — tools: comparative benchmark `tools/bench.zig` + `tools/c_bench/foreign_bench.c` (`zig build bench-chachapoly`) against OpenSSL 3.5.5 (reference) and libsodium 1.0.18; card Performance filled (0.80–1.33×, worst 16 KiB), SPEC "Performance — bench-chachapoly" section and the lever in the backlog.
- **2026-10-09** — tests: deterministic fuzz driver `CHACHAPOLY_FUZZ` over the existing harnesses (decrypt gains a pristine/flipped overlay: a genuine seal must open, one flipped octet must be refused).
- **2026-10-09** — Dead-stack sweep (`CONVENTIONS.md` §2.1.1). Pointer-keyed twins of the std-shaped
  by-value surface, so a caller need not leave a key copy in its own frame: `ChaCha20.xorInto`,
  `ChaCha20.streamInto`, `ChaCha20Poly1305.encryptInto`, `ChaCha20Poly1305.decryptInto`
  (`key: *const [32]u8`). `xor`/`stream`/`encrypt`/`decrypt` stay (the std shape `aeadframe` and
  other generic callers instantiate) and keep their existing 2 / 4 KiB per-message burns; the
  bodies now take the key by pointer, so the twins add no copy above the burn. Additive.
  `stackprobe2_test.zig` probes the twins (short and wide paths).
- **2026-10-09** — **Fix: the small dead-stack burns left up to 63 bytes unzeroed.** With 32-byte
  vector stores LLVM realigned the frame of a burn of 2 KiB or less (`and $-32, %rsp`), and the 32..63
  bytes between the zeroed buffer and the saved frame pointer kept whatever a callee had left there
  (a 32-byte scalar survived in `voprf`'s probe). Here that was `short_path_burn` (2 KiB). Every burn now uses 16-byte
  stores, which need no realignment. No API change.

- **2026-10-08** — **FIX (secrets on the dead stack):** the dead-stack burn's buffer is now
  16-aligned instead of the vector type's natural 32. At 32 the burn's frame was realigned, and
  the up to 56 bytes between its saved frame pointer and the buffer — the top of the frame the
  burned body had used — stayed unzeroed (found by `threshold_ecdsa`'s stack probe: half of a
  secret survived there). No API change.
- **2026-10-08** — **FIX (key on the dead stack, MEDIUM; NO API CHANGE):** `ChaCha20Poly1305.encrypt`/
  `decrypt` and `ChaCha20.xor`/`stream` left the key and/or the one-time Poly1305 key in a dead
  frame on every call. Each now runs one frame down and zeroes 2 KiB (short path) or 4 KiB (wide
  path) below it with vector stores. Cost: +5–8 % per AEAD call up to 1 KiB, +10–21 % per bare
  `xor`, within noise at 4 KiB (SPEC § "Secret residue on the dead stack").

- **2026-10-04** — Tests: first dated mutation run (54 mutants, 44 killed, 8 equivalent,
  2 not observable in-process; `SPEC.md` § "Mutation run 2026-10-04"). Three new tests in
  `poly1305.zig` close the five test gaps it found: `final` must wipe the key-derived
  power table, a bulk `update` after a partial-block top-up must reach the wide engine,
  and `exportAcc` must drain a limb its first carry pass leaves at 2^26. No source change.
- **2026-09-08** — The three `Debug` rows are gone from the constant-time table in
  `SPEC.md` and from `scripts/checks/ctgrind-expected.tsv`. They were a second copy of the
  `ReleaseSafe` positive control (281 in-file contexts against its 210, the same checked
  operators for the same reason), and they were not a measurement: Zig 0.16 compiles Debug
  with the self-hosted x86_64 backend, whose `.debug_line` valgrind's DWARF reader cannot
  parse. Measured on this harness, frames carrying `(file:line)`: `ReleaseFast` 36/36,
  `ReleaseSafe` 2054/2054, **`Debug` 904/2130**, and 51 of 60 resolved Debug frames carry
  the wrong line number (checked against `llvm-symbolizer`; the file is right 60 of 60). A
  context whose pattern-bearing frames all lost their line info is unattributable by any
  pattern, so the `aead` Debug row stood recorded as KNOWN RED from 2026-09-02 and then
  passed unchanged on 2026-09-08 — the verdict was moving with the build, not with this
  module. Nothing consumes this module in Debug and no claim in `SPEC.md` rested on those
  rows. The repo-wide rule is now in `CONVENTIONS.md` §7.1 and `scripts/README.md`.

- **2026-09-07** — Both fuzz targets ran one fixed input for their whole existence.
  `poly1305.fuzzAgainstStd` drew the key, then the message, then a ranged length; a ranged
  `Smith` draw reads eight octets as a little-endian `u64` and returns the range MINIMUM when
  fewer remain, and the two `bytes` calls had already consumed them — so the differential
  compared the MAC of the **empty message under an all-zero key** against std, once, for ever,
  which is the shortest input the carry chain has and the one that exercises no lane at all.
  `root.fuzzDecrypt` was the same shape across five arguments: zero-length ciphertext, zero-
  length AAD, all-zero key, nonce and tag. The key and nonce are drawn from a single
  `smith.slice` now, packed as `nonce ‖ key ‖ tag ‖ ad_len ‖ ad ‖ ciphertext`, and the corpus
  carries a genuine sealed message — the module's comment is right that random bytes reach the
  authentication-failure path, and wrong that this suffices, because they reach ONLY it and
  the success branch of `decrypt` was unreachable by construction. Measured: **Poly1305 1
  distinct (key, message) pair and 0 message octets → 11 pairs and 947 octets; AEAD 1 distinct
  tuple, 0 ciphertext octets and 0 successful opens → 7 tuples, 230 ciphertext octets, 60 AAD
  octets and 1 open.**

- **2026-09-02** — **Audit (drift campaign): 2 MEDIUM, 3 LOW.** ⭐ No forgery, no wrong
  ciphertext or tag, no out-of-bounds: byte-exact against `std` at every shape the auditor could
  construct — 400 randomised chunked MAC streams per lane width, a 32×32 AEAD grid to 2 999 B,
  in-place AEAD at every length ≡ 0 mod 7, AD-only for **every** AD length 0..5 000, and the
  counter-space edges. The defects are in the anchoring and in a guard that was inert in the
  mode this module tells you to ship.
  **MEDIUM — the 32-bit counter anti-wrap rule was `std.debug.assert`**, i.e. absent in
  ReleaseFast. Reproduced there: `ChaCha20.stream(128 B, counter = 0xFFFF_FFFF)` returns bytes
  64..128 **byte-identical to `keystream(counter = 0)`** — a silent two-time pad; with a comptime
  counter the violated `unreachable` became UB and the run SEGV'd. It is a `@panic` in every
  build now, and the arithmetic behind it is a `pub` predicate (`counterWouldWrap`) pinned by
  tests, since the panic itself cannot be caught from one.
  **MEDIUM — three of the four RFC 8439 vectors in this file executed `std`'s code, not ours.**
  §2.3.2 (64 B) and §2.8.2 (114 + 12 B) are inside `delegate_max_bytes`/`aead_delegate_max`, so
  the AEAD had **no external vector exercising a single line of its own**, and the length-sweep
  differential against `std` — a real oracle above the thresholds — is vacuous below them, where
  oracle and implementation are the same code. The prior audit's `A1 external-anchor: PASS`
  predates the thresholds (`d1635787`) and was never re-checked. Fixed with a test-only
  `force_wide` switch (`void` outside a test build, like the existing path witness): §2.3.2 and
  §2.8.2 now run through **both** engines and must agree with the RFC bytes on each.
  **LOW — the AEAD's constant-time tag comparison had no enforcement.** `ctgrind-expected.tsv`
  listed this module with the `poly1305` target alone and the harness never touched `root.zig`,
  so replacing `timing_safe.eql` with `std.mem.eql` left the suite at exit 0. There is an `aead`
  target now, covering `root.zig` **and** the `std` files short calls are delegated to, with the
  four expected ReleaseFast contexts named one by one — they are the branch on the comparison's
  ANSWER, which is the API, not the comparison itself.
  **LOW — the test named for the F1 counter fix was vacuous**: its 64-byte `stream` call is
  inside `delegate_max_bytes`, so it compared `StdChaCha` with `StdChaCha`. It runs through this
  module's engine now, at three counters that end exactly at the top of the space.
  **LOW, recorded not changed** — an in-place `decrypt` that fails zeroes the caller's
  ciphertext (documented, deliberate, and asserted by a test, but a divergence from the `std`
  oracle this module claims drop-in parity with); and **AVX-512 (`lanes = 8`) has no external
  vector at all** — no such hardware here, and no RFC 8439 §A.5 (m = 265) vector exists in the
  repo to reach it.

- **2026-08-11** — Security audit: eleven findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against RFC
  8439's published test vectors.
- **2026-07-19** — Performance: a SIMD implementation now beats OpenSSL's AVX2 keystream
  throughput on the reference host (part of a collection-wide
  performance campaign; the root changelog records no further detail
  than this).
