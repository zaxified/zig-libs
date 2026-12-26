# `lzma` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-26** — **NO CONSUMER-VISIBLE CHANGE (speed):** compression is 6 to 18 % faster (hash buckets are prefetched, as liblzma does since 5.8.5), most on binary data, and the x86 branch filter converts about 2.6 times as many bytes a second. The output bytes are the same; the reference they are compared with is liblzma 5.8.5 now.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** documented that `EncodeOptions.threads = 0` does not read a cgroup's CPU or memory limit (XZ Utils 5.8.5 does); a caller in a limited container passes the number.
- **2026-12-25** — **Fix (encoder, data corruption):** a chunk that did not compress could be stored with more than 64 KiB in one LZMA2 stored chunk,
  whose size field holds at most 64 KiB: a panic in safe builds, a corrupt stream in ReleaseFast. Such a chunk is now stored as two, and the
  encoder keeps enough history for it with a dictionary under 64 KiB. Port of XZ Utils `bacd46762` (5.8.5, GHSA-vhhh-g38j-pr8q; 0BSD). Output
  that was valid before is unchanged.
- **2026-12-15** — **Fix:** the encoder panicked (integer overflow) in safe builds with a preset dictionary at least as long as the match finder's window (hundreds of KB); ReleaseFast was unaffected.
- **2026-12-14** — **ADDITIVE + BEHAVIOURAL (decoder):** the RISC-V filter (id 0x0B, `Filter.riscv`) in `.xz` chains, both directions (it was `error.UnsupportedFilter`); preset dictionary for raw LZMA1 and LZMA2: `LzmaOptions.preset_dict` and `DecodeOptions.preset_dict` (`.xz` and `.lzma` give the new `error.PresetDictUnsupported`, added to `InitError` and `DecodeError`); sync-flush: `Encoder.syncFlush` and `StreamWriter.syncFlush` (LZMA2 and `.xz`; `error.FlushUnsupported` for LZMA1, `.lzma` and branch converters, the new `FlushError`); raw LZMA1 without the end marker: `Options.end_marker = false` (liblzma's `LZMA_FILTER_LZMA1EXT`). Output bytes of every existing option set are unchanged. Checked against liblzma 5.8.1 byte for byte (`interop-lzma -- --features`, 651 checks, `src/features_test.zig`, `featuresHarness` in the fuzz harness).
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation run over the filters code (376/399, 23 eq); 23 tests in `src/mutation_filters_test.zig`; the dead `encoder.State.in_total` field removed.
- **2026-11-21** — **ADDITIVE + BEHAVIOURAL (decoder):** BCJ (x86, PowerPC, IA-64, ARM, ARM Thumb, SPARC, ARM64) and delta filter chains in `.xz` blocks, in both directions: `EncodeOptions.filters` (`Filter`), decoded transparently (a block with a chain of up to three filters used to be `error.UnsupportedFilter`; only a chain that does not end in LZMA2, the RISC-V filter and refused properties still are); multi-block output, `EncodeOptions.block_size` (`xz --block-size`); parallel blocks, `EncodeOptions.threads` and `mtBlockSize` (`xz -T`, bytes equal to `xz -TN`'s, header with both sizes). The output with the new options left at their defaults is unchanged. The CRC-64 moved to the new `crc64` module, which `lzma` now depends on; the encoder's and the index's CRC-64 use it too (same values).
- **2026-11-20** — New: `Lzma1Props.fromZipHeader` / `toZipHeader` / `zip_header_len`: the 9-byte ZIP method 14 entry header (APPNOTE 5.8.8: SDK version, properties size 5, the 5 properties; written as Python's `zipfile` does, 9.4). `zipstream` uses them.
- **2026-11-20** — ADDED `LzmaOptions.max_depth` (default 0 = no ceiling, behaviour unchanged): an opt-in cap on `depth`, refused as the existing `error.InvalidOptions`. Test in `lzma_enc.zig`.
- **2026-11-01** — **NO CONSUMER-VISIBLE CHANGE:** whole-module mutation audit (568 mutants, 498 killed, 52 equivalent, 18 open, no bug lead) with two new test files; blind-review LOW fixes: the decoder asm is LLVM-only (the self-hosted backend takes the Zig path), a ring the size of the output no longer wraps (a corrupt over-long block now fails at the ring's end instead of at the block size check).
- **2026-10-31** — **Performance:** the decoder is 0.92–1.02× liblzma 5.8.1 (was 1.19–1.27×): liblzma's x86-64 bit-tree / matched-literal / direct-bit assembly, the refill as a plain branch, a dictionary ring 16 bytes longer than its window so match copies need no length branch, and a PCLMULQDQ CRC-64 (`src/crc64.zig`, run-time CPUID) for the `.xz` check. Verdicts and output unchanged (goldens, fuzz, `interop-lzma --decoder` 7541 checks); the ring allocation grows by 32 bytes. No API change.
- **2026-10-31** — **API change:** `Options.max_output` is `?u64` with a 256 MiB default (`default_max_output`, like bzip2 and brotli; `null` = no cap) for the one-shot and the streaming decoder — a 1 KiB bomb no longer grows `decompress`'s output without bound. **Fixes (no-panic sweep § GZ):** the encoder's match-finder offset no longer overflows after 4 GiB of input (panic in safe builds, UB in ReleaseFast); `StreamWriter.finish()` twice or a write after a failed finish no longer hits an invalid `@errorCast` (`StreamWriter.err` gains `AlreadyFinished`); `preset(level > 9)` clamps to 9 (was assert + out-of-bounds read). `Lzma1Props.toBytes` with out-of-range props and a decoder given a zero-capacity streaming reader are documented checked panics (were overflow / a std assert). The decoder itself had no crash path (sweep + blind review).
- **2026-10-27** — **Performance (fix):** `FastSrc.peek` is `pub` again in effect: `normSel` asks `@hasDecl(@TypeOf(src.*), "peek")`, which since Zig 0.17 sees only `pub` declarations, so the branch-free refill had been dead code since the 0.17 migration (same class as brotli's `tailPtr`, found the same day). No API change.
- **2026-10-23** — **Fix (performance):** `DecompressReader` refills its buffer on small reads. Zig 0.17's `defaultReadVec` streams straight into the caller's slice once the buffer has been filled to its end, so every later small `readSlice*` re-entered the decoder for that many octets. Regression test with a negative control. No API change.

- **2026-10-20** — Independent review (no HIGH): `compressBound` now holds for raw LZMA1 and `.lzma`
  (incompressible input grows ~1.4 %; the old bound allowed 0.1 %), `Format.lzma1` props are range-checked
  (`error.BadHeader`; hand-built props bypassed `fromBytes`), `max_dict` caps the allocated ring (a small
  entry with a huge declared dictionary decodes, as in liblzma), `Encoder.write`/`finish` after `finish`
  return `error.AlreadyFinished`.
- **2026-10-20** — lzma decoder speed: bit trees preload both child probabilities, direct bits and probability updates are branchless, matches are copied by size class, the input cursor is a pointer; decode rows 1.37–1.57× → 1.19–1.27× liblzma. Output unchanged (goldens, fuzz, interop).
- **2026-10-20** — New module: lzma (LZMA1, LZMA2, `.xz`, `.lzma`; for ZIP methods 14 and 95). A
  compressor for presets 0..9 / `-e` and any lc/lp/pb, dictionary, mode, finder, nice length and
  depth that emits, byte for byte, what liblzma 5.8.1 emits (checked against liblzma over 32 input
  shapes in `.xz`, `.lzma`, raw LZMA1 and raw LZMA2; `tools/interop.zig`), `compress` /
  `compressInto` / `StreamWriter` / `Encoder`; a streaming decompressor (`decompress`,
  `decompressStream`, `DecompressReader`) for all four framings with CRC-32 / CRC-64 / SHA-256
  checks, concatenated streams, typed errors and `max_dict` / `max_output` caps, verdict- and
  output-identical to liblzma on 6 000 mutated streams. BCJ and delta filters are refused by name.
