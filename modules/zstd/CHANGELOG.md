# `zstd` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-29** — **NO CONSUMER-VISIBLE CHANGE:** tests for the 29 mutants that were still open: 16 killed by cases built for their conditions
  (`open13_test.zig`, hand-written chunk, stream and store cases recorded from libzstd 1.6.0), 13 shown equivalent (SPEC.md, the mutation deltas).
  The test inputs gain `Input.script`, exact bytes at a cursor. No production line changed.
- **2026-12-27** — **NO CONSUMER-VISIBLE CHANGE:** new tests of the libzstd 1.6.0 changes from a delta mutation run; no production line changed.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** test time. The slow test grids run a subset in Debug, and whole in an optimized build or with
  `ZSTD_LONG=1` (SPEC.md, Verification); the two `pub` functions added are test helpers.
- **2026-12-25** — `example-apps/zstd-cli` follows the 1.6.0 command: `--patch-apply`, `--jobsize` and `--split`, `G` size suffixes, safer handling of
  output paths, the changed defaults and messages. Its smoke test compares with a `zstd` 1.6.0 binary.
- **2026-12-25** — **BREAKING (bytes and refusals):** the reference is libzstd **1.6.0** (was 1.5.7; `version_number` 10600). Other bytes for the
  same input, still valid frames: long-distance matching (`Advanced.long_distance_matching`, and level 22 above 64 MB), `btopt` and up with a
  zstd-format dictionary whose tables omit symbols, and blocks that reach the splitter's limit of 196. Refused now: with `ddicts`, a frame that
  names an ID the set does not have (`error.DictionaryWrong`; it fell back to `ddict`); a seekable read that starts past the end
  (`error.OffsetPastEnd`, new in `seekable.ReadError`; it returned 0); a seek table of more than 2^27 frames; with workers, input over or, at the
  end, under the pledged size before any of it is compressed. `job_size` stops at 256 MiB where `usize` has 32 bits.
- **2026-12-25** — **BEHAVIOURAL (accepts more):** the one-shot decoder with `ddicts` applies to each frame the dictionary its header names, as
  streams did; concatenated frames with different dictionaries decode instead of `error.CorruptionDetected`. With workers, input after the end of
  a frame is left for the next one. `selectDict` with `shrink` doubles the content tried, not the finished size.
- **2026-12-25** — **SECURITY, Fix:** the defects libzstd 1.6.0 fixes and this port had inherited from 1.5.7. Compressing: a multithreaded frame with a
  `prefix` could overwrite the input of its first job while that job was still reading it, and so encode other data without an error; a dictionary
  over the retained size (16 MB) could leave repeat offsets that point before what was kept (now `error.DictionaryCorrupted`); `stable_input` did not
  notice another buffer in the call that starts the frame; long-distance matching with a hash rate at or over the window log took the largest hash
  table instead of the smallest. Decompressing: a corrupt offset past the window could reach stale or uninitialised bytes of a stream's ring buffer; a
  prefix survived the reset of a refused frame, so memory the caller had freed could be read by the next one; input that began inside a frame's header
  could be taken for a whole frame.
- **2026-12-25** — **BEHAVIOURAL (decoder, refuses more, as libzstd 1.6.0):** `error.CorruptionDetected` for a match into the header of a digested
  dictionary, for an empty block that is not a raw one, for a stream that ends before its declared content size in an empty block, and in the
  one-shot decoder for a raw or RLE block over the block maximum (the stream refused it already). No encoder writes such frames.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** tests only: searched attached and dedicated dictionary cases and longer long-distance inputs for the optimal parser, recorded from libzstd 1.5.7.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** tests only (`opt_open_test.zig`, `open12_test.zig`, a recipe in `tools/`): inputs built to reach single branches of the optimal parser, compared with libzstd 1.5.7; destinations too small for a block header, raw and RLE blocks of caller sequences, a stable input ended with little room, progress after a multithreaded frame.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** tests only; more byte-exactness cases against libzstd for the `fast`, `dfast` and lazy-family parsers (two window segments, attached dictionaries) and for long-distance matching.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests only (`chunk_test.zig`, cases, goldens and recipe in `tools/`): chunk layouts and stream schedules that exercise the `fast` and `dfast` match finders' window, segment and repeat-offset handling, byte for byte with libzstd 1.5.7.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests only (golden rows and corpus entries for the optimal parsers: LDM candidates over literal-only stretches and across block ends, btultra with offsets past 2^20, the 3-byte-hash candidate at a window edge, btultra2 one-literal pricing, an attached dictionary at btultra2).
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests only (`open8_test.zig`, golden rows and recipe in `tools/`): option bounds, stable input, stream writers, sequence statistics, Huffman and FSE table writers, estimates with workers.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests only (`codec_open_test.zig`, goldens and recipe in `tools/`): synthetic sequence stores compared with libzstd 1.5.7's `ZSTD_compressSuperBlock` and `ZSTD_deriveBlockSplits`, its static helper functions and parameter rows.
- **2026-12-22** — **BEHAVIOURAL, not breaking:** `compressSequencesAndLiterals` refuses a literal section only above libzstd 1.5.7's fixed 128 KB limit (`HUF_BLOCKSIZE_MAX`, `zstd_compress.c:7536`); it was bounded by `max_block_size`, so a caller with a small `max_block_size` or window now gets a frame where it used to get `CannotProduceUncompressedBlock`. Measured on libzstd 1.5.7 and pinned in `frame_open_test.zig`.
- **2026-12-22** — **BEHAVIOURAL, not breaking (memory only):** a context replaces a workspace that is three times too big as libzstd 1.5.7 does: the 128-frame count (`workspaceOversizedDuration`) is the workspace's age in frames, bumped on every frame, not the number of oversized frames in a row, so such a workspace is shrunk at the first small frame after the 129th since its creation (libzstd measured: `ZSTD_sizeof_CCtx`). Frame bytes, errors and the API are unchanged; only when the memory is returned, and `n_workspace_allocs`, differ.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests only (`frame_open_test.zig`): empty frames and the epilogue, the stage after a non-last chunk, `compressSequences` blocks and room, `begin`'s workspace and window bookkeeping, a libzstd golden for a sliding 1 KB window.
- **2026-12-18** — **NO CONSUMER-VISIBLE CHANGE:** tests only (`frame_open_test.zig`): a used context that copies a `CDict` or another context, the `CDict`'s level and the switches resolved on the frame's parameters, and block mode.
- **2026-12-10** — **Performance:** the decoder's assembly sequence loop (`seq_fast.zig`, x86-64 BMI1/BMI2, LLVM builds) decodes with zstd-native's sequence loop (BSD-3-Clause, attribution in `NOTICE`): a sentinel-bit container instead of a consumed-bits count, the FSE states as cell pointers, the repeat offsets in registers. Silesia decoding at levels 3 and 19 went from 0.93–1.04× libzstd's cycles to 0.81–0.91× (`dickens.d3` 1.035 → 0.87). Same bytes and errors (the assembly-vs-Zig test over valid and damaged frames). The loop now also requires BMI1 (`tzcnt`) in the build; every BMI2 CPU has it. No API change.
- **2026-12-10** — **Performance:** the `fast` and `dfast` match finders (levels 1–4 and the negative levels) run their whole no-dictionary block loop in x86-64 assembly (`block_asm.zig`, BMI1/BMI2, LLVM builds; ported from zstd-native, BSD-3-Clause, attribution in `NOTICE`): text at levels 1–3 went from 1.03–1.06× libzstd's cycles to 0.95–0.99×. Same bytes (goldens, and a test comparing the assembly with the Zig loops). The literal buffer of a compression context is 32 bytes larger (`sequences.lit_slack`), so `estimateCompressorSize` / `estimateStreamSize` grow by up to 64 bytes. No API change.
- **2026-11-21** — **Behaviour change:** `Decompressor.decompress` decodes in place when `src` lies inside `dst` at or after `dst`'s start (libzstd's one-shot decoder does; was a checked panic for any overlap): compressed blocks write only up to their own data (`oBlockEnd`), raw blocks are moved with `@memmove`. An overlap with `src` starting before `dst` stays a checked panic. `decompressionMargin` now sizes a working in-place decode. No change for non-overlapping buffers.
- **2026-11-21** — ADDED the build option `-Dzstd-all-strategies` (default `true`; `-Dprofile=small` sets `false`): `false` compiles only `fast` and `dfast`, and a level, `Advanced.strategy` or `CDict` that resolves to a higher strategy is `error.LevelUnsupported` (no new error value; `Compressor.begin` and `zdict`'s trainers now return it for that case). `zstd.all_strategies` is a new `pub` name. The default build is unchanged. Size probe `tools/sizeprobe.zig`, floor row in `small-size-expected.tsv`.
- **2026-11-21** — `meta.targets` gains `.wasm32` (`wasm32-wasi`, single-threaded): `ThreadPool.create` without `Options.io` answers `ConcurrencyUnavailable` there (no `std.Thread.spawn`), the dictionary optimizer runs its one worker on the calling thread; compile-checked by `portable-zstd-wasm32`, thread tests skip. No change on any other target.
- **2026-11-20** — ADDED `CoverParams.max_d` and `OptimizeParams.max_d` (default 0 = no ceiling, behaviour unchanged): an opt-in cap on the cover trainer's d-mer size, refused as `error.ParameterOutOfBound` (no new error value); for callers training on untrusted samples. Tests in `dict_builder.zig`.
- **2026-10-29** — **Behaviour change (fix):** no-panic sweep + blind review (§ GL). `Decompressor.decompress` with overlapping `dst`/`src` is a checked panic (was an aliased copy; in-place decoding is not supported, `decompressionMargin` is sizing only). `FrameWriter` / `StreamWriter` with an empty buffer work (unbuffered / own 128 KiB buffer) instead of an assert. Inputs that crashed now return existing errors: caller sequences with offset 2^32-3 (`ExternalSequencesInvalid`), `stable_in_buffer` with `pos` below the held-back input (`StabilityConditionNotRespected`), `compressSequencesAndLiterals` literals over the block size (`CannotProduceUncompressedBlock` earlier than libzstd), `copyFrom` onto itself (`StageWrong`), `decompressContinue` with an empty src after a frame (`SrcSizeWrong`), `SeekableStream.compressStream` with `pos` past `src` (`InvalidBuffer`), zdict content ≥ 4 GiB − 128 KiB (`DictionaryCreationFailed`). Fixed: a corrupt offset after the `DecompressStream` ring wraps (aliased `@memcpy`); a crafted full dictionary crashing the optimal parser (levels 16+); a zero-byte `decompressContinue` write moving the history (later blocks read bytes outside `dst`); dictionary trainer helpers dividing by zero; optimizer threads capped at 256; overflow guards in `readNCount`, zstdmt sizing (32-bit), seekable frame sizes. Output bytes unchanged for valid input.
- **2026-10-27** — **Docs:** two speed leads measured and dropped (the prefetching sequence loop's rule re-measured over the assembly loop; libzstd's cmov address select in the double-fast match finder): findings in SPEC.md. No code change.
- **2026-10-26** — **Performance:** the assembly sequence loop copies literals and matches 32 bytes per round (libzstd's `ZSTD_wildcopy`), and its head is 64-byte aligned: branch mispredicts on xml now equal libzstd's, xml decoding −4 % cycles. Same bytes, same errors; no API change.


- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-23** — **Fix (performance):** `dstream.Reader` refills its buffer on small reads. Zig 0.17's `defaultReadVec` streams straight into the caller's slice once the buffer has been filled to its end, so every later small `readSlice*` re-entered the decoder for that many octets. Regression test with a negative control. No API change.

- **2026-10-19** — **Fix:** two integer-overflow panics reachable from a frame header (audit O2):
  `decompressBound` summed forged content sizes with a plain `+` (two frames, one claiming 2^64 - 1
  bytes and one of unknown size, also through `decompressAlloc`) -- the bound now saturates at
  2^64 - 1 (libzstd's wraps to a wrong, small bound); and the stream's ring size (window + two blocks +
  64) overflowed for a single-segment frame whose content size, its window, is near 2^64 once
  `max_window_size` lets it through (e.g. `maxInt(u64)` for "no limit") -- now
  `error.FrameParameterWindowTooLarge` from `DecompressStream`, `estimateDecompressStreamSize` and
  `estimateDecompressStreamSizeFromFrame`. No change below those sizes.


- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** `zig fmt` (0.17) rewrote `@intFromEnum`/`@enumFromInt` to `@backingInt`/`@fromBackingInt` in sources and tests; same values, same behaviour.
- **2026-10-18** — Ported to Zig 0.17.0: `std.meta.Int` -> `@Int`; lazy.zig `matchMask`: removed the big-endian `@bitReverse` (0.17 vector-of-bool `@bitCast` puts lane 0 in bit 0 on every target, checked for mips); test `parts` comptime; `strRepeat` branch quota scaled with length.
- **2026-10-09** — Faster decoding on x86-64 with BMI2 (Z35, the same output
  and errors): the sequence loop and libzstd's four-stream Huffman loops
  (`huf_decompress_amd64.S`, ported) run in assembly in LLVM builds; the Zig
  loops stay for every other target and are the tests' oracle. Single-symbol
  Huffman tables are filled four cells per store (`HUF_readDTableX1_wksp`).
  Silesia: x-ray level 3 1.07× → 0.94× libzstd's cycles, ooffice 1.04× →
  0.96×.

- **2026-10-09** — Faster compression of poorly compressible input (the same
  output): byte histograms are counted in four tables at once (libzstd's
  `HIST_count_parallel_wksp`), Huffman literals are coded through a packed
  table, unrolled per table log with two bit containers (libzstd's
  `HUF_compress1X_usingCTable_internal_body`), the fast strategies copy a
  sequence's literals 16 bytes at a time, and the block pre-splitter clears
  its tables through `fill.zig`. Silesia at level 1: x-ray 1.34× → 0.93×
  libzstd, ooffice 1.32× → 1.00×. `zig build bench-zstd` now alternates the
  two sides per workload (three rounds, best kept), compares user-mode cycles
  where the CPU counts them, and takes workload filters as arguments.

- **2026-10-07** — **Fixed (found by the new deterministic fuzz driver):** a
  decoder that had failed inside a raw last block (content size short of the
  frame header's) and was then fed again without a reset took the next byte as
  more of that block and subtracted it from the 0 bytes left — an
  integer-overflow panic in safe builds, a wrapped size in ReleaseFast.
  `Seekable.decompress` did exactly that on its next read of the same frame.
  `Decompressor.decompressContinue` now refuses a raw piece longer than what is
  left (`error.SrcSizeWrong`), and a failed `Seekable.decompress` drops the
  frame in progress so the next read restarts it. libzstd has the same state
  after an error (it wraps silently; its contract asks for a reset).
  Regression test in `dstream_test.zig`. New `src/fuzz_test.zig` driver
  `ZSTD_FUZZ` (compress, stream, decode, decode-dict, decode-stream,
  seekable). New `tools/bench.zig` (`zig build bench-zstd`) against libzstd.

- **2026-10-07** — Faster decoding of long-distance frames (Z34, the same
  output and errors): a block whose offset table reaches 4 MB and beyond
  is decoded 8 sequences ahead with its match sources prefetched
  (libzstd's long-offset schedule, chosen by this module's own rule).
  Silesia at level 19: 0.945× libzstd's cycles (was 1.027×), level 3
  unchanged.
- **2026-10-07** — Faster decoding (Z33, the same output): the sequence
  loop keeps the literal cursor and the history in locals instead of
  reading them through `*State` after every byte store, and the
  end-of-buffer path is out of line, as libzstd has it. Decoding libzstd's
  Silesia frames takes 0.97–1.06× libzstd's cycles (was 1.04–1.18×), with
  4–6 % more instructions than libzstd (was 13–20 %).
- **2026-09-28** — Faster decoding with a trained `DDict` (Z32): the
  context points at the `DDict`'s entropy tables for a frame, as libzstd's
  `ZSTD_copyDDictParameters` does, instead of copying their 27 KB per
  frame — −51–54 % instructions for 100 B frames (0.58–1.09× libzstd's
  cycles, from 2.29–3.32×), −15–20 % at 1 KB; an undigested
  `.dictionary` reads its tables straight into the context (−3–6 %). Same
  output. The `DDict` value itself (not only its content) must now stay
  alive and unmoved while a frame that uses it decodes; a
  `Decompressor.copyFrom` taken inside such a frame reads the same `DDict`.
- **2026-09-28** — Faster small frames and dictionary set-up (Z32, the
  same bytes): `Compressor.compress` no longer clears 5.8 KB per call, nor
  `begin` the `btopt` statistics, nor each Huffman header its FSE table;
  the copy path clears the 3-byte hash table word-wise and shifts the
  tagged tables in vectors, and `CDict` creation clears word-wise. 100 B
  frames without a dictionary at levels 1–3 take 1.03–1.11× libzstd's
  cycles (were 1.63–1.78×), through a copied `CDict` 0.95–1.21× (were
  2.0–3.1×), a `.raw` dictionary at level 9 1.08–1.14× (were 1.66–1.78×).
  `frame.Compressor.initStream2` / `setupStream2` take a
  `*frame.LocalCDict` instead of a `*?CDict` (module-internal callers).
- **2026-09-28** — `btultra2` (levels 19–22; from 18 up to 128 KB of
  input, from 16 up to 16 KB) no longer clears its tables after the first
  block's statistics pass: the window's base moves on as libzstd's
  `ZSTD_initStats_ultra` does -- the same bytes, 1–2 % fewer instructions
  (Z32).
- **2026-09-28** — Faster dictionary loading at levels 1–4, the same bytes
  (Z32): the `fast`/`dfast` tables of a dictionary are filled by code
  specialised at compile time -- `compressUsingDict` at level 1 from
  1.20–1.55× libzstd's instructions to 0.76–0.96×, a `CDict` per call at
  levels 1 and 3 from 1.29–1.67× to 0.85–1.27×.
- **2026-09-28** — Faster with a dictionary, the same bytes (Z32): match
  lengths into a dictionary (extDict or an attached `CDict`) are counted 8
  bytes at a time, as without one -- level 9 with a reused `CDict` from
  1.14–1.43× libzstd's instructions to 1.04–1.09×.
- **2026-09-28** — The decoder in a caller's memory, with exact sizes
  (Z25): `Decompressor.initStatic` / `DecompressStream.initStatic`
  (`ZSTD_initStaticDCtx`/`DStream`, in a `zstd.Workspace`, never
  allocating) and `DDict.initStatic` (`ZSTD_initStaticDDict`, by copy or by
  reference); `zstd.estimateDecompressorSize`,
  `estimateDecompressStreamSize(window_size, opts)`,
  `estimateDecompressStreamSizeFromFrame(src, opts)`, `DDict.estimateSize`
  (`ZSTD_estimate*`, this port's exact numbers) and `workspaceSize` /
  `memorySize`. `DecompressOptions.max_block_size` /
  `DecompressStreamOptions.max_block_size` (`ZSTD_d_maxBlockSize`: frames
  with larger blocks refused where libzstd refuses them, stream buffers
  shrunk as libzstd's; out of 1 KiB..128 KiB is
  `error.ParameterOutOfBound`, a new member of `DecompressError`), and
  `Decompressor.copyFrom` (`ZSTD_copyDCtx`).
- **2026-09-28** — `zstd.ThreadPool` (`ZSTD_createThreadPool`,
  `ZSTD_freeThreadPool`) and `Options.thread_pool` /
  `StreamOptions.thread_pool` (`ZSTD_CCtx_refThreadPool`): contexts with
  `nb_workers` share one pool of threads, of any size; the same bytes as
  with a pool of their own. `ThreadPool.create(gpa, n, .{ .io = io })` runs
  the workers as `io`'s concurrent tasks on `io`'s futex; without `io`, and
  for a context's own pool, `std.Thread`s and the process-global futex as
  before. With a shared pool the size estimates leave the workers'
  workspaces to the pool (`ThreadPool.memorySize`). Fixed: a worker could
  run the wrong job when a later one finished first between its claiming a
  queue slot and reading it (a race, not seen in a test).
- **2026-09-28** — `Compressor.copyFrom` (`ZSTD_copyCCtx`) and the
  buffer-less API it needs, `Compressor.begin` (`zstd.Begin`:
  `ZSTD_compressBegin`, `_usingDict`, `_advanced`, `_usingCDict`,
  `_usingCDict_advanced`), `compressContinue`, `compressEnd`,
  `zstd.BufferlessError` -- libzstd's frames, the copies' included (which
  libzstd makes without the row match finder's tags, an attached CDict or
  the LDM table). 28 new goldens (`tools/zcopy.c`).
- **2026-09-28** — Fixed (32-bit targets only): `Advanced.chain_log` and
  `limits.chain_log_max` allowed 30 where libzstd's bound is
  `ZSTD_CHAINLOG_MAX_32` = 29; now `error.ParameterOutOfBound`, as libzstd.
- **2026-09-28** — **BREAKING (error name):** one-shot compression takes a
  destination of any size, as `ZSTD_compress2` does (Z29): `compress`,
  `Compressor.compress` (with workers too), `compressUsingDict` and
  `compressUsingCDict` write libzstd's frame for the room given (blocks that
  do not fit compressed are stored raw) or fail with `error.DstSizeTooSmall`
  exactly where libzstd fails with `dstSize_tooSmall` -- pinned on the least
  room libzstd succeeds in for 33 cases (goldens) and a diff loop over random
  capacities. `error.NoSpaceLeft`, which refused anything below
  `compressBound`, is gone from `zstd.Error`; code that caught it catches
  `error.DstSizeTooSmall`. A `compressBound`-sized `dst` gives the same bytes
  as before.
- **2026-09-28** — `zstd.adjustCParams` (`ZSTD_adjustCParams`: clamp, then
  shrink to the input and dictionary sizes), `zstd.version_number` /
  `zstd.version_string` (`ZSTD_versionNumber` / `ZSTD_versionString`: 10507,
  "1.5.7"). `adjustCParams` and `getCParams` pinned against libzstd on 100 000
  queries (`tools/zparams.c`).
- **2026-09-28** — Tests only (Z25): the compressor's reachable boundaries
  that seed searches never hit got a constructed case each -- 9 corpus
  inputs laid out by hand (`laid_out`), 9 sequence-API cases (hand-made
  lists through `compressSequences` or replayed by the example producer,
  new mode bits 12 and 13 in `tools/zseq.c` and `seq_test.zig`), 4
  parameter cases and 1 two-frame stream case, all byte-identical to
  libzstd: 26 boundary mutants of the sequence API, the encoding-type
  heuristic, the table pricing, the optimal parsers' trees, the
  post-splitter's and superblocks' literal statistics and long-distance
  matching are now killed, 2 more proved equivalent (SPEC.md, *Anchoring*,
  *Constructed boundaries*). Found on the way: libzstd's
  `ZSTD_generateSequences` reports a wrong offset after a literal length of
  exactly 65 536 (kept, byte-identical).
- **2026-09-28** — `Stream.setLevel` (`ZSTD_CCtx_setParameter(
  ZSTD_c_compressionLevel)` at any time): with workers, the jobs created
  after the next call take the new level, as libzstd's
  `ZSTDMT_updateCParams_whileCompressing` -- byte-identical, 8 new
  multithreaded goldens. First consumer: `zstd-cli --adapt` (Z24).
- **2026-09-28** — `seekable.Seekable.reset(src)`: read another source
  keeping the buffers and the decoder (the new seek table is the only
  allocation; on an error the previous source stays readable). First
  consumer: seglog, which opened a reader per read of a compressed segment.
  Fixed: `Seekable.init` leaked its decoder when the source's length could
  not be read after the table was.
- **2026-09-28** — `Stream.frameProgression` (`ZSTD_getFrameProgression`:
  ingested, consumed, produced, flushed, and with workers the current job
  and the active ones) and `Stream.toFlushNow` (`ZSTD_toFlushNow`),
  `zstd.FrameProgression`. First consumer: `zstd-cli`'s progress counter.
- **2026-09-28** — **BEHAVIOURAL, not breaking:** `Dictionary.prefix` takes
  a `zstd.Prefix`, whose content type defaults to raw -- `ZSTD_CCtx_refPrefix`,
  as its documentation always said -- where it shared `.raw`'s `.auto`. The
  bytes change only with workers and long-distance matching: a prefix left at
  the default now reaches the long-distance matcher, as libzstd's does
  (`zstd --patch-from -T2` of a 600 KB file: 114 → 91 bytes, libzstd's).
  Code that sets `.content_type` is unaffected.
- **2026-09-28** — `dict_builder`: the trainers' messages (`Notify`,
  libzstd's `zParams.notificationLevel` with a writer) on every trainer's
  and finalization's parameters -- libzstd's text at libzstd's levels, but
  for the CPU-timed percentages.
- **2026-09-28** — `zstd.getCParams` (`ZSTD_getCParams`), `zstd.CParams`,
  and `zstd.limits` (`ZSTD_WINDOWLOG_MAX` and the other parameter bounds).
  First consumer: `zstd-cli`'s `--show-default-cparams`, `--max` and
  `--patch-from`.
- **2026-09-27** — **NO CONSUMER-VISIBLE CHANGE:** the decoder's
  overlapping match copy (offset < 16) moves 8 bytes per load/store instead
  of one byte at a time, as libzstd's `ZSTD_copy8` does: RLE-heavy input
  decodes 1.37× → 1.03× libzstd's time, typical input 1.0× (SPEC backlog
  Z16). Output bytes unchanged.
- **2026-09-27** — **BEHAVIOURAL, not breaking:** `Seekable.decompress` refuses a
  frame whose decoded size differs from its seek-table entry with
  `CorruptionDetected`. Before, a table claiming a frame longer than it is made
  `decompress` loop forever (as libzstd's does), and one claiming it shorter
  returned the frame's excess as the next frame's bytes. Well-formed streams read
  exactly as before.
- **2026-09-27** — `zstd.seekable`: the seekable format (libzstd's
  `contrib/seekable_format`) — `SeekableStream` / `compressAlloc` write the
  same bytes as `ZSTD_seekable_CStream`, `Seekable` reads any byte range from
  bytes, a file or a caller's reader, `FrameLog` adds a table to frames made
  elsewhere (SPEC backlog Z23, asked for by seglog).
- **2026-09-27** — **BEHAVIOURAL, not breaking:** `DecompressStream` no
  longer panics (ReleaseSafe/Debug; ReleaseFast was unaffected) on a
  skippable frame longer than its input buffer that arrives across calls —
  e.g. 45 bytes of user data as the first frame of a stream. Found by the
  seekable reader's fuzz target: a seek table is such a frame.
- **2026-09-27** — `DecompressStreamOptions.max_window_size`: a window
  limit in bytes (`ZSTD_DCtx_setMaxWindowSize`), for a limit that is not a
  power of two such as the `zstd` command's `--memory=#`; wins over
  `window_log_max`. First consumer: `example-apps/zstd-cli`, the `zstd`
  command ported onto this module (SPEC backlog Z26).
- **2026-09-26** — Small frames faster (SPEC backlog Z21): the tables
  cleared for every block (Huffman nodes and code table, histograms, FSE
  normalized counts) and the decoder's RLE blocks and literals no longer
  go through `compiler_rt.memset`, which Zig 0.16 without libc runs byte by
  byte, and the FSE symbol spread writes 8 bytes at a time, as libzstd's
  does. Level 3, reused contexts, compress + decode: 1 KB frames −15 %
  cycles, 4 KB −9 %; decoding RLE-heavy input −20 %; large inputs
  unchanged. The same bytes.

- **2026-09-26** — `Advanced.prefetch_cdict_tables`
  (`ZSTD_c_prefetchCDictTables`): prefetch an attached `CDict`'s hash
  tables before each `fast` / `dfast` block, for cold dictionaries. Speed
  only, the same bytes; `.auto` is off, as in libzstd 1.5.7.

- **2026-09-26** — **BEHAVIOURAL, not breaking**: `estimateCompressorSize`
  / `estimateStreamSize` with `Advanced.nb_workers` count the workers (the
  round buffer, LDM tables, each worker's workspace, the job buffers) --
  they used to return the single-threaded size, far below what the
  compression then held; libzstd refuses to estimate there. New
  `CDict.estimateSize(dict_size, opts, copied)` (`ZSTD_estimateCDictSize`,
  this port's layout). The decoder's three decisions no encoder reaches
  (4 Huffman streams of 6 literals, an RLE table of the largest code, 0x7F00
  sequences and more) are pinned by frames built byte by byte.

- **2026-09-26** — `StreamWriter` serves frame after frame (SPEC backlog
  Z14, asked for by the web-server consumer): `reset(output, opts)` starts the next frame on
  the same stream, keeping its workspace (`ZSTD_CCtx_reset`);
  `initScratch` takes the caller's scratch buffer, and `initStatic` the
  caller's workspace, so nothing is allocated at all. The bytes do not
  depend on the scratch's length. **BREAKING (a field only):**
  `StreamWriter.gpa` is now `scratch_gpa: ?Allocator` (null when the
  caller owns the scratch); new field `buffer`.

- **2026-09-26** — **BEHAVIOURAL, not breaking**: a `Stream` with
  `Advanced.stable_out_buffer` compresses into whatever room the caller's
  buffer has left, as libzstd 1.5.7 does (SPEC backlog Z1d): a block whose
  compressed form does not fit is stored raw, and only what fits neither
  way is `error.DstSizeTooSmall` -- it used to be refused below
  `compressBound`. Where libzstd would write past the end (sub-blocks with
  `targetCBlockSize`) the call fails instead.

- **2026-09-26** — `Advanced.stable_in_buffer` / `stable_out_buffer`
  (`ZSTD_c_stableInBuffer` / `ZSTD_c_stableOutBuffer`, SPEC backlog Z1):
  a `Stream` compresses straight from the caller's input and into the
  caller's output, without buffers of its own, byte-identical to libzstd
  1.5.7 for the same calls (a stable input makes the window one piece);
  a call that breaks the contract is the new
  `error.StabilityConditionNotRespected`, and a stable output with less
  room than `compressBound` is `error.DstSizeTooSmall` where libzstd
  would try (backlog Z1d). New `zstd.StreamWriter`: a `std.Io.Writer`
  over `Stream` with libzstd's bytes, one frame for everything written.
  `StreamError` gains `StabilityConditionNotRespected`.

- **2026-09-26** — Portability (SPEC backlog Z12): `meta.targets` gains
  `.linux32` and `.windows`; the test suite runs green under qemu on i386,
  ARM, s390x (big-endian) and mips (32-bit big-endian, soft-float), and
  the output on 32-bit little-endian was diffed against a real i386
  libzstd (249 combinations, identical). **BEHAVIOURAL, not breaking**
  on big-endian and 32-bit hosts only (`.linux64` output unchanged):
  the row match finder's tag mask came out bit-reversed on big-endian
  (`greedy`…`lazy2` above a 16 KB window gave another, still valid,
  frame); `window_log_max` and `ZSTD_CURRENT_MAX` now take libzstd's
  32-bit values there; the sequence API refused lengths near 2^32 on
  64-bit but overflowed on 32-bit (now refused everywhere). The
  pre-splitter's hash stays little-endian on purpose (identical to
  little-endian libzstd; a big-endian libzstd differs where it presplits).
  Three damaged-frame fixtures give libzstd's own other verdict off
  64-bit little-endian, where neither has the fast Huffman loop.

- **2026-09-25** — the sequence-level API (SPEC backlog Z10):
  `Compressor.compressSequences`, `compressSequencesAndLiterals`,
  `generateSequences`, `sequenceBound`, `mergeBlockDelimiters`, a
  block-level `SequenceProducer` (`Options.sequence_producer`,
  `StreamOptions.sequence_producer`), and `Advanced.block_delimiters`,
  `validate_sequences`, `repcode_resolution`,
  `enable_seq_producer_fallback`, byte-identical to libzstd 1.5.7 (bytes
  and error class); where libzstd is undefined (a destination under 18
  bytes, lengths that wrap 32 bits, offset 0xFFFFFFFD, workers over a
  frame > 512 KB) the call fails instead. `zstd.Error` and `StreamError`
  gain the producer's errors; a producer with workers is
  `error.ParameterCombinationUnsupported` (`BeginError`). 172 goldens,
  4 300 random runs identical, mutation sweep 67: 59 killed, 6
  equivalent, 2 uncovered; plus 9 of LDM's raw-sequence helpers, now
  reached through multithreaded LDM: 5 killed (2 new `mt_cases`), 4
  equivalent.

- **2026-09-25** — `OptimizeParams.nb_threads` (libzstd's `nbThreads`,
  SPEC backlog Z9b): `optimizeCover` / `optimizeFastCover` (and
  `optimize*With`, `trainFromSlices`) build and score candidates on that
  many threads, and still return libzstd's SINGLE-threaded dictionary for
  any count (libzstd with threads breaks ties by completion order). The
  allocator (and a custom scorer) must be thread-safe then. `memory_limit`
  bounds the sum over candidates in flight: fewer run at once instead of
  the result changing. `Candidate` gains `gpa` (the candidate's share of
  the ceiling, for a scorer's allocations); `LimitedAllocator` is
  thread-safe and gains `View`.

- **2026-09-25** — `Advanced.rsyncable` (`ZSTD_c_rsyncable`, SPEC backlog
  Z9b): with `nb_workers`, a rolling hash over the last 32 input bytes also
  ends a job where it hits a mask of about log2(job size) bits, so the
  output resynchronizes after a local edit of the input (rsync-friendly) —
  byte-identical to libzstd 1.5.7 for any worker count.

- **2026-09-25** — **BREAKING (error set):** multithreaded compression (SPEC
  backlog Z9a, port of `zstdmt_compress.c`). `Advanced` gains `nb_workers`
  (`ZSTD_c_nbWorkers`, 0..256), `job_size` (`ZSTD_c_jobSize`) and
  `overlap_log` (`ZSTD_c_overlapLog`); with a worker count, `Stream`
  frames of unknown size or pledged above 512 KB, and one-shot `compress`
  of more than 512 KB, are cut into jobs compressed by that many threads —
  byte-identical to libzstd 1.5.7's `ZSTD_compress2` /
  `ZSTD_compressStream2` with the same parameters, for any worker count
  (long-distance matching across jobs, checksums, dictionaries included).
  No libc: a small pool of `std.Thread`s on atomics and `std.Io`'s futex.
  `StreamError` gains `StageWrong` (`continue` while a multithreaded frame
  is ending). `Stream` and `Compressor` gain an `mt` context (freed by
  `deinit`); `frame.Compressor.setupStream2` split from `initStream2`
  (internal). Out of range `nb_workers`/`job_size`/`overlap_log` are
  `error.ParameterOutOfBound` (libzstd clamps). `rsyncable` and the
  trainers' multithreaded optimizers: Z9b. 57 goldens (each checked with
  1/2/4/8 threads and inline), 2 040 random runs identical, mutation sweep
  56: 45 caught, 8 equivalent, 3 uncovered (SPEC *Anchoring*).

- **2026-09-25** — `Advanced.enable_dedicated_dict_search`
  (`ZSTD_c_enableDedicatedDictSearch`, SPEC backlog Z4): a `CDict` made
  with it (`CDict.initAdvanced`, or the context's own for
  `Dictionary.raw`) for `greedy`..`lazy2` gets libzstd's dedicated
  dictionary search -- a bucketed hash table 4x the size, always attached,
  searched without following links -- with libzstd's bytes; elsewhere it
  falls back to a plain CDict as libzstd does. `CDict` gains
  `dedicated_dict_search`; `CDict.paramsFor` returns the dedicated
  parameters when they apply. No-dictionary output and speed unchanged.
  99 new dictionary goldens, 7 700 random cases identical to libzstd
  1.5.7, mutation sweep 46: 41 killed, 5 equivalent.
- **2026-09-25** — **BREAKING:** dictionary training now gives finished
  zstd dictionaries (SPEC backlog Z5b). `zstd.dict_builder` gains
  `finalizeDictionary` (`ZDICT_finalizeDictionary`, its entropy tables
  measured by compressing the samples through the attached content),
  `addEntropyTablesFromBuffer`, `getDictId`, `getDictHeaderSize`,
  `selectDict` (`COVER_selectDict`, with shrinking), and the complete
  trainers `trainCover` / `trainFastCover` (`ZDICT_trainFromBuffer_cover`
  / `_fastCover`), `optimizeCover` / `optimizeFastCover` (the optimizers,
  single-threaded) and `train` (`ZDICT_trainFromBuffer`), plus
  `trainFromSlices` for samples in separate slices (copied, counted
  against the ceiling). Renamed: Z5a's content-only `trainCover*` /
  `trainFastCover*` are now `coverContent*` / `fastCoverContent*`, the
  scorer-taking `optimizeCover` / `optimizeFastCover` are
  `optimizeCoverWith` / `optimizeFastCoverWith`. `d` defaults to 8; the
  params structs gain `level` and `dict_id`; `memory_limit` (still 256
  MiB) now bounds all working memory, finalization and scoring included
  (not the dictionary buffer). 66 finished dictionaries byte-identical to
  libzstd 1.5.7 through the new oracle `tools/zfinal.c`, 2 060 random runs
  identical; mutation sweep 63: 48 killed, 12 equivalent, 3 unreached.
  `dict_test` now also decodes every dictionary frame with this module's
  decoder.
  `frame.Compressor` gains `beginUsingCDict` / `compressBlockOnly` /
  `seqStore` (block mode, internal).

- **2026-09-25** — **BEHAVIOURAL, not breaking (bug fix):** `Options.
  dictionary = .raw` (one-shot and `Stream`) now copies the dictionary
  into the context's own `CDict`, as `ZSTD_CCtx_loadDictionary` does
  (`ZSTD_dlm_byCopy`); it referenced the caller's bytes. With the input
  placed right after the dictionary in memory, the window continued into
  the input and the frame differed from libzstd 1.5.7's whenever the
  CDict was copied or loaded anew (not attached). Output for any other
  placement is unchanged. Goldens `load-adjacent-copy`,
  `load-adjacent-force-copy`, `load-adjacent-force-load` and
  `cdictref-adjacent-copy` (a by-reference CDict is continued, in libzstd
  too); `tools/zref.c` gained the `loadadj`, `cdictref` and `cdictrefadj`
  modes. The context's CDict costs one copy of the dictionary more.



- **2026-09-25** — **BEHAVIOURAL, not breaking:** two Z2c corners now match
  libzstd exactly instead of an earlier, unverified reading of it (both
  confirmed empirically against libzstd 1.5.7 through `tools/zdec.c`, not
  just read from its source — see SPEC.md, *Decoder*). One-shot
  `Decompressor.decompress` with `Options.ddicts` set now fixes ONE
  dictionary (`.ddict` if set, else `ddicts`' last entry) for content and
  entropy across the whole call, re-selecting only each frame's dictID for
  validation, matching libzstd's own `ZSTD_decompress_usingDDict`/
  `ZSTD_decompressDCtx` (confirmed with five adversarial concatenated-
  frame cases: libzstd never produced silently wrong output, only a clean
  refusal or the correct result, so this port matches exactly rather than
  keeping the more useful fresh-per-frame selection an earlier version
  had). `selectDDict` no longer exempts a dictID-0 frame from `ddicts`
  selection: libzstd's hash set uses dictID 0 as both its empty-slot
  sentinel and a real raw-content dictionary's ID, so a dictID-0 frame
  genuinely can match one. A `refPrefix`-lifetime KAT closes the third:
  an intervening skippable frame consumes a one-shot `Options.prefix`,
  same as libzstd, confirmed with a test (this one was already matched in
  the prior entry's implementation, just not anchored by a test until
  now). Mutation sweep of `ddict.zig` and the decoder's dictionary
  plumbing widened from 14 to 48 mutations (every bounds/length check and
  error branch of `loadDEntropy` and its header parsing, the content-type
  dispatch, dictID checks and selection, history/entropy setup in
  one-shot and streaming, `refPrefix`'s lifetime): 43 killed, 4 equivalent
  (proven, not just asserted — see SPEC.md, *Open*), 1 hunted extensively
  and not found (dictionary repeat-offsets never reaching the decoder;
  SPEC.md explains why a compression-based hunt could not reach it). 8 new
  KATs in `testdata/dict_kats.zig`, three of them the ones originally left
  as "needs a hand-built dictionary" in the prior entry.

- **2026-09-24** — **BEHAVIOURAL, not breaking:** a `CDict` of strategy
  `greedy`, `lazy`, `lazy2` or `btlazy2` is now attached where libzstd
  attaches it (inputs up to 32 KB, unknown sizes, `force_attach_dict =
  .attach`) and searched in place, byte-identical to libzstd 1.5.7 (SPEC
  backlog Z4, part D2: the `dictMatchState` variants of the hash chain, the
  row match finder and the DUBT); those calls no longer fail with
  `error.DictAttachUnsupported`, which remains for the other strategies.
  141 attached frames and streams in the goldens, 6 660 random ones
  identical.

- **2026-09-24** — Compression with a dictionary attached to the optimal
  parsers (SPEC backlog Z4, part D3): where libzstd attaches a `CDict`
  (inputs up to 32 KB for `btopt`, 8 KB for `btultra` / `btultra2`,
  unknown sizes, `force_attach_dict = .attach`), `btopt`, `btultra` and
  `btultra2` now search it in place (`zstd_opt.c`'s `dictMatchState`
  mode: repcodes into the dictionary, the CDict's binary tree) instead of
  failing with `error.DictAttachUnsupported`; attached `btultra2` runs
  `btultra`, as in libzstd. Long-distance matching with a loaded raw
  dictionary gets a golden case that needs its LDM entries. 118 new
  dictionary frames and streams (26 cases, `corpus.dict_cases_attach_opt`)
  byte-identical to libzstd 1.5.7; 5 085 random frames and streams
  identical (1 985 of them through an attached CDict); a 50-mutation
  sweep: 34 caught, 5 equivalent, 10 uncovered (SPEC.md). The
  dictionary goldens gain a `slice` dictionary source (a piece of an
  input).


- **2026-09-24** — Compression with a dictionary, attach for `fast` and
  `dfast` (SPEC backlog Z4, part D1): where libzstd would attach a `CDict`
  in place (inputs under 8/16 KB, unknown sizes) rather than copy it,
  this now happens for the `fast` and `dfast` strategies (levels 1–4ish,
  and every negative level), matching libzstd byte-for-byte; every other
  strategy still refuses with `error.DictAttachUnsupported` until its own
  `dictMatchState` variant lands (D2, the hash-chain/row/DUBT family).

- **2026-09-24** — Compression with a dictionary (SPEC backlog Z4, part
  D0): `CDict` (`init` = `ZSTD_createCDict`, `initAdvanced` =
  `ZSTD_createCDict_advanced2`), `Options.dictionary` /
  `StreamOptions.dictionary` (`.raw` = `ZSTD_CCtx_loadDictionary_advanced`,
  `.cdict` = `ZSTD_CCtx_refCDict`, `.prefix` = `ZSTD_CCtx_refPrefix_advanced`),
  `Compressor.compressUsingDict` / `compressUsingCDict`, raw-content and
  full zstd dictionaries (`DictContentType`), the dictionary ID in the
  header, and `Advanced.dict_id_flag`, `force_attach_dict`,
  `deterministic_ref_prefix`, `force_max_window`. A CDict is copied into
  the context or its content loaded anew, as libzstd chooses; where
  libzstd would **attach** it (inputs up to 8–32 KB by strategy, unknown
  sizes) the call fails with `error.DictAttachUnsupported` for now. 326
  dictionary frames and streams byte-identical to libzstd 1.5.7 (all
  levels), 2 700 random ones identical on the first run. `zref.c` /
  `zstream.c` take a dictionary; `zdtrain.c` trains the committed ones.

- **2026-09-24** — Dictionary training, content selection (SPEC backlog
  Z5a): `zstd.dict_builder` ports libzstd's cover and fastCover trainers
  (`cover.c`, `fastcover.c`) up to, not including, finalization.
  `trainCover` / `trainFastCover` (and `*Into`, which leaves the content at
  the tail of the caller's buffer where libzstd places it) return the
  dictionary content `ZDICT_trainFromBuffer_cover` / `_fastCover` pick,
  byte for byte -- usable as a raw-content dictionary. Exact memory
  estimates (`estimateCoverMemory`, `estimateFastCoverMemory`) and a
  `memory_limit` ceiling (default 256 MiB) refused with
  `error.MemoryLimitExceeded` before any allocation. The optimizer's
  (d, k) grid (`optimizeCover`, `optimizeFastCover`) runs with the
  compression-based score supplied by the caller. 54 golden runs
  (content digests and refusals) byte-identical to libzstd 1.5.7 through
  the new oracle `tools/ztrain.c`; 2 450 random runs identical (two
  deliberate refusals apart); a 92-mutation sweep: 84 caught, 8
  equivalent (SPEC.md).


- **2026-09-24** — Decoding with a dictionary (SPEC backlog Z2c): raw-content
  and zstd-format dictionaries, a digested `DDict` (`zstd.DDict.init` /
  `initByReference`, `.auto`/`.raw_content`/`.full` content types,
  `loadDEntropy`'s Huffman and three FSE tables and repeat offsets, a port
  of `zstd_ddict.c`, `src/ddict.zig`), `Decompressor`'s and
  `DecompressStream`'s `Options.dictionary`/`.ddict`/`.ddicts`/`.prefix`
  (`ZSTD_decompress_usingDict`/`_usingDDict`, `ZSTD_DCtx_loadDictionary` /
  `refDDict`/`refPrefix`, `ZSTD_d_refMultipleDDicts`), and
  `zstd.getDictId`/`getFrameDictId`. A dictionary's content becomes history
  through the same address-based model `checkContinuity` already used
  (`Decompressor.setHistoryFrom`), which needed the continuity check in
  one-shot `decompressFrame` moved to *after* the dictionary is applied
  (was before) — a real ordering bug the mutation sweep confirms: reverting
  it fails 92 of the module's existing tests, dictionaries aside. One
  deliberate divergence, not decided silently: `ddicts`
  (`ZSTD_d_refMultipleDDicts`) picks a dictionary fresh for every frame in
  this port; libzstd's own one-shot `ZSTD_decompress_usingDDict` (by this
  reading of its source) applies whichever dictionary was resolved once
  before the frame loop to every frame's content, only re-validating (not
  re-applying) per frame — see SPEC.md, *Decoder*. Anchored against libzstd
  1.5.7 through an extended `tools/zdec.c` (new `dict-spec` arguments, e.g.
  `full:path.bin`, `auto:`/`raw:`/`prefix:`/`legacy:`) and a new recipe
  `tools/gen-dict-testdata.sh`: 3681 valid (input × level × dictionary kind
  × content type × one-shot/streaming) combinations, a dictID-mismatch case
  and a multi-dictionary-selection case all byte- and error-class-identical;
  a 4000-case random single-byte-corruption run over dictionary-compressed
  frames and dictionaries, 3984 identical, 13 an already-documented
  equivalence (the un-ported prefetching sequence decoder, first actually
  exercised here since a fresh `ZSTD_DCtx` always starts "cold" with a
  dictionary), 3 a throwaway-oracle formatting gap, not a module difference
  (SPEC.md, *Decoder*, *Open*). 14-mutation sweep of the new code: 10
  killed, 1 equivalent, 3 uncovered (justified in SPEC.md, *Open*).
  Compression with a dictionary (Z4) and training one (Z5) are still not
  here; this work's test frames come from libzstd itself.

- **2026-09-24** — `targetCBlockSize` (SPEC backlog Z8):
  `Advanced.target_c_block_size` (`ZSTD_c_targetCBlockSize`, 0 = off,
  values below 1340 count as 1340, above 131072 `ParameterOutOfBound`)
  cuts each block into compressed blocks of about that size — superblocks,
  a port of `zstd_compress_superblock.c` (`src/superblock.zig`) with the
  frame's `ZSTD_compressBlock_targetCBlockSize` path, one-shot, streaming
  and `FrameWriter`. 14 parameter and 7 stream cases (30 frames, 24
  streams) byte-identical to libzstd 1.5.7; 5 200 random inputs identical
  on the first run; a 43-mutation sweep: 24 caught, 4 equivalent, 1
  unreachable, 14 uncovered (SPEC.md). `zref.c` / `zstream.c` take
  `targetCBlockSize`.

- **2026-09-24** — Speed parity with libzstd (SPEC backlog Z11): within
  about 10 % of its CPU cycles at every level, one-shot and streaming (was
  1.2–1.4× at levels −5…3 and 1.3–2.0× at 5–12). The row match finder
  prefetches the rows of the hash 8 positions ahead and each candidate
  (`ZSTD_row_prefetch`), and is specialised on the row log; the match
  finders read the input through `match.Base` (libzstd's `window.base` in a
  register, still bounds-checked in the safe modes) instead of reloading
  `MatchState.src` after every table store; repcode swaps no longer go
  through `std.mem.swap`, which made LLVM spill two hot locals byte by byte
  (16 % of level 1's instructions); `fast`/`dfast` prefetch ahead when
  their step grows. Output unchanged (goldens; 57 frames of 3–12 MB real
  files at levels −7…19 identical to libzstd).

- **2026-09-24** — Long-distance matching as an option (SPEC backlog Z7):
  `Advanced.long_distance_matching` (`ZSTD_c_enableLongDistanceMatching`,
  the CLI's `--long`; `.enable` starts the window log from 27) and
  `ldm_hash_log`, `ldm_min_match`, `ldm_bucket_size_log`,
  `ldm_hash_rate_log` with libzstd's bounds and derivation. Below `btopt`
  the LDM sequences are taken as they come and the level's match finder
  runs between them (`ZSTD_ldm_blockCompress`, `maybeSplitSequence`,
  `ZSTD_ldm_skipSequences`, `ZSTD_ldm_fillFastTables` with
  `ZSTD_fillHashTable` / `ZSTD_fillDoubleHashTable`), one-shot and
  streaming over a two-segment window. The test seams `frame.Options.ldm`
  and `Stream.ldm` are gone (the option replaces them). 13 parameter and 3
  stream cases (28 frames, 28 streams) byte-identical to libzstd 1.5.7;
  3 800 random one-shot and streamed inputs (levels −30…22, random LDM
  and match parameters, windows down to 1 KB) identical on the first run.
  `zref.c` / `zstream.c` take the LDM parameters by name. A 38-mutation
  sweep: 27 caught, 8 unreachable (the sequence cut at a block's end, which
  LDM's per-block sequences never need), 3 equivalent.

- **2026-09-24** — Context reuse and sizing (SPEC backlog Z13):
  `zstd.Compressor` (a reusable `ZSTD_CCtx` for one-shot frames), and
  `Stream` goes on after the end of a frame with the next one (unknown
  size, same options) as libzstd does; `Stream.reset(opts)`
  (`ZSTD_CCtx_reset`) abandons a frame or changes the options.
  `error.FrameEnded` is gone. A context now lives in one workspace, kept
  from frame to frame under libzstd's policy (replaced when too small or
  three times too big for 128 frames; indexing goes on past the last frame,
  tables not cleared, restarting near the index limit); `FrameWriter`
  reuses its context too. `estimateCompressorSize` / `estimateStreamSize`
  give the exact workspace (null / no size: the most any input needs);
  `Compressor.initStatic` / `Stream.initStatic` run in a caller's
  64-byte-aligned workspace (`ZSTD_initStaticCCtx`), `error.OutOfMemory`
  when a frame needs more. The backlog's premise that a reused context
  changes the output was measured false (1 960 frames of libzstd 1.5.7,
  reused vs fresh, no difference), so every golden test now runs through
  one reused context. Reuse saves 16–24 % of instructions on 1–16 KB
  frames at level 3.
- **2026-09-24** — Advanced parameters (SPEC backlog Z6): `Options`,
  `StreamOptions` and `FrameWriterOptions` take `advanced: zstd.Advanced`,
  libzstd's `ZSTD_CCtx_setParameter` set — explicit window, hash, chain and
  search logs, minimum match, target length and strategy (over the level's
  row, derived as `ZSTD_getCParamsFromCCtxParams` does), the content-size
  flag, magicless frames, literal compression, the row match finder, the
  post-splitter, the pre-splitter level and the maximum block size — with
  libzstd's bounds (`error.ParameterOutOfBound`); `StreamOptions.
  src_size_hint` (`ZSTD_c_srcSizeHint`); `writeSkippableFrame`. The decoder
  reads magicless frames (`DecompressOptions.format`,
  `DecompressStreamOptions.format`, `getFrameHeaderAdvanced`). The
  `frame.Options.strategy` / `window_log` and `Stream.window_log` test seams
  are gone (now `advanced`). `param_goldens.zig`: 67 frames of 37 cases
  from libzstd with the same parameters, plus 64 streams; `zref` and
  `zstream` take `name=value` parameters. With literal compression off the
  optimal parsers price literals raw (`ZSTD_compressedLiterals`), and the
  post-splitter's estimate stores them raw — the latter found by the
  differential run, the only mismatch in 4 850 random parameter sets
  (3 300 one-shot, 1 550 streams). 47 mutations: 43 caught, 4 equivalent.
- **2026-09-23** — Streaming decompression (SPEC backlog Z2b):
  `DecompressStream` (`ZSTD_decompressStream`: input and output in any
  pieces, output ring of one window plus two blocks or `stable_output`,
  `window_log_max` defaulting to libzstd's 2^27 + 1, hostage byte, the
  single-pass shortcut, the no-progress error), `DecompressReader` (a
  `std.Io.Reader` over another reader) and `Decompressor.decompressContinue`
  (`ZSTD_decompressContinue`). History across output buffers follows
  libzstd's `ZSTD_checkContinuity`. The one-shot decoder now bounds a
  block's output exactly where libzstd's does (by where it would have put
  the literals), no longer by the block maximum for raw and RLE blocks —
  the difference Z2a documented is gone. `tools/zdec.c` mode 2 streams one
  byte per call; one-shot and streaming each agree with libzstd on
  35 662 valid and damaged frames. `decode_kats.zig`: the window-mantissa
  frame no longer pins anything under the new bound (a header test does),
  and one frame joins for literals read in place; 11 frames. A 26-mutation
  sweep of the streaming code: 19 caught, 7 survivors in SPEC.md.

- **2026-09-23** — Decoder (SPEC backlog Z2a): a port of libzstd's one-shot
  decoder — `Decompressor`, `decompress`, `decompressAlloc`, content
  checksum verification (`DecompressOptions.ignore_checksum` to skip it),
  concatenated and skippable frames, and the frame queries
  (`getFrameHeader`, `frameHeaderSize`, `getFrameContentSize`,
  `findFrameCompressedSize`, `findDecompressedSize`, `decompressBound`,
  `decompressionMargin`, `readSkippableFrame`, `getDictIdFromFrame`,
  `isFrame`, `isSkippableFrame`). Errors are named after `ZSTD_error_*`.
  1.04–1.05× libzstd's decode time (std's decoder: 30×). Checked against
  libzstd through the new oracle `tools/zdec.c`: 13 600 random valid frames
  from libzstd's `decodecorpus` and the CLI's `--long`/multithreaded frames
  decode identically; of 5 000 damaged frames none crashed or decoded
  differently, and every one libzstd refused was refused. One deliberate
  difference on malformed frames: a raw or RLE block larger than the
  block maximum is refused (as RFC 8878 and libzstd's streaming decoder
  do; libzstd's one-shot decoder lets it through). Golden and streaming
  tests now decode every frame back; `decoder_test.zig` covers frame
  structure and the errors; a new fuzz target feeds the decoder arbitrary
  bytes. A 64-mutation sweep of the decoder plus a hunt over 45 000
  frames added `testdata/decode_kats.zig` (11 damaged frames, each pinning
  a decision nothing else reached); the equivalent survivors and three
  reachable-but-unemitted cases are listed in SPEC.md.

- **2026-09-23** — Streaming at every level (SPEC backlog Z1c): the binary
  tree of `btopt`/`btultra`/`btultra2` and the 3-byte hash across a
  two-segment window, and long-distance matching over its own two-segment
  window (`ZSTD_window_update` on the LDM window, forward and backward
  counts across the boundary). `stream_max_level` equals `max_level`. New
  test seam `Stream.ldm` / schedule token `l` (LDM by hand, as
  `ZSTD_c_enableLongDistanceMatching`); level 22 on an unknown-size 150 MB
  stream (window 128 MB wrapped, LDM on by itself) matched libzstd.

- **2026-09-23** — Streaming up to level 10 (SPEC backlog Z1b): the extDict
  parser of `greedy` … `btlazy2` (`ZSTD_compressBlock_lazy_extDict_generic`)
  and the hash-chain, row and binary-tree searches across two segments.
  `stream_max_level` is 10. Streaming goldens gain 13 cases at levels 4–10
  (per-case level lists in `corpus.stream_cases`; 6 found by a schedule
  search against a 22-mutation sweep, 2 survivors equivalent), and 1 600
  random schedules at levels -5…10 matched libzstd.

- **2026-09-23** — Streaming (SPEC backlog Z1, first part): `zstd.Stream`,
  a port of `ZSTD_compressStream2` / `ZSTD_compressStream_generic` with
  buffered input and output — `continue`/`flush`/`end`, pledged or unknown
  size (no content size in the header then), the input buffer of one window
  plus one block and its wrap, the end compressed straight from the
  caller's buffer — byte-identical to libzstd for the same calls, at levels
  ≤ 3 (`stream_max_level`). The wrap makes the window two segments:
  `ZSTD_window_update`, `ZSTD_count_2segments` and the extDict variants of
  `fast` and `dfast` are ported; overflow correction moves both segments.
  The one-shot path now runs through the same context (`frame.Compressor`,
  one chunk), its goldens unchanged. Anchored by 310 streaming goldens (new
  `tools/zstream.c`, driven by a call schedule both sides parse; the recipe
  also builds it with frequent overflow correction), checks that the extDict
  search and the correction ran, a 59-mutation sweep (16 survivors, reasons
  in SPEC.md), a streaming fuzz harness, and 1 150 schedules compared with
  libzstd (files up to 6 MB and random schedules). One-shot compression costs +4.5 %
  instructions (the prefix's first index is now a variable).

- **2026-09-23** — Index overflow correction (SPEC backlog Z3):
  `ZSTD_window_correctOverflow` with the table reductions of the match state
  (hash, chain / binary tree keeping `btlazy2`'s unsorted mark, 3-byte hash)
  and of the LDM window, so inputs past 3500 MiB compress as libzstd does.
  `max_input_size` and `error.InputTooLarge` are gone. Anchored by 13 golden
  cases compressed with a small window (new `frame.Options.window_log` seam,
  `ZSTD_c_windowLog`) and correction run often (`frame.Options.
  overflow_correct_frequently`, against libzstd built with
  `ZSTD_WINDOW_OVERFLOW_CORRECT_FREQUENTLY`), a check that the corrections
  ran, 13 mutations all caught, and a 4.4 GB input identical to libzstd.
  `tools/zref.c` takes the window log as a seventh argument.

- **2026-09-23** — `FrameWriter`: a `std.Io.Writer` that compresses into
  concatenated one-shot frames, one per buffer fill and per flush (SPEC
  backlog Z1a, the interim before libzstd-identical streaming). Each frame is
  exactly `compress` of its bytes, which is what its tests pin; an empty
  stream is the empty frame.

- **2026-09-22** — Level 22: long-distance matching (`zstd_ldm.c`: gear
  rolling hash, bucketed XXH64 table, sequence generation over its own
  trailing window) and its candidates in the optimal parser
  (`ZSTD_optLdm_*`), which libzstd switches on at level 22 for inputs over
  64 MB (window log 27). `max_level` is 22; `error.LevelUnsupported` now
  means a level above 22. Byte-identical to `ZSTD_compress2()`: the goldens
  grow to 2011 frames (level 22 on the corpus, and 15 cases compressed with
  LDM switched on by hand through the new `frame.Options.ldm` test seam, 10
  of them found by a 47-mutation sweep that leaves 10 reachable equalities
  uncovered, see SPEC.md);
  level 22 was compared with libzstd on 64 MB, 64 MB + 1, 70 MB and 140 MB
  inputs. `tools/zref.c` takes LDM-by-hand as a sixth argument, and
  `params.getWithStrategy` became `params.getOverridden`.
- **2026-09-22** — Levels 11–21: the optimal parsers `btopt`, `btultra`
  and `btultra2` (`zstd_opt.c`: all-matches binary tree, 3-byte hash for
  `minMatch` 3, adaptive price model, forward pricing and backward trace,
  btultra2's statistics-seeding first pass), the post-block splitter
  (`ZSTD_compressBlock_splitBlock` with its size estimates and repcode
  resolution) and optimal Huffman depth from `btultra` on. Byte-identical to
  `ZSTD_compress2()`: the goldens grow to 1941 frames (levels 11–21 without
  the checksum variant on inputs up to 600 KB, plus 14 single-level cases).
  Level 22 is `error.LevelUnsupported` (long-distance matching above 64 MB is
  not ported; `max_level` was 10). A 101-mutation sweep added 14 corpus
  cases; 33 mutations survive with reasons in SPEC.md, 13 of them reachable
  equalities no seed search hit. The golden recipe now reads the covered set
  from `dump_corpus.zig`'s manifest, and `tools/zref.c` can force a strategy.
- **2026-09-22** — Levels 9–10: the `btlazy2` strategy (`zstd_lazy.c`'s
  lazily sorted binary tree, "DUBT", under the existing lazy parser).
  Byte-identical to `ZSTD_compress2()`: the goldens grow to 1344 frames
  (56 inputs × 12 levels × checksum on/off). Levels 11+ remain
  `error.LevelUnsupported` (level 11 is `btopt` for inputs up to 16 KB).
  A 35-mutation sweep added 4 corpus cases; 15 mutations survive with
  reasons in SPEC.md (11 unreachable until levels 11–15 run `btlazy2` on
  larger inputs, 4 equivalent).
- **2026-09-22** — Levels 4–8: the `greedy`, `lazy` and `lazy2` strategies
  (`zstd_lazy.c`: hash-chain and row-based match finders, one lazy parser),
  the priced choice between predefined, repeated and new sequence tables, and
  libzstd's full level tables. Still byte-identical to `ZSTD_compress2()`:
  the goldens grow to 1040 frames (52 inputs × 10 levels × checksum on/off).
  Levels 9+ remain `error.LevelUnsupported` (level 9 is `btlazy2` for inputs
  up to 16 KB). A 43-mutation sweep of the new code added 12 corpus cases; 9
  mutations survive with reasons in SPEC.md, one of them (the 2048-sequence
  pricing switch) a real gap.
- **2026-09-22** — New module: a Zstandard compressor for levels 1–3 and the
  negative levels, translated from libzstd 1.5.7 (`fast`/`dfast`, frame and
  block driver, pre-splitter, Huffman and FSE encoders), whose frames are
  byte-identical to `ZSTD_compress2()`. Anchored externally: 400 golden frames
  (40 generated inputs × 5 levels × checksum on/off) must match libzstd's
  length and SHA-256, regenerated by `tools/gen-goldens.sh` from the pinned
  tag. A 32-mutation sweep drove the corpus: 16 cases exist because a
  deliberate mutation survived without them; 9 mutations still survive, each
  with its reason in SPEC.md (one, a sequence-table threshold at equality, is
  a real gap).
