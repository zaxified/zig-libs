# `zstd` verification instruments

Instruments that check this module against **libzstd itself**. They live
here and not in `src/` because they need a C compiler and a libzstd checkout,
which a module must never require (`CONVENTIONS.md` §9). None is wired into
`zig build`; run them by hand.

| file | kind (§9) | what it answers |
|---|---|---|
| `interop.zig` + `c_oracle/zoracle.c` | **differential oracle** (live, `zig build interop-zstd`) | The live re-take of the anchor (SPEC.md, *Anchoring*, "Live oracle"): builds the pinned checkout's `lib/` and `zoracle.c` with `zig cc` into `.zig-cache/interop-zstd/` (once per change of `zoracle.c`), then compares one-shot and streaming compression, decoding of valid and damaged frames in `zdec.c`'s three modes and zoracle's in-place one (mode 3: `ZSTD_decompressDCtx` over a `bound + ZSTD_decompressionMargin` buffer with the frames at its end), and dictionary training against libzstd on generated inputs (`--seed N`, `--scale N`, `--zstd-src DIR`, `--all` to print every mismatch). Mismatching damaged frames are written to `.zig-cache/interop-zstd/damaged/` for a repro with `zdec`. Exit 1 on any mismatch. |
| `gen-goldens.sh` + `dump_corpus.zig` | **recipe** for committed goldens | Writes `src/testdata/goldens.zig`: for every case in `src/testdata/corpus.zig`, level and checksum setting, the length and SHA-256 of the frame libzstd emits; `src/testdata/stream_goldens.zig`, the same for every `corpus.stream_cases` schedule through `zstream`; `src/testdata/param_goldens.zig`, for every `corpus.param_cases` entry with its advanced parameters through `zref`; `src/testdata/cdict_goldens.zig`, for every `corpus.dict_cases` entry through `zref` or `zstream` with its dictionary (both decode each frame back with it; exit 8 if that fails); `src/testdata/mt_goldens.zig`, for every `corpus.mt_cases` entry with `nbWorkers` = `corpus.mt_golden_workers`, refusing if 1 worker gives other bytes; and `src/testdata/seq_goldens.zig`, for every `corpus.seq_cases` entry through `zseq` (the sequences it reads are `testdata/seqgen.zig`'s, which `dump_corpus.zig` writes as `seq-<case>.seq`), the output's length and SHA-256 or libzstd's error; `src/testdata/room_goldens.zig`, for every `corpus.room_cases` entry the least destination capacity `zref` succeeds in (bisected; one byte less must be `dstSize_tooSmall`) and the frame written there; and `src/testdata/cparams_goldens.zig`, `zparams`' answers to `corpus.cparamsSample`'s 100 000 queries (count, SHA-256, the first 64 in full). `zref` and `zstream` are built with `ZSTD_MULTITHREAD` from the library sources (the static library is single-threaded by default); with `nbWorkers` 0 they are the single-threaded library. |
| `gen-dict-testdata.sh` | **recipe** for committed goldens | Writes `src/testdata/dict_kats.zig`: a raw-content dictionary, two zstd-format ones (`ZDICT_trainFromBuffer`, different dictionary IDs), one of the latter truncated inside its entropy tables, and a few frames `ZSTD_compress_usingDict` emits with them — a one-off, small fixture (SPEC.md, § Dictionaries), not a growing table; see the comment at its top before adding cases here instead of to a `corpus.zig`-style table. |
| `zstream.c` | **differential oracle** (streaming) | Compresses any file with `ZSTD_compressStream2` following a call schedule (`p` pledge, `w` window log, `o` output buffer size, `c`/`f`/`e` continue/flush/end with the next N bytes -- tokens after an `e` make the next frame, `L` the compression level set at that point, `x` frequent overflow correction, `name=value` an advanced parameter by libzstd's name); `stream_test.zig` parses the same schedules. The recipe uses it for `src/testdata/stream_goldens.zig` and builds it a second time as `zstream-ocf`. |
| `zseq.c` | **differential oracle** (sequence-level API) | Runs libzstd's `ZSTD_generateSequences`, `ZSTD_mergeBlockDelimiters`, `ZSTD_compressSequences`, `ZSTD_compressSequencesAndLiterals`, or `ZSTD_compress2` / `ZSTD_compressStream2` with an example sequence producer registered (`seq_test.zig`'s `ExampleProducer` is the same function, mode bits included), on any file, with a sequence file (16 bytes per `ZSTD_Sequence`, little-endian), `zref`'s `name=value` parameters plus the four sequence parameters, a destination capacity and a dictionary; writes the output or prints `ERR <ZSTD_getErrorName>`. Built like `zref` (multithreaded, for `nbWorkers`). |
| `zdec.c` | **differential oracle** (decoder) | Decompresses any file with libzstd — mode 0 one-shot `ZSTD_decompressDCtx` (or, with a `legacy:` dict-spec, `ZSTD_decompress_usingDict`) into `ZSTD_decompressBound` bytes (the capacity `Decompressor` gets from the same query), mode 1 streaming with window log max 31, whole input at once (libzstd then takes its single-pass shortcut), mode 2 streaming one input byte per call into a 997-byte output buffer (no shortcut: the plan `DecompressStream` is compared under) — and prints `OK <size> <fnv1a64>` or `ERR <ZSTD_ErrorCode>`, so a run of both decoders over valid and damaged frames compares output, acceptance and error class. Zero or more trailing `dict-spec` arguments (`TYPE:PATH`, `TYPE` one of `auto`/`raw`/`full`/`prefix`/`legacy` — see the file's own header comment) exercise `ZSTD_DCtx_refDDict`/`refPrefix`/`ZSTD_d_refMultipleDDicts`/the undigested path; `mbs:N` sets `ZSTD_d_maxBlockSize`, and `bufs:1` prints the stream's buffer bytes (`ZSTD_sizeof_DStream` less the context) before the verdict. With a repetition count (and no dict-spec) it times the decode alone. Pair it with libzstd's own `tests/decodecorpus` (`make -C "$R/tests" decodecorpus`), which writes random valid frames that reach every decoder path, and their contents. |
| `gen-mbs-kats.sh` | **recipe** for committed goldens | Writes `src/testdata/mbs_kats.zig`: frames `zref` makes of corpus inputs with `ZSTD_c_maxBlockSize`, decoded by `zdec` under every `ZSTD_d_maxBlockSize` of a grid one-shot, streamed whole and one byte at a time -- libzstd's verdict and the stream's buffer bytes, which `dctx_test.zig` checks this decoder against (the frames it makes with this module's compressor, their length and FNV-1a pinned). |
| `zseekable.c` | **differential oracle** (seekable format) | libzstd's `contrib/seekable_format` driven by a call schedule (`c`), a ranged read (`d`, from memory or a file, twice so the second continues) and the seek table (`t`); the recipe below uses `c`, and `seekable_test.zig`'s verdicts on damaged tables were confirmed with `d`. |
| `gen-seekable-goldens.sh` | **recipe** for committed goldens | Builds `zseekable.c` against the pinned checkout and writes `src/testdata/seekable_goldens.zig` (length and SHA-256 per corpus case, level, checksum flag, frame size and schedule), checking each stream also decodes with the plain `zstd -d`. |
| `crafted-frames.py` | **recipe** for committed goldens | Writes the frames no encoder writes that `decoder_test.zig` ("frames no encoder writes ...") builds itself byte by byte -- 4 Huffman streams of exactly 6 literals (X1, and X2 through a treeless block), RLE tables of the largest literal- and match-length codes, 0x7EFF / 0x7F00 / 0x7F01 sequences, and a frame opening on a dictionary's repeat offsets (`dict_reps`, with the patched dictionary `decoder_dict_test.zig` builds) -- and prints each frame's FNV-1a, which the test's builder must match; `zdec` (modes 0, 1, 2) over them gives libzstd's output the test pins. |
| `zreuse.c` | **differential oracle** (context reuse) | Compresses random slices of a file at random levels and parameters, one-shot and streaming, on a reused `ZSTD_CCtx` and on a fresh one, and reports any frame that differs. The golden tests run every frame through one reused context against fresh-context goldens, which is sound only while libzstd answers "no difference" (SPEC.md, *Contexts*: 1 960 frames, none, on v1.6.0); re-run it when the pinned version changes. |
| `gen-dict-goldens.sh` + `dump_samples.zig` | **recipe** for committed goldens | Writes `src/testdata/dict_goldens.zig`: for every run in `src/testdata/dict_samples.zig` (`runs`: a sample set, cover or fastCover, capacity, k, d, f, accel, split point), the length and SHA-256 of the dictionary content libzstd's trainer picks before finalization and its small-corpus verdict, or the error it refuses with -- through `ztrain`; and `src/testdata/dict_final_goldens.zig`: for every `final_runs` entry, the finished dictionary libzstd's finalizer, trainers, optimizers or `COVER_selectDict` give -- through `zfinal`. |
| `ztrain.c` | **differential oracle** (dictionary training) | The content libzstd's cover or fastCover trainer places in the dictionary buffer before `ZDICT_finalizeDictionary` (`OK <size> <small corpus 0|1>`, the content to a file) or `ERR <ZSTD_ErrorCode>`, for any sample set (u32 count, u32 sizes, samples) and parameters. The public trainers finalize, and finalization drops the content's tail to make room for the header, so `ztrain` `#include`s `cover.c` or `fastcover.c` and calls their internal steps in `ZDICT_trainFromBuffer_*`'s order; a split point below 1 gives the candidate `ZDICT_optimizeTrainFromBuffer_*` builds for that (k, d). Checked against the public trainers: the finalized dictionaries carry the same content's kept head. Built twice (`ztrain-cover`, `ztrain-fastcover`): `cover.h` has no include guard. |
| `zfinal.c` | **differential oracle** (finished dictionaries) | Runs libzstd's public dictBuilder API on a sample set (`ztrain.c`'s format): `ZDICT_finalizeDictionary`, `ZDICT_addEntropyTablesFromBuffer`, `ZDICT_trainFromBuffer_cover` / `_fastCover`, the two optimizers (single-threaded), `ZDICT_trainFromBuffer`, and `COVER_selectDict` (the optimizers' scorer, with shrinking, which no public trainer reaches); writes the dictionary and prints `OK <size> <header size> <a> <b>` (the optimizers' k and d, or the selection's total) or `ERR <ZSTD_ErrorCode>`. `gen-dict-goldens.sh` uses it for `src/testdata/dict_final_goldens.zig` (`dict_samples.final_runs`). Links `libzstd.a`. |
| `zparams.c` | **differential oracle** (parameter queries) | Answers `ZSTD_adjustCParams` (`a w c h s m t strategy srcSize dictSize`) and `ZSTD_getCParams` (`g level srcSize dictSize`) queries from stdin, one `windowLog chainLog hashLog searchLog minMatch targetLength strategy` line each -- `zstd.adjustCParams` / `zstd.getCParams`. Links `libzstd.a`. |
| `zdtrain.c` | **recipe** (dictionaries) | Trains a zstd dictionary with `ZDICT_trainFromBuffer` (fastCover, one thread: deterministic) on sample files; `gen-goldens.sh` uses it for the committed `src/testdata/*.zdict` that `dict_test.zig` embeds, on the samples `dump_corpus.zig` writes (`corpus.train_sets`). |
| `gen-room-sweep-goldens.sh` | **recipe** for committed goldens | Builds `zroom.c` from the pinned sources and writes `src/testdata/room_sweep_goldens.zig`: for each run listed in the script (block API, buffer-less API, `ZSTD_compressSequences`; small generated inputs), zroom's command line and the SHA-256 of its per-capacity lines; refuses a run that hits any libzstd error but `dstSize_tooSmall`. `room_sweep_test.zig` writes the same lines. |
| `gen-entropy-kats.sh` | **recipe** for committed KATs | Builds `zentropy.c` from the pinned sources and writes `src/testdata/entropy_kats.zig` from the fixed requests listed in the script (each with the branch it reaches: every branch of `FSE_normalizeM2`, zero runs of 24+ in `FSE_writeNCount`, Huffman histograms where the optimal-depth search stops on a size that grew). `entropy_kat_test.zig` pins `fse.zig` and `huf.zig` against them. |
| `zentropy.c` | **recipe instrument** (entropy-table builders) | Per stdin request: `FSE_normalizeCount` and `FSE_writeNCount` at every capacity from 0 up (the least it accepts, the bytes there and with ample room), or `HUF_optimalTableLog` (with or without `HUF_flags_optimalDepth`), `HUF_buildCTable_wksp` and `HUF_writeCTable_wksp` likewise. At its least room `HUF_writeCTable` writes raw weights where ample room codes them with FSE (the FSE payload needs 8 bytes of slack). |
| `gen-opt-goldens.sh`, `dump_opt.zig` | **recipe** for committed goldens | Writes `src/testdata/opt_goldens.zig` and the dictionary `zd-bytes.zdict`: `dump_opt.zig` writes the inputs of `src/testdata/opt_inputs.zig` (built to reach single branches of the optimal parser), the raw dictionaries and the training samples; `zdtrain` trains the dictionary and `zref` compresses each case with its parameters. `opt_open_test.zig` compares length and SHA-256. |
| `gen-superblock-goldens.sh` | **recipe** for committed goldens | Builds `zref.c` from the pinned sources and writes `src/testdata/superblock_goldens.zig`: one-shot `ZSTD_compress2` with `targetCBlockSize=1340,maxBlockSize=1024` on generated inputs whose 1024-byte blocks alternate between text and noise of 64 high byte values (the layout strings in the script), at levels 1, 3 and 7; the frame's length and SHA-256, after checking that it holds a compressed block whose sequences section says 0 (a superblock without a sequence). `emut2_test.zig` makes the same inputs and compares. |
| `zchunks.c` | **differential oracle** (buffer-less) | Drives libzstd's buffer-less API: one dictionary and layout of parameters, then `ZSTD_compressContinue` or `ZSTD_compressBlock` for every `offset:length` of one arena file, so segments, windows and repeat offsets can be laid out at will. |
| `gen-chunk-goldens.sh`, `dump_chunks.zig` | **recipe** for committed goldens | Writes `src/testdata/chunk_goldens.zig` for the cases of `src/testdata/chunk_cases.zig`: `dump_chunks.zig` writes the same inputs `chunk_test.zig` builds, `zchunks.c` and `zstream.c` (both also built with frequent overflow correction) compress them with the pinned sources, and the length and SHA-256 of each output are recorded. |
| `zroom.c` | **recipe instrument** (every destination capacity) | For capacities 0..maxcap, one line each: `ZSTD_compressBlock` after `ZSTD_compressBegin`, or `ZSTD_compressEnd` (after an optional `ZSTD_compressContinue` of the first half into ample room), or `ZSTD_compressSequences` with explicit block delimiters; prints the bytes written or `err dstSize_tooSmall`. Makes its own inputs (zeros, a text pattern, xorshift32). Below 18 bytes `ZSTD_compressSequences` is not called: libzstd 1.6.0 ignores `ZSTD_writeFrameHeader`'s error there and goes on at a wild position (the module refuses the room). |
| `gen-codec-open-goldens.sh` | **recipe** for committed goldens | Builds `zcodec.c` (which includes libzstd's `zstd_compress.c` to reach its static functions) from the pinned sources and writes `src/testdata/codec_open_goldens.zig` from `codec-open-specs.txt`: synthetic sequence stores (grammar in `codec_open_test.zig`) run through `ZSTD_compressSuperBlock` and `ZSTD_deriveBlockSplits`, as `ret:hash` per store; refuses a case in which libzstd writes past the capacity it was given. `zcodec params` and `zcodec unit` print the values pinned inline in the same test file. |
| `gen-copy-goldens.sh` | **recipe** for committed goldens | Builds `zcopy.c` from the pinned sources, dumps the corpus inputs and dictionaries (`dump_corpus.zig`), and writes `src/testdata/copy_goldens.zig`: for each call plan listed in the script, the length and SHA-256 of the two copies' frames and the original's, or the error a call failed with (in the module's names), and what `ZSTD_copyCCtx` says of the used original. |
| `zcopy.c` | **differential oracle** (buffer-less API, `ZSTD_copyCCtx`) | Begins a context with `ZSTD_compressBegin_usingDict`, `_advanced` (with `ZSTD_getCParams` or explicit parameters), `_usingCDict_advanced` or `_usingCDict` -- or leaves it begun by a `ZSTD_compress2` with given parameters refused for room on its header (mode `F`) -- optionally with the input right behind the dictionary in one buffer, copies it twice into one new context with `ZSTD_copyCCtx` and a pledged size, compresses the input in N equal pieces (`ZSTD_compressContinue`, `ZSTD_compressEnd`) on each copy and then on the original, into a given capacity; writes `<prefix>.copy1`, `.copy2`, `.orig` or prints `<frame> error <ZSTD_getErrorName>`. `copy_test.zig` replays the same plans. |
| `zref.c` | **differential oracle** | Compresses any file the way this module does (one-shot `ZSTD_compress2`, content size on, optional checksum), so any input can be compared, not only the corpus. Optional arguments: the strategy (`ZSTD_c_strategy`), LDM by hand, the window log (`ZSTD_c_windowLog`), a `name=value` list of any advanced parameter (`zstd.Advanced`), a dictionary, and the destination capacity (default `ZSTD_compressBound`; an exactly sized buffer, exit 5 with libzstd's error name on stderr when the frame does not fit). Built a second time with `-DZSTD_WINDOW_OVERFLOW_CORRECT_FREQUENTLY=1` (`zref-ocf`), it is the reference for frequent index-overflow correction. |

## The reference they need

    R=.zig-cache/zstd-ref            # disposable: the recipe re-clones it
    git clone --depth 1 --branch v1.6.0 https://github.com/facebook/zstd.git "$R"
    make -C "$R/lib" libzstd.a
    cc -O2 -I "$R/lib" -o "$R/zref" modules/zstd/tools/zref.c "$R/lib/libzstd.a"
    # with nbWorkers (multithreaded), from the sources as gen-goldens.sh does:
    #   cc -O2 -DZSTD_MULTITHREAD -DZSTD_DISABLE_ASM -pthread -I "$R/lib" -I "$R/lib/common" \
    #       -o "$R/zref" modules/zstd/tools/zref.c $R/lib/{common,compress,decompress}/*.c
    cc -O2 -I "$R/lib" -o "$R/zdec" modules/zstd/tools/zdec.c "$R/lib/libzstd.a"
    cc -O2 -I "$R/lib" -o "$R/zreuse" modules/zstd/tools/zreuse.c "$R/lib/libzstd.a"
    "$R/zreuse" some-file 1 300 2 -7 22   # frames 300 diffs 0

The trainer oracle compiles from the sources, once per trainer:

    L="$R/lib/common/*.c $R/lib/compress/*.c $R/lib/dictBuilder/zdict.c $R/lib/dictBuilder/divsufsort.c"
    cc -O2 -I "$R/lib" -I "$R/lib/dictBuilder" -o "$R/ztrain-cover" modules/zstd/tools/ztrain.c $L "$R/lib/dictBuilder/fastcover.c"
    cc -O2 -DZTRAIN_FASTCOVER -I "$R/lib" -I "$R/lib/dictBuilder" -o "$R/ztrain-fastcover" modules/zstd/tools/ztrain.c $L "$R/lib/dictBuilder/cover.c"
    "$R/ztrain-fastcover" fastcover samples.bin content.bin 16384 200 8 20 1   # [f accel [splitPoint]]

and the finished-dictionary oracle against the static library:

    make -C "$R/lib" libzstd.a
    cc -O2 -I "$R/lib" -I "$R/lib/dictBuilder" -o "$R/zfinal" modules/zstd/tools/zfinal.c "$R/lib/libzstd.a" -lpthread
    "$R/zfinal" default samples.bin dict.bin 16384      # ZDICT_trainFromBuffer

Tag `v1.6.0` is commit `916e8e70b33317d469a41ee837e47317807815c8`;
`gen-goldens.sh` refuses any other checkout. Nothing is copied out of the tree
into the goldens except lengths and digests of libzstd's *output*.

⚠ **Compare against `ZSTD_compress2`, not the `zstd` CLI.** The CLI feeds the
library through its streaming API, which blocks the input differently (a
pre-split decision is taken on each 128 KB input buffer, not on the whole
input), so its frames legitimately differ from one-shot output. Measured on a
13.7 MB CSV at level 1: CLI 803 211 bytes, `ZSTD_compress2` 803 403.

## Regenerating the goldens

    ZSTD_REF=<dir> modules/zstd/tools/gen-goldens.sh   # default dir as above
    ZSTD_REF=<dir> modules/zstd/tools/gen-dict-goldens.sh   # training: dict_goldens.zig, dict_final_goldens.zig

The second is needed when `src/testdata/dict_samples.zig` changes (its sets
or runs; `dict_golden_test.zig` pins a digest of the sample files).

Needed when `src/testdata/corpus.zig` changes (a new case, or a generator
change — `golden_test.zig` pins a digest of all corpus inputs, so the latter
cannot happen silently). The recipe prints the row count; it must equal what
`corpus.covered` admits: cases × 12 levels (-5…10) × 2, plus the cases up to
600 KB × 11 levels (11–21) without checksum.

## Comparing an arbitrary file

    "$R/zref" <level> <checksum 0|1> in.bin ref.zst
    # and the same input through this module (e.g. a three-line main around
    # zstd.compressAlloc), then: cmp ref.zst ours.zst

The level table keeps some strategy/parameter pairs out of every level's
reach (`fast` never gets a window above 1 MB, `btopt` never the 8 MB window
of level 19). To reach one, force the strategy on both sides:

    "$R/zref" <level> 0 in.bin ref.zst 7          # 7 = btopt
    # module side: zstd.compress(..., .{ .level = L,
    #     .advanced = .{ .strategy = .btopt } })

libzstd then derives the parameters twice — once for the level's own
strategy, once for the forced one — and `params.getOverridden` does the
same; comparing against a single derivation gives false mismatches.

Long-distance matching switches itself on only at level 22 above 64 MB. To
reach it on a small input, switch it on by hand on both sides (strategy 0
keeps the level's own), at any level:

    "$R/zref" <level> 0 in.bin ref.zst 0 1        # ZSTD_c_enableLongDistanceMatching
    "$R/zref" <level> 0 in.bin ref.zst 0 0 0 enableLongDistanceMatching=1,ldmMinMatch=16
    # module side: .advanced = .{ .long_distance_matching = .enable, .ldm_min_match = 16 }

By hand, libzstd first resets the window log to 27 and only then shrinks it to
the input; `params.getOverridden` does the same. Keep `ldmHashRateLog` at or
below the (shrunk) window log unless `ldmHashLog` is set too: above it the
hash log wraps to 30 and both sides allocate an 8 GB table.

Index overflow correction happens by itself only once an index passes
`ZSTD_CURRENT_MAX` (3500 MiB). libzstd's fuzzing build corrects whenever it
safely can instead; `gen-goldens.sh` builds that variant from the sources as
`$R/zref-ocf`. With a small window set by hand it corrects many times on an
input of kilobytes:

    "$R/zref-ocf" <level> 0 in.bin ref.zst 0 0 12   # window log 12
    # module side: frame.compress(..., .{ .level = L, .checksum = false,
    #     .advanced = .{ .window_log = 12 }, .overflow_correct_frequently = true })

Any of libzstd's advanced parameters goes in as the last argument, by
libzstd's names, `name=value`, comma-separated (switches 0 auto, 1 enable,
2 disable; `-` for none) — the grammar of `corpus.param_cases`, which
`param_test.zig` reads into `zstd.Advanced`:

    "$R/zref" 5 0 in.bin ref.zst 0 0 0 "useRowMatchFinder=2,hashLog=12,maxBlockSize=4096"
    # module side: zstd.compress(..., .{ .level = 5, .advanced = .{
    #     .row_match_finder = .disable, .hash_log = 12, .max_block_size = 4096 } })

A correction only drops indices that have left the window, so the frame is
the same as without it: the test also reads `frame.Options.
overflow_corrections` to know the correction ran. The real threshold is
checked by comparing a > 3500 MiB input with plain `zref`.

## Comparing with a dictionary

`zref`'s ninth argument (and `zstream`'s sixth) is `<mode>:<content
type>:<file>`: the dictionary and how it is set — `load`
(`ZSTD_CCtx_loadDictionary_advanced`, the module's `.raw`), `cdict`
(`ZSTD_createCDict` at the level, `CDict.init`), `cdictadv`
(`ZSTD_createCDict_advanced2` with the level and the parameters,
`CDict.initAdvanced`), `prefix` (`ZSTD_CCtx_refPrefix_advanced`), and for
`zref` only `prefixadj` / `loadadj` (the input placed right after the
prefix / the loaded dictionary in memory), `cdictref` / `cdictrefadj`
(`ZSTD_createCDict_advanced2` by reference, `CDict.initReference`; the
input after it in memory), `usingdict` (`ZSTD_compress_usingDict`) and `usingcdict`
(`ZSTD_compress_usingCDict_advanced`, frame flags from the checksum
argument and `contentSizeFlag` / `dictIDFlag` in the parameters); content
type 0 auto, 1 raw, 2 full. The parameter names include `dictIDFlag`,
`forceAttachDict` (0 default, 1 attach, 2 copy, 3 load), `deterministicRefPrefix`
and `forceMaxWindow`:

    "$R/zref" 3 0 in.bin ref.zst 0 0 0 forceAttachDict=2 cdict:0:words.zdict
    # module side: var cd = try zstd.CDict.init(gpa, dict, 3);
    #   c.compress(..., .{ .level = 3, .advanced = .{ .force_attach_dict = .copy },
    #       .dictionary = .{ .cdict = &cd } })

Where libzstd attaches the dictionary (small inputs, unknown sizes) the
module refuses for now (`error.DictAttachUnsupported`); `forceAttachDict=2`
(copy) or `3` (load) reach the other paths at any size.

## Comparing a stream

    cc -O2 -I "$R/lib" -o "$R/zstream" modules/zstd/tools/zstream.c "$R/lib/libzstd.a"
    "$R/zstream" 3 0 in.bin ref.zst "w12,o100,c50000,f0,c*,e0"
    # module side: the same schedule through zstd.Stream (`run` in
    # src/stream_test.zig does exactly this), then: cmp ref.zst ours.zst

The bytes depend on the schedule, not only the input: where chunks end
(every block's worth of buffered input, every flush and the end), when the
input buffer (one window plus one block) wraps — the window log `w` makes
that happen within kilobytes — and whether the end finds the buffer empty
and room for `compressBound` of the rest in the output, in which case it is
compressed straight from the caller's input. The output buffer size `o`
matters only for that last condition.
