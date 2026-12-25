# zipstream — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **Fix, BEHAVIOURAL:** a cancel of the calling task is no longer lost. A file read or size `FileSource` gave up on (`Archive.init`, `next`, entry reads), and in `extractAll` and `addTree` a canceled read or write, still end in `error.ReadFailed` / `WriteFailed` / `ZipBadCentralDirectory`, and the request now stays pending (`io.recancel`): the next cancelation point gives `error.Canceled`. `extractAll` removes the partial entry then too. Reads since release `2026-08-14`, `extractAll` since `2026-11-02`.
- **2026-12-25** — **BEHAVIOURAL:** `FileSource.init` (and so `Archive.init` / `initOpts`) answers `error.ReadFailed` when the file's size cannot be read; it answered `error.ZipBadCentralDirectory`, a damaged archive.
- **2026-12-25** — **SECURITY, BEHAVIOURAL:** `extractAll` no longer follows a symlinked directory (on Windows also a junction) below the destination. With `dest/sub -> /elsewhere` already there, an entry `sub/d/x` was written to `/elsewhere/d/x` (a link as the last directory of the name, `sub/x`, already failed with `NotDir`). Both are now refused with `ZipUnsafeSymlink`, for directory entries too and also when the link stays inside the destination. The walk goes by directory handles, so a link swapped in during the call is refused as well. `ExtractOptions.follow_parent_symlinks = true` restores the old behaviour; the destination itself may still be a symlink. An archive that creates a directory link (`symlinks = .create`) and then writes below it is refused by the same rule.
- **2026-12-25** — **SECURITY:** `extractAll` with `overwrite = true` no longer writes through a symlink in the destination (it truncated the link's target, outside the directory). An existing name is deleted and created exclusively; a symlink entry now replaces an existing name too (was `PathAlreadyExists`). The new file has default permissions unless the entry's mode is restored.
- **2026-12-25** — **BEHAVIOURAL:** `ArchiveWriter.finish` refuses an archive comment containing `PK\x05\x06` with the new `Error.ZipCommentHasEndRecord`, before writing anything; an exhaustive `switch` over `zipstream.Error` needs the value.
- **2026-12-08** — **NO CONSUMER-VISIBLE CHANGE:** the WinZip AES-128/256 key schedule is built with `aesct` (new dependency) instead of std's `initEnc`, which on std's software AES backend (x86-64 without AES-NI/AVX, arm64 without the Crypto Extensions) indexes an S-box by the secret key bytes. Same contexts, same bytes.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 delta mutation run.
- **2026-11-21** — **CONSUMER-VISIBLE (additive):** Deflate64 (ZIP method 9) can be read: `deflate64_codec` and a built-in decoder (`src/deflate64.zig`, a 64 KiB window, distance codes 30-31, length code 285 = 3 + 16 extra bits), part of the default decoder set. An archive with such an entry used to list it and refuse it with `UnsupportedCompressionMethod`; it now opens (`-Dzipstream-builtin-decoders=false` keeps the old behaviour). Anchored by 7-Zip's output; no encoder.

- **2026-11-21** — **CONSUMER-VISIBLE (additive):** raw copy and append. `Archive.openRaw` / `RawReader` (an entry's compressed bytes as stored), `ArchiveWriter.addRaw(entry, reader)` and `copyEntry(archive, entry)` (copy an entry without recompression, metadata intact: AES with its vendor version, ZipCrypto layout, attributes, comment, extra, DOS time; skip or rename while copying to edit by rebuilding), `ArchiveWriter.initAppend(alloc, out, archive)` (the old central directory is carried over verbatim, new entries follow). `Archive.verify` (testzip: decode every entry, check every CRC and AES code; overlapping entries, quines, are reported) with `VerifyOptions` / `Problem`. New public fields `Entry.dos_date`, `Archive.cd_start` / `cd_end` / `cd_count` / `base`. **Behaviour change:** `ArchiveWriter.offset` now includes the end record and comment after `finish` (it stopped at the end of the central directory).

- **2026-11-20** — New: `ArchiveWriter.addTree(io, dir, AddTreeOptions)` (a directory tree as entries in name order, files streamed, mtime/mode from the tree, symlinks refused / stored / skipped; `TreeError.ZipIrregularFile`), `AddEntryOptions.align_stored` (stored data aligned to N bytes through a 0xD935 padding record in the local extra field, as `zipalign`; default 0 = off, output unchanged). The LZMA (method 14) entry header is read and written through `lzma.Lzma1Props.fromZipHeader` / `toZipHeader`; same bytes.
- **2026-11-20** — **Source-breaking (pub error set):** ADDED `Error.ZipTooManyEntries`, so an exhaustive `switch` over `zipstream.Error` needs the new value. ADDED `Archive.Options.max_entries` (default 0 = no limit, behaviour unchanged; a longer central directory is refused with the new error) and `Archive.Options.lzma_max_dict` / `CodecEntry.lzma_max_dict` (default 64 MiB, the lzma decoder's own default, so unchanged): the LZMA and XZ decoders' dictionary ceiling. Tests in `sweep_test.zig`.
- **2026-11-19** — **BEHAVIOUR CHANGE (Windows builds only):** `isSafeEntryName`, `extractAll` and `ArchiveWriter` now also refuse a `:` anywhere in a name (NTFS alternate data stream) and DOS device names (`CON`, `NUL`, `COM1`..`COM9`, ... with any extension, case-insensitive), as Go's `filepath.IsLocal` does on Windows. On POSIX builds nothing changes by default. New: `isSafeEntryNameOpts(name, SafeNameOptions)` and `ExtractOptions.windows_names` to apply the Windows rules on any host.
- **2026-11-10** — **NO CONSUMER-VISIBLE CHANGE** (Zig 0.17.1 migration): the mtime narrowing is `std.math.cast(u32, t)` again; the i64 → u64 → u32 detour was the Zig 0.17.0 `trunc nsw` workaround (ziglang/zig#37131, fixed in 0.17.1; `build.zig` now refuses older compilers).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private civil-calendar helpers (`daysFromCivil`, `civilFromDays`, `daysInMonth`, `isLeap`) are gone; `DosDateTime` uses `datefmt` (new dependency).
- **2026-11-02** — **New build option** `-Dzipstream-builtin-decoders` (default `true`; `-Dprofile=small` picks `false`): `false` leaves `Archive` with Store and Deflate and saves 315 KB in a read-only binary; other methods are refused with `UnsupportedCompressionMethod` unless plugged in through `Options.codecs`. Request from the build-tool consumer.
- **2026-11-02** — **Fixed** (size): reading no longer links any compressor. `Archive`'s fallback table named `zstd_codec` & co., whose `open_writer` pulled in the whole zstd, bzip2 and LZMA encoders; a read-only probe drops from 1.27 to 0.51 MB in ReleaseSmall and from 15.6 to 5.5 MB in ReleaseSafe. No API change. Request from the build-tool consumer.
- **2026-10-31** — **NO CONSUMER-VISIBLE CHANGE:** the LZMA/xz codec reader passes `.max_output = null`, so lzma's new 256 MiB default bomb guard does not override the entry cap zipstream already enforces (`max_entry`), as for bzip2.
- **2026-10-30** — **NO CONSUMER-VISIBLE CHANGE:** the bzip2 codec reader passes `.max_output = null`, so bzip2's new 256 MiB default bomb guard does not override the entry cap zipstream already enforces (`max_entry`, default 1 GiB).
- **2026-10-29** — **Behaviour change (security):** `extractAll` no longer restores setuid/setgid/sticky bits by default (Info-ZIP `unzip` semantics); `ExtractOptions.restore_special_bits = true` restores them. `extractAll` deletes a file it created when streaming or verification fails (CRC, AES authentication, `max_entry`) — with `overwrite = true` that includes a pre-existing file of that name, which was already truncated. **Behaviour change:** `AddEntryOptions.extra` is limited to 65487 bytes (was 65506; the AES and zip64 records did not fit, the u16 length overflowed). `addDirectory` / `addSymlink` ignore `encryption` (they wrote an unreadable entry). **New option:** `Archive.Options.zstd_window_log_max` (default 27 = unchanged) bounds the memory a zstd entry may claim per open entry (~2^N bytes) for untrusted archives; `CodecEntry.window_log_max` (defaulted). **Fixes (no-panic sweep + blind review, § GM):** zip64 locator offset near 2^64, `.custom` method without a codec, `addSymlink` over 4 GiB, `EntryReader.deinit` after a failed `open`, `force_zip64` without `allow_zip64` refused before writing, the up-front entry reservation capped at 4096 (a forged count reserved ~4× the file size), Unicode Path names over `max_path_bytes` → `ZipNameTooLong`, a local offset past the source → `ZipBadFileOffset` (was `ReadFailed` from `FileSource`). Writer misuse and a too-short deflate window are documented checked panics (were `assert`/`unreachable`).

- **2026-10-23** — **Fix (performance):** WinZip AES and ZipCrypto entries: `AesReader`/`ZipCryptoReader` refill their 4 KiB buffer on small reads. Before, once that buffer had been filled to its end (Zig 0.17 `defaultReadVec`), the deflate input's 1 KiB reads each became one `pread` plus a decrypt/HMAC call. Regression tests with a negative control. No API change.

- **2026-10-20** — LZMA (method 14, APPNOTE header, end-marker bit 1) and XZ (95) built in via the new
  `lzma` module: `lzma_codec`, `xz_codec`, `WriteMethod.lzma/.xz`. **API:** `Codec.open_reader` takes a
  `CodecEntry` (flags, uncompressed size), `Codec.write_flags` (bits a writer sets). New dep `lzma`.
- **2026-10-20** — bzip2 (method 12) built in: `bzip2_codec`, `WriteMethod.bzip2` (`codec_level` 1..9), read and write through the new `bzip2` module. New dep `bzip2`.
- **2026-10-20** — S2 batch. Reader: any positional `Source` (`initSource`, `MemorySource`, `FileSource`),
  independent entry cursors (concurrent/threaded reads), `Options.list_directories/codecs/legacy_names`,
  `Entry.comment/extra/flags/version_made_by/external_attributes/name_is_utf8/is_directory/aes/isSymlink/method`,
  Info-ZIP Unicode Path names, Zstandard, WinZip AES and ZipCrypto decryption (`EntryReader.open`,
  `.password`, `authFailed`), `EntryReader.deinit` (needed for codec methods), `extractAll`. Writer:
  zip64 (automatic, `force_zip64`, `allow_zip64`), streamed `beginEntry`/`endEntry` with a data
  descriptor, `.zstd`/`.custom` (`Codec`), AES-encrypted entries, comments, caller extra, `addDirectory`,
  `addSymlink`. **Behavioural:** the 65 535th entry now produces a zip64 archive instead of
  `ZipWriteTooLarge` (unless `allow_zip64 = false`); bit 11 is also set for a UTF-8 comment. New deps:
  `zstd`, `aes192`, `encoding`, `crc32`. Speed: hardware CRC-32, a whole-buffer refill in the source
  reader (std's default read did one `pread` per small field: central directory 4.0× → 0.3× Go).
- **2026-10-19** — **Fix (Zig 0.17.0 optimized builds only):** the UT extra field's mtime (`std.math.cast(u32, i64)`) was poison for 2038..2106 (2^31..2^32-1) because zig 0.17.0 lowers that cast to `trunc nsw`. Now narrowed non-negative i64 → u64 → u32. Same output as the Debug build.
- **2026-10-11** — **BEHAVIOURAL (fails where it delivered corrupted data):** a deflate entry whose
  stream ends inside a block at end of file aborted the process (std 0.16 `flate.Decompress` reaches
  `unreachable`); the decoder now reads exactly `compressed_size` bytes, then zeros (`PaddedInput`),
  and gets a clean `error.ReadFailed`. And the CRC-32 is now checked on the read that reaches the
  declared size, not only on the read after it: reading exactly `uncompressed_size` bytes of a corrupted
  member used to succeed. `EntryReader` grows by a 1 KiB input buffer.

- **2026-10-11** — docs: SPEC backlog records a SUSPECTED std 0.16 `flate.Decompress` overflow panic on a deflate stream that ends mid-block at end of archive (found in websocket's inflate fuzzing); unverified here.
- **2026-10-09** — tests: deterministic fuzz driver `ZIPSTREAM_FUZZ` over the existing harnesses (`archive`, plus `mutated`: an `ArchiveWriter` archive, damaged, because random octets never form a walkable central directory).
- **2026-10-05** — **Fixes and behaviour changes** found by a Go archive/zip differential oracle
  (`tools/go_oracle/`, replayed by `src/go_oracle.zig`, re-taken by `zig build interop-zipstream`;
  Info-ZIP unzip 6.0 as the tiebreaker). The central directory is now this module's own walk, not
  `std.zip.Iterator`: an entry with an unsupported method or the encryption flag is **listed** and
  refused when opened (`error.UnsupportedCompressionMethod`, new `error.ZipEncryptedEntry`, new
  `Entry.encrypted`) — before, one such member made the whole archive unreadable; a malformed extra
  field no longer refuses the archive (the SPEC already promised that); archives with a prepended stub
  whose offsets were not adjusted (self-extractors), disk numbers set, or an off directory size are
  read, as unzip and Go read them; an empty member name is listed (only a trailing '/' is a directory).
  A stored entry whose compressed and uncompressed sizes differ is refused when opened
  (`error.ZipBadCentralDirectory`); it was read to the uncompressed size, past the member. Times: the
  `UT` mtime is read as UNSIGNED 32-bit (2100 came back as 1963; Go, zipinfo and 7-Zip read it
  unsigned), NTFS (0x000a), PKWARE Unix (0x000d) and `UX` (0x5855) mtimes are read, the last time
  record wins; `ArchiveWriter` writes `UT` for 1970..2106 (it stopped at 2038). `ArchiveWriter` sets
  general-purpose bit 11 (UTF-8) for a non-ASCII UTF-8 name; without it Go flagged the name non-UTF-8
  and unzip showed it in code page 437. ASCII-only archives are byte-identical to before. A missing
  end record is `error.ZipNoEndRecord` (new member of `Error`, same name std used). Anchor grade
  MIXED → EXTERNAL. **Consumer note:** code that caught `UnsupportedCompressionMethod` (or std's
  `ZipEncryptionUnsupported`) from `Archive.init` to skip a whole archive now gets it from
  `EntryReader.init` for that one entry instead (the build-tool consumer `pipeline.zig` does the former).

- **2026-10-04** — **Tests:** mutation run (37 schemata mutants, 36 killed, 1 equivalent;
  7 new tests). Pins the central-directory pre-check's exact edge and its own errors (bad
  signature, unsupported method), backslash normalisation, the Unix-host rule for `mode`,
  the `UT` mtime flag, the bomb cap at exactly `max_output`, the deflate clamp to the
  declared size, `DosDateTime.toUnix` range and leap-year checks, the 65 535-entry writer
  limit and the writer's permission-bit mask. No code change.

- **2026-09-30** — **Entry modification time and Unix mode, write and read.** `AddEntryOptions.mtime`
  (Unix seconds → DOS fields + Info-ZIP `UT` extra field) and `.mode` (host Unix + `S_IFREG|mode`
  attributes); `Entry.mtime` / `Entry.mode` on read (`UT` preferred over the DOS fields); new
  `DosDateTime` (`fromUnix`, `toUnix`, `min`, `max`). ⚠ **Output bytes change:** without `mtime` the
  writer now stores 1980-01-01 00:00:00 instead of a zero date (which is not a valid date — every unzip
  tool showed garbage). Anything that pinned `ArchiveWriter` output byte-for-byte differs in four bytes
  per entry; the module's own golden was recaptured and re-verified with `unzip -t`/`zipinfo`. New
  anchors: a writer archive with `mtime`/`mode` checked by zipinfo and Python `zipfile`, and two
  Info-ZIP-made archives (DOS-only, and `UT` + `ux`) read back by this module (`src/mtime_test.zig`).

- **2026-09-07** — Fuzz reach: `fuzzArchiveInit`'s fuzzed half never ran. It opened
  `smith.bytes(&buf)` and then drew the length with `smith.valueRangeAtMost`, which
  returns the range MINIMUM once `bytes` has eaten the input, so the length was 0 — and
  with no corpus the one input the target ever ran was empty. Path 1 therefore wrote a
  ZERO-BYTE file for `Archive.init` to refuse, and path 2's mutation count
  `smith.valueRangeAtMost(u8, 0, 24)` was likewise 0, so it walked the PRISTINE archive
  with **not one octet mutated**, on every run. The F8 fix — "start from a real archive
  and apply a handful of random byte mutations" — was right about the shape and bought
  nothing, because the draw choosing the mutation count was collapsed. Both paths take
  the same thing (the octets of a zip file), so the harness now draws them byte-first in
  one `smith.slice` and the "mutated valid archive" idea moved into a corpus built from
  this module's own `ArchiveWriter`: the Store+Deflate archive as written, a corrupted
  member CRC, a corrupted deflate stream, a broken EOCD signature, a central-directory
  offset past the end of the file, a half-truncated archive, a bare 22-octet EOCD, and
  the empty file. ⚠ The F8 regression test used to drive the harness off 64 PRNG-filled
  buffers — a DIFFERENT input distribution from the one the `--fuzz` target replays,
  which is why it could not notice that the target itself ran a single empty input. It
  now measures the corpus the harness actually gets, and pins `EntryReader` openings at 6
  (three walkable archives, two members each).

- **2026-08-18** — Portability fix (`check-portable`), test-only: a corrupted-entry test
  allocated `a.alloc(u8, lying_entry.uncompressed_size)` directly; `uncompressed_size`
  stays `u64` in production deliberately (zip64 entries can legitimately exceed a 32-bit
  `usize` — that's what the real `entry.uncompressed_size > max_output` guard exists to
  reject before any real allocation happens), so it fails to compile as an allocation
  count on a 32-bit target. This test sets it to a small literal (`1 << 20`) itself a few
  lines up, so the value is always in-range here; added a documented `@intCast` rather
  than touching the field's production type. Compile-only, identical semantics — no new
  test. Verified: `zig build portable-zipstream` and `zig build test-zipstream
  --summary all` (32/32) both green.
- **2026-08-11** — Security re-audit, two further findings fixed, plus a doc correction.
  The delivered 1 GiB `default_max_output` ceiling was pinned by nothing — both
  bomb-cap tests passed `initMax` their own explicit values, so raising the shipped
  default was invisible; a test now asserts the literal. And `fuzzArchiveInit` called
  `Archive.init` then `deinit` without ever opening an `EntryReader`, so the CRC check,
  the output cap and the local-vs-central `data_off` computation were never fuzzed; the
  harness now reads every parsed entry and asserts it reached them. The README's design
  notes and SPEC's threat model, which still described the module as if the
  decompression-bomb cap and the CRC verification did not exist, were corrected — the cap
  is an absolute size cap, not a compression-ratio cap. Tests and docs only; no API or
  behaviour change.
- **2026-08-09** — **BEHAVIOURAL, not breaking** — members are integrity-checked on read.
  `Entry` carries `crc32`, taken from the central directory (the local header's copy is
  zero when the writer used a post-data data descriptor, as real streaming writers do), and
  `EntryReader.reader()` now accumulates a running CRC-32 over every decompressed byte and
  compares it at end-of-stream. A corrupted or tampered member that previously read to the
  end as valid data now fails. Because `std.Io.Reader`'s vtable has a fixed error set with
  no room for a dedicated variant, the failure surfaces as `error.ReadFailed`; the new
  `EntryReader.crcMismatch()` tells that apart from an underlying I/O failure.
- **2026-08-05** — The reader gained an external anchor: a real foreign-tool-produced
  `.xlsx` fixture is asserted against in-tree, and the tar/zipstream agreement with the
  system tools is frozen as captured bytes instead of being skipped when the tool is
  absent. Tests only.
- **2026-07-21** — **ZIP writing.** New `ArchiveWriter` (`init` / `addEntry` / `finish`)
  streaming to any `*std.Io.Writer`: Store and Deflate, CRC-32 per member, local header +
  data per entry, central directory and EOCD on `finish()`, headers written little-endian
  regardless of host byte order. Entry names on the write side go through the same
  `isSafeEntryName` guard as the read side (`error.ZipUnsafeEntryName`), and the classic
  32/16-bit ZIP fields are overflow-guarded (`error.ZipWriteTooLarge`) — the writer emits
  no zip64 records. Separately, zip64 on **read** was confirmed to work: Zig 0.16's
  `std.zip.Iterator` resolves the zip64 EOCD, locator and per-entry extra field to 64-bit
  before this module sees it, so the module's previously documented "no zip64" ceiling was
  stale and was corrected.
- **2026-07-21** — **BEHAVIOURAL, not breaking** — two extraction-safety audit findings
  fixed. Entry names were surfaced verbatim, so a consumer doing `create(entry.name)`
  inherited the classic zip-slip traversal; the extraction contract is now stated on the
  module and on `Entry.name`, and `isSafeEntryName` is offered as a ready predicate
  (it rejects empty names, absolute paths on either separator, Windows drive/UNC prefixes
  and any `..` segment). And the Deflate path had no output bound at all, unlike the Store
  path — a decompression bomb could expand without limit; `EntryReader.initMax` now refuses
  an entry whose declared uncompressed size exceeds the caller's cap
  (`error.ZipEntryTooLarge`) and clamps the running output, with `EntryReader.init`
  delegating at the new `default_max_output` of 1 GiB.
- **2026-07-19** — Security audit (CRIT). `std.zip.Iterator.next` advances by
  `46 + filename_len + extra_len + comment_len` evaluated in `u16`, which a
  central-directory header with `filename_len >= 65490` overflows — a panic in
  Debug/ReleaseSafe, a silent misparse in ReleaseFast — and it was reachable straight
  through `Archive.init` on an untrusted archive, before this module's own name-length
  guard. `Archive.init` now walks the central directory itself in `u64` arithmetic first
  and rejects any header whose advance would exceed `u16` with
  `error.ZipBadCentralDirectory`, so the overflow can never be reached. The audit raised
  six findings in total and all six were fixed; the other five are the entries above.
- **2026-07-09** — New module: streaming ZIP reader, lifted from a sibling project. Walks
  the central directory once and exposes each member as an on-demand reader over its
  decompressed bytes, so a consumer's memory ceiling is O(one decompression window)
  regardless of archive or entry size; the local file header is read directly to locate the
  data, which sidesteps the central-vs-local `version_needed` mismatch some writers emit.
  Store and Deflate only — any other method is `error.UnsupportedCompressionMethod`.
  Documented ceiling at this point: no zip64, no encrypted entries, no other compression
  methods, and read-only (no ZIP writing).
