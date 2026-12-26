# lzma

LZMA1, LZMA2 and the `.xz` and `.lzma` containers in pure Zig: a **compressor that emits, byte for
byte, what liblzma 5.8.5 (XZ Utils) emits** at the same preset, in all four framings, and a
**streaming decompressor** with a dictionary cap, an output cap and typed errors. It is what ZIP
method 14 (LZMA) and method 95 (XZ) carry.

- **Model after:** XZ Utils liblzma 5.8.5 (0BSD). **Platform:** any. **Role:** codec.
  **Concurrency:** reentrant (every `Encoder` / `Decoder` is its own state). **Deps:** none
  (std-only, pure Zig — no C, no libc).
- **Memory:** decoding holds the dictionary (what the header asks for, rounded up to 16 bytes; at
  most `max_dict`, 64 MiB by default, and never more than the output can fill) plus about 30 KB of
  model. Encoding is liblzma's: about `1.5 x dict` of window plus the match finder's tables
  (preset 1: 9 MiB, 3: 32 MiB, 6: 94 MiB, 9: 674 MiB — the numbers of `xz -v`).

Provenance: the encoder (window, match finders, range encoder, fast and optimal parsers, LZMA2
chunker, presets) is a translation of liblzma 5.8.5 (0BSD), decision for decision; the decoder is
written from the format and checked against liblzma — see [NOTICE](NOTICE) for the file map and the
licence, and [SPEC.md](SPEC.md) for the formats, the parity claim and its evidence.

## Decompress

```zig
const lzma = @import("lzma");

// A slice: every stream in it, concatenated ones too. Caller owns the result.
const plain = try lzma.decompress(gpa, compressed, .xz, .{ .max_output = 64 << 20, .max_dict = 16 << 20 });
defer gpa.free(plain);

// From a std.Io.Reader (its buffer must be non-empty) to a std.Io.Writer:
_ = try lzma.decompressStream(gpa, &reader, &writer, .lzma_alone, .{});

// As a pull std.Io.Reader:
var r = try lzma.DecompressReader.init(gpa, &reader, &buf, .xz, .{});
defer r.deinit();
while (try r.reader.takeDelimiter('\n')) |line| { ... }
```

`Format` says what the bytes are: `.xz`; `.lzma_alone` (the 13-byte-header `.lzma` file);
`.{ .lzma1 = .{ .props, .uncompressed_size, .allow_eopm } }` (raw LZMA1, the properties out of band —
ZIP method 14: `Lzma1Props.fromZipHeader` reads the entry's 9-byte header (`toZipHeader` writes it), the size is
the entry's, `allow_eopm` is general-purpose bit 1); `.{ .lzma2 = .{ .dict_size } }` (raw LZMA2
chunks to the `0x00` end byte).

`xz` support: concatenated streams and stream padding, block header sizes (present or not), block
padding, the index checked against the blocks, CRC-32, CRC-64 and SHA-256 checks verified.
BCJ (x86, PowerPC, IA-64, ARM, ARM Thumb, SPARC, ARM64, RISC-V) and delta filter chains are decoded. Refused by name, not
misread: check types other than those four (`error.UnsupportedCheck`).

**Preset dictionary** (raw framings only): `DecodeOptions.preset_dict` is the history the encoder was given as
`LzmaOptions.preset_dict`, liblzma's `preset_dict`; the last `dict_size` bytes of it are used. Raw LZMA2 then takes a first
chunk that does not reset the dictionary (one that does drops the preset, as liblzma's decoder does). `.xz` and `.lzma` cannot
store it: `error.PresetDictUnsupported`.

A failure is a typed `DecodeError` (`BadMagic`, `BadHeader`, `BadFooter`, `BadIndex`,
`UnsupportedFilter`, `UnsupportedCheck`, `PresetDictUnsupported`, `DictTooLarge`, `CorruptData`, `CheckMismatch`,
`TruncatedInput`, `TrailingData`, `OutputTooLarge`, `ReadFailed`, `OutOfMemory`); the decoder
never panics on any input and stays failed after its first error. `max_dict` is the guard against
a hostile header (the dictionary is allocated before decoding); `max_output` stops a bomb one byte
over.

## Compress

```zig
// xz's preset 6, one .xz block with a CRC-64:
const z = try lzma.compress(gpa, input, .xz, .{});

// A streaming writer, preset 9 extreme, SHA-256 check:
var sw = try lzma.StreamWriter.init(gpa, &out_writer, &buf, .xz, .{
    .lzma = lzma.preset(9, true),
    .check = .sha256,
});
defer sw.deinit();
try sw.writer.print("{d}\n", .{42});
try sw.finish();

// ZIP method 14: the 9 header bytes (`Lzma1Props.toZipHeader`), then raw LZMA1 with an end marker.
var o = lzma.preset(6, false);
const raw = try lzma.compress(gpa, input, .lzma1, .{ .lzma = o });
```

`preset(level, extreme)` returns liblzma's options for `-0` ... `-9` / `-9e`; every field
(`lc`, `lp`, `pb`, `dict_size`, `mode`, `mf`, `nice_len`, `depth`) can be changed after. The
output depends on the input and the options only, not on how the input was cut into writes.
`compressInto` writes into a buffer (`compressBound(n)` bytes always fit). `EncodeFormat` is `.xz`
(by default one LZMA2 block, sizes unknown in the block header — what `xz -T1` and Python's `lzma` write; `EncodeOptions`
also takes `filters` (BCJ / delta, `xz --x86 ...`), `block_size` (`xz --block-size`) and `threads` (`xz -T`, in `compress` /
`compressInto`, with the blocks compressed in parallel; `gpa` must be thread-safe; `threads = 0` counts the CPUs of the
affinity mask and does not read a cgroup's `cpu.max` or `memory.max`, so in a limited container pass the number)),
`.lzma_alone`, `.lzma1` (no header; an end marker unless `end_marker = false`) or `.lzma2`.

**RISC-V** is a filter like the others: `.filters = &.{.{ .riscv = .{ .start_offset = 0 } }}` is `xz --riscv`
(filter id 0x0B; the start offset must be even).

**Preset dictionary** (raw LZMA1 and LZMA2 only; `.xz` and `.lzma` give `error.PresetDictUnsupported` because their headers
cannot say it): `LzmaOptions.preset_dict` is up to the last window-buffer's worth of bytes that the data may refer to as if
they came first (liblzma's `preset_dict`, the same bytes); the decoder needs the same bytes in `DecodeOptions.preset_dict`.

```zig
var o = lzma.preset(6, false);
o.preset_dict = shared_history;
const raw = try lzma.compress(gpa, input, .lzma2, .{ .lzma = o });
const back = try lzma.decompress(gpa, raw, .{ .lzma2 = .{ .dict_size = o.dict_size } }, .{ .preset_dict = shared_history });
```

**Sync-flush** (`LZMA_SYNC_FLUSH`): `Encoder.syncFlush()` / `StreamWriter.syncFlush()` ends the current LZMA2 chunk so that
everything written so far decodes from the output produced so far; the stream goes on after it, and the bytes after a flush are
liblzma's as well. It costs ratio, and does not flush the output writer. Raw LZMA2 and `.xz` (the block stays open) only: LZMA1,
`.lzma` and a branch converter in front of LZMA2 give `error.FlushUnsupported` (delta is fine), as liblzma's options error does.

**Without the end marker** (raw LZMA1 only): `Options.end_marker = false` leaves it out, liblzma's `LZMA_FILTER_LZMA1EXT`; the
decoder then needs `uncompressed_size` (ZIP method 14 with flag bit 1 clear).

Run `zig build example-lzma` / `zig build run-example-lzma` for a complete round trip.
