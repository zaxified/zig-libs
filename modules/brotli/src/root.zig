// SPDX-License-Identifier: MIT
//! brotli — pure-Zig Brotli (RFC 7932) decompressor + minimal encoder.
//!
//! Decoder: byte-exact RFC 7932 decompression (bit stream, meta-blocks,
//! simple + complex Huffman codes, block-type/count machinery, literal context
//! modeling, the postfix/direct/ring-buffer distance model, and the normative
//! static dictionary + transforms of Appendix A/B). Malformed input never
//! panics — it returns a typed `BrotliError`. Output is bounded by
//! `Options.max_output` (a decompression-bomb guard).
//!
//! Encoder: LZ77 backward references plus a per-meta-block Huffman code for
//! literals, insert-and-copy commands and distances, with a store-mode fallback
//! for anything that would not shrink. Roughly 2.8x on English text. Its output
//! is checked against the reference implementation (google/brotli), not only
//! against this module's own decoder: `tools/interop.zig` runs that comparison
//! live and freezes it into `src/testdata/`, which `interop_replay_test.zig`
//! replays with no python3 anywhere. See SPEC.md.

const std = @import("std");

// Had no `pub const meta` block at all before this line (checkCatalog's deps
// check has a documented exception for it, since it is zero-dep) -- pure
// compression/decompression over caller-owned buffers, no I/O, no syscalls,
// so the collection's baseline is the only real claim (CONVENTIONS.md §4).
pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Pure-Zig Brotli (RFC 7932) — byte-exact decompressor + a compressing encoder (LZ77 + Huffman, ~2.8x on text); the `Content-Encoding: br` companion to std gzip",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "RFC 7932 Brotli; encoder output checked against google/brotli",
    .deps = .{},
};

const decoder = @import("decoder.zig");
const encoder = @import("encoder.zig");

/// The interop corpus: the input shapes google/brotli has judged this
/// encoder's output on, the matrix of reference-produced streams the decoder
/// is judged on, and the frozen record of both. Public for exactly one reason:
/// `tools/interop.zig` is a separate program and cannot `@import` a path
/// inside this module, so the one shared table has to be reachable from the
/// module root. Nothing here is part of the compression API.
pub const interop_corpus = @import("interop_corpus.zig");

pub const BrotliError = @import("errors.zig").BrotliError;
pub const Options = decoder.Options;

/// Decompress a complete Brotli stream. Caller owns the returned slice.
pub const decompress = decoder.decompress;
/// Decompress into a caller's buffer (`OutputTooLarge` if it does not fit);
/// see `decoder.decompressInto`.
pub const decompressInto = decoder.decompressInto;

/// Decompress from a `std.Io.Reader` to a `std.Io.Writer`, holding only the
/// window — never the whole output. See `decoder.decompressStream`.
pub const decompressStream = decoder.decompressStream;
/// A pull `std.Io.Reader` over a stream's decompressed bytes: decodes as
/// reads need it, suspending mid-command. See `decoder.Decompressor`.
pub const Decompressor = decoder.Decompressor;

/// Read a serialized shared dictionary (RFC 9841 §5) for
/// `Options.shared_dictionary`; it refers to `bytes`. Decoder only.
pub const parseSharedDictionary = @import("shared_dictionary.zig").parse;
pub const SharedDictionary = decoder.SharedDictionary;
pub const StreamError = decoder.StreamError;

/// Compress `input` into a valid Brotli stream. Caller owns the returned slice.
/// Fails only on allocation: any block that will not compress is stored
/// verbatim, so the result is always a conformant `br` body.
pub const compress = encoder.compress;

/// `compress` with options: `effort` (`.q0`, `.q1`, `.q4`, `.q6`, `.q9`,
/// `.q11`: google/brotli's quality each stands in for) trades time for
/// ratio; every level emits a valid stream.
pub const compressWith = encoder.compressWith;
pub const CompressOptions = encoder.CompressOptions;
pub const Effort = encoder.Effort;
/// What the input is (google/brotli's `BROTLI_PARAM_MODE`; `.font` sets
/// NPOSTFIX/NDIRECT from `.q4`).
pub const Mode = encoder.Mode;
/// NPOSTFIX/NDIRECT for `CompressOptions.distance` (google/brotli's `BROTLI_PARAM_NPOSTFIX` / `BROTLI_PARAM_NDIRECT`).
pub const DistanceParams = encoder.DistanceParams;
/// `compressWith` into the caller's buffer (no output allocation);
/// `maxCompressedSize` bytes always suffice, else `error.OutputTooLarge`
/// only when the stream does not fit.
pub const compressInto = encoder.compressInto;
pub const CompressIntoError = encoder.CompressIntoError;
/// An encoder reused from call to call: `compressWith`'s bytes, its
/// tables and buffers kept (many small compressions; see `Compressor`).
pub const Compressor = encoder.Compressor;
/// Multithreaded compression of one stream: `parallel.compress(gpa, io,
/// input, opts, .{ .threads = n })` (rust-brotli's `compress_multi`); the
/// bytes do not depend on the worker count.
pub const parallel = @import("parallel.zig");
/// A raw prefix dictionary hashed once, for any number of compressions
/// (`CompressOptions.prepared_dictionary`, `StreamOptions`, `dcb`).
pub const PreparedDictionary = @import("prepared_dictionary.zig").PreparedDictionary;
/// The longest stream `compressWith` gives for `n` input bytes (exact:
/// incompressible input reaches it).
pub const maxCompressedSize = encoder.maxCompressedSize;
/// An upper bound of `compressWith`'s peak memory without input and output; see `encoder.estimatePeakMemory`.
pub const estimatePeakMemory = encoder.estimatePeakMemory;
pub const min_window_bits = encoder.min_window_bits;
pub const max_window_bits = encoder.max_window_bits;
pub const max_large_window_bits = encoder.max_large_window_bits;

/// A `std.Io.Writer` that compresses what is written to it into one stream:
/// `flush` makes everything so far decodable, `finish` ends the stream,
/// `reset` starts the next on the same tables. Without a flush, the bytes
/// `compressWith` gives with the same options. See `stream_writer.zig`.
pub const StreamWriter = stream_writer.StreamWriter;
pub const StreamOptions = stream_writer.StreamOptions;
const stream_writer = @import("stream_writer.zig");

/// `Content-Encoding: dcb` (RFC 9842): the 36-byte header (magic + SHA-256
/// of the dictionary) and a stream against that raw prefix dictionary —
/// `dcb.compress`, `dcb.decompress`, `dcb.header`, `dcb.stream`.
pub const dcb = @import("dcb.zig");

// ===========================================================================
// Tests
// ===========================================================================
const testing = std.testing;

test {
    // The reference implementation's own verdicts, replayed from committed
    // fixtures — no python3, no child process, no skip path. The live run that
    // produced them is `tools/interop.zig`.
    _ = @import("interop_replay_test.zig");
    _ = @import("stream_test.zig");
    // `const encoder = @import(..)` above is reached from non-test code only;
    // a file's own `test` blocks run only when a test block names the file.
    _ = @import("encoder.zig");
    _ = @import("stream_writer.zig");
    _ = @import("dcb.zig");
    _ = @import("parallel.zig");
    _ = @import("prepared_dictionary.zig");
    _ = @import("shared_dictionary.zig");
    _ = @import("crafted_test.zig");
    _ = @import("audit_decoder_test.zig");
    _ = @import("audit_encoder_test.zig");
    _ = @import("block_split.zig");
    _ = @import("greedy_split.zig");
    _ = @import("sweep_test.zig");
    _ = @import("dictionary_hash.zig");
}

fn expectDecodes(comptime name: []const u8) !void {
    const plain = @embedFile("testdata/" ++ name);
    const comp = @embedFile("testdata/" ++ name ++ ".compressed");
    const got = try decompress(testing.allocator, comp, .{});
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, plain, got);
}

test "decode: empty stream" {
    try expectDecodes("empty");
}

test "decode: single byte (x)" {
    try expectDecodes("x");
}

test "decode: short literals (xyzzy)" {
    try expectDecodes("xyzzy");
}

test "decode: simple LZ77 (10x10y)" {
    try expectDecodes("10x10y");
}

test "decode: run copy (64x)" {
    try expectDecodes("64x");
}

test "decode: static dictionary (quickfox)" {
    try expectDecodes("quickfox");
}

test "decode: dictionary + backward refs (quickfox_repeated)" {
    try expectDecodes("quickfox_repeated");
}

test "decode: classic (ukkonooa)" {
    try expectDecodes("ukkonooa");
}

test "decode: long run of zeros (zeros)" {
    try expectDecodes("zeros");
}

test "decode: zeros + dictionary (zerosukkanooa)" {
    try expectDecodes("zerosukkanooa");
}

test "decode: mixed text (monkey)" {
    try expectDecodes("monkey");
}

test "decode: large backward window (backward65536)" {
    try expectDecodes("backward65536");
}

test "decode: incompressible random (random_org_10k.bin)" {
    try expectDecodes("random_org_10k.bin");
}

test "decode: compressed-then-recompressed (compressed_file)" {
    try expectDecodes("compressed_file");
}

test "decode: UTF-8 text (cp852-utf8)" {
    try expectDecodes("cp852-utf8");
}

test "decode: UTF-16LE bytes (cp1251-utf16le)" {
    try expectDecodes("cp1251-utf16le");
}

test "decode: full English text, complex Huffman (alice29.txt)" {
    try expectDecodes("alice29.txt");
}

test "decode: output cap enforced (DoS guard)" {
    const comp = @embedFile("testdata/zeros.compressed");
    try testing.expectError(error.OutputTooLarge, decompress(testing.allocator, comp, .{ .max_output = 1000 }));
}

test "F3 regression: DEFAULT options bound output relative to input size, not just the 256 MiB absolute cap" {
    // Before the fix, `Options.max_output`'s default (256 MiB) was the ONLY
    // guard: a several-KB `br` body could legitimately cost up to 256 MiB
    // of RSS with the caller never having opted into anything but the
    // defaults (wave-2 audit finding `brotli` F3). This 14-byte stream
    // (produced independently by the reference `brotli` Python package --
    // `brotli.compress(b'\x00' * 4*1024*1024)` -- not this module's own
    // encoder) decompresses to 4 MiB of zeros, a ~300000x ratio. Under
    // completely default `Options{}` it must now be refused: 4 MiB is far
    // past both the 1 MiB floor and any reasonable ratio of a 14-byte input.
    const bomb = [_]u8{ 0x9b, 0xff, 0xff, 0x3f, 0xf8, 0x27, 0x00, 0xe2, 0xb1, 0x40, 0x20, 0xf7, 0xfe, 0x07 };
    try testing.expectError(error.OutputTooLarge, decompress(testing.allocator, &bomb, .{}));
    // Positive control: the same bytes DO decode correctly once a caller
    // deliberately opts out of the ratio guard too (raising `max_output`
    // alone is not enough -- `max_ratio`/`min_output_floor` are separate
    // knobs precisely so raising the absolute ceiling doesn't silently
    // also waive the ratio policy), so the rejection above is the
    // ratio/floor guard, not a decoder bug on this input.
    const out = try decompress(testing.allocator, &bomb, .{
        .max_output = 8 * 1024 * 1024,
        .min_output_floor = 8 * 1024 * 1024,
    });
    defer testing.allocator.free(out);
    try testing.expectEqual(@as(usize, 4 * 1024 * 1024), out.len);
    for (out) |b| try testing.expectEqual(@as(u8, 0), b);

    // Positive control: the guard does NOT fire for a legitimately small
    // decompressed size at a tiny ratio (the existing `zeros` fixture, 13
    // bytes -> 256 KiB, already exercised via `expectDecodes` elsewhere in
    // this file with default options -- this makes the "the floor rescues
    // it" reasoning explicit and pinned).
    const zeros_comp = @embedFile("testdata/zeros.compressed");
    const zeros_out = try decompress(testing.allocator, zeros_comp, .{});
    defer testing.allocator.free(zeros_out);
    try testing.expectEqual(@as(usize, 256 * 1024), zeros_out.len);
}

test "decode: truncated input errors, never panics" {
    const comp = @embedFile("testdata/alice29.txt.compressed");
    // A batch of truncations must all error cleanly (no panic, no crash).
    var len: usize = 0;
    while (len < comp.len) : (len += 97) {
        const r = decompress(testing.allocator, comp[0..len], .{});
        if (r) |ok| testing.allocator.free(ok) else |_| {}
    }
}

test "decode: hostile garbage errors, never panics" {
    var seed: u32 = 0x1234_5678;
    var i: usize = 0;
    while (i < 400) : (i += 1) {
        var buf: [64]u8 = undefined;
        for (&buf) |*b| {
            seed = seed *% 1664525 +% 1013904223;
            b.* = @truncate(seed >> 16);
        }
        const r = decompress(testing.allocator, &buf, .{ .max_output = 1 << 20 });
        if (r) |ok| testing.allocator.free(ok) else |_| {}
    }
}

test "decode: empty input is truncated error" {
    try testing.expectError(error.TruncatedInput, decompress(testing.allocator, "", .{}));
}

// --- W2-P07 (brotli F2): transform buffer sizing ---------------------------
// `transforms.transformWord` writes prefix + word + suffix into the caller's
// buffer with no internal bounds error path. It is safe in the decoder only
// because the buffer is large enough for the worst-case transform. That worst
// case is a property of the RFC 7932 pool + transform tables, so this test
// asserts, by brute force over every transform and every legal word length,
// that `transforms.maxOutputLen` really bounds the output — and that the
// decoder's buffer is sized from it. Undersize the buffer (revert the fix) and
// the writes run past the `dst` slice: a Debug/ReleaseSafe bounds panic here,
// a silent stack smash under ReleaseFast.
test "transform: maxOutputLen bounds every transform's output" {
    const transforms = @import("transforms.zig");
    const dict = @import("dictionary.zig");

    const cap = transforms.maxOutputLen(dict.max_word_length);
    // A guard region after the slice we hand to transformWord; if the bound is
    // wrong the writes spill into it (and, because we pass an exact-size slice,
    // trip the bounds check first).
    var backing: [512]u8 = undefined;
    const guard = 0xAA;

    var ti: usize = 0;
    while (ti < transforms.num_transforms) : (ti += 1) {
        var wlen: usize = dict.min_word_length;
        while (wlen <= dict.max_word_length) : (wlen += 1) {
            // A word made of letters so UPPERCASE_* transforms do real work.
            var word: [dict.max_word_length]u8 = undefined;
            for (word[0..wlen], 0..) |*b, i| b.* = @intCast('a' + (i % 26));

            @memset(&backing, guard);
            const out = transforms.transformWord(backing[0..cap], word[0..wlen], wlen, ti);
            try testing.expect(out <= cap);
            for (backing[cap..]) |b| try testing.expectEqual(@as(u8, guard), b);
        }
    }
}

// --- W2-P07 continued: end-to-end max-length transform ---------------------
// The `quickfox`/`ukkonooa` fixtures already exercise the dictionary path; this
// pins that the maximum-output transform decodes correctly through the resized
// buffer. (See the transform unit test above for the biting invariant.)
test "decode: dictionary transforms decode correctly (regression corpus)" {
    try expectDecodes("quickfox");
    try expectDecodes("zerosukkanooa");
}

// --- W2-P07: F4 was NOT a defect — parity with google/brotli ---------------
// F4 suspected a non-terminating / zero-progress loop from a dictionary
// reference whose transform yields zero output (`transformWord` returns 0),
// which the guard at decoder.zig only rejects for `distance <= 120`. A zeroing
// transform (OMIT_* >= word length) has transform index >= 34, so its address
// is >= 34*2^shift and the distance is always >> 120 — the guard can never fire
// for a genuine zero-output word, so such a reference is accepted. The stream
// below is hand-crafted to hit exactly that path (transform 34, a 4-byte word
// omitted whole, distance 34818). Both this decoder AND the google/brotli
// reference decode it to "AA": accepting it is conformant, not a bug. This test
// is a characterisation lock so the guard is not "hardened" into divergence.
test "decode: zero-output dictionary transform matches reference (parity)" {
    const comp = &[_]u8{ 0x22, 0x00, 0x00, 0x00, 0x44, 0x50, 0x28, 0x12, 0x6a, 0x01, 0x02 };
    const got = try decompress(testing.allocator, comp, .{});
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, "AA", got);
}

fn roundTrip(data: []const u8) !void {
    const comp = try compress(testing.allocator, data);
    defer testing.allocator.free(comp);
    const back = try decompress(testing.allocator, comp, .{});
    defer testing.allocator.free(back);
    try testing.expectEqualSlices(u8, data, back);
}

test "encode: round-trip empty" {
    try roundTrip("");
}

test "encode: round-trip small text" {
    try roundTrip("Hello, Brotli! The quick brown fox jumps over the lazy dog.");
}

test "encode: round-trip highly repetitive" {
    const data = strRepeat("abcabcabc", 5000);
    try roundTrip(data);
}

test "encode: round-trip incompressible random" {
    var buf: [4096]u8 = undefined;
    var seed: u32 = 0xC0FFEE;
    for (&buf) |*b| {
        seed = seed *% 1664525 +% 1013904223;
        b.* = @truncate(seed >> 16);
    }
    try roundTrip(&buf);
}

test "encode: multi-block (> 16 MiB) round-trip" {
    const gpa = testing.allocator;
    const size = (16 * 1024 * 1024) + 4096; // spans two uncompressed meta-blocks
    const data = try gpa.alloc(u8, size);
    defer gpa.free(data);
    var seed: u32 = 42;
    for (data) |*b| {
        seed = seed *% 1103515245 +% 12345;
        b.* = @truncate(seed >> 16);
    }
    const comp = try compress(gpa, data);
    defer gpa.free(comp);
    const back = try decompress(gpa, comp, .{});
    defer gpa.free(back);
    try testing.expectEqualSlices(u8, data, back);
}

test "encode: output is a valid stream our decoder accepts for real corpus" {
    const plain = @embedFile("testdata/alice29.txt");
    try roundTrip(plain);
}

// --- encoder: compression, and the store-mode fallback ----------------------

test "encode: really compresses English text" {
    const plain = @embedFile("testdata/alice29.txt");
    const comp = try compress(testing.allocator, plain);
    defer testing.allocator.free(comp);
    // Store mode would be ~1.00; the reference manages ~2.9x at quality 1.
    // Anything above half the original means the compressed path silently
    // stopped being taken.
    try testing.expect(comp.len * 2 < plain.len);
    const back = try decompress(testing.allocator, comp, .{});
    defer testing.allocator.free(back);
    try testing.expectEqualSlices(u8, plain, back);
}

test "encode: incompressible input falls back to store mode" {
    var buf: [4096]u8 = undefined;
    var seed: u32 = 0xBADF00D;
    for (&buf) |*b| {
        seed = seed *% 1664525 +% 1013904223;
        b.* = @truncate(seed >> 16);
    }
    const comp = try compress(testing.allocator, &buf);
    defer testing.allocator.free(comp);
    // Store mode costs the window bits, one meta-block header, byte alignment
    // and the final empty meta-block — a handful of bytes, never a factor.
    try testing.expect(comp.len <= buf.len + 8);
    try roundTrip(&buf);
}

test "encode: output never blows up, whatever the input looks like" {
    const gpa = testing.allocator;
    var seed: u64 = 0x1234_5678_9abc_def0;
    var iter: usize = 0;
    while (iter < 60) : (iter += 1) {
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        const n: usize = @as(usize, @truncate(seed >> 12)) % 9000;
        const alphabet: usize = 1 + @as(usize, @truncate(seed >> 40)) % 256;
        const data = try gpa.alloc(u8, n);
        defer gpa.free(data);
        for (data) |*b| {
            seed = seed *% 6364136223846793005 +% 1442695040888963407;
            b.* = @intCast(@as(usize, @truncate(seed >> 21)) % alphabet);
        }
        const comp = try compress(gpa, data);
        defer gpa.free(comp);
        // Worst case is store mode plus its framing; a compressed block is only
        // kept when it is strictly smaller than storing the same bytes.
        try testing.expect(comp.len <= n + 16);
        const back = try decompress(gpa, comp, .{});
        defer gpa.free(back);
        try testing.expectEqualSlices(u8, data, back);
    }
}

test "encode: round-trip every input shape" {
    const gpa = testing.allocator;
    try roundTrip("a");
    try roundTrip("ab");
    try roundTrip("abc");
    try roundTrip(&@as([5]u8, @splat(0)));
    try roundTrip(&@as([100000]u8, @splat(0xff)));
    {
        // Every byte value present, so the literal code spans the alphabet.
        var buf: [256]u8 = undefined;
        for (&buf, 0..) |*b, i| b.* = @intCast(i);
        try roundTrip(&buf);
    }
    {
        // Matches at exactly the window edge, both sides of the wbits switch.
        for ([_]usize{ 65519, 65520, 65521 }) |n| {
            const buf = try gpa.alloc(u8, n + 8);
            defer gpa.free(buf);
            @memset(buf, 'z');
            @memcpy(buf[0..8], "preamble");
            @memcpy(buf[n..][0..8], "preamble");
            try roundTrip(buf);
        }
    }
    {
        // Two meta-blocks of compressible data.
        const alice = @embedFile("testdata/alice29.txt");
        const buf = try gpa.alloc(u8, (1 << 20) + 5000);
        defer gpa.free(buf);
        for (buf, 0..) |*b, i| b.* = alice[i % alice.len];
        try roundTrip(buf);
    }
}

// ── fuzz: the decompressor over attacker-shaped `br` bodies ──────────────
//
// This is a `Content-Encoding: br` decoder — the input is whatever a
// remote server or an on-path attacker chose to send — and until this
// harness existed the module carried no `testing.fuzz(` call, so
// `scripts/fuzz-sweep.sh` (target list = `grep -rl 'testing.fuzz('
// modules/*/src/*.zig`) had never covered it once.
//
// What stood in for a harness was the "hostile garbage" test above: 400
// LCG-generated 64-byte buffers. That is not a substitute, and the reason
// is worth stating because it is the general trap. Uniform random bytes do
// get past `decodeWindowBits` (bit 0 == 0 means wbits 16, so half of them
// do), and some get past `decodeMetaBlockLength`, but essentially none get
// past `readHuffmanCode`: a complex prefix code has to satisfy KRAFT
// EQUALITY over its code lengths (`huffman.zig`), which random bit strings
// do not. So the Huffman-table construction, the context maps, the
// distance LUT and the static-dictionary/transform paths — i.e. all the
// interesting arithmetic — were unreachable from that generator no matter
// how long it ran, and it was not coverage-guided either.
//
// The fix is to hand the fuzzer a foothold: EVERY input starts as a
// stream from the google/brotli REFERENCE CORPUS already committed in
// `src/testdata/` (the same streams the byte-exact decode tests use, so
// between them they cover simple and complex Huffman codes, context
// modeling, backward references at the window edge and the static
// dictionary), and the fuzzer decides how much of it survives and what
// damage is done to it. `max_output` is bounded at 1 MiB so a legitimate
// expansion cannot be mistaken for a bug.
//
// Two things about this shape were measured rather than guessed, because
// both cut the other way from the obvious design:
//   - Damage must be SMALL. An earlier version applied up to 24 random
//     byte replacements; instrumented counters showed such streams die in
//     the header and reach the command loop essentially never, while
//     single-bit damage to a valid stream reaches the static-dictionary
//     branch hundreds of times per input.
//   - A separate "pure entropy" branch is not worth its budget; `keep ==
//     0` already produces one, and the header reject paths are cheap to
//     reach anyway.
//
// Reachability check: a temporary `@panic` on `decoder.zig`'s
// out-of-range `transform_idx` reject — inside the static-dictionary
// branch, and a path NO corpus seed reaches, since every seed is a valid
// stream. A 240 s `scripts/fuzz-sweep.sh 240 brotli` run FOUND it
// (verdict FINDING, crashing input preserved); the probe was then
// removed. The old LCG generator cannot make that claim: instrumented
// counters put its reach into that branch at zero.
// ⛔⛔ AND NONE OF THE ABOVE EVER RAN. The reference streams were
// `@embedFile`d into `fuzz_seed_corpus` and the array was then indexed with
// `smith.index(fuzz_seed_corpus.len)` — but it was never handed to
// `std.testing.fuzz` as a `.corpus`, so outside `--fuzz` this target ran the
// ONE input a corpus-less target gets: the empty one. Every draw in that run
// therefore collapsed to its minimum. Traced:
//
//   smith.index(14)                     -> 0    -> empty.compressed (1 octet)
//   smith.boolWeighted(1, 4)            -> false
//   smith.valueRangeAtMost(u16, 0, 1)   -> 0    -> keep = 0
//   smith.boolWeighted(2, 1)            -> false -> no extension
//   len == 0                                    -> no point damage
//   decompress(allocator, buf[0..0], …)
//
// The whole harness — fourteen reference streams, a keep/extend/damage
// generator, and two paragraphs of measured design justification for it —
// decompressed the EMPTY SLICE, once, for ever. The reachability claim above
// (a `@panic` probe in the static-dictionary branch found by a 240 s sweep)
// was made under `--fuzz`, where the generator does run, and is not evidence
// about the ordinary lane.
//
// The generator is gone, and the reference streams are now the corpus they
// were always meant to be. That is not a loss: a fuzzer handed real streams
// mutates them, which is exactly what the hand-rolled keep/extend/damage
// loop was approximating, and the loop cost the ordinary lane everything.
//
// ⚠ The buffer was 1024 octets, and three of this module's own reference
// streams are 10004, 50096 and 50100 — so the largest inputs the module owns
// could not have passed through its own harness even with a corpus wired up
// (`Smith.slice` clamps a length over the buffer and falls back to the range
// minimum, which is 0: a seed over the buffer is not a big seed, it is the
// EMPTY one). The buffer is now 51 200, and those three streams — the
// incompressible one and the two long-window ones — are in the corpus.
const fuzz_seed_corpus = [_][]const u8{
    fuzzSeed(@embedFile("testdata/empty.compressed")),
    fuzzSeed(@embedFile("testdata/x.compressed")),
    fuzzSeed(@embedFile("testdata/xyzzy.compressed")),
    fuzzSeed(@embedFile("testdata/10x10y.compressed")),
    fuzzSeed(@embedFile("testdata/64x.compressed")),
    fuzzSeed(@embedFile("testdata/zeros.compressed")),
    fuzzSeed(@embedFile("testdata/backward65536.compressed")),
    fuzzSeed(@embedFile("testdata/quickfox.compressed")),
    fuzzSeed(@embedFile("testdata/quickfox_repeated.compressed")), // dictionary + backward refs
    fuzzSeed(@embedFile("testdata/ukkonooa.compressed")),
    fuzzSeed(@embedFile("testdata/zerosukkanooa.compressed")),
    fuzzSeed(@embedFile("testdata/cp852-utf8.compressed")), // complex Huffman, context modeling
    fuzzSeed(@embedFile("testdata/monkey.compressed")),
    fuzzSeed(@embedFile("testdata/cp1251-utf16le.compressed")),
    fuzzSeed(@embedFile("testdata/random_org_10k.bin.compressed")), // 10 004 octets: incompressible, all-literal meta-blocks
    fuzzSeed(@embedFile("testdata/alice29.txt.compressed")), // 50 096: the long-window, static-dictionary-heavy one
    fuzzSeed(@embedFile("testdata/compressed_file.compressed")), // 50 100: already-compressed input, the other extreme
    // The refusals, which the reference streams cannot supply on their own.
    fuzzSeed(""), // zero length: the ONLY input this target ran before today
    fuzzSeed("\xff"), // a single octet that is not a valid stream header
    fuzzSeed("\x1b\x00\x00"), // a truncated header: the window bits arrive, the meta-block does not
};

/// `testkit.fuzz.seed`, aliased so the corpus above reads as the streams it
/// is. A corpus entry is not the stream: `Smith.slice` reads a little-endian
/// `u32` length first, so a raw stream would arrive minus its own header.
const fuzzSeed = @import("testkit").fuzz.seed;

/// The harness's buffer. `alice29.txt.compressed` and
/// `compressed_file.compressed` are 50 096 and 50 100 octets, and a seed
/// longer than the buffer reads back EMPTY — so this number is set by the
/// module's largest reference stream, not by taste.
const fuzz_buf_len = 51200;

test "fuzz: decompress never panics on arbitrary or mutated br streams" {
    try testing.fuzz({}, fuzzDecompress, .{ .corpus = &fuzz_seed_corpus });
}

fn fuzzDecompress(_: void, smith: *std.testing.Smith) !void {
    // ⚠ ONE byte-first draw. Never `smith.index` or a weighted bool before
    // the bytes: see the block comment above for what that cost this target.
    var buf: [fuzz_buf_len]u8 = undefined;
    const len: usize = smith.slice(&buf);

    const opts: Options = .{ .max_output = 1 << 20 };
    const r = decompress(testing.allocator, buf[0..len], opts);
    defer if (r) |ok| testing.allocator.free(ok) else |_| {};

    // Differential: the streaming decoder shares the decoding logic but not
    // the bit input or the output store, so on every input it must reach the
    // same verdict — the same bytes, or the same error. (Under this cap the
    // ratio bound cannot differ: `min_output_floor` equals `max_output`.)
    var in: std.Io.Reader = .fixed(buf[0..len]);
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const sr = decompressStream(testing.allocator, &in, &out.writer, opts);
    if (r) |ok| {
        _ = try sr;
        try testing.expectEqualSlices(u8, ok, out.written());
    } else |e| {
        try testing.expectError(e, sr);
    }
}

test "corpus: every reference stream reaches the decoder, and the output is pinned" {
    // ⭐ The measurement, executable. It draws exactly the way the harness
    // does, because the defect WAS the draw.
    //
    // `octets_out` is the second number and it is the load-bearing one:
    // `decompress("")` is not an error here in the interesting sense — the
    // empty stream is a legal brotli stream and `empty.compressed` decodes to
    // nothing — so a "decoded > 0" guard would say very little. Output octets
    // cannot be produced by an empty input at all, and the number falls the
    // moment a seed stops reaching the decoder.
    var nonempty: usize = 0;
    var decoded: usize = 0;
    var refused: usize = 0;
    var octets_out: usize = 0;
    for (fuzz_seed_corpus) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [fuzz_buf_len]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const out = decompress(testing.allocator, buf[0..len], .{ .max_output = 1 << 20 }) catch {
            refused += 1;
            continue;
        };
        defer testing.allocator.free(out);
        decoded += 1;
        octets_out += out.len;
    }
    // Measured. Before: 1 round, 0 non-empty, 0 octets out — the
    // target decompressed `buf[0..0]` and nothing else, ever.
    try testing.expectEqual(fuzz_seed_corpus.len - 1, nonempty); // the deliberate empty seed
    // 17 reference streams decode; refused are the empty input, the
    // truncated header, and `0xff` — WBITS 24 and an empty last meta-block
    // whose fill bit is set (RFC 7932 §9.2; refused, as
    // google/brotli does, which takes `0x3f`, the same with a zero fill).
    try testing.expectEqual(@as(usize, 17), decoded);
    try testing.expectEqual(@as(usize, 3), refused);
    try testing.expectEqual(@as(usize, 981867), octets_out);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}
