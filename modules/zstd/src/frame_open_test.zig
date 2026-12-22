// SPDX-License-Identifier: MIT
//! Corners of setting a context up with a dictionary that the byte goldens do
//! not reach: what a used context must not carry over into a frame that copies
//! a `CDict` or another context, which of the frame's and the `CDict`'s
//! parameters win, and the bookkeeping of block mode (`compressBlockOnly`).
//! The rules are libzstd 1.5.7's (`lib/compress/zstd_compress.c`, the function
//! named in each test).

const std = @import("std");
const frame = @import("frame.zig");
const cdict = @import("cdict.zig");
const params = @import("params.zig");
const corpus = @import("testdata/corpus.zig");
const zstd = @import("root.zig");
const seqapi = @import("seqapi.zig");

const Compressor = frame.Compressor;

fn words(buf: []u8, seed: u64) void {
    corpus.generate(.{ .name = "", .len = buf.len, .kind = .words, .seed = seed }, buf);
}

test "compressBlockOnly: only the first block breaks off a deterministic prefix; sizes are counted; an empty block is nothing" {
    // ZSTD_compressContinue_internal with frame = 0
    const gpa = std.testing.allocator;
    var dict: [4000]u8 = undefined;
    words(&dict, 41);
    var src: [8000]u8 = undefined;
    words(&src, 42);
    const dst = try gpa.alloc(u8, 128 << 10);
    defer gpa.free(dst);
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const cp = params.getInternal(3, params.unknown_size, dict.len, .no_attach_dict);
    try comp.beginInternal(.{ .bytes = &dict }, null, cp, null, .{ .level = 3, .checksum = false, .advanced = .{ .deterministic_ref_prefix = true } }, false);
    try std.testing.expect(comp.c.ms.force_non_contiguous);

    const n1 = try comp.compressBlockOnly(dst, src[4000..6000]);
    try std.testing.expect(n1 > 0);
    try std.testing.expect(!comp.c.ms.force_non_contiguous);
    try std.testing.expectEqual(@as(u64, 2000), comp.consumed);
    try std.testing.expectEqual(@as(u64, n1), comp.produced);

    // the next block follows in memory: the same prefix goes on
    const prefix_start = comp.c.ms.dict_limit;
    const n2 = try comp.compressBlockOnly(dst, src[6000..8000]);
    try std.testing.expect(n2 > 0);
    try std.testing.expectEqual(prefix_start, comp.c.ms.dict_limit);
    try std.testing.expectEqual(@as(u64, 4000), comp.consumed);
    try std.testing.expectEqual(@as(u64, n1 + n2), comp.produced);

    // an empty block, from memory below the window: no index is taken of it
    try std.testing.expectEqual(@as(usize, 0), try comp.compressBlockOnly(dst, src[0..0]));
    try std.testing.expectEqual(@as(u64, 4000), comp.consumed);
}

test "a referenced CDict its input follows in memory: a used context gives a new one's frame" {
    // ZSTD_resetCCtx_byCopyingCDict takes the CDict's whole window, its low
    // limit and nextToUpdate included; an adjacent input goes on in it, so
    // what the last frame left would show.
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var buf: [7000]u8 = undefined;
    words(&buf, 43);
    const dict = buf[0..4000];
    const src = buf[4000..];
    const before = try gpa.alloc(u8, 100_000);
    defer gpa.free(before);
    words(before, 44);
    const dst = try gpa.alloc(u8, 128 << 10);
    defer gpa.free(dst);
    var want: [8000]u8 = undefined;
    for ([_]i32{ 1, 3, 5, 7, 9, 13, 16, 19 }) |level| {
        var cd = try cdict.CDict.initReference(gpa, dict, .{ .level = level });
        defer cd.deinit();
        const opts: frame.Options = .{ .level = level, .checksum = false, .dict = .{ .cdict = &cd }, .advanced = .{ .force_attach_dict = .copy } };
        var fresh: Compressor = .initEmpty(gpa);
        defer fresh.deinit();
        const n = try fresh.compressFrame(&want, src, opts);
        var used: Compressor = .initEmpty(gpa);
        defer used.deinit();
        _ = try used.compressFrame(dst, before, .{ .level = level, .checksum = false });
        const m = try used.compressFrame(dst, src, opts);
        try std.testing.expectEqual(@as(u32, 1), used.n_cdict_copies);
        try std.testing.expectEqualSlices(u8, want[0..n], dst[0..m]);
    }
}

test "a copied CDict or context brings its own count of overflow corrections" {
    // window.nbOverflowCorrections is part of the window both
    // ZSTD_resetCCtx_byCopyingCDict and ZSTD_copyCCtx_internal copy
    const gpa = std.testing.allocator;
    const src = try gpa.alloc(u8, 200_000);
    defer gpa.free(src);
    words(src, 45);
    const dst = try gpa.alloc(u8, 256 << 10);
    defer gpa.free(dst);
    var cd = try cdict.CDict.init(gpa, src[0..5000], 1);
    defer cd.deinit();
    const corrected: frame.Options = .{ .level = 1, .checksum = false, .advanced = .{ .window_log = 10, .hash_log = 10 }, .overflow_correct_frequently = true };

    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    // a plain frame first, for a workspace all the later ones fit in: a new
    // one would start the window, and the count, over
    _ = try comp.compressFrame(dst, src, .{ .level = 1, .checksum = false });
    _ = try comp.compressFrame(dst, src, corrected);
    try std.testing.expect(comp.c.ms.n_overflow_corrections > 0);
    var resets = comp.n_index_resets;
    var local: frame.LocalCDict = .{ .cdict = undefined, .made = false };
    try comp.initStream2(.{ .level = 1, .checksum = false, .dict = .{ .cdict = &cd }, .advanced = .{ .window_log = 10, .force_attach_dict = .copy } }, 1000, null, false, &local);
    try std.testing.expectEqual(@as(u32, 1), comp.n_cdict_copies);
    try std.testing.expectEqual(resets, comp.n_index_resets);
    try std.testing.expectEqual(@as(u32, 0), comp.c.ms.n_overflow_corrections);

    var orig: Compressor = .initEmpty(gpa);
    defer orig.deinit();
    try orig.beginUsingDict("", 1);
    var copy: Compressor = .initEmpty(gpa);
    defer copy.deinit();
    _ = try copy.compressFrame(dst, src, .{ .level = 3, .checksum = false });
    _ = try copy.compressFrame(dst, src, corrected);
    try std.testing.expect(copy.c.ms.n_overflow_corrections > 0);
    resets = copy.n_index_resets;
    try copy.copyFrom(&orig, null);
    try std.testing.expectEqual(resets, copy.n_index_resets);
    try std.testing.expectEqual(@as(u32, 0), copy.c.ms.n_overflow_corrections);
}

test "a CDict's level replaces the frame's, for the parameters and for what the level switches on" {
    // ZSTD_CCtx_init_compressStream2: "Let the cdict's compression level take
    // priority over the requested params"
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var dict: [5000]u8 = undefined;
    words(&dict, 46);
    var cd = try cdict.CDict.init(gpa, &dict, 12);
    defer cd.deinit();
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var local: frame.LocalCDict = .{ .cdict = undefined, .made = false };
    const size = 300_000; // not attached
    const low = try comp.setupStream2(.{ .level = 1, .checksum = false, .dict = .{ .cdict = &cd } }, size, null, &local);
    const same = try comp.setupStream2(.{ .level = 12, .checksum = false, .dict = .{ .cdict = &cd } }, size, null, &local);
    try std.testing.expectEqual(same.cp, low.cp);
    try std.testing.expectEqual(@as(i32, 12), low.opts.level);
    // external repcode resolution is on by itself from level 10
    try comp.initStream2(.{ .level = 1, .checksum = false, .dict = .{ .cdict = &cd } }, size, null, false, &local);
    try std.testing.expect(comp.c.seq.repcode_resolution);
}

test "switches left to choose are settled on the frame's parameters, the row match finder on the CDict's" {
    // ZSTD_CCtx_init_compressStream2 resolves them before
    // ZSTD_resetCCtx_byCopyingCDict puts the CDict's parameters in
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const dict = try gpa.alloc(u8, 40_000);
    defer gpa.free(dict);
    words(dict, 47);
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var local: frame.LocalCDict = .{ .cdict = undefined, .made = false };

    // long-distance matching: on for the frame's btopt and window of 128 MiB,
    // though the CDict copied is a `fast` one
    var fast = try cdict.CDict.initAdvanced(gpa, dict, .{ .level = 1 });
    defer fast.deinit();
    try comp.initStream2(.{ .level = 3, .checksum = false, .dict = .{ .cdict = &fast }, .advanced = .{ .window_log = 27, .strategy = .btopt, .force_attach_dict = .copy } }, null, null, false, &local);
    try std.testing.expectEqual(params.Strategy.fast, comp.cp.strategy);
    try std.testing.expect(comp.c.ldm != null);

    // the row match finder: the CDict's tables have tags, so the frame
    // searches by rows, though its window of 4 KiB alone would not
    var row = try cdict.CDict.init(gpa, dict, 5);
    defer row.deinit();
    try std.testing.expect(row.use_row);
    try comp.initStream2(.{ .level = 5, .checksum = false, .dict = .{ .cdict = &row }, .advanced = .{ .window_log = 12, .force_attach_dict = .copy } }, 3000, null, false, &local);
    try std.testing.expect(!params.resolveRowMatchFinder(.auto, comp.cp));
    try std.testing.expect(comp.c.ms.use_row);
}

// ---- batch 5: frame writing, the epilogue, block sequences, workspace bookkeeping ----

fn decodesTo(gpa: std.mem.Allocator, frame_bytes: []const u8, want: []const u8) !void {
    const back = try gpa.alloc(u8, want.len + 1);
    defer gpa.free(back);
    const n = try zstd.decompress(gpa, back, frame_bytes);
    try std.testing.expectEqualSlices(u8, want, back[0..n]);
}

test "an empty frame: header, the last empty block, the checksum of nothing (RFC 8878 3.1.1, ZSTD_writeEpilogue)" {
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var dst: [64]u8 = undefined;
    const cp = params.getInternal(3, 0, 0, .no_attach_dict);

    // content size 0 known: Single_Segment, a one-byte Frame_Content_Size; the
    // last block is a raw one of size 0
    try comp.beginAdvanced("", cp, .{ .content_size = true, .checksum = false }, 0);
    var n = try comp.writeEpilogue(&dst);
    try std.testing.expectEqualSlices(u8, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00 }, dst[0..n]);
    try std.testing.expect(comp.stage == .created);
    try decodesTo(gpa, dst[0..n], "");

    // with the checksum: the low 32 bits of XXH64 of nothing, 0x51D8E999
    try comp.beginAdvanced("", cp, .{ .content_size = true, .checksum = true }, 0);
    n = try comp.writeEpilogue(&dst);
    try std.testing.expectEqualSlices(u8, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x24, 0x00, 0x01, 0x00, 0x00, 0x99, 0xe9, 0xd8, 0x51 }, dst[0..n]);
    try decodesTo(gpa, dst[0..n], "");
}

test "an empty frame of unknown size records no content size, whichever way it is closed" {
    // ZSTD_writeFrameHeader: without a pledged size the content size flag is
    // off (RFC 8878: Frame_Content_Size_flag 0 and no Single_Segment is a frame
    // of unknown size), in the epilogue's special case as in compressContinue
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const cp = params.getInternal(3, params.unknown_size, 0, .no_attach_dict);
    var direct: [64]u8 = undefined;
    var stepped: [64]u8 = undefined;
    try comp.beginAdvanced("", cp, .{ .content_size = true, .checksum = false }, null);
    const n = try comp.writeEpilogue(&direct);
    try std.testing.expectEqual(@as(u8, 0), direct[4] & 0xe0); // no FCS, not single segment

    try comp.beginAdvanced("", cp, .{ .content_size = true, .checksum = false }, null);
    const h = try comp.compressContinue(&stepped, "", true); // only the header
    try std.testing.expectEqual(@as(u8, 0), stepped[4] & 0xe0);
    const e = try comp.writeEpilogue(stepped[h..]);
    try std.testing.expectEqualSlices(u8, stepped[0 .. h + e], direct[0..n]);
    try decodesTo(gpa, direct[0..n], "");
}

test "chunks of a frame: the stage ends with the last chunk, and the epilogue closes a frame still open" {
    // ZSTD_compress_frameChunk: `cctx->stage = ZSTDcs_ending` when lastFrameChunk
    // wrote a block; ZSTD_writeEpilogue adds the last empty block otherwise
    const gpa = std.testing.allocator;
    var src: [4000]u8 = undefined;
    words(&src, 51);
    var dst: [8192]u8 = undefined;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();

    try comp.beginUsingDict("", 3);
    var n = try comp.compressContinue(&dst, src[0..2000], false);
    try std.testing.expect(comp.stage == .ongoing);
    n += try comp.compressContinue(dst[n..], src[2000..], true);
    try std.testing.expect(comp.stage == .ending);
    try std.testing.expectEqual(@as(usize, 0), try comp.writeEpilogue(dst[n..])); // the frame was closed by its last block
    try decodesTo(gpa, dst[0..n], &src);

    try comp.beginUsingDict("", 3);
    n = try comp.compressContinue(&dst, src[0..2000], false);
    n += try comp.compressContinue(dst[n..], src[2000..], false);
    try std.testing.expect(comp.stage == .ongoing);
    try std.testing.expectEqual(@as(usize, 3), try comp.writeEpilogue(dst[n..])); // 01 00 00
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x00, 0x00 }, dst[n..][0..3]);
    try decodesTo(gpa, dst[0 .. n + 3], &src);
}

test "after the first chunk of a deterministic reference prefix the flag is spent and the next chunk follows the prefix" {
    // ZSTD_compressContinue_internal: `ms->forceNonContiguous = 0` once
    // ZSTD_window_update has started the new segment
    const gpa = std.testing.allocator;
    var dict: [4000]u8 = undefined;
    words(&dict, 52);
    var src: [4000]u8 = undefined;
    words(&src, 53);
    var dst: [8192]u8 = undefined;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const cp = params.getInternal(3, params.unknown_size, dict.len, .no_attach_dict);
    try comp.beginInternal(.{ .bytes = &dict }, null, cp, null, .{ .level = 3, .checksum = false, .advanced = .{ .deterministic_ref_prefix = true } }, false);
    try std.testing.expect(comp.c.ms.force_non_contiguous);
    const n = try comp.compressContinue(&dst, src[0..2000], false);
    try std.testing.expect(n > 0);
    try std.testing.expect(!comp.c.ms.force_non_contiguous);
    const prefix_start = comp.c.ms.dict_limit;
    _ = try comp.compressContinue(dst[n..], src[2000..], false); // adjacent in memory: the same prefix goes on
    try std.testing.expectEqual(prefix_start, comp.c.ms.dict_limit);
}

fn delim(lit: u32) seqapi.Sequence {
    return .{ .offset = 0, .lit_length = lit, .match_length = 0 };
}

fn leastRoom(comp: *Compressor, seqs: []const seqapi.Sequence, src: []const u8, checksum: bool) !usize {
    var dst: [512]u8 = undefined;
    var room: usize = 18; // below it the header may not fit
    while (room <= dst.len) : (room += 1) {
        _ = comp.compressSequences(dst[0..room], seqs, src, .{ .level = 3, .checksum = checksum, .advanced = .{ .block_delimiters = .explicit } }) catch |e| switch (e) {
            error.DstSizeTooSmall => continue,
            else => return e,
        };
        return room;
    }
    return error.DstSizeTooSmall;
}

const seq_text = "the quick brown fox jumps over the lazy dog, again and again!";

test "compressSequences: a bad parameter is refused up front (ZSTD_CCtx_setParameter bounds)" {
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var dst: [256]u8 = undefined;
    const seqs = [_]seqapi.Sequence{delim(seq_text.len)};
    try std.testing.expectError(error.ParameterOutOfBound, comp.compressSequences(&dst, &seqs, seq_text, .{ .level = 3, .checksum = false, .advanced = .{ .block_delimiters = .explicit, .window_log = 99 } }));
}

test "compressSequences: the empty frame's block header is written as four bytes, the fourth zero (libzstd MEM_writeLE32)" {
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var dst: [64]u8 = undefined;
    @memset(&dst, 0xaa);
    const n = try comp.compressSequences(&dst, &.{}, "", .{ .level = 3, .checksum = false });
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x00, 0x00 }, dst[n - 3 .. n]);
    try std.testing.expectEqual(@as(u8, 0), dst[n]);
    try std.testing.expectEqual(@as(u8, 0xaa), dst[n + 1]);
    try decodesTo(gpa, dst[0..n], "");
}

test "compressSequences: room for the checksum is exact, the smallest compressed block is a run of 7 (ZSTD_compressSequences_internal)" {
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var dst: [512]u8 = undefined;
    const expl: params.Advanced = .{ .block_delimiters = .explicit };

    // The checksum needs 4 bytes of room after the last block, no more
    // (`dstCapacity - cSize < 4`): the least room with it is the frame's
    // size, or the blocks' own least room if that is more (the entropy stage
    // wants slack, a stored block of random bytes shows the 4).
    var rnd: [64]u8 = undefined;
    var x: u32 = 0x1234_5678;
    for (&rnd) |*b| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b.* = @truncate(x >> 8);
    }
    const text = seq_text ++ seq_text;
    inline for (.{ text, @as([]const u8, &rnd) }) |data| {
        const seqs1 = [_]seqapi.Sequence{delim(@intCast(data.len))};
        const full = try comp.compressSequences(&dst, &seqs1, data, .{ .level = 3, .checksum = true, .advanced = expl });
        const with: usize = try leastRoom(&comp, &seqs1, data, true);
        const without: usize = try leastRoom(&comp, &seqs1, data, false);
        try std.testing.expectEqual(@max(without, full), with);
    }

    // a block of fewer than 2 + 3 + 1 + 1 = 7 bytes is stored raw; one of 7
    // that is a run, not the frame's first block, is an RLE block
    inline for (.{ 6, 7 }) |run| {
        const zs: [run]u8 = @splat('z');
        const src = text ++ zs;
        const seqs = [_]seqapi.Sequence{ delim(text.len), delim(run) };
        const n = try comp.compressSequences(&dst, &seqs, src, .{ .level = 3, .checksum = false, .advanced = expl });
        if (run == 6) {
            try std.testing.expectEqualSlices(u8, &.{ 0x31, 0x00, 0x00, 'z', 'z', 'z', 'z', 'z', 'z' }, dst[n - 9 .. n]); // last | raw | 6 << 3
        } else {
            try std.testing.expectEqualSlices(u8, &.{ 0x3b, 0x00, 0x00, 'z' }, dst[n - 4 .. n]); // last | RLE | 7 << 3
        }
        try decodesTo(gpa, dst[0..n], src);
    }
}

test "compressSequences: whatever the room, a block that does not fit is an error, never a bad slice" {
    // "not enough dstCapacity to write a new compressed block": a run block
    // is stored in 4 bytes though its entropy stage ran with more, so the
    // next block can find less than a block header left
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var dst: [512]u8 = undefined;
    const expl: params.Advanced = .{ .block_delimiters = .explicit };
    const run: [10]u8 = @splat('z');
    const src = seq_text ++ run ++ seq_text;
    const seqs = [_]seqapi.Sequence{ delim(seq_text.len), delim(run.len), delim(seq_text.len) };
    const full = try comp.compressSequences(&dst, &seqs, src, .{ .level = 3, .checksum = false, .advanced = expl });
    var fits = false;
    var room: usize = 18;
    while (room <= full + 4) : (room += 1) {
        const n = comp.compressSequences(dst[0..room], &seqs, src, .{ .level = 3, .checksum = false, .advanced = expl }) catch |e| {
            try std.testing.expectEqual(error.DstSizeTooSmall, e);
            try std.testing.expect(!fits); // once it fits, more room fits too
            continue;
        };
        fits = true;
        try std.testing.expectEqual(full, n);
    }
    try std.testing.expect(fits);
}

test "level 0 is the default level, and levels below the lowest are clamped, in the sequence parameters" {
    // ZSTD_CCtx_setParameter(ZSTD_c_compressionLevel): 0 selects ZSTD_CLEVEL_DEFAULT
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const cp = params.getInternal(3, params.unknown_size, 0, .no_attach_dict);
    try comp.begin(cp, null, .{ .level = 0, .checksum = false }, false, .{});
    try std.testing.expectEqual(@as(i32, 3), params.default_level);
    try std.testing.expectEqual(params.default_level, comp.c.seq.level);
    try comp.begin(cp, null, .{ .level = -1_000_000, .checksum = false }, false, .{});
    try std.testing.expectEqual(params.min_level, comp.c.seq.level);
}

test "a frame that continues the index carries the window's count of overflow corrections" {
    // ZSTD_resetCCtx_internal -> ZSTD_window_clear: nbOverflowCorrections is
    // only ever zeroed by ZSTD_window_init (a restarted index)
    const gpa = std.testing.allocator;
    const src = try gpa.alloc(u8, 200_000);
    defer gpa.free(src);
    words(src, 54);
    const dst = try gpa.alloc(u8, 256 << 10);
    defer gpa.free(dst);
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const corrected: frame.Options = .{ .level = 1, .checksum = false, .advanced = .{ .window_log = 10, .hash_log = 10 }, .overflow_correct_frequently = true };
    var plain = corrected;
    plain.overflow_correct_frequently = false;
    _ = try comp.compressFrame(dst, src, .{ .level = 1, .checksum = false });
    _ = try comp.compressFrame(dst, src, corrected);
    const count = comp.c.ms.n_overflow_corrections;
    try std.testing.expect(count > 0);
    const resets = comp.n_index_resets;
    const allocs = comp.n_workspace_allocs;
    _ = try comp.compressFrame(dst, src, plain); // same layout, no correction of its own
    try std.testing.expectEqual(resets, comp.n_index_resets);
    try std.testing.expectEqual(allocs, comp.n_workspace_allocs);
    try std.testing.expectEqual(count, comp.c.ms.n_overflow_corrections);
}

test "a layout that shrinks and grows again clears the tables the frame in between wrote over" {
    // ZSTD_cwksp: tableValidEnd follows the last frame's tables; the bytes
    // past it are not known to be indices, so the next layout clears them
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    // big enough for tables that reach past the small frame's own tables, into
    // what its states, sequences and literals wrote
    const src = try gpa.alloc(u8, 300_000);
    defer gpa.free(src);
    words(src, 55);
    const dst = try gpa.alloc(u8, 400 << 10);
    defer gpa.free(dst);
    const want = try gpa.alloc(u8, 400 << 10);
    defer gpa.free(want);
    const big: frame.Options = .{ .level = 12, .checksum = false };
    const small: frame.Options = .{ .level = 1, .checksum = false };
    var fresh: Compressor = .initEmpty(gpa);
    defer fresh.deinit();
    const n_want = try fresh.compressFrame(want, src, big);

    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    _ = try comp.compressFrame(dst, src, big);
    _ = try comp.compressFrame(dst, src[0..2000], small);
    const n = try comp.compressFrame(dst, src, big);
    try std.testing.expectEqual(@as(u32, 1), comp.n_workspace_allocs); // the workspace was reused,
    try std.testing.expectEqual(@as(u32, 1), comp.n_index_resets); // and the index went on
    try std.testing.expectEqualSlices(u8, want[0..n_want], dst[0..n]);
}

test "a fresh workspace hands the stream's input buffer over zeroed (SPEC: the byte past an old window segment)" {
    // libzstd's workspace is one large allocation, which the allocator gives
    // as zeroed pages; dfast's extDict search reads a byte past the old
    // segment (SPEC.md, Dictionaries), so the port zeroes it too
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const cp = params.getInternal(3, params.unknown_size, 0, .no_attach_dict);
    try comp.begin(cp, null, .{ .level = 3, .checksum = false }, true, .{});
    try std.testing.expect(comp.in_buff.len >= 1 << 17);
    for (comp.in_buff) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "after a block the insertion point is not below the window's low limit (ZSTD_compress_frameChunk)" {
    // "Ensure hash/chain table insertion resumes no sooner than lowlimit":
    // a repeat code takes whole blocks without a search, so nothing else
    // moves the point up when the window slides past it
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const src = try gpa.alloc(u8, 30_000);
    defer gpa.free(src);
    for (src, 0..) |*b, i| b.* = "abcdefgh"[i % 8];
    const dst = try gpa.alloc(u8, 64 << 10);
    defer gpa.free(dst);
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    for ([_]i32{ 4, 5, 6, 8, 10, 13, 16, 19 }) |level| {
        var cp = params.getInternal(level, params.unknown_size, 0, .no_attach_dict);
        cp.window_log = 10;
        try comp.beginAdvanced("", cp, .{ .content_size = false }, null);
        var n = try comp.compressContinue(dst, src[0..20_000], false);
        n += try comp.compressContinue(dst[n..], src[20_000..], false);
        try std.testing.expect(comp.c.ms.low_limit > 1000);
        try std.testing.expect(comp.c.ms.next_to_update >= comp.c.ms.low_limit);
    }
}

fn lcgSeg(buf: []u8, seed: u32, alphabet: []const u8) void {
    var st = seed;
    for (buf) |*b| {
        st = st *% 1664525 +% 1013904223;
        b.* = alphabet[(st >> 16) % alphabet.len];
    }
}

test "a window that slides past the end of long matches: the frame is libzstd's (insertion resumes at the low limit)" {
    // ZSTD_compress_frameChunk: "Ensure hash/chain table insertion resumes
    // no sooner than lowlimit". A window of 1 KB and runs far longer than it
    // leave the insertion point far behind the window's start. Length and
    // FNV-1a of the frame from libzstd 1.5.7 (`ZSTD_compress2`, window log 10).
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var src: [30_000]u8 = undefined;
    var at: usize = 0;
    const sixteen = "abcdefghijklmnop";
    lcgSeg(src[at..][0..3000], 1, sixteen);
    at += 3000;
    @memset(src[at..][0..9000], 'x');
    at += 9000;
    lcgSeg(src[at..][0..2000], 7, "abcd");
    at += 2000;
    @memset(src[at..][0..6000], 'y');
    at += 6000;
    lcgSeg(src[at..][0..3000], 2, sixteen);
    at += 3000;
    @memset(src[at..][0..5000], 'z');
    at += 5000;
    lcgSeg(src[at..][0..2000], 9, "abcd");
    at += 2000;
    try std.testing.expectEqual(src.len, at);
    const dst = try gpa.alloc(u8, 40_000);
    defer gpa.free(dst);
    const want = [_]struct { level: i32, len: usize, fnv: u64 }{
        .{ .level = 5, .len = 4853, .fnv = 0x45d54f11dd9a0bc9 },
        .{ .level = 9, .len = 4772, .fnv = 0xd8a33af3881db298 },
        .{ .level = 13, .len = 4641, .fnv = 0x6ae4f6f494a809c6 },
        .{ .level = 16, .len = 4679, .fnv = 0xa78837c04c1334c2 },
        .{ .level = 19, .len = 4679, .fnv = 0xa78837c04c1334c2 },
    };
    for (want) |w| {
        var comp: Compressor = .initEmpty(gpa);
        defer comp.deinit();
        const n = try comp.compressFrame(dst, &src, .{ .level = w.level, .checksum = false, .advanced = .{ .window_log = 10 } });
        try std.testing.expectEqual(w.len, n);
        var h: u64 = 0xcbf29ce484222325;
        for (dst[0..n]) |b| h = (h ^ b) *% 0x100000001b3;
        try std.testing.expectEqual(w.fnv, h);
    }
}

test "the tables a layout leaves valid end where its own tables end (ZSTD_cwksp tableValidEnd)" {
    // after a smaller layout the bytes past its tables were written with other
    // things: the next, bigger layout must clear them, so the valid end is
    // the last layout's tables, not the biggest seen
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const cp_big = params.getInternal(12, 300_000, 0, .no_attach_dict);
    const cp_small = params.getInternal(1, 2000, 0, .no_attach_dict);
    const opts: frame.Options = .{ .level = 1, .checksum = false };
    var fresh: Compressor = .initEmpty(gpa);
    defer fresh.deinit();
    try fresh.begin(cp_small, 2000, opts, false, .{});
    const small_end = fresh.tables_valid;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    try comp.begin(cp_big, 300_000, opts, false, .{});
    try std.testing.expect(comp.tables_valid > small_end);
    try comp.begin(cp_small, 2000, opts, false, .{});
    try std.testing.expectEqual(@as(u32, 1), comp.n_workspace_allocs);
    try std.testing.expectEqual(small_end, comp.tables_valid);
}
