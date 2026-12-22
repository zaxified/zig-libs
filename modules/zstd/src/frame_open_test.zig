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
const ldm = @import("ldm.zig");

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

// ---- batch 6: frame header fields, window growth, RLE and split blocks, sequence corners ----

const BlockInfo = struct { at: usize, last: bool, kind: u2, size: usize, next: usize };

/// The length of the frame header of `f` (RFC 8878 3.1.1.1), read from its own bytes.
fn headerLen(f: []const u8) usize {
    const fhd = f[4];
    const single = fhd & 0x20 != 0;
    const dict_len = ([_]usize{ 0, 1, 2, 4 })[fhd & 3];
    const fcs_len: usize = switch (fhd >> 6) {
        0 => if (single) 1 else 0,
        1 => 2,
        2 => 4,
        else => 8,
    };
    return 4 + 1 + (if (single) @as(usize, 0) else 1) + dict_len + fcs_len;
}

/// The block header at `at` (RFC 8878 3.1.1.2): kind 0 raw, 1 RLE, 2 compressed.
fn blockInfo(f: []const u8, at: usize) BlockInfo {
    const h = std.mem.readInt(u24, f[at..][0..3], .little);
    const kind: u2 = @truncate(h >> 1);
    const size: usize = h >> 3;
    return .{ .at = at, .last = h & 1 != 0, .kind = kind, .size = size, .next = at + 3 + (if (kind == 1) @as(usize, 1) else size) };
}

fn noise(buf: []u8, seed: u32) void {
    var x = seed;
    for (buf) |*b| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b.* = @truncate(x >> 8);
    }
}

test "the frame header: a dictionary ID of 1, 2 and 4 bytes, a content size of 8 bytes (RFC 8878 3.1.1.1)" {
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var src: [1000]u8 = undefined;
    words(&src, 61);
    var dst: [2048]u8 = undefined;
    const small = params.getInternal(3, 100, 0, .no_attach_dict);
    const cases = [_]struct { id: u32, fhd: u8, bytes: []const u8 }{
        .{ .id = 0x7e, .fhd = 0x21, .bytes = &.{0x7e} },
        .{ .id = 0x1234, .fhd = 0x22, .bytes = &.{ 0x34, 0x12 } },
        .{ .id = 0x12345678, .fhd = 0x23, .bytes = &.{ 0x78, 0x56, 0x34, 0x12 } },
    };
    for (cases) |c| {
        // single segment (the window holds the 100 bytes), one-byte content size
        try comp.beginAdvanced("", small, .{ .content_size = true, .checksum = false }, 100);
        comp.dict_id = c.id;
        @memset(&dst, 0xaa);
        const n = try comp.compressContinue(&dst, src[0..100], false);
        try std.testing.expectEqualSlices(u8, &.{ 0x28, 0xb5, 0x2f, 0xfd, c.fhd }, dst[0..5]);
        try std.testing.expectEqualSlices(u8, c.bytes, dst[5..][0..c.bytes.len]);
        const hl = 5 + c.bytes.len + 1;
        try std.testing.expectEqual(@as(u8, 100), dst[hl - 1]);
        try std.testing.expectEqual(hl, headerLen(&dst));
        try std.testing.expectEqual(@as(u8, 0), dst[hl] & 1); // the first block follows at once, not the last
        try std.testing.expect(n > hl + 3);
    }

    // 2^33 bytes pledged: not single segment (a window descriptor), eight bytes of size
    const big = params.getInternal(3, 1 << 33, 0, .no_attach_dict);
    try comp.beginAdvanced("", big, .{ .content_size = true, .checksum = false }, 1 << 33);
    @memset(&dst, 0xaa);
    const n = try comp.compressContinue(&dst, src[0..1000], false);
    const wd: u8 = @intCast((big.window_log - 10) << 3);
    try std.testing.expectEqualSlices(u8, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0xc0, wd, 0, 0, 0, 0, 2, 0, 0, 0 }, dst[0..14]);
    try std.testing.expectEqual(@as(usize, 14), headerLen(&dst));
    try std.testing.expectEqual(@as(u8, 0), dst[14] & 1);
    try std.testing.expect(n > 14 + 3);
}

test "a LocalCDict is empty after deinit, and a context cannot be copied onto itself" {
    const gpa = std.testing.allocator;
    var dict: [3000]u8 = undefined;
    words(&dict, 62);
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var local: frame.LocalCDict = .{ .cdict = undefined, .made = false };
    try comp.initStream2(.{ .level = 3, .checksum = false, .dict = .{ .raw = .{ .bytes = &dict } } }, 1000, null, false, &local);
    try std.testing.expect(local.made);
    local.deinit();
    try std.testing.expect(!local.made);
    local.deinit(); // nothing left to free

    const cp = params.getInternal(3, 1000, 0, .no_attach_dict);
    try comp.begin(cp, 1000, .{ .level = 3, .checksum = false }, false, .{});
    try std.testing.expectError(error.StageWrong, comp.copyFrom(&comp, null));
}

test "a CDict frame of a known size: the switches are settled before the window grows, a size of 1 grows nothing" {
    // ZSTD_compressBegin_usingCDict_internal: ZSTD_CCtxParams_init_internal
    // resolves the row match finder and the post-splitter on the CDict's
    // parameters, then the window log is raised to the (limited) source size
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var dict: [2000]u8 = undefined;
    words(&dict, 63);
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var lazy = try cdict.CDict.init(gpa, &dict, 5);
    defer lazy.deinit();
    try std.testing.expect(lazy.ms.cp.window_log <= 14); // the row match finder wants more than 2^14
    _ = try comp.beginUsingCDictAdvanced(&lazy, .{}, 1);
    try std.testing.expectEqual(lazy.ms.cp.window_log, comp.cp.window_log);
    _ = try comp.beginUsingCDictAdvanced(&lazy, .{}, 100_000);
    try std.testing.expectEqual(@as(u32, 17), comp.cp.window_log);
    try std.testing.expect(!comp.c.ms.use_row);

    var ultra = try cdict.CDict.init(gpa, &dict, 19);
    defer ultra.deinit();
    try std.testing.expect(ultra.ms.cp.window_log < 17); // the post-splitter wants 2^17
    _ = try comp.beginUsingCDictAdvanced(&ultra, .{}, 100_000);
    try std.testing.expectEqual(@as(u32, 17), comp.cp.window_log);
    try std.testing.expect(!comp.c.split_blocks);
}

test "a stream's buffers: the input one unless stable_in_buffer, the output one unless stable_out_buffer (ZSTD_estimateCStreamSize)" {
    const gpa = std.testing.allocator;
    const cp = params.getInternal(3, params.unknown_size, 0, .no_attach_dict);
    const window: usize = @as(usize, 1) << @intCast(cp.window_log);
    const block: usize = @min(128 << 10, window);
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    for ([_]bool{ false, true }) |buffered| for ([_]bool{ false, true }) |stable_in| for ([_]bool{ false, true }) |stable_out| {
        try comp.begin(cp, null, .{ .level = 3, .checksum = false, .advanced = .{ .stable_in_buffer = stable_in, .stable_out_buffer = stable_out } }, buffered, .{});
        try std.testing.expectEqual(if (buffered and !stable_in) window + block else 0, comp.in_buff.len);
        try std.testing.expectEqual(if (buffered and !stable_out) frame.compressBound(block) + 1 else 0, comp.out_buff.len);
    };
}

test "external sequences (the multithreaded jobs'): a block under 7 bytes skips them by bytes from btopt on, a block takes them, a producer cannot be combined" {
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    inline for (.{ params.Strategy.btlazy2, params.Strategy.btopt, params.Strategy.btultra }) |strat| {
        var comp: Compressor = .initEmpty(gpa);
        defer comp.deinit();
        var local: frame.LocalCDict = .{ .cdict = undefined, .made = false };
        try comp.initStream2(.{ .level = 3, .checksum = false, .advanced = .{ .strategy = strat } }, 5, null, false, &local);
        var seqs = [_]ldm.RawSeq{.{ .offset = 1, .lit_length = 0, .match_length = 100 }};
        comp.c.extern_seqs = .{ .seq = &seqs, .size = 1 };
        var dst: [64]u8 = undefined;
        _ = try comp.compressContinue(&dst, "abcde", false);
        try std.testing.expectEqual(@as(usize, 0), comp.c.extern_seqs.pos);
        if (@backingInt(strat) >= @backingInt(params.Strategy.btopt)) {
            // ZSTD_ldm_skipRawSeqStoreBytes
            try std.testing.expectEqual(@as(usize, 5), comp.c.extern_seqs.pos_in_sequence);
            try std.testing.expectEqual(@as(u32, 100), seqs[0].match_length);
        } else {
            // ZSTD_ldm_skipSequences
            try std.testing.expectEqual(@as(usize, 0), comp.c.extern_seqs.pos_in_sequence);
            try std.testing.expectEqual(@as(u32, 95), seqs[0].match_length);
        }
    }

    var src: [2000]u8 = undefined;
    words(src[0..1000], 64);
    @memcpy(src[1000..], src[0..1000]);
    const dst = try gpa.alloc(u8, 8192);
    defer gpa.free(dst);
    var local: frame.LocalCDict = .{ .cdict = undefined, .made = false };
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    try comp.initStream2(.{ .level = 3, .checksum = false }, 2000, null, false, &local);
    var one = [_]ldm.RawSeq{.{ .offset = 1000, .lit_length = 1000, .match_length = 1000 }};
    comp.c.extern_seqs = .{ .seq = &one, .size = 1 };
    var n = try comp.compressContinue(dst, &src, false);
    n += try comp.writeEpilogue(dst[n..]);
    try std.testing.expectEqual(@as(usize, 1), comp.c.extern_seqs.pos); // taken
    try decodesTo(gpa, dst[0..n], &src);

    var rp: RunProducer = .{ .n_seq = 0, .n_lit = 1 };
    try comp.initStream2(.{ .level = 3, .checksum = false, .sequence_producer = rp.producer() }, 2000, null, false, &local);
    var two = [_]ldm.RawSeq{.{ .offset = 1000, .lit_length = 1000, .match_length = 1000 }};
    comp.c.extern_seqs = .{ .seq = &two, .size = 1 };
    try std.testing.expectError(error.ParameterCombinationUnsupported, comp.compressContinue(dst, &src, false));
}

/// A sequence producer for a block of one byte repeated: `n_seq` matches at
/// offset 1 and `n_lit` literals in all, the first of them before the first
/// match (n_seq 0, or a block that is not a run: literals only).
const RunProducer = struct {
    n_seq: u32,
    n_lit: u32,

    fn producer(p: *RunProducer) seqapi.SequenceProducer {
        return .{ .context = p, .produce = produce };
    }

    fn produce(ctx: ?*anyopaque, out: []seqapi.Sequence, src: []const u8, dict: []const u8, level: i32, window_size: usize) seqapi.SequenceProducer.ProduceError!usize {
        _ = dict;
        _ = level;
        _ = window_size;
        const p: *RunProducer = @ptrCast(@alignCast(ctx.?));
        if (p.n_seq == 0 or src[0] != 'z') {
            out[0] = delim(@intCast(src.len));
            return 1;
        }
        const total: u32 = @intCast(src.len - p.n_lit);
        const base = total / p.n_seq;
        var i: u32 = 0;
        while (i < p.n_seq) : (i += 1) {
            const ml = if (i + 1 == p.n_seq) total - base * (p.n_seq - 1) else base;
            out[i] = .{ .offset = 1, .lit_length = if (i == 0) 1 else 0, .match_length = ml };
        }
        out[p.n_seq] = delim(p.n_lit - 1);
        return p.n_seq + 1;
    }
};

/// The block of a run of 1024 'z' made by `p`: the frame's first block, or
/// (`after_first`) its second, after a raw block of "abc".
fn runBlock(comp: *Compressor, dst: []u8, p: *RunProducer, after_first: bool, adv: params.Advanced) !BlockInfo {
    var local: frame.LocalCDict = .{ .cdict = undefined, .made = false };
    const run: [1024]u8 = @splat('z');
    try comp.initStream2(.{ .level = 3, .checksum = false, .advanced = adv, .sequence_producer = p.producer() }, if (after_first) 1027 else 1024, null, false, &local);
    var n: usize = 0;
    if (after_first) n += try comp.compressContinue(dst, "abc", false);
    n += try comp.compressContinue(dst[n..], &run, true);
    const first = blockInfo(dst, headerLen(dst));
    return if (after_first) blockInfo(dst, first.next) else first;
}

test "a run is an RLE block exactly when it compresses to fewer than 25 bytes (ZSTD_compressBlock_internal, ZSTD_compressSeqStore_singleBlock)" {
    // the compressed size is read off the same run as the frame's first block
    // (never RLE); behind a raw block the entropy tables are the same
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const dst = try gpa.alloc(u8, 4096);
    defer gpa.free(dst);
    inline for (.{ false, true }) |split| {
        var adv: params.Advanced = .{};
        if (split) adv.split_after_sequences = .enable;
        var below = false;
        var at = false;
        var above = false;
        for ([_]u32{ 12, 13, 20, 40, 100 }) |n_lit| {
            var n: u32 = 1;
            while (n <= 200) : (n += 1) {
                var p: RunProducer = .{ .n_seq = n, .n_lit = n_lit };
                const alone = try runBlock(&comp, dst, &p, false, adv);
                if (alone.kind == 1) std.debug.print("split={} n_seq={d} alone is RLE\n", .{ split, n });
                try std.testing.expect(alone.kind != 1);
                const c_size: usize = if (alone.kind == 2) alone.size else 0;
                const second = try runBlock(&comp, dst, &p, true, adv);
                if ((c_size < 25) != (second.kind == 1)) std.debug.print("split={} n_seq={d} n_lit={d} alone kind={d} size={d} second kind={d} size={d}\n", .{ split, n, n_lit, alone.kind, alone.size, second.kind, second.size });
                try std.testing.expectEqual(c_size < 25, second.kind == 1);
                below = below or c_size < 25;
                at = at or c_size == 25;
                above = above or c_size > 25;
            }
        }
        if (!(below and at and above)) std.debug.print("split={} below={} at={} above={}\n", .{ split, below, at, above });
        try std.testing.expect(below and at and above);
    }
}

test "ZSTD_maybeRLE: with a target block size a run is an RLE block with fewer than 4 sequences and 10 literals only" {
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const dst = try gpa.alloc(u8, 4096);
    defer gpa.free(dst);
    const adv: params.Advanced = .{ .target_c_block_size = 1500 };
    const cases = [_]struct { n_seq: u32, n_lit: u32, rle: bool }{
        .{ .n_seq = 3, .n_lit = 9, .rle = true },
        .{ .n_seq = 1, .n_lit = 9, .rle = true },
        .{ .n_seq = 3, .n_lit = 10, .rle = false },
        .{ .n_seq = 4, .n_lit = 9, .rle = false },
        .{ .n_seq = 5, .n_lit = 9, .rle = false },
        .{ .n_seq = 3, .n_lit = 14, .rle = false },
    };
    for (cases) |c| {
        var p: RunProducer = .{ .n_seq = c.n_seq, .n_lit = c.n_lit };
        const b = try runBlock(&comp, dst, &p, true, adv);
        try std.testing.expectEqual(c.rle, b.kind == 1);
    }

    // a block that does not compress (noise): the superblock gives it up, one raw block
    var src: [1024]u8 = undefined;
    noise(&src, 0x9e3779b9);
    src[0] = 'q';
    var p: RunProducer = .{ .n_seq = 0, .n_lit = 1 };
    var local: frame.LocalCDict = .{ .cdict = undefined, .made = false };
    try comp.initStream2(.{ .level = 3, .checksum = false, .advanced = adv, .sequence_producer = p.producer() }, 1027, null, false, &local);
    var n = try comp.compressContinue(dst, "abc", false);
    n += try comp.compressContinue(dst[n..], &src, true);
    var all: [1027]u8 = undefined;
    @memcpy(all[0..3], "abc");
    @memcpy(all[3..], &src);
    const b2 = blockInfo(dst, blockInfo(dst, headerLen(dst)).next);
    try std.testing.expectEqual(@as(u2, 0), b2.kind);
    try std.testing.expectEqual(@as(usize, 1024), b2.size);
    try decodesTo(gpa, dst[0..n], &all);
}

test "generateSequences with split blocks: a last block under 7 bytes is refused (ZSTD_compressBlock_splitBlock)" {
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var out: [16]seqapi.Sequence = undefined;
    try std.testing.expectError(error.SequenceProducerFailed, comp.generateSequences(&out, "abc", .{ .level = 3, .checksum = false, .advanced = .{ .split_after_sequences = .enable } }));
}

const Seg = struct { noise: bool, len: usize };

fn splitInput(gpa: std.mem.Allocator, layout: []const Seg) ![]u8 {
    var total: usize = 0;
    for (layout) |s| total += s.len;
    const buf = try gpa.alloc(u8, total);
    var at: usize = 0;
    for (layout, 0..) |s, i| {
        if (s.noise) noise(buf[at..][0..s.len], @intCast(0x1000 + i)) else words(buf[at..][0..s.len], 70 + i);
        at += s.len;
    }
    return buf;
}

test "split blocks over text and noise: every partition, a raw one in the middle and a raw last one with trailing literals, decodes (ZSTD_compressBlock_splitBlock)" {
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const layouts = [_][]const Seg{
        &.{ .{ .noise = false, .len = 30000 }, .{ .noise = true, .len = 20000 }, .{ .noise = false, .len = 30000 }, .{ .noise = true, .len = 20000 } },
        &.{ .{ .noise = true, .len = 15000 }, .{ .noise = false, .len = 40000 }, .{ .noise = true, .len = 15000 }, .{ .noise = false, .len = 30000 } },
        &.{ .{ .noise = false, .len = 20000 }, .{ .noise = true, .len = 12000 }, .{ .noise = false, .len = 20000 }, .{ .noise = true, .len = 12000 }, .{ .noise = false, .len = 20000 }, .{ .noise = true, .len = 8000 } },
        &.{ .{ .noise = false, .len = 50000 }, .{ .noise = true, .len = 30000 } },
        &.{ .{ .noise = true, .len = 30000 }, .{ .noise = false, .len = 50000 }, .{ .noise = true, .len = 3000 } },
    };
    const dst = try gpa.alloc(u8, 140_000);
    defer gpa.free(dst);
    const part = try gpa.alloc(u8, 140_000);
    defer gpa.free(part);
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    for (layouts) |layout| {
        const src = try splitInput(gpa, layout);
        defer gpa.free(src);
        for ([_]i32{ 3, 7, 12, 16, 19 }) |level| {
            // 16 and up: the block splitter of the encoder (btopt and larger, window 2^17 and up)
            const opts: frame.Options = .{ .level = level, .checksum = false, .advanced = if (level >= 16) .{} else .{ .split_after_sequences = .enable } };
            const n = try comp.compressFrame(dst, src, opts);
            try decodesTo(gpa, dst[0..n], src);
            if (level == 3) continue;
            // a partition that starts with 0..2 bytes of room left is refused, not a bad slice
            var at = headerLen(dst);
            while (true) {
                const b = blockInfo(dst, at);
                for ([_]usize{ 0, 1, 2 }) |extra| {
                    const room = b.next + extra;
                    if (room < 18 or room >= n) continue;
                    if (comp.compressFrame(part[0..room], src, opts)) |m| {
                        try decodesTo(gpa, part[0..m], src);
                    } else |e| try std.testing.expectEqual(error.DstSizeTooSmall, e);
                }
                if (b.last) break;
                at = b.next;
            }
        }
    }
}

/// A block of `seqs` and bytes that follow them: 12 sequences of random
/// lengths and offsets over eight letters, and 10 trailing literals.
fn seqBlock(buf: []u8, seqs: []seqapi.Sequence, seed: u32) usize {
    var st = seed;
    var pos: usize = 0;
    var i: usize = 0;
    while (i < 12) : (i += 1) {
        st = st *% 1664525 +% 1013904223;
        const ll: u32 = 3 + (st >> 16) % 9;
        var k: u32 = 0;
        while (k < ll) : (k += 1) {
            st = st *% 1664525 +% 1013904223;
            buf[pos] = "abcdefgh"[(st >> 16) % 8];
            pos += 1;
        }
        st = st *% 1664525 +% 1013904223;
        const ml: u32 = 4 + (st >> 16) % 12;
        st = st *% 1664525 +% 1013904223;
        const off: u32 = 1 + (st >> 16) % @as(u32, @intCast(pos));
        k = 0;
        while (k < ml) : (k += 1) {
            buf[pos] = buf[pos - off];
            pos += 1;
        }
        seqs[i] = .{ .offset = off, .lit_length = ll, .match_length = ml };
    }
    var k: usize = 0;
    while (k < 10) : (k += 1) {
        st = st *% 1664525 +% 1013904223;
        buf[pos] = "abcdefgh"[(st >> 16) % 8];
        pos += 1;
    }
    seqs[12] = delim(10);
    return pos;
}

test "a block of no sequences hands the old sequence tables on (ZSTD_entropyCompressSeqStore_internal)" {
    if (!@import("params.zig").all_strategies) return error.SkipZigTest;
    // block 3 of [B, q-run, B] is block 2 of [B, B]: the run's block has no
    // sequences, and the tables of B stand for the block after it
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var blk: [400]u8 = undefined;
    var bseqs: [13]seqapi.Sequence = undefined;
    const len = seqBlock(&blk, &bseqs, 77);
    const q: [100]u8 = @splat('q');
    var src_a: [1000]u8 = undefined;
    @memcpy(src_a[0..len], blk[0..len]);
    @memcpy(src_a[len..][0..100], &q);
    @memcpy(src_a[len + 100 ..][0..len], blk[0..len]);
    const sa = src_a[0 .. 2 * len + 100];
    var seqs_a: [27]seqapi.Sequence = undefined;
    @memcpy(seqs_a[0..13], &bseqs);
    seqs_a[13] = delim(100);
    @memcpy(seqs_a[14..27], &bseqs);
    var src_b: [800]u8 = undefined;
    @memcpy(src_b[0..len], blk[0..len]);
    @memcpy(src_b[len..][0..len], blk[0..len]);
    const sb = src_b[0 .. 2 * len];
    var seqs_b: [26]seqapi.Sequence = undefined;
    @memcpy(seqs_b[0..13], &bseqs);
    @memcpy(seqs_b[13..26], &bseqs);
    const opts: frame.Options = .{ .level = 7, .checksum = false, .advanced = .{ .block_delimiters = .explicit } };
    var fa: [2048]u8 = undefined;
    var fb: [2048]u8 = undefined;
    const na = try comp.compressSequences(&fa, &seqs_a, sa, opts);
    const nb = try comp.compressSequences(&fb, &seqs_b, sb, opts);
    try decodesTo(gpa, fa[0..na], sa);
    try decodesTo(gpa, fb[0..nb], sb);
    const a1 = blockInfo(&fa, headerLen(&fa));
    const a2 = blockInfo(&fa, a1.next);
    const a3 = blockInfo(&fa, a2.next);
    const b1 = blockInfo(&fb, headerLen(&fb));
    const b2 = blockInfo(&fb, b1.next);
    try std.testing.expectEqual(@as(u2, 2), a2.kind);
    try std.testing.expectEqual(@as(u2, 2), a3.kind);
    try std.testing.expectEqualSlices(u8, fb[b2.at..b2.next], fa[a3.at..a3.next][0..]);
}

test "compressSequencesAndLiterals: the literal limit is libzstd 1.5.7's 128 KB, not max_block_size or the window; and its refusals" {
    // zstd_compress.c:7536 (`compressedSeqsSize > blockSizeMax`) after
    // huf_compress.c:1352 (HUF_BLOCKSIZE_MAX); frames and errors measured on
    // libzstd 1.5.7 (ZSTD_compressSequencesAndLiterals, level 3, one block of
    // 'q' literals, `ZSTD_c_maxBlockSize` / `ZSTD_c_windowLog` as listed)
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const q = try gpa.alloc(u8, 300_000);
    defer gpa.free(q);
    @memset(q, 'q');
    const dst = try gpa.alloc(u8, 4096);
    defer gpa.free(dst);
    const Case = struct { n: u32, max_block: ?u32, wlog: ?u32, want: []const u8 };
    const cases = [_]Case{
        .{ .n = 1024, .max_block = 1024, .wlog = null, .want = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x00, 0x03, 0x25, 0x00, 0x00, 0x05, 0x40, 0x71, 0x00 } },
        .{ .n = 1025, .max_block = 1024, .wlog = null, .want = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x01, 0x03, 0x25, 0x00, 0x00, 0x15, 0x40, 0x71, 0x00 } },
        .{ .n = 1100, .max_block = 1024, .wlog = null, .want = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x4c, 0x03, 0x25, 0x00, 0x00, 0xc5, 0x44, 0x71, 0x00 } },
        .{ .n = 2000, .max_block = 1024, .wlog = null, .want = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x60, 0xd0, 0x06, 0x25, 0x00, 0x00, 0x05, 0x7d, 0x71, 0x00 } },
        .{ .n = 1025, .max_block = null, .wlog = 10, .want = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x40, 0x00, 0x01, 0x03, 0x25, 0x00, 0x00, 0x15, 0x40, 0x71, 0x00 } },
        .{ .n = 2000, .max_block = null, .wlog = 10, .want = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x40, 0x00, 0xd0, 0x06, 0x25, 0x00, 0x00, 0x05, 0x7d, 0x71, 0x00 } },
        .{ .n = 5000, .max_block = null, .wlog = 10, .want = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x40, 0x00, 0x88, 0x12, 0x2d, 0x00, 0x00, 0x8d, 0x38, 0x01, 0x71, 0x00 } },
        .{ .n = 131072, .max_block = null, .wlog = null, .want = &.{ 0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0x00, 0x00, 0x02, 0x00, 0x2d, 0x00, 0x00, 0x0d, 0x00, 0x20, 0x71, 0x00 } },
    };
    for (cases) |c| {
        const opts: frame.Options = .{ .level = 3, .checksum = false, .advanced = .{ .block_delimiters = .explicit, .max_block_size = c.max_block, .window_log = c.wlog } };
        const n = try comp.compressSequencesAndLiterals(dst, &.{delim(c.n)}, q[0..c.n], c.n, opts);
        try std.testing.expectEqualSlices(u8, c.want, dst[0..n]);
        if (c.wlog == null) try decodesTo(gpa, dst[0..n], q[0..c.n]);
    }
    const expl: frame.Options = .{ .level = 3, .checksum = false, .advanced = .{ .block_delimiters = .explicit } };
    for ([_]u32{ 131073, 200_000, 300_000 }) |n| {
        try std.testing.expectError(error.CannotProduceUncompressedBlock, comp.compressSequencesAndLiterals(dst, &.{delim(n)}, q[0..n], n, expl));
    }

    // two blocks of five literals, as libzstd frames them; a match with no literal before it
    // (offset 5 into a 100-byte raw dictionary) is no empty frame
    const ten = "abcdefghij";
    var n = try comp.compressSequencesAndLiterals(dst, &.{ delim(5), delim(5) }, ten, 10, expl);
    try std.testing.expectEqualSlices(u8, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x0a, 0x3c, 0x00, 0x00, 0x28, 'a', 'b', 'c', 'd', 'e', 0x00, 0x3d, 0x00, 0x00, 0x28, 'f', 'g', 'h', 'i', 'j', 0x00 }, dst[0..n]);
    try decodesTo(gpa, dst[0..n], ten);
    var dict: [100]u8 = undefined;
    for (&dict, 0..) |*b, i| b.* = ten[i % 10];
    n = try comp.compressSequencesAndLiterals(dst, &.{ .{ .offset = 5, .lit_length = 0, .match_length = 20 }, delim(0) }, "", 20, .{ .level = 3, .checksum = false, .dict = .{ .raw = .{ .bytes = &dict } }, .advanced = .{ .block_delimiters = .explicit } });
    try std.testing.expectEqualSlices(u8, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x14, 0x35, 0x00, 0x00, 0x00, 0x01, 0x00, 0xa0, 0x0b, 0x10 }, dst[0..n]);
    // blocks that do not compress cannot be stored raw without the input
    try std.testing.expectError(error.CannotProduceUncompressedBlock, comp.compressSequencesAndLiterals(dst, &.{delim(10)}, ten, 10, expl));
    try std.testing.expectError(error.CannotProduceUncompressedBlock, comp.compressSequencesAndLiterals(dst, &.{ delim(0), delim(10) }, ten, 10, expl));
    try std.testing.expectError(error.ExternalSequencesInvalid, comp.compressSequencesAndLiterals(dst, &.{delim(0)}, "", 0, expl));

    // at least one end-of-block; the literals consumed entirely and exactly; a bad parameter
    try std.testing.expectError(error.ExternalSequencesInvalid, comp.compressSequencesAndLiterals(dst, &.{}, "", 0, expl));
    try std.testing.expectError(error.ExternalSequencesInvalid, comp.compressSequencesAndLiterals(dst, &.{ delim(5), delim(5) }, "abcdefghijk", 10, expl));
    try std.testing.expectError(error.ParameterOutOfBound, comp.compressSequencesAndLiterals(dst, &.{delim(10)}, "abcdefghij", 10, .{ .level = 3, .checksum = false, .advanced = .{ .block_delimiters = .explicit, .window_log = 99 } }));
}

test "compressSequences: a block that barely compresses is stored raw (ZSTD_entropyCompressSeqStore)" {
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var dst: [2048]u8 = undefined;
    const expl: params.Advanced = .{ .block_delimiters = .explicit };

    // 128 uniformly random symbols: the Huffman-coded literals cross the "worth it" line
    // somewhere in this range; the frame path (ZSTD_entropyCompressSeqStore_wExtLitBuffer)
    // and the sequence path must put every length on the same side
    var rp: RunProducer = .{ .n_seq = 0, .n_lit = 1 };
    var buf: [1024]u8 = undefined;
    var len: usize = 340;
    var raw_seen = false;
    var coded_seen = false;
    while (len <= 380) : (len += 1) {
        noise(buf[0..len], 0x2545f491);
        for (buf[0..len]) |*b| b.* &= 0x7f;
        const a = try comp.compressSequences(&dst, &.{delim(@intCast(len))}, buf[0..len], .{ .level = 3, .checksum = false, .advanced = expl });
        const kind_a = blockInfo(&dst, headerLen(&dst)).kind;
        var f2: [2048]u8 = undefined;
        _ = a;
        _ = try comp.compressFrame(&f2, buf[0..len], .{ .level = 3, .checksum = false, .sequence_producer = rp.producer() });
        const kind_b = blockInfo(&f2, headerLen(&f2)).kind;
        try std.testing.expectEqual(kind_b, kind_a);
        // block types libzstd 1.5.7 (ZSTD_compressSequences, level 3) gives for the same bytes:
        // raw up to 348, compressed 349, raw 350-351, compressed 352-354, raw 355-361,
        // compressed 362-368, raw 369-371, compressed from 372
        const coded_ref = (len == 349) or (len >= 352 and len <= 354) or (len >= 362 and len <= 368) or len >= 372;
        try std.testing.expectEqual(@as(@TypeOf(kind_a), if (coded_ref) 2 else 0), kind_a);
        raw_seen = raw_seen or kind_a == 0;
        coded_seen = coded_seen or kind_a == 2;
    }
    try std.testing.expect(raw_seen and coded_seen);
}

test "compressSequencesAndLiterals: whatever the room, a block that does not fit is an error, never a bad slice" {
    const gpa = std.testing.allocator;
    var comp: Compressor = .initEmpty(gpa);
    defer comp.deinit();
    var lits: [600]u8 = undefined;
    words(&lits, 81);
    var dst: [1024]u8 = undefined;
    const expl: frame.Options = .{ .level = 3, .checksum = false, .advanced = .{ .block_delimiters = .explicit } };
    const full = try comp.compressSequencesAndLiterals(&dst, &.{ delim(300), delim(300) }, &lits, 600, expl);
    var fits = false;
    var room: usize = 18; // below it the header may not fit
    while (room <= full + 32) : (room += 1) {
        const n = comp.compressSequencesAndLiterals(dst[0..room], &.{ delim(300), delim(300) }, &lits, 600, expl) catch |e| {
            try std.testing.expectEqual(error.DstSizeTooSmall, e);
            try std.testing.expect(!fits); // once it fits, more room fits too
            continue;
        };
        fits = true;
        try std.testing.expectEqual(full, n);
    }
    try std.testing.expect(fits);
}
