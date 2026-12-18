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
