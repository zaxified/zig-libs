// SPDX-License-Identifier: MIT
//! Branches of `frame.zig` and `stream.zig` that only a tight destination, a
//! rejected block or a stable input reach (libzstd 1.5.7 behaviour).

const std = @import("std");
const zstd = @import("root.zig");
const params = @import("params.zig");
const frame = @import("frame.zig");
const cdict = @import("cdict.zig");

const gpa = std.testing.allocator;

/// The block count of a zstd1 frame and, in `ends`, where each block ends.
fn blockEnds(f: []const u8, ends: []usize) usize {
    const fhd = f[4];
    const single_segment = fhd & 0x20 != 0;
    var at: usize = 5;
    at += @intFromBool(!single_segment);
    at += ([4]u8{ 0, 1, 2, 4 })[fhd & 3];
    const fcs: usize = fhd >> 6;
    at += if (fcs == 0) @intFromBool(single_segment) else @as(usize, 1) << @intCast(fcs);
    var n: usize = 0;
    while (true) {
        const h = @as(u32, f[at]) | @as(u32, f[at + 1]) << 8 | @as(u32, f[at + 2]) << 16;
        at += 3 + if ((h >> 1) & 3 == 1) 1 else h >> 3;
        ends[n] = at;
        n += 1;
        if (h & 1 != 0) return n;
    }
}

test "a split block with room for no block header after a partition is dstSize_tooSmall" {
    if (!params.all_strategies) return error.SkipZigTest;
    // the first half is noise with a short match now and then, the second
    // codes well: the post-splitter cuts between them
    const src = try gpa.alloc(u8, 120_000);
    defer gpa.free(src);
    var prng: std.Random.DefaultPrng = .init(92);
    const r = prng.random();
    r.bytes(src[0 .. src.len / 2]);
    var at: usize = 300;
    while (at + 5 < src.len / 2) : (at += 150) @memcpy(src[at..][0..5], src[at - 200 ..][0..5]);
    for (src[src.len / 2 ..]) |*c| c.* = "01234567"[r.uintLessThan(usize, 8)];
    const dst = try gpa.alloc(u8, zstd.compressBound(src.len));
    defer gpa.free(dst);
    const n = try zstd.compress(gpa, dst, src, .{ .level = 19, .checksum = false });
    var ends: [64]usize = undefined;
    const blocks = blockEnds(dst[0..n], &ends);
    try std.testing.expect(blocks > 1); // the block was split
    const small = try gpa.alloc(u8, n);
    defer gpa.free(small);
    for (ends[0 .. blocks - 1]) |end| {
        for (0..3) |extra| {
            try std.testing.expectError(error.DstSizeTooSmall, zstd.compress(gpa, small[0 .. end + extra], src, .{ .level = 19, .checksum = false }));
        }
    }
}

test "compressSequencesAndLiterals: every destination too small is dstSize_tooSmall" {
    // two explicit blocks of matches at offset 1 over runs
    const seqs = [_]zstd.Sequence{
        .{ .offset = 1, .lit_length = 100, .match_length = 200 },
        .{ .offset = 0, .lit_length = 0, .match_length = 0 },
        .{ .offset = 1, .lit_length = 4, .match_length = 200 },
        .{ .offset = 0, .lit_length = 0, .match_length = 0 },
    };
    var lits: [104]u8 = undefined;
    for (&lits, 0..) |*c, i| c.* = @intCast(i);
    var comp: frame.Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const opts: frame.Options = .{ .level = 3, .checksum = false, .advanced = .{ .block_delimiters = .explicit } };
    var dst: [256]u8 = undefined;
    const n = try comp.compressSequencesAndLiterals(&dst, &seqs, &lits, 504, opts);
    for (0..n) |cap| {
        try std.testing.expectError(error.DstSizeTooSmall, comp.compressSequencesAndLiterals(dst[0..cap], &seqs, &lits, 504, opts));
    }
}

test "a frame header that leaves no room for a block header is dstSize_tooSmall" {
    // A content size of 8 bytes needs a length that 32 bits cannot say.
    if (@bitSizeOf(usize) < 64) return error.SkipZigTest;
    const literals: usize = @intCast(@as(u64, 1) << 33);
    // an 8-byte content size and a dictionary ID: 18 bytes of header
    var comp: frame.Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const seqs = [_]zstd.Sequence{ .{ .offset = 1, .lit_length = 4, .match_length = 200 }, .{ .offset = 0, .lit_length = 0, .match_length = 0 } };
    const opts: frame.Options = .{ .level = 3, .checksum = false, .dict = .{ .raw = .{ .bytes = @embedFile("testdata/zd-bytes.zdict") } }, .advanced = .{ .block_delimiters = .explicit } };
    var dst: [32]u8 = undefined;
    for (18..21) |cap| {
        try std.testing.expectError(error.DstSizeTooSmall, comp.compressSequencesAndLiterals(dst[0..cap], &seqs, "abcd", literals, opts));
    }
}

fn roundTrip(src: []const u8, seqs: []const zstd.Sequence) !void {
    var comp: frame.Compressor = .initEmpty(gpa);
    defer comp.deinit();
    const dst = try gpa.alloc(u8, zstd.compressBound(src.len) + 64);
    defer gpa.free(dst);
    const n = try comp.compressSequences(dst, seqs, src, .{ .level = 3, .checksum = false, .advanced = .{
        .block_delimiters = .explicit,
        .repcode_resolution = .enable,
        .validate_sequences = true,
    } });
    const back = try gpa.alloc(u8, src.len);
    defer gpa.free(back);
    const m = try zstd.decompress(gpa, back, dst[0..n]);
    try std.testing.expectEqualSlices(u8, src, back[0..m]);
}

test "a block that is stored raw does not confirm its repeat offsets" {
    var src: [1004 + 508]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(386);
    prng.random().bytes(src[0..1000]);
    // block 1: 1000 random bytes and 4 copied from 500 back; not worth coding
    @memcpy(src[1000..1004], src[500..504]);
    // block 2: 8 literals, then 500 bytes from 500 back
    @memcpy(src[1004..1012], "literals");
    for (1012..src.len) |i| src[i] = src[i - 500];
    try roundTrip(&src, &.{
        .{ .offset = 500, .lit_length = 1000, .match_length = 4 },
        .{ .offset = 0, .lit_length = 0, .match_length = 0 },
        .{ .offset = 500, .lit_length = 8, .match_length = 500 },
        .{ .offset = 0, .lit_length = 0, .match_length = 0 },
    });
}

test "a block that becomes RLE does not confirm its repeat offsets" {
    var src: [200 + 1000 + 520]u8 = undefined;
    // block 1: a run of words, so that block 2 is not the first
    for (src[0..200], 0..) |*b, i| b.* = "0123456789"[i % 10];
    // block 2: one byte repeated, coded with offset 7
    @memset(src[200..1200], 'z');
    // block 3: 20 literals, then the last 7 repeated
    @memcpy(src[1200..1220], "abcdefghijklmnopqrst");
    for (1220..src.len) |i| src[i] = src[i - 7];
    try roundTrip(&src, &.{
        .{ .offset = 10, .lit_length = 10, .match_length = 190 },
        .{ .offset = 0, .lit_length = 0, .match_length = 0 },
        .{ .offset = 7, .lit_length = 7, .match_length = 993 },
        .{ .offset = 0, .lit_length = 0, .match_length = 0 },
        .{ .offset = 7, .lit_length = 20, .match_length = 500 },
        .{ .offset = 0, .lit_length = 0, .match_length = 0 },
    });
}

test "a CDict frame reports the switches it runs with, resolved before the window grows" {
    if (!params.all_strategies) return error.SkipZigTest;
    var dict: [2000]u8 = undefined;
    for (&dict, 0..) |*b, i| b.* = @intCast(i % 97);
    var lazy = try cdict.CDict.init(gpa, &dict, 5);
    defer lazy.deinit();
    var comp: frame.Compressor = .initEmpty(gpa);
    defer comp.deinit();
    try std.testing.expect(lazy.ms.cp.window_log <= 14);
    const opts = try comp.beginUsingCDictAdvanced(&lazy, .{}, 100_000);
    try std.testing.expectEqual(zstd.Switch.disable, opts.advanced.row_match_finder);
}

test "a single-threaded frame after a multithreaded one reports its own progress" {
    var s = try zstd.Stream.init(gpa, .{ .level = 1, .advanced = .{ .nb_workers = 2 } });
    defer s.deinit();
    const src: [70_000]u8 = @splat('r');
    var out_buf: [4096]u8 = undefined;
    var in: zstd.InBuffer = .{ .src = &src };
    var first: zstd.OutBuffer = .{ .dst = &out_buf };
    // a first call that is not `end`: the size is unknown, so the workers run
    _ = try s.compressStream2(&first, &in, .@"continue");
    while (true) {
        var out: zstd.OutBuffer = .{ .dst = &out_buf };
        if (try s.compressStream2(&out, &in, .end) == 0) break;
    }
    try std.testing.expectEqual(@as(u64, src.len), s.frameProgression().consumed);
    try s.reset(.{ .level = 1 });
    in = .{ .src = src[0..100] };
    var out: zstd.OutBuffer = .{ .dst = &out_buf };
    try std.testing.expectEqual(@as(usize, 0), try s.compressStream2(&out, &in, .end));
    const p = s.frameProgression();
    try std.testing.expectEqual(@as(u64, 100), p.consumed);
    try std.testing.expectEqual(@as(u64, out.pos), p.produced);
}

test "stable input: `end` with little room still ends a frame whose blocks are all compressed" {
    const src = try gpa.alloc(u8, 1 << 17);
    defer gpa.free(src);
    for (src, 0..) |*b, i| b.* = @intCast(i * 31 % 251);
    var s = try zstd.Stream.init(gpa, .{ .level = 1, .checksum = false, .advanced = .{ .stable_in_buffer = true } });
    defer s.deinit();
    const dst = try gpa.alloc(u8, 1 << 18);
    defer gpa.free(dst);
    var in: zstd.InBuffer = .{ .src = src };
    var out: zstd.OutBuffer = .{ .dst = dst };
    _ = try s.compressStream2(&out, &in, .@"continue");
    try std.testing.expectEqual(src.len, in.pos);
    var done = false;
    var calls: u32 = 0;
    while (!done and calls < 100) : (calls += 1) {
        out.dst = dst[0..@min(dst.len, out.pos + 2)];
        done = try s.compressStream2(&out, &in, .end) == 0;
    }
    try std.testing.expect(done);
    const back = try gpa.alloc(u8, src.len);
    defer gpa.free(back);
    const n = try zstd.decompress(gpa, back, dst[0..out.pos]);
    try std.testing.expectEqualSlices(u8, src, back[0..n]);
}
