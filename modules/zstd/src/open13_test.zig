// SPDX-License-Identifier: MIT
//! Branches of `frame.zig` that only an input built for them reaches
//! (libzstd 1.6.0 behaviour).

const std = @import("std");
const zstd = @import("root.zig");
const cases = @import("testdata/chunk_cases.zig");
const params = @import("params.zig");

const gpa = std.testing.allocator;

test "after a partition stored raw, a split block with room for no block header is dstSize_tooSmall" {
    // The lazy strategy it asks for is not in a `-Dprofile=small` build.
    if (!params.all_strategies) return error.SkipZigTest;
    // One block of 340 sequences, each a 5-byte match after 250 literals that
    // hold no match (so the search never steps over a position): 200 in
    // 8-bit noise, then 140 in 6-bit noise and 20000 bytes more of that. The
    // literals of the two kinds code far better apart, so the post-splitter
    // cuts once, in the middle of the sequences: 170 of them in 8-bit noise.
    // They cost about what they save, so that partition does not shrink and
    // is stored raw -- the one outcome that can fill the destination to the
    // last byte (a compressed partition leaves the bit stream's margin).
    const input: cases.Input = .{ .kind = .random, .len = 106700, .seed = 92, .script = "u200:250:5:30000 m55700:3f @51000 u140:250:5:30000" };
    const src = try gpa.alloc(u8, input.len);
    defer gpa.free(src);
    input.fill(src);

    const opts: zstd.Options = .{ .level = 6, .checksum = false, .advanced = .{
        .window_log = 18,
        .hash_log = 18,
        .chain_log = 18,
        .search_log = 5,
        .min_match = 5,
        .target_length = 0,
        .strategy = .lazy,
        .row_match_finder = .disable,
        .split_after_sequences = .enable,
    } };
    const dst = try gpa.alloc(u8, zstd.compressBound(src.len));
    defer gpa.free(dst);
    const n = try zstd.compress(gpa, dst, src, opts);
    const f = dst[0..n];
    // the frame header, then the first block's header
    const fhd = f[4];
    const single_segment = fhd & 0x20 != 0;
    var at: usize = 5 + @as(usize, @intFromBool(!single_segment)) + ([4]u8{ 0, 1, 2, 4 })[fhd & 3];
    const fcs: u3 = @intCast(fhd >> 6);
    at += if (fcs == 0) @intFromBool(single_segment) else @as(usize, 1) << fcs;
    const h = @as(u32, f[at]) | @as(u32, f[at + 1]) << 8 | @as(u32, f[at + 2]) << 16;
    errdefer std.debug.print("{d} bytes, first block header {x} at {d}\n", .{ n, h, at });
    // the first partition: a raw block that is not the last
    try std.testing.expectEqual(@as(u32, 0), h & 7);
    const end = at + 3 + (h >> 3);
    try std.testing.expect(end < n);
    for (0..3) |extra| {
        try std.testing.expectError(error.DstSizeTooSmall, zstd.compress(gpa, dst[0 .. end + extra], src, opts));
    }
}
