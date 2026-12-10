// SPDX-License-Identifier: MIT

//! `block_asm` (the `fast` and `dfast` match finders' block loops in
//! assembly) against the Zig loops they replace: the same frames, byte for
//! byte, over the corpus and the parameters that steer the loops' branches.

const std = @import("std");
const zstd = @import("root.zig");
const match = @import("match.zig");
const corpus = @import("testdata/corpus.zig");

const gpa = std.testing.allocator;

fn frame(on: bool, src: []const u8, opts: zstd.Options) ![]u8 {
    match.setBlockAsmForTest(on);
    return zstd.compressAlloc(gpa, src, opts);
}

fn expectSame(src: []const u8, opts: zstd.Options) !void {
    const a = try frame(true, src, opts);
    defer gpa.free(a);
    const b = try frame(false, src, opts);
    defer gpa.free(b);
    try std.testing.expectEqualSlices(u8, b, a);
    const out = try zstd.decompressAlloc(gpa, a, src.len);
    defer gpa.free(out);
    try std.testing.expectEqualSlices(u8, src, out);
}

/// The parameter sets, for each strategy: each `mls` (its hash),
/// `target_length` on both sides of `fast`'s `step > 4` (the second-position
/// table write), small tables (index collisions, candidates below the
/// prefix), negative levels (large steps) and long-distance matching (the
/// loops over short ranges between LDM matches, `ilimit` saturated).
const option_sets = blk: {
    const fast: zstd.Advanced = .{ .strategy = .fast };
    const dfast: zstd.Advanced = .{ .strategy = .dfast };
    var sets: []const zstd.Options = &.{};
    for ([_]zstd.Advanced{ fast, dfast }) |base| {
        for ([_]u32{ 4, 5, 6, 7 }) |mm| {
            var a = base;
            a.min_match = mm;
            sets = sets ++ [_]zstd.Options{.{ .level = 1, .advanced = a }};
        }
        var small = base;
        small.hash_log = 8;
        small.chain_log = 7;
        small.window_log = 10;
        var ldm = base;
        ldm.long_distance_matching = .enable;
        ldm.window_log = 20;
        sets = sets ++ [_]zstd.Options{ .{ .level = 1, .advanced = small }, .{ .level = 1, .advanced = ldm } };
    }
    for ([_]u32{ 0, 4, 9 }) |tl| {
        var a = fast;
        a.target_length = tl;
        sets = sets ++ [_]zstd.Options{.{ .level = 1, .advanced = a }};
    }
    break :blk sets ++ [_]zstd.Options{ .{ .level = 2 }, .{ .level = 3 }, .{ .level = 4 }, .{ .level = -5 }, .{ .level = -100 } };
};

test "block_asm: the same frames as the Zig loops over the corpus and the loops' parameters" {
    if (!match.block_asm_supported) return error.SkipZigTest;
    defer match.setBlockAsmForTest(true);
    const entries0 = match.blockAsmEntriesForTest();
    var frames: usize = 0;
    for (corpus.cases) |case| {
        if (case.len > 300_000) continue;
        const src = try gpa.alloc(u8, case.len);
        defer gpa.free(src);
        corpus.generate(case, src);
        for (option_sets) |opts| {
            try expectSame(src, opts);
            frames += 1;
        }
    }
    try std.testing.expect(frames > 200);
    // Teeth: both loops ran (a loop that never entered would make every
    // comparison above vacuous).
    const entries1 = match.blockAsmEntriesForTest();
    try std.testing.expect(entries1[0] - entries0[0] > 100);
    try std.testing.expect(entries1[1] - entries0[1] > 100);
}

test "block_asm: lengths past u16 (the long-length flag), runs, literals at the block's end" {
    if (!match.block_asm_supported) return error.SkipZigTest;
    defer match.setBlockAsmForTest(true);
    var prng: std.Random.DefaultPrng = .init(0xfa57_a53);
    const rnd = prng.random();
    // A long literal run (incompressible), then a long match (its repeat
    // and a zero run), then short text with repeats right up to the end.
    const len = 300_000;
    const src = try gpa.alloc(u8, len);
    defer gpa.free(src);
    rnd.bytes(src[0..90_000]);
    @memcpy(src[90_000..180_000], src[0..90_000]);
    @memset(src[180_000..260_000], 0);
    for (src[260_000..], 0..) |*b, i| b.* = "abcabcabd"[i % 9] +% @as(u8, @intCast(i / 4000));
    for ([_]i32{ 1, 2, 3, 4, -1 }) |level| {
        try expectSame(src, .{ .level = level });
        try expectSame(src, .{ .level = level, .advanced = .{ .window_log = 17 } });
    }
    // Every tail length after a match: the literal copy's byte path.
    for (0..40) |tail| {
        const s = try gpa.alloc(u8, 4096 + tail);
        defer gpa.free(s);
        for (s, 0..) |*b, i| b.* = @intCast(i % 251);
        rnd.bytes(s[4096..]);
        try expectSame(s, .{ .level = 1 });
        try expectSame(s, .{ .level = 3 });
    }
}
