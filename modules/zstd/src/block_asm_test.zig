// SPDX-License-Identifier: MIT

//! `block_asm` (the `fast` and `dfast` match finders' block loops in
//! assembly) against the Zig loops they replace: the same frames, byte for
//! byte, over the corpus and the parameters that steer the loops' branches.

const std = @import("std");
const zstd = @import("root.zig");
const match = @import("match.zig");
const corpus = @import("testdata/corpus.zig");
const long = @import("test_long.zig");

const gpa = std.testing.allocator;

fn frame(on: bool, src: []const u8, opts: zstd.Options) ![]u8 {
    match.setBlockAsmForTest(on);
    return zstd.compressAlloc(gpa, src, opts);
}

fn expectSame(src: []const u8, opts: zstd.Options) !void {
    const a = frame(true, src, opts) catch |e| {
        // `-Dprofile=small` compiles only `fast` and `dfast`: a level that
        // resolves past them for this input (level 4 on a small one is
        // `greedy`) is refused, and there are no block loops to compare. The
        // full lane's `small amd64` caught this (run 48742837038).
        if (e == error.LevelUnsupported and !zstd.all_strategies) return;
        return e;
    };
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
    for (corpus.cases, 0..) |case, case_i| {
        if (case.len > 300_000) continue;
        const src = try corpus.cached(case_i);
        for (option_sets, 0..) |opts, set_i| {
            // Short run: a large input takes every fourth parameter set, in
            // turn, so each set still meets many of them.
            if (!long.on() and case.len > 40_000 and (case_i + set_i) % 4 != 0) continue;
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

/// Fills `out` with the start of the de Bruijn sequence B(16, 4) over
/// 'a'..'p': no 4-byte string repeats within 65536 bytes, so the match
/// finders find nothing in it, yet Huffman halves it -- the block stays
/// compressed (a random filler makes it a raw block, which hides every
/// sequence the finder got wrong).
fn deBruijn(out: []u8) void {
    var a: [5]u8 = @splat(0);
    var n: usize = 0;
    db(&a, 1, 1, out, &n);
}
fn db(a: *[5]u8, t: usize, p: usize, out: []u8, n: *usize) void {
    if (t > 4) {
        if (4 % p == 0) for (a[1 .. p + 1]) |x| {
            if (n.* == out.len) return;
            out[n.*] = 'a' + x;
            n.* += 1;
        };
        return;
    }
    a[t] = a[t - p];
    db(a, t + 1, p, out, n);
    var j = a[t - p] + 1;
    while (j < 16) : (j += 1) {
        a[t] = j;
        db(a, t + 1, t, out, n);
    }
}

// `fast` reads `dummyAddr()`'s bytes, `dfast` its context's first eight
// (`prime_s`) in place of a candidate below the window, so the test stays
// branch-free; a second index check rejects a match on them. Input that
// holds those very bytes at positions whose table slots are still empty
// would take a match at index 0 without that check (mutants 5, 6, 34 of
// the 2026-12-10 delta).
test "block_asm: input holding the invalid-candidate stand-in bytes" {
    if (!match.block_asm_supported) return error.SkipZigTest;
    defer match.setBlockAsmForTest(true);
    const fast_dummy = [8]u8{ 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0 };
    for ([_]u32{ 4, 5, 6, 7 }) |mm| {
        // dfast's `prime_s` for this `mls`, as `match.zig` pre-shifts it
        const prime_s: u64 = switch (mm) {
            5 => @as(u64, 889523592379) << 24,
            6 => @as(u64, 227718039650203) << 16,
            7 => @as(u64, 58295818150454627) << 8,
            else => @as(u64, 2654435761) << 32,
        };
        var dfast_dummy: [8]u8 = undefined;
        std.mem.writeInt(u64, &dfast_dummy, prime_s, .little);
        // Early in a block (the step still 1-2), at every shift, each in a
        // frame of its own (empty tables): both positions of a turn.
        for (0..16) |shift| {
            var src: [4096]u8 = undefined;
            deBruijn(&src);
            @memcpy(src[20 + shift ..][0..8], &fast_dummy);
            @memcpy(src[60 + shift ..][0..8], &dfast_dummy);
            @memcpy(src[100 + shift ..][0..8], &fast_dummy);
            for ([_]zstd.Strategy{ .fast, .dfast }) |st| {
                try expectSame(&src, .{ .level = 1, .advanced = .{ .strategy = st, .min_match = mm } });
            }
        }
    }
}

// A literal run and a match length on each side of the `u16` limit: the
// long-length flag's comparisons (`> 0xFFFF` on the literal length and on
// `mLength - 3`; mutants 19, 20 of the 2026-12-10 delta).
test "block_asm: literal runs and match lengths at the u16 boundary" {
    if (!match.block_asm_supported) return error.SkipZigTest;
    defer match.setBlockAsmForTest(true);
    var prng: std.Random.DefaultPrng = .init(0x1_ffff);
    const rnd = prng.random();
    const levels = [_]i32{ 1, 3 };
    // Literals: a 4 KiB block seen twice, `n` bytes of de Bruijn text
    // ('a'..'p': compressible, no repeats), the block again. The block is
    // bytes 0x80.. so no match extends into the run, and long enough that
    // the search, its step grown over the run, still lands in it.
    const k = 4096;
    for (65520..65552) |n| {
        const src = try gpa.alloc(u8, 2 * k + n + k + 64);
        defer gpa.free(src);
        rnd.bytes(src);
        for (src) |*b| b.* |= 0x80;
        @memcpy(src[k .. 2 * k], src[0..k]);
        deBruijn(src[2 * k ..][0..n]);
        @memcpy(src[2 * k + n ..][0..k], src[0..k]);
        for (levels) |level| try expectSame(src, .{ .level = level });
    }
    // Matches: a period-1000 run whose one match spans `1000 + len` bytes.
    for (65537..65543) |len| {
        const src = try gpa.alloc(u8, 1000 + len + 64);
        defer gpa.free(src);
        rnd.bytes(src);
        for (1000..1000 + len) |i| src[i] = src[i - 1000];
        src[1000 + len] = src[len] +% 1;
        for (levels) |level| try expectSame(src, .{ .level = level });
    }
}
