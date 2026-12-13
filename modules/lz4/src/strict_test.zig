// SPDX-License-Identifier: MIT

//! `decompressWith(.{ .strict = true })` against liblz4's verdicts
//! (`testdata/strict_cases.zig`, recipe `tools/capture-strict-cases.py`):
//! every block there decodes without the strict option, and with it the
//! verdict is the end-of-block rules' (the table's `rules` column, written
//! from the block format document), never laxer than liblz4's at an output
//! capacity of exactly the decoded length.

const std = @import("std");
const testing = std.testing;
const lz4 = @import("root.zig");
const table = @import("testdata/strict_cases.zig");

const strict: lz4.BlockDecodeOptions = .{ .strict = true };

test "strict: the verdict on every case is the format's rules, and never laxer than liblz4's" {
    var dst: [4096]u8 = undefined;
    var accepted: usize = 0;
    var refused: usize = 0;
    var liblz4_laxer: usize = 0;
    for (table.cases, 0..) |c, i| {
        // Without the option everything in the table decodes, to the length
        // the table records.
        const plain = lz4.decompressBlock(c.block, &dst) catch |e| {
            std.debug.print("case {d}: plain decode failed: {t}\n", .{ i, e });
            return e;
        };
        try testing.expectEqual(c.len, plain);

        const got = lz4.decompressBlockWith(c.block, &dst, strict);
        if (c.rules) {
            try testing.expectEqual(c.len, try got);
            accepted += 1;
        } else {
            try testing.expectError(error.EndOfBlockRule, got);
            refused += 1;
        }
        // liblz4 refuses whatever the rules refuse, bar the sequences its
        // short-match shortcut copies without the end check; it never refuses
        // what the rules accept.
        if (!c.ok) try testing.expect(!c.rules);
        if (c.ok and !c.rules) liblz4_laxer += 1;
    }
    // The table must exercise both verdicts, and the rules must differ from
    // liblz4's somewhere (the SPEC says where), or this test pins nothing.
    try testing.expect(accepted > 100);
    try testing.expect(refused > 50);
    try testing.expect(liblz4_laxer > 0);
}

test "strict: the default options are decompress, byte for byte" {
    var a: [4096]u8 = undefined;
    var b: [4096]u8 = undefined;
    for (table.cases) |c| {
        const n = try lz4.decompressBlock(c.block, &a);
        const m = try lz4.decompressBlockWith(c.block, &b, .{});
        try testing.expectEqual(n, m);
        try testing.expectEqualSlices(u8, a[0..n], b[0..m]);
    }
}

test "strict: the rules are measured against the decoded length, not the capacity" {
    // 13 literals and a 4-byte match leave 0 literals at the end: rule 2.
    // Extra capacity must not make it pass (liblz4 with spare capacity does).
    const blk = "\xd0abcdefghijklm\x01\x00\x00";
    var dst: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 17), try lz4.decompressBlock(blk, &dst));
    try testing.expectError(error.EndOfBlockRule, lz4.decompressBlockWith(blk, &dst, strict));
    try testing.expectError(error.EndOfBlockRule, lz4.decompressBlockWith(blk, dst[0..17], strict));
}

test "strict: literal-only blocks of any size pass, a match needs the last 5 and 12" {
    var dst: [64]u8 = undefined;
    // A block with no match is all literals: the last 5 bytes are literals
    // however short the block is.
    try testing.expectEqual(@as(usize, 3), try lz4.decompressBlockWith("\x30abc", &dst, strict));
    try testing.expectEqual(@as(usize, 0), try lz4.decompressBlockWith("\x00", &dst, strict));
    // 8 literals, a 4-byte match at offset 8, 5 literals: the match starts 9
    // bytes before the end (rule 3) although the last 5 are literals.
    try testing.expectError(error.EndOfBlockRule, lz4.decompressBlockWith("\x80abcdefgh\x08\x00\x50vwxyz", &dst, strict));
    // The same with a 8-byte match: 13 bytes before the end, accepted.
    try testing.expectEqual(@as(usize, 21), try lz4.decompressBlockWith("\x84abcdefgh\x08\x00\x50vwxyz", &dst, strict));
    // 4 literals at the end (rule 2) although the 24-byte match starts 28
    // bytes before the end.
    try testing.expectError(error.EndOfBlockRule, lz4.decompressBlockWith("\x8fabcdefgh\x08\x00\x05\x40vwxy", &dst, strict));
    try testing.expectEqual(@as(usize, 37), try lz4.decompressBlockWith("\x8fabcdefgh\x08\x00\x05\x50vwxyz", &dst, strict));
}

test "strict: a malformed block keeps its own error" {
    var dst: [64]u8 = undefined;
    try testing.expectError(error.Truncated, lz4.decompressBlockWith("", &dst, strict));
    try testing.expectError(error.Truncated, lz4.decompressBlockWith("\x10a\x01\x00", &dst, strict));
    try testing.expectError(error.BadOffset, lz4.decompressBlockWith("\x10a\x00\x00\x50vwxyz", &dst, strict));
    try testing.expectError(error.OutputTooSmall, lz4.decompressBlockWith("\x50hello", dst[0..4], strict));
}

test "strict: every block the encoder writes passes" {
    // The encoder obeys both rules at every level and size (the format's
    // minimum for a match is the thing it must clamp); the strict decoder
    // is the check from the outside.
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x5171c7);
    const rnd = prng.random();
    const src = try gpa.alloc(u8, 4000);
    defer gpa.free(src);
    const z = try gpa.alloc(u8, lz4.compressBlockBound(src.len));
    defer gpa.free(z);
    const out = try gpa.alloc(u8, src.len);
    defer gpa.free(out);
    const sizes = [_]usize{ 500, 1000, 2048, 3999, 4000 };
    for (0..300 + sizes.len) |i| {
        const n = if (i < 300) i else sizes[i - 300];
        // Runs and noise mixed, so there are matches near the end of blocks.
        for (src[0..n], 0..) |*b, j| b.* = if (rnd.uintLessThan(u8, 4) == 0) rnd.int(u8) else @intCast(j / 7 % 5);
        for ([_]lz4.BlockOptions{ .{}, .{ .acceleration = 8 }, .{ .hc_level = 3 }, .{ .hc_level = 12 } }) |o| {
            const zl = try lz4.compressBlock(src[0..n], z, o);
            const m = try lz4.decompressBlockWith(z[0..zl], out, strict);
            try testing.expectEqualSlices(u8, src[0..n], out[0..m]);
        }
    }
}
