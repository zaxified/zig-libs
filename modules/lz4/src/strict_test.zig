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

// ── frames: `DecodeOptions.strict` / `DecompressorOptions.strict` ─────────
//
// The oracle is the block-level strict decoder (`decompressBlockWith`) applied
// to each compressed block of the frame, with the window the frame gives that
// block put in front of it as literals (`withWindow`), so a linked block's
// offsets resolve. liblz4's frame decoder has no such option.

const Blk = struct { stored: bool, data: []const u8 };

/// The blocks of a frame written by `lz4.compress` without content size and
/// checksums: magic, FLG, BD, HC, then (size, data) pairs up to the end mark.
fn splitBlocks(arena: std.mem.Allocator, z: []const u8) ![]Blk {
    var list: std.ArrayList(Blk) = .empty;
    var at: usize = 7;
    while (true) {
        const w = std.mem.readInt(u32, z[at..][0..4], .little);
        at += 4;
        if (w == 0) break;
        const len: usize = w & 0x7FFF_FFFF;
        try list.append(arena, .{ .stored = w & 0x8000_0000 != 0, .data = z[at..][0..len] });
        at += len;
    }
    return list.items;
}

fn buildFrame(arena: std.mem.Allocator, hdr: []const u8, blks: []const Blk) ![]u8 {
    var o: std.ArrayList(u8) = .empty;
    try o.appendSlice(arena, hdr[0..7]);
    for (blks) |b| {
        var w: [4]u8 = undefined;
        std.mem.writeInt(u32, &w, @as(u32, @intCast(b.data.len)) | if (b.stored) @as(u32, 0x8000_0000) else 0, .little);
        try o.appendSlice(arena, &w);
        try o.appendSlice(arena, b.data);
    }
    try o.appendSlice(arena, "\x00\x00\x00\x00");
    return o.items;
}

/// `blk` preceded by `window`: the first sequence's literal run grows by the
/// window, which is copied in front of the old literals. Offsets, the last
/// match and the final literals are untouched, so the end rules read the same.
fn withWindow(arena: std.mem.Allocator, window: []const u8, blk: []const u8) ![]u8 {
    const tok = blk[0];
    var lit: usize = tok >> 4;
    var at: usize = 1;
    if (lit == 15) {
        while (true) {
            const b = blk[at];
            at += 1;
            lit += b;
            if (b != 255) break;
        }
    }
    const total = lit + window.len;
    var o: std.ArrayList(u8) = .empty;
    try o.append(arena, @as(u8, @intCast(@min(total, 15))) << 4 | (tok & 15));
    if (total >= 15) {
        var rest = total - 15;
        while (rest >= 255) : (rest -= 255) try o.append(arena, 255);
        try o.append(arena, @intCast(rest));
    }
    try o.appendSlice(arena, window);
    try o.appendSlice(arena, blk[at..]);
    return o.items;
}

/// The frame verdict from block-level strict decodes: the decoded content, or
/// the first block's error.
fn oracle(arena: std.mem.Allocator, independent: bool, blks: []const Blk) !union(enum) { ok: []const u8, err: lz4.DecodeError } {
    var out: std.ArrayList(u8) = .empty;
    for (blks) |b| {
        if (b.stored) {
            try out.appendSlice(arena, b.data);
            continue;
        }
        const win: []const u8 = if (independent) "" else out.items[out.items.len -| 65535..];
        const w = try withWindow(arena, win, b.data);
        const dst = try arena.alloc(u8, win.len + (64 << 10));
        const n = lz4.decompressBlockWith(w, dst, strict) catch |e| return .{ .err = switch (e) {
            error.Truncated => error.CorruptBlock,
            error.BadOffset => error.BadOffset,
            error.EndOfBlockRule => error.EndOfBlockRule,
            error.OutputTooSmall => error.BlockTooLarge,
        } };
        try out.appendSlice(arena, dst[win.len..n]);
    }
    return .{ .ok = out.items };
}

fn streamVerdict(arena: std.mem.Allocator, z: []const u8, strict_on: bool, chunk: usize) !union(enum) { ok: []const u8, err: lz4.DecodeError } {
    var in: std.Io.Reader = .fixed(z);
    var buf: [64]u8 = undefined;
    const d = try lz4.Decompressor.init(testing.allocator, &in, &buf, .{ .strict = strict_on });
    defer d.deinit();
    var out: std.ArrayList(u8) = .empty;
    const tmp = try arena.alloc(u8, chunk);
    while (true) {
        const n = d.reader.readSliceShort(tmp) catch return .{ .err = d.err.? };
        if (n == 0) break;
        try out.appendSlice(arena, tmp[0..n]);
    }
    return .{ .ok = out.items };
}

/// All decoders against the oracle on one frame; `blks` are the frame's blocks.
fn checkFrame(arena: std.mem.Allocator, independent: bool, z: []const u8, blks: []const Blk) !void {
    const want = try oracle(arena, independent, blks);
    const gpa = testing.allocator;
    // One shot, allocating.
    if (lz4.decompress(gpa, z, .{ .strict = true })) |got| {
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, want.ok, got);
    } else |e| try testing.expectEqual(want.err, e);
    // One shot, into a buffer.
    const dst = try arena.alloc(u8, 1 << 20);
    if (lz4.decompressInto(z, dst, .{ .strict = true })) |n| {
        try testing.expectEqualSlices(u8, want.ok, dst[0..n]);
    } else |e| try testing.expectEqual(want.err, e);
    // Streaming, small and large reads.
    for ([_]usize{ 1, 7, 4096 }) |chunk| {
        const s = try streamVerdict(arena, z, true, chunk);
        switch (want) {
            .ok => |o| try testing.expectEqualSlices(u8, o, s.ok),
            .err => |e| try testing.expectEqual(e, s.err),
        }
    }
    // Off: the decoder as before. It reads every block that decodes at all.
    const plain = try oracleNonStrict(arena, independent, blks);
    if (plain) |p| {
        const got = try lz4.decompress(gpa, z, .{});
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, p, got);
        const s = try streamVerdict(arena, z, false, 4096);
        try testing.expectEqualSlices(u8, p, s.ok);
    }
}

/// The plain (non-strict) block-level decode of every block, or null when a
/// block does not decode.
fn oracleNonStrict(arena: std.mem.Allocator, independent: bool, blks: []const Blk) !?[]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (blks) |b| {
        if (b.stored) {
            try out.appendSlice(arena, b.data);
            continue;
        }
        const win: []const u8 = if (independent) "" else out.items[out.items.len -| 65535..];
        const w = try withWindow(arena, win, b.data);
        const dst = try arena.alloc(u8, win.len + (64 << 10));
        const n = lz4.decompressBlock(w, dst) catch return null;
        try out.appendSlice(arena, dst[win.len..n]);
    }
    return out.items;
}

/// Standalone blocks the table says break rule 2 or 3 (small, so a few frames).
fn violators(arena: std.mem.Allocator) ![]const []const u8 {
    var v: std.ArrayList([]const u8) = .empty;
    for (table.cases, 0..) |c, i| if (!c.rules and i % 11 == 0) try v.append(arena, c.block);
    return v.items;
}

test "strict frames: the verdict is the block-level one of each block, linked or independent" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var prng = std.Random.DefaultPrng.init(0x57121c7);
    const rnd = prng.random();
    const bad = try violators(arena);
    try testing.expect(bad.len >= 5);
    var frames: usize = 0;
    var refused: usize = 0;
    for ([_]usize{ 1000, 70000, 150000 }) |n| {
        const src = try arena.alloc(u8, n);
        for (src, 0..) |*b, j| b.* = if (rnd.uintLessThan(u8, 5) == 0) rnd.int(u8) else @intCast(j / 9 % 7);
        for ([_]bool{ false, true }) |indep| {
            for ([_]lz4.EncodeOptions{
                .{ .independent_blocks = indep },
                .{ .independent_blocks = indep, .acceleration = 8 },
                .{ .independent_blocks = indep, .hc_level = 3 },
                .{ .independent_blocks = indep, .hc_level = 12 },
            }) |o| {
                const z = try lz4.compress(arena, src, o);
                const blks = try splitBlocks(arena, z);
                // Valid frame: every block the encoder wrote passes.
                try checkFrame(arena, indep, z, blks);
                try testing.expect((try oracle(arena, indep, blks)) == .ok);
                frames += 1;
                // Hand-broken: a violating block at the front, in the middle, at the end.
                for ([_]usize{ 0, blks.len / 2, blks.len }) |pos| {
                    const b = bad[rnd.uintLessThan(usize, bad.len)];
                    var nb: std.ArrayList(Blk) = .empty;
                    try nb.appendSlice(arena, blks[0..pos]);
                    try nb.append(arena, .{ .stored = false, .data = b });
                    try nb.appendSlice(arena, blks[pos..]);
                    const zb = try buildFrame(arena, z, nb.items);
                    try checkFrame(arena, indep, zb, nb.items);
                    try testing.expectEqual(lz4.DecodeError.EndOfBlockRule, (try oracle(arena, indep, nb.items)).err);
                    refused += 1;
                    frames += 1;
                }
            }
        }
    }
    try testing.expect(frames > 80 and refused > 40);
}

test "strict frames: another error keeps priority, in block order" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const hdr = try lz4.compress(arena, "x", .{});
    const viol: Blk = .{ .stored = false, .data = "\x14\xec\x01\x00\x00" };
    const trunc: Blk = .{ .stored = false, .data = "\x10a\x01\x00" };
    const offs: Blk = .{ .stored = false, .data = "\x10a\x00\x00\x50vwxyz" };
    const stor: Blk = .{ .stored = true, .data = "stored" };
    try checkFrame(arena, false, try buildFrame(arena, hdr, &.{ viol, trunc }), &.{ viol, trunc });
    try checkFrame(arena, false, try buildFrame(arena, hdr, &.{ trunc, viol }), &.{ trunc, viol });
    try checkFrame(arena, false, try buildFrame(arena, hdr, &.{ stor, offs, viol }), &.{ stor, offs, viol });
    try testing.expectEqual(lz4.DecodeError.CorruptBlock, (try oracle(arena, false, &.{ trunc, viol })).err);
    try testing.expectEqual(lz4.DecodeError.EndOfBlockRule, (try oracle(arena, false, &.{ stor, viol, offs })).err);
    // A stored block of any shape passes.
    try checkFrame(arena, false, try buildFrame(arena, hdr, &.{stor}), &.{stor});
}

test "strict frames: legacy blocks and dictionary frames" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // Legacy: magic, then (size, block) pairs.
    var legacy: std.ArrayList(u8) = .empty;
    try legacy.appendSlice(arena, "\x02\x21\x4c\x18");
    const good = try arena.alloc(u8, lz4.compressBlockBound(3000));
    var src: [3000]u8 = undefined;
    for (&src, 0..) |*b, i| b.* = @intCast(i / 5 % 11);
    const gl = try lz4.compressBlock(&src, good, .{});
    var w: [4]u8 = undefined;
    std.mem.writeInt(u32, &w, @intCast(gl), .little);
    try legacy.appendSlice(arena, &w);
    try legacy.appendSlice(arena, good[0..gl]);
    const out = try lz4.decompress(gpa, legacy.items, .{ .strict = true });
    defer gpa.free(out);
    try testing.expectEqualSlices(u8, &src, out);
    const viol = "\x14\xec\x01\x00\x00";
    std.mem.writeInt(u32, &w, viol.len, .little);
    try legacy.appendSlice(arena, &w);
    try legacy.appendSlice(arena, viol);
    try testing.expectError(error.EndOfBlockRule, lz4.decompress(gpa, legacy.items, .{ .strict = true }));
    const plain = try lz4.decompress(gpa, legacy.items, .{});
    defer gpa.free(plain);
    try testing.expectEqual(src.len + 9, plain.len);
    // Dictionary frames: the dictionary is the window; encoder output passes.
    var dict: [5000]u8 = undefined;
    for (&dict, 0..) |*b, i| b.* = @intCast(i / 3 % 13);
    for ([_]bool{ false, true }) |indep| {
        const z = try lz4.compressDict(gpa, &src, &dict, null, .{ .independent_blocks = indep });
        defer gpa.free(z);
        const got = try lz4.decompressDict(gpa, z, &dict, .{ .strict = true });
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, &src, got);
    }
}
