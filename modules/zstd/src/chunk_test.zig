// SPDX-License-Identifier: MIT
//! Byte exactness against libzstd 1.5.7 over chosen chunk layouts and
//! schedules (`testdata/chunk_cases.zig`): abandoned segments of a few
//! bytes, chunks that overwrite or continue a dictionary, a dictionary in the
//! window in block mode, offsets exactly at a boundary of the repcode tests.
//! Each case runs twice where the x86_64 block loops are built: with them and
//! with the Zig loops alone, which other targets run.

const std = @import("std");
const zstd = @import("root.zig");
const frame = @import("frame.zig");
const match = @import("match.zig");
const params = @import("params.zig");
const stream_test = @import("stream_test.zig");
const param_test = @import("param_test.zig");
const cases = @import("testdata/chunk_cases.zig");
const goldens = @import("testdata/chunk_goldens.zig");

fn goldenOf(name: []const u8) !goldens.Golden {
    for (goldens.rows) |g| if (std.mem.eql(u8, g.name, name)) return g;
    return error.NoGolden;
}

fn expectGolden(name: []const u8, out: []const u8) !void {
    const g = try goldenOf(name);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(out, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    if (out.len != g.len or !std.mem.eql(u8, &hex, g.sha256)) {
        std.debug.print("{s}: {d} bytes {s}, libzstd {d} bytes {s}\n", .{ name, out.len, &hex, g.len, g.sha256 });
        return error.TestExpectedEqual;
    }
}

/// The output of each call, led by its length, as `tools/zchunks.c` writes it.
fn runChunks(gpa: std.mem.Allocator, out: *std.ArrayList(u8), c: cases.Chunks, buf: []const u8) !void {
    var comp: frame.Compressor = .initEmpty(gpa);
    defer comp.deinit();
    try comp.beginAdvanced(buf[c.dict_off..][0..c.dict_len], .{
        .window_log = c.window_log,
        .chain_log = c.chain_log,
        .hash_log = c.hash_log,
        .search_log = c.search_log,
        .min_match = c.min_match,
        .target_length = c.target_length,
        .strategy = @fromBackingInt(@intCast(@backingInt(c.strategy))),
    }, .{ .content_size = false }, null);
    comp.overflow_correct_frequently = c.correct_often;
    var dst: [1 << 17]u8 = undefined;
    var it = std.mem.tokenizeScalar(u8, c.ops, ' ');
    while (it.next()) |op| {
        const colon = std.mem.findScalar(u8, op, ':').?;
        const off = try std.fmt.parseInt(usize, op[0..colon], 10);
        const len = try std.fmt.parseInt(usize, op[colon + 1 ..], 10);
        const chunk = buf[off..][0..len];
        const n = if (c.block) try comp.compressBlockOnly(&dst, chunk) else try comp.compressContinue(&dst, chunk, false);
        var size: [4]u8 = undefined;
        std.mem.writeInt(u32, &size, @intCast(n), .little);
        try out.appendSlice(gpa, &size);
        try out.appendSlice(gpa, dst[0..n]);
    }
}

test "chunk layouts byte-exact against libzstd" {
    const gpa = std.testing.allocator;
    defer match.setBlockAsmForTest(true);
    for ([_]bool{ true, false }) |asm_on| {
        match.setBlockAsmForTest(asm_on);
        for (cases.chunks) |c| {
            // `-Dprofile=small` compiles only `fast` and `dfast`
            if (!params.strategySupported(@fromBackingInt(@intCast(@backingInt(c.strategy))))) continue;
            const buf = try gpa.alloc(u8, c.input.len);
            defer gpa.free(buf);
            c.input.fill(buf);
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            errdefer std.debug.print("case {s}, block asm {}\n", .{ c.name, asm_on });
            try runChunks(gpa, &out, c, buf);
            try expectGolden(c.name, out.items);
        }
    }
}

test "schedules found by search byte-exact against libzstd" {
    const gpa = std.testing.allocator;
    defer match.setBlockAsmForTest(true);
    for ([_]bool{ true, false }) |asm_on| {
        match.setBlockAsmForTest(asm_on);
        for (cases.streams) |c| {
            if (c.full_only and !params.all_strategies) continue;
            const src = try gpa.alloc(u8, c.input.len);
            defer gpa.free(src);
            c.input.fill(src);
            var dict: []u8 = &.{};
            defer gpa.free(dict);
            if (c.dict) |d| {
                dict = try gpa.alloc(u8, d.input.len);
                d.input.fill(dict);
                if (d.from_src) {
                    const n = @min(dict.len, src.len / 2);
                    @memcpy(dict[0..n], src[src.len / 3 ..][0..n]);
                }
            }
            var cdict: ?zstd.CDict = null;
            defer if (cdict) |*cd| cd.deinit();
            const dictionary: zstd.Dictionary = switch (c.dict_mode) {
                .none => .none,
                .raw => .{ .raw = .{ .bytes = dict } },
                .prefix => .{ .prefix = .{ .bytes = dict } },
                .cdictadv => blk: {
                    var adv: zstd.Advanced = .{};
                    var hint: ?u32 = null;
                    var it = std.mem.tokenizeScalar(u8, c.schedule, ',');
                    while (it.next()) |tok| _ = try param_test.applyParam(&adv, &hint, tok);
                    cdict = try zstd.CDict.initAdvanced(gpa, dict, .{ .level = c.level, .content_type = .raw_content, .advanced = adv });
                    break :blk .{ .cdict = &cdict.? };
                },
            };
            errdefer std.debug.print("case {s}, block asm {}\n", .{ c.name, asm_on });
            const res = try stream_test.runOn(gpa, null, src, c.level, false, c.schedule, dictionary);
            defer gpa.free(res.out);
            try expectGolden(c.name, res.out);
        }
    }
}

test "the raw sequence store moves through what a block consumes" {
    const ldm = @import("ldm.zig");
    var seqs = [_]ldm.RawSeq{ .{ .offset = 9, .lit_length = 2, .match_length = 5 }, .{ .offset = 9, .lit_length = 4, .match_length = 6 } };
    var s: ldm.RawSeqStore = .{ .seq = &seqs, .size = 2 };
    s.skipSequences(8, 4); // all of the first and one literal of the second
    try std.testing.expectEqual(@as(usize, 1), s.pos);
    try std.testing.expectEqual(ldm.RawSeq{ .offset = 9, .lit_length = 0, .match_length = 0 }, seqs[0]);
    try std.testing.expectEqual(ldm.RawSeq{ .offset = 9, .lit_length = 3, .match_length = 6 }, seqs[1]);
    var past: ldm.RawSeqStore = .{ .seq = &seqs, .size = 2, .pos = 1, .pos_in_sequence = 1 };
    past.skipBytes(100); // beyond the last sequence
    try std.testing.expectEqual(@as(usize, 2), past.pos);
    try std.testing.expectEqual(@as(usize, 0), past.pos_in_sequence);
}
