// SPDX-License-Identifier: MIT
//! Byte-exactness against libzstd 1.6.0.
//!
//! For every corpus case, level and checksum setting, the frame this module
//! produces must have the length and SHA-256 that libzstd's `ZSTD_compress2`
//! produced for the same input (for a case marked `ldm`, with long-distance
//! matching switched on by hand on both sides; `window_log`, with the window
//! set by hand; `ocf`, against libzstd built to correct index overflow
//! frequently) (`testdata/goldens.zig`, written by
//! `tools/gen-goldens.sh`). A digest rather than the frame itself keeps the
//! repository small; the recipe regenerates the reference bytes when a
//! mismatch needs to be looked at. Each frame is also decoded by this
//! module's decoder and must give the input back.
//!
//! All the frames come from ONE compression context, reused from frame to
//! frame across levels and sizes -- so its workspace is kept, resized and
//! laid out anew, and its indexing goes on from frame to frame or restarts
//! -- while the goldens are from a fresh libzstd context each. libzstd
//! gives the same bytes either way (SPEC.md, *Context reuse*); so must the
//! port.

const std = @import("std");
const zstd = @import("root.zig");
const frame = @import("frame.zig");
const corpus = @import("testdata/corpus.zig");
const long = @import("test_long.zig");
const goldens = @import("testdata/goldens.zig");

fn find(case: []const u8, level: i32, checksum: bool) ?goldens.Golden {
    for (goldens.rows) |g| {
        if (g.level == level and g.checksum == checksum and std.mem.eql(u8, g.case, case)) return g;
    }
    return null;
}

test "every covered corpus combination has a golden row, and nothing else does" {
    var n: usize = 0;
    for (corpus.cases) |case| for (corpus.levels) |level| for ([_]bool{ false, true }) |ck| {
        if (!corpus.covered(case, level, ck)) continue;
        n += 1;
        if (find(case.name, level, ck) == null) {
            std.debug.print("no golden row for {s} level {d} checksum {}\n", .{ case.name, level, ck });
            return error.MissingGolden;
        }
    };
    try std.testing.expectEqual(n, goldens.rows.len);
}

/// The rows the default run compresses; the long form runs every one.
/// Cases up to 40 000 bytes and cases held at chosen levels only run whole.
/// A larger case runs each level on every third case (so each level still meets
/// each size tier, on many cases), with the checksum on every other one (the
/// trailer and one header bit are all it changes). A case found by a seed search
/// (`seed != 0`) keeps every level below the optimal parsers, without the
/// checksum: it was found for one boundary at one of them.
fn inShortRun(case: corpus.Case, case_i: usize, level_i: usize, level: i32, ck: bool) bool {
    if (case.only_levels.len != 0 or case.len <= 40_000) return true;
    if (case.seed != 0 and level < corpus.opt_level_min) return !ck;
    if ((case_i + level_i) % 3 != 0) return false;
    if (level >= corpus.opt_level_min) return true;
    return ck == (((case_i + level_i) / 3) % 2 == 1);
}

test "output is byte-identical to libzstd 1.6.0 on the whole corpus, and decodes back" {
    if (!@import("params.zig").all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var mismatches: usize = 0;
    var dec = try zstd.Decompressor.init(gpa, .{});
    defer dec.deinit();
    var ctx: frame.Compressor = .initEmpty(gpa);
    defer ctx.deinit();
    var frames: u32 = 0;
    for (corpus.cases, 0..) |case, case_i| {
        const src = try corpus.cached(case_i);
        const dst = try gpa.alloc(u8, zstd.compressBound(src.len));
        defer gpa.free(dst);
        const back = try gpa.alloc(u8, src.len + 1);
        defer gpa.free(back);
        for (corpus.levels, 0..) |level, level_i| for ([_]bool{ false, true }) |ck| {
            if (!corpus.covered(case, level, ck)) continue;
            if (!long.on() and !inShortRun(case, case_i, level_i, level, ck)) continue;
            const g = find(case.name, level, ck).?;
            var corrections: [2]u32 = .{ 0, 0 };
            const n = try ctx.compressFrame(dst, src, .{
                .level = level,
                .checksum = ck,
                .advanced = .{ .window_log = case.window_log, .long_distance_matching = if (case.ldm) .enable else .auto },
                .overflow_correct_frequently = case.ocf,
                .overflow_corrections = &corrections,
            });
            frames += 1;
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(dst[0..n], &digest, .{});
            const hex = std.fmt.bytesToHex(digest, .lower);
            if (n != g.len or !std.mem.eql(u8, &hex, g.sha256)) {
                std.debug.print("MISMATCH {s} level {d} checksum {}: len {d} (libzstd {d})\n", .{ case.name, level, ck, n, g.len });
                mismatches += 1;
            }
            // The frame is libzstd's own; the decoder must give the input back.
            const got = dec.decompress(back, dst[0..n]) catch |e| {
                std.debug.print("DECODE ERROR {s} level {d} checksum {}: {s}\n", .{ case.name, level, ck, @errorName(e) });
                mismatches += 1;
                continue;
            };
            if (got != src.len or !std.mem.eql(u8, back[0..got], src)) {
                std.debug.print("DECODE MISMATCH {s} level {d} checksum {}\n", .{ case.name, level, ck });
                mismatches += 1;
            }
            // A correction leaves the output as it was; that it ran at all
            // is checked here (on both windows for an LDM case). The match
            // state counts from the start of its indexing, the LDM window
            // from the start of the frame.
            if (case.ocf and (corrections[0] == 0 or (case.ldm and corrections[1] == 0))) {
                std.debug.print("NO CORRECTION {s} level {d}: {any}\n", .{ case.name, level, corrections });
                mismatches += 1;
            }
        };
    }
    try std.testing.expectEqual(@as(usize, 0), mismatches);
    // Both ways of starting a frame ran, and the workspace was both kept
    // and replaced.
    try std.testing.expect(ctx.n_index_resets > 1 and ctx.n_index_resets < frames / 2);
    try std.testing.expect(ctx.n_workspace_allocs > 1 and ctx.n_workspace_allocs < frames / 2);
}

test "corpus inputs are the ones the goldens were made from" {
    // Pins the generator itself: if it drifted, every golden above would fail
    // for a reason that has nothing to do with the encoder. The digest is
    // `sha256sum` over the recipe's corpus files concatenated in case order.
    var h: std.crypto.hash.sha2.Sha256 = .init(.{});
    for (0..corpus.cases.len) |i| h.update(try corpus.cached(i));
    const hex = std.fmt.bytesToHex(h.finalResult(), .lower);
    try std.testing.expectEqualStrings("bf2543532067464a8aed643b721b0d51cc246e3e26338d0fccc2d957575e4a46", &hex);
}
