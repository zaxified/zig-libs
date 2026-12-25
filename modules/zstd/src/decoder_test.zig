// SPDX-License-Identifier: MIT
//! Decoder edge cases: frame structure, frame utilities and the errors a
//! malformed frame must produce. Every expectation here was checked
//! against libzstd 1.5.7 (`tools/zdec.c`): same result, same error code
//! (named after `ZSTD_error_*`), except where a comment says otherwise.
//! Whole-corpus decoding is in the golden and stream tests.

const std = @import("std");
const builtin = @import("builtin");
const zstd = @import("root.zig");

const gpa = std.testing.allocator;

const magic = [4]u8{ 0x28, 0xb5, 0x2f, 0xfd };
/// Single-segment frame, 1-byte content size 0, one empty raw last block.
const empty_frame = magic ++ [_]u8{ 0x20, 0x00, 0x01, 0x00, 0x00 };
/// Content size 5, one raw last block "hello".
const raw_frame = magic ++ [_]u8{ 0x20, 0x05, 0x29, 0x00, 0x00 } ++ "hello".*;
/// Content size 64, one RLE last block of 'z'.
const rle_frame = magic ++ [_]u8{ 0x20, 0x40, 0x03, 0x02, 0x00, 'z' };
/// Skippable frame (magic variant 0xA) carrying "hi".
const skippable = [_]u8{ 0x5a, 0x2a, 0x4d, 0x18, 0x02, 0x00, 0x00, 0x00, 'h', 'i' };
/// Window 1 KB, no content size; a compressed block with raw literals
/// "abc" and no sequence.
const zero_seq_frame = magic ++ [_]u8{ 0x00, 0x00, 0x2d, 0x00, 0x00, 0x18, 'a', 'b', 'c', 0x00 };

fn decodeAll(src: []const u8) ![]u8 {
    return zstd.decompressAlloc(gpa, src, 1 << 24);
}

test "hand-built frames: empty, raw, RLE, compressed with zero sequences" {
    const e = try decodeAll(&empty_frame);
    defer gpa.free(e);
    try std.testing.expectEqual(@as(usize, 0), e.len);
    const r = try decodeAll(&raw_frame);
    defer gpa.free(r);
    try std.testing.expectEqualStrings("hello", r);
    const z = try decodeAll(&rle_frame);
    defer gpa.free(z);
    try std.testing.expectEqualSlices(u8, &(@as([64]u8, @splat('z'))), z);
    const s = try decodeAll(&zero_seq_frame);
    defer gpa.free(s);
    try std.testing.expectEqualStrings("abc", s);
}

test "a zero-sequence section with a byte after it is corrupt" {
    var f = zero_seq_frame ++ [_]u8{0};
    f[6] = 0x35; // block size 6
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.CorruptionDetected, zstd.decompress(gpa, &out, &f));
}

test "skippable frames are skipped, read, and recognised" {
    const src = skippable ++ raw_frame ++ skippable;
    const out = try decodeAll(&src);
    defer gpa.free(out);
    try std.testing.expectEqualStrings("hello", out);

    try std.testing.expect(zstd.isFrame(&skippable) and zstd.isSkippableFrame(&skippable));
    try std.testing.expect(zstd.isFrame(&raw_frame) and !zstd.isSkippableFrame(&raw_frame));
    try std.testing.expect(!zstd.isFrame("abcd"));
    var buf: [4]u8 = undefined;
    const sk = try zstd.readSkippableFrame(&buf, &skippable);
    try std.testing.expectEqual(@as(usize, 2), sk.len);
    try std.testing.expectEqual(@as(u32, 0xA), sk.magic_variant);
    try std.testing.expectEqualStrings("hi", buf[0..2]);
    var small: [1]u8 = undefined;
    try std.testing.expectError(error.DstSizeTooSmall, zstd.readSkippableFrame(&small, &skippable));
    try std.testing.expectEqual(@as(?u64, 0), try zstd.getFrameContentSize(&skippable));
    try std.testing.expectEqual(@as(usize, skippable.len), try zstd.findFrameCompressedSize(&skippable));
    // a skippable frame claiming more than is there
    try std.testing.expectError(error.SrcSizeWrong, zstd.findFrameCompressedSize(skippable[0..9]));
}

test "concatenated frames decode to the concatenation; size queries agree" {
    if (!@import("params.zig").all_strategies) return error.SkipZigTest;
    const a = try zstd.compressAlloc(gpa, strRepeat("first frame ", 50), .{ .level = 3 });
    defer gpa.free(a);
    const b = try zstd.compressAlloc(gpa, strRepeat("second one, checksummed ", 70), .{ .level = 19, .checksum = true });
    defer gpa.free(b);
    const src = try std.mem.concat(gpa, u8, &.{ a, &skippable, b });
    defer gpa.free(src);
    const out = try decodeAll(src);
    defer gpa.free(out);
    try std.testing.expectEqualStrings(strRepeat("first frame ", 50) ++ strRepeat("second one, checksummed ", 70), out);
    try std.testing.expectEqual(a.len, try zstd.findFrameCompressedSize(src));
    try std.testing.expectEqual(@as(?u64, out.len), try zstd.findDecompressedSize(src));
    try std.testing.expectEqual(@as(u64, out.len), try zstd.decompressBound(src));
    const h = (try zstd.getFrameHeader(b)).header;
    try std.testing.expect(h.checksum);
    try std.testing.expectEqual(@as(?u64, 24 * 70), h.content_size);
    try std.testing.expectEqual(@as(usize, h.header_size), try zstd.frameHeaderSize(b));
    // trailing bytes after the frames
    for ([_]usize{ 1, 4, 5 }) |extra| {
        const t = try std.mem.concat(gpa, u8, &.{ src, (strRepeat("\x00", 5))[0..extra] });
        defer gpa.free(t);
        const buf = try gpa.alloc(u8, out.len + 16);
        defer gpa.free(buf);
        try std.testing.expectError(error.SrcSizeWrong, zstd.decompress(gpa, buf, t));
    }
}

test "a streamed frame of unknown size decodes through the bound" {
    var s = try zstd.Stream.init(gpa, .{ .level = 1 });
    defer s.deinit();
    var buf: [512]u8 = undefined;
    var o: zstd.OutBuffer = .{ .dst = &buf };
    const text = strRepeat("no content size in this header ", 10);
    // `continue` first: ended in its first call, a stream records the size
    var in: zstd.InBuffer = .{ .src = text };
    _ = try s.compressStream2(&o, &in, .@"continue");
    var none: zstd.InBuffer = .{ .src = "" };
    try std.testing.expectEqual(@as(usize, 0), try s.compressStream2(&o, &none, .end));
    const z = buf[0..o.pos];
    try std.testing.expectEqual(@as(?u64, null), try zstd.getFrameContentSize(z));
    try std.testing.expectEqual(@as(?u64, null), try zstd.findDecompressedSize(z));
    const out = try decodeAll(z);
    defer gpa.free(out);
    try std.testing.expectEqualStrings(text, out);
    // the bound is one maximal block per block, capped by `max_size` in decompressAlloc
    try std.testing.expect(try zstd.decompressBound(z) >= text.len);
}

test "forged content sizes past 2^64 saturate the bound, never overflow it" {
    // Frame A claims 2^64 - 1 bytes (8-byte content size, empty last raw
    // block); frame B records no size, so its bound is one block of its
    // 1 KB window. The sum used to be an integer-overflow panic in
    // `decompressBound`, reached by `decompressAlloc` (A's size alone is
    // known, B's is not, so the headers give no total) -- audit O2-1.
    const a = [_]u8{ 0x28, 0xb5, 0x2f, 0xfd, 0xc0, 0x00 } ++ @as([8]u8, @splat(0xff)) ++ [_]u8{ 0x01, 0x00, 0x00 };
    const b = [_]u8{ 0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00, 0x01, 0x00, 0x00 };
    const src = a ++ b;
    try std.testing.expectEqual(@as(?u64, null), try zstd.findDecompressedSize(&src));
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), try zstd.decompressBound(&src));
    // capped by `max_size`, then refused: A decodes to 0 bytes, not 2^64 - 1
    try std.testing.expectError(error.CorruptionDetected, zstd.decompressAlloc(gpa, &src, 100));
}

test "content checksum: a wrong one is refused unless ignored" {
    const z = try zstd.compressAlloc(gpa, strRepeat("checksummed content ", 20), .{ .checksum = true });
    defer gpa.free(z);
    z[z.len - 1] ^= 1;
    var out: [512]u8 = undefined;
    try std.testing.expectError(error.ChecksumWrong, zstd.decompress(gpa, &out, z));
    var d = try zstd.Decompressor.init(gpa, .{ .ignore_checksum = true });
    defer d.deinit();
    try std.testing.expectEqual(@as(usize, 400), try d.decompress(&out, z));
    // the checksum field cut off
    try std.testing.expectError(error.ChecksumWrong, zstd.decompress(gpa, &out, z[0 .. z.len - 1]));
}

test "frame header errors" {
    var out: [64]u8 = undefined;
    // reserved bit
    var f = raw_frame;
    f[4] |= 0x08;
    try std.testing.expectError(error.FrameParameterUnsupported, zstd.decompress(gpa, &out, &f));
    // window log 10 + 22 = 32 > 31
    const wide = magic ++ [_]u8{ 0x00, 22 << 3, 0x01, 0x00, 0x00 };
    try std.testing.expectError(error.FrameParameterWindowTooLarge, zstd.decompress(gpa, &out, &wide));
    // unknown magic, and garbage where a second frame should start
    try std.testing.expectError(error.PrefixUnknown, zstd.decompress(gpa, &out, "not a zstd frame"));
    // under 9 bytes the size check comes first, as in libzstd
    try std.testing.expectError(error.SrcSizeWrong, zstd.decompress(gpa, &out, "not zstd"));
    // after a complete frame, a wrong magic is reported as a size error
    // (at least 9 bytes of it, or the size check alone catches it)
    const two = raw_frame ++ "garbage, not a frame".*;
    try std.testing.expectError(error.SrcSizeWrong, zstd.decompress(gpa, &out, &two));
    // a dictionary ID with no dictionary loaded
    const with_dict = magic ++ [_]u8{ 0x21, 0x07, 0x05, 0x29, 0x00, 0x00 } ++ "hello".*;
    try std.testing.expectEqual(@as(u32, 7), zstd.getDictIdFromFrame(&with_dict));
    try std.testing.expectError(error.DictionaryWrong, zstd.decompress(gpa, &out, &with_dict));
    // the content size disagrees with the blocks
    var short = raw_frame;
    short[5] = 4;
    try std.testing.expectError(error.CorruptionDetected, zstd.decompress(gpa, &out, &short));
    // reserved block type
    var reserved = raw_frame;
    reserved[6] = 0x2f;
    try std.testing.expectError(error.CorruptionDetected, zstd.decompress(gpa, &out, &reserved));
}

test "every truncation of a frame is refused" {
    if (!@import("params.zig").all_strategies) return error.SkipZigTest;
    const z = try zstd.compressAlloc(gpa, strRepeat("truncate me somewhere, anywhere at all ", 30), .{ .level = 5, .checksum = true });
    defer gpa.free(z);
    var out: [2048]u8 = undefined;
    for (1..z.len) |n| {
        if (zstd.decompress(gpa, &out, z[0..n])) |_| {
            std.debug.print("accepted a frame cut at {d} of {d}\n", .{ n, z.len });
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

test "a destination too small is refused" {
    const z = try zstd.compressAlloc(gpa, strRepeat("x", 1000) ++ strRepeat("yz", 500), .{});
    defer gpa.free(z);
    var out: [1999]u8 = undefined;
    try std.testing.expectError(error.DstSizeTooSmall, zstd.decompress(gpa, &out, z));
    try std.testing.expectError(error.DstSizeTooSmall, zstd.decompressAlloc(gpa, z, 1999));
    try std.testing.expectError(error.DstSizeTooSmall, zstd.decompress(gpa, out[0..10], &raw_frame ++ raw_frame ++ raw_frame));
}

test "a raw block larger than the block maximum is refused, one-shot and streamed" {
    // window 1 KB => Block_Maximum_Size 1 KB; one raw block of 1025 bytes,
    // no content size. RFC 8878 forbids it; libzstd's one-shot decoder
    // took it until 1.6.0.
    var f: [4 + 2 + 3 + 1025]u8 = undefined;
    @memcpy(f[0..4], &magic);
    f[4] = 0x00;
    f[5] = 0x00; // window log 10
    const h: u32 = (1025 << 3) | 1;
    f[6] = @truncate(h);
    f[7] = @truncate(h >> 8);
    f[8] = @truncate(h >> 16);
    @memset(f[9..], 'q');
    var out: [2048]u8 = undefined;
    try std.testing.expectError(error.CorruptionDetected, zstd.decompress(gpa, &out, &f));

    var s = try zstd.DecompressStream.init(gpa, .{});
    defer s.deinit();
    var o: zstd.OutBuffer = .{ .dst = &out };
    // header and block header only: refused at the block header already
    // ("Block Size Exceeds Maximum")
    var in: zstd.InBuffer = .{ .src = f[0..9] };
    try std.testing.expectError(error.CorruptionDetected, s.decompressStream(&o, &in));
}

test "a context is reusable across frames and after errors" {
    if (!@import("params.zig").all_strategies) return error.SkipZigTest;
    var d = try zstd.Decompressor.init(gpa, .{});
    defer d.deinit();
    var out: [4096]u8 = undefined;
    const z = try zstd.compressAlloc(gpa, strRepeat("reuse ", 400), .{ .level = 9 });
    defer gpa.free(z);
    for (0..3) |_| {
        try std.testing.expectEqual(@as(usize, 2400), try d.decompress(&out, z));
        try std.testing.expectError(error.PrefixUnknown, d.decompress(&out, "junk, not a frame"));
    }
    try std.testing.expectEqualStrings(strRepeat("reuse ", 400), out[0..2400]);
}

test "window size: exponent and mantissa" {
    // window byte 0x0B: log 10 + 1 = 11 (2048), mantissa 3: + 3 * 2048/8
    const f = magic ++ [_]u8{ 0x00, 0x0B, 0x01, 0x00, 0x00 };
    const h = (try zstd.getFrameHeader(&f)).header;
    try std.testing.expectEqual(@as(u64, 2816), h.window_size);
    try std.testing.expectEqual(@as(u32, 2816), h.block_size_max);
    try std.testing.expectEqual(@as(?u64, null), h.content_size);
}

test "header queries on short input" {
    try std.testing.expectEqual(zstd.HeaderResult{ .need = 5 }, try zstd.getFrameHeader(magic[0..3]));
    try std.testing.expectEqual(zstd.HeaderResult{ .need = 6 }, try zstd.getFrameHeader(empty_frame[0..5]));
    try std.testing.expectEqual(zstd.HeaderResult{ .need = 8 }, try zstd.getFrameHeader(skippable[0..6]));
    try std.testing.expectError(error.SrcSizeWrong, zstd.getFrameContentSize(magic[0..3]));
    try std.testing.expectEqual(@as(u32, 0), zstd.getDictIdFromFrame("xx"));
    try std.testing.expectEqual(@as(usize, 9), try zstd.decompressionMargin(&empty_frame));
}

test "damaged frames give libzstd's verdict (mutation-sweep fixtures)" {
    // Each frame pins one decision the rest of the suite does not reach
    // (see testdata/decode_kats.zig for which).
    const kats = @import("testdata/decode_kats.zig").kats;
    var d = try zstd.Decompressor.init(gpa, .{});
    defer d.deinit();
    // libzstd's fast Huffman loop (and this port's) runs on 64-bit
    // little-endian only; a few damaged frames get another verdict without it
    const fast_loop = builtin.cpu.arch.endian() == .little and @sizeOf(usize) == 8;
    var failures: usize = 0;
    for (kats) |kat| {
        var k = kat;
        if (!fast_loop) if (kat.expect_no_fast_loop) |e| {
            k.expect = e;
        };
        const bound = zstd.decompressBound(k.frame) catch |e| {
            if (!(k.expect == .err and k.expect.err == e)) {
                std.debug.print("{s}: decompressBound {s}\n", .{ k.name, @errorName(e) });
                failures += 1;
            }
            continue;
        };
        // capped: a damaged header may claim terabytes (libzstd's verdict on
        // each frame is the same at this capacity)
        const out = try gpa.alloc(u8, @intCast(@min(bound, 1 << 20)));
        defer gpa.free(out);
        if (d.decompress(out, k.frame)) |n| {
            var h: u64 = 0xcbf29ce484222325;
            for (out[0..n]) |b| {
                h ^= b;
                h *%= 0x100000001b3;
            }
            if (!(k.expect == .ok and k.expect.ok.len == n and k.expect.ok.fnv1a64 == h)) {
                std.debug.print("{s}: decoded {d} bytes ({s})\n", .{ k.name, n, k.kills });
                failures += 1;
            }
        } else |e| {
            if (!(k.expect == .err and k.expect.err == e)) {
                std.debug.print("{s}: {s} ({s})\n", .{ k.name, @errorName(e), k.kills });
                failures += 1;
            }
        }
    }
    try std.testing.expectEqual(@as(usize, 0), failures);
    try std.testing.expectEqual(@as(usize, 11), kats.len);
}

/// Frames no encoder writes, built byte by byte (Z2 *Anchoring*, the
/// decoder's three uncovered decisions): each is valid by the format and
/// libzstd 1.5.7 decodes it (one-shot, and streamed whole and byte by byte
/// through `tools/zdec.c`). The frames are generated here; the
/// FNV-1a of each pins the bytes libzstd judged.
const Crafted = struct {
    frame: []u8,

    fn fnv(b: []const u8) u64 {
        var h: u64 = 0xcbf29ce484222325;
        for (b) |x| {
            h ^= x;
            h *%= 0x100000001b3;
        }
        return h;
    }

    /// An LCG's top bytes: the literals.
    fn literals(buf: []u8, seed: u64) void {
        var s = seed;
        for (buf) |*b| {
            s = s *% 6364136223846793005 +% 1442695040888963407;
            b.* = @truncate(s >> 56);
        }
    }

    /// A frame with a 128 KB window (a block may be larger than the
    /// content), a 4-byte content size and one last compressed block; the
    /// block is `lits_header ++ lits ++ seqs`.
    fn build(content_size: u32, lits_header: []const u8, lits: []const u8, seqs: []const u8) !Crafted {
        const block_len = lits_header.len + lits.len + seqs.len;
        var f: std.ArrayList(u8) = .empty;
        errdefer f.deinit(gpa);
        try f.appendSlice(gpa, &magic ++ [_]u8{ 0x80, 0x38 });
        try f.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToLittle(u32, content_size)));
        const bh: u32 = 1 | (2 << 1) | (@as(u32, @intCast(block_len)) << 3);
        try f.appendSlice(gpa, std.mem.asBytes(&std.mem.nativeToLittle(u32, bh))[0..3]);
        try f.appendSlice(gpa, lits_header);
        try f.appendSlice(gpa, lits);
        try f.appendSlice(gpa, seqs);
        return .{ .frame = try f.toOwnedSlice(gpa) };
    }

    /// Raw literals with a 3-byte header (20-bit size).
    fn rawHeader(n: usize) [3]u8 {
        const v: u32 = (3 << 2) | (@as(u32, @intCast(n)) << 4);
        return .{ @truncate(v), @truncate(v >> 8), @truncate(v >> 16) };
    }

    /// `n` raw literals, then sequences with RLE tables for every code
    /// (`nb_seq` as encoded, the three symbols, the bitstream).
    fn rleSeqs(content_size: u32, n: usize, seed: u64, nb_seq: []const u8, ll: u8, of: u8, ml: u8, bits: []const u8) !Crafted {
        const lits = try gpa.alloc(u8, n);
        defer gpa.free(lits);
        literals(lits, seed);
        var seqs: std.ArrayList(u8) = .empty;
        defer seqs.deinit(gpa);
        try seqs.appendSlice(gpa, nb_seq);
        try seqs.appendSlice(gpa, &.{ 0x54, ll, of, ml });
        try seqs.appendSlice(gpa, bits);
        const h = rawHeader(n);
        return build(content_size, &h, lits, seqs.items);
    }

    /// One Huffman stream of 1-bit symbols (0 or 1): the marker bit, then
    /// the symbols from the top down, as the decoder reads them.
    fn stream(out: *std.ArrayList(u8), syms: []const u8) !void {
        const k = syms.len;
        var bytes = try gpa.alloc(u8, (k + 8) / 8);
        defer gpa.free(bytes);
        @memset(bytes, 0);
        bytes[k / 8] |= @as(u8, 1) << @intCast(k % 8);
        for (syms, 0..) |sym, i| {
            const bit = k - 1 - i;
            bytes[bit / 8] |= sym << @intCast(bit % 8);
        }
        try out.appendSlice(gpa, bytes);
    }

    /// Four streams of `syms` behind their jump table.
    fn fourStreams(out: *std.ArrayList(u8), syms: []const u8) !void {
        const seg = (syms.len + 3) / 4;
        var parts: [4]std.ArrayList(u8) = @splat(.empty);
        defer for (&parts) |*p| p.deinit(gpa);
        for (&parts, 0..) |*p, i| try stream(p, syms[@min(i * seg, syms.len)..@min((i + 1) * seg, syms.len)]);
        for (parts[0..3]) |p| try out.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToLittle(u16, @intCast(p.items.len))));
        for (parts) |p| try out.appendSlice(gpa, p.items);
    }

    /// A first block of 64 000 literals of symbols 0/1 (1 bit each), which
    /// makes the double-symbol decoder (X2) the literals' table, then a
    /// treeless block of the 6 literals `huf4x_6` has, in 4 streams, that
    /// reuses it.
    fn x2Six() !Crafted {
        const n = 64000;
        const syms = try gpa.alloc(u8, n);
        defer gpa.free(syms);
        literals(syms, 3);
        for (syms) |*b| b.* >>= 7;
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        try body.appendSlice(gpa, &.{ 0x80, 0x10 });
        try fourStreams(&body, syms);
        var body2: std.ArrayList(u8) = .empty;
        defer body2.deinit(gpa);
        try fourStreams(&body2, &.{ 0, 1, 1, 0, 1, 1 });

        var f: std.ArrayList(u8) = .empty;
        errdefer f.deinit(gpa);
        try f.appendSlice(gpa, &magic ++ [_]u8{ 0x80, 0x38 });
        try f.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToLittle(u32, n + 6)));
        const h1: u64 = 2 | (3 << 2) | (@as(u64, n) << 4) | (@as(u64, body.items.len) << 22);
        const blk1_len = 5 + body.items.len + 1;
        const h2: u32 = 3 | (1 << 2) | (6 << 4) | (@as(u32, @intCast(body2.items.len)) << 14);
        const blk2_len = 3 + body2.items.len + 1;
        for ([_]struct { last: u32, len: usize }{ .{ .last = 0, .len = blk1_len }, .{ .last = 1, .len = blk2_len } }, 0..) |b, i| {
            const bh: u32 = b.last | (2 << 1) | (@as(u32, @intCast(b.len)) << 3);
            try f.appendSlice(gpa, std.mem.asBytes(&std.mem.nativeToLittle(u32, bh))[0..3]);
            if (i == 0) {
                try f.appendSlice(gpa, std.mem.asBytes(&std.mem.nativeToLittle(u64, h1))[0..5]);
                try f.appendSlice(gpa, body.items);
            } else {
                try f.appendSlice(gpa, std.mem.asBytes(&std.mem.nativeToLittle(u32, h2))[0..3]);
                try f.appendSlice(gpa, body2.items);
            }
            try f.append(gpa, 0); // no sequences
        }
        return .{ .frame = try f.toOwnedSlice(gpa) };
    }

    fn deinit(c: Crafted) void {
        gpa.free(c.frame);
    }
};

test "frames no encoder writes decode as in libzstd (4 streams of 6 literals, X1 and X2; RLE of the largest code; 0x7F00 sequences)" {
    const Case = struct { name: []const u8, frame_fnv: u64, len: usize, out_fnv: u64 };
    const cases = [_]Case{
        // 4 Huffman streams for exactly 6 literals (libzstd's minimum):
        // symbols 0 and 1 of 1 bit each, streams of 2, 2, 2 and 0 symbols
        .{ .name = "huf4x_6", .frame_fnv = 0x2bcf8a5b611ede48, .len = 6, .out_fnv = 0x6b2d60d80280e1f5 },
        // the same, decoded by the double-symbol decoder: a treeless block
        // after one whose literals chose it
        .{ .name = "huf4x2_6", .frame_fnv = 0x32cd5cebffc9595a, .len = 64006, .out_fnv = 0xdd4e985454c2c140 },
        // RLE literal-length table of code 35 (65 536 + 7 literals)
        .{ .name = "rle_ll35", .frame_fnv = 0x2a84cbf41824431f, .len = 65546, .out_fnv = 0x83d43d07bab6c9bb },
        // RLE match-length table of code 52 (a match of 65 539 + 5)
        .{ .name = "rle_ml52", .frame_fnv = 0xf970a77cf6d73d1b, .len = 65545, .out_fnv = 0xdb783649dc0ec18d },
        // the sequence count's 2-byte maximum and the 3-byte form's first two
        .{ .name = "nbseq_7eff", .frame_fnv = 0x6e912908029bed15, .len = 4 * 0x7EFF, .out_fnv = 0xfbaa2432cbdf8c95 },
        .{ .name = "nbseq_7f00", .frame_fnv = 0x4d3bf4596a1a4ab1, .len = 4 * 0x7F00, .out_fnv = 0xfa1d77dfdb1f8fd5 },
        .{ .name = "nbseq_7f01", .frame_fnv = 0x08d0d87a96e6511f, .len = 4 * 0x7F01, .out_fnv = 0xe71a590181d72aa9 },
    };
    var d = try zstd.Decompressor.init(gpa, .{});
    defer d.deinit();
    for (cases) |cs| {
        const c: Crafted = if (std.mem.eql(u8, cs.name, "huf4x_6")) blk: {
            // weights given directly (header 0x80: one weight, 1; the
            // second implied), a jump table of 1-byte streams: [0,1] [1,0]
            // [1,1] [] -- each byte the marker bit above its symbols' bits
            const huf = [_]u8{ 0x80, 0x10, 1, 0, 1, 0, 1, 0, 0x05, 0x06, 0x07, 0x01 };
            const v: u32 = 2 | (1 << 2) | (6 << 4) | (@as(u32, huf.len) << 14);
            const hdr = [3]u8{ @truncate(v), @truncate(v >> 8), @truncate(v >> 16) };
            break :blk try Crafted.build(6, &hdr, &huf, &.{0});
        } else if (std.mem.eql(u8, cs.name, "huf4x2_6"))
            try Crafted.x2Six()
        else if (std.mem.eql(u8, cs.name, "rle_ll35"))
            // one sequence: 16 extra bits of literal length (7), a 3-byte
            // match at repeat offset 1; the marker bit above
            try Crafted.rleSeqs(65546, 65543, 1, &.{1}, 35, 0, 0, &.{ 7, 0, 1 })
        else if (std.mem.eql(u8, cs.name, "rle_ml52")) blk: {
            // one literal, then 16 extra bits of match length (5)
            const huf_less = [_]u8{0x5a};
            break :blk try Crafted.build(65545, &.{1 << 3}, &huf_less, &.{ 1, 0x54, 1, 0, 52, 5, 0, 1 });
        } else blk: {
            // every sequence one literal and a 3-byte match at offset 1,
            // no bits at all: the bitstream is its marker byte
            const n: u32 = std.fmt.parseInt(u32, cs.name[6..], 16) catch unreachable;
            const nb_seq: []const u8 = if (n < 0x7F00) &.{ 0x80 + @as(u8, @intCast(n >> 8)), @truncate(n) } else &.{ 0xff, @truncate(n - 0x7F00), @truncate((n - 0x7F00) >> 8) };
            break :blk try Crafted.rleSeqs(4 * n, n, 2, nb_seq, 1, 0, 0, &.{1});
        };
        defer c.deinit();
        try std.testing.expectEqual(cs.frame_fnv, Crafted.fnv(c.frame));
        // one-shot
        const out = try gpa.alloc(u8, cs.len);
        defer gpa.free(out);
        const n = try d.decompress(out, c.frame);
        try std.testing.expectEqual(cs.len, n);
        try std.testing.expectEqual(cs.out_fnv, Crafted.fnv(out));
        // streamed, the whole frame in, the output through 997 bytes
        var s = try zstd.DecompressStream.init(gpa, .{});
        defer s.deinit();
        var in: zstd.InBuffer = .{ .src = c.frame };
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(gpa);
        var obuf: [997]u8 = undefined;
        while (true) {
            var o: zstd.OutBuffer = .{ .dst = &obuf };
            const hint = try s.decompressStream(&o, &in);
            try got.appendSlice(gpa, obuf[0..o.pos]);
            if (hint == 0) break;
        }
        try std.testing.expectEqual(cs.out_fnv, Crafted.fnv(got.items));
    }
}

const dblock = @import("dblock.zig");
const corpus = @import("testdata/corpus.zig");
const long = @import("test_long.zig");

const Outcome = union(enum) { ok: []u8, err: anyerror };

fn decodeWith(mode: dblock.PrefetchMode, src: []const u8) Outcome {
    dblock.setPrefetchForTest(mode);
    return if (decodeAll(src)) |out| .{ .ok = out } else |e| .{ .err = e };
}

test "the prefetching sequence loop decodes as the plain one, valid and damaged frames" {
    if (!@import("params.zig").all_strategies) return error.SkipZigTest;
    // No corpus input is large enough for the decoder to pick the
    // prefetching loop by itself (offsets of 4 MB and up), so both loops are
    // forced, and must agree on every frame and every damaged copy: the
    // same bytes, or the same error.
    defer dblock.setPrefetchForTest(.auto);
    var prng: std.Random.DefaultPrng = .init(0x5eed_2034);
    const rnd = prng.random();
    var frames: usize = 0;
    for (corpus.cases) |case| {
        if (case.len > 100_000) continue;
        const src = try gpa.alloc(u8, case.len);
        defer gpa.free(src);
        corpus.generate(case, src);
        for ([_]i32{ 1, 3, 19 }) |level| {
            const z = try zstd.compressAlloc(gpa, src, .{ .level = level });
            defer gpa.free(z);
            frames += 1;
            for (0..9) |round| {
                const damaged = try gpa.dupe(u8, z);
                defer gpa.free(damaged);
                if (round > 0) damaged[rnd.uintLessThan(usize, damaged.len)] ^= @as(u8, 1) << rnd.int(u3);
                const a = decodeWith(.always, damaged);
                defer if (a == .ok) gpa.free(a.ok);
                const b = decodeWith(.never, damaged);
                defer if (b == .ok) gpa.free(b.ok);
                switch (a) {
                    .ok => |out| {
                        try std.testing.expect(b == .ok);
                        try std.testing.expectEqualSlices(u8, b.ok, out);
                        if (round == 0) try std.testing.expectEqualSlices(u8, src, out);
                    },
                    .err => |e| {
                        try std.testing.expect(b == .err);
                        try std.testing.expectEqual(b.err, e);
                    },
                }
            }
        }
    }
    try std.testing.expect(frames > 50);
}

const huf_dec = @import("huf_dec.zig");

fn decodeAsm(on: bool, src: []const u8) Outcome {
    huf_dec.setAsmForTest(on);
    return if (decodeAll(src)) |out| .{ .ok = out } else |e| .{ .err = e };
}

test "the assembly Huffman loops decode as the Zig ones, valid and damaged frames" {
    if (!@import("params.zig").all_strategies) return error.SkipZigTest;
    if (!huf_dec.asm_supported) return error.SkipZigTest;
    defer huf_dec.setAsmForTest(true);
    var prng: std.Random.DefaultPrng = .init(0x5eed_4a53);
    const rnd = prng.random();
    const entries0 = huf_dec.asmEntriesForTest();
    var frames: usize = 0;
    for (corpus.cases, 0..) |case, case_i| {
        if (case.len > 300_000) continue;
        const src = try corpus.cached(case_i);
        for ([_]i32{ 1, 3, 19 }) |level| {
            // Short run: the optimal parser's frames from small inputs, and
            // fewer damaged copies of a large one.
            if (!long.on() and level == 19 and case.len > 40_000) continue;
            const z = try zstd.compressAlloc(gpa, src, .{ .level = level });
            defer gpa.free(z);
            frames += 1;
            for (0..if (long.on() or case.len <= 40_000) @as(usize, 9) else 3) |round| {
                const damaged = try gpa.dupe(u8, z);
                defer gpa.free(damaged);
                if (round > 0) damaged[rnd.uintLessThan(usize, damaged.len)] ^= @as(u8, 1) << rnd.int(u3);
                const a = decodeAsm(true, damaged);
                defer if (a == .ok) gpa.free(a.ok);
                const b = decodeAsm(false, damaged);
                defer if (b == .ok) gpa.free(b.ok);
                switch (a) {
                    .ok => |out| {
                        try std.testing.expect(b == .ok);
                        try std.testing.expectEqualSlices(u8, b.ok, out);
                        if (round == 0) try std.testing.expectEqualSlices(u8, src, out);
                    },
                    .err => |e| {
                        try std.testing.expect(b == .err);
                        try std.testing.expectEqual(b.err, e);
                    },
                }
            }
        }
    }
    try std.testing.expect(frames > 50);
    // Teeth: the assembly ran (both table kinds are exercised by the corpus;
    // a loop that never entered would make every comparison above vacuous).
    try std.testing.expect(huf_dec.asmEntriesForTest() - entries0 > 100);
}

fn decodeFastSeq(on: bool, src: []const u8) Outcome {
    dblock.setFastSeqForTest(on);
    return if (decodeAll(src)) |out| .{ .ok = out } else |e| .{ .err = e };
}

test "the assembly sequence loop decodes as the Zig one, valid and damaged frames" {
    if (!@import("params.zig").all_strategies) return error.SkipZigTest;
    if (!dblock.fast_seq_supported) return error.SkipZigTest;
    defer dblock.setFastSeqForTest(true);
    var prng: std.Random.DefaultPrng = .init(0x5eed_2035);
    const rnd = prng.random();
    const entries0 = dblock.fastSeqEntriesForTest();
    var frames: usize = 0;
    for (corpus.cases, 0..) |case, case_i| {
        if (case.len > 300_000) continue;
        const src = try corpus.cached(case_i);
        for ([_]i32{ 1, 3, 19 }) |level| {
            // Short run: the optimal parser's frames from small inputs, and
            // fewer damaged copies of a large one.
            if (!long.on() and level == 19 and case.len > 40_000) continue;
            const z = try zstd.compressAlloc(gpa, src, .{ .level = level });
            defer gpa.free(z);
            frames += 1;
            for (0..if (long.on() or case.len <= 40_000) @as(usize, 9) else 3) |round| {
                const damaged = try gpa.dupe(u8, z);
                defer gpa.free(damaged);
                if (round > 0) damaged[rnd.uintLessThan(usize, damaged.len)] ^= @as(u8, 1) << rnd.int(u3);
                const a = decodeFastSeq(true, damaged);
                defer if (a == .ok) gpa.free(a.ok);
                const b = decodeFastSeq(false, damaged);
                defer if (b == .ok) gpa.free(b.ok);
                switch (a) {
                    .ok => |out| {
                        try std.testing.expect(b == .ok);
                        try std.testing.expectEqualSlices(u8, b.ok, out);
                        if (round == 0) try std.testing.expectEqualSlices(u8, src, out);
                    },
                    .err => |e| {
                        try std.testing.expect(b == .err);
                        try std.testing.expectEqual(b.err, e);
                    },
                }
            }
        }
    }
    try std.testing.expect(frames > 50);
    try std.testing.expect(dblock.fastSeqEntriesForTest() - entries0 > 100);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}
