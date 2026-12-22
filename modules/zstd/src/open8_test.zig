// SPDX-License-Identifier: MIT
//! Tests for the open mutants of batch 8 (stream, cdict, fill, fse, huf, sequences,
//! presplit and the writers). Each test names the libzstd 1.5.7 behaviour it pins.

const std = @import("std");
const zstd = @import("root.zig");
const huf_dec = @import("huf_dec.zig");
const fse = @import("fse.zig");
const params = @import("params.zig");

const gpa = std.testing.allocator;

test "four streams: a section that is a double-symbol table header and nothing else is a wrong size" {
    // libzstd `HUF_decompress4X_hufOnly_wksp`: `if (hSize >= cSrcSize) return ERROR(srcSize_wrong)` after
    // `HUF_readDTableX2_wksp`. `selectX2` picks the double-symbol table for 768 output bytes only from a section of 96
    // bytes on, longer than the header of any table the encoder writes, so the weights (table log 9: one code of 1
    // bit, one of 8, 254 of 9 with the last implied) are FSE-coded under a deliberately poor distribution.
    var weights: [255]u8 = undefined;
    weights[0] = 9;
    weights[1] = 2;
    @memset(weights[2..], 1);
    var found = false;
    var p: i16 = 1;
    while (p < 40 and !found) : (p += 1) {
        var norm: [10]i16 = @splat(0);
        norm[1] = p;
        norm[2] = 1;
        norm[9] = 1;
        norm[0] = 64 - p - 2;
        var buf: [600]u8 = undefined;
        const nc = try fse.writeNCount(buf[1..], &norm, 9, 6);
        var ct: fse.CTable = undefined;
        try ct.build(&norm, 9, 6);
        const cs = fse.compressUsingCTable(buf[1 + nc ..], &weights, &ct);
        if (cs == 0) continue;
        const h = 1 + nc + cs;
        if (h - 1 > 127 or !huf_dec.selectX2(768, h)) continue;
        buf[0] = @intCast(h - 1);
        found = true;
        var dt: huf_dec.DTable = .{};
        try std.testing.expectEqual(h, try huf_dec.readDTableX2(&dt, buf[0..h]));
        var out: [768]u8 = undefined;
        try std.testing.expectError(error.SrcSizeWrong, huf_dec.decompress4XTable(&dt, &out, buf[0..h]));
        // the same header followed by a byte is not refused for its size: the streams' jump table is too short
        buf[h] = 0;
        try std.testing.expectError(error.CorruptionDetected, huf_dec.decompress4XTable(&dt, &out, buf[0 .. h + 1]));
    }
    try std.testing.expect(found);
}

// ------------------------------------------------------------ options past a bound

test "options past a bound are refused up front, by a stream, an estimate and a CDict" {
    // ZSTD_CCtx_setParameter / ZSTD_createCDict_advanced2 refuse them where they are given
    // (here: before anything is allocated or digested).
    const too_high = zstd.max_level + 1;
    const hint_max: u32 = std.math.maxInt(i32);
    try std.testing.expectError(error.LevelUnsupported, zstd.Stream.init(gpa, .{ .level = too_high }));
    try std.testing.expectError(error.ParameterOutOfBound, zstd.Stream.init(gpa, .{ .src_size_hint = 0 }));
    try std.testing.expectError(error.ParameterOutOfBound, zstd.Stream.init(gpa, .{ .src_size_hint = hint_max + 1 }));
    try std.testing.expectError(error.ParameterOutOfBound, zstd.Stream.init(gpa, .{ .advanced = .{ .window_log = 5 } }));
    var ok = try zstd.Stream.init(gpa, .{ .level = zstd.max_level, .src_size_hint = hint_max });
    ok.deinit();
    try std.testing.expectError(error.LevelUnsupported, zstd.estimateStreamSize(.{ .level = too_high }));
    try std.testing.expectError(error.ParameterOutOfBound, zstd.estimateStreamSize(.{ .src_size_hint = 0 }));
    try std.testing.expectError(error.ParameterOutOfBound, zstd.estimateStreamSize(.{ .advanced = .{ .window_log = 5 } }));
    _ = try zstd.estimateStreamSize(.{ .level = zstd.max_level, .src_size_hint = hint_max });

    const dict = "some dictionary content, some dictionary content, some dictionary content";
    const bad_adv: zstd.Advanced = .{ .window_log = 5 };
    try std.testing.expectError(error.LevelUnsupported, zstd.CDict.initAdvanced(gpa, dict, .{ .level = too_high }));
    try std.testing.expectError(error.ParameterOutOfBound, zstd.CDict.initAdvanced(gpa, dict, .{ .advanced = bad_adv }));
    try std.testing.expectError(error.LevelUnsupported, zstd.CDict.estimateSize(dict.len, .{ .level = too_high }, true));
    try std.testing.expectError(error.ParameterOutOfBound, zstd.CDict.estimateSize(dict.len, .{ .advanced = bad_adv }, true));
    if (params.all_strategies) {
        // the highest level is a level
        var cd = try zstd.CDict.initAdvanced(gpa, dict, .{ .level = zstd.max_level });
        cd.deinit();
        _ = try zstd.CDict.estimateSize(dict.len, .{ .level = zstd.max_level }, true);
    }
}

test "a CDict made for level 0 is the CDict of the default level, for any input size" {
    // ZSTD_createCDict: `compressionLevel = (level == 0) ? ZSTD_CLEVEL_DEFAULT : level`; only
    // ZSTD_NO_CLEVEL (the advanced API) makes a context keep the CDict's own parameters for a large input.
    const dict_len = 4096;
    var dict: [dict_len]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(0xd1c7);
    for (&dict) |*b| b.* = "abcdefgh ijklmnop"[prng.random().uintLessThan(usize, 17)];
    const n = 1 << 20;
    const src = try gpa.alloc(u8, n);
    defer gpa.free(src);
    for (src, 0..) |*b, i| b.* = if (i % 3 == 0) "abcdefgh ijklmnop"[prng.random().uintLessThan(usize, 17)] else dict[(i * 7) % dict_len];
    const dst0 = try gpa.alloc(u8, zstd.compressBound(n));
    defer gpa.free(dst0);
    const dst3 = try gpa.alloc(u8, zstd.compressBound(n));
    defer gpa.free(dst3);
    for ([_]usize{ 100, 20_000, n }) |len| {
        var cd0 = try zstd.CDict.init(gpa, &dict, 0);
        defer cd0.deinit();
        var cd3 = try zstd.CDict.init(gpa, &dict, params.default_level);
        defer cd3.deinit();
        try std.testing.expectEqual(cd3.compression_level, cd0.compression_level);
        var c0: zstd.Compressor = .init(gpa);
        defer c0.deinit();
        var c3: zstd.Compressor = .init(gpa);
        defer c3.deinit();
        const a = try c0.compressUsingCDict(dst0, src[0..len], &cd0, .{});
        const b = try c3.compressUsingCDict(dst3, src[0..len], &cd3, .{});
        try std.testing.expectEqualSlices(u8, dst3[0..b], dst0[0..a]);
    }
}

// ------------------------------------------------------------ streams

fn words(buf: []u8, seed: u64) void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const vocab = [_][]const u8{ "alpha ", "beta ", "gamma ", "delta ", "epsilon ", "zeta ", "eta ", "theta ", "iota ", "kappa ", "lambda ", "mu \n" };
    var i: usize = 0;
    while (i < buf.len) {
        const w = vocab[r.uintLessThan(usize, vocab.len)];
        const k = @min(w.len, buf.len - i);
        @memcpy(buf[i..][0..k], w[0..k]);
        i += k;
    }
}

fn drainEnd(s: *zstd.Stream, out: *std.ArrayList(u8), src: []const u8) !void {
    var buf: [1 << 17]u8 = undefined;
    var in: zstd.InBuffer = .{ .src = src };
    while (true) {
        var o: zstd.OutBuffer = .{ .dst = &buf };
        const rem = try s.compressStream2(&o, &in, .end);
        try out.appendSlice(gpa, buf[0..o.pos]);
        if (rem == 0) break;
    }
}

test "a frame abandoned with output still held back leaves nothing behind in the next one" {
    // `ZSTD_CCtx_reset(session)` then a new frame: libzstd's `ZSTD_compressStream2` starts it with an empty
    // output hold (`outBuffContentSize = outBuffFlushedSize = 0` in ZSTD_CCtx_init_compressStream2's
    // `ZSTD_resetCStream_internal`), so a call that only buffers input reports nothing left to flush.
    var src: [300_000]u8 = undefined;
    words(&src, 11);
    var s = try zstd.Stream.init(gpa, .{ .level = 3 });
    defer s.deinit();
    // a flush into 10 bytes of room: most of the first block stays held back
    var tiny: [10]u8 = undefined;
    var o: zstd.OutBuffer = .{ .dst = &tiny };
    var in: zstd.InBuffer = .{ .src = src[0..200_000] };
    _ = try s.compressStream2(&o, &in, .@"continue");
    in = .{ .src = &.{} };
    const held = try s.compressStream2(&o, &in, .flush);
    try std.testing.expect(held > 0);
    try s.reset(.{ .level = 3 });
    // the new frame: the same calls as a fresh stream's
    var fresh = try zstd.Stream.init(gpa, .{ .level = 3 });
    defer fresh.deinit();
    var big: [1 << 17]u8 = undefined;
    var o1: zstd.OutBuffer = .{ .dst = &big };
    var in1: zstd.InBuffer = .{ .src = src[0..100] };
    const r1 = try s.compressStream2(&o1, &in1, .@"continue");
    var big2: [1 << 17]u8 = undefined;
    var o2: zstd.OutBuffer = .{ .dst = &big2 };
    var in2: zstd.InBuffer = .{ .src = src[0..100] };
    const r2 = try fresh.compressStream2(&o2, &in2, .@"continue");
    try std.testing.expectEqual(r2, r1);
    try std.testing.expectEqual(@as(usize, 0), r1);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(gpa);
    var want: std.ArrayList(u8) = .empty;
    defer want.deinit(gpa);
    try drainEnd(&s, &got, src[100..]);
    try drainEnd(&fresh, &want, src[100..]);
    try got.insertSlice(gpa, 0, big[0..o1.pos]);
    try want.insertSlice(gpa, 0, big2[0..o2.pos]);
    try std.testing.expectEqualSlices(u8, want.items, got.items);
}

test "toFlushNow: with workers, what a finished job holds waits for room in the output" {
    // ZSTD_toFlushNow -> ZSTDMT_toFlushNow: the oldest unflushed job's `cSize - dstFlushed`. With no room at
    // all in the output nothing is flushed, so once a job has compressed anything the answer is positive
    // (the end-of-frame zero is in stream_test).
    const n = 3_000_000;
    const src = try gpa.alloc(u8, n);
    defer gpa.free(src);
    words(src, 5);
    var s = try zstd.Stream.init(gpa, .{ .level = 1, .advanced = .{ .nb_workers = 2 } });
    defer s.deinit();
    var none: [0]u8 = undefined;
    var fed: usize = 0;
    var seen: usize = 0;
    var tries: usize = 0;
    while (seen == 0 and tries < 5000) : (tries += 1) {
        var o: zstd.OutBuffer = .{ .dst = &none };
        var in: zstd.InBuffer = .{ .src = src[fed..@min(n, fed + 600_000)] };
        _ = try s.compressStream2(&o, &in, .@"continue");
        fed += in.pos;
        seen = s.toFlushNow();
        if (seen == 0) std.testing.io.sleep(.fromMilliseconds(2), .awake) catch {};
    }
    try std.testing.expect(seen > 0);
    // and the frame still comes out whole
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(gpa);
    try drainEnd(&s, &got, src[fed..]);
    const back = try gpa.alloc(u8, n);
    defer gpa.free(back);
    var d = try zstd.Decompressor.init(gpa, .{});
    defer d.deinit();
    try std.testing.expectEqualSlices(u8, src, back[0..try d.decompress(back, got.items)]);
}

test "a stream writer: multi-slice writes are counted whole, stable modes refused by every constructor" {
    const StreamWriter = zstd.StreamWriter;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var buf: [16]u8 = undefined;
    var scratch: [4096]u8 = undefined;
    const stable: zstd.StreamOptions = .{ .advanced = .{ .stable_in_buffer = true } };
    try std.testing.expectError(error.ParameterCombinationUnsupported, StreamWriter.initScratch(gpa, &out.writer, &buf, &scratch, stable));
    var ws: [0]u8 align(64) = undefined;
    try std.testing.expectError(error.ParameterCombinationUnsupported, StreamWriter.initStatic(&ws, &out.writer, &buf, &scratch, stable));
    // an unbuffered writer hands every slice of a vector to the stream, and reports them all
    var sw: StreamWriter = try .init(gpa, &out.writer, &.{}, .{ .level = 1 });
    defer sw.deinit();
    var bodies: [3][5000]u8 = undefined;
    var vec: [3][]const u8 = undefined;
    var total: usize = 0;
    for (&bodies, 0..) |*b, i| {
        words(b, 70 + i);
        vec[i] = b;
        total += b.len;
    }
    try sw.writer.writeVecAll(&vec);
    try sw.finish();
    const back = try gpa.alloc(u8, total);
    defer gpa.free(back);
    var d = try zstd.Decompressor.init(gpa, .{});
    defer d.deinit();
    const n = try d.decompress(back, out.written());
    try std.testing.expectEqual(total, n);
    try std.testing.expectEqualSlices(u8, &bodies[0], back[0..5000]);
    try std.testing.expectEqualSlices(u8, &bodies[1], back[5000..10000]);
    try std.testing.expectEqualSlices(u8, &bodies[2], back[10000..15000]);
}

// ------------------------------------------------------------ sequence statistics

const sequences = @import("sequences.zig");

fn statsFor(defs: []const sequences.SeqDef, prev_repeat: sequences.FseRepeat, strategy: u32, next: *sequences.FseTables) !sequences.Stats {
    var seqs: [8]sequences.SeqDef = undefined;
    @memcpy(seqs[0..defs.len], defs);
    var lits: [64]u8 = @splat(0);
    var codes: [24]u8 = undefined;
    var ss: sequences.SeqStore = .{ .seqs = &seqs, .n_seq = defs.len, .lits = &lits, .ll_code = codes[0..8], .ml_code = codes[8..16], .of_code = codes[16..24] };
    var prev: sequences.FseTables = .{ .ll_repeat = prev_repeat, .of_repeat = prev_repeat, .ml_repeat = prev_repeat };
    var dst: [512]u8 = undefined;
    return sequences.buildStatistics(&ss, &prev, next, &dst, strategy);
}

test "offset codes past the predefined table's reach: a run of them is coded RLE, never predefined" {
    // ZSTD_buildSequencesStatistics: `defaultPolicy = (max <= DefaultMaxOff) ? ZSTD_defaultAllowed : ZSTD_defaultDisallowed`;
    // ZSTD_selectEncodingType: all codes equal -> `if (isDefaultAllowed && nbSeq <= 2) return set_basic; return set_rle`.
    const off: u32 = 1 << 30; // offset code 30, above the predefined table's 28
    var next: sequences.FseTables = .{};
    const st = try statsFor(&.{ .{ .off_base = off, .lit_length = 3, .ml_base = 5 }, .{ .off_base = off, .lit_length = 3, .ml_base = 5 } }, .none, 1, &next);
    try std.testing.expectEqual(sequences.EncodingType.rle, st.of_type);
    // the same two sequences with a small offset: the predefined table is cheaper than RLE's byte
    var next2: sequences.FseTables = .{};
    const st2 = try statsFor(&.{ .{ .off_base = 9, .lit_length = 3, .ml_base = 5 }, .{ .off_base = 9, .lit_length = 3, .ml_base = 5 } }, .none, 1, &next2);
    try std.testing.expectEqual(sequences.EncodingType.basic, st2.of_type);
}

test "choosing the predefined table resets the repeat mode of its type" {
    // ZSTD_selectEncodingType: `*repeatMode = FSE_repeat_none` before returning set_basic, below
    // lazy (a block too short for its own table) and from it on (the predefined cost wins).
    const defs = [_]sequences.SeqDef{
        .{ .off_base = 5, .lit_length = 0, .ml_base = 1 },
        .{ .off_base = 9, .lit_length = 1, .ml_base = 2 },
        .{ .off_base = 17, .lit_length = 2, .ml_base = 3 },
    };
    for ([_]u32{ 1, 3, 5, 7 }) |strategy| {
        var next: sequences.FseTables = .{};
        const st = try statsFor(&defs, .check, strategy, &next);
        errdefer std.debug.print("strategy {d}: ll {t} of {t} ml {t}\n", .{ strategy, st.ll_type, st.of_type, st.ml_type });
        try std.testing.expectEqual(sequences.EncodingType.basic, st.ll_type);
        try std.testing.expectEqual(sequences.FseRepeat.none, next.ll_repeat);
        try std.testing.expectEqual(sequences.EncodingType.basic, st.of_type);
        try std.testing.expectEqual(sequences.FseRepeat.none, next.of_repeat);
        try std.testing.expectEqual(sequences.EncodingType.basic, st.ml_type);
        try std.testing.expectEqual(sequences.FseRepeat.none, next.ml_repeat);
    }
}

test "storeWild keeps to the literal buffer when it has no slack" {
    // `ZSTD_storeSeq` copies 16 bytes at a time only where WILDCOPY_OVERLENGTH is spare; the last runs of a
    // block take the exact copy. A literal buffer of exactly the run's length, source with ample room.
    var backing: [64]u8 = undefined;
    for (&backing, 0..) |*b, i| b.* = @intCast(i + 1);
    var lits: [5]u8 = @splat(0);
    var seqs: [1]sequences.SeqDef = undefined;
    var codes: [3]u8 = undefined;
    var ss: sequences.SeqStore = .{ .seqs = &seqs, .lits = &lits, .ll_code = codes[0..1], .ml_code = codes[1..2], .of_code = codes[2..3] };
    ss.storeWild(backing[0..5], backing.len, 4, 7);
    try std.testing.expectEqualSlices(u8, backing[0..5], &lits);
    try std.testing.expectEqual(@as(usize, 5), ss.n_lit);
    try std.testing.expectEqual(@as(usize, 1), ss.n_seq);
}

// ------------------------------------------------------------ Huffman

const huf = @import("huf.zig");

fn countsOf(src: []const u8) struct { [256]u32, u32 } {
    var counts: [256]u32 = @splat(0);
    var max: u32 = 0;
    for (src) |b| {
        counts[b] += 1;
        max = @max(max, b);
    }
    return .{ counts, max };
}

test "four streams: a first segment that does not fit gives 0, never a table with an empty stream" {
    // HUF_compress4X_usingCTable_internal: `if (cSize == 0 || cSize > 65535) return 0` after every one of the
    // first three streams (each is given all the room that is left).
    var src: [800]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(0x4a4a);
    const r = prng.random();
    r.bytes(src[0..200]); // every byte value: long codes
    for (src[200..]) |*b| b.* = if (r.boolean()) 'a' else 'b';
    const counts, const max = countsOf(&src);
    var ct: huf.CTable = .{};
    _ = try huf.buildCTable(&ct, &counts, max, 11);
    var small: [150]u8 = undefined; // the three 200-byte runs of a and b need ~80, the random segment ~240
    try std.testing.expectEqual(@as(usize, 0), huf.compress4X(&small, &src, &ct));
    var big: [1000]u8 = undefined;
    try std.testing.expect(huf.compress4X(&big, &src, &ct) != 0);
}

test "a table built for fewer symbols is not valid for counts that use a higher one" {
    // HUF_validateCTable: `if (HUF_readCTableHeader(ctable).maxSymbolValue < maxSymbolValue) return 0` -- the
    // entries above a table's own maximum are whatever an earlier, wider table left there.
    var wide: [201]u32 = undefined;
    for (&wide, 0..) |*c, i| c.* = @intCast(1 + i % 7);
    var narrow: [101]u32 = undefined;
    for (&narrow, 0..) |*c, i| c.* = @intCast(1 + i % 5);
    var ct: huf.CTable = .{};
    _ = try huf.buildCTable(&ct, &wide, 200, 11);
    _ = try huf.buildCTable(&ct, &narrow, 100, 11);
    try std.testing.expect(huf.validateCTable(&ct, &narrow, 100));
    try std.testing.expect(!huf.validateCTable(&ct, &wide, 200));
    try std.testing.expect(!huf.validateCTable(&ct, wide[0..151], 150));
}

/// 4096 bytes in which the value `top_byte` occurs `top` times, 34 other values 34 times where they fit and the
/// rest once each: `largest` = max(top, 34).
fn sample(out: []u8, top: u32, seed: u64) void {
    var at: usize = 0;
    var v: u8 = 0;
    var run: usize = top;
    while (at < out.len) {
        const k = @min(run, out.len - at);
        @memset(out[at..][0..k], v);
        at += k;
        v += 1;
        run = if (out.len - at >= 34) 34 else 1;
    }
    var prng: std.Random.DefaultPrng = .init(seed);
    prng.random().shuffle(u8, out);
}

test "HUF_compress's sampling: a sample sum of 68 is suspected incompressible, 69 is not" {
    // HUF_compress_internal: `if (largestTotal <= ((2 * SUSPECT_INCOMPRESSIBLE_SAMPLE_SIZE) >> 7)
    // + 4) return 0` over the first and the last 4096 bytes of a 40 KiB or longer input (the middle is
    // compressible here, so only the sampling can give 0).
    const n = 40960;
    const src = try gpa.alloc(u8, n);
    defer gpa.free(src);
    const dst = try gpa.alloc(u8, n);
    defer gpa.free(dst);
    @memset(src, 0);
    for ([_]struct { u32, u32, bool }{ .{ 34, 34, true }, .{ 35, 34, false }, .{ 34, 35, false } }) |c| {
        sample(src[0..4096], c[0], 1);
        sample(src[n - 4096 ..], c[1], 2);
        var old: huf.CTable = .{};
        var repeat: huf.Repeat = .none;
        const got = try huf.compress(dst, src, 0, .four, &old, &repeat, .{ .suspect_uncompressible = true });
        errdefer std.debug.print("tops {d} {d}: got {d}\n", .{ c[0], c[1], got });
        if (c[2]) try std.testing.expectEqual(@as(usize, 0), got) else try std.testing.expect(got != 0);
    }
}

// ------------------------------------------------------------ stable input

fn decodesTo(frame: []const u8, want: []const u8) !void {
    const back = try gpa.alloc(u8, want.len + 1);
    defer gpa.free(back);
    var d = try zstd.Decompressor.init(gpa, .{});
    defer d.deinit();
    try std.testing.expectEqual(want.len, try d.decompress(back, frame));
    try std.testing.expectEqualSlices(u8, want, back[0..want.len]);
}

/// `end` over the same stable buffer until the frame is complete.
fn endStable(s: *zstd.Stream, o: *zstd.OutBuffer, in: *zstd.InBuffer) !void {
    var guard: usize = 0;
    while (try s.compressStream2(o, in, .end) != 0) {
        guard += 1;
        try std.testing.expect(guard < 100);
    }
}

test "stable input: input held back is taken back by the call that compresses it, and a frame after it starts clean" {
    // ZSTD_compressStream_generic / ZSTD_compressStream2 with ZSTD_c_stableInBuffer: a call that cannot fill a
    // block pretends to have consumed its input (`stableInNotConsumed`) and the next call takes it back.
    const src = try gpa.alloc(u8, 200_000);
    defer gpa.free(src);
    words(src, 21);
    const dst = try gpa.alloc(u8, zstd.compressBound(src.len) * 2);
    defer gpa.free(dst);
    const opts: zstd.StreamOptions = .{ .level = 3, .advanced = .{ .stable_in_buffer = true } };
    var s = try zstd.Stream.init(gpa, opts);
    defer s.deinit();

    // (1) 1000 bytes, held back by `continue`, compressed by `end`
    var o: zstd.OutBuffer = .{ .dst = dst };
    var in: zstd.InBuffer = .{ .src = src[0..1000] };
    _ = try s.compressStream2(&o, &in, .@"continue");
    try std.testing.expectEqual(@as(usize, 1000), in.pos);
    try std.testing.expectEqual(@as(usize, 0), o.pos);
    try endStable(&s, &o, &in);
    try std.testing.expectEqual(@as(usize, 1000), in.pos);
    try decodesTo(dst[0..o.pos], src[0..1000]);

    // (2) the next frame starts with nothing held back: a `pos` of 0 is allowed
    o = .{ .dst = dst };
    in = .{ .src = src[0..5000] };
    _ = try s.compressStream2(&o, &in, .@"continue");
    try std.testing.expectEqual(@as(usize, 5000), in.pos);
    try endStable(&s, &o, &in);
    try decodesTo(dst[0..o.pos], src[0..5000]);

    // (3) a first call over more than a block: one full block is compressed, the rest (72 000 bytes) is
    // reported consumed and taken back by the call that ends the frame
    o = .{ .dst = dst };
    in = .{ .src = src };
    _ = try s.compressStream2(&o, &in, .@"continue");
    try std.testing.expectEqual(src.len, in.pos);
    try std.testing.expect(o.pos > 0);
    try endStable(&s, &o, &in);
    try std.testing.expectEqual(src.len, in.pos);
    try decodesTo(dst[0..o.pos], src);

    // (4) exactly one block: it is compressed by `continue`; the frame is closed by an `end` that has no
    // input left (an empty last block)
    o = .{ .dst = dst };
    in = .{ .src = src[0 .. 128 * 1024] };
    _ = try s.compressStream2(&o, &in, .@"continue");
    try std.testing.expectEqual(@as(usize, 128 * 1024), in.pos);
    try endStable(&s, &o, &in);
    try decodesTo(dst[0..o.pos], src[0 .. 128 * 1024]);

    // (5) `end` over input that was never held back, into roomy output (the shortcut) and into room for a
    // block at a time (the flush stage)
    for ([_]usize{ dst.len, 5000 }) |room| {
        var piece: std.ArrayList(u8) = .empty;
        defer piece.deinit(gpa);
        var st = try zstd.Stream.init(gpa, opts);
        defer st.deinit();
        var input: zstd.InBuffer = .{ .src = src[0..150_000] };
        while (true) {
            var out: zstd.OutBuffer = .{ .dst = dst[0..room] };
            const rem = try st.compressStream2(&out, &input, .end);
            try piece.appendSlice(gpa, dst[0..out.pos]);
            if (rem == 0 and input.pos == input.src.len) break;
            try std.testing.expect(piece.items.len < 400_000);
        }
        try std.testing.expectEqual(@as(usize, 150_000), input.pos);
        try decodesTo(piece.items, src[0..150_000]);
    }
}

// ------------------------------------------------------------ FSE_writeNCount on a distribution that is too short

const NCountCase = struct { why: []const u8, table_log: u32, cap: usize, norm: []const i16 };

/// Distributions whose points add up to less than the table (libzstd's `remaining != 1` is reached after the
/// last flush of the loop): found with a C copy of `FSE_writeNCount_generic`; at `cap` bytes libzstd answers
/// `GENERIC` (checked with the library itself), the first capacity at which the flush is made exactly
/// filling it.
const ncount_cases = [_]NCountCase{
    .{ .why = "the flush after a symbol", .table_log = 7, .cap = 12, .norm = &.{ 0, 6, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 2 } },
    .{ .why = "the flush after a run of zeros", .table_log = 5, .cap = 10, .norm = &.{ 0, 0, 0, 0, 0, 2, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 1 } },
    .{ .why = "a run of 24 zeros is flushed", .table_log = 7, .cap = 34, .norm = &.{ 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 2, 0, 0, 1, 0, 3, 0, 1, 0, 2, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3 } },
};

test "FSE_writeNCount: a flush that fills the buffer exactly is made, so a wrong distribution is reported as one" {
    // `if ((!writeIsSafe) && (out > oend - 2)) return ERROR(dstSize_tooSmall)` guards each two-byte flush of
    // the loop; the error for a distribution that does not add up (`remaining != 1`) comes after the loop.
    for (ncount_cases) |c| {
        errdefer std.debug.print("ncount case: {s}\n", .{c.why});
        var buf: [600]u8 = undefined;
        const max_symbol: u32 = @intCast(c.norm.len - 1);
        try std.testing.expect(c.cap < fse.nCountWriteBound(max_symbol, c.table_log));
        try std.testing.expectError(error.Generic, fse.writeNCount(buf[0..c.cap], c.norm, max_symbol, c.table_log));
        // one byte less: the last flush no longer fits
        try std.testing.expectError(error.DstSizeTooSmall, fse.writeNCount(buf[0 .. c.cap - 1], c.norm, max_symbol, c.table_log));
        // ample room: the distribution is wrong all the same
        try std.testing.expectError(error.Generic, fse.writeNCount(&buf, c.norm, max_symbol, c.table_log));
    }
}

test "Huffman weights written raw: 128 symbols go, 129 and 130 are refused (HUF_writeCTable_wksp)" {
    // libzstd: when the FSE-coded weights are not smaller than half the symbols, the weights are written
    // 4 bits each; `if (maxSymbolValue > (256 - 128)) return ERROR(GENERIC)` first. Code lengths from
    // xorshift32 (seed 55 * 2463534242, 1 + (x >> 8) % 11 bits, one step per symbol) are too uneven for
    // FSE; the answers are libzstd 1.5.7's for the same lengths (a C driver filling HUF_CElt by hand).
    for ([_]struct { max_symbol: u32, raw: bool }{ .{ .max_symbol = 128, .raw = true }, .{ .max_symbol = 129, .raw = false }, .{ .max_symbol = 130, .raw = false } }) |c| {
        var ct: huf.CTable = .{};
        const seed: u32 = 55;
        var x: u32 = seed *% 2463534242;
        for (ct.elt[0 .. c.max_symbol + 1]) |*e| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            e.nb_bits = @intCast(1 + (x >> 8) % 11);
        }
        var buf: [300]u8 = undefined;
        if (c.raw) {
            const n = try huf.writeCTable(&buf, &ct, c.max_symbol, 11);
            try std.testing.expectEqual(@as(usize, 65), n);
            try std.testing.expectEqual(@as(u8, 255), buf[0]);
        } else {
            try std.testing.expectError(error.Generic, huf.writeCTable(&buf, &ct, c.max_symbol, 11));
        }
    }
}

test "a static stream refuses an option past a bound before it touches the workspace" {
    // ZSTD_initStaticCCtx never sees an option; ZSTD_CCtx_setParameter refuses where it is given.
    const ws: []align(64) u8 = &.{};
    try std.testing.expectError(error.LevelUnsupported, zstd.Stream.initStatic(ws, .{ .level = zstd.max_level + 1 }));
    try std.testing.expectError(error.ParameterOutOfBound, zstd.Stream.initStatic(ws, .{ .advanced = .{ .window_log = 5 } }));
}

test "a table read from a header is not valid for counts that use a symbol above its own maximum" {
    // HUF_validateCTable: `HUF_readCTableHeader(ctable).maxSymbolValue < maxSymbolValue` -> 0. HUF_readCTable
    // leaves the entries above the header's alphabet as an earlier, wider table had them.
    var wide: [201]u32 = undefined;
    for (&wide, 0..) |*c, i| c.* = @intCast(1 + i % 7);
    var narrow: [101]u32 = undefined;
    for (&narrow, 0..) |*c, i| c.* = @intCast(1 + i % 5);
    var small: huf.CTable = .{};
    const tl = try huf.buildCTable(&small, &narrow, 100, 11);
    var hdr: [300]u8 = undefined;
    const n = try huf.writeCTable(&hdr, &small, 100, tl);
    var ct: huf.CTable = .{};
    _ = try huf.buildCTable(&ct, &wide, 200, 11);
    var zero_weights = false;
    _ = try huf.readCTable(&ct, hdr[0..n], &zero_weights);
    try std.testing.expect(huf.validateCTable(&ct, &narrow, 100));
    try std.testing.expect(!huf.validateCTable(&ct, &wide, 200));
}

test "estimates with workers: a frame over the smallest job goes to the workers, one of that size does not" {
    // ZSTD_estimateCStreamSize_usingCCtxParams: `if (params->nbWorkers > 0) return ZSTDMT_estimateCCtxSize_usingCCtxParams(..)`
    // -- which it is not for a frame of one job (a single thread compresses it).
    const job_min = @import("zstdmt.zig").job_size_min;
    const single_at = try zstd.estimateStreamSize(.{ .level = 3, .pledged_size = job_min });
    const workers_at = try zstd.estimateStreamSize(.{ .level = 3, .pledged_size = job_min, .advanced = .{ .nb_workers = 2 } });
    try std.testing.expectEqual(single_at, workers_at);
    const single_over = try zstd.estimateStreamSize(.{ .level = 3, .pledged_size = job_min + 1 });
    const workers_over = try zstd.estimateStreamSize(.{ .level = 3, .pledged_size = job_min + 1, .advanced = .{ .nb_workers = 2 } });
    try std.testing.expect(workers_over != single_over);
    try std.testing.expect(workers_over > single_over);
}
