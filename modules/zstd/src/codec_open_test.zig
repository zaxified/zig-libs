// SPDX-License-Identifier: MIT
//! Corners of the compression-parameter selection, the block splitter and the
//! superblock encoder that the byte goldens do not reach. Expectations are
//! libzstd 1.6.0's: the values in the unit tests come from running its static
//! functions (`ZSTD_adjustCParams_internal`, `ZSTD_deriveSeqStoreChunk`,
//! `ZSTD_seqStore_resolveOffCodes`, `ZSTD_updateRep`,
//! `ZSTD_buildBlockEntropyStats_literals`, ...) through `tools/zcodec.c`; the
//! synthetic stores of `testdata/codec_open_goldens.zig` are run through
//! `ZSTD_compressSuperBlock` and `ZSTD_deriveBlockSplits` by the same driver
//! (`tools/gen-codec-open-goldens.sh`).

const std = @import("std");
const huf = @import("huf.zig");
const literals = @import("literals.zig");
const sequences = @import("sequences.zig");
const blocksplit = @import("blocksplit.zig");
const superblock = @import("superblock.zig");
const params = @import("params.zig");
const goldens = @import("testdata/codec_open_goldens.zig");

const SeqDef = sequences.SeqDef;
const SeqStore = sequences.SeqStore;

// ------------------------------------------------------------ synthetic stores

const Seg = struct { n: u32, ll_lo: u32 = 0, ll_max: u32, ml_max: u32, off_lo: u32, off_max: u32, alpha_lo: u32, alpha_n: u32 };

/// One block's sequence store, as `tools/zcodec.c` builds it from the same
/// text: `seed:tail_n:tail_lo:tail_alpha:` and `+`-separated segments
/// `n/ll_max/ml_max/off_lo/off_max/alpha_lo/alpha_n` (or `n/ll_lo/ll_max/...` with a least literal length, 0 in the first form). Each sequence takes, from an
/// xorshift32 stream, a literal length `ll_lo` plus a number below `ll_max + 1` (nothing added when `ll_max` is
/// 0), a match length base below `ml_max + 1`, an offset base in
/// `off_lo..off_lo + off_max - 1` (1 when `off_max` is 0), then its literals from `alpha_lo..alpha_lo +
/// alpha_n`; the block ends with `tail_n` literals.
pub const Spec = struct {
    seed: u32,
    tail_n: u32,
    tail_lo: u32,
    tail_a: u32,
    nseg: usize = 0,
    seg: [512]Seg = undefined,

    pub fn parse(text: []const u8) !Spec {
        var it = std.mem.splitScalar(u8, text, ':');
        var sp: Spec = .{
            .seed = try std.fmt.parseInt(u32, it.next().?, 10),
            .tail_n = try std.fmt.parseInt(u32, it.next().?, 10),
            .tail_lo = try std.fmt.parseInt(u32, it.next().?, 10),
            .tail_a = try std.fmt.parseInt(u32, it.next().?, 10),
        };
        var segs = std.mem.splitScalar(u8, it.next().?, '+');
        while (segs.next()) |s| {
            var fields: [8]u32 = undefined;
            var nf: usize = 0;
            var f = std.mem.splitScalar(u8, s, '/');
            while (f.next()) |t| : (nf += 1) fields[nf] = try std.fmt.parseInt(u32, t, 10);
            const o: usize = if (nf == 8) 1 else 0; // the form with `ll_lo` has one field more
            sp.seg[sp.nseg] = .{
                .n = fields[0],
                .ll_lo = if (nf == 8) fields[1] else 0,
                .ll_max = fields[1 + o],
                .ml_max = fields[2 + o],
                .off_lo = fields[3 + o],
                .off_max = fields[4 + o],
                .alpha_lo = fields[5 + o],
                .alpha_n = fields[6 + o],
            };
            sp.nseg += 1;
        }
        return sp;
    }
};

const Rng = struct {
    x: u32,
    fn step(r: *Rng) u32 {
        r.x ^= r.x << 13;
        r.x ^= r.x >> 17;
        r.x ^= r.x << 5;
        return r.x;
    }
};

/// A built store and the memory behind it.
pub const Built = struct {
    ss: SeqStore,
    /// bytes the block decodes to
    total: usize,
    seqs: []SeqDef,
    lits: []u8,
    codes: []u8,

    pub fn deinit(b: *Built, gpa: std.mem.Allocator) void {
        gpa.free(b.seqs);
        gpa.free(b.lits);
        gpa.free(b.codes);
    }
};

pub fn build(gpa: std.mem.Allocator, sp: Spec) !Built {
    var n_seq: usize = 0;
    var n_lit: usize = sp.tail_n + 32;
    for (sp.seg[0..sp.nseg]) |g| {
        n_seq += g.n;
        n_lit += @as(usize, g.n) * (g.ll_lo + g.ll_max);
    }
    const seqs = try gpa.alloc(SeqDef, n_seq + 1);
    errdefer gpa.free(seqs);
    const lits = try gpa.alloc(u8, n_lit);
    errdefer gpa.free(lits);
    const codes = try gpa.alloc(u8, 3 * (n_seq + 1));
    errdefer gpa.free(codes);
    var ss: SeqStore = .{
        .seqs = seqs,
        .lits = lits,
        .ll_code = codes[0 .. n_seq + 1],
        .ml_code = codes[n_seq + 1 .. 2 * (n_seq + 1)],
        .of_code = codes[2 * (n_seq + 1) ..],
    };
    var rng: Rng = .{ .x = if (sp.seed != 0) sp.seed else 1 };
    var total: usize = 0;
    var tmp: [1 << 16]u8 = undefined;
    for (sp.seg[0..sp.nseg]) |g| {
        for (0..g.n) |_| {
            const ll: u32 = g.ll_lo + if (g.ll_max != 0) rng.step() % (g.ll_max + 1) else 0;
            const ml: u32 = if (g.ml_max != 0) rng.step() % (g.ml_max + 1) else 0;
            var off: u32 = if (g.off_max != 0) g.off_lo + rng.step() % g.off_max else 1;
            // the third repcode after a zero literal length is the first one minus 1, which no encoder emits while that is 0
            if (ll == 0 and off == 3) off = 2;
            for (tmp[0..ll]) |*c| c.* = @truncate(g.alpha_lo + rng.step() % g.alpha_n);
            ss.store(tmp[0..ll], off, ml + 3);
            total += ll + ml + 3;
        }
    }
    for (tmp[0..sp.tail_n]) |*c| c.* = @truncate(sp.tail_lo + rng.step() % sp.tail_a);
    ss.storeLastLiterals(tmp[0..sp.tail_n]);
    total += sp.tail_n;
    return .{ .ss = ss, .total = total, .seqs = seqs, .lits = lits, .codes = codes };
}

const BlockState = struct {
    huf: literals.HufState = .{},
    fse: sequences.FseTables = .{},
    rep: [3]u32 = .{ 1, 4, 8 },
};

fn fnv(bytes: []const u8) u64 {
    var h: u64 = 1469598103934665603;
    for (bytes) |b| {
        h ^= b;
        h *%= 1099511628211;
    }
    return h;
}

/// Runs one line of `tools/zcodec.c`'s input (`S level target caps store...`:
/// the stores are compressed one after the other as the blocks of a frame,
/// each into `cap` bytes, 0 for plenty; `P level target store`: the block
/// splitter's partitions) and appends one `ret:hash` per store (`splits:hash`)
/// to `out`, separated by `;`. A refusal for lack of room is -1.
pub fn runLine(gpa: std.mem.Allocator, line: []const u8, out: *std.ArrayList(u8)) !void {
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    const kind = it.next().?[0];
    const level = try std.fmt.parseInt(i32, it.next().?, 10);
    const target = try std.fmt.parseInt(u32, it.next().?, 10);
    var caps: std.mem.SplitIterator(u8, .scalar) = std.mem.splitScalar(u8, if (kind == 'S') it.next().? else "", ',');
    const strategy: u32 = @backingInt(params.getInternal(level, params.unknown_size, 0, .no_attach_dict).strategy);
    var a: BlockState = .{};
    var b: BlockState = .{};
    var prev: *BlockState = &a;
    var next: *BlockState = &b;
    var first = true;
    while (it.next()) |tok| {
        const sp = try Spec.parse(tok);
        var built = try build(gpa, sp);
        defer built.deinit(gpa);
        next.rep = prev.rep;
        var buf: [64]u8 = undefined;
        if (!first) try out.append(gpa, ';');
        first = false;
        if (kind == 'P') {
            var partitions: [blocksplit.partitions_len]u32 = undefined;
            const n = blocksplit.deriveSplits(&partitions, &built.ss, .{ .huf = &prev.huf, .fse = &prev.fse }, .{ .huf = &next.huf, .fse = &next.fse }, .{ .strategy = strategy, .disable_literal_compression = false });
            const h = fnv(std.mem.sliceAsBytes(partitions[0 .. n + 1]));
            try out.appendSlice(gpa, try std.mem.print(&buf, "{d}:{d}", .{ n, h }));
            continue;
        }
        const cap_text = caps.next() orelse "0";
        const cap = try std.fmt.parseInt(usize, cap_text, 10);
        const dst = try gpa.alloc(u8, if (cap != 0) cap else 300_000);
        defer gpa.free(dst);
        const src = try gpa.alloc(u8, built.total);
        defer gpa.free(src);
        for (src, 0..) |*c, k| c.* = @truncate(k *% 131 +% (k >> 8));
        const last: u32 = @intFromBool(it.peek() == null);
        const r = superblock.compress(&built.ss, .{ .huf = &prev.huf, .fse = &prev.fse, .rep = &prev.rep }, .{ .huf = &next.huf, .fse = &next.fse, .rep = &next.rep }, strategy, false, target, dst, src, last) catch |err| switch (err) {
            error.DstSizeTooSmall => {
                try out.appendSlice(gpa, "-1:0");
                continue;
            },
        };
        const h: u64 = if (r > 0) fnv(dst[0..r]) else 0;
        try out.appendSlice(gpa, try std.mem.print(&buf, "{d}:{d}", .{ r, h }));
        // the caller's rule (frame.zig, ZSTD_compressBlock_targetCBlockSize_body)
        if (r != 0 and r < src.len - literals.minGain(src.len, strategy) + 3) std.mem.swap(*BlockState, &prev, &next);
    }
}

test "synthetic stores: superblocks and block splits are libzstd's" {
    const alloc = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    for (goldens.rows) |row| {
        out.clearRetainingCapacity();
        try runLine(alloc, row.spec, &out);
        std.testing.expectEqualStrings(row.want, out.items) catch |e| {
            std.debug.print("spec: {s}\n", .{row.spec});
            return e;
        };
    }
}

// ------------------------------------------------------ parameter selection

fn expectCp(want: [6]u32, strategy: params.Strategy, got: params.CParams) !void {
    try std.testing.expectEqual(want, [6]u32{ got.window_log, got.chain_log, got.hash_log, got.search_log, got.min_match, got.target_length });
    try std.testing.expectEqual(strategy, got.strategy);
}

test "parameters by mode: create_cdict, attach_dict and the window resize bound are libzstd's" {
    // ZSTD_adjustCParams_internal / ZSTD_getCParams_internal / ZSTD_getCParamRowSize
    const unknown = params.unknown_size;
    const cp19 = params.getInternal(19, unknown, 0, .unknown);
    try expectCp(.{ 23, 24, 22, 7, 3, 256 }, .btultra2, cp19);
    // ZSTD_cpm_createCDict: an unknown source size counts as 513 bytes, but only with a dictionary
    try expectCp(.{ 23, 24, 22, 7, 3, 256 }, .btultra2, params.adjustInternal(cp19, unknown, 0, .create_cdict, .auto));
    try expectCp(.{ 11, 12, 12, 7, 3, 256 }, .btultra2, params.adjustInternal(cp19, unknown, 1000, .create_cdict, .auto));
    // a known source size is kept
    try expectCp(.{ 21, 22, 22, 7, 3, 256 }, .btultra2, params.adjustInternal(cp19, 1 << 20, 1000, .create_cdict, .auto));
    // the window shrinks to the source and dictionary only while both are at most 2^30
    var w31 = cp19;
    w31.window_log = 31;
    try expectCp(.{ 30, 24, 22, 7, 3, 256 }, .btultra2, params.adjustInternal(w31, 0, (1 << 30) - 1, .no_attach_dict, .auto));
    try expectCp(.{ 30, 24, 22, 7, 3, 256 }, .btultra2, params.adjustInternal(w31, 0, 1 << 30, .no_attach_dict, .auto));
    try expectCp(.{ 31, 24, 22, 7, 3, 256 }, .btultra2, params.adjustInternal(w31, 0, (1 << 30) + 1, .no_attach_dict, .auto));
    // a CDict's tagged tables lose 8 bits of each entry only for fast and dfast
    var big = params.getInternal(22, unknown, 0, .unknown);
    big.hash_log = 26;
    big.chain_log = 26;
    try expectCp(.{ 27, 26, 26, 9, 3, 999 }, .btultra2, params.adjustInternal(big, unknown, 1 << 30, .create_cdict, .auto));
    try expectCp(.{ 27, 27, 25, 9, 3, 999 }, .btultra2, params.getInternal(22, unknown, 1 << 28, .create_cdict));
    // ZSTD_cpm_attachDict: the table is chosen by the source size alone
    try expectCp(.{ 10, 11, 11, 8, 3, 256 }, .btultra2, params.getInternal(19, 1000, 1 << 20, .attach_dict));
    try expectCp(.{ 21, 22, 22, 7, 3, 256 }, .btultra2, params.getInternal(19, 1000, 1 << 20, .no_attach_dict));
    try expectCp(.{ 23, 24, 22, 7, 3, 256 }, .btultra2, params.getInternal(19, unknown, 1 << 20, .attach_dict));
    // level 0 is the default level, negative levels set the acceleration
    try expectCp(.{ 20, 16, 17, 1, 5, 0 }, .dfast, params.getInternal(0, 1 << 20, 0, .unknown));
    try std.testing.expectEqual(params.getInternal(3, 1 << 20, 0, .unknown), params.getInternal(0, 1 << 20, 0, .unknown));
}

test "parameter selection over a grid of levels, sizes, dictionaries and modes is libzstd's" {
    const levels = [_]i32{ -3, -1, 0, 1, 3, 5, 7, 9, 12, 16, 19, 22 };
    const sizes = [_]u64{ params.unknown_size, 0, 1, 100, 513, 1000, 16384, 16385, 131072, 131073, 262144, 262145, 1 << 20, 1 << 27, (1 << 27) + 1, 1 << 30, 1 << 33 };
    const dicts = [_]u64{ 0, 1, 100, 513, 16384, 100000, 1 << 20, 1 << 27, (1 << 27) + 1, 1 << 28, 1 << 31 };
    const modes = [_]params.CParamMode{ .unknown, .no_attach_dict, .attach_dict, .create_cdict };
    var h: u64 = 1469598103934665603;
    var n: usize = 0;
    for (levels) |level| for (sizes) |size| for (dicts) |dict| for (modes) |mode| {
        const cp = params.getInternal(level, size, dict, mode);
        for ([_]u32{ cp.window_log, cp.chain_log, cp.hash_log, cp.search_log, cp.min_match, cp.target_length, @backingInt(cp.strategy) }) |v| {
            for (std.mem.toBytes(v)) |byte| {
                h ^= byte;
                h *%= 1099511628211;
            }
        }
        n += 1;
    };
    try std.testing.expectEqual(@as(usize, 8976), n);
    try std.testing.expectEqual(@as(u64, 17542179555170400052), h);
}

// -------------------------------------------------------- block splitter units

const chunk_seqs = [6]SeqDef{
    .{ .off_base = 5, .lit_length = 2, .ml_base = 1 },
    .{ .off_base = 1, .lit_length = 3, .ml_base = 0 },
    .{ .off_base = 9, .lit_length = 1, .ml_base = 4 },
    .{ .off_base = 2, .lit_length = 0, .ml_base = 1 },
    .{ .off_base = 6, .lit_length = 4, .ml_base = 2 },
    .{ .off_base = 3, .lit_length = 5, .ml_base = 3 },
};

test "a chunk of a store keeps a long length only inside its range, the end excluded (ZSTD_deriveSeqStoreChunk)" {
    var seqs = chunk_seqs;
    var lits: [64]u8 = undefined;
    var codes: [24]u8 = undefined;
    const Case = struct { start: usize, end: usize, t: sequences.LongLengthType, pos: u32, n_seq: usize, n_lit: usize, want_t: sequences.LongLengthType, want_pos: u32 };
    // rows from libzstd 1.6.0 (tools/zcodec.c unit); 1.5.7 included the end
    const cases = [_]Case{
        .{ .start = 0, .end = 2, .t = .match_length, .pos = 5, .n_seq = 2, .n_lit = 5, .want_t = .none, .want_pos = 5 },
        .{ .start = 1, .end = 3, .t = .match_length, .pos = 3, .n_seq = 2, .n_lit = 4, .want_t = .none, .want_pos = 3 },
        .{ .start = 0, .end = 3, .t = .match_length, .pos = 2, .n_seq = 3, .n_lit = 6, .want_t = .match_length, .want_pos = 2 },
        .{ .start = 0, .end = 3, .t = .match_length, .pos = 3, .n_seq = 3, .n_lit = 6, .want_t = .none, .want_pos = 3 },
        .{ .start = 3, .end = 5, .t = .match_length, .pos = 3, .n_seq = 2, .n_lit = 4, .want_t = .match_length, .want_pos = 0 },
        .{ .start = 0, .end = 3, .t = .match_length, .pos = 4, .n_seq = 3, .n_lit = 6, .want_t = .none, .want_pos = 4 },
        .{ .start = 1, .end = 3, .t = .none, .pos = 0, .n_seq = 2, .n_lit = 4, .want_t = .none, .want_pos = 0 },
        .{ .start = 2, .end = 4, .t = .match_length, .pos = 1, .n_seq = 2, .n_lit = 1, .want_t = .none, .want_pos = 1 },
    };
    for (cases) |c| {
        const ss: SeqStore = .{ .seqs = &seqs, .n_seq = 6, .lits = &lits, .n_lit = 19, .ll_code = codes[0..8], .ml_code = codes[8..16], .of_code = codes[16..24], .long_length_type = c.t, .long_length_pos = c.pos };
        const r = blocksplit.deriveChunk(&ss, c.start, c.end);
        errdefer std.debug.print("chunk {d}..{d}\n", .{ c.start, c.end });
        try std.testing.expectEqual(c.n_seq, r.n_seq);
        try std.testing.expectEqual(c.n_lit, r.n_lit);
        try std.testing.expectEqual(c.want_t, r.long_length_type);
        if (c.want_t != .none) try std.testing.expectEqual(c.want_pos, r.long_length_pos);
    }
}

test "repcodes the decoder no longer has become full offsets; a long literal run is not a zero literal length (ZSTD_seqStore_resolveOffCodes)" {
    var lits: [8]u8 = undefined;
    var codes: [3]u8 = undefined;
    const Case = struct { seqs: []const SeqDef, long: sequences.LongLengthType, d: [3]u32, c: [3]u32, want_offs: []const u32, want_d: [3]u32, want_c: [3]u32 };
    const cases = [_]Case{
        // the sequence whose literal length is 65536 stores 0 in its 16 bits and is no ll0 sequence
        .{ .seqs = &.{.{ .off_base = 1, .lit_length = 0, .ml_base = 1 }}, .long = .literal_length, .d = .{ 5, 6, 7 }, .c = .{ 9, 6, 7 }, .want_offs = &.{12}, .want_d = .{ 9, 5, 6 }, .want_c = .{ 9, 6, 7 } },
        // the last repcode (off_base 3) is a repcode too
        .{ .seqs = &.{.{ .off_base = 3, .lit_length = 2, .ml_base = 1 }}, .long = .none, .d = .{ 1, 2, 3 }, .c = .{ 1, 2, 9 }, .want_offs = &.{12}, .want_d = .{ 9, 1, 2 }, .want_c = .{ 9, 1, 2 } },
        .{ .seqs = &.{ .{ .off_base = 2, .lit_length = 0, .ml_base = 1 }, .{ .off_base = 3, .lit_length = 0, .ml_base = 2 }, .{ .off_base = 1, .lit_length = 5, .ml_base = 1 } }, .long = .none, .d = .{ 4, 8, 12 }, .c = .{ 4, 9, 12 }, .want_offs = &.{ 2, 3, 1 }, .want_d = .{ 11, 12, 4 }, .want_c = .{ 11, 12, 4 } },
    };
    for (cases) |c| {
        var seqs: [3]SeqDef = undefined;
        @memcpy(seqs[0..c.seqs.len], c.seqs);
        var ss: SeqStore = .{ .seqs = &seqs, .n_seq = c.seqs.len, .lits = &lits, .ll_code = codes[0..1], .ml_code = codes[1..2], .of_code = codes[2..3], .long_length_type = c.long, .long_length_pos = 0 };
        var d = c.d;
        var cc = c.c;
        blocksplit.resolveOffCodes(&d, &cc, &ss);
        for (c.want_offs, seqs[0..c.seqs.len]) |want, got| try std.testing.expectEqual(want, got.off_base);
        try std.testing.expectEqual(c.want_d, d);
        try std.testing.expectEqual(c.want_c, cc);
    }
}

test "the repcode history after a sequence, at every repcode and with a zero literal length (ZSTD_updateRep)" {
    const Case = struct { off_base: u32, ll0: bool, want: [3]u32 };
    const cases = [_]Case{
        .{ .off_base = 3, .ll0 = false, .want = .{ 30, 10, 20 } },
        .{ .off_base = 2, .ll0 = true, .want = .{ 30, 10, 20 } },
        .{ .off_base = 3, .ll0 = true, .want = .{ 9, 10, 20 } },
        .{ .off_base = 2, .ll0 = false, .want = .{ 20, 10, 30 } },
        .{ .off_base = 1, .ll0 = false, .want = .{ 10, 20, 30 } },
        .{ .off_base = 1, .ll0 = true, .want = .{ 20, 10, 30 } },
        .{ .off_base = 100, .ll0 = false, .want = .{ 97, 10, 20 } },
    };
    for (cases) |c| {
        var rep = [3]u32{ 10, 20, 30 };
        blocksplit.updateRep(&rep, c.off_base, c.ll0);
        try std.testing.expectEqual(c.want, rep);
    }
}

fn tableOf(counts: *const [256]u32, max: u32) huf.CTable {
    var ct: huf.CTable = .{};
    _ = huf.buildCTable(&ct, counts, max, 11) catch unreachable;
    return ct;
}

fn nbBits(t: *const huf.CTable) [256]u8 {
    var r: [256]u8 = undefined;
    for (&r, 0..) |*b, i| b.* = t.elt[i].nb_bits;
    return r;
}

test "the literals estimate: a single symbol is RLE, a valid table is trusted, a new table starts from zero, no gain restores the old state (ZSTD_buildBlockEntropyStats_literals)" {
    var des: [blocksplit.max_huf_header_size]u8 = undefined;
    var meta: blocksplit.HufMetadata = .{ .h_type = .compressed, .des_size = 77 };
    // one symbol: RLE, whatever the metadata held before
    {
        var counts: [256]u32 = @splat(0);
        @memset(counts[0..4], 5);
        const prev: literals.HufState = .{ .table = tableOf(&counts, 3), .repeat = .check };
        var next: literals.HufState = .{};
        const src: [100]u8 = @splat('a');
        try std.testing.expectEqual(@as(usize, 0), blocksplit.buildLiteralsStats(&src, &prev, &next, false, false, &meta, &des));
        try std.testing.expectEqual(blocksplit.HType.rle, meta.h_type);
        try std.testing.expectEqual(@as(usize, 0), meta.des_size);
        try std.testing.expectEqual(nbBits(&prev.table), nbBits(&next.table));
        try std.testing.expectEqual(huf.Repeat.check, next.repeat);
    }
    // a table marked valid is trusted without looking at the symbols (libzstd validates only `check`):
    // symbols d and e have no code in it, and it is repeated all the same
    {
        var counts: [256]u32 = @splat(0);
        counts['a'] = 50;
        counts['b'] = 30;
        counts['c'] = 20;
        const prev: literals.HufState = .{ .table = tableOf(&counts, 'c'), .repeat = .valid };
        var next: literals.HufState = .{};
        var src: [110]u8 = undefined;
        @memset(src[0..40], 'a');
        @memset(src[40..65], 'b');
        @memset(src[65..80], 'c');
        @memset(src[80..100], 'd');
        @memset(src[100..110], 'e');
        meta = .{ .h_type = .basic, .des_size = 0 };
        try std.testing.expectEqual(@as(usize, 0), blocksplit.buildLiteralsStats(&src, &prev, &next, false, false, &meta, &des));
        try std.testing.expectEqual(blocksplit.HType.repeat, meta.h_type);
        try std.testing.expectEqual(huf.Repeat.valid, next.repeat);
        try std.testing.expectEqual(nbBits(&prev.table), nbBits(&next.table));
        try std.testing.expectEqual(@as(u8, 1), next.table.elt['a'].nb_bits);
        try std.testing.expectEqual(@as(u8, 0), next.table.elt['d'].nb_bits);
    }
    // a new table is built from zero: the old table's codes above the new largest symbol do not survive
    {
        var counts: [256]u32 = @splat(0);
        for (counts[0..200], 0..) |*c, i| c.* = 1 + @as(u32, @intCast(i % 7));
        const prev: literals.HufState = .{ .table = tableOf(&counts, 199), .repeat = .check };
        // `next` starts as the previous block's state, as in libzstd (which clears the table before it builds)
        var next: literals.HufState = .{ .table = prev.table, .repeat = .check };
        var src: [200]u8 = undefined;
        for (&src, 0..) |*b, i| b.* = @intCast((i * i + i / 3) % 10);
        meta = .{ .h_type = .basic, .des_size = 0 };
        try std.testing.expectEqual(@as(usize, 5), blocksplit.buildLiteralsStats(&src, &prev, &next, false, false, &meta, &des));
        try std.testing.expectEqual(blocksplit.HType.compressed, meta.h_type);
        try std.testing.expectEqual(@as(usize, 5), meta.des_size);
        try std.testing.expectEqual(huf.Repeat.check, next.repeat);
        const nb = nbBits(&next.table);
        try std.testing.expectEqualSlices(u8, &.{ 2, 3, 0, 3, 2, 0, 3, 4, 4 }, nb[0..9]);
        for (nb[9..]) |b| try std.testing.expectEqual(@as(u8, 0), b);
    }
    // a table that gains nothing (every byte value, one of them 8 times) leaves the old state, not the table it built
    {
        var counts: [256]u32 = @splat(0);
        @memset(counts[0..4], 5);
        const prev: literals.HufState = .{ .table = tableOf(&counts, 3), .repeat = .none };
        var next: literals.HufState = .{};
        var src: [263]u8 = undefined;
        @memset(src[0..8], 0);
        for (src[8..], 1..) |*b, v| b.* = @intCast(v);
        meta = .{ .h_type = .compressed, .des_size = 9 };
        try std.testing.expectEqual(@as(usize, 0), blocksplit.buildLiteralsStats(&src, &prev, &next, false, false, &meta, &des));
        try std.testing.expectEqual(blocksplit.HType.basic, meta.h_type);
        try std.testing.expectEqual(@as(usize, 0), meta.des_size);
        try std.testing.expectEqual(huf.Repeat.none, next.repeat);
        try std.testing.expectEqual(nbBits(&prev.table), nbBits(&next.table));
    }
}

test "without sequences the estimate resets the three repeat modes (ZSTD_buildDummySequencesStatistics)" {
    var seqs: [1]SeqDef = undefined;
    var lits: [1]u8 = undefined;
    var codes: [3]u8 = undefined;
    var ss: SeqStore = .{ .seqs = &seqs, .lits = &lits, .ll_code = codes[0..1], .ml_code = codes[1..2], .of_code = codes[2..3] };
    var prev_huf: literals.HufState = .{};
    var next_huf: literals.HufState = .{};
    var prev_fse: sequences.FseTables = .{};
    var next_fse: sequences.FseTables = .{ .ll_repeat = .valid, .of_repeat = .check, .ml_repeat = .valid };
    const size = blocksplit.estimateSubBlockSize(&ss, .{ .huf = &prev_huf, .fse = &prev_fse }, .{ .huf = &next_huf, .fse = &next_fse }, .{ .strategy = 3, .disable_literal_compression = false });
    try std.testing.expect(size != null);
    try std.testing.expectEqual(sequences.FseRepeat.none, next_fse.ll_repeat);
    try std.testing.expectEqual(sequences.FseRepeat.none, next_fse.of_repeat);
    try std.testing.expectEqual(sequences.FseRepeat.none, next_fse.ml_repeat);
}

test "the literals estimate never fails: weights of more than 128 symbols always shrink under FSE (the error paths of buildLiteralsStats)" {
    // HUF_writeCTable_wksp answers ERROR(GENERIC) for more than 128 symbols only when their FSE-coded weights are
    // not shorter than the raw ones ("should not happen"); ZSTD_buildBlockEntropyStats_literals forwards it. The
    // weights follow the Kraft equality of the code lengths, so their distribution is steep and always compresses;
    // the flattest histograms (counts spread evenly over the power-of-two classes) are tried here.
    const gpa = std.testing.allocator;
    var rng: Rng = .{ .x = 0x9E3779B9 };
    const src = try gpa.alloc(u8, 1 << 17);
    defer gpa.free(src);
    var des: [blocksplit.max_huf_header_size]u8 = undefined;
    var compressed: usize = 0;
    for (0..3000) |_| {
        const n_sym = 129 + rng.step() % 128; // symbols 0..n_sym-1 present, so max_symbol > 128
        const classes = 2 + rng.step() % 11;
        var len: usize = 0;
        for (0..n_sym) |sym| {
            const count: usize = @as(usize, 1) << @intCast(rng.step() % classes);
            if (len + count > src.len) break;
            @memset(src[len..][0..count], @intCast(sym));
            len += count;
        }
        if (len < 200) continue;
        const prev: literals.HufState = .{};
        var next: literals.HufState = .{};
        var meta: blocksplit.HufMetadata = undefined;
        const r = blocksplit.buildLiteralsStats(src[0..len], &prev, &next, false, false, &meta, &des);
        try std.testing.expect(!blocksplit.isError(r));
        if (meta.h_type == .compressed) compressed += 1;
    }
    try std.testing.expect(compressed > 100);
}

test "a destination below the block header is refused, never overrun (port contract: libzstd's behaviour is undefined there)" {
    const alloc = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    try runLine(alloc, "S 9 16384 1382,2,1371 812035:2000:212:40:2/0/0/1/0/155/2 225355:5:183:2:0/0/0/1/0/1/1 553270:2000:29:40:2/0/0/1/0/155/2", &out);
    try std.testing.expectEqualStrings("-1:0;-1:0;-1:0", std.mem.trimEnd(u8, out.items, "\n"));
}
