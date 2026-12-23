// SPDX-License-Identifier: MIT
//! Inputs built to reach single branches of the optimal parser (`opt.zig`),
//! shared by `opt_open_test.zig` and `tools/dump_opt.zig` (which hands them
//! to libzstd). Each comment says which parser state the input forces.

const std = @import("std");

pub const DictKind = enum {
    none,
    /// `ZSTD_createCDict` from raw content.
    cdict,
    /// `cdict` of a zstd-format dictionary whose literal table covers all
    /// 256 bytes (`testdata/zd-bytes.zdict`).
    cdict_full,
    /// The same dictionary loaded into the context (`ZSTD_CCtx_loadDictionary`).
    load_full,
    /// `ZSTD_createCDict_advanced2` of the generated raw content, with the
    /// case's parameters (the `lz_*` inputs).
    cdict_adv,
};

pub const Case = struct {
    name: []const u8,
    level: i32,
    /// libzstd's parameter names, `name=value`, comma separated; "-" for none.
    params: []const u8,
    input: Input,
    dict: DictKind = .none,
};

pub const Input = enum {
    /// 128 KiB with no repeated 3 bytes but the last 9, which copy position
    /// 1000: the only match ends at the block's end, after one block's worth
    /// of literals.
    litrun_block,
    /// The same with a tail of bytes the dictionary codes cheaply (mostly
    /// 0xFF), so that literals up to the block's end stay cheaper than the
    /// match there and the parser prices a run of the whole block.
    litrun_cheap,
    /// 300 000 bytes with no repeated 3 bytes, except eight rare 3-byte runs
    /// repeated exactly 2^18 bytes later (the limit of the 3-byte hash), whose
    /// slots no other position takes.
    hash3_limit,
    /// 6000 random bytes; the dictionary holds them whole, then their first
    /// 4100 bytes (newer in its tree, so found first).
    dms_long_4100,
    /// The same with the newer copy exactly 4096 bytes long (`opt_num`).
    dms_long_4096,
    /// Bytes skewed over all 256 values, with 0xFF common.
    skewed_bytes,
    /// 200 000 random bytes, then their first 100 000 again: a long-distance
    /// match that runs across a block boundary.
    ldm_across_block,
    /// 132 072 random bytes (more than one block), then 1000 bytes copied
    /// from position 5000: the long-distance match starts after more literals
    /// than the first block holds.
    ldm_after_block,
    /// Literals of a small alphabet and copies of earlier spans (`lzOf`):
    /// the dictionary is the first part, the input continues it. Found by a
    /// search over such inputs; `lz_dms_*` for the binary tree of an attached
    /// CDict, `lz_dds_*` for the chains of the dedicated dictionary search.
    lz_dms_a,
    lz_dms_b,
    lz_dds_a,
    lz_dds_b,
    lz_dds_c,
};

pub const Lz = struct { seed: u64, dict_len: usize, len: usize, alphabet: u64, far: u64, max_copy: u64 };

pub fn lzOf(input: Input) ?Lz {
    return switch (input) {
        .lz_dms_a => .{ .seed = 5530, .dict_len = 2777, .len = 29, .alphabet = 5, .far = 4000, .max_copy = 2000 },
        .lz_dms_b => .{ .seed = 51009, .dict_len = 157, .len = 60, .alphabet = 5, .far = 4000, .max_copy = 2000 },
        .lz_dds_a => .{ .seed = 66656, .dict_len = 2832, .len = 120, .alphabet = 8, .far = 2832, .max_copy = 200 },
        .lz_dds_b => .{ .seed = 51280, .dict_len = 1597, .len = 1095, .alphabet = 15, .far = 1597, .max_copy = 20 },
        .lz_dds_c => .{ .seed = 31301, .dict_len = 22198, .len = 17, .alphabet = 2, .far = 22198, .max_copy = 20 },
        else => null,
    };
}

pub const cases = [_]Case{
    .{ .name = "litrun-16", .level = 16, .params = "-", .input = .litrun_block },
    .{ .name = "litrun-19", .level = 19, .params = "-", .input = .litrun_block },
    .{ .name = "litrun-cheap-16", .level = 16, .params = "minMatch=4", .input = .litrun_cheap, .dict = .load_full },
    .{ .name = "litrun-cheap-19", .level = 19, .params = "minMatch=4", .input = .litrun_cheap, .dict = .load_full },
    .{ .name = "hash3-limit-btultra", .level = 19, .params = "strategy=8,minMatch=3,windowLog=19", .input = .hash3_limit },
    .{ .name = "hash3-limit-btopt", .level = 16, .params = "strategy=7,minMatch=3,windowLog=19", .input = .hash3_limit },
    .{ .name = "dms-4100-19", .level = 19, .params = "forceAttachDict=1", .input = .dms_long_4100, .dict = .cdict },
    .{ .name = "dms-4096-19", .level = 19, .params = "forceAttachDict=1", .input = .dms_long_4096, .dict = .cdict },
    .{ .name = "dms-4100-16", .level = 16, .params = "forceAttachDict=1", .input = .dms_long_4100, .dict = .cdict },
    .{ .name = "dms-4096-16", .level = 16, .params = "forceAttachDict=1", .input = .dms_long_4096, .dict = .cdict },
    .{ .name = "bytes-dict-16", .level = 16, .params = "-", .input = .skewed_bytes, .dict = .cdict_full },
    .{ .name = "bytes-dict-19", .level = 19, .params = "-", .input = .skewed_bytes, .dict = .cdict_full },
    .{ .name = "ldm-across-16", .level = 16, .params = "enableLongDistanceMatching=1,windowLog=20,nbWorkers=1", .input = .ldm_across_block },
    .{ .name = "ldm-across-19", .level = 19, .params = "enableLongDistanceMatching=1,windowLog=20,nbWorkers=1", .input = .ldm_across_block },
    .{ .name = "ldm-after-16", .level = 16, .params = "enableLongDistanceMatching=1,windowLog=20,nbWorkers=1", .input = .ldm_after_block },
    .{ .name = "ldm-after-19", .level = 19, .params = "enableLongDistanceMatching=1,windowLog=20,nbWorkers=1", .input = .ldm_after_block },
    .{ .name = "dms-tree-a", .level = 16, .params = "forceAttachDict=1,searchLog=4", .input = .lz_dms_a, .dict = .cdict_adv },
    .{ .name = "dms-tree-b", .level = 16, .params = "forceAttachDict=1,chainLog=6,searchLog=8,minMatch=3", .input = .lz_dms_b, .dict = .cdict_adv },
    .{ .name = "dds-chain-a", .level = 8, .params = "enableDedicatedDictSearch=1,hashLog=8,chainLog=6,searchLog=12", .input = .lz_dds_a, .dict = .cdict_adv },
    .{ .name = "dds-chain-b", .level = 8, .params = "enableDedicatedDictSearch=1,hashLog=7,chainLog=6", .input = .lz_dds_b, .dict = .cdict_adv },
    .{ .name = "dds-chain-c", .level = 6, .params = "enableDedicatedDictSearch=1,chainLog=9,searchLog=9,minMatch=4", .input = .lz_dds_c, .dict = .cdict_adv },
};

/// xorshift64*, so both sides build the same bytes.
const Rng = struct {
    s: u64,
    fn next(r: *Rng) u64 {
        r.s ^= r.s >> 12;
        r.s ^= r.s << 25;
        r.s ^= r.s >> 27;
        return r.s *% 0x2545F4914F6CDD1D;
    }
    fn below(r: *Rng, n: u64) u64 {
        return (r.next() >> 32) % n;
    }
    fn byte(r: *Rng) u8 {
        return @truncate(r.next() >> 32);
    }
    fn fill(r: *Rng, buf: []u8) void {
        for (buf) |*b| b.* = r.byte();
    }
};

pub fn len(input: Input) usize {
    if (lzOf(input)) |z| return z.len;
    return switch (input) {
        .litrun_block, .litrun_cheap => 1 << 17,
        .hash3_limit => 300_000,
        .dms_long_4100, .dms_long_4096 => 6001,
        .skewed_bytes => 4000,
        // above 512 KiB, so that a worker takes the frame and one sequence
        // store spans its blocks
        .ldm_across_block => 600_000,
        .ldm_after_block => 600_000,
        .lz_dms_a, .lz_dms_b, .lz_dds_a, .lz_dds_b, .lz_dds_c => unreachable,
    };
}

/// The bytes of `input`; `buf.len` must be `len(input)`.
pub fn fill(gpa: std.mem.Allocator, input: Input, buf: []u8) !void {
    std.debug.assert(buf.len == len(input));
    if (lzOf(input)) |z| {
        const all = try gpa.alloc(u8, z.dict_len + z.len);
        defer gpa.free(all);
        fillLz(z, all);
        @memcpy(buf, all[z.dict_len..]);
        return;
    }
    var r: Rng = .{ .s = 0x9E3779B97F4A7C15 };
    switch (input) {
        .litrun_block => {
            try fillUnique(gpa, buf, &r, null);
            @memcpy(buf[buf.len - 9 ..], buf[1000..][0..9]);
        },
        .litrun_cheap => {
            try fillUnique(gpa, buf, &r, null);
            const tail = [9]u8{ 0xff, 0xff, 0, 0xff, 0xff, 1, 0xff, 0xff, 2 };
            buf[1000..][0..9].* = tail;
            buf[buf.len - 9 ..][0..9].* = tail;
        },
        .hash3_limit => {
            try fillUnique(gpa, buf, &r, hash3_plants);
            // ordinary matches in the first two blocks, so that the literal
            // statistics grow and the rare bytes of the runs become dear
            var at: usize = 6500;
            while (at < 260_000) : (at += 4000) @memcpy(buf[at..][0..40], buf[at - 2000 ..][0..40]);
        },
        .dms_long_4100, .dms_long_4096 => {
            r.fill(buf);
            buf[0] = buf[1] ^ 0x33;
        },
        .skewed_bytes => for (buf) |*b| {
            const x = r.below(256);
            const y = r.below(256);
            b.* = if (r.below(4) == 0) 0xff else @intCast(@min(x, y));
        },
        .ldm_across_block => {
            r.fill(buf);
            @memcpy(buf[300_000..400_000], buf[0..100_000]);
            // a second long match after the one a block ends in
            @memcpy(buf[450_000..500_000], buf[150_000..200_000]);
        },
        .lz_dms_a, .lz_dms_b, .lz_dds_a, .lz_dds_b, .lz_dds_c => unreachable,
        .ldm_after_block => {
            r.fill(buf);
            @memcpy(buf[132_072..][0..1000], buf[5000..][0..1000]);
        },
    }
}

/// The length of the generated dictionary of `input`.
pub fn dictLen(input: Input) usize {
    if (lzOf(input)) |z| return z.dict_len;
    return 6210 + @as(usize, if (input == .dms_long_4100) 4100 else 4096) + 100;
}

/// The generated dictionary of a `dms_long_*` (from its input `src`) or
/// `lz_*` case.
pub fn fillDict(gpa: std.mem.Allocator, input: Input, src: []const u8, dict: []u8) !void {
    std.debug.assert(dict.len == dictLen(input));
    if (lzOf(input)) |z| {
        const all = try gpa.alloc(u8, z.dict_len + z.len);
        defer gpa.free(all);
        fillLz(z, all);
        @memcpy(dict, all[0..z.dict_len]);
        return;
    }
    const n: usize = if (input == .dms_long_4100) 4100 else 4096;
    var r: Rng = .{ .s = 0x2545F4914F6CDD1D };
    r.fill(dict);
    // not at the dictionary's first index, which the tree walk never visits
    const b = src[1..];
    @memcpy(dict[10..][0..6000], b);
    @memcpy(dict[6210..][0..n], b[0..n]);
    dict[6210 + n] = b[n] ^ 0x55;
}

/// splitmix64 driven literals and copies.
fn fillLz(z: Lz, buf: []u8) void {
    var state: u64 = z.seed;
    const below = struct {
        fn f(s: *u64, n: u64) u64 {
            s.* +%= 0x9E3779B97F4A7C15;
            var v = s.*;
            v = (v ^ (v >> 30)) *% 0xBF58476D1CE4E5B9;
            v = (v ^ (v >> 27)) *% 0x94D049BB133111EB;
            return (v ^ (v >> 31)) % n;
        }
    }.f;
    // the search drew the lengths and the shape first
    for (0..6) |_| _ = below(&state, 1);
    var i: usize = 0;
    while (i < buf.len) {
        if (i < 8 or below(&state, 4) == 0) {
            buf[i] = @intCast('a' + below(&state, z.alphabet));
            i += 1;
        } else {
            const d: usize = @intCast(1 + below(&state, @min(i, if (below(&state, 3) == 0) 8 else z.far)));
            var n = 3 + below(&state, if (below(&state, 6) == 0) z.max_copy else 30);
            while (n > 0 and i < buf.len) : (n -= 1) {
                buf[i] = buf[i - d];
                i += 1;
            }
        }
    }
}

const Plant = struct { at: usize, bytes: [4]u8 };

/// Eight rare runs at 1000 + 100k, repeated 2^18 later with a different
/// fourth byte (so only the 3-byte hash finds them).
const hash3_plants: []const Plant = blk: {
    var p: [16]Plant = undefined;
    for (0..8) |k| {
        const run = [3]u8{ 250, 200 + 6 * k, 251 - k };
        p[2 * k] = .{ .at = 1000 + 100 * k, .bytes = run ++ [1]u8{7} };
        p[2 * k + 1] = .{ .at = 1000 + 100 * k + (1 << 18), .bytes = run ++ [1]u8{9} };
    }
    const all = p;
    break :blk &all;
};

/// `ZSTD_hash3`'s slot for a 17-bit table.
fn slot3(b: [3]u8) u32 {
    const v = @as(u32, b[0]) | @as(u32, b[1]) << 8 | @as(u32, b[2]) << 16;
    return ((v << 8) *% 506832829) >> (32 - 17);
}

/// Skewed bytes with no 3-byte run seen before, except the planted ones. With
/// `plants`, other bytes are below 200 and no other run takes a planted
/// run's slot.
fn fillUnique(gpa: std.mem.Allocator, buf: []u8, r: *Rng, plants: ?[]const Plant) !void {
    const seen = try gpa.alloc(u8, 1 << 21);
    defer gpa.free(seen);
    @memset(seen, 0);
    var taken: [8]u32 = undefined;
    if (plants) |p| for (0..8) |k| {
        taken[k] = slot3(p[2 * k].bytes[0..3].*);
    };
    const alphabet: u64 = if (plants == null) 256 else 200;
    var i: usize = 0;
    while (i < buf.len) {
        if (plants) |p| {
            const planted = for (p) |pl| {
                if (pl.at == i) break pl;
            } else null;
            if (planted) |pl| {
                buf[i..][0..4].* = pl.bytes;
                for (i..i + 4) |j| if (j >= 2) mark(seen, run3(buf, j));
                i += 4;
                continue;
            }
        }
        var tries: u32 = 0;
        while (true) : (tries += 1) {
            // skewed, so that the literals are Huffman coded
            buf[i] = @intCast(@min(r.below(alphabet), r.below(alphabet)));
            if (i < 2 or tries > 1000) break;
            const v = run3(buf, i);
            if (seen[v >> 3] & (@as(u8, 1) << @intCast(v & 7)) != 0) continue;
            if (plants != null and std.mem.findScalar(u32, &taken, slot3(buf[i - 2 ..][0..3].*)) != null) continue;
            break;
        }
        if (i >= 2) mark(seen, run3(buf, i));
        i += 1;
    }
}

/// The 3 bytes ending at `i`, as one number.
fn run3(buf: []const u8, i: usize) u32 {
    return @as(u32, buf[i - 2]) | @as(u32, buf[i - 1]) << 8 | @as(u32, buf[i]) << 16;
}

fn mark(seen: []u8, v: u32) void {
    seen[v >> 3] |= @as(u8, 1) << @intCast(v & 7);
}

/// Training samples for `zd-bytes.zdict`: `samples` of `sample_len` bytes
/// shaped like `skewed_bytes`.
pub const samples = 400;
pub const sample_len = 500;

pub fn fillSample(index: usize, buf: []u8) void {
    var r: Rng = .{ .s = 0x853C49E6748FEA9B +% index };
    for (buf) |*b| {
        const x = r.below(256);
        const y = r.below(256);
        b.* = if (r.below(4) == 0) 0xff else @intCast(@min(x, y));
    }
}
