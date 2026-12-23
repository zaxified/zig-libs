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
};

pub const cases = [_]Case{
    .{ .name = "litrun-16", .level = 16, .params = "-", .input = .litrun_block },
    .{ .name = "litrun-19", .level = 19, .params = "-", .input = .litrun_block },
    .{ .name = "hash3-limit-btultra", .level = 19, .params = "strategy=8,minMatch=3,windowLog=19", .input = .hash3_limit },
    .{ .name = "hash3-limit-btopt", .level = 16, .params = "strategy=7,minMatch=3,windowLog=19", .input = .hash3_limit },
    .{ .name = "dms-4100-19", .level = 19, .params = "forceAttachDict=1", .input = .dms_long_4100, .dict = .cdict },
    .{ .name = "dms-4096-19", .level = 19, .params = "forceAttachDict=1", .input = .dms_long_4096, .dict = .cdict },
    .{ .name = "dms-4100-16", .level = 16, .params = "forceAttachDict=1", .input = .dms_long_4100, .dict = .cdict },
    .{ .name = "dms-4096-16", .level = 16, .params = "forceAttachDict=1", .input = .dms_long_4096, .dict = .cdict },
    .{ .name = "bytes-dict-16", .level = 16, .params = "-", .input = .skewed_bytes, .dict = .cdict_full },
    .{ .name = "bytes-dict-19", .level = 19, .params = "-", .input = .skewed_bytes, .dict = .cdict_full },
    .{ .name = "ldm-across-16", .level = 16, .params = "enableLongDistanceMatching=1,windowLog=20", .input = .ldm_across_block },
    .{ .name = "ldm-across-19", .level = 19, .params = "enableLongDistanceMatching=1,windowLog=20", .input = .ldm_across_block },
    .{ .name = "ldm-after-16", .level = 16, .params = "enableLongDistanceMatching=1,windowLog=20", .input = .ldm_after_block },
    .{ .name = "ldm-after-19", .level = 19, .params = "enableLongDistanceMatching=1,windowLog=20", .input = .ldm_after_block },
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
    return switch (input) {
        .litrun_block => 1 << 17,
        .hash3_limit => 300_000,
        .dms_long_4100, .dms_long_4096 => 6000,
        .skewed_bytes => 4000,
        .ldm_across_block => 300_000,
        .ldm_after_block => 134_000,
    };
}

/// The bytes of `input`; `buf.len` must be `len(input)`.
pub fn fill(gpa: std.mem.Allocator, input: Input, buf: []u8) !void {
    std.debug.assert(buf.len == len(input));
    var r: Rng = .{ .s = 0x9E3779B97F4A7C15 };
    switch (input) {
        .litrun_block => {
            try fillUnique(gpa, buf, &r, null);
            @memcpy(buf[buf.len - 9 ..], buf[1000..][0..9]);
        },
        .hash3_limit => try fillUnique(gpa, buf, &r, hash3_plants),
        .dms_long_4100, .dms_long_4096 => r.fill(buf),
        .skewed_bytes => for (buf) |*b| {
            const x = r.below(256);
            const y = r.below(256);
            b.* = if (r.below(4) == 0) 0xff else @intCast(@min(x, y));
        },
        .ldm_across_block => {
            r.fill(buf[0..200_000]);
            @memcpy(buf[200_000..], buf[0..100_000]);
        },
        .ldm_after_block => {
            r.fill(buf);
            @memcpy(buf[132_072..][0..1000], buf[5000..][0..1000]);
        },
    }
}

/// The raw content dictionary of a `dms_long_*` input `src`.
pub fn dmsDictLen(input: Input) usize {
    return 6000 + 200 + @as(usize, if (input == .dms_long_4100) 4100 else 4096) + 100;
}

pub fn fillDmsDict(input: Input, src: []const u8, dict: []u8) void {
    std.debug.assert(dict.len == dmsDictLen(input));
    const n: usize = if (input == .dms_long_4100) 4100 else 4096;
    var r: Rng = .{ .s = 0x2545F4914F6CDD1D };
    r.fill(dict);
    @memcpy(dict[0..6000], src[0..6000]);
    @memcpy(dict[6200..][0..n], src[0..n]);
    dict[6200 + n] = src[n] ^ 0x55;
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
