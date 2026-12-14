// SPDX-License-Identifier: MIT

//! The cases the differential tests use for the three features added after the
//! first release: the RISC-V filter, preset dictionaries and sync-flush. Like
//! `shapes.zig`, deterministic generators plus a table of cases, so the same
//! bytes come out in `tools/interop.zig` (live against liblzma 5.8.1, the `xz`
//! program and Python), in `src/features_test.zig` (replayed against the frozen
//! digests of `testdata/features.zig`) and in the fuzz harness.
//!
//! Public from the module root only because `tools/interop.zig` is a separate
//! program; nothing here is part of the compression API.

const std = @import("std");
const shapes = @import("shapes.zig");
const filters = @import("filters.zig");
const decoder = @import("decoder.zig");
const encoder = @import("encoder.zig");
const spec_mod = @import("spec.zig");

// ── RISC-V ──────────────────────────────────────────────────────────────

pub const RiscvKind = enum {
    /// Looks like compiled code: AUIPC+JALR / ADDI / load / store pairs, JAL
    /// with several rd, 16-bit compressed and other 32-bit instructions.
    code,
    /// Uniform random bytes (the filter must be bijective on anything).
    random,
    /// Only AUIPC pairs, with every rd but x0 and x2, and false pairs.
    pairs,
    /// AUIPC with rd x0 / x2 and words in the format the encoder writes for a
    /// converted pair (what the "fake" decoding branches are for).
    special,
};

pub const RiscvCase = struct {
    name: []const u8,
    kind: RiscvKind,
    len: u32,
    seed: u64 = 1,
    /// The filter's start offset (an even number).
    start: u32 = 0,
    /// The option string of `spec.zig` for the LZMA2 stage.
    spec: []const u8 = "1",
};

pub const riscv_cases = [_]RiscvCase{
    .{ .name = "code-0", .kind = .code, .len = 0 },
    .{ .name = "code-7", .kind = .code, .len = 7 },
    .{ .name = "code-8", .kind = .code, .len = 8 },
    .{ .name = "code-9", .kind = .code, .len = 9 },
    .{ .name = "code-4k", .kind = .code, .len = 4096 },
    .{ .name = "code-4k-start2", .kind = .code, .len = 4096, .start = 2 },
    .{ .name = "code-4k-start1000", .kind = .code, .len = 4096, .start = 0x1000 },
    .{ .name = "code-4k-start-wrap", .kind = .code, .len = 4096, .start = 0xFFFF_FFF0 },
    .{ .name = "code-4k-start-max", .kind = .code, .len = 4097, .start = 0xFFFF_FFFE },
    .{ .name = "code-70k", .kind = .code, .len = 70_001, .seed = 2, .start = 0x12345678 },
    .{ .name = "code-300k-p6", .kind = .code, .len = 300_000, .seed = 3, .spec = "6" },
    .{ .name = "pairs-4k", .kind = .pairs, .len = 4096, .seed = 4 },
    .{ .name = "pairs-9999-start6", .kind = .pairs, .len = 9999, .seed = 5, .start = 6 },
    .{ .name = "pairs-200k-start4", .kind = .pairs, .len = 200_000, .seed = 6, .start = 4, .spec = "3" },
    .{ .name = "special-4k", .kind = .special, .len = 4096, .seed = 7 },
    .{ .name = "special-5001-start8", .kind = .special, .len = 5001, .seed = 8, .start = 8 },
    .{ .name = "special-100k", .kind = .special, .len = 100_000, .seed = 9, .start = 0x7FFF_FFFE },
    .{ .name = "random-1k", .kind = .random, .len = 1024, .seed = 10 },
    .{ .name = "random-65537", .kind = .random, .len = 65_537, .seed = 11, .start = 2 },
    .{ .name = "random-200k", .kind = .random, .len = 200_000, .seed = 12 },
};

fn put32(out: []u8, at: usize, v: u32) void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .little);
    if (at >= out.len) return;
    const n = @min(4, out.len - at);
    @memcpy(out[at..][0..n], b[0..n]);
}

fn auipc(rd: u32, imm20: u32) u32 {
    return (imm20 << 12) | (rd << 7) | 0x17;
}

fn jal(rd: u32, imm20: u32) u32 {
    return (imm20 << 12) | (rd << 7) | 0x6F;
}

/// The second instruction of a pair: JALR, ADDI, LD/LW, or SD (S-type, whose
/// immediate the filter misreads as I-type on purpose).
fn second(r: std.Random, rs1: u32, rd2: u32) u32 {
    const imm: u32 = r.int(u12);
    return switch (r.uintLessThan(u8, 5)) {
        0 => (imm << 20) | (rs1 << 15) | (rd2 << 7) | 0x67, // jalr
        1 => (imm << 20) | (rs1 << 15) | (rd2 << 7) | 0x13, // addi
        2 => (imm << 20) | (rs1 << 15) | (3 << 12) | (rd2 << 7) | 0x03, // ld
        3 => (imm << 20) | (rs1 << 15) | (2 << 12) | (rd2 << 7) | 0x03, // lw
        else => ((imm >> 5) << 25) | (rd2 << 20) | (rs1 << 15) | (3 << 12) | ((imm & 31) << 7) | 0x23, // sd
    };
}

pub fn riscvInput(gpa: std.mem.Allocator, c: RiscvCase) std.mem.Allocator.Error![]u8 {
    const out = try gpa.alloc(u8, c.len);
    var prng: std.Random.DefaultPrng = .init(c.seed);
    const r = prng.random();
    var i: usize = 0;
    switch (c.kind) {
        .random => r.bytes(out),
        .code => while (i < out.len) {
            const reg = [_]u32{ 1, 5, 6, 10, 11, 15, 3, 8 };
            switch (r.uintLessThan(u8, 12)) {
                0, 1, 2 => {
                    const rd = reg[r.uintLessThan(usize, reg.len)];
                    put32(out, i, auipc(rd, r.int(u20)));
                    put32(out, i + 4, second(r, rd, if (r.boolean()) 1 else r.int(u5)));
                    i += 8;
                },
                3 => {
                    // AUIPC with a small immediate (a nearby address), then ADDI.
                    const rd = reg[r.uintLessThan(usize, reg.len)];
                    put32(out, i, auipc(rd, r.uintLessThan(u32, 64)));
                    put32(out, i + 4, second(r, rd, rd));
                    i += 8;
                },
                4, 5, 6 => {
                    const rds = [_]u32{ 1, 1, 5, 0, 2, 3, 10 };
                    put32(out, i, jal(rds[r.uintLessThan(usize, rds.len)], r.int(u20)));
                    i += 4;
                },
                7, 8 => {
                    var h: u16 = r.int(u16);
                    if (h & 3 == 3) h ^= 1;
                    put32(out, i, h);
                    i += 2;
                },
                9 => {
                    put32(out, i, r.int(u32) | 3);
                    i += 4;
                },
                10 => {
                    // An AUIPC whose partner is another register (not a pair).
                    const rd = reg[r.uintLessThan(usize, reg.len)];
                    put32(out, i, auipc(rd, r.int(u20)));
                    put32(out, i + 4, second(r, rd ^ 1, 1));
                    i += 8;
                },
                else => {
                    put32(out, i, 0x13); // nop
                    i += 4;
                },
            }
        },
        .pairs => while (i < out.len) {
            const rd = 1 + r.uintLessThan(u32, 31);
            put32(out, i, auipc(rd, r.int(u20)));
            switch (r.uintLessThan(u8, 8)) {
                0 => put32(out, i + 4, auipc(rd, r.int(u20))), // AUIPC+AUIPC with matching bits
                1 => put32(out, i + 4, second(r, rd ^ 4, 2)), // a false pair
                else => put32(out, i + 4, second(r, rd, r.int(u5))),
            }
            i += if (r.uintLessThan(u8, 4) == 0) 6 else 8;
        },
        .special => while (i < out.len) {
            switch (r.uintLessThan(u8, 6)) {
                0 => put32(out, i, auipc(0, r.int(u20))),
                1 => put32(out, i, auipc(2, r.int(u20))),
                2, 3 => put32(out, i, 0x3117 | (r.int(u18) << 14)), // the encoder's special format
                4 => put32(out, i, auipc(2, r.int(u20)) | 0x3000),
                else => put32(out, i, r.int(u32)),
            }
            put32(out, i + 4, r.int(u32));
            i += if (r.boolean()) 8 else 4;
        },
    }
    return out;
}

// ── preset dictionaries ─────────────────────────────────────────────────

pub const PresetCase = struct {
    name: []const u8,
    /// raw1 | raw1x (raw LZMA1 without the end marker) | raw2
    format: []const u8,
    spec: []const u8,
    data_shape: []const u8,
    data_off: u32 = 0,
    data_len: u32,
    dict_shape: []const u8,
    dict_off: u32 = 0,
    dict_len: u32,
};

pub const preset_cases = [_]PresetCase{
    // Dictionary of 4096 bytes (the smallest): a preset shorter than, equal to
    // and longer than it.
    .{ .name = "p2-d4096-short", .format = "raw2", .spec = "1,dict=4096", .data_shape = "text-150k", .data_off = 50_000, .data_len = 20_000, .dict_shape = "text-150k", .dict_off = 49_000, .dict_len = 1000 },
    .{ .name = "p2-d4096-one", .format = "raw2", .spec = "6,dict=4096", .data_shape = "text-150k", .data_off = 3, .data_len = 6000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 1 },
    .{ .name = "p2-d4096-equal", .format = "raw2", .spec = "6,dict=4096", .data_shape = "text-150k", .data_off = 4096, .data_len = 30_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 4096 },
    .{ .name = "p2-d4096-minus1", .format = "raw2", .spec = "1,dict=4096", .data_shape = "text-150k", .data_off = 4095, .data_len = 9000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 4095 },
    .{ .name = "p2-d4096-plus1", .format = "raw2", .spec = "6,dict=4096", .data_shape = "text-150k", .data_off = 4097, .data_len = 9000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 4097 },
    .{ .name = "p2-d4096-long", .format = "raw2", .spec = "6,dict=4096", .data_shape = "text-150k", .data_off = 100_000, .data_len = 40_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 100_000 },
    .{ .name = "p2-d4096-long-fast", .format = "raw2", .spec = "0,dict=4096", .data_shape = "text-150k", .data_off = 100_000, .data_len = 40_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 100_000 },
    // Larger dictionary, preset around its size, other finders and parameters.
    .{ .name = "p2-d64k-equal", .format = "raw2", .spec = "6,dict=65536", .data_shape = "records-400k", .data_off = 65_536, .data_len = 100_000, .dict_shape = "records-400k", .dict_off = 0, .dict_len = 65_536 },
    .{ .name = "p2-d64k-plus1", .format = "raw2", .spec = "1,dict=65536", .data_shape = "records-400k", .data_off = 65_537, .data_len = 100_000, .dict_shape = "records-400k", .dict_off = 0, .dict_len = 65_537 },
    .{ .name = "p2-d64k-minus1-bt3", .format = "raw2", .spec = "4,mf=bt3,dict=65536", .data_shape = "text-150k", .data_off = 65_535, .data_len = 70_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 65_535 },
    .{ .name = "p2-d64k-bt2", .format = "raw2", .spec = "4,mf=bt2,dict=65536", .data_shape = "text-150k", .data_off = 70_000, .data_len = 70_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 70_000 },
    .{ .name = "p2-hc3", .format = "raw2", .spec = "2,mf=hc3,dict=65536", .data_shape = "mixed-200k", .data_off = 0, .data_len = 150_000, .dict_shape = "mixed-200k", .dict_off = 150_000, .dict_len = 50_000 },
    .{ .name = "p2-lp2", .format = "raw2", .spec = "5,lc=0,lp=2,pb=0,dict=8192", .data_shape = "text-150k", .data_off = 7, .data_len = 60_000, .dict_shape = "text-150k", .dict_off = 1, .dict_len = 5001 },
    .{ .name = "p2-lc4pb4", .format = "raw2", .spec = "3,lc=4,lp=0,pb=4,dict=16384", .data_shape = "text-150k", .data_off = 0, .data_len = 60_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 3333 },
    .{ .name = "p2-nice273", .format = "raw2", .spec = "6,nice=273,depth=30,dict=32768", .data_shape = "periodic-1000", .data_off = 0, .data_len = 80_000, .dict_shape = "periodic-1000", .dict_off = 17, .dict_len = 40_000 },
    .{ .name = "p2-zeros", .format = "raw2", .spec = "6,dict=4096", .data_shape = "zeros-2m", .data_len = 300_000, .dict_shape = "zeros-2m", .dict_len = 10_000 },
    .{ .name = "p2-random-stored", .format = "raw2", .spec = "6,dict=4096", .data_shape = "random-70k", .data_off = 3000, .data_len = 60_000, .dict_shape = "random-70k", .dict_off = 0, .dict_len = 3000 },
    .{ .name = "p2-unrelated", .format = "raw2", .spec = "6,dict=65536", .data_shape = "text-150k", .data_len = 50_000, .dict_shape = "random-70k", .dict_len = 60_000 },
    .{ .name = "p2-empty-data", .format = "raw2", .spec = "6,dict=4096", .data_shape = "text-150k", .data_len = 0, .dict_shape = "text-150k", .dict_len = 500 },
    .{ .name = "p2-far-d1m", .format = "raw2", .spec = "6,dict=1048576", .data_shape = "far-300k", .data_off = 0, .data_len = 700_000, .dict_shape = "far-300k", .dict_off = 0, .dict_len = 300_000 },
    .{ .name = "p2-big-chunks", .format = "raw2", .spec = "1,dict=262144", .data_shape = "mixed-200k", .data_off = 200_000, .data_len = 1_300_000, .dict_shape = "mixed-200k", .dict_off = 0, .dict_len = 200_000 },
    // Raw LZMA1 (with the end marker).
    .{ .name = "p1-d4096-short", .format = "raw1", .spec = "1,dict=4096", .data_shape = "text-150k", .data_off = 2000, .data_len = 20_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 2000 },
    .{ .name = "p1-d4096-equal", .format = "raw1", .spec = "6,dict=4096", .data_shape = "text-150k", .data_off = 4096, .data_len = 20_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 4096 },
    .{ .name = "p1-d4096-long", .format = "raw1", .spec = "6,dict=4096", .data_shape = "text-150k", .data_off = 90_000, .data_len = 30_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 90_000 },
    .{ .name = "p1-lp1", .format = "raw1", .spec = "4,lc=3,lp=1,pb=2,dict=8192", .data_shape = "records-400k", .data_off = 5, .data_len = 50_000, .dict_shape = "records-400k", .dict_off = 1, .dict_len = 7001 },
    .{ .name = "p1-hc4-fast", .format = "raw1", .spec = "2,dict=65536", .data_shape = "records-400k", .data_off = 65_537, .data_len = 60_000, .dict_shape = "records-400k", .dict_off = 0, .dict_len = 65_537 },
    .{ .name = "p1-empty-data", .format = "raw1", .spec = "6,dict=4096", .data_shape = "text-150k", .data_len = 0, .dict_shape = "text-150k", .dict_len = 77 },
    .{ .name = "p1-random", .format = "raw1", .spec = "6,dict=4096", .data_shape = "random-70k", .data_off = 100, .data_len = 40_000, .dict_shape = "random-70k", .dict_off = 0, .dict_len = 100 },
    // Raw LZMA1 without the end marker, with and without a preset.
    .{ .name = "p1x-none", .format = "raw1x", .spec = "6", .data_shape = "text-150k", .data_len = 30_000, .dict_shape = "text-150k", .dict_len = 0 },
    .{ .name = "p1x-none-fast", .format = "raw1x", .spec = "1", .data_shape = "records-400k", .data_len = 60_000, .dict_shape = "text-150k", .dict_len = 0 },
    .{ .name = "p1x-one-byte", .format = "raw1x", .spec = "6", .data_shape = "text-150k", .data_len = 1, .dict_shape = "text-150k", .dict_len = 0 },
    .{ .name = "p1x-empty", .format = "raw1x", .spec = "6", .data_shape = "text-150k", .data_len = 0, .dict_shape = "text-150k", .dict_len = 0 },
    .{ .name = "p1x-zeros", .format = "raw1x", .spec = "6,dict=4096", .data_shape = "zeros-2m", .data_len = 300_000, .dict_shape = "zeros-2m", .dict_len = 0 },
    .{ .name = "p1x-d4096-equal", .format = "raw1x", .spec = "6,dict=4096", .data_shape = "text-150k", .data_off = 4096, .data_len = 20_000, .dict_shape = "text-150k", .dict_off = 0, .dict_len = 4096 },
};

/// The encoder options and the decoder's format for a preset case.
pub fn presetEncode(c: PresetCase) struct { format: encoder.Format, end_marker: bool } {
    if (std.mem.eql(u8, c.format, "raw2")) return .{ .format = .lzma2, .end_marker = true };
    return .{ .format = .lzma1, .end_marker = !std.mem.eql(u8, c.format, "raw1x") };
}

pub fn presetDecode(c: PresetCase, o: encoder.LzmaOptions) decoder.Format {
    if (std.mem.eql(u8, c.format, "raw2")) return .{ .lzma2 = .{ .dict_size = o.dict_size } };
    const no_marker = std.mem.eql(u8, c.format, "raw1x");
    return .{ .lzma1 = .{
        .props = .{ .lc = @intCast(o.lc), .lp = @intCast(o.lp), .pb = @intCast(o.pb), .dict_size = o.dict_size },
        .uncompressed_size = if (no_marker) c.data_len else null,
        .allow_eopm = !no_marker,
    } };
}

pub const PresetData = struct {
    data: []u8,
    dict: []u8,

    pub fn deinit(p: PresetData, gpa: std.mem.Allocator) void {
        gpa.free(p.data);
        gpa.free(p.dict);
    }
};

fn slice(gpa: std.mem.Allocator, shape: []const u8, off: u32, len: u32) ![]u8 {
    const s = shapes.find(shape).?;
    const all = try shapes.generate(gpa, s);
    defer gpa.free(all);
    const out = try gpa.alloc(u8, len);
    errdefer gpa.free(out);
    // A slice reaching past the shape wraps around it, so every case has the
    // bytes it asks for.
    for (out, 0..) |*b, i| b.* = all[(off + i) % @max(all.len, 1)];
    return out;
}

pub fn presetInput(gpa: std.mem.Allocator, c: PresetCase) !PresetData {
    const data = try slice(gpa, c.data_shape, c.data_off, c.data_len);
    errdefer gpa.free(data);
    const dict = try slice(gpa, c.dict_shape, c.dict_off, c.dict_len);
    return .{ .data = data, .dict = dict };
}

// ── sync-flush ──────────────────────────────────────────────────────────

pub const FlushCase = struct {
    name: []const u8,
    /// raw2 | xz | raw1 | alone
    format: []const u8,
    spec: []const u8,
    shape: []const u8,
    /// The first `len` bytes of the shape (0 = all of it).
    len: u32 = 0,
    /// The filters in front of LZMA2: "-" or a comma list as `lzref` takes it.
    filters: []const u8 = "-",
    /// The offsets at which a flush is made, ascending; a repeated offset is a
    /// second flush with nothing new.
    cuts: []const u32,
    /// Whether liblzma (and we) can flush this stream; if not, both refuse.
    ok: bool = true,
};

pub const flush_cases = [_]FlushCase{
    .{ .name = "f-small-one", .format = "raw2", .spec = "6", .shape = "text-small", .cuts = &.{1} },
    .{ .name = "f-small-start", .format = "raw2", .spec = "6", .shape = "text-small", .cuts = &.{ 0, 3000 } },
    .{ .name = "f-small-dense", .format = "raw2", .spec = "6", .shape = "text-small", .cuts = &.{ 1, 2, 3, 3, 4, 5, 17, 18, 19, 100, 101, 2999, 3000 } },
    .{ .name = "f-small-fast", .format = "raw2", .spec = "1", .shape = "text-small", .cuts = &.{ 10, 11, 12, 40, 41, 1500 } },
    .{ .name = "f-small-hc3", .format = "raw2", .spec = "0", .shape = "text-small", .cuts = &.{ 2, 7, 200, 201 } },
    .{ .name = "f-small-bt2", .format = "raw2", .spec = "4,mf=bt2", .shape = "text-small", .cuts = &.{ 5, 6, 700, 2000 } },
    .{ .name = "f-small-bt3", .format = "raw2", .spec = "4,mf=bt3", .shape = "text-small", .cuts = &.{ 5, 6, 700, 2000 } },
    .{ .name = "f-small-bt4-fast", .format = "raw2", .spec = "1,mf=bt4,mode=fast", .shape = "text-small", .cuts = &.{ 9, 10, 11, 12, 13, 14, 15, 16, 400 } },
    .{ .name = "f-small-nice273", .format = "raw2", .spec = "9", .shape = "text-small", .cuts = &.{ 100, 273, 274, 2900 } },
    .{ .name = "f-small-xz", .format = "xz", .spec = "6", .shape = "text-small", .cuts = &.{ 0, 1, 1500, 3000 } },
    .{ .name = "f-small-xz-sha", .format = "xz", .spec = "1", .shape = "text-small", .cuts = &.{ 1000, 2000 } },
    .{ .name = "f-small-xz-delta", .format = "xz", .spec = "1", .shape = "records-400k", .len = 5000, .filters = "delta@4", .cuts = &.{ 1000, 1001, 4000 } },
    .{ .name = "f-small-raw2-delta", .format = "raw2", .spec = "3", .shape = "records-400k", .len = 5000, .filters = "delta@16", .cuts = &.{ 1, 16, 17, 2500 } },
    .{ .name = "f-text150k", .format = "raw2", .spec = "6", .shape = "text-150k", .cuts = &.{ 1000, 1001, 70_000, 70_001, 149_999 } },
    .{ .name = "f-text150k-d4096", .format = "raw2", .spec = "6,dict=4096", .shape = "text-150k", .cuts = &.{ 5000, 10_000, 10_001, 120_000 } },
    .{ .name = "f-text150k-fast-d4096", .format = "raw2", .spec = "1,dict=4096", .shape = "text-150k", .cuts = &.{ 5000, 5001, 10_001, 120_000, 150_000 } },
    .{ .name = "f-random", .format = "raw2", .spec = "6", .shape = "random-70k", .cuts = &.{ 100, 65_536, 65_537, 70_000 } },
    .{ .name = "f-random-xz", .format = "xz", .spec = "1", .shape = "random-70k", .cuts = &.{ 65_536, 70_000 } },
    .{ .name = "f-records", .format = "raw2", .spec = "3", .shape = "records-400k", .cuts = &.{ 3, 4, 100_000, 100_001, 399_999 } },
    .{ .name = "f-zeros-2m", .format = "raw2", .spec = "6", .shape = "zeros-2m", .cuts = &.{ 500_000, 1_048_576, 1_999_999 } },
    .{ .name = "f-zeros-xz", .format = "xz", .spec = "1", .shape = "zeros-2m", .cuts = &.{ 2, 2_000_000 } },
    .{ .name = "f-mixed", .format = "raw2", .spec = "6", .shape = "mixed-200k", .cuts = &.{ 3, 200_000, 200_001, 400_000, 1_048_576, 1_600_000 } },
    .{ .name = "f-mixed-xz-e", .format = "xz", .spec = "6e", .shape = "mixed-200k", .len = 700_000, .cuts = &.{ 100_000, 350_000, 699_999 } },
    .{ .name = "f-far", .format = "raw2", .spec = "6,dict=65536", .shape = "far-100k", .cuts = &.{ 100_000, 150_000, 150_001, 399_999 } },
    .{ .name = "f-periodic", .format = "raw2", .spec = "3", .shape = "periodic-3", .cuts = &.{ 1, 2, 3, 4, 49_999 } },
    .{ .name = "f-lp2", .format = "raw2", .spec = "5,lc=0,lp=2,pb=0", .shape = "text-150k", .len = 40_000, .cuts = &.{ 7, 10_001, 39_999 } },
    // What liblzma refuses: LZMA1 (raw and .lzma), a branch converter in front.
    .{ .name = "f-raw1", .format = "raw1", .spec = "6", .shape = "text-small", .cuts = &.{100}, .ok = false },
    .{ .name = "f-alone", .format = "alone", .spec = "6", .shape = "text-small", .cuts = &.{100}, .ok = false },
    .{ .name = "f-xz-x86", .format = "xz", .spec = "1", .shape = "text-small", .filters = "x86", .cuts = &.{100}, .ok = false },
    .{ .name = "f-xz-riscv", .format = "xz", .spec = "1", .shape = "text-small", .filters = "riscv", .cuts = &.{100}, .ok = false },
    .{ .name = "f-raw2-arm64", .format = "raw2", .spec = "1", .shape = "text-small", .filters = "arm64", .cuts = &.{1000}, .ok = false },
    .{ .name = "f-raw2-delta-x86", .format = "raw2", .spec = "1", .shape = "text-small", .filters = "delta@2,x86", .cuts = &.{1000}, .ok = false },
};

pub fn flushInput(gpa: std.mem.Allocator, c: FlushCase) ![]u8 {
    const s = shapes.find(c.shape).?;
    const all = try shapes.generate(gpa, s);
    if (c.len == 0 or c.len >= all.len) return all;
    defer gpa.free(all);
    return gpa.dupe(u8, all[0..c.len]);
}

/// The filter chain a case names (`lzref`'s spelling: "-", "delta@4,x86",
/// "riscv@1000"); the spelling is ours to parse, liblzma's `lzref` has its own.
pub fn parseFilters(buf: *[filters.Filter.max_chain]filters.Filter, s: []const u8) ![]const filters.Filter {
    if (std.mem.eql(u8, s, "-")) return buf[0..0];
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, s, ',');
    while (it.next()) |tok| {
        if (n == buf.len) return error.TooManyFilters;
        const at = std.mem.indexOfScalar(u8, tok, '@');
        const name = if (at) |a| tok[0..a] else tok;
        const arg: u32 = if (at) |a| try std.fmt.parseInt(u32, tok[a + 1 ..], 10) else 0;
        const bcj: filters.Filter.Bcj = .{ .start_offset = arg };
        buf[n] = if (std.mem.eql(u8, name, "delta")) .{ .delta = @intCast(arg) } else if (std.mem.eql(u8, name, "x86")) .{ .x86 = bcj } else if (std.mem.eql(u8, name, "arm64")) .{ .arm64 = bcj } else if (std.mem.eql(u8, name, "riscv")) .{ .riscv = bcj } else return error.UnknownFilter;
        n += 1;
    }
    return buf[0..n];
}

pub const Mark = struct { cut: u32, out_len: u32 };

pub const FlushRun = struct {
    /// The whole stream (empty when a flush was refused).
    stream: []u8,
    /// Output length after each flush.
    marks: []Mark,
    /// `Encoder.syncFlush` said `error.FlushUnsupported`.
    refused: bool,

    pub fn deinit(r: FlushRun, gpa: std.mem.Allocator) void {
        gpa.free(r.stream);
        gpa.free(r.marks);
    }
};

/// Encode `data` with a flush at every cut of the case, as `lzref enc2` does.
pub fn runFlushCase(gpa: std.mem.Allocator, c: FlushCase, data: []const u8) !FlushRun {
    var fbuf: [filters.Filter.max_chain]filters.Filter = undefined;
    const fl = try parseFilters(&fbuf, c.filters);
    const format: encoder.Format = if (std.mem.eql(u8, c.format, "xz")) .xz else if (std.mem.eql(u8, c.format, "raw1")) .lzma1 else if (std.mem.eql(u8, c.format, "alone")) .lzma_alone else .lzma2;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var e = try encoder.Encoder.init(gpa, &out.writer, format, .{ .lzma = try spec_mod.parse(c.spec), .filters = fl });
    defer e.deinit();
    var marks: std.ArrayList(Mark) = .empty;
    defer marks.deinit(gpa);
    var at: usize = 0;
    for (c.cuts) |cut| {
        try e.write(data[at..cut]);
        at = cut;
        e.syncFlush() catch |err| switch (err) {
            error.FlushUnsupported => return .{ .stream = try gpa.alloc(u8, 0), .marks = try gpa.alloc(Mark, 0), .refused = true },
            else => |x| return x,
        };
        try marks.append(gpa, .{ .cut = @intCast(cut), .out_len = @intCast(out.written().len) });
    }
    try e.write(data[at..]);
    try e.finish();
    const stream = try out.toOwnedSlice();
    errdefer gpa.free(stream);
    return .{ .stream = stream, .marks = try marks.toOwnedSlice(gpa), .refused = false };
}

test "the case tables name only shapes that exist, and every case is well-formed" {
    for (preset_cases) |c| {
        try std.testing.expect(shapes.find(c.data_shape) != null);
        try std.testing.expect(shapes.find(c.dict_shape) != null);
        try std.testing.expect(std.mem.eql(u8, c.format, "raw1") or std.mem.eql(u8, c.format, "raw1x") or std.mem.eql(u8, c.format, "raw2"));
    }
    for (flush_cases) |c| {
        const s = shapes.find(c.shape).?;
        var prev: u32 = 0;
        for (c.cuts) |cut| {
            try std.testing.expect(cut >= prev);
            prev = cut;
        }
        try std.testing.expect(prev <= (if (c.len == 0) s.len else c.len));
        var buf: [3]filters.Filter = undefined;
        _ = try parseFilters(&buf, c.filters);
    }
    for (riscv_cases) |c| try std.testing.expect(c.start % 2 == 0);
}
