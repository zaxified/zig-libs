// SPDX-License-Identifier: MIT

//! crc32c — CRC-32C (Castagnoli), in hardware where the CPU has it.
//!
//! The checksum of iSCSI (RFC 3720), SCTP (RFC 9260), ext4 and Btrfs
//! metadata, LevelDB/RocksDB logs, Kafka record batches and Prometheus's WAL:
//! reflected, polynomial 0x1EDC6F41 (0x82F63B78 reflected), initial value and
//! final XOR 0xFFFFFFFF; `hash("123456789") == 0xE3069283`.
//!
//! std has it as `std.hash.crc.@"CRC-32/ISCSI"` (`Crc32Iscsi` in 0.16): one table
//! lookup per byte on 0.16 (about 0.4 GB/s) and on 0.17 builds without the
//! x86-64 `crc32` feature; a hardware path with it. This module picks, once, the fastest of:
//!
//! - **x86-64 SSE4.2** `crc32` instruction, three streams interleaved over
//!   8 KiB and 256-byte blocks and joined by precomputed shift tables
//!   (the construction of Intel's "Fast CRC Computation for iSCSI Polynomial
//!   Using CRC32 Instruction", 2011); with PCLMULQDQ, inputs of 14 KiB and
//!   more also fold a fourth block with carry-less multiplies in parallel;
//! - **ARMv8** `crc32cx`, the same three-stream construction;
//! - **slicing-by-8** tables, eight bytes per step, anywhere else.
//!
//! The choice is made at run time — CPUID on x86-64, `AT_HWCAP` on Linux
//! arm64 — unless the build's target already guarantees the instruction, so
//! a binary built for baseline x86-64 still uses SSE4.2 where it runs on a CPU
//! that has it. Zig 0.16 has no per-function target features, so the
//! instructions are emitted by inline assembly, which does not need them.
//!
//! Every backend returns the same value for the same bytes; the tests hold
//! each available one to std's implementation over every length up to past
//! the largest block, at every alignment.

const std = @import("std");
const builtin = @import("builtin");

pub const meta = .{
    .doc = "CRC-32C (Castagnoli) — SSE4.2 and ARMv8 CRC instructions picked at run time (three interleaved streams, plus PCLMULQDQ folding on long x86-64 inputs), slicing-by-8 fallback; streaming, extend, combine.",
    .platform_note = "any (x86-64 SSE4.2 / arm64 CRC asm + portable fallback)",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "Go hash/crc32 (Castagnoli, SSE4.2 three-way) / zlib crc32_combine; Intel iSCSI CRC32 white paper; Intel PCLMULQDQ CRC folding white paper",
    .deps = .{},
};

// ── public API ──────────────────────────────────────────────────────────────

/// The CRC-32C of `bytes`.
pub fn hash(bytes: []const u8) u32 {
    return extend(0, bytes);
}

/// The CRC-32C of `prefix ++ bytes`, given `crc == hash(prefix)`. `extend(0,
/// b)` is `hash(b)`, so a checksum can be built up piece by piece.
pub fn extend(crc: u32, bytes: []const u8) u32 {
    return ~raw(backend(), ~crc, bytes);
}

/// The CRC-32C of `a ++ b` from `hash(a)`, `hash(b)` and `b.len`, without the
/// bytes — for checksums computed in parallel over pieces of one buffer.
/// Logarithmic in `len_b`.
pub fn combine(crc_a: u32, crc_b: u32, len_b: u64) u32 {
    return multModP(xPow8n(len_b), crc_a) ^ crc_b;
}

/// Streaming form, with the shape of `std.hash.crc.@"CRC-32/ISCSI"`.
pub const Crc32c = struct {
    crc: u32 = 0,

    /// Bytes passed to `update`: the `len_b` that `combine` needs.
    len: u64 = 0,

    pub fn init() Crc32c {
        return .{};
    }

    pub fn update(self: *Crc32c, bytes: []const u8) void {
        self.crc = extend(self.crc, bytes);
        self.len +%= bytes.len;
    }

    pub fn final(self: Crc32c) u32 {
        return self.crc;
    }

    pub fn hash(bytes: []const u8) u32 {
        return extend(0, bytes);
    }
};

pub const Backend = enum {
    /// Slicing-by-8 tables: any CPU.
    table,
    /// The x86-64 SSE4.2 `crc32` instruction.
    sse42,
    /// The ARMv8 CRC32 extension's `crc32c*` instructions.
    armv8,
};

/// The backend `hash`, `extend` and `Crc32c` use on this CPU.
pub fn backend() Backend {
    if (comptime staticBackend()) |b| return b;
    const cached = detected.load(.monotonic);
    if (cached != 0) return @fromBackingInt(@intCast(cached - 1));
    const b = detect();
    detected.store(@backingInt(b) + 1, .monotonic);
    return b;
}

/// Whether `b` runs on this CPU. `.table` always does.
pub fn available(b: Backend) bool {
    return switch (b) {
        .table => true,
        .sse42 => sse42_emittable and ((comptime staticBackend() == .sse42) or cpuidSse42()),
        .armv8 => builtin.cpu.arch == .aarch64 and ((comptime staticBackend() == .armv8) or hwcapCrc32()),
    };
}

/// `hash` through one particular backend, or null when this CPU lacks it —
/// for tests and measurements that must compare the backends.
pub fn hashWith(b: Backend, bytes: []const u8) ?u32 {
    if (!available(b)) return null;
    return ~raw(b, 0xffff_ffff, bytes);
}

// ── dispatch ────────────────────────────────────────────────────────────────

/// 0 = not yet detected, else `@backingInt(Backend) + 1`. Detection is
/// idempotent, so two threads racing to fill it store the same value.
var detected: std.atomic.Value(u8) = .init(0);

/// The SSE4.2 `crc32` instruction can be compiled at all. Zig 0.16's
/// self-hosted x86_64 backend (the Debug default) encodes only what the
/// target CPU model has, so there the run-time-dispatched path exists only
/// when the target guarantees SSE4.2 anyway; LLVM assembles it for any
/// x86_64 target.
const sse42_emittable = builtin.cpu.arch == .x86_64 and
    (builtin.zig_backend != .stage2_x86_64 or std.Target.x86.featureSetHas(builtin.cpu.features, .sse4_2));

/// The backend the build target guarantees, when it guarantees one.
fn staticBackend() ?Backend {
    const cpu = builtin.cpu;
    return switch (cpu.arch) {
        .x86_64 => if (std.Target.x86.featureSetHas(cpu.features, .sse4_2)) .sse42 else if (sse42_emittable) null else .table,
        .aarch64 => if (std.Target.aarch64.featureSetHas(cpu.features, .crc)) .armv8 else null,
        else => .table,
    };
}

fn detect() Backend {
    return switch (builtin.cpu.arch) {
        .x86_64 => if (sse42_emittable and cpuidSse42()) .sse42 else .table,
        .aarch64 => if (hwcapCrc32()) .armv8 else .table,
        else => .table,
    };
}

fn cpuidSse42() bool {
    if (builtin.cpu.arch != .x86_64) return false;
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (eax),
          [_] "={ebx}" (ebx),
          [_] "={ecx}" (ecx),
          [_] "={edx}" (edx),
        : [_] "{eax}" (@as(u32, 1)),
          [_] "{ecx}" (@as(u32, 0)),
    );
    return (ecx >> 20) & 1 == 1; // CPUID.01H:ECX.SSE4_2[bit 20]
}

fn hwcapCrc32() bool {
    if (builtin.cpu.arch != .aarch64 or builtin.os.tag != .linux) return false;
    const hwcap_crc32: usize = 1 << 7; // arch/arm64/include/uapi/asm/hwcap.h
    return std.os.linux.getauxval(std.elf.AT.HWCAP) & hwcap_crc32 != 0;
}

/// The CRC register after `bytes`, from register value `reg` — no pre- or
/// post-inversion.
fn raw(b: Backend, reg: u32, bytes: []const u8) u32 {
    return switch (b) {
        .table => tableUpdate(reg, bytes),
        .sse42 => if (sse42_emittable) sse42(reg, bytes) else unreachable,
        .armv8 => if (builtin.cpu.arch == .aarch64) threeWay(Arm, reg, bytes) else unreachable,
    };
}

// ── the polynomial ──────────────────────────────────────────────────────────

/// 0x1EDC6F41, bit-reflected.
const poly: u32 = 0x82F6_3B78;

/// a·b mod P, in the reflected representation (x⁰ is the top bit). The
/// shift-and-add multiply zlib's `crc32_combine` also uses.
fn multModP(a: u32, b: u32) u32 {
    var m: u32 = 1 << 31;
    var p: u32 = 0;
    var bb = b;
    while (true) {
        if (a & m != 0) {
            p ^= bb;
            if (a & (m - 1) == 0) break;
        }
        m >>= 1;
        bb = if (bb & 1 != 0) (bb >> 1) ^ poly else bb >> 1;
    }
    return p;
}

/// x^(2^k) mod P for k = 0 … 66: every k `xPow8n` reaches (3 + the 64 bits
/// of its `u64`). Not folded to 32 entries with `k & 31` as zlib does for its
/// polynomial: CRC-32C's P = (x + 1)·Q, Q of degree 31, so x^(2^k) mod P
/// repeats every 31, not every 32.
const x2n: [67]u32 = blk: {
    @setEvalBranchQuota(20_000);
    var t: [67]u32 = undefined;
    var p: u32 = 1 << 30; // x¹
    t[0] = p;
    for (1..67) |i| {
        p = multModP(p, p);
        t[i] = p;
    }
    break :blk t;
};

/// x^(8n) mod P: what appending `n` zero bytes multiplies a register by.
fn xPow8n(n: u64) u32 {
    @setEvalBranchQuota(100_000);
    var p: u32 = 1 << 31; // x⁰
    var k: usize = 3;
    var rest = n;
    while (rest != 0) : (rest >>= 1) {
        if (rest & 1 != 0) p = multModP(x2n[k], p);
        k += 1;
    }
    return p;
}

// ── slicing-by-8 ────────────────────────────────────────────────────────────

const tables: [8][256]u32 = blk: {
    @setEvalBranchQuota(20_000);
    var t: [8][256]u32 = undefined;
    for (0..256) |i| {
        var c: u32 = i;
        for (0..8) |_| c = if (c & 1 != 0) (c >> 1) ^ poly else c >> 1;
        t[0][i] = c;
    }
    for (1..8) |k| {
        for (0..256) |i| t[k][i] = (t[k - 1][i] >> 8) ^ t[0][t[k - 1][i] & 0xff];
    }
    break :blk t;
};

fn tableUpdate(reg: u32, bytes: []const u8) u32 {
    var c = reg;
    var p = bytes;
    while (p.len >= 8) : (p = p[8..]) {
        const lo = std.mem.readInt(u32, p[0..4], .little) ^ c;
        const hi = std.mem.readInt(u32, p[4..8], .little);
        c = tables[7][lo & 0xff] ^ tables[6][(lo >> 8) & 0xff] ^
            tables[5][(lo >> 16) & 0xff] ^ tables[4][lo >> 24] ^
            tables[3][hi & 0xff] ^ tables[2][(hi >> 8) & 0xff] ^
            tables[1][(hi >> 16) & 0xff] ^ tables[0][hi >> 24];
    }
    for (p) |b| c = (c >> 8) ^ tables[0][(c ^ b) & 0xff];
    return c;
}

// ── three interleaved hardware streams ──────────────────────────────────────
//
// One `crc32` instruction takes 8 bytes but has a latency of about three
// cycles, so a single dependent chain leaves the unit two thirds idle. Three
// chains over three consecutive blocks A, B, C keep it busy; the registers
// are then joined by linearity: the register after A‖B from `r` is
// shift_|B|(reg(A, r)) ⊕ reg(B, 0), where shift_n multiplies by x^(8n) mod P.
// For the two fixed block sizes shift_n is a precomputed linear map, applied
// a byte at a time from four 256-entry tables.

const long_block = 8192;
const short_block = 256;

/// The linear map "append n zero bytes" as four byte tables.
fn shiftTables(comptime n: u64) [4][256]u32 {
    @setEvalBranchQuota(4_000_000);
    const m = xPow8n(n);
    var t: [4][256]u32 = undefined;
    for (0..4) |k| {
        for (0..256) |i| t[k][i] = multModP(m, @as(u32, @intCast(i)) << @intCast(8 * k));
    }
    return t;
}

const shift_long = shiftTables(long_block);
const shift_short = shiftTables(short_block);

fn shift(comptime t: *const [4][256]u32, c: u32) u32 {
    return t[0][c & 0xff] ^ t[1][(c >> 8) & 0xff] ^ t[2][(c >> 16) & 0xff] ^ t[3][c >> 24];
}

const X86 = struct {
    /// `crc32q` reads and writes a 64-bit register (the top half is zero), so
    /// the chain stays 64-bit: narrowing and widening around every
    /// instruction put a move into each dependent step.
    const State = u64;
    fn step8(c: u64, v: u64) u64 {
        return asm ("crc32q %[v], %[c]"
            : [c] "=r" (-> u64),
            : [v] "r" (v),
              [_] "0" (c),
        );
    }

    /// The three streams over blocks of `n` bytes at `p` as ONE asm loop
    /// behind `.p2align 5`. Intel's JCC erratum (Skylake…Cascade Lake
    /// microcode) sends a fused `cmp`+`jb` that crosses a 32-byte boundary to
    /// the legacy decoder: the compiled loop ran 13–30 % slower depending only
    /// on where the linker put it (2026-10-19, the 2026-10 jcc investigation report;
    /// bench-crc32c 1.38× Go on 0.17, 2026-10-20). Here the ends of the three
    /// blocks are the bases and a negative index counts up to 0, so `add`+`jnz`
    /// fuse with no `cmp` and the 27-byte body sits inside one 32-byte window.
    /// LLVM only: the self-hosted assembler is not asked for `.p2align` and
    /// memory-operand `crc32q` (`threeWay` keeps the plain loop there).
    inline fn block3(comptime n: usize, c0: *u64, c1: *u64, c2: *u64, p: [*]const u8) void {
        var a: u64 = undefined;
        var b: u64 = undefined;
        var d: u64 = undefined;
        var i: isize = undefined;
        asm volatile (
            \\ .p2align 5
            \\ 1:
            \\ crc32q (%[e0],%[i]), %[a]
            \\ crc32q (%[e1],%[i]), %[b]
            \\ crc32q (%[e2],%[i]), %[d]
            \\ addq $8, %[i]
            \\ jnz 1b
            : [a] "=r" (a),
              [b] "=r" (b),
              [d] "=r" (d),
              [i] "=r" (i),
            : [_] "0" (c0.*),
              [_] "1" (c1.*),
              [_] "2" (c2.*),
              [_] "3" (-@as(isize, n)),
              [e0] "r" (p + n),
              [e1] "r" (p + 2 * n),
              [e2] "r" (p + 3 * n),
            : .{ .cc = true, .memory = true });
        c0.* = a;
        c1.* = b;
        c2.* = d;
    }
};

const x86_block_asm = builtin.zig_backend != .stage2_x86_64;

const Arm = struct {
    const State = u32;
    fn step8(c: u32, v: u64) u32 {
        return asm (
            \\.arch_extension crc
            \\crc32cx %[c:w], %[c:w], %[v:x]
            : [c] "=r" (-> u32),
            : [v] "r" (v),
              [_] "0" (c),
        );
    }
};

fn threeWay(comptime Isa: type, reg: u32, bytes: []const u8) u32 {
    var c = reg;
    var p = bytes;
    inline for (.{ .{ long_block, &shift_long }, .{ short_block, &shift_short } }) |blk| {
        const n = blk[0];
        while (p.len >= 3 * n) : (p = p[3 * n ..]) {
            var c0: Isa.State = c;
            var c1: Isa.State = 0;
            var c2: Isa.State = 0;
            if (comptime Isa == X86 and x86_block_asm) {
                X86.block3(n, &c0, &c1, &c2, p.ptr);
            } else {
                var i: usize = 0;
                while (i < n) : (i += 8) {
                    c0 = Isa.step8(c0, std.mem.readInt(u64, p[i..][0..8], .little));
                    c1 = Isa.step8(c1, std.mem.readInt(u64, p[n + i ..][0..8], .little));
                    c2 = Isa.step8(c2, std.mem.readInt(u64, p[2 * n + i ..][0..8], .little));
                }
            }
            c = shift(blk[1], @truncate(c0)) ^ @as(u32, @truncate(c1));
            c = shift(blk[1], c) ^ @as(u32, @truncate(c2));
        }
    }
    var tail: Isa.State = c;
    while (p.len >= 8) : (p = p[8..]) tail = Isa.step8(tail, std.mem.readInt(u64, p[0..8], .little));
    // The last few bytes by table: the byte-wide instruction is the one the
    // self-hosted x86 backend's assembler cannot encode (Zig 0.16, Debug).
    return tableUpdate(@truncate(tail), p);
}

// ── crc32q streams + PCLMULQDQ folding, side by side ─────────────────────────
//
// `crc32q` runs on one port at one instruction (8 bytes) a cycle, which three
// streams already reach; carry-less multiplication runs on another. So past
// `hybrid_span` bytes, each iteration of one asm loop feeds the three `crc32q`
// streams 16 bytes each (blocks A, B, C of `hybrid_n` bytes) and folds 64 bytes
// of a fourth block D (`hybrid_m` = 4 x `hybrid_n` bytes) into four 128-bit
// accumulators (the Intel "Fast CRC Computation Using PCLMULQDQ" fold, as
// Abseil's and Chromium's CRC-32C do), D's register starting at 0.
//
// The fold, reflected CRC-32C, for a 128-bit value X = (lo, hi) followed by d
// bytes: clmul(lo, x^(8d+31) mod P) ^ clmul(hi, x^(8d-33) mod P) is a 128-bit Y
// with crc(Y) = crc(X ‖ 0^d) (register update from 0; the exponents checked by
// brute force against the bytewise CRC, 2026-12-11). So D's register is the
// four accumulators folded onto the last one, then two `crc32q` over its two
// halves; A..D are joined by the same shift maps as `threeWay`.

const hybrid_n = 2048;
const hybrid_m = 4 * hybrid_n;
const hybrid_span = 3 * hybrid_n + hybrid_m;
const shift_hn = shiftTables(hybrid_n);
comptime {
    std.debug.assert(hybrid_m == long_block); // D's shift map is `shift_long`
}

/// x^e mod P, reflected (x⁰ is the top bit).
fn xPowBits(comptime e: u64) u32 {
    @setEvalBranchQuota(100_000);
    var p: u32 = 1 << 31;
    var k: usize = 0;
    var rest = e;
    while (rest != 0) : (rest >>= 1) {
        if (rest & 1 != 0) p = multModP(x2n[k], p);
        k += 1;
    }
    return p;
}

/// The fold constants for a distance of `d` bytes: (low qword, high qword).
fn foldK(comptime d: u64) @Vector(2, u64) {
    return .{ xPowBits(8 * d + 31), xPowBits(8 * d - 33) };
}

/// CPUID.01H:ECX.PCLMULQDQ[bit 1], or a target that guarantees it.
fn hasPclmul() bool {
    if (comptime builtin.cpu.arch != .x86_64) return false;
    if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .pclmul)) return true;
    const cached = pclmul_detected.load(.monotonic);
    if (cached != 0) return cached == 2;
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (eax),
          [_] "={ebx}" (ebx),
          [_] "={ecx}" (ecx),
          [_] "={edx}" (edx),
        : [_] "{eax}" (@as(u32, 1)),
          [_] "{ecx}" (@as(u32, 0)),
    );
    const has = (ecx >> 1) & 1 == 1;
    pclmul_detected.store(if (has) 2 else 1, .monotonic);
    return has;
}
var pclmul_detected: std.atomic.Value(u8) = .init(0);

/// Test-only: route `.sse42` around the hybrid (to compare the two paths).
var test_no_hybrid: if (builtin.is_test) bool else void = if (builtin.is_test) false else {};

/// The hybrid runs only through LLVM (the asm below), on a CPU with PCLMULQDQ.
const hybrid_emittable = builtin.cpu.arch == .x86_64 and builtin.zig_backend == .stage2_llvm;

fn sse42(reg: u32, bytes: []const u8) u32 {
    var c = reg;
    var p = bytes;
    if (comptime hybrid_emittable) {
        if (p.len >= hybrid_span and !(builtin.is_test and test_no_hybrid) and hasPclmul()) {
            while (p.len >= hybrid_span) : (p = p[hybrid_span..]) c = hybridBlock(c, p.ptr);
        }
    }
    return threeWay(X86, c, p);
}

fn clmulLo(a: @Vector(2, u64), k: @Vector(2, u64)) @Vector(2, u64) {
    return asm ("pclmulqdq $0x00, %[k], %[a]"
        : [a] "=x" (-> @Vector(2, u64)),
        : [_] "0" (a),
          [k] "x" (k),
    );
}

fn clmulHi(a: @Vector(2, u64), k: @Vector(2, u64)) @Vector(2, u64) {
    return asm ("pclmulqdq $0x11, %[k], %[a]"
        : [a] "=x" (-> @Vector(2, u64)),
        : [_] "0" (a),
          [k] "x" (k),
    );
}

fn fold(x: @Vector(2, u64), comptime d: u64) @Vector(2, u64) {
    const k = comptime foldK(d);
    return clmulLo(x, k) ^ clmulHi(x, k);
}

/// One `hybrid_span` block at `p`, from register `reg`: A, B, C by `crc32q`,
/// D folded, in one loop of `hybrid_n / 16` iterations.
fn hybridBlock(reg: u32, p: [*]const u8) u32 {
    var a: u64 = reg;
    var b: u64 = 0;
    var d: u64 = 0;
    var x0: @Vector(2, u64) = @splat(0);
    var x1: @Vector(2, u64) = @splat(0);
    var x2: @Vector(2, u64) = @splat(0);
    var x3: @Vector(2, u64) = @splat(0);
    var i: isize = -@as(isize, hybrid_n);
    var v: [*]const u8 = undefined;
    const k64 = comptime foldK(64);
    // `v` is an early-clobber output set from `e2` inside: as a "+r" operand
    // starting at p + 3n it was given the SAME register as the input `e2`
    // (equal values, ReleaseFast), which the loop then advanced (2026-12-11).
    // Each accumulator: X = fold64(X) ^ next 16 bytes of D (fold of 0 is 0, so
    // the first pass just loads). `.p2align 5` and the `add`+`jnz` pair as in
    // `X86.block3` (the JCC erratum).
    asm volatile (
        \\ mov %[e2], %[v]
        \\ .p2align 5
        \\ 1:
        \\ crc32q (%[e0],%[i]), %[a]
        \\ movdqa %[x0], %%xmm8
        \\ pclmulqdq $0x00, %[k], %[x0]
        \\ crc32q (%[e1],%[i]), %[b]
        \\ pclmulqdq $0x11, %[k], %%xmm8
        \\ movdqa %[x1], %%xmm9
        \\ crc32q (%[e2],%[i]), %[d]
        \\ pclmulqdq $0x00, %[k], %[x1]
        \\ pclmulqdq $0x11, %[k], %%xmm9
        \\ crc32q 8(%[e0],%[i]), %[a]
        \\ movdqa %[x2], %%xmm10
        \\ pclmulqdq $0x00, %[k], %[x2]
        \\ crc32q 8(%[e1],%[i]), %[b]
        \\ pclmulqdq $0x11, %[k], %%xmm10
        \\ movdqa %[x3], %%xmm11
        \\ crc32q 8(%[e2],%[i]), %[d]
        \\ pclmulqdq $0x00, %[k], %[x3]
        \\ pclmulqdq $0x11, %[k], %%xmm11
        \\ movdqu (%[v]), %%xmm12
        \\ movdqu 16(%[v]), %%xmm13
        \\ pxor %%xmm8, %[x0]
        \\ pxor %%xmm12, %[x0]
        \\ movdqu 32(%[v]), %%xmm12
        \\ pxor %%xmm9, %[x1]
        \\ pxor %%xmm13, %[x1]
        \\ movdqu 48(%[v]), %%xmm13
        \\ pxor %%xmm10, %[x2]
        \\ pxor %%xmm12, %[x2]
        \\ pxor %%xmm11, %[x3]
        \\ pxor %%xmm13, %[x3]
        \\ addq $64, %[v]
        \\ addq $16, %[i]
        \\ jnz 1b
        : [a] "+r" (a),
          [b] "+r" (b),
          [d] "+r" (d),
          [i] "+r" (i),
          [v] "=&r" (v),
          [x0] "+x" (x0),
          [x1] "+x" (x1),
          [x2] "+x" (x2),
          [x3] "+x" (x3),
        : [e0] "r" (p + hybrid_n),
          [e1] "r" (p + 2 * hybrid_n),
          [e2] "r" (p + 3 * hybrid_n),
          [k] "x" (k64),
        : .{ .cc = true, .memory = true, .xmm8 = true, .xmm9 = true, .xmm10 = true, .xmm11 = true, .xmm12 = true, .xmm13 = true });
    // D's register: fold the accumulators onto the last one, then the 16 bytes.
    const y = fold(x0, 48) ^ fold(x1, 32) ^ fold(x2, 16) ^ x3;
    const cd: u32 = @truncate(X86.step8(X86.step8(0, y[0]), y[1]));
    var c = shift(&shift_hn, @truncate(a)) ^ @as(u32, @truncate(b));
    c = shift(&shift_hn, c) ^ @as(u32, @truncate(d));
    return shift(&shift_long, c) ^ cd;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const all_backends = [_]Backend{ .table, .sse42, .armv8 };

test "published vectors: the CRC catalogue check value and RFC 3720 B.4" {
    // The check value of CRC-32/ISCSI in the reveng CRC catalogue, and the
    // four 32-byte examples of RFC 3720 appendix B.4.
    var zeros: [32]u8 = @splat(0);
    var ones: [32]u8 = @splat(0xff);
    var up: [32]u8 = undefined;
    var down: [32]u8 = undefined;
    for (0..32) |i| {
        up[i] = @intCast(i);
        down[i] = @intCast(31 - i);
    }
    const cases = [_]struct { []const u8, u32 }{
        .{ "123456789", 0xE306_9283 },
        .{ &zeros, 0x8A91_36AA },
        .{ &ones, 0x62A8_AB43 },
        .{ &up, 0x46DD_794E },
        .{ &down, 0x113F_DB5C },
        .{ "", 0 },
    };
    var ran: usize = 0;
    for (all_backends) |b| {
        for (cases) |c| {
            const got = hashWith(b, c[0]) orelse continue;
            try testing.expectEqual(c[1], got);
            ran += 1;
        }
    }
    // The table and this CPU's hardware, when this build can contain a hardware path.
    const paths: usize = if (sse42_emittable or builtin.cpu.arch == .aarch64) 2 else 1;
    try testing.expect(ran >= paths * cases.len);
    for (cases) |c| try testing.expectEqual(c[1], hash(c[0]));
}

test "every backend agrees with std's implementation at every length and alignment" {
    // std's `@"CRC-32/ISCSI"` is an independent implementation (bytewise table on 0.16;
    // on 0.17 hardware `crc32` instructions when the target has the feature). Lengths
    // run densely through every threshold of the three-way split: 8, one and
    // three short blocks, one and three long blocks, and past them.
    const max = 3 * long_block * 2 + 3 * short_block + 64;
    const buf = try testing.allocator.alloc(u8, max + 16);
    defer testing.allocator.free(buf);
    var prng = std.Random.DefaultPrng.init(0xc4c32c);
    prng.random().bytes(buf);

    var lengths: std.ArrayList(usize) = .empty;
    defer lengths.deinit(testing.allocator);
    for (0..3 * short_block + 40) |n| try lengths.append(testing.allocator, n);
    for ([_]usize{ long_block, 3 * long_block, 2 * 3 * long_block }) |edge| {
        var n = edge - 24;
        while (n <= edge + 24) : (n += 1) try lengths.append(testing.allocator, n);
    }
    try lengths.append(testing.allocator, max);

    var hw_checked = false;
    for (all_backends) |b| {
        if (!available(b)) continue;
        if (b != .table) hw_checked = true;
        for (lengths.items) |n| {
            for (0..16) |off| {
                if (n > 2048 and off % 5 != 0) continue; // the long ones at a few offsets
                const data = buf[off..][0..n];
                const want = std.hash.crc.@"CRC-32/ISCSI".hash(data);
                try testing.expectEqual(want, hashWith(b, data).?);
            }
        }
    }
    // On the machines this suite runs on (x86-64 with SSE4.2, arm64 with CRC)
    // a hardware path exists, and a suite that never took it proves nothing
    // about it — unless this build cannot contain one.
    if (sse42_emittable or builtin.cpu.arch == .aarch64) try testing.expect(hw_checked);
}

test "backend picks the hardware when the CPU has it" {
    const b = backend();
    try testing.expect(available(b));
    switch (builtin.cpu.arch) {
        .x86_64 => try testing.expectEqual(if (sse42_emittable and cpuidSse42()) Backend.sse42 else Backend.table, b),
        .aarch64 => try testing.expectEqual(if (available(.armv8)) Backend.armv8 else Backend.table, b),
        else => try testing.expectEqual(Backend.table, b),
    }
    try testing.expect(!available(if (builtin.cpu.arch == .x86_64) .armv8 else .sse42));
    try testing.expectEqual(@as(?u32, null), hashWith(if (builtin.cpu.arch == .x86_64) .armv8 else .sse42, "x"));
}

test "the streaming form counts its bytes, so two states can be combined" {
    var a: Crc32c = .init();
    try testing.expectEqual(@as(u64, 0), a.len);
    a.update("12345");
    a.update("");
    var b: Crc32c = .init();
    b.update("6789");
    try testing.expectEqual(@as(u64, 5), a.len);
    try testing.expectEqual(@as(u64, 4), b.len);
    // The catalogue check value of CRC-32C for "123456789".
    try testing.expectEqual(@as(u32, 0xe3069283), combine(a.final(), b.final(), b.len));
}

test "extend and the streaming form build the checksum of a whole from its pieces" {
    var buf: [3000]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(7);
    prng.random().bytes(&buf);
    const whole = std.hash.crc.@"CRC-32/ISCSI".hash(&buf);
    for ([_]usize{ 0, 1, 7, 8, 9, 255, 256, 769, 2999, 3000 }) |cut| {
        try testing.expectEqual(whole, extend(hash(buf[0..cut]), buf[cut..]));
        var s = Crc32c.init();
        s.update(buf[0..cut]);
        s.update(buf[cut..]);
        try testing.expectEqual(whole, s.final());
    }
    try testing.expectEqual(whole, Crc32c.hash(&buf));
}

test "combine joins two checksums without the bytes" {
    const buf = try testing.allocator.alloc(u8, 70_000);
    defer testing.allocator.free(buf);
    var prng = std.Random.DefaultPrng.init(11);
    prng.random().bytes(buf);
    const whole = std.hash.crc.@"CRC-32/ISCSI".hash(buf);
    for ([_]usize{ 0, 1, 3, 8, 1000, 32_768, 69_999, 70_000 }) |cut| {
        const a = hash(buf[0..cut]);
        const b = hash(buf[cut..]);
        try testing.expectEqual(whole, combine(a, b, buf.len - cut));
    }
    // An empty right-hand side changes nothing, whatever its "checksum".
    try testing.expectEqual(hash("abc"), combine(hash("abc"), 0, 0));
}

test "combine's zero-byte operator x^(8n) is right for every u64 length" {
    // `combine` is right exactly when `xPow8n(n)` is x^(8n) mod P. Two
    // oracles that do not go through the `x2n` table: (1) x^(8·2^j) is x
    // squared j + 3 times; (2) exponents add, x^(8(a+b)) = x^(8a)·x^(8b).
    // Regression (review 2026-10-04): the table used to be indexed `k & 31`,
    // i.e. it assumed x^(2^32) ≡ x (mod P). That holds for an irreducible P
    // of degree 32, not for CRC-32C: P has an even number of terms, so
    // P = (x + 1)·Q with Q of degree 31, and x^(2^k) repeats every 31 — the
    // combined checksum was wrong whenever `len_b` ≥ 2^29 bytes.
    var sq: u32 = 1 << 30; // x
    for (0..3) |_| sq = multModP(sq, sq); // x^8
    for (0..64) |j| {
        try testing.expectEqual(sq, xPow8n(@as(u64, 1) << @intCast(j)));
        sq = multModP(sq, sq);
    }
    var prng = std.Random.DefaultPrng.init(29);
    const rnd = prng.random();
    for (0..200) |_| {
        const a = rnd.int(u64) >> 1;
        const b = rnd.int(u64) >> 1;
        try testing.expectEqual(xPow8n(a + b), multModP(xPow8n(a), xPow8n(b)));
    }
}

test "combine matches Go's hash/crc32 past 2^29 and 2^32 bytes" {
    // Every expected value is Go's (tools/gen_kat.go): the checksum of a
    // prefix followed by n zero bytes, and of the n zero bytes alone. Only
    // `hash` of the short prefix and `combine` itself are computed here.
    const kat = @import("kat_vectors.zig");
    for (kat.prefixes, 0..) |prefix, p| {
        for (kat.lengths, 0..) |n, i| {
            try testing.expectEqual(kat.crc[p][i], combine(hash(prefix), kat.crc[0][i], n));
        }
    }
}

const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;

test "fuzz: every backend, extend and combine agree with std on arbitrary bytes" {
    try testing.fuzz({}, fuzzAgree, .{});
}

/// Room for two rounds of three long blocks, so the fuzzer can reach every
/// path of the three-way split.
var fuzz_buf: [6 * long_block + 3 * short_block + 64]u8 = undefined;

/// Reach counters for the in-suite test (the driver's own `hit` is process-wide
/// and printed only by `fuzz_driver.run`).
const Reach = enum { empty, short, split_short, split_long, cut_inside, hw_backend };
var reach: [@typeInfo(Reach).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Reach) void {
    reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

fn fuzzHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const len = src.slice(&fuzz_buf);
    const data = fuzz_buf[0..len];
    if (len == 0) mark(.empty) else if (len < 3 * short_block) mark(.short) else if (len < 3 * long_block) mark(.split_short) else mark(.split_long);
    const want = std.hash.crc.@"CRC-32/ISCSI".hash(data);
    for (all_backends) |b| if (hashWith(b, data)) |got| {
        if (b != .table) mark(.hw_backend);
        try testing.expectEqual(want, got);
    };
    const cut = src.valueRangeAtMost(u32, 0, len);
    if (cut > 0 and cut < len) mark(.cut_inside);
    try testing.expectEqual(want, extend(hash(data[0..cut]), data[cut..]));
    try testing.expectEqual(want, combine(hash(data[0..cut]), hash(data[cut..]), len - cut));
}

fn fuzzAgree(_: void, smith: *std.testing.Smith) !void {
    // Bytes first, in one `slice`; the cut is then read from them by a cursor
    // (a ranged `Smith` draw first collapses every seed, `check-fuzz-reach`).
    var data: [fuzz_buf.len]u8 = undefined;
    const n = smith.slice(&data);
    var src: ScriptSource = .{ .data = data[0..n], .cur = .{ .bytes = data[0..n] } };
    return fuzzHarness(ScriptSource, &src, testing.allocator);
}

/// `testing.fuzz`'s source: `slice` hands back the one drawn byte string, every
/// range is read from it by a cursor.
const ScriptSource = struct {
    data: []const u8,
    cur: testkit.fuzz.Cursor,

    fn slice(self: *ScriptSource, buf: []u8) u32 {
        @memcpy(buf[0..self.data.len], self.data);
        return @intCast(self.data.len);
    }
    fn valueRangeAtMost(self: *ScriptSource, comptime T: type, at_least: T, at_most: T) T {
        // Four octets, so a cut can land anywhere in a 49 984-octet message.
        const w: u32 = (@as(u32, self.cur.word()) << 16) | self.cur.word();
        const span: u64 = @as(u64, at_most - at_least) + 1;
        return at_least + @as(T, @intCast(w % span));
    }
};

test "fuzz driver: CRC32C_FUZZ" {
    try fuzz_driver.run(fuzzHarness, .{ .prefix = "CRC32C_FUZZ", .name = "crc32c" });
}

test "fuzz harness: 500 seeds in every test run, and it gets everywhere" {
    reach = @splat(0);
    for (0..500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |e| {
            std.debug.print("seed {d}: {t}\n", .{ seed, e });
            return e;
        };
    }
    // hw_backend depends on the CPU the suite runs on; the rest must be reached.
    for (reach, 0..) |n, i| if (n == 0 and i != @backingInt(Reach.hw_backend)) {
        std.debug.print("reach: label {t} never hit in 500 seeds\n", .{@as(Reach, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

test "the shift tables are the zero-byte operator they claim to be" {
    // Appending n zero bytes to a register is the same as the table map for
    // n: checked against the plain table update over real zero bytes, for
    // registers with single bits and random ones.
    const zeros = @as([long_block]u8, @splat(0));
    var prng = std.Random.DefaultPrng.init(3);
    for (0..40) |i| {
        const r: u32 = if (i < 32) @as(u32, 1) << @intCast(i) else prng.random().int(u32);
        try testing.expectEqual(tableUpdate(r, &zeros), shift(&shift_long, r));
        try testing.expectEqual(tableUpdate(r, zeros[0..short_block]), shift(&shift_short, r));
    }
}

test {
    _ = @import("count.zig");
    _ = @import("sweep_test.zig");
}

test "the crc32q + PCLMULQDQ hybrid equals the three-stream path and the table" {
    if (!available(.sse42) or !hybrid_emittable or !hasPclmul()) return error.SkipZigTest;
    const gpa = testing.allocator;
    const buf = try gpa.alloc(u8, 3 * hybrid_span + 64);
    defer gpa.free(buf);
    var prng = std.Random.DefaultPrng.init(0xc7c3_2c11);
    prng.random().bytes(buf);
    // Around one, two and three spans, at several alignments, and from a
    // non-trivial register (the first block's start value).
    const lens = [_]usize{ hybrid_span - 1, hybrid_span, hybrid_span + 1, hybrid_span + 8, hybrid_span + 255, 2 * hybrid_span - 7, 2 * hybrid_span, 2 * hybrid_span + 4095, 3 * hybrid_span };
    var hybrid_runs: usize = 0;
    for (lens) |n| {
        for ([_]usize{ 0, 1, 7, 13, 64 }) |off| {
            if (off + n > buf.len) continue;
            const s = buf[off..][0..n];
            for ([_]u32{ 0xffff_ffff, 0x1234_5678 }) |reg| {
                const want = tableUpdate(reg, s);
                test_no_hybrid = true;
                const three = raw(.sse42, reg, s);
                test_no_hybrid = false;
                const got = raw(.sse42, reg, s);
                try testing.expectEqual(want, three);
                try testing.expectEqual(want, got);
                if (n >= hybrid_span) hybrid_runs += 1;
            }
        }
    }
    try testing.expect(hybrid_runs > 20);
    // All-ones data: every fold constant's bits matter.
    @memset(buf, 0xff);
    try testing.expectEqual(tableUpdate(0, buf[0 .. 2 * hybrid_span]), raw(.sse42, 0, buf[0 .. 2 * hybrid_span]));
}
