// SPDX-License-Identifier: BSD-3-Clause AND MIT (decode half ported from zstd-native's seq_asm.rs -- see ../NOTICE)
//! The sequence loop's fast path in assembly (Z35): x86-64 with BMI2, LLVM
//! builds only; every other build takes the Zig loop in `dblock.zig`, which
//! is also the oracle the tests compare this one with (SPEC.md, Z33, Z35).
//!
//! `run` decodes and executes sequences while every margin holds, and
//! returns to the Zig loop as soon as one does not:
//! - before decoding, when one sequence is left (the last one skips the
//!   state update) or fewer than `stream_margin` bytes of the bitstream
//!   remain above its start (both reloads of a sequence then take the
//!   plain path of `DStream.reload`); `status` = `stopped`;
//! - after decoding, when executing the sequence would need anything but
//!   the fast path of `execSequence`: literals past their end, output
//!   within `wildcopy_overlength` of the end, or a match reaching before
//!   the prefix (the dictionary segment). The decoded sequence is left in
//!   `seq_*` for the Zig `execSequence`; `status` = `pending`;
//! `corrupt` is never returned: one sequence cannot consume more bits than
//! the container holds (see `runX86`), so no reload can overflow.
//!
//! What it executes, it executes as the Zig loop does: the same bit reads,
//! the same repeat-offset updates, and the same bytes in `out[..op]`. Its
//! copies write at most 31 bytes past a sequence's end (the Zig wildcopy:
//! up to 32), inside the same `wildcopy_overlength` margin; those bytes are
//! scratch that the next sequence overwrites, as in libzstd.

const std = @import("std");
const builtin = @import("builtin");

/// Whether this build has the assembly. LLVM only: the self-hosted backend
/// (Debug edit loop) takes the Zig loop.
pub const supported = builtin.zig_backend == .stage2_llvm and switch (builtin.cpu.arch) {
    .x86_64 => std.Target.x86.featureSetHasAll(builtin.cpu.features, .{ .bmi, .bmi2 }),
    else => false,
};

/// Bytes of bitstream above its start that one sequence's two reloads need
/// to stay on `DStream.reload`'s plain path (`ptr >= start + 8` before each,
/// at most 8 bytes taken by each).
pub const stream_margin = 24;

pub const Status = enum(u64) { stopped = 0, pending = 1, corrupt = 2 };

/// The loop's whole state, in and out. Addresses, not indices: the
/// assembly walks pointers. Field offsets are fixed (asserted below), the
/// assembly reads them by number.
pub const FastSeq = extern struct {
    container: u64, // 0   DStream.container
    bits: u64, // 8        DStream.bits_consumed
    ptr: usize, // 16      &buf[DStream.ptr]
    limit: usize, // 24    &buf[start + stream_margin]
    ll_state: u64, // 32
    ml_state: u64, // 40
    of_state: u64, // 48
    ll_cells: usize, // 56  *const [_]SeqSymbol
    ml_cells: usize, // 64
    of_cells: usize, // 72
    prev: [3]u64, // 80    repeat offsets
    lit: usize, // 104     &lit_src[lit_pos]
    lit_end: usize, // 112 &lit_src[lit_end]
    op: usize, // 120      &out[op]
    oend_w: usize, // 128  &out[oend - wildcopy_overlength]
    prefix: usize, // 136  &out[prefix]
    nb_seq: u64, // 144    sequences left, decremented per decoded one
    seq_ll: u64, // 152    the pending sequence
    seq_ml: u64, // 160
    seq_off: u64, // 168
    status: Status, // 176
    dec: usize, // 184     &dec_tables
};

/// `ZSTD_overlapCopy8`'s `dec32table` then `dec64table`, as bytes.
pub const dec_tables = [16]u8{ 0, 1, 2, 1, 4, 4, 4, 4, 8, 8, 8, 7, 8, 9, 10, 11 };

comptime {
    // Only where the assembly is built: elsewhere `usize` may be 32 bits.
    if (supported) {
        const o = [_]struct { []const u8, usize }{
            .{ "container", 0 }, .{ "bits", 8 },      .{ "ptr", 16 },      .{ "limit", 24 },
            .{ "ll_state", 32 }, .{ "ml_state", 40 }, .{ "of_state", 48 }, .{ "ll_cells", 56 },
            .{ "ml_cells", 64 }, .{ "of_cells", 72 }, .{ "prev", 80 },     .{ "lit", 104 },
            .{ "lit_end", 112 }, .{ "op", 120 },      .{ "oend_w", 128 },  .{ "prefix", 136 },
            .{ "nb_seq", 144 },  .{ "seq_ll", 152 },  .{ "seq_ml", 160 },  .{ "seq_off", 168 },
            .{ "status", 176 },  .{ "dec", 184 },
        };
        for (o) |f| if (@offsetOf(FastSeq, f[0]) != f[1]) @compileError("FastSeq." ++ f[0] ++ " moved");
    }
}

/// Test hook: counts the loop entries, so a test can tell that the
/// assembly ran. A constant outside tests.
pub const entries = if (builtin.is_test) struct {
    pub var n: usize = 0;
} else struct {
    pub const n: usize = 0;
};

/// Runs the fast loop over `a` (see the file comment). `a.oend_w` must not
/// lie before `a.op`'s buffer start minus nothing: the caller enters only
/// when the output holds at least `wildcopy_overlength` bytes.
pub fn run(a: *FastSeq) void {
    if (builtin.is_test) entries.n += 1;
    switch (builtin.cpu.arch) {
        .x86_64 => runX86(a),
        else => unreachable,
    }
}

// The decode half is a port of zstd-native's sequence loop
// (`crates/zstd-native/src/seq_asm.rs`, BSD-3-Clause, see ../NOTICE): the
// bit container left-aligned with a sentinel bit instead of a consumed-bits
// count, the FSE states as cell pointers, the repeat offsets in registers.
// The loop then carries no `bits += n` chain through every read, and a
// state's next cell is one `lea` from its bits. The execute half (gates,
// copies) is this module's own.
//
// Registers (x86-64, BMI1/BMI2): rsi = a (never written), r8 = container
// (sentinel form, below), r9 = stream pointer, r10/r11/r12 = ll/ml/of state
// as `&cells[state]`, r13/r14 = prev[0]/prev[1] (prev[2] stays in `a`), rbx
// = output pointer, rbp = literal pointer (saved on the stack below the red
// zone: the compiler may keep its frame in rbp, and its locals in the red
// zone); rax, rcx, rdx, rdi, r15, xmm0, xmm1 scratch. Through the decode:
// eax/ecx/edx = the offset/match/literal extra-bit counts and then edx =
// match length, ecx = literal length, r13 = offset.
//
// Sentinel form (zstd-native's `FastBits`): the DStream (C, b, p) with
// b <= 7 is r8 = (C | 1) << b, r9 = p. The next n bits are r8's top n:
// shrx(r8, -n) (and bzhi n, so n = 0 reads 0); consuming them is r8 <<= n.
// The sentinel then sits at bit b + consumed, so tzcnt(r8) is DStream's
// bits_consumed and a reload is p -= tz >> 3; r8 = (*p | 1) << (tz & 7):
// DStream.reload's plain path, the same p. C's bit 0 is lost to the
// sentinel, which leaves 63 - b bits: one sequence takes at most 56 (30
// extra bits below the mid reload, 26 state bits) or, around the mid
// reload, 47 and 42, so the sentinel never leaves the register and no
// reload can find more than 64 bits consumed (`corrupt` is not reached
// from here: kept in `Status` for the caller's switch). On the way out,
// (C, b) = (*p, tzcnt(r8)) is the same stream position.
fn runX86(a: *FastSeq) void {
    asm volatile (
    // entry: one sequence left or the stream near its start -> stopped,
    // nothing touched
        \\ cmpq $1, 144(%%rsi)
        \\ jbe 29f
        \\ movq 16(%%rsi), %%r9
        \\ cmpq 24(%%rsi), %%r9
        \\ jb 29f
        \\ leaq -128(%%rsp), %%rsp
        \\ pushq %%rbp
        // DStream -> sentinel form: a plain reload first (b <= 64 here)
        \\ movq 8(%%rsi), %%rcx
        \\ movq %%rcx, %%rax
        \\ shrq $3, %%rax
        \\ subq %%rax, %%r9
        \\ andl $7, %%ecx
        \\ movq (%%r9), %%r8
        \\ orq $1, %%r8
        \\ shlxq %%rcx, %%r8, %%r8
        // states -> cell pointers
        \\ movq 56(%%rsi), %%rax
        \\ movq 32(%%rsi), %%r10
        \\ leaq (%%rax,%%r10,8), %%r10
        \\ movq 64(%%rsi), %%rax
        \\ movq 40(%%rsi), %%r11
        \\ leaq (%%rax,%%r11,8), %%r11
        \\ movq 72(%%rsi), %%rax
        \\ movq 48(%%rsi), %%r12
        \\ leaq (%%rax,%%r12,8), %%r12
        \\ movq 80(%%rsi), %%r13
        \\ movq 88(%%rsi), %%r14
        \\ movq 104(%%rsi), %%rbp
        \\ movq 120(%%rsi), %%rbx
        // the loop's head on a 64-byte line: its branches then sit at the
        // same offsets from the 32-byte grid in every build (Kaby Lake's JCC
        // erratum moves a loop 5 % by layout alone)
        \\ .p2align 6
        \\ 20:
        // ---- the extra-bit counts: eax offset, ecx match, edx all three;
        // offset codes 0 and 1 (repeat offsets) out of line
        \\ movzbl 2(%%r12), %%eax
        \\ movzbl 2(%%r11), %%ecx
        \\ movzbl 2(%%r10), %%edx
        \\ addl %%eax, %%edx
        \\ addl %%ecx, %%edx
        \\ cmpl $1, %%eax
        \\ jbe 22f
        // offset = base + its top eax (>= 2) bits
        \\ movl %%eax, %%edi
        \\ negl %%edi
        \\ shrxq %%rdi, %%r8, %%rdi
        \\ addl 4(%%r12), %%edi
        \\ movq %%r14, 96(%%rsi)
        \\ movq %%r13, %%r14
        \\ movq %%rdi, %%r13
        // ---- match length from r15 = container past the offset bits; one
        // shift for all three counts, or (31 or more) a reload between the
        // match and literal lengths
        \\ 21:
        \\ shlxq %%rax, %%r8, %%r15
        \\ addl %%ecx, %%eax
        \\ movl %%ecx, %%edi
        \\ negl %%edi
        \\ shrxq %%rdi, %%r15, %%rdi
        \\ bzhiq %%rcx, %%rdi, %%rdi
        \\ cmpl $31, %%edx
        \\ jae 25f
        \\ shlxq %%rdx, %%r8, %%r8
        \\ shlxq %%rcx, %%r15, %%r15
        \\ addl 4(%%r11), %%edi
        \\ movl %%edi, %%edx
        \\ movzbl 2(%%r10), %%eax
        // ---- literal length into ecx
        \\ 24:
        \\ movl %%eax, %%edi
        \\ negl %%edi
        \\ shrxq %%rdi, %%r15, %%rdi
        \\ bzhiq %%rax, %%rdi, %%rdi
        \\ addl 4(%%r10), %%edi
        \\ movl %%edi, %%ecx
        // ---- states ll, ml, of: each one's bits straight from r8 at its
        // position (edi = minus the bits before and its own), next cell =
        // table + (next_state + bits) * 8; one shift for the three
        \\ xorl %%edi, %%edi
        \\ movzbl 3(%%r10), %%r15d
        \\ subl %%r15d, %%edi
        \\ shrxq %%rdi, %%r8, %%rax
        \\ bzhiq %%r15, %%rax, %%rax
        \\ movzwl (%%r10), %%r10d
        \\ addq %%rax, %%r10
        \\ movq 56(%%rsi), %%r15
        \\ leaq (%%r15,%%r10,8), %%r10
        \\ movzbl 3(%%r11), %%r15d
        \\ subl %%r15d, %%edi
        \\ shrxq %%rdi, %%r8, %%rax
        \\ bzhiq %%r15, %%rax, %%rax
        \\ movzwl (%%r11), %%r11d
        \\ addq %%rax, %%r11
        \\ movq 64(%%rsi), %%r15
        \\ leaq (%%r15,%%r11,8), %%r11
        \\ movzbl 3(%%r12), %%r15d
        \\ subl %%r15d, %%edi
        \\ shrxq %%rdi, %%r8, %%rax
        \\ bzhiq %%r15, %%rax, %%rax
        \\ movzwl (%%r12), %%r12d
        \\ addq %%rax, %%r12
        \\ movq 72(%%rsi), %%r15
        \\ leaq (%%r15,%%r12,8), %%r12
        \\ negl %%edi
        \\ shlxq %%rdi, %%r8, %%r8
        // reload, before the execution: the next sequence's decode does not
        // wait behind the copies
        \\ tzcntq %%r8, %%rax
        \\ movl %%eax, %%edi
        \\ shrl $3, %%eax
        \\ andl $7, %%edi
        \\ subq %%rax, %%r9
        \\ movq (%%r9), %%r8
        \\ orq $1, %%r8
        \\ shlxq %%rdi, %%r8, %%r8
        \\ decq 144(%%rsi)
        // ---- execute: ecx = ll, edx = ml, r13 = offset. Gates: literals
        // past their end, output within wildcopy_overlength of the end, a
        // match before the prefix -> pending
        \\ leaq (%%rbp,%%rcx), %%rax
        \\ cmpq 112(%%rsi), %%rax
        \\ ja 26f
        \\ leaq (%%rbx,%%rcx), %%rdi
        \\ leaq (%%rdi,%%rdx), %%rax
        \\ cmpq 128(%%rsi), %%rax
        \\ ja 26f
        \\ movq %%rdi, %%rax
        \\ subq 136(%%rsi), %%rax
        \\ cmpq %%rax, %%r13
        \\ ja 26f
        // literals: 32 bytes at once (the margins cover them), then 32 at a time
        \\ movdqu (%%rbp), %%xmm0
        \\ movdqu 16(%%rbp), %%xmm1
        \\ movdqu %%xmm0, (%%rbx)
        \\ movdqu %%xmm1, 16(%%rbx)
        \\ cmpq $32, %%rcx
        \\ ja 6f
        \\ 7:
        \\ addq %%rcx, %%rbp
        \\ movq %%rdi, %%rbx
        \\ movq %%rdi, %%rax
        \\ subq %%r13, %%rax
        \\ cmpq $16, %%r13
        \\ jb 9f
        // match, offset >= 16: 16 bytes, then 32 at a time while short of ml
        // (no blind second load before the length test: on a long offset it
        // may be a cache line of its own, and a miss). 32 per round as
        // libzstd's ZSTD_wildcopy: half the rounds, and the loop's exit
        // mispredicts as rarely as libzstd's (xml d3: 4.25M -> 3.61M, libzstd
        // 3.63M, -4 % cycles)
        \\ movdqu (%%rax), %%xmm0
        \\ movdqu %%xmm0, (%%rbx)
        \\ cmpq $16, %%rdx
        \\ ja 8f
        \\ addq %%rdx, %%rbx
        \\ jmp 31f
        \\ 6:
        \\ movl $32, %%eax
        \\ 5:
        \\ movdqu (%%rbp,%%rax), %%xmm0
        \\ movdqu 16(%%rbp,%%rax), %%xmm1
        \\ movdqu %%xmm0, (%%rbx,%%rax)
        \\ movdqu %%xmm1, 16(%%rbx,%%rax)
        \\ addq $32, %%rax
        \\ cmpq %%rcx, %%rax
        \\ jb 5b
        \\ jmp 7b
        \\ 8:
        \\ movl $16, %%ecx
        \\ 10:
        \\ movdqu (%%rax,%%rcx), %%xmm0
        \\ movdqu %%xmm0, (%%rbx,%%rcx)
        \\ movdqu 16(%%rax,%%rcx), %%xmm1
        \\ movdqu %%xmm1, 16(%%rbx,%%rcx)
        \\ addq $32, %%rcx
        \\ cmpq %%rdx, %%rcx
        \\ jb 10b
        \\ addq %%rdx, %%rbx
        \\ jmp 31f
        \\ 9:
        // offset < 16: ZSTD_overlapCopy8, then 8 bytes at a time
        \\ cmpq $8, %%r13
        \\ jae 11f
        \\ movzbl 0(%%rax), %%ecx
        \\ movb %%cl, 0(%%rbx)
        \\ movzbl 1(%%rax), %%ecx
        \\ movb %%cl, 1(%%rbx)
        \\ movzbl 2(%%rax), %%ecx
        \\ movb %%cl, 2(%%rbx)
        \\ movzbl 3(%%rax), %%ecx
        \\ movb %%cl, 3(%%rbx)
        \\ movq 184(%%rsi), %%rdi
        \\ movzbl (%%rdi,%%r13), %%ecx
        \\ addq %%rcx, %%rax
        \\ movl (%%rax), %%ecx
        \\ movl %%ecx, 4(%%rbx)
        \\ movzbl 8(%%rdi,%%r13), %%ecx
        \\ addq $8, %%rax
        \\ subq %%rcx, %%rax
        \\ jmp 12f
        \\ 11:
        \\ movq (%%rax), %%rcx
        \\ movq %%rcx, (%%rbx)
        \\ addq $8, %%rax
        \\ 12:
        \\ movl $8, %%ecx
        \\ cmpq %%rcx, %%rdx
        \\ jbe 14f
        \\ 13:
        \\ movq (%%rax), %%rdi
        \\ movq %%rdi, (%%rbx,%%rcx)
        \\ addq $8, %%rax
        \\ addq $8, %%rcx
        \\ cmpq %%rdx, %%rcx
        \\ jb 13b
        \\ 14:
        \\ addq %%rdx, %%rbx
        \\ jmp 31f
        // ---- offset codes 0 and 1 (keep eax, ecx, edx)
        \\ 22:
        \\ testl %%eax, %%eax
        \\ jnz 23f
        // code 0: ll0 = 0 keeps everything, ll0 = 1 swaps prev[0], prev[1]
        \\ cmpl $0, 4(%%r10)
        \\ jne 21b
        \\ movq %%r13, %%rdi
        \\ movq %%r14, %%r13
        \\ movq %%rdi, %%r14
        \\ jmp 21b
        // code 1: index = ll0 + 1 bit (offset 1..3 less one): 0 -> prev[1],
        // 1 -> prev[2], 2 -> prev[0] - 1; 0 becomes -1 (corrupt input,
        // execSequence refuses it); index 0 keeps prev[2]
        \\ 23:
        \\ movq %%r8, %%rdi
        \\ shrq $63, %%rdi
        \\ xorl %%r15d, %%r15d
        \\ cmpl $0, 4(%%r10)
        \\ sete %%r15b
        \\ addq %%r15, %%rdi
        \\ movq %%r14, %%r15
        \\ cmpq $1, %%rdi
        \\ cmoveq 96(%%rsi), %%r15
        \\ cmpq $2, %%rdi
        \\ jne 2f
        \\ leaq -1(%%r13), %%r15
        \\ 2:
        \\ cmpq $1, %%r15
        \\ sbbq $0, %%r15
        \\ testq %%rdi, %%rdi
        \\ jz 3f
        \\ movq %%r14, 96(%%rsi)
        \\ 3:
        \\ movq %%r13, %%r14
        \\ movq %%r15, %%r13
        \\ jmp 21b
        // ---- 31 or more extra bits: consume the offset and match-length
        // bits (eax), reload, read the literal length from the new container
        \\ 25:
        \\ shlxq %%rax, %%r8, %%r8
        \\ addl 4(%%r11), %%edi
        \\ movl %%edi, %%edx
        \\ tzcntq %%r8, %%rax
        \\ movl %%eax, %%edi
        \\ shrl $3, %%eax
        \\ andl $7, %%edi
        \\ subq %%rax, %%r9
        \\ movq (%%r9), %%r8
        \\ orq $1, %%r8
        \\ shlxq %%rdi, %%r8, %%r8
        \\ movzbl 2(%%r10), %%eax
        \\ movq %%r8, %%r15
        \\ shlxq %%rax, %%r8, %%r8
        \\ jmp 24b
        // ---- the loop's test, after a sequence: one left or the stream
        // near its start -> stopped
        \\ 31:
        \\ cmpq $1, 144(%%rsi)
        \\ jbe 28f
        \\ cmpq 24(%%rsi), %%r9
        \\ jae 20b
        \\ 28:
        \\ movq $0, 176(%%rsi)
        \\ jmp 27f
        \\ 26:
        \\ movq %%rcx, 152(%%rsi)
        \\ movq %%rdx, 160(%%rsi)
        \\ movq %%r13, 168(%%rsi)
        \\ movq $1, 176(%%rsi)
        // ---- back to DStream form and indices
        \\ 27:
        \\ tzcntq %%r8, %%rax
        \\ movq (%%r9), %%rdx
        \\ movq %%rdx, 0(%%rsi)
        \\ movq %%rax, 8(%%rsi)
        \\ movq %%r9, 16(%%rsi)
        \\ subq 56(%%rsi), %%r10
        \\ shrq $3, %%r10
        \\ movq %%r10, 32(%%rsi)
        \\ subq 64(%%rsi), %%r11
        \\ shrq $3, %%r11
        \\ movq %%r11, 40(%%rsi)
        \\ subq 72(%%rsi), %%r12
        \\ shrq $3, %%r12
        \\ movq %%r12, 48(%%rsi)
        \\ movq %%r13, 80(%%rsi)
        \\ movq %%r14, 88(%%rsi)
        \\ movq %%rbp, 104(%%rsi)
        \\ movq %%rbx, 120(%%rsi)
        \\ popq %%rbp
        \\ leaq 128(%%rsp), %%rsp
        \\ jmp 30f
        \\ 29:
        \\ movq $0, 176(%%rsi)
        \\ 30:
        :
        : [a] "{rsi}" (a),
        : .{ .rax = true, .rbx = true, .rcx = true, .rdx = true, .rdi = true, .r8 = true, .r9 = true, .r10 = true, .r11 = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true, .xmm0 = true, .xmm1 = true, .cc = true, .memory = true });
}
