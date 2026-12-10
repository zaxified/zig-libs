// SPDX-License-Identifier: BSD-3-Clause AND MIT (port of zstd-native's enc/block_asm.rs and libzstd 1.5.7 -- see ../NOTICE)
//! The whole no-dictionary block loops of the `fast` and `dfast` match
//! finders (`ZSTD_compressBlock_fast_noDict_generic`, levels 1-2, and
//! `ZSTD_compressBlock_doubleFast_noDict_generic`, levels 3-4) in x86-64
//! assembly: the position search *and* the match handling (match length,
//! backward extension, sequence store, table fill, immediate repcode loop).
//! x86-64 with BMI1/BMI2, LLVM builds only; everywhere else `match.zig`'s
//! `fastBlock` / `dfastBlock` run their Zig loops, which compute the same
//! sequences (`block_asm_test.zig` compares the two).
//!
//! A port of zstd-native's `fast_block` and `dfast_block`
//! (github.com/zcsizmadia/zstd-native, `crates/zstd-native/src/enc/block_asm.rs`,
//! BSD-3-Clause), hand-written forms of libzstd's C loops. Why assembly:
//! the loops keep more values live than x86-64 has registers, and LLVM
//! spilled the wrong ones -- the base, the table pointers, the hash shifts
//! and the limits were reloaded from the stack at every position, and the
//! per-match path reloaded the block invariants around every sequence.
//! Text at levels 1-3 ran 4-6 % over libzstd's cycles (card, 2026-12-08).
//! Here the per-position values live in registers and the per-match values
//! are fields of one context, as C's spills are.
//!
//! Differences from zstd-native's form, all register plumbing:
//! - Zig inline assembly has no in/out operands, so each template takes one
//!   input, `rcx` = the context, loads its registers from it and hands its
//!   results back through it; `rcx` and `rbp` (zstd-native's operands and
//!   saved registers) are restored before the template ends. `fast` keeps
//!   `current0`'s position in the context instead of in `rbp`.
//! - Zig does not promise LLVM's red zone untouched by assembly, so the
//!   `dfast` template, which pushes, first moves `rsp` 128 bytes down.
//! - `fast`'s candidate-test dummy comes from the context, not a
//!   RIP-relative symbol.
//!
//! Each loop runs from the top of libzstd's outer loop to `_cleanup` and
//! needs the first repcode valid (`offset_1 != 0`: the repcode test has no
//! mask); `match.zig` takes its Zig loop for a block that invalidated it.

const std = @import("std");
const builtin = @import("builtin");

/// Whether this build has the assembly. LLVM only: the self-hosted backend
/// (Debug edit loop) takes the Zig loops.
pub const supported = builtin.zig_backend == .stage2_llvm and switch (builtin.cpu.arch) {
    .x86_64 => std.Target.x86.featureSetHas(builtin.cpu.features, .bmi2) and
        std.Target.x86.featureSetHas(builtin.cpu.features, .bmi),
    else => false,
};

/// Test hook: counts the loop entries, so a test can tell that the
/// assembly ran. A constant outside tests.
pub const entries = if (builtin.is_test) struct {
    pub var fast: usize = 0;
    pub var dfast: usize = 0;
} else struct {
    pub const fast: usize = 0;
    pub const dfast: usize = 0;
};

/// The `fast` loop's state in and out, addresses rather than indices. The
/// assembly reads the fields by their offsets.
pub const FastCtx = extern struct {
    /// Hash: `(read64(p) * prime) >> shift`; the prime is pre-shifted for
    /// `mls` < 8 (`(x << k) * p == x * (p << k)` mod 2^64).
    prime: u64,
    step_size: usize,
    step: usize,
    /// Search while the new `ip2` is below `min(nextStep, ilimit - 1)`:
    /// the two end-of-iteration tests in one.
    lim: usize,
    next_step: usize,
    anchor: usize,
    iend: usize,
    /// `iend - HASH_READ_SIZE` (saturated, see `match.zig`).
    ilimit: usize,
    /// `base + prefixStartIndex`.
    prefix_start: usize,
    /// Literals ending at or before it are copied 16/32 bytes at a time
    /// (reading up to 31 bytes past them, writing as far into the literal
    /// buffer's slack).
    lit_limit_w: usize,
    /// Literal write pointer.
    lit: usize,
    /// Sequence write pointer (`SeqDef`, 8 bytes each).
    seq: usize,
    rep1: u64,
    rep2: u64,
    /// In and out: the long length type (0 none, 1 literal, 2 match) and
    /// the address of the sequence it applies to.
    llt: u64,
    llpos: usize,
    // Loaded into registers at entry.
    ip0: usize,
    hash_table: usize,
    base: usize,
    prefix_start_index: u64,
    shift: u64,
    dummy: usize,
    /// Scratch: `current0`'s position (for the table fill after a match).
    cur0: usize,
};

/// The `dfast` loop's state in and out, as `FastCtx`.
pub const DfastCtx = extern struct {
    /// Short hash: `(read64(p) * prime_s) >> shift_s` (pre-shifted prime).
    prime_s: u64,
    /// Long hash: `(read64(p) * prime_l) >> shift_l` (`ZSTD_hash8Ptr`).
    prime_l: u64,
    /// `64 - chainLog`.
    shift_s: u64,
    /// `64 - hashLog`.
    shift_l: u64,
    /// `prefixLowestIndex`.
    low: u64,
    /// `1 - offset_1` (wrapping): the repcode candidate of `ip + 1` is at
    /// `ip + rep_disp`.
    rep_disp: usize,
    step: usize,
    /// Search while `ip < lim = min(nextStep, ilimit + 1 - step)`.
    lim: usize,
    next_step: usize,
    anchor: usize,
    iend: usize,
    ilimit: usize,
    /// `base + prefixLowestIndex`.
    prefix_lowest: usize,
    lit_limit_w: usize,
    lit: usize,
    seq: usize,
    off1: u64,
    off2: u64,
    llt: u64,
    llpos: usize,
    /// Scratch: the search position of the current match (`curr`), for the
    /// complementary insertion.
    curr_pos: usize,
    // Loaded into registers at entry.
    ip: usize,
    hash_long: usize,
    hash_small: usize,
    base: usize,
};

/// Read instead of an invalid `fast` candidate (index below the prefix),
/// so the test stays branch-free; a match on it is rejected by a second
/// index check. (`dfast` reads its context instead, as zstd-native does.)
const dummy_bytes: [8]u8 align(8) = .{ 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0 };
pub fn dummyAddr() usize {
    return @intFromPtr(&dummy_bytes);
}

fn offsetText(comptime T: type, comptime field: []const u8) []const u8 {
    @setEvalBranchQuota(100_000);
    return std.fmt.comptimePrint("{d}", .{@offsetOf(T, field)});
}

/// `qword ptr [ctx + offsetof(T, field)]`.
fn fld(comptime T: type, comptime ctx: []const u8, comptime field: []const u8) []const u8 {
    return "qword ptr [" ++ ctx ++ " + " ++ offsetText(T, field) ++ "]";
}

/// Replaces each `{k}` in `fmt` by the matching value of `subs` (pairs of
/// key and text): the macros below are written once, for the registers
/// each call site names.
fn subst(comptime fmt: []const u8, comptime subs: anytype) []const u8 {
    @setEvalBranchQuota(1_000_000);
    comptime var out: []const u8 = "";
    comptime var i: usize = 0;
    inline while (i < fmt.len) {
        if (fmt[i] == '{') {
            const close = std.mem.indexOfScalarPos(u8, fmt, i, '}').?;
            const key = fmt[i + 1 .. close];
            comptime var found = false;
            inline for (subs) |kv| {
                if (comptime std.mem.eql(u8, kv[0], key)) {
                    out = out ++ kv[1];
                    found = true;
                }
            }
            if (!found) @compileError("block_asm: no substitution for {" ++ key ++ "}");
            i = close + 1;
        } else {
            out = out ++ fmt[i .. i + 1];
            i += 1;
        }
    }
    return out;
}

/// `ZSTD_count(pIn, pMatch, iend)` for `pin` = pIn (left at the match's
/// end), `pm` = pMatch; clobbers `pm`, `lim` and the temporary `t` (with
/// its 32-, 16- and 8-bit names). Word steps, then 4/2/1 bytes, like
/// libzstd. Labels 200-205.
fn count(comptime T: type, comptime ctx: []const u8, comptime pin: []const u8, comptime pm: []const u8, comptime t: [4][]const u8, comptime lim: []const u8) []const u8 {
    return subst(
        \\ mov {lim}, {iend}
        \\ sub {lim}, 7
        \\200:
        \\ cmp {pin}, {lim}
        \\ jae 202f
        \\ mov {t}, qword ptr [{pm}]
        \\ xor {t}, qword ptr [{pin}]
        \\ jnz 201f
        \\ add {pin}, 8
        \\ add {pm}, 8
        \\ jmp 200b
        \\201:
        \\ tzcnt {t}, {t}
        \\ shr {t32}, 3
        \\ add {pin}, {t}
        \\ jmp 205f
        \\202:
        \\ add {lim}, 4
        \\ cmp {pin}, {lim}
        \\ jae 203f
        \\ mov {t32}, dword ptr [{pm}]
        \\ cmp {t32}, dword ptr [{pin}]
        \\ jne 203f
        \\ add {pin}, 4
        \\ add {pm}, 4
        \\203:
        \\ add {lim}, 2
        \\ cmp {pin}, {lim}
        \\ jae 204f
        \\ movzx {t32}, word ptr [{pm}]
        \\ cmp {t16}, word ptr [{pin}]
        \\ jne 204f
        \\ add {pin}, 2
        \\ add {pm}, 2
        \\204:
        \\ inc {lim}
        \\ cmp {pin}, {lim}
        \\ jae 205f
        \\ movzx {t32}, byte ptr [{pm}]
        \\ cmp {t8}, byte ptr [{pin}]
        \\ jne 205f
        \\ inc {pin}
        \\205:
        \\
    , .{
        .{ "lim", lim }, .{ "iend", fld(T, ctx, "iend") }, .{ "pin", pin },  .{ "pm", pm },
        .{ "t", t[0] },  .{ "t32", t[1] },                 .{ "t16", t[2] }, .{ "t8", t[3] },
    });
}

/// `ZSTD_storeSeq(seqStore, ip - anchor, anchor, iend, offBase, mLength)`
/// for `ip` = the match start, `off` = offBase (32-bit register), `ml` =
/// mLength (64-bit, kept); then `ip += mLength; anchor = ip`. Clobbers
/// rax, rdx, rsi, `lp`, xmm0, xmm1. Labels 210-218 (`210`: the byte-by-byte
/// copy of literals ending after `lit_limit_w`).
fn storeSeq(comptime T: type, comptime ctx: []const u8, comptime ip: []const u8, comptime off: []const u8, comptime ml: []const u8, comptime lp: []const u8) []const u8 {
    return subst(
        \\ mov rsi, {anchor}
        \\ mov rdx, {ip}
        \\ sub rdx, rsi
        \\ mov {lp}, {lit}
        \\ cmp {ip}, {lit_limit_w}
        \\ ja 210f
        \\ movups xmm0, xmmword ptr [rsi]
        \\ movups xmmword ptr [{lp}], xmm0
        \\ cmp rdx, 16
        \\ jbe 212f
        \\ lea rax, [{lp} + rdx]
        \\ add {lp}, 16
        \\ add rsi, 16
        \\211:
        \\ movups xmm0, xmmword ptr [rsi]
        \\ movups xmm1, xmmword ptr [rsi + 16]
        \\ movups xmmword ptr [{lp}], xmm0
        \\ movups xmmword ptr [{lp} + 16], xmm1
        \\ add rsi, 32
        \\ add {lp}, 32
        \\ cmp {lp}, rax
        \\ jb 211b
        \\212:
        \\ add {lit}, rdx
        \\ mov {lp}, {seq}
        \\ cmp rdx, 0xFFFF
        \\ ja 215f
        \\213:
        \\ lea rax, [{ml} - 3]
        \\ cmp rax, 0xFFFF
        \\ ja 216f
        \\214:
        \\ mov dword ptr [{lp}], {off}
        \\ mov word ptr [{lp} + 4], dx
        \\ mov word ptr [{lp} + 6], ax
        \\ add {lp}, 8
        \\ mov {seq}, {lp}
        \\ add {ip}, {ml}
        \\ mov {anchor}, {ip}
        \\ jmp 218f
        \\210:
        \\ test rdx, rdx
        \\ jz 212b
        \\217:
        \\ movzx eax, byte ptr [rsi]
        \\ mov byte ptr [{lp}], al
        \\ inc rsi
        \\ inc {lp}
        \\ dec rdx
        \\ jnz 217b
        \\ mov rdx, {ip}
        \\ sub rdx, {anchor}
        \\ jmp 212b
        \\215:
        \\ mov {llt}, 1
        \\ mov {llpos}, {lp}
        \\ jmp 213b
        \\216:
        \\ mov {llt}, 2
        \\ mov {llpos}, {lp}
        \\ jmp 214b
        \\218:
        \\
    , .{
        .{ "anchor", fld(T, ctx, "anchor") }, .{ "lit", fld(T, ctx, "lit") }, .{ "lit_limit_w", fld(T, ctx, "lit_limit_w") },
        .{ "seq", fld(T, ctx, "seq") },       .{ "llt", fld(T, ctx, "llt") }, .{ "llpos", fld(T, ctx, "llpos") },
        .{ "ip", ip },                        .{ "off", off },                .{ "ml", ml },
        .{ "lp", lp },
    });
}

/// The sequence of an immediate repcode match (no literals, offBase
/// REPCODE1), `ml` = rLength; then `ip += rLength; anchor = ip`. Clobbers
/// rax and `sp`. Labels 220-222.
fn storeRep(comptime T: type, comptime ctx: []const u8, comptime ip: []const u8, comptime ml: []const u8, comptime sp: []const u8) []const u8 {
    return subst(
        \\ mov {sp}, {seq}
        \\ lea rax, [{ml} - 3]
        \\ cmp rax, 0xFFFF
        \\ ja 221f
        \\220:
        \\ shl rax, 48
        \\ or rax, 1
        \\ mov qword ptr [{sp}], rax
        \\ add {sp}, 8
        \\ mov {seq}, {sp}
        \\ add {ip}, {ml}
        \\ mov {anchor}, {ip}
        \\ jmp 222f
        \\221:
        \\ mov {llt}, 2
        \\ mov {llpos}, {sp}
        \\ jmp 220b
        \\222:
        \\
    , .{
        .{ "seq", fld(T, ctx, "seq") },     .{ "anchor", fld(T, ctx, "anchor") }, .{ "llt", fld(T, ctx, "llt") },
        .{ "llpos", fld(T, ctx, "llpos") }, .{ "ip", ip },                        .{ "ml", ml },
        .{ "sp", sp },
    });
}

const rsi_t = [4][]const u8{ "rsi", "esi", "si", "sil" };
const r10_t = [4][]const u8{ "r10", "r10d", "r10w", "r10b" };

// ---------------------------------------------------------------- fast

fn F(comptime field: []const u8) []const u8 {
    return fld(FastCtx, "rcx", field);
}

/// `hash(p + disp)` into `dst`.
fn fastHash(comptime dst: []const u8, comptime p: []const u8, comptime disp: []const u8) []const u8 {
    return " mov " ++ dst ++ ", qword ptr [" ++ p ++ disp ++ "]\n" ++
        " imul " ++ dst ++ ", " ++ F("prime") ++ "\n" ++
        " shrx " ++ dst ++ ", " ++ dst ++ ", r15\n";
}

// rdi: ip0, rsi: ip2 (ip1 = ip0 + 1, ip3 = ip2 + 1), r8: hash0, r9: hash1,
// r10: matchIdx (of ip0), r11: hashTable, r12: base, r13: prefixStartIndex,
// r14: -rep_offset1, r15: 64 - hashLog, rbx: the dummy, rcx: the context.
// Two positions per iteration, as libzstd.
const fast_body =
    " .intel_syntax noprefix\n" ++
    " mov rdi, " ++ F("ip0") ++ "\n" ++
    " mov r11, " ++ F("hash_table") ++ "\n" ++
    " mov r12, " ++ F("base") ++ "\n" ++
    " mov r13, " ++ F("prefix_start_index") ++ "\n" ++
    " mov r14, " ++ F("rep1") ++ "\n" ++
    " neg r14\n" ++
    " mov r15, " ++ F("shift") ++ "\n" ++
    " mov rbx, " ++ F("dummy") ++ "\n" ++
    " jmp 20f\n" ++
    // The loop is 127 bytes: on a 64-byte boundary it spans two lines
    // (zstd-native measured 1.5-2 % at level 1 for a 32-byte placement).
    " .p2align 6\n" ++
    "2:\n" ++
    // load the repcode candidate for ip[2]; write back the table entry
    " mov eax, dword ptr [rsi + r14]\n" ++
    " mov edx, edi\n" ++
    " sub edx, r12d\n" ++
    " mov dword ptr [r11 + 4*r8], edx\n" ++
    // repcode at ip[2]?
    " cmp eax, dword ptr [rsi]\n" ++
    " je 30f\n" ++
    // table candidate of ip0: select (dummy if below the prefix), compare 4
    " lea rdx, [r12 + r10]\n" ++
    " cmp r10d, r13d\n" ++
    " cmovb rdx, rbx\n" ++
    " mov eax, dword ptr [rdi]\n" ++
    " cmp eax, dword ptr [rdx]\n" ++
    " je 40f\n" ++
    "5:\n" ++
    // lookup ip[1]; hash ip[2]
    " mov r10d, dword ptr [r11 + 4*r9]\n" ++
    " mov r8, r9\n" ++
    fastHash("r9", "rsi", "") ++
    // ip0 = ip1; write back the table entry
    " inc rdi\n" ++
    " mov edx, edi\n" ++
    " sub edx, r12d\n" ++
    " mov dword ptr [r11 + 4*r8], edx\n" ++
    " lea rdx, [r12 + r10]\n" ++
    " cmp r10d, r13d\n" ++
    " cmovb rdx, rbx\n" ++
    " mov eax, dword ptr [rdi]\n" ++
    " cmp eax, dword ptr [rdx]\n" ++
    " je 60f\n" ++
    "7:\n" ++
    // lookup ip[1]; hash ip[2] (= ip2 + 1)
    " mov r10d, dword ptr [r11 + 4*r9]\n" ++
    " mov r8, r9\n" ++
    fastHash("r9", "rsi", " + 1") ++
    // ip0 = ip2, ip2 = ip0 + step
    " mov rdi, rsi\n" ++
    " add rsi, " ++ F("step") ++ "\n" ++
    " cmp rsi, " ++ F("lim") ++ "\n" ++
    " jb 2b\n" ++
    // step update
    " cmp rsi, " ++ F("next_step") ++ "\n" ++
    " jb 8f\n" ++
    " inc " ++ F("step") ++ "\n" ++
    " prefetcht0 byte ptr [rdi + 65]\n" ++
    " prefetcht0 byte ptr [rdi + 129]\n" ++
    " add " ++ F("next_step") ++ ", 128\n" ++
    "8:\n" ++
    // while (ip3 < ilimit)
    " lea rax, [rsi + 1]\n" ++
    " cmp rax, " ++ F("ilimit") ++ "\n" ++
    " jae 90f\n" ++
    " mov rax, " ++ F("ilimit") ++ "\n" ++
    " dec rax\n" ++
    " mov rdx, " ++ F("next_step") ++ "\n" ++
    " cmp rdx, rax\n" ++
    " cmova rdx, rax\n" ++
    " mov " ++ F("lim") ++ ", rdx\n" ++
    " jmp 2b\n" ++
    // _start: step = stepSize, nextStep = ip0 + kStepIncr, ip2 = ip0 +
    // step; stop if ip3 >= ilimit; hash ip0, ip1; look up ip0
    "20:\n" ++
    " mov rax, " ++ F("step_size") ++ "\n" ++
    " mov " ++ F("step") ++ ", rax\n" ++
    " lea rdx, [rdi + 128]\n" ++
    " mov " ++ F("next_step") ++ ", rdx\n" ++
    " lea rsi, [rdi + rax]\n" ++
    " lea rax, [rsi + 1]\n" ++
    " cmp rax, " ++ F("ilimit") ++ "\n" ++
    " jae 90f\n" ++
    " mov rax, " ++ F("ilimit") ++ "\n" ++
    " dec rax\n" ++
    " cmp rdx, rax\n" ++
    " cmova rdx, rax\n" ++
    " mov " ++ F("lim") ++ ", rdx\n" ++
    fastHash("r8", "rdi", "") ++
    fastHash("r9", "rdi", " + 1") ++
    " mov r10d, dword ptr [r11 + 4*r8]\n" ++
    " jmp 2b\n" ++
    // repcode match at ip2: hashTable[hash1] = ip1; ip0 = ip2, match0 =
    // ip0 - rep1, one byte back if it matches; mLength = 4 + that
    "30:\n" ++
    " lea eax, [rdi + 1]\n" ++
    " sub eax, r12d\n" ++
    " mov dword ptr [r11 + 4*r9], eax\n" ++
    " mov " ++ F("cur0") ++ ", rdi\n" ++
    " mov rdi, rsi\n" ++
    " lea rdx, [rdi + r14]\n" ++
    " movzx eax, byte ptr [rdi - 1]\n" ++
    " cmp al, byte ptr [rdx - 1]\n" ++
    " sete al\n" ++
    " movzx eax, al\n" ++
    " sub rdi, rax\n" ++
    " sub rdx, rax\n" ++
    " lea r8, [rax + 4]\n" ++
    " mov r9d, 1\n" ++
    " jmp 50f\n" ++
    // table match at the first position (the dummy may have matched)
    "40:\n" ++
    " cmp r10d, r13d\n" ++
    " jb 5b\n" ++
    " lea eax, [rdi + 1]\n" ++
    " sub eax, r12d\n" ++
    " mov dword ptr [r11 + 4*r9], eax\n" ++
    " jmp 45f\n" ++
    // table match at the second position: hashTable[hash1] = ip1 unless
    // step > 4
    "60:\n" ++
    " cmp r10d, r13d\n" ++
    " jb 7b\n" ++
    " cmp " ++ F("step") ++ ", 4\n" ++
    " ja 45f\n" ++
    " mov eax, esi\n" ++
    " sub eax, r12d\n" ++
    " mov dword ptr [r11 + 4*r9], eax\n" ++
    // _offset: rep2 = rep1; rep1 = ip0 - match0; offBase = rep1 + 3;
    // mLength = 4; count backwards
    "45:\n" ++
    " mov " ++ F("cur0") ++ ", rdi\n" ++
    " lea rdx, [r12 + r10]\n" ++
    " mov rax, " ++ F("rep1") ++ "\n" ++
    " mov " ++ F("rep2") ++ ", rax\n" ++
    " mov eax, edi\n" ++
    " sub eax, edx\n" ++
    " mov " ++ F("rep1") ++ ", rax\n" ++
    " lea r9d, [rax + 3]\n" ++
    " neg rax\n" ++
    " mov r14, rax\n" ++
    " mov r8d, 4\n" ++
    " mov rax, " ++ F("anchor") ++ "\n" ++
    " mov rsi, " ++ F("prefix_start") ++ "\n" ++
    "46:\n" ++
    " cmp rdi, rax\n" ++
    " jbe 50f\n" ++
    " cmp rdx, rsi\n" ++
    " jbe 50f\n" ++
    " movzx r10d, byte ptr [rdi - 1]\n" ++
    " cmp r10b, byte ptr [rdx - 1]\n" ++
    " jne 50f\n" ++
    " dec rdi\n" ++
    " dec rdx\n" ++
    " inc r8\n" ++
    " jmp 46b\n" ++
    // _match (rdi: ip0, rdx: match0, r8: mLength, r9d: offBase)
    "50:\n" ++
    " lea rax, [rdi + r8]\n" ++
    " add rdx, r8\n" ++
    count(FastCtx, "rcx", "rax", "rdx", rsi_t, "r10") ++
    " mov r8, rax\n" ++
    " sub r8, rdi\n" ++
    storeSeq(FastCtx, "rcx", "rdi", "r9d", "r8", "r10") ++
    " cmp rdi, " ++ F("ilimit") ++ "\n" ++
    " ja 20b\n" ++
    // fill table: current0 + 2, ip0 - 2
    " mov rsi, " ++ F("cur0") ++ "\n" ++
    fastHash("rax", "rsi", " + 2") ++
    " lea edx, [rsi + 2]\n" ++
    " sub edx, r12d\n" ++
    " mov dword ptr [r11 + 4*rax], edx\n" ++
    fastHash("rax", "rdi", " - 2") ++
    " lea edx, [rdi - 2]\n" ++
    " sub edx, r12d\n" ++
    " mov dword ptr [r11 + 4*rax], edx\n" ++
    // immediate repcode (rep2 != 0)
    " mov rdx, " ++ F("rep2") ++ "\n" ++
    " test edx, edx\n" ++
    " jz 20b\n" ++
    "55:\n" ++
    " mov eax, dword ptr [rdi]\n" ++
    " mov rsi, rdi\n" ++
    " sub rsi, rdx\n" ++
    " cmp eax, dword ptr [rsi]\n" ++
    " jne 20b\n" ++
    " lea rax, [rdi + 4]\n" ++
    " lea rdx, [rsi + 4]\n" ++
    count(FastCtx, "rcx", "rax", "rdx", rsi_t, "r10") ++
    " mov r8, rax\n" ++
    " sub r8, rdi\n" ++
    // swap rep1 <=> rep2
    " mov rax, " ++ F("rep1") ++ "\n" ++
    " mov rdx, " ++ F("rep2") ++ "\n" ++
    " mov " ++ F("rep1") ++ ", rdx\n" ++
    " mov " ++ F("rep2") ++ ", rax\n" ++
    " neg rdx\n" ++
    " mov r14, rdx\n" ++
    fastHash("rax", "rdi", "") ++
    " mov edx, edi\n" ++
    " sub edx, r12d\n" ++
    " mov dword ptr [r11 + 4*rax], edx\n" ++
    storeRep(FastCtx, "rcx", "rdi", "r8", "r10") ++
    " cmp rdi, " ++ F("ilimit") ++ "\n" ++
    " ja 20b\n" ++
    " mov rdx, " ++ F("rep2") ++ "\n" ++
    " jmp 55b\n" ++
    // _cleanup
    "90:\n" ++
    " .att_syntax prefix\n";

/// `ZSTD_compressBlock_fast_noDict_generic` from `_start` to `_cleanup`.
/// The caller sets every input field (`ilimit = iend - 8` saturated,
/// `rep1 != 0`, the table `1 << (64 - shift)` entries, room for the
/// block's sequences at `seq` and its literals plus 32 bytes at `lit`)
/// and reads `anchor`, `rep1`, `rep2`, `lit`, `seq`, `llt`, `llpos` back.
pub fn fastBlock(c: *FastCtx) void {
    if (builtin.is_test) entries.fast += 1;
    std.debug.assert(c.rep1 != 0);
    asm volatile (fast_body
        :
        : [c] "{rcx}" (c),
        : .{ .rax = true, .rbx = true, .rdx = true, .rsi = true, .rdi = true, .r8 = true, .r9 = true, .r10 = true, .r11 = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true, .xmm0 = true, .xmm1 = true, .cc = true, .memory = true });
}

// ---------------------------------------------------------------- dfast

fn D(comptime field: []const u8) []const u8 {
    return fld(DfastCtx, "rbp", field);
}

/// Both hashes of the 8 bytes at `[p + disp]`: long into `l`, short into `s`.
fn dfastHashes(comptime l: []const u8, comptime s: []const u8, comptime p: []const u8, comptime disp: []const u8) []const u8 {
    return " mov " ++ l ++ ", qword ptr [" ++ p ++ disp ++ "]\n" ++
        " mov " ++ s ++ ", " ++ l ++ "\n" ++
        " imul " ++ l ++ ", " ++ D("prime_l") ++ "\n" ++
        " shrx " ++ l ++ ", " ++ l ++ ", r12\n" ++
        " imul " ++ s ++ ", " ++ D("prime_s") ++ "\n" ++
        " shrx " ++ s ++ ", " ++ s ++ ", r10\n";
}

// rdi: ip, rsi: ip1, r14: hl0, rbx: hs0, r15: idxl0, r9: idxs0, r11: base,
// rcx: hashLong, r8: hashSmall, r13: 1 - offset_1, r10/r12: short/long hash
// shifts, rbp: the context. Both table lookups are pipelined one position
// ahead (libzstd pipelines only the long one): `hashSmall[hs1]` is read
// after this position's write, the only one in between, so the value is the
// one libzstd reads at `ip1`. An invalid candidate (index below the window)
// reads the context instead of the window; the index check rejects a match
// on it.
const dfast_body =
    " .intel_syntax noprefix\n" ++
    " lea rsp, [rsp - 128]\n" ++
    " push rbp\n" ++
    " push rcx\n" ++
    " mov rbp, rcx\n" ++
    " mov rdi, " ++ D("ip") ++ "\n" ++
    " mov rcx, " ++ D("hash_long") ++ "\n" ++
    " mov r8, " ++ D("hash_small") ++ "\n" ++
    " mov r11, " ++ D("base") ++ "\n" ++
    " jmp 20f\n" ++
    " .p2align 5\n" ++
    "2:\n" ++
    " mov rax, qword ptr [rdi]\n" ++
    // update hash tables: hashLong[hl0] = hashSmall[hs0] = curr
    " mov edx, edi\n" ++
    " sub edx, r11d\n" ++
    " mov dword ptr [rcx + 4*r14], edx\n" ++
    " mov dword ptr [r8 + 4*rbx], edx\n" ++
    // repcode at ip + 1?
    " mov edx, dword ptr [rdi + 1]\n" ++
    " cmp edx, dword ptr [rdi + r13]\n" ++
    " je 30f\n" ++
    // hl1 = hash_l(ip1), hs1 = hash_s(ip1)
    dfastHashes("r14", "rbx", "rsi", "") ++
    // long candidate: select, compare 8 bytes
    " lea rdx, [r11 + r15]\n" ++
    " cmp r15d, dword ptr [rbp + " ++ offsetText(DfastCtx, "low") ++ "]\n" ++
    " cmovb rdx, rbp\n" ++
    " cmp rax, qword ptr [rdx]\n" ++
    " je 40f\n" ++
    "5:\n" ++
    // idxl1 = hashLong[hl1]
    " mov r15d, dword ptr [rcx + 4*r14]\n" ++
    // short candidate: select, compare 4 bytes
    " lea rdx, [r11 + r9]\n" ++
    " cmp r9d, dword ptr [rbp + " ++ offsetText(DfastCtx, "low") ++ "]\n" ++
    " cmovb rdx, rbp\n" ++
    " cmp eax, dword ptr [rdx]\n" ++
    " je 60f\n" ++
    "7:\n" ++
    // idxs1 = hashSmall[hs1]
    " mov r9d, dword ptr [r8 + 4*rbx]\n" ++
    // ip = ip1, ip1 += step, while ip < lim
    " mov rdi, rsi\n" ++
    " add rsi, " ++ D("step") ++ "\n" ++
    " cmp rdi, " ++ D("lim") ++ "\n" ++
    " jb 2b\n" ++
    // step increase due (the old ip1 >= nextStep)?
    " cmp rdi, " ++ D("next_step") ++ "\n" ++
    " jb 8f\n" ++
    " prefetcht0 byte ptr [rdi + 64]\n" ++
    " prefetcht0 byte ptr [rdi + 128]\n" ++
    " inc " ++ D("step") ++ "\n" ++
    " add " ++ D("next_step") ++ ", 256\n" ++
    "8:\n" ++
    // ip1 = ip + step; while (ip1 <= ilimit)
    " mov rax, " ++ D("step") ++ "\n" ++
    " lea rsi, [rdi + rax]\n" ++
    " cmp rsi, " ++ D("ilimit") ++ "\n" ++
    " ja 90f\n" ++
    // lim = min(nextStep, ilimit + 1 - step)
    " mov rdx, " ++ D("ilimit") ++ "\n" ++
    " inc rdx\n" ++
    " sub rdx, rax\n" ++
    " mov rax, " ++ D("next_step") ++ "\n" ++
    " cmp rax, rdx\n" ++
    " cmova rax, rdx\n" ++
    " mov " ++ D("lim") ++ ", rax\n" ++
    " jmp 2b\n" ++
    // outer loop top: step = 1, nextStep = ip + kStepIncr, ip1 = ip + 1;
    // stop if ip1 > ilimit; reload the shifts and the repcode displacement
    // (the match path uses their registers); hash ip
    "20:\n" ++
    " mov " ++ D("step") ++ ", 1\n" ++
    " lea rax, [rdi + 256]\n" ++
    " mov " ++ D("next_step") ++ ", rax\n" ++
    " lea rsi, [rdi + 1]\n" ++
    " cmp rsi, " ++ D("ilimit") ++ "\n" ++
    " ja 90f\n" ++
    " mov rdx, " ++ D("ilimit") ++ "\n" ++
    " cmp rax, rdx\n" ++
    " cmova rax, rdx\n" ++
    " mov " ++ D("lim") ++ ", rax\n" ++
    " mov r10, " ++ D("shift_s") ++ "\n" ++
    " mov r12, " ++ D("shift_l") ++ "\n" ++
    " mov r13, " ++ D("rep_disp") ++ "\n" ++
    dfastHashes("r14", "rbx", "rdi", "") ++
    " mov r15d, dword ptr [rcx + 4*r14]\n" ++
    " mov r9d, dword ptr [r8 + 4*rbx]\n" ++
    " jmp 2b\n" ++
    // repcode match at ip + 1: mLength = count(ip + 5, ip + 5 - offset_1,
    // iend) + 4; ip++; storeSeq(REPCODE1); _match_stored
    "30:\n" ++
    " mov " ++ D("curr_pos") ++ ", rdi\n" ++
    " lea rax, [rdi + 5]\n" ++
    " lea rdx, [rdi + r13 + 4]\n" ++
    count(DfastCtx, "rbp", "rax", "rdx", rsi_t, "r10") ++
    " inc rdi\n" ++
    " mov r12, rax\n" ++
    " sub r12, rdi\n" ++
    " mov r9d, 1\n" ++
    " jmp 50f\n" ++
    // long match at ip (the dummy may have matched): mLength = count(ip +
    // 8, matchl0 + 8, iend) + 8; offset = ip - matchl0
    "40:\n" ++
    " cmp r15d, dword ptr [rbp + " ++ offsetText(DfastCtx, "low") ++ "]\n" ++
    " jb 5b\n" ++
    " mov " ++ D("curr_pos") ++ ", rdi\n" ++
    " lea rdx, [r11 + r15]\n" ++
    " mov r9d, edi\n" ++
    " sub r9d, edx\n" ++
    " mov rbx, rdx\n" ++
    " lea rax, [rdi + 8]\n" ++
    " add rdx, 8\n" ++
    count(DfastCtx, "rbp", "rax", "rdx", r10_t, "r12") ++
    " mov r12, rax\n" ++
    " sub r12, rdi\n" ++
    " jmp 47f\n" ++
    // short match at ip (_search_next_long): mLength = count(ip + 4,
    // matchs0 + 4, iend) + 4; then the long candidate of ip1 (idxl1 >
    // prefixLowestIndex, 8 bytes equal) replaces it if longer
    "60:\n" ++
    " cmp r9d, dword ptr [rbp + " ++ offsetText(DfastCtx, "low") ++ "]\n" ++
    " jb 7b\n" ++
    " mov " ++ D("curr_pos") ++ ", rdi\n" ++
    " lea rdx, [r11 + r9]\n" ++
    " mov rbx, rdx\n" ++
    " mov r9d, edi\n" ++
    " sub r9d, edx\n" ++
    " lea rax, [rdi + 4]\n" ++
    " add rdx, 4\n" ++
    count(DfastCtx, "rbp", "rax", "rdx", r10_t, "r12") ++
    " mov r12, rax\n" ++
    " sub r12, rdi\n" ++
    " cmp r15d, dword ptr [rbp + " ++ offsetText(DfastCtx, "low") ++ "]\n" ++
    " jbe 47f\n" ++
    " lea rdx, [r11 + r15]\n" ++
    " mov rax, qword ptr [rdx]\n" ++
    " cmp rax, qword ptr [rsi]\n" ++
    " jne 47f\n" ++
    " mov r15, rdx\n" ++
    " lea rax, [rsi + 8]\n" ++
    " add rdx, 8\n" ++
    count(DfastCtx, "rbp", "rax", "rdx", r10_t, "r13") ++
    " sub rax, rsi\n" ++
    " cmp rax, r12\n" ++
    " jbe 47f\n" ++
    // use the long match instead
    " mov rdi, rsi\n" ++
    " mov r12, rax\n" ++
    " mov r9d, edi\n" ++
    " sub r9d, r15d\n" ++
    " mov rbx, r15\n" ++
    // complete backward (rdi: ip, rbx: match, r12: mLength)
    "47:\n" ++
    " mov rax, " ++ D("anchor") ++ "\n" ++
    " mov rdx, " ++ D("prefix_lowest") ++ "\n" ++
    "48:\n" ++
    " cmp rdi, rax\n" ++
    " jbe 49f\n" ++
    " cmp rbx, rdx\n" ++
    " jbe 49f\n" ++
    " movzx r10d, byte ptr [rdi - 1]\n" ++
    " cmp r10b, byte ptr [rbx - 1]\n" ++
    " jne 49f\n" ++
    " dec rdi\n" ++
    " dec rbx\n" ++
    " inc r12\n" ++
    " jmp 48b\n" ++
    // _match_found (rdi: ip, r9d: offset, r12: mLength, rsi: ip1, r14:
    // hl1): offset_2 = offset_1; offset_1 = offset; if step < 4:
    // hashLong[hl1] = ip1; offBase = offset + 3
    "49:\n" ++
    " mov rax, " ++ D("off1") ++ "\n" ++
    " mov " ++ D("off2") ++ ", rax\n" ++
    " mov " ++ D("off1") ++ ", r9\n" ++
    " lea rax, [r9 - 1]\n" ++
    " neg rax\n" ++
    " mov " ++ D("rep_disp") ++ ", rax\n" ++
    " cmp " ++ D("step") ++ ", 4\n" ++
    " jae 51f\n" ++
    " mov eax, esi\n" ++
    " sub eax, r11d\n" ++
    " mov dword ptr [rcx + 4*r14], eax\n" ++
    "51:\n" ++
    " add r9d, 3\n" ++
    // storeSeq; ip += mLength; anchor = ip (_match_stored)
    "50:\n" ++
    storeSeq(DfastCtx, "rbp", "rdi", "r9d", "r12", "r10") ++
    " cmp rdi, " ++ D("ilimit") ++ "\n" ++
    " ja 20b\n" ++
    // complementary insertion: curr + 2 into both tables, ip - 2 into the
    // long one, ip - 1 into the short one
    " mov r10, " ++ D("shift_s") ++ "\n" ++
    " mov r12, " ++ D("shift_l") ++ "\n" ++
    " mov rsi, " ++ D("curr_pos") ++ "\n" ++
    " add rsi, 2\n" ++
    " mov r9d, esi\n" ++
    " sub r9d, r11d\n" ++
    dfastHashes("rax", "rdx", "rsi", "") ++
    " mov dword ptr [rcx + 4*rax], r9d\n" ++
    " mov dword ptr [r8 + 4*rdx], r9d\n" ++
    " mov rax, qword ptr [rdi - 2]\n" ++
    " imul rax, " ++ D("prime_l") ++ "\n" ++
    " shrx rax, rax, r12\n" ++
    " lea edx, [rdi - 2]\n" ++
    " sub edx, r11d\n" ++
    " mov dword ptr [rcx + 4*rax], edx\n" ++
    " mov rax, qword ptr [rdi - 1]\n" ++
    " imul rax, " ++ D("prime_s") ++ "\n" ++
    " shrx rax, rax, r10\n" ++
    " lea edx, [rdi - 1]\n" ++
    " sub edx, r11d\n" ++
    " mov dword ptr [r8 + 4*rax], edx\n" ++
    // immediate repcode: while ip <= ilimit and offset_2 > 0 and
    // read32(ip) == read32(ip - offset_2)
    " mov rdx, " ++ D("off2") ++ "\n" ++
    " test edx, edx\n" ++
    " jz 20b\n" ++
    "61:\n" ++
    " mov eax, dword ptr [rdi]\n" ++
    " mov rsi, rdi\n" ++
    " sub rsi, rdx\n" ++
    " cmp eax, dword ptr [rsi]\n" ++
    " jne 20b\n" ++
    " lea rax, [rdi + 4]\n" ++
    " lea rdx, [rsi + 4]\n" ++
    count(DfastCtx, "rbp", "rax", "rdx", rsi_t, "r9") ++
    " mov rbx, rax\n" ++
    " sub rbx, rdi\n" ++
    // swap offset_2 <=> offset_1 (rep_disp reloaded at the top)
    " mov rax, " ++ D("off1") ++ "\n" ++
    " mov rdx, " ++ D("off2") ++ "\n" ++
    " mov " ++ D("off1") ++ ", rdx\n" ++
    " mov " ++ D("off2") ++ ", rax\n" ++
    " lea rax, [rdx - 1]\n" ++
    " neg rax\n" ++
    " mov " ++ D("rep_disp") ++ ", rax\n" ++
    // hashSmall[hash_s(ip)] = hashLong[hash_l(ip)] = ip
    " mov r9d, edi\n" ++
    " sub r9d, r11d\n" ++
    dfastHashes("rdx", "rax", "rdi", "") ++
    " mov dword ptr [r8 + 4*rax], r9d\n" ++
    " mov dword ptr [rcx + 4*rdx], r9d\n" ++
    storeRep(DfastCtx, "rbp", "rdi", "rbx", "rsi") ++
    " cmp rdi, " ++ D("ilimit") ++ "\n" ++
    " ja 20b\n" ++
    " mov rdx, " ++ D("off2") ++ "\n" ++
    " jmp 61b\n" ++
    // _cleanup
    "90:\n" ++
    " pop rcx\n" ++
    " pop rbp\n" ++
    " lea rsp, [rsp + 128]\n" ++
    " .att_syntax prefix\n";

/// `ZSTD_compressBlock_doubleFast_noDict_generic` from the top of its outer
/// loop to `_cleanup`, as `fastBlock` (`off1 != 0`, `rep_disp = 1 - off1`).
pub fn dfastBlock(c: *DfastCtx) void {
    if (builtin.is_test) entries.dfast += 1;
    std.debug.assert(c.off1 != 0);
    asm volatile (dfast_body
        :
        : [c] "{rcx}" (c),
        : .{ .rax = true, .rbx = true, .rdx = true, .rsi = true, .rdi = true, .r8 = true, .r9 = true, .r10 = true, .r11 = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true, .xmm0 = true, .xmm1 = true, .cc = true, .memory = true });
}
