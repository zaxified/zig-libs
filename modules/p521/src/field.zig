// SPDX-License-Identifier: MIT

//! The P-521 base field, GF(p) with p = 2^521 − 1 (a Mersenne prime).
//!
//! Representation: nine unsaturated limbs in radix 2^58, `l[0..8]` of 58 bits
//! and `l[8]` of 57 (8·58 + 57 = 521). Because 2^521 ≡ 1 (mod p), a product
//! term at limb position i + j ≥ 9 folds back to position i + j − 9 with a
//! factor 2 (2^(58·9) = 2^522 = 2·2^521 ≡ 2), and the carry out of the top
//! limb's bit 57 re-enters limb 0 unchanged. Reduction is therefore shifts and
//! adds only — no multiplication by a reduction constant, no Montgomery form.
//!
//! Every operation is branch-free and table-free in its inputs.
//!
//! ## Limb bounds (pinned by `field.zig` "carry bounds" tests)
//!
//! "Tight" — what every operation here returns: l[0], l[2..7] < 2^58,
//! l[1] < 2^58 + 2^9, l[8] < 2^57. The value may be ≥ p (up to < 2^522);
//! `canonical` brings it into [0, p) for encoding and comparison only.
//!
//! `mul`/`sq` accept limbs < 2^61 (each column is a sum of nine products
//! < 2^61 · 2^62 = 2^123, so < 2^126.2 — u128 holds it with room for the
//! carries). Tight inputs are far inside that. `add`/`sub` accept tight
//! inputs and carry before returning, so every result is tight again; `sub`
//! adds 4p (limbs 2^60 − 4, top 2^59 − 4), which exceeds any tight limb, so
//! no limb goes negative.

const std = @import("std");
const builtin = @import("builtin");
const ct = @import("ct.zig");
/// The safegcd inverse mod p (see `modinv.zig`).
const SafegcdP = @import("modinv.zig").Safegcd(std.math.maxInt(u521));
const NonCanonicalError = std.crypto.errors.NonCanonicalError;
const NotSquareError = std.crypto.errors.NotSquareError;

const M58: u64 = (1 << 58) - 1;
const M57: u64 = (1 << 57) - 1;

/// 4p in limb form: added before a subtraction so no limb underflows.
const four_p: [9]u64 = .{ M58 << 2, M58 << 2, M58 << 2, M58 << 2, M58 << 2, M58 << 2, M58 << 2, M58 << 2, M57 << 2 };

/// An element of GF(2^521 − 1).
pub const Fe = struct {
    l: [9]u64,

    /// The field order p = 2^521 − 1.
    pub const field_order: u521 = std.math.maxInt(u521);
    /// Bits in the field order.
    pub const field_bits = 521;
    /// Bits a canonical encoding can carry.
    pub const saturated_bits = 528;
    /// Length of a serialized element (bytes).
    pub const encoded_length = 66;

    pub const zero: Fe = .{ .l = @splat(0) };
    pub const one: Fe = .{ .l = .{ 1, 0, 0, 0, 0, 0, 0, 0, 0 } };

    /// An element from an integer; `error.NonCanonical` if it is ≥ p.
    pub fn fromInt(comptime x: u528) NonCanonicalError!Fe {
        if (x >= field_order) return error.NonCanonical;
        var r: Fe = undefined;
        var v: u528 = x;
        inline for (0..8) |i| {
            r.l[i] = @truncate(v & M58);
            v >>= 58;
        }
        r.l[8] = @truncate(v);
        return r;
    }

    /// Decode 66 bytes. `error.NonCanonical` unless the value is < p (the
    /// top 7 bits of the 528-bit string must be zero and the value must not
    /// be p itself). The check is computed without branching on the bytes;
    /// the single branch is on the verdict, which the error reveals anyway.
    pub fn fromBytes(s_: [encoded_length]u8, endian: std.builtin.Endian) NonCanonicalError!Fe {
        var s = s_;
        if (endian == .big) std.mem.reverse(u8, &s);
        var r: Fe = undefined;
        inline for (0..9) |i| {
            const bit = 58 * i;
            const byte = bit / 8;
            const sh = bit % 8;
            var w: u128 = 0;
            inline for (0..9) |j| {
                if (byte + j < encoded_length) w |= @as(u128, s[byte + j]) << (8 * j);
            }
            const mask: u64 = if (i == 8) M57 else M58;
            r.l[i] = @as(u64, @truncate(w >> sh)) & mask;
        }
        // All limbs at their mask = the value p (the one non-canonical value
        // below 2^521).
        var not_p: u64 = 0;
        inline for (0..8) |i| not_p |= r.l[i] ^ M58;
        not_p |= r.l[8] ^ M57;
        const high = @as(u64, s[65] >> 1);
        const bad = (high | @intFromBool(not_p == 0)) != 0;
        if (bad) return error.NonCanonical;
        return r;
    }

    /// Encode as 66 bytes (canonical, value in [0, p)).
    pub fn toBytes(a: Fe, endian: std.builtin.Endian) [encoded_length]u8 {
        const c = a.canonical();
        var out: [encoded_length]u8 = @splat(0);
        var acc: u128 = 0;
        comptime var nbits = 0;
        comptime var k = 0;
        inline for (0..9) |i| {
            acc |= @as(u128, c[i]) << nbits;
            nbits += if (i == 8) 57 else 58;
            inline while (nbits >= 8) {
                out[k] = @truncate(acc);
                acc >>= 8;
                nbits -= 8;
                k += 1;
            }
        }
        out[k] = @truncate(acc);
        if (endian == .big) std.mem.reverse(u8, &out);
        return out;
    }

    /// The fully reduced limbs: value in [0, p), every limb within its mask.
    /// Valid for any input below 2^522, which every tight value is.
    fn canonical(a: Fe) [9]u64 {
        var r = a.l;
        inline for (0..2) |_| {
            inline for (0..8) |i| {
                r[i + 1] += r[i] >> 58;
                r[i] &= M58;
            }
            const c = r[8] >> 57;
            r[8] &= M57;
            r[0] += c;
        }
        // Now 0 ≤ v ≤ p. v == p iff v + 1 carries out of bit 521; then the
        // masked v + 1 is the canonical 0.
        var t: [9]u64 = undefined;
        var carry: u64 = 1;
        inline for (0..9) |i| {
            const s = r[i] + carry;
            const bits = if (i == 8) 57 else 58;
            t[i] = s & ((@as(u64, 1) << bits) - 1);
            carry = s >> bits;
        }
        const m = ct.blackBox(0 -% carry);
        inline for (0..9) |i| r[i] = (t[i] & m) | (r[i] & ~m);
        return r;
    }

    /// Carry pass over limbs that may exceed their width (< 2^62 each):
    /// the result is tight.
    inline fn weak(l_: [9]u64) Fe {
        var r = l_;
        inline for (0..8) |i| {
            r[i + 1] += r[i] >> 58;
            r[i] &= M58;
        }
        const c = r[8] >> 57;
        r[8] &= M57;
        r[0] += c;
        r[1] += r[0] >> 58;
        r[0] &= M58;
        return .{ .l = r };
    }

    /// Carry a column vector (each < 2^127) into a tight element.
    inline fn reduceWide(c_: [9]u128) Fe {
        var c = c_;
        inline for (0..8) |i| {
            c[i + 1] += c[i] >> 58;
            c[i] &= M58;
        }
        const top = c[8] >> 57;
        c[8] &= M57;
        c[0] += top;
        c[1] += c[0] >> 58;
        c[0] &= M58;
        var r: Fe = undefined;
        inline for (0..9) |i| r.l[i] = @truncate(c[i]);
        return r;
    }

    pub fn add(a: Fe, b: Fe) Fe {
        var r: [9]u64 = undefined;
        inline for (0..9) |i| r[i] = a.l[i] + b.l[i];
        return weak(r);
    }

    pub fn sub(a: Fe, b: Fe) Fe {
        var r: [9]u64 = undefined;
        inline for (0..9) |i| r[i] = (a.l[i] + four_p[i]) - b.l[i];
        return weak(r);
    }

    pub fn neg(a: Fe) Fe {
        return zero.sub(a);
    }

    pub fn dbl(a: Fe) Fe {
        return a.add(a);
    }

    /// Multiply by a small public constant (< 2^3).
    pub fn mulSmall(a: Fe, comptime k: u64) Fe {
        comptime std.debug.assert(k < 8);
        var r: [9]u64 = undefined;
        inline for (0..9) |i| r[i] = a.l[i] * k;
        return weak(r);
    }

    pub fn mul(a: Fe, b: Fe) Fe {
        if (comptime mulx_core) return mulMulx(a, b);
        return @call(.always_inline, mulPortable, .{ a, b });
    }

    pub fn sq(a: Fe) Fe {
        if (comptime mulx_core) return sqMulx(a);
        return @call(.always_inline, sqPortable, .{a});
    }

    /// The portable u128 schoolbook `mul`: every target without the amd64
    /// core, and the oracle the core is tested against.
    pub fn mulPortable(a: Fe, b: Fe) Fe {
        var b2: [9]u64 = undefined;
        inline for (0..9) |i| b2[i] = b.l[i] << 1;
        var c: [9]u128 = undefined;
        inline for (0..9) |k| {
            // Two accumulators per column (even and odd i): two independent
            // add/adc chains instead of one nine deep, so the multiplies
            // overlap. Same sum, same bound.
            var acc: [2]u128 = .{ 0, 0 };
            inline for (0..9) |i| {
                if (i <= k) {
                    acc[i & 1] += @as(u128, a.l[i]) * b.l[k - i];
                } else {
                    acc[i & 1] += @as(u128, a.l[i]) * b2[k + 9 - i];
                }
            }
            c[k] = acc[0] + acc[1];
        }
        return reduceWide(c);
    }

    /// The portable u128 `sq` (see `mulPortable`).
    pub fn sqPortable(a: Fe) Fe {
        var a2: [9]u64 = undefined;
        var a4: [9]u64 = undefined;
        inline for (0..9) |i| {
            a2[i] = a.l[i] << 1;
            a4[i] = a.l[i] << 2;
        }
        var c: [9]u128 = @splat(0);
        inline for (0..9) |i| {
            inline for (i..9) |j| {
                const f = (if (i != j) 2 else 1) * (if (i + j >= 9) 2 else 1);
                const bj = switch (f) {
                    1 => a.l[j],
                    2 => a2[j],
                    4 => a4[j],
                    else => unreachable,
                };
                c[(i + j) % 9] += @as(u128, a.l[i]) * bj;
            }
        }
        return reduceWide(c);
    }

    /// `mul` forced inline at the call site: the point formulas use it so
    /// independent products overlap (LLVM keeps `mul` out of line otherwise).
    pub inline fn mulI(a: Fe, b: Fe) Fe {
        @setEvalBranchQuota(100_000);
        return @call(.always_inline, mul, .{ a, b });
    }

    /// `sq`, forced inline (see `mulI`).
    pub inline fn sqI(a: Fe) Fe {
        @setEvalBranchQuota(100_000);
        return @call(.always_inline, sq, .{a});
    }

    /// `n` successive squarings (n is public).
    pub fn sqn(a: Fe, comptime n: usize) Fe {
        var r = a;
        for (0..n) |_| r = r.sq();
        return r;
    }

    /// a⁻¹ (0 for 0), constant time in `a`: the safegcd inverse
    /// (`modinv.zig`, the routine the scalar field already uses) of the
    /// canonical value. About 4x cheaper than the 520-squaring Fermat chain,
    /// which stays as `invertFermat`, the differential oracle.
    pub fn invert(a: Fe) Fe {
        return fromWords(SafegcdP.invert(a.toWords()));
    }

    /// The canonical value as nine little-endian 64-bit words (the
    /// saturated form of `modinv` and s2n-bignum). Constant time.
    pub fn toWords(a: Fe) [9]u64 {
        const c = a.canonical();
        var x: u576 = 0;
        inline for (0..9) |i| x |= @as(u576, c[i]) << (58 * i);
        var w: [9]u64 = undefined;
        inline for (0..9) |i| w[i] = @truncate(x >> (64 * i));
        return w;
    }

    /// An element from nine little-endian 64-bit words holding a value
    /// below 2^521 (bits above 520 are dropped). Tight, not necessarily
    /// canonical (p itself stays p). Constant time.
    pub fn fromWords(w: [9]u64) Fe {
        var y: u576 = 0;
        inline for (0..9) |i| y |= @as(u576, w[i]) << (64 * i);
        var r: Fe = undefined;
        inline for (0..8) |i| r.l[i] = @as(u64, @truncate(y >> (58 * i))) & M58;
        r.l[8] = @as(u64, @truncate(y >> (58 * 8))) & M57;
        return r;
    }

    /// a^(p−2) = a⁻¹ (0 for 0), by a fixed addition chain: constant time.
    /// p − 2 = 2^521 − 3: bits 520..2 set, bit 1 clear, bit 0 set. The
    /// differential oracle for `invert`.
    fn invertFermat(a: Fe) Fe {
        const x2 = a.sq().mul(a); // 2^2 − 1
        const x3 = x2.sq().mul(a); // 2^3 − 1
        const x4 = x2.sqn(2).mul(x2);
        const x7 = x4.sqn(3).mul(x3);
        const x8 = x4.sqn(4).mul(x4);
        const x16 = x8.sqn(8).mul(x8);
        const x32 = x16.sqn(16).mul(x16);
        const x64 = x32.sqn(32).mul(x32);
        const x128 = x64.sqn(64).mul(x64);
        const x256 = x128.sqn(128).mul(x128);
        const x512 = x256.sqn(256).mul(x256);
        const x519 = x512.sqn(7).mul(x7);
        return x519.sqn(2).mul(a); // 2^521 − 4 + 1
    }

    /// A square root. p ≡ 3 (mod 4), so it is a^((p+1)/4) = a^(2^519);
    /// `error.NotSquare` when a is not a quadratic residue.
    pub fn sqrt(a: Fe) NotSquareError!Fe {
        const r = a.sqn(519);
        if (!r.sq().equivalent(a)) return error.NotSquare;
        return r;
    }

    pub fn isSquare(a: Fe) bool {
        return if (a.sqrt()) |_| true else |_| false;
    }

    pub fn isZero(a: Fe) bool {
        const c = a.canonical();
        var acc: u64 = 0;
        inline for (0..9) |i| acc |= c[i];
        return acc == 0;
    }

    pub fn equivalent(a: Fe, b: Fe) bool {
        return a.sub(b).isZero();
    }

    pub fn isOdd(a: Fe) bool {
        return a.canonical()[0] & 1 != 0;
    }

    /// `a.* = b` when `c == 1`, unchanged when `c == 0`; no branch. The mask is
    /// laundered through `ct.blackBox`: without it LLVM lowered the select to a
    /// conditional jump on the (secret) bit.
    pub fn cMov(a: *Fe, b: Fe, c: u1) void {
        const m = ct.blackBox(0 -% @as(u64, c));
        inline for (0..9) |i| a.l[i] ^= (a.l[i] ^ b.l[i]) & m;
    }
};

// ── amd64 MULX core ─────────────────────────────────────────────────────────
//
// The same nine u128 columns `mulPortable`/`sqPortable` sum, in inline asm:
// LLVM keeps the 27 operand words (a, b, 2b) and the column accumulators in
// registers it does not have and spills (543 instructions for 81 `mulx`).
// Here the operands stay in memory and each product is
//
//   mulx <operand word>, lo, hi · add lo → acc_lo · adc hi → acc_hi
//
// with `rdx` loaded once per pair of columns: columns k and k+1 share every
// `a[i]`, so the two accumulator pairs (r8:r9, r10:r11) are independent
// add/adc chains. The column bound is the portable one (< 2^126.2 for limbs
// < 2^61), so a column fits its two words and `adc` never carries out.
// `reduceWide`'s carry chain is streamed in the same asm (`finishColumn`):
// each finished column takes the previous carry, stores its limb and passes
// its own carry on, so no column is stored and reloaded and the limbs are
// the portable ones bit for bit.
//
// Operand layout. `mul`: e[0..9) = 2b (the folded terms, 2^522 ≡ 2),
// e[9..18) = b; product a[i]·b-side of column k is e[9 + k − i] for every i
// (i ≤ k reads b[k − i], i > k reads 2b[k + 9 − i]). `sq`: s[0..9) = a,
// s[9..18) = 2a, s[18..27) = 4a; pair (i ≤ j) of column (i + j) mod 9 reads
// s[9·log2(f) + j] with f = (i ≠ j ? 2 : 1)·(i + j ≥ 9 ? 2 : 1).
//
// Constant time: straight-line code, every address a fixed offset from a
// pinned pointer, only MULX/ADD/ADC/AND/SHR/SHRD/MOV/XOR (data-independent
// timing).
// self-hosted backend: off (the edit loop only), as for p256's `fast_core`.

/// Whether `mul`/`sq` run the MULX core (x86-64 with BMI2, LLVM backend).
pub const mulx_core = builtin.cpu.arch == .x86_64 and
    builtin.zig_backend != .stage2_x86_64 and
    std.Target.x86.featureSetHas(builtin.cpu.features, .bmi2);

const core_clobbers: std.builtin.assembly.Clobbers = .{
    .rax = true,
    .rbx = true,
    .rdx = true,
    .r8 = true,
    .r9 = true,
    .r10 = true,
    .r11 = true,
    .r12 = true,
    .r13 = true,
    .r14 = true,
    .cc = true,
    .memory = true,
};

/// One column pair's text: for each (rdx source, operand offsets) of `terms`.
fn emitColumns(comptime s: []const u8, comptime k: usize, comptime terms: []const [3]?usize) []const u8 {
    // terms[t] = .{ rdx offset, operand offset for column k, operand offset for column k + 1 }
    comptime var out: []const u8 = s ++ " xorl %%r8d, %%r8d\n xorl %%r9d, %%r9d\n xorl %%r10d, %%r10d\n xorl %%r11d, %%r11d\n";
    inline for (terms) |t| {
        out = out ++ std.fmt.comptimePrint(" movq {d}(%%rsi), %%rdx\n", .{t[0].?});
        if (t[1]) |o| out = out ++ std.fmt.comptimePrint(" mulxq {d}(%%rcx), %%rax, %%rbx\n addq %%rax, %%r8\n adcq %%rbx, %%r9\n", .{o});
        if (t[2]) |o| out = out ++ std.fmt.comptimePrint(" mulxq {d}(%%rcx), %%rax, %%rbx\n addq %%rax, %%r10\n adcq %%rbx, %%r11\n", .{o});
    }
    out = out ++ finishColumn(k, "%%r8", "%%r9");
    if (k + 1 < 9) out = out ++ finishColumn(k + 1, "%%r10", "%%r11");
    return out;
}

/// `reduceWide`'s carry step for column `k`, streamed: (hi:lo) += carry
/// (r12:r13), limb k = lo & mask → z[k], carry = (hi:lo) >> width. After
/// column 8 the top carry re-enters limbs 0 and 1 (2^521 ≡ 1), exactly as
/// `reduceWide` does it, so the limbs equal the portable ones bit for bit.
/// r14 holds M58 (M57 for the top limb is M58 >> 1, built in rax).
fn finishColumn(comptime k: usize, comptime lo: []const u8, comptime hi: []const u8) []const u8 {
    comptime {
        const w: usize = if (k == 8) 57 else 58;
        var t: []const u8 = "";
        if (k > 0) t = t ++ " addq %%r12, " ++ lo ++ "\n adcq %%r13, " ++ hi ++ "\n";
        if (k == 8) {
            t = t ++ " movq %%r14, %%rax\n shrq $1, %%rax\n andq " ++ lo ++ ", %%rax\n";
        } else {
            t = t ++ " movq %%r14, %%rax\n andq " ++ lo ++ ", %%rax\n";
        }
        t = t ++ std.fmt.comptimePrint(" movq %%rax, {d}(%%rdi)\n shrdq ${d}, ", .{ 8 * k, w }) ++ hi ++ ", " ++ lo ++
            std.fmt.comptimePrint("\n shrq ${d}, ", .{w}) ++ hi ++ "\n movq " ++ lo ++ ", %%r12\n movq " ++ hi ++ ", %%r13\n";
        if (k == 8) {
            // limb 0 += top carry; limb 1 += (limb 0 >> 58); limb 0 &= M58.
            t = t ++ " xorl %%ebx, %%ebx\n addq 0(%%rdi), %%r12\n adcq %%rbx, %%r13\n" ++
                " movq %%r14, %%rax\n andq %%r12, %%rax\n movq %%rax, 0(%%rdi)\n" ++
                " shrdq $58, %%r13, %%r12\n addq %%r12, 8(%%rdi)\n";
        }
        return t;
    }
}

const mask_prologue = " movabsq $0x3ffffffffffffff, %%r14\n";

fn mulText() []const u8 {
    comptime {
        @setEvalBranchQuota(1_000_000);
        var s: []const u8 = mask_prologue;
        var k: usize = 0;
        while (k < 9) : (k += 2) {
            var terms: [9][3]?usize = undefined;
            for (0..9) |i| {
                terms[i] = .{ 8 * i, 8 * (9 + k - i), if (k + 1 < 9) 8 * (9 + k + 1 - i) else null };
            }
            s = emitColumns(s, k, &terms);
        }
        const out = s[0..s.len].*;
        return &out;
    }
}

fn sqText() []const u8 {
    comptime {
        @setEvalBranchQuota(1_000_000);
        var s: []const u8 = mask_prologue;
        var k: usize = 0;
        while (k < 9) : (k += 2) {
            // Each rdx = a[i] serves the pair of column k and/or k + 1.
            var terms: [9][3]?usize = undefined;
            var n: usize = 0;
            for (0..9) |i| {
                var t: [3]?usize = .{ 8 * i, null, null };
                for (0..2) |c| {
                    const col = k + c;
                    if (col >= 9) continue;
                    for (i..9) |j| {
                        if ((i + j) % 9 != col) continue;
                        const f: usize = (if (i != j) 2 else 1) * (if (i + j >= 9) 2 else 1);
                        const fi: usize = switch (f) {
                            1 => 0,
                            2 => 1,
                            4 => 2,
                            else => unreachable,
                        };
                        t[1 + c] = 8 * (9 * fi + j);
                    }
                }
                if (t[1] != null or t[2] != null) {
                    terms[n] = t;
                    n += 1;
                }
            }
            s = emitColumns(s, k, terms[0..n]);
        }
        const out = s[0..s.len].*;
        return &out;
    }
}

fn mulMulx(a: Fe, b: Fe) Fe {
    var e: [18]u64 = undefined;
    inline for (0..9) |j| {
        e[j] = b.l[j] << 1;
        e[9 + j] = b.l[j];
    }
    var r: Fe = undefined;
    asm volatile (mulText()
        :
        : [z] "{rdi}" (&r.l),
          [a] "{rsi}" (&a.l),
          [e] "{rcx}" (&e),
        : core_clobbers);
    return r;
}

fn sqMulx(a: Fe) Fe {
    var s: [27]u64 = undefined;
    inline for (0..9) |j| {
        s[j] = a.l[j];
        s[9 + j] = a.l[j] << 1;
        s[18 + j] = a.l[j] << 2;
    }
    var r: Fe = undefined;
    asm volatile (sqText()
        :
        : [z] "{rdi}" (&r.l),
          [a] "{rsi}" (&a.l),
          [s] "{rcx}" (&s),
        : core_clobbers);
    return r;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// The integer value of a (not necessarily reduced) element.
fn toU1024(a: Fe) u1100 {
    var v: u1100 = 0;
    inline for (0..9) |i| v += @as(u1100, a.l[i]) << (58 * i);
    return v;
}

const P: u1100 = Fe.field_order;

fn fromU(v: u1100) Fe {
    var r: Fe = undefined;
    var x = v % P;
    inline for (0..8) |i| {
        r.l[i] = @truncate(x & M58);
        x >>= 58;
    }
    r.l[8] = @truncate(x);
    return r;
}

fn randFe(r: std.Random) Fe {
    var b: [66]u8 = undefined;
    r.bytes(&b);
    var v: u1100 = 0;
    for (b) |x| v = (v << 8) | x;
    return fromU(v);
}

fn expectFe(want: u1100, got: Fe) !void {
    try testing.expectEqual(want % P, toU1024(got) % P);
}

fn isTight(a: Fe) bool {
    for (a.l[0..8], 0..) |x, i| if (x >= (@as(u64, 1) << 58) + (if (i == 1) @as(u64, 1 << 9) else 0)) return false;
    return a.l[8] < (@as(u64, 1) << 57);
}

test "field: differential against wide integer arithmetic" {
    var prng = std.Random.DefaultPrng.init(0x521);
    const r = prng.random();
    const edges = [_]u1100{ 0, 1, 2, P - 1, P - 2, (P + 1) / 2, 1 << 520, (1 << 520) - 1, 1 << 464, (1 << 464) - 1 };
    var i: usize = 0;
    while (i < 3000) : (i += 1) {
        const a = if (i < edges.len * edges.len) fromU(edges[i % edges.len]) else randFe(r);
        const b = if (i < edges.len * edges.len) fromU(edges[i / edges.len]) else randFe(r);
        const av = toU1024(a) % P;
        const bv = toU1024(b) % P;
        const m = a.mul(b);
        try expectFe((av * bv) % P, m);
        try testing.expect(isTight(m));
        const s = a.sq();
        try expectFe((av * av) % P, s);
        try testing.expect(isTight(s));
        const ad = a.add(b);
        try expectFe(av + bv, ad);
        try testing.expect(isTight(ad));
        const sb = a.sub(b);
        try expectFe(av + P - bv, sb);
        try testing.expect(isTight(sb));
        try expectFe(P - av, a.neg());
        try testing.expectEqual(av == bv, a.equivalent(b));
        try testing.expectEqual(av == 0, a.isZero());
        try testing.expectEqual(av & 1 == 1, a.isOdd());
        // Round trip through bytes, both endians.
        const be = a.toBytes(.big);
        var want_be: [66]u8 = undefined;
        std.mem.writeInt(u528, &want_be, @intCast(av), .big);
        try testing.expectEqualSlices(u8, &want_be, &be);
        try expectFe(av, try Fe.fromBytes(be, .big));
        try expectFe(av, try Fe.fromBytes(a.toBytes(.little), .little));
    }
}

test "field: MULX core == portable mul/sq, limb for limb, up to the 2^61 input bound" {
    if (comptime !mulx_core) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0x521_A5);
    const r = prng.random();
    const lim: u64 = (1 << 61) - 1;
    for (0..20_000) |t| {
        var a: Fe = undefined;
        var b: Fe = undefined;
        for (&a.l, &b.l) |*x, *y| switch (t % 5) {
            0 => {
                x.* = r.int(u64) & M58;
                y.* = r.int(u64) & M58;
            },
            1 => { // the whole accepted input range
                x.* = r.uintAtMost(u64, lim);
                y.* = r.uintAtMost(u64, lim);
            },
            2 => { // saturated: every column at its bound
                x.* = lim;
                y.* = lim;
            },
            3 => { // sparse: single limbs, zeros elsewhere
                x.* = if (r.boolean()) r.uintAtMost(u64, lim) else 0;
                y.* = if (r.boolean()) lim else 0;
            },
            else => {
                x.* = (r.int(u64) & M58) | (@as(u64, r.int(u2)) << 58);
                y.* = r.int(u64) & M58;
            },
        };
        try testing.expectEqualSlices(u64, &a.mulPortable(b).l, &mulMulx(a, b).l);
        try testing.expectEqualSlices(u64, &b.mulPortable(a).l, &mulMulx(b, a).l);
        try testing.expectEqualSlices(u64, &a.sqPortable().l, &sqMulx(a).l);
        try testing.expectEqualSlices(u64, &a.mulPortable(a).l, &mulMulx(a, a).l);
    }
}

test "field: invert and sqrt" {
    var prng = std.Random.DefaultPrng.init(0x5210);
    const r = prng.random();
    try testing.expect(Fe.zero.invert().isZero());
    for (0..40) |_| {
        const a = randFe(r);
        if (a.isZero()) continue;
        try testing.expect(a.mul(a.invert()).equivalent(Fe.one));
        const s = a.sq();
        const root = try s.sqrt();
        try testing.expect(root.equivalent(a) or root.equivalent(a.neg()));
    }
    // −1 is a non-residue when p ≡ 3 (mod 4).
    try testing.expectError(error.NotSquare, Fe.one.neg().sqrt());
}

test "field: safegcd invert == Fermat on edges, non-canonical tight limbs and random values" {
    // Expected values come from the independent Fermat chain, never from
    // `invert` itself.
    const edges = [_]Fe{
        Fe.zero,
        Fe.one,
        try Fe.fromInt(2),
        try Fe.fromInt(3),
        Fe.one.neg(), // p − 1
        try Fe.fromInt(1 << 520),
        try Fe.fromInt((1 << 520) - 1),
        try Fe.fromInt(1 << 58),
        try Fe.fromInt((1 << 64) - 1),
        // Tight but non-canonical: all limbs at their mask is the value p
        // (≡ 0), one more in limb 0 is p + 1 (≡ 1); limb 1 above 2^58 as
        // `add` may leave it; limb 8 at the top of the tight range.
        .{ .l = .{ M58, M58, M58, M58, M58, M58, M58, M58, M57 } },
        .{ .l = .{ M58 + 1, M58, M58, M58, M58, M58, M58, M58, M57 } },
        .{ .l = .{ 5, (1 << 58) + (1 << 9) - 1, 0, 0, 0, 0, 0, 0, 0 } },
        .{ .l = .{ 0, 0, 0, 0, 0, 0, 0, 0, M57 } },
    };
    for (edges) |a| {
        try testing.expectEqualSlices(u64, &a.invertFermat().canonical(), &a.invert().canonical());
        // The result is tight and canonical (every limb within its mask).
        const inv = a.invert();
        try testing.expectEqualSlices(u64, &inv.canonical(), &inv.l);
    }
    try testing.expect(Fe.zero.invert().isZero());
    try testing.expect((Fe{ .l = .{ M58, M58, M58, M58, M58, M58, M58, M58, M57 } }).invert().isZero());
    var prng = std.Random.DefaultPrng.init(0x5211);
    const r = prng.random();
    for (0..200) |_| {
        const a = randFe(r);
        try testing.expectEqualSlices(u64, &a.invertFermat().canonical(), &a.invert().canonical());
    }
}

test "bench field invert: safegcd vs Fermat, interleaved (opt-in via P521_BENCH)" {
    if (builtin.target.os.tag != .linux or std.testing.environ.getPosix("P521_BENCH") == null) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0x5212);
    var a = randFe(prng.random());
    const n = 2000;
    var best_g: u64 = std.math.maxInt(u64);
    var best_f: u64 = std.math.maxInt(u64);
    for (0..7) |_| {
        const t0 = nowNs();
        for (0..n) |_| a = a.invert();
        const t1 = nowNs();
        for (0..n) |_| a = a.invertFermat();
        const t2 = nowNs();
        best_g = @min(best_g, t1 - t0);
        best_f = @min(best_f, t2 - t1);
    }
    std.mem.doNotOptimizeAway(&a);
    std.debug.print("\nfield invert: safegcd {d:.2} us, Fermat {d:.2} us (best of 7 x {d})\n", .{ @as(f64, @floatFromInt(best_g)) / n / 1000.0, @as(f64, @floatFromInt(best_f)) / n / 1000.0, n });
}

fn nowNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

test "field: fromBytes rejects p and anything at or above 2^521" {
    var b: [66]u8 = @splat(0xff);
    b[0] = 0x01; // = p
    try testing.expectError(error.NonCanonical, Fe.fromBytes(b, .big));
    b[65] = 0xfe; // p − 1
    _ = try Fe.fromBytes(b, .big);
    b = @splat(0);
    b[0] = 0x02; // 2^521
    try testing.expectError(error.NonCanonical, Fe.fromBytes(b, .big));
    b[0] = 0x80;
    try testing.expectError(error.NonCanonical, Fe.fromBytes(b, .big));
    try testing.expectError(error.NonCanonical, Fe.fromInt(Fe.field_order));
}

test "field: carry bounds at the worst-case limbs (no u128 overflow, values right)" {
    // Safety-checked arithmetic in Debug/ReleaseSafe turns any overflow in
    // the column sums or carries into a panic; the value check catches a
    // wrapped one in ReleaseFast.
    const max_tight: Fe = .{ .l = .{ M58, (1 << 58) + (1 << 9) - 1, M58, M58, M58, M58, M58, M58, M57 } };
    const max_mul_in: Fe = .{ .l = @splat((1 << 61) - 1) };
    const vt = toU1024(max_tight) % P;
    const vm = toU1024(max_mul_in) % P;
    try expectFe(vt * vt % P, max_tight.mul(max_tight));
    try expectFe(vt * vt % P, max_tight.sq());
    try expectFe(vm * vm % P, max_mul_in.mul(max_mul_in));
    try expectFe(vm * vm % P, max_mul_in.sq());
    try expectFe(vm * vt % P, max_mul_in.mul(max_tight));
    // add/sub/mulSmall chains from tight extremes stay tight.
    var x = max_tight;
    var xv = vt;
    for (0..64) |_| {
        x = x.add(max_tight);
        xv = (xv + vt) % P;
        try testing.expect(isTight(x));
        x = x.sub(max_tight).sub(max_tight);
        xv = (xv + 2 * P - 2 * vt) % P;
        try testing.expect(isTight(x));
        x = x.mulSmall(7);
        xv = xv * 7 % P;
        try testing.expect(isTight(x));
        x = x.mul(x);
        xv = xv * xv % P;
        try expectFe(xv, x);
    }
    // canonical on the largest tight value and on p itself.
    try expectFe(vt, try Fe.fromBytes(max_tight.toBytes(.big), .big));
    const p_limbs: Fe = .{ .l = .{ M58, M58, M58, M58, M58, M58, M58, M58, M57 } };
    try testing.expect(p_limbs.isZero());
}
