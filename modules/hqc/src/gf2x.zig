// SPDX-License-Identifier: MIT
//! gf2x — the ambient ring R = F2[X] / (X^n - 1) that every HQC vector
//! (h, x, y, s, r1, r2, e, u, v-before-truncation) lives in.
//!
//! Bit ordering (spec §2.1): "Let v = (v0,...,v_{n-1}) with index 0 the
//! least-significant bit." `fromBytes`/`toBytes` therefore use LSB-first
//! packing: bit i of the vector is bit (i mod 8) of byte (i / 8) — the
//! same convention as a plain little-endian bitset, and confirmed
//! byte-exact against the reference's `h` output in kat_vectors.zig
//! (produced by `vect_set_random`, which XOF-fills the byte buffer
//! directly with no repacking).
//!
//! `mul` implements the ring product w = u*v with w_k = sum_{i+j=k mod n}
//! u_i*v_j (spec §2.1 Definition), i.e. cyclic convolution reduced mod
//! (X^n - 1). Like the reference (spec §3.3) it computes the full
//! carryless polynomial product with word-aligned **Karatsuba** recursion
//! over a **`pclmulqdq`** (CLMUL) base multiply, then reduces mod
//! (X^n - 1). This path is taken on x86_64 when the CPU has PCLMULQDQ —
//! fixed at compile time when the target guarantees it, else asked once at
//! run time (`clmulAvailable`); every other target uses the portable schoolbook
//! shift-and-mask-xor multiply (`mulPortable`), which is also the
//! correctness oracle the differential test pins the CLMUL path against
//! (they must agree bit-for-bit — the NIST KEM KAT stays byte-exact
//! precisely because the CLMUL+Karatsuba product equals the schoolbook one
//! on every input). Both paths are constant-time (see the CLMUL section's
//! note): no data-dependent branch or memory-access pattern on the
//! operands, matching the reference's "multiplications are performed
//! without taking account of sparsity" requirement (spec §3.3).

const std = @import("std");
const builtin = @import("builtin");
const params = @import("params.zig");

// ── CLMUL + Karatsuba carryless multiply (parameter-independent) ─────────
//
// The GF(2)[X] product w = u·v is a *carryless* polynomial multiply: no
// carry chains, every combination step is an XOR. The performance path is
// a recursive Karatsuba over the u64-limb arrays bottoming out at a
// `pclmulqdq`-based 64×64→127-bit base multiply — reducing the CLMUL count
// from schoolbook O(L²) to O(L^1.58). It runs on x86_64 CPUs with
// PCLMULQDQ (`clmulAvailable`); every other target keeps the portable schoolbook
// shift-XOR path (`Ring.mulPortable`), which also serves as the correctness
// oracle the `gf2x.zig` differential test pins the CLMUL path against.
//
// Constant-time: `pclmulqdq` is a fixed-latency instruction with no
// data-dependent path, and Karatsuba's control flow (recursion depth,
// split points, loop trip counts) depends only on the PUBLIC limb count
// `len` — never on operand values. So the secret-key `decaps` multiply is
// as constant-time as the schoolbook it replaces (both iterate a fixed,
// data-independent instruction schedule).

/// True at comptime iff the build target guarantees `pclmulqdq`: `mul` then
/// takes the CLMUL path with no run-time check.
const clmul_static = builtin.cpu.arch == .x86_64 and
    std.Target.x86.featureSetHas(builtin.cpu.features, .pclmul);

/// True at comptime iff this build can EMIT the `pclmulqdq` asm: any x86_64
/// target under LLVM (which assembles it whatever the target CPU model), or a
/// target that has the feature under the self-hosted backend. Where the target
/// does not guarantee the instruction, `mul` asks the CPU once (CPUID, cached)
/// and takes the CLMUL path when it has it — liboqs's run-time dispatch. On
/// every other target the CLMUL functions below are never analyzed.
const clmul_emittable = builtin.cpu.arch == .x86_64 and
    (builtin.zig_backend != .stage2_x86_64 or clmul_static);

/// 0 = not yet asked, 1 = no PCLMULQDQ, 2 = PCLMULQDQ.
var clmul_detected: std.atomic.Value(u8) = .init(0);

/// Whether the CLMUL path runs on this CPU. A CPU property, not a secret:
/// branching on it is constant-time with respect to every operand.
pub fn clmulAvailable() bool {
    if (comptime clmul_static) return true;
    if (comptime !clmul_emittable) return false;
    const cached = clmul_detected.load(.monotonic);
    if (cached != 0) return cached == 2;
    const has = cpuidPclmul();
    clmul_detected.store(if (has) 2 else 1, .monotonic);
    return has;
}

fn cpuidPclmul() bool {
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
    return (ecx >> 1) & 1 == 1; // CPUID.01H:ECX.PCLMULQDQ[bit 1]
}

/// Carryless 64×64 → 127-bit product a·b over GF(2)[X] via one `pclmulqdq`
/// (result low/high 64-bit halves; bit 127 is always 0). Zig has no CLMUL
/// builtin, so inline asm is required. Fixed-latency ⇒ constant-time.
inline fn clmul64(a: u64, b: u64) [2]u64 {
    const av: @Vector(2, u64) = .{ a, 0 };
    const bv: @Vector(2, u64) = .{ b, 0 };
    // pclmulqdq imm8=0 selects the low qword of each operand; the
    // destination operand is read-write, so `a` is tied to the output.
    const rv: @Vector(2, u64) = asm (
        \\ pclmulqdq $0, %[b], %[r]
        : [r] "=x" (-> @Vector(2, u64)),
        : [a] "0" (av),
          [b] "x" (bv),
    );
    return .{ rv[0], rv[1] };
}

/// Karatsuba base-case threshold (in u64 limbs): at or below this the product
/// is the direct O(L²)-CLMUL schoolbook, above it the recursion splits.
/// A1 audit M4 timed 3, 4, 5, 6, 10, 12, 16, 20, 24 and 32
/// against 8 on all three parameter sets: 5/6 were 1-3% faster on the
/// multiply, which did not clear the noise at KEM level, and every other value
/// was slower. That was the one-word leaf. With the pair leaf
/// (`schoolbookClmulPairs`, 2026-12-10) a leaf product costs far less, so
/// the optimum moved up: 4, 6, 8, 12, 16 and 20 timed against each other in
/// the bench shield (two interleaved rounds, ours/avx256 per KEM operation)
/// gave 4: 1.55-1.78, 6: 1.40-1.72, 8: 1.39-1.55, 12: 1.29-1.54,
/// 16: 1.30-1.46, 20: 1.32-1.46; 36 did not compile in the default branch
/// quota. With Toom-3 on top and the pair-Karatsuba leaf (`karPairs`,
/// O3 step 5) the sweep was redone (four rounds, medians): 8: 1.27-1.48,
/// 16: 1.19-1.35, 32: 1.22-1.31, with 16 best for hqc-1/3 (leaves of 12
/// words) and 32 best for hqc-5 (leaves of 19 words). 20 takes both: the
/// Toom pieces halve to 12 words for hqc-1/3 and to 19 for hqc-5. Any value
/// gives the same product; only speed depends on it.
const karatsuba_base = 20;

/// Scratch words `clmulKar` needs for a length-`len` operand (comptime,
/// mirrors the recursion: 4·half for sum_a/sum_b/z1 plus the child arena).
fn karScratch(comptime len: usize) usize {
    if (len <= karatsuba_base) return 0;
    const half = (len + 1) / 2;
    return 4 * half + karScratch(half);
}

/// GF(2)[X] schoolbook base multiply r[0..2L] = a[0..L] ⊗ b[0..L] with L²
/// CLMULs. `len` ≤ karatsuba_base.
///
/// Row by row with the high half of each 128-bit partial product carried
/// into the next limb, so each row does ONE store per limb and nothing is
/// zeroed first. Every word of `r` is ASSIGNED before it is read:
///   * row 0 assigns r[0 .. len] (len+1 words);
///   * row i ≥ 1 XORs into r[i .. i+len-1] — every one of those was assigned
///     by an earlier row, since the highest index row i-1 reaches is
///     (i-1)+len — and assigns r[i+len], which no earlier row reached;
///   * rows 0..len-1 together therefore assign r[0 .. 2·len-1], all of `r`.
/// This replaced `@memset(r, 0)` followed by two XOR-stores per partial
/// product (A1 audit M4). The old form read back, on almost every
/// product, a word that the memset or the previous product had just stored.
/// The leaf's cost fell to about a third. `testKaratsubaLength` pre-fills `r`
/// with junk, so a word this function stopped writing would show up.
///
/// `len` is comptime, so the loops have fixed trip counts. Nothing branches
/// or indexes on operand values.
fn schoolbookClmul(comptime len: usize, r: *[2 * len]u64, a: *const [len]u64, b: *const [len]u64) void {
    if (comptime clmul_pairs) return schoolbookClmulPairs(len, r, a, b);
    var hi: u64 = 0;
    for (b, 0..) |bj, j| {
        const p = clmul64(a[0], bj);
        r[j] = p[0] ^ hi;
        hi = p[1];
    }
    r[len] = hi;
    for (1..len) |i| {
        hi = 0;
        for (b, 0..) |bj, j| {
            const p = clmul64(a[i], bj);
            r[i + j] ^= p[0] ^ hi;
            hi = p[1];
        }
        r[i + len] = hi;
    }
}

/// Whether the leaf multiplies 128-bit word pairs in vector registers
/// (`schoolbookClmulPairs`) instead of one 64-bit word at a time.
const clmul_pairs = true;

const V2 = @Vector(2, u64);

/// `pclmulqdq $imm`: bit 0 of `imm` picks `a`'s qword, bit 4 `b`'s.
inline fn clmulSel(comptime imm: u8, a: V2, b: V2) V2 {
    return asm (
        \\ pclmulqdq %[imm], %[b], %[r]
        : [r] "=x" (-> V2),
        : [a] "0" (a),
          [b] "x" (b),
          [imm] "n" (imm),
    );
}

/// The leaf over 128-bit pairs (O3 step 2, 2026-12-10), the shape of the
/// authors' `x86_64/avx256` `karat_mult_1` (with `leaf_karatsuba`, step 5,
/// including its Karatsuba step; the schoolbook below is the other arm): the
/// operands stay in vector registers and each pair product is four
/// `pclmulqdq` with the halves picked by the immediate, so no word crosses
/// between general and vector registers per product (the one-word leaf
/// above moved two words in and two out around every `pclmulqdq`).
///
/// Pair product A_i·B_j (256 bits) = lo ⊕ mid·X^64 ⊕ hi·X^128: `lo` and
/// `hi` land on pair-aligned words (`even[i+j]`, `even[i+j+1]`), `mid`
/// straddles a pair boundary and is collected apart in `odd[i+j]` (words
/// 2(i+j)+1 and 2(i+j)+2); the two are merged once at the end. An odd `len`
/// is padded with a zero word: the padded product's top two words are zero,
/// so `r` takes exactly its first 2·len words. Fixed trip counts, no
/// operand-dependent branch or index.
fn schoolbookClmulPairs(comptime len: usize, r: *[2 * len]u64, a: *const [len]u64, b: *const [len]u64) void {
    const pairs = (len + 1) / 2;
    var ap: [pairs]V2 = undefined;
    var bp: [pairs]V2 = undefined;
    inline for (0..pairs) |k| {
        ap[k] = .{ a[2 * k], if (2 * k + 1 < len) a[2 * k + 1] else 0 };
        bp[k] = .{ b[2 * k], if (2 * k + 1 < len) b[2 * k + 1] else 0 };
    }
    if (comptime leaf_karatsuba) {
        const rp = karPairs(pairs, ap, bp);
        inline for (0..2 * len) |w| r[w] = rp[w / 2][w % 2];
        return;
    }
    var even: [2 * pairs]V2 = @splat(@splat(0));
    var odd: [2 * pairs]V2 = @splat(@splat(0));
    inline for (0..pairs) |i| {
        inline for (0..pairs) |j| {
            even[i + j] ^= clmulSel(0x00, ap[i], bp[j]);
            even[i + j + 1] ^= clmulSel(0x11, ap[i], bp[j]);
            odd[i + j] ^= clmulSel(0x01, ap[i], bp[j]) ^ clmulSel(0x10, ap[i], bp[j]);
        }
    }
    // Word 2k = even[k].lo ⊕ odd[k-1].hi; word 2k+1 = even[k].hi ⊕ odd[k].lo.
    inline for (0..2 * len) |w| {
        const k = w / 2;
        r[w] = if (w % 2 == 0)
            even[k][0] ^ (if (k > 0) odd[k - 1][1] else 0)
        else
            even[k][1] ^ odd[k][0];
    }
}

/// Whether the leaf runs Karatsuba over 128-bit pairs down to one pair
/// (`karPairs`, three `pclmulqdq` per pair product) instead of the pair
/// schoolbook (four per pair product, n² pair products).
const leaf_karatsuba = true;

/// 128×128 → 256-bit carryless product by one Karatsuba step, the authors'
/// `karat_mult_1` inner block: lo = a0·b0, hi = a1·b1,
/// mid = (a0+a1)·(b0+b1) + lo + hi. Result pairs: {lo, hi} with mid XORed in
/// at word offset 1.
inline fn pairMul(a: V2, b: V2) [2]V2 {
    const lo = clmulSel(0x00, a, b);
    const hi = clmulSel(0x11, a, b);
    const sa = a ^ @shuffle(u64, a, undefined, [2]i32{ 1, 0 });
    const sb = b ^ @shuffle(u64, b, undefined, [2]i32{ 1, 0 });
    const mid = clmulSel(0x00, sa, sb) ^ lo ^ hi;
    return .{ lo ^ V2{ 0, mid[0] }, hi ^ V2{ mid[1], 0 } };
}

/// Karatsuba over `n` 128-bit pairs, all in registers/stack values with
/// comptime shape: splits n into ceil/floor halves down to one pair
/// (`pairMul`). Returns the 2n-pair product. No operand-dependent branch
/// or index.
inline fn karPairs(comptime n: usize, a: [n]V2, b: [n]V2) [2 * n]V2 {
    if (n == 1) return pairMul(a[0], b[0]);
    const h = (n + 1) / 2;
    const l = n - h;
    const z0 = karPairs(h, a[0..h].*, b[0..h].*);
    const z2 = karPairs(l, a[h..n].*, b[h..n].*);
    var sa: [h]V2 = a[0..h].*;
    var sb: [h]V2 = b[0..h].*;
    inline for (0..l) |i| {
        sa[i] ^= a[h + i];
        sb[i] ^= b[h + i];
    }
    const z1 = karPairs(h, sa, sb);
    var r: [2 * n]V2 = undefined;
    inline for (0..2 * h) |i| r[i] = z0[i];
    inline for (0..2 * l) |i| r[2 * h + i] = z2[i];
    inline for (0..2 * h) |i| {
        const m = z1[i] ^ z0[i] ^ (if (i < 2 * l) z2[i] else @as(V2, @splat(0)));
        r[h + i] ^= m;
    }
    return r;
}

/// GF(2)[X] carryless product r[0..2·len] = a[0..len] ⊗ b[0..len] via
/// recursive Karatsuba (z0 = a_lo·b_lo, z2 = a_hi·b_hi, z1 = (a_lo+a_hi)·
/// (b_lo+b_hi); mid = z1+z0+z2, all "+"=XOR in GF(2)), bottoming out at
/// `schoolbookClmul`. Fully overwrites `r`; `scratch` must hold ≥
/// karScratch(len) words.
///
/// `len` is a COMPTIME parameter. A ring's limb count is comptime, so the
/// whole recursion tree is too: each node length gets its own instantiation
/// with fixed loop bounds, and the `k < hi_len` tests below fold away. The
/// A1 M4 A/B measured this at a further 9-14% on every KEM operation, on top
/// of the leaf rewrite. Nothing about the order of operations changes, and
/// control flow still depends only on the public limb count.
fn clmulKar(comptime len: usize, r: *[2 * len]u64, a: *const [len]u64, b: *const [len]u64, scratch: []u64) void {
    if (comptime len <= karatsuba_base) {
        schoolbookClmul(len, r, a, b);
    } else {
        const half = (len + 1) / 2;
        const hi_len = len - half;
        const a_lo = a[0..half];
        const a_hi = a[half..len];
        const b_lo = b[0..half];
        const b_hi = b[half..len];

        const sum_a = scratch[0..half];
        const sum_b = scratch[half .. 2 * half];
        const z1 = scratch[2 * half .. 4 * half];
        const child = scratch[4 * half ..];

        // sum_a = a_lo XOR a_hi, sum_b = b_lo XOR b_hi (a_hi/b_hi zero-extended
        // to `half`, since hi_len ≤ half). All XOR — no carry in GF(2).
        for (0..half) |k| {
            sum_a[k] = a_lo[k] ^ (if (k < hi_len) a_hi[k] else 0);
            sum_b[k] = b_lo[k] ^ (if (k < hi_len) b_hi[k] else 0);
        }

        // z0 → r[0 .. 2·half], z2 → r[2·half .. 2·len] (adjacent, disjoint);
        // z1 → the scratch buffer. Children reuse the same tail `child` arena
        // (they run sequentially). z1's inputs (sum_a/sum_b) and output (z1)
        // are disjoint from `child`, so its recursion never clobbers them.
        clmulKar(half, r[0 .. 2 * half], a_lo, b_lo, child);
        clmulKar(hi_len, r[2 * half .. 2 * len], a_hi, b_hi, child);
        clmulKar(half, z1, sum_a, sum_b, child);

        // mid = z1 XOR z0 XOR z2, formed IN the z1 buffer while reading z0/z2
        // out of `r` — a separate read-then-write phase so the subsequent fold
        // into r[half..] cannot corrupt a z0/z2 limb still to be read.
        for (0..2 * half) |k| {
            z1[k] ^= r[k]; // z0
            if (k < 2 * hi_len) z1[k] ^= r[2 * half + k]; // z2
        }
        // Fold mid into r at word offset `half` (each r[half+k] written once,
        // no r read here — no overlap hazard with the phase above).
        for (0..2 * half) |k| r[half + k] ^= z1[k];
    }
}

/// Whether the ring multiply's top level is Toom-3 (`clmulToom3`) instead of
/// Karatsuba.
const toom3_on = true;

/// GF(2)[X] product r[0..2·len] = a ⊗ b by ONE level of Toom-3 over
/// Karatsuba (O3 step 4, 2026-12-10), the top level of the authors'
/// `x86_64/avx256` `toom_3_mult`: five products of ~len/3 words instead of
/// Karatsuba's three of ~len/2, about a fifth fewer `pclmulqdq` for the
/// ring sizes here. The split variable is y = X^(64k), k = ceil(len/3),
/// a = a0 + a1·y + a2·y²; the evaluation points are 0, 1, w, w+1 and ∞ with
/// w = X^64, so every evaluation is word XORs and one- and two-word shifts,
/// and the interpolation (Bodrato's sequence for GF(2)[x], as the authors
/// run it) divides only by w (drop a word) and by w+1 (a running XOR over
/// words), both exact. Fixed trip counts from the public `len`; nothing
/// branches or indexes on operand values.
fn clmulToom3(comptime len: usize, r: *[2 * len]u64, a: *const [len]u64, b: *const [len]u64) void {
    const k = (len + 2) / 3;
    const top = len - 2 * k; // a2's length, 1..k
    comptime std.debug.assert(top >= 1 and top <= k);
    const m = k + 2; // the w and w+1 evaluations carry a2·w², two words more
    const pw = 2 * m; // every product padded to this many words

    // Evaluations, zero-extended to m words.
    var ea: [5][m]u64 = @splat(@splat(0));
    var eb: [5][m]u64 = @splat(@splat(0));
    evalToom3(len, k, m, a, &ea);
    evalToom3(len, k, m, b, &eb);

    // r0 = a0·b0, r1 = a(1)·b(1), r4 = a2·b2 at k words; r2 = a(w)·b(w),
    // r3 = a(w+1)·b(w+1) at m words. Every product zero-padded to pw.
    var p: [5][pw]u64 = @splat(@splat(0));
    var scratch: [karScratch(m)]u64 = undefined;
    inline for (.{ 0, 1, 4 }) |j| clmulKar(k, p[j][0 .. 2 * k], ea[j][0..k], eb[j][0..k], &scratch);
    inline for (.{ 2, 3 }) |j| clmulKar(m, &p[j], &ea[j], &eb[j], &scratch);

    // Interpolation (Bodrato, GF(2)[x], points 0, 1, w, w+1, ∞).
    const r0 = &p[0];
    const r1 = &p[1];
    const r2 = &p[2];
    const r3 = &p[3];
    const r4 = &p[4];
    for (0..pw) |i| r3[i] ^= r2[i]; // r3 = r3 + r2
    for (0..pw) |i| r1[i] ^= r0[i]; // r1 = r1 + r0
    // r2 = (r2 + r0) / w
    for (0..pw - 1) |i| r2[i] = r2[i + 1] ^ r0[i + 1];
    r2[pw - 1] = 0;
    // r2 = (r2 + r3 + r4·(w³ + 1)) / (w + 1)
    {
        var acc: u64 = 0;
        for (0..pw) |i| {
            const t = r2[i] ^ r3[i] ^ r4[i] ^ (if (i >= 3) r4[i - 3] else 0);
            acc ^= t;
            r2[i] = acc;
        }
    }
    // r3 = (r3 + r1) / (w·(w + 1))
    {
        var acc: u64 = 0;
        for (0..pw - 1) |i| {
            acc ^= r3[i + 1] ^ r1[i + 1];
            r3[i] = acc;
        }
        r3[pw - 1] = 0;
    }
    for (0..pw) |i| r1[i] ^= r4[i] ^ r2[i]; // r1 = r1 + r4 + r2
    for (0..pw) |i| r2[i] ^= r3[i]; // r2 = r2 + r3

    // Recomposition: r = r0 + r1·y + r2·y² + r3·y³ + r4·y⁴ (y = k words).
    // The exact product has 2·len words; every coefficient's padding past
    // that is zero, so the sum is cut at 2·len.
    @memset(r, 0);
    inline for (0..5) |j| {
        const off = j * k;
        const n_w = @min(pw, 2 * len - off);
        for (0..n_w) |i| r[off + i] ^= p[j][i];
    }
}

/// The five Toom-3 evaluations of `x` (len words, split at k): [0] = x0,
/// [1] = x0+x1+x2, [2] = x0 + x1·w + x2·w², [3] = x(w+1) = [2] + x1 + x2,
/// [4] = x2; w = X^64, so ·w is a one-word shift. `out` is zero on entry.
fn evalToom3(comptime len: usize, comptime k: usize, comptime m: usize, x: *const [len]u64, out: *[5][m]u64) void {
    const top = len - 2 * k;
    const x0 = x[0..k];
    const x1 = x[k .. 2 * k];
    const x2 = x[2 * k .. len];
    for (0..k) |i| {
        out[0][i] = x0[i];
        out[1][i] = x0[i] ^ x1[i];
        out[2][i] = x0[i];
    }
    for (0..top) |i| {
        out[1][i] ^= x2[i];
        out[4][i] = x2[i];
    }
    for (0..k) |i| out[2][i + 1] ^= x1[i];
    for (0..top) |i| out[2][i + 2] ^= x2[i];
    for (0..m) |i| out[3][i] = out[2][i];
    for (0..k) |i| out[3][i] ^= x1[i];
    for (0..top) |i| out[3][i] ^= x2[i];
}

/// The ring R = F2[X]/(X^n-1), specialized to one HQC parameter set's n.
/// `Elem` is a fixed-size bit-packed vector: `words = ceil(n/64)` u64s,
/// LSB-first within each word (bit i of the vector = bit (i mod 64) of
/// word (i / 64)), with any bits beyond position n-1 in the last word
/// always kept zero (the "canonical" invariant every function here
/// maintains and, for `add`/`mul`, assumes of its inputs).
pub fn Ring(comptime n: u32) type {
    // n % 64 == 0 makes `top_mask` 0 (maskTop would clear the whole top word).
    comptime if (n % 64 == 0) @compileError("hqc.gf2x: Ring needs n % 64 != 0");
    return struct {
        pub const bit_len = n;
        pub const bit_range_msg = "hqc.gf2x: bit position out of range (>= n)";
        pub const to_bytes_msg = "hqc.gf2x: toBytes output shorter than n_bytes";
        pub const words = (n + 63) / 64;
        pub const n_bytes = (n + 7) / 8;
        /// Mask for the top (partially-used) word: keeps only bits
        /// [0, n mod 64) of word `words-1`. For every real HQC parameter
        /// set n is prime (hence n mod 64 != 0), so this is always a
        /// proper partial-word mask — see params.zig's module doc.
        const top_bits: u6 = @intCast(n % 64);
        const top_mask: u64 = (@as(u64, 1) << top_bits) - 1;

        pub const Elem = [words]u64;
        pub const zero: Elem = @as([words]u64, @splat(0));

        /// Zero every bit at position >= n (enforces the canonical
        /// invariant after a raw fill, e.g. from PRNG output).
        pub fn maskTop(v: *Elem) void {
            v[words - 1] &= top_mask;
        }

        /// Set bit `pos` (0 <= pos < n); any other `pos` is a checked panic
        /// in every optimize mode (it used to write past `v` in ReleaseFast).
        pub fn setBit(v: *Elem, pos: u32) void {
            if (pos >= n) @panic(bit_range_msg);
            v[pos / 64] |= @as(u64, 1) << @intCast(pos % 64);
        }

        /// Read bit `pos` (0 <= pos < n); any other `pos` is a checked panic.
        pub fn getBit(v: Elem, pos: u32) u1 {
            if (pos >= n) @panic(bit_range_msg);
            return @intCast((v[pos / 64] >> @intCast(pos % 64)) & 1);
        }

        /// a XOR b (= a + b in F2[X]).
        pub fn add(a: Elem, b: Elem) Elem {
            var out: Elem = undefined;
            for (&out, a, b) |*o, x, y| o.* = x ^ y;
            return out;
        }

        /// Hamming weight (number of set bits), assuming `a` is
        /// canonical (bits >= n already zero — true of every value this
        /// module produces).
        pub fn weight(a: Elem) u32 {
            var w: u32 = 0;
            for (a) |word| w += @popCount(word);
            return w;
        }

        /// Deserialize exactly `n_bytes` bytes (LSB-first, see module doc) into
        /// a canonical Elem.
        ///
        /// The parameter is a POINTER TO A FIXED-SIZE ARRAY, not a slice, so the
        /// length precondition is discharged by the type. It was a slice with a
        /// `std.debug.assert(bytes.len >= n_bytes)` previously, and this is
        /// a public entry point (`hqc.gf2x` is re-exported from `root.zig`):
        /// `std.debug.assert` is compiled out in ReleaseFast and ReleaseSmall, so
        /// a caller passing a short slice got an out-of-bounds read in exactly the
        /// build modes a consumer ships. Making it unrepresentable beats checking
        /// for it, and costs nothing at runtime.
        pub fn fromBytes(bytes: *const [n_bytes]u8) Elem {
            var out: Elem = zero;
            const dst = std.mem.sliceAsBytes(out[0..]);
            @memcpy(dst[0..n_bytes], bytes[0..n_bytes]);
            maskTop(&out);
            return out;
        }

        /// Serialize to exactly n_bytes bytes (LSB-first, see module
        /// doc). `out.len` must be >= n_bytes; a shorter `out` is a checked
        /// panic in every optimize mode (the `@memcpy` slice was unchecked in
        /// ReleaseFast: an out-of-bounds write).
        pub fn toBytes(a: Elem, out: []u8) void {
            if (out.len < n_bytes) @panic(to_bytes_msg);
            const src = std.mem.sliceAsBytes(a[0..]);
            @memcpy(out[0..n_bytes], src[0..n_bytes]);
        }

        /// Zero every bit at position >= n1n2 (spec §3.5's `Truncate`:
        /// "discards the n' most-significant bits, keeps the n' least
        /// significant" — here n' = n1n2, applied to a full n-bit Elem).
        /// Matches the reference's `vect_truncate` word-for-word. Total: a
        /// `n1n2 >= n` keeps every bit (an `Elem` is canonical, bits >= n are
        /// zero), where it used to index past `v` in ReleaseFast.
        pub fn truncate(v: *Elem, n1n2: u32) void {
            if (n1n2 >= n) return;
            const full_words = n1n2 / 64;
            const rem_bits = n1n2 % 64;
            var start = full_words;
            if (rem_bits != 0) {
                const mask: u64 = (@as(u64, 1) << @intCast(rem_bits)) - 1;
                v[full_words] &= mask;
                start += 1;
            }
            for (v[start..words]) |*w| w.* = 0;
        }

        // ── multiplication ──────────────────────────────────────────

        // Wide enough to hold every bit position a shifted copy of `b`
        // can reach: max shift is n-1, b spans n-1 more bits, so the
        // highest possible set bit is at position (n-1)+(n-1) = 2n-2,
        // requiring ceil((2n-1)/64) words; `2*words` is always >= that.
        const ext_words = 2 * words;

        /// XOR (b << shift), AND-masked by `mask` (0 or all-ones — the
        /// caller's constant-time bit-select), into `acc` (length
        /// ext_words). No branch on `mask`'s value.
        fn shiftMaskXorInto(acc: *[ext_words]u64, b: Elem, shift: u32, mask: u64) void {
            const word_shift = shift / 64;
            const bit_shift: u6 = @intCast(shift % 64);
            if (bit_shift == 0) {
                for (b, 0..) |w, idx| acc[idx + word_shift] ^= w & mask;
            } else {
                var carry: u64 = 0;
                for (b, 0..) |w, idx| {
                    const mw = w & mask;
                    acc[idx + word_shift] ^= (mw << bit_shift) | carry;
                    carry = mw >> @intCast(64 - @as(u32, bit_shift));
                }
                acc[words + word_shift] ^= carry;
            }
        }

        /// Scratch words the Karatsuba multiply needs for this ring's
        /// `words`-limb operands (comptime; ~4·words, small — e.g. 3596
        /// u64 for hqc-256's words=901).
        const scratch_words = karScratch(words);

        /// Fold a full carryless product `acc` (bits [0, 2n-2]) mod
        /// (X^n - 1) into a canonical Elem: bit position p >= n maps to bit
        /// (p - n) since X^n = 1 in this ring, i.e. the high half of `acc`
        /// (bits [n, 2n-2]) gets XORed into the low half, shifted right by
        /// `n` bits. This folds a whole `u64` word per loop step instead of
        /// one bit (A1 audit finding M3: the bit-at-a-time version this
        /// replaced cost 12-22% of every ring multiply). `n` is a public,
        /// comptime parameter (never secret), and the shift amount and loop
        /// trip count depend only on it — same control-flow shape as the
        /// bit-loop it replaces, just wider per step, so no new
        /// data-dependent branch or memory-access pattern is introduced (see
        /// module doc's constant-time note; `reduceProductBitwiseRef` below
        /// pins bit-for-bit equivalence with the original definition).
        /// Shared by both the portable and the CLMUL multiply.
        fn reduceProduct(acc: *const [ext_words]u64) Elem {
            const word_shift = n / 64;
            const bit_shift: u6 = @intCast(n % 64);
            var out: Elem = undefined;
            if (bit_shift == 0) {
                for (0..words) |k| out[k] = acc[k] ^ acc[word_shift + k];
            } else {
                const inv_shift: u6 = @intCast(64 - @as(u32, bit_shift));
                for (0..words) |k| {
                    const idx = word_shift + k;
                    out[k] = acc[k] ^ (acc[idx] >> bit_shift) ^ (acc[idx + 1] << inv_shift);
                }
            }
            maskTop(&out);
            return out;
        }

        /// Reference oracle for `reduceProduct`: the original bit-at-a-time
        /// fold (audit M3's baseline), kept ONLY so the word-batched
        /// production fold above can be pinned against the spec's literal
        /// definition instead of against itself. Not on any production path.
        fn reduceProductBitwiseRef(acc_in: [ext_words]u64) Elem {
            var acc = acc_in;
            var p: u32 = n;
            while (p <= 2 * n - 2) : (p += 1) {
                const bit = (acc[p / 64] >> @intCast(p % 64)) & 1;
                const dst = p - n;
                acc[dst / 64] ^= bit << @intCast(dst % 64);
            }
            var out: Elem = undefined;
            @memcpy(out[0..], acc[0..words]);
            maskTop(&out);
            return out;
        }

        /// Portable ring product a*b in R = F2[X]/(X^n-1) (spec §2.1).
        /// Iterates over every bit position of `a` (not just the set ones
        /// — see module doc's constant-time note), accumulating a masked,
        /// shifted copy of `b` into a double-width buffer, then folds mod
        /// (X^n - 1). This is the always-available fallback AND the oracle
        /// the CLMUL path's differential test is pinned against.
        pub fn mulPortable(a: Elem, b: Elem) Elem {
            var acc: [ext_words]u64 = @as([ext_words]u64, @splat(0));
            for (0..n) |i| {
                const bit: u64 = (a[i / 64] >> @intCast(i % 64)) & 1;
                const mask: u64 = 0 -% bit; // all-ones if bit=1, else 0
                shiftMaskXorInto(&acc, b, @intCast(i), mask);
            }
            return reduceProduct(&acc);
        }

        /// Ring product a*b via the CLMUL + Karatsuba carryless multiply
        /// (`clmulKar`) followed by the mod-(X^n-1) fold. Bit-for-bit equal
        /// to `mulPortable`. Only referenced when `clmul_emittable`, so its
        /// `pclmulqdq` asm is never analyzed on a non-x86 target. The caller
        /// must have checked `clmulAvailable()`.
        pub fn mulClmul(a: Elem, b: Elem) Elem {
            var acc: [ext_words]u64 = undefined; // fully written by the multiply
            if (comptime toom3_on) {
                clmulToom3(words, &acc, &a, &b);
            } else {
                var scratch: [scratch_words]u64 = undefined;
                clmulKar(words, &acc, &a, &b, &scratch);
            }
            return reduceProduct(&acc);
        }

        /// Ring product a*b in R = F2[X]/(X^n-1) (spec §2.1). Dispatches to
        /// the `pclmulqdq`+Karatsuba path where available, else the
        /// portable schoolbook multiply — same result on every input.
        pub fn mul(a: Elem, b: Elem) Elem {
            if (comptime clmul_static) return mulClmul(a, b);
            if (comptime clmul_emittable) {
                if (clmulAvailable()) return mulClmul(a, b);
            }
            return mulPortable(a, b);
        }
    };
}

// ── tests: algebraic identities (no official gf2x KAT is published — the
// reference ships no isolated multiply test vectors, only full KEM KATs
// that require the Part-2/3 decoder; see SPEC.md) ────────────────────────

const R128 = Ring(params.hqc128.n);
const R192 = Ring(params.hqc192.n);
const R256 = Ring(params.hqc256.n);

fn monomial(comptime R: type, i: u32) R.Elem {
    var v = R.zero;
    R.setBit(&v, i);
    return v;
}

fn testMonomialWraparound(comptime R: type) !void {
    const t = std.testing;
    // X^i * X^j = X^{(i+j) mod n}: exact, hand-verifiable "known vector"
    // multiplication, including the wraparound case that exercises the
    // mod-(X^n-1) reduction fold.
    const cases = [_][2]u32{
        .{ 0, 0 },                         .{ 0, 5 },                             .{ 1, 1 }, .{ R.bit_len - 1, 1 },
        .{ R.bit_len - 1, R.bit_len - 1 }, .{ R.bit_len / 2, R.bit_len / 2 + 3 },
    };
    for (cases) |c| {
        const got = R.mul(monomial(R, c[0]), monomial(R, c[1]));
        const want = monomial(R, (c[0] + c[1]) % R.bit_len);
        try t.expectEqualSlices(u64, &want, &got);
    }
}

fn testIdentityElement(comptime R: type, seed: u64) !void {
    const t = std.testing;
    var rng = std.Random.DefaultPrng.init(seed);
    var a: R.Elem = undefined;
    for (&a) |*w| w.* = rng.random().int(u64);
    R.maskTop(&a);
    const one = monomial(R, 0);
    try t.expectEqualSlices(u64, &a, &R.mul(a, one));
}

fn testCommutativity(comptime R: type, seed: u64) !void {
    const t = std.testing;
    var rng = std.Random.DefaultPrng.init(seed);
    var a: R.Elem = undefined;
    var b: R.Elem = undefined;
    for (&a) |*w| w.* = rng.random().int(u64);
    for (&b) |*w| w.* = rng.random().int(u64);
    R.maskTop(&a);
    R.maskTop(&b);
    try t.expectEqualSlices(u64, &R.mul(a, b), &R.mul(b, a));
}

fn testDistributivity(comptime R: type, seed: u64) !void {
    const t = std.testing;
    var rng = std.Random.DefaultPrng.init(seed);
    var a: R.Elem = undefined;
    var b: R.Elem = undefined;
    var c: R.Elem = undefined;
    for (&a) |*w| w.* = rng.random().int(u64);
    for (&b) |*w| w.* = rng.random().int(u64);
    for (&c) |*w| w.* = rng.random().int(u64);
    R.maskTop(&a);
    R.maskTop(&b);
    R.maskTop(&c);
    const lhs = R.mul(a, R.add(b, c));
    const rhs = R.add(R.mul(a, b), R.mul(a, c));
    try t.expectEqualSlices(u64, &lhs, &rhs);
}

/// Differential: the CLMUL+Karatsuba product must equal the schoolbook
/// oracle bit-for-bit on random inputs. When the CLMUL path is active on
/// this host (it is, x86_64+pclmul) this exercises the `pclmulqdq` asm and
/// the full Karatsuba recursion against the proven `mulPortable`; on a
/// target without CLMUL it comptime-skips (the two are the same code, and
/// `mulClmul`'s asm must not be analyzed).
fn testClmulDifferential(comptime R: type, seed: u64) !void {
    if (comptime !clmul_emittable) return;
    if (!clmulAvailable()) return;
    const t = std.testing;
    var rng = std.Random.DefaultPrng.init(seed);
    const random = rng.random();
    for (0..64) |_| {
        var a: R.Elem = undefined;
        var b: R.Elem = undefined;
        for (&a) |*w| w.* = random.int(u64);
        for (&b) |*w| w.* = random.int(u64);
        R.maskTop(&a);
        R.maskTop(&b);
        try t.expectEqualSlices(u64, &R.mulPortable(a, b), &R.mulClmul(a, b));
    }
    // Also pin edge operands (all-zero, single monomials, all-ones-canonical).
    const zero = R.zero;
    try t.expectEqualSlices(u64, &R.mulPortable(zero, zero), &R.mulClmul(zero, zero));
    var full: R.Elem = @as([R.words]u64, @splat(~@as(u64, 0)));
    R.maskTop(&full);
    try t.expectEqualSlices(u64, &R.mulPortable(full, full), &R.mulClmul(full, full));
}

/// Bit-at-a-time carryless limb product r = a ⊗ b (r.len == 2·a.len), test
/// only. It shares nothing with the CLMUL or Karatsuba code, not even the limb
/// layout of a partial product, so it can pin `clmulKar` at lengths no ring
/// uses.
fn clmulBitwiseRef(r: []u64, a: []const u64, b: []const u64) void {
    @memset(r, 0);
    for (0..a.len * 64) |i| {
        if (((a[i / 64] >> @intCast(i % 64)) & 1) == 1) {
            const ws = i / 64;
            const bs: u6 = @intCast(i % 64);
            for (b, 0..) |w, j| {
                r[ws + j] ^= w << bs;
                if (bs != 0) r[ws + j + 1] ^= w >> @intCast(64 - @as(u32, bs));
            }
        }
    }
}

/// Differential (A1 finding M4): `clmulKar` at one comptime length against
/// `clmulBitwiseRef`. The output buffer is pre-filled with random junk on
/// every trial. The leaf no longer zeroes it, so any output word it stopped
/// writing would keep that junk and fail. Scratch is re-randomised too.
fn testKaratsubaLength(comptime len: usize, random: std.Random, trials: usize) !void {
    if (comptime !clmul_emittable) return;
    if (!clmulAvailable()) return;
    const t = std.testing;
    var a: [len]u64 = undefined;
    var b: [len]u64 = undefined;
    var want: [2 * len]u64 = undefined;
    var got: [2 * len]u64 = undefined;
    var scratch: [karScratch(len)]u64 = undefined;
    for (0..trials) |trial| {
        switch (trial) {
            0 => {
                @memset(&a, 0);
                @memset(&b, 0);
            },
            1 => {
                @memset(&a, ~@as(u64, 0));
                @memset(&b, ~@as(u64, 0));
            },
            2 => {
                @memset(&a, 0);
                @memset(&b, 0);
                a[len - 1] = 1 << 63;
                b[len - 1] = 1 << 63;
            },
            3 => {
                @memset(&a, 0x5555555555555555);
                @memset(&b, 0xaaaaaaaaaaaaaaaa);
            },
            else => {
                for (&a) |*w| w.* = random.int(u64);
                for (&b) |*w| w.* = random.int(u64);
            },
        }
        for (&got) |*w| w.* = random.int(u64);
        for (&scratch) |*w| w.* = random.int(u64);
        clmulKar(len, &got, &a, &b, &scratch);
        clmulBitwiseRef(&want, &a, &b);
        try t.expectEqualSlices(u64, &want, &got);
    }
}

test "hqc ring: Karatsuba+CLMUL limb product == bit-at-a-time reference at every split shape (M4 differential)" {
    var rng = std.Random.DefaultPrng.init(0x4d34);
    const random = rng.random();
    // 1..8 are bare leaves; 9..33 cover one and two levels of recursion,
    // odd splits (hi_len < half) included; the three ring sizes are what ships.
    inline for (1..34) |len| try testKaratsubaLength(len, random, 12);
    try testKaratsubaLength(R128.words, random, 6);
    try testKaratsubaLength(R192.words, random, 5);
    try testKaratsubaLength(R256.words, random, 5);
}

fn testToom3Length(comptime len: usize, random: std.Random, trials: usize) !void {
    if (comptime !clmul_emittable) return;
    if (!clmulAvailable()) return;
    var a: [len]u64 = undefined;
    var b: [len]u64 = undefined;
    var want: [2 * len]u64 = undefined;
    var got: [2 * len]u64 = undefined;
    for (0..trials) |trial| {
        for (&a, &b, 0..) |*x, *y, i| switch (trial) {
            0 => {
                x.* = ~@as(u64, 0);
                y.* = ~@as(u64, 0);
            },
            // only the top word: the a2·b2 corner and the w² shift
            1 => {
                x.* = if (i == len - 1) 1 << 63 else 0;
                y.* = if (i == len - 1) ~@as(u64, 0) else 0;
            },
            else => {
                x.* = random.int(u64);
                y.* = random.int(u64);
            },
        };
        for (&got) |*w| w.* = random.int(u64);
        clmulToom3(len, &got, &a, &b);
        clmulBitwiseRef(&want, &a, &b);
        try std.testing.expectEqualSlices(u64, &want, &got);
    }
}

test "hqc ring: Toom-3 over Karatsuba == bit-at-a-time reference, every len mod 3 and the ring sizes" {
    var rng = std.Random.DefaultPrng.init(0x7003);
    const random = rng.random();
    inline for (5..61) |len| try testToom3Length(len, random, 6); // 4 has no third piece
    try testToom3Length(R128.words, random, 4);
    try testToom3Length(R192.words, random, 3);
    try testToom3Length(R256.words, random, 3);
}

test "hqc ring: CLMUL+Karatsuba multiply == schoolbook oracle (differential)" {
    try testClmulDifferential(R128, 101);
    try testClmulDifferential(R192, 102);
    try testClmulDifferential(R256, 103);
}

test "run-time CLMUL detection agrees with the kernel's CPU flags (first call and cached)" {
    // `cpuidPclmul` / `clmulAvailable` are what a baseline x86_64 build
    // dispatches `mul` on; both multiplies give the same product, so only this
    // reading of the bit tells a wrong answer. /proc/cpuinfo is the kernel's own
    // reading of the same CPUID bit (same oracle as the crc32 module's test).
    if (builtin.os.tag != .linux or builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    // Raw read: a procfs file reports size 0, and the first CPU's `flags` line is all that is needed.
    const raw = std.os.linux.open("/proc/cpuinfo", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (std.os.linux.errno(raw) != .SUCCESS) return error.SkipZigTest;
    const fd: i32 = @intCast(raw);
    defer _ = std.os.linux.close(fd);
    var buf: [16384]u8 = undefined;
    const got = std.os.linux.read(fd, &buf, buf.len);
    if (std.os.linux.errno(got) != .SUCCESS or got == 0) return error.SkipZigTest;
    const text = buf[0..got];
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "flags")) continue;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        var has = false;
        var toks = std.mem.tokenizeAny(u8, line[colon + 1 ..], " \t");
        while (toks.next()) |t| {
            if (std.mem.eql(u8, t, "pclmulqdq")) has = true;
        }
        try std.testing.expectEqual(has, cpuidPclmul());
        try std.testing.expectEqual(has, clmulAvailable()); // may be the first call (cache empty)
        try std.testing.expectEqual(has, clmulAvailable()); // the cached answer
        return;
    }
    return error.SkipZigTest;
}

/// Differential (A1 finding M3): the word-batched `reduceProduct` must fold
/// every extended accumulator identically to `reduceProductBitwiseRef`, the
/// original bit-at-a-time definition. Random accumulators plus the two
/// extremes (all-zero, every meaningful bit set) with bits beyond position
/// 2n-2 forced to zero -- the invariant a real carryless product always
/// satisfies (see `reduceProduct`'s own doc comment) and which the
/// word-batched fold relies on to treat "the rest of the high half" as
/// already-zero padding.
fn testReduceProductDifferential(comptime R: type, seed: u64) !void {
    const t = std.testing;
    var rng = std.Random.DefaultPrng.init(seed);
    const random = rng.random();
    const ew = 2 * R.words;

    const zeroAboveMeaningful = struct {
        fn call(acc: *[ew]u64) void {
            var p: u32 = 2 * R.bit_len - 1;
            const total_bits = ew * 64;
            while (p < total_bits) : (p += 1) {
                acc[p / 64] &= ~(@as(u64, 1) << @intCast(p % 64));
            }
        }
    }.call;

    for (0..48) |_| {
        var acc: [ew]u64 = undefined;
        for (&acc) |*w| w.* = random.int(u64);
        zeroAboveMeaningful(&acc);
        const want = R.reduceProductBitwiseRef(acc);
        const got = R.reduceProduct(&acc);
        try t.expectEqualSlices(u64, &want, &got);
    }

    var full: [ew]u64 = @as([ew]u64, @splat(~@as(u64, 0)));
    zeroAboveMeaningful(&full);
    try t.expectEqualSlices(u64, &R.reduceProductBitwiseRef(full), &R.reduceProduct(&full));

    const z: [ew]u64 = @as([ew]u64, @splat(0));
    try t.expectEqualSlices(u64, &R.reduceProductBitwiseRef(z), &R.reduceProduct(&z));
}

test "hqc ring: word-batched reduceProduct == bit-at-a-time reference (M3 differential)" {
    try testReduceProductDifferential(R128, 201);
    try testReduceProductDifferential(R192, 202);
    try testReduceProductDifferential(R256, 203);
}

test "hqc-128 ring: monomial wraparound (hand-verified X^i*X^j)" {
    try testMonomialWraparound(R128);
}
test "hqc-128 ring: multiplicative identity" {
    try testIdentityElement(R128, 1);
}
test "hqc-128 ring: commutativity" {
    try testCommutativity(R128, 2);
}
test "hqc-128 ring: distributivity" {
    try testDistributivity(R128, 3);
}

test "hqc-192 ring: monomial wraparound" {
    try testMonomialWraparound(R192);
}
test "hqc-192 ring: commutativity" {
    try testCommutativity(R192, 4);
}

test "hqc-256 ring: monomial wraparound" {
    try testMonomialWraparound(R256);
}
test "hqc-256 ring: commutativity" {
    try testCommutativity(R256, 5);
}

test "weight bound: weight(a*b) <= weight(a)*weight(b)" {
    const t = std.testing;
    var rng = std.Random.DefaultPrng.init(42);
    const random = rng.random();
    // Sparse-ish random vectors; the product's weight can only shrink
    // from collisions during reduction/accumulation, never exceed the
    // naive upper bound.
    var a = R128.zero;
    var b = R128.zero;
    var wa: u32 = 0;
    var wb: u32 = 0;
    while (wa < 20) : (wa += 1) R128.setBit(&a, random.uintLessThan(u32, R128.bit_len));
    while (wb < 20) : (wb += 1) R128.setBit(&b, random.uintLessThan(u32, R128.bit_len));
    const prod = R128.mul(a, b);
    try t.expect(R128.weight(prod) <= R128.weight(a) * R128.weight(b));
}

test "fromBytes/toBytes round-trip and LSB-first bit convention" {
    const t = std.testing;
    // Byte 0x01 -> bit 0 set (LSB-first), matching spec §2.1's "index 0
    // is the least-significant bit".
    var bytes = @as([R128.n_bytes]u8, @splat(0));
    bytes[0] = 0x01;
    const v = R128.fromBytes(&bytes);
    try t.expectEqual(@as(u1, 1), R128.getBit(v, 0));
    try t.expectEqual(@as(u1, 0), R128.getBit(v, 1));

    var rng = std.Random.DefaultPrng.init(7);
    var raw = @as([R128.n_bytes]u8, @splat(0));
    rng.random().bytes(&raw);
    const parsed = R128.fromBytes(&raw);
    var out = @as([R128.n_bytes]u8, @splat(0));
    R128.toBytes(parsed, &out);
    // Top bits beyond n get masked on the way in, so re-encode must equal
    // the masked value, not necessarily the raw random bytes verbatim.
    const reparsed = R128.fromBytes(&out);
    try t.expectEqualSlices(u64, &parsed, &reparsed);
}

test "fromBytes zeroes bits >= n even when the raw source bytes have them set (L1)" {
    const t = std.testing;
    // Audit A1 finding `hqc` L1: `maskTop` inside `fromBytes` had no
    // discriminating test. The round-trip test above compares `parsed`
    // against `reparsed` (itself re-derived FROM `parsed`'s own masked
    // bytes), so a mutant that deletes the `maskTop` call still passes it:
    // both sides already lack the same masked bits, so the round-trip just
    // carries whatever was in bits >= n straight through unchanged. This
    // test asserts the canonical invariant directly against a RAW byte
    // source with every bit set, including the ones beyond n.
    const raw = @as([R128.n_bytes]u8, @splat(0xFF));
    const v = R128.fromBytes(&raw);
    var i: u32 = R128.bit_len;
    while (i < R128.words * 64) : (i += 1) {
        const bit = (v[i / 64] >> @intCast(i % 64)) & 1;
        try t.expectEqual(@as(u64, 0), bit);
    }
}

test "truncate zeroes bits >= n1n2, keeps bits below" {
    const t = std.testing;
    const P = params.hqc128;
    var v = R128.zero;
    R128.setBit(&v, P.n1n2() - 1); // last kept bit
    R128.setBit(&v, P.n1n2()); // first discarded bit
    R128.setBit(&v, P.n - 1); // last discarded bit
    R128.truncate(&v, P.n1n2());
    try t.expectEqual(@as(u1, 1), R128.getBit(v, P.n1n2() - 1));
    try t.expectEqual(@as(u1, 0), R128.getBit(v, P.n1n2()));
    try t.expectEqual(@as(u1, 0), R128.getBit(v, P.n - 1));
}

test "weight counts every set bit of every word" {
    const t = std.testing;
    try t.expectEqual(@as(u32, 0), R128.weight(R128.zero));
    var v = R128.zero;
    R128.setBit(&v, 0);
    R128.setBit(&v, 63);
    R128.setBit(&v, 64);
    R128.setBit(&v, params.hqc128.n - 1);
    try t.expectEqual(@as(u32, 4), R128.weight(v));
    var full: R192.Elem = @as([R192.words]u64, @splat(~@as(u64, 0)));
    R192.maskTop(&full);
    try t.expectEqual(params.hqc192.n, R192.weight(full));
}

test "truncate at a bit count that is not a multiple of 64 keeps exactly the low bits (partial-word branch)" {
    // The three parameter sets all truncate at a multiple of 64, so only this test reaches the partial-word mask.
    const t = std.testing;
    inline for (.{ R128, R192, R256 }) |R| {
        for ([_]u32{ 1, 7, 63, 65, 100, 127, 129, R.bit_len - 1 }) |keep| {
            var full: R.Elem = @as([R.words]u64, @splat(~@as(u64, 0)));
            R.maskTop(&full);
            R.truncate(&full, keep);
            try t.expectEqual(keep, R.weight(full));
            var i: u32 = 0;
            while (i < R.bit_len) : (i += 1) {
                try t.expectEqual(@as(u1, @intFromBool(i < keep)), R.getBit(full, i));
            }
        }
        // At or beyond n nothing is cleared.
        var all: R.Elem = @as([R.words]u64, @splat(~@as(u64, 0)));
        R.maskTop(&all);
        R.truncate(&all, R.bit_len);
        try t.expectEqual(@as(u32, R.bit_len), R.weight(all));
    }
}
