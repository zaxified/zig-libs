// SPDX-License-Identifier: MIT
//! gf256 — GF(2^8), the finite field HQC's Part-2 Reed-Solomon layer is
//! built over (reference: `src/ref/gf.c`/`gf.h`).
//!
//! **Field representation**: elements are plain `u8` values interpreted as
//! polynomials over F2 of degree < 8 (bit i of the byte = coefficient of
//! x^i), reduced modulo the primitive polynomial `poly` below. This is the
//! reference's own representation (`gf_carryless_mul`/`gf_reduce` operate
//! on the same byte-as-polynomial convention), so every value here is
//! byte-identical to the reference's for the same mathematical element —
//! there is no repacking or basis change anywhere in this module.
//!
//! **`mul` follows the reference's algorithm, and it is not a style choice.**
//! The reference computes a*b via a carryless polynomial multiply followed by
//! a fixed-tap reduction (`gf_carryless_mul` + `gf_reduce`), and so does this
//! module. The textbook alternative multiplies via the `exp`/`log`
//! tables below (`exp[(log[a]+log[b]) mod 255]`), which is byte-exact too but
//! not constant-time, so it is not used for `mul`.
//!
//! ⛔⛔ **Byte-exact is not enough: a table multiply is not constant-time, and no
//! value test can notice.** `log[a]` indexes a 256-entry table with a SECRET byte, so
//! the cache line touched depends on the operand — the AES T-table class.
//! Under memcheck (`ctgrind_harness.zig`, `decaps`) the table form
//! reported `Use of uninitialised value` at the LOAD, a different and worse
//! kind than the `Conditional jump` the rest of this module can produce; it
//! would be the only secret-indexed lookup in the repository. The equivalence argument
//! below is about the VALUE the two algorithms compute; what differed was the
//! memory ACCESS PATTERN, which is invisible to every test that compares
//! outputs — including the exhaustive 65536-pair one this file now carries.
//!
//! ⚠ The tables stay, and every remaining index into them is PUBLIC:
//! `reedsolomon.zig:349`/`:734` index by a loop counter, and `:680`/`:683`
//! index by `gammas_sums`, which `computeFftBetas`/`computeSubsetSums` build
//! from compile-time constants alone — a runtime-computed constant table, not
//! ciphertext-derived. (Checked after a grep suggested otherwise; the
//! measurement had already said so by never flagging those lines.) They also
//! serve as the oracle for the exhaustive equivalence test.
//!
//! Cost, measured over 3+6 bench runs with disjoint spreads: **decaps +7.3%,
//! encaps +1.0%**. The old and new products are identical: **the same field
//! product**, because
//! GF(2^8) multiplication is uniquely determined by the field's
//! representation (same primitive polynomial `poly`, same generator
//! alpha=2 i.e. "x") — not by which algorithm computes it. This is
//! confirmed two independent ways in this file's tests: (1)
//! `generateTables` independently re-derives `exp`/`log` from `poly` via
//! the reference's own `gf_generate` recurrence (a different piece of the
//! reference than `gf_mul` itself) and checks the result matches the
//! transcribed tables exactly, byte-for-byte; (2) the field-axiom tests
//! (multiplicative inverse, associativity, distributivity over `add`)
//! only hold for the one true field product. This is the same
//! "simpler-but-provably-equivalent" tradeoff `gf2x.zig` made for its ring
//! `mul` (schoolbook convolution vs. the reference's Toom-Cook/Karatsuba +
//! `pclmul`) — see that file's module doc for the same reasoning applied
//! to the ambient ring instead of this field.
//!
//! **Why this needs no design judgment**: every operation here is a
//! closed-form, fully-specified finite-field primitive (table lookup or a
//! short fixed addition chain) — there is no open algorithmic problem to
//! solve, unlike the Reed-Solomon/Reed-Muller *decoders* (reedsolomon.zig
//! / reedmuller.zig) that consume this field.

const std = @import("std");

/// Primitive polynomial (reference: `PARAM_GF_POLY`, every HQC parameter
/// set's `parameters.h`; identical across hqc-128/192/256). Bit pattern
/// 0x11D = 0b1_0001_1101 = bits {8,4,3,2,0} set, i.e.
/// x^8 + x^4 + x^3 + x^2 + 1 (0x100 | 0x10 | 0x08 | 0x04 | 0x01 = 0x11D).
/// This matches `gf.h`'s own doc comment on `gf_exp`/`gf_log` ("Powers of
/// the root alpha of 1 + x^2 + x^3 + x^4 + x^8"). **Note**: `gf.c`'s
/// `gf_reduce` doc comment mislabels the same constant as
/// "x⁸ + x⁴ + x³ + x + 1" (missing the x^2 term) — an apparent typo in
/// that one comment in the reference itself; the bit decomposition above
/// and `gf.h`'s comment (and this module's `generateTables` KAT, which
/// reproduces the transcribed tables exactly using 0x11D) all agree, so
/// 0x11D with the x^2 term is what's actually implemented, here and in
/// the reference.
pub const poly: u16 = 0x11D;

/// Antilog table: `exp[i] = alpha^i` for `i` in `[0, 254]`, alpha = 2 (the
/// polynomial "x") being the field's chosen generator. `exp[255..257]`
/// repeat `exp[0..2]` (`alpha^255 = alpha^0 = 1`, etc.) — carried over
/// from the reference's `gf_exp[258]` even though nothing in THIS module
/// reads past index 254 (the reference's own `gf_mul` doesn't use this
/// table either; a *different*, unused-here reference multiplier,
/// `gf_lutmul.c`, is the one that wants the two extra guard entries).
/// Transcribed verbatim from `gf.h`.
pub const exp: [258]u16 = .{
    1,   2,   4,   8,   16,  32,  64,  128, 29,  58,  116, 232, 205, 135, 19,  38,  76,  152, 45,  90,  180, 117,
    234, 201, 143, 3,   6,   12,  24,  48,  96,  192, 157, 39,  78,  156, 37,  74,  148, 53,  106, 212, 181, 119,
    238, 193, 159, 35,  70,  140, 5,   10,  20,  40,  80,  160, 93,  186, 105, 210, 185, 111, 222, 161, 95,  190,
    97,  194, 153, 47,  94,  188, 101, 202, 137, 15,  30,  60,  120, 240, 253, 231, 211, 187, 107, 214, 177, 127,
    254, 225, 223, 163, 91,  182, 113, 226, 217, 175, 67,  134, 17,  34,  68,  136, 13,  26,  52,  104, 208, 189,
    103, 206, 129, 31,  62,  124, 248, 237, 199, 147, 59,  118, 236, 197, 151, 51,  102, 204, 133, 23,  46,  92,
    184, 109, 218, 169, 79,  158, 33,  66,  132, 21,  42,  84,  168, 77,  154, 41,  82,  164, 85,  170, 73,  146,
    57,  114, 228, 213, 183, 115, 230, 209, 191, 99,  198, 145, 63,  126, 252, 229, 215, 179, 123, 246, 241, 255,
    227, 219, 171, 75,  150, 49,  98,  196, 149, 55,  110, 220, 165, 87,  174, 65,  130, 25,  50,  100, 200, 141,
    7,   14,  28,  56,  112, 224, 221, 167, 83,  166, 81,  162, 89,  178, 121, 242, 249, 239, 195, 155, 43,  86,
    172, 69,  138, 9,   18,  36,  72,  144, 61,  122, 244, 245, 247, 243, 251, 235, 203, 139, 11,  22,  44,  88,
    176, 125, 250, 233, 207, 131, 27,  54,  108, 216, 173, 71,  142, 1,   2,   4,
};

/// Discrete-log table: `log[a] = i` such that `exp[i] == a`, for `a` in
/// `[1, 255]`. `log[0] := 0` by convention (0 has no logarithm; every
/// function below that could reach `a == 0` special-cases it explicitly
/// rather than trusting this placeholder). Transcribed verbatim from
/// `gf.h`'s `gf_log[256]`.
pub const log: [256]u16 = .{
    0,   0,   1,   25,  2,   50,  26,  198, 3,   223, 51,  238, 27,  104, 199, 75,  4,   100, 224, 14,  52,  141,
    239, 129, 28,  193, 105, 248, 200, 8,   76,  113, 5,   138, 101, 47,  225, 36,  15,  33,  53,  147, 142, 218,
    240, 18,  130, 69,  29,  181, 194, 125, 106, 39,  249, 185, 201, 154, 9,   120, 77,  228, 114, 166, 6,   191,
    139, 98,  102, 221, 48,  253, 226, 152, 37,  179, 16,  145, 34,  136, 54,  208, 148, 206, 143, 150, 219, 189,
    241, 210, 19,  92,  131, 56,  70,  64,  30,  66,  182, 163, 195, 72,  126, 110, 107, 58,  40,  84,  250, 133,
    186, 61,  202, 94,  155, 159, 10,  21,  121, 43,  78,  212, 229, 172, 115, 243, 167, 87,  7,   112, 192, 247,
    140, 128, 99,  13,  103, 74,  222, 237, 49,  197, 254, 24,  227, 165, 153, 119, 38,  184, 180, 124, 17,  68,
    146, 217, 35,  32,  137, 46,  55,  63,  209, 91,  149, 188, 207, 205, 144, 135, 151, 178, 220, 252, 190, 97,
    242, 86,  211, 171, 20,  42,  93,  158, 132, 60,  57,  83,  71,  109, 65,  162, 31,  45,  67,  216, 183, 123,
    164, 118, 196, 23,  73,  236, 127, 12,  111, 246, 108, 161, 59,  82,  41,  157, 85,  170, 251, 96,  134, 177,
    187, 204, 62,  90,  203, 89,  95,  176, 156, 169, 160, 81,  11,  245, 22,  235, 122, 117, 44,  215, 79,  174,
    213, 233, 230, 231, 173, 232, 116, 214, 244, 234, 168, 80,  88,  175,
};

/// a + b in GF(2^8) (= a XOR b; addition and subtraction coincide in
/// characteristic 2 — the reference has no separate `gf_add`, every call
/// site XORs directly, which is what every caller of this function does
/// too — this exists only for symmetry/readability with `mul`).
pub fn add(a: u8, b: u8) u8 {
    return a ^ b;
}

/// a * b in GF(2^8) by the reference's carryless multiply and fixed-tap
/// reduction, both under masks (no secret-indexed lookup) — see this file's
/// module doc.
///
/// Since 2026-12-10 (O3) as the authors' `x86_64/avx256` `gf_mul`: one
/// `pclmulqdq` where the CPU has it (the same comptime gate and cached
/// CPUID answer as `gf2x.Ring.mul`, a CPU property, not a secret), and the
/// reference's tap reduction `reduce` on every path instead of eight
/// masked single-bit folds. Same product: the exhaustive 65536-pair test.
pub fn mul(a: u8, b: u8) u8 {
    if (comptime clmul_emittable) {
        if (gf2x.clmulAvailable()) return reduce(clmul8(a, b));
    }
    return reduce(carrylessMul(a, b));
}

const builtin = @import("builtin");
const gf2x = @import("gf2x.zig");

/// `gf2x`'s gate, restated: the build can emit `pclmulqdq` (any x86_64
/// target under LLVM; the self-hosted backend only when the target has it).
const clmul_emittable = builtin.cpu.arch == .x86_64 and
    (builtin.zig_backend != .stage2_x86_64 or
        std.Target.x86.featureSetHas(builtin.cpu.features, .pclmul));

/// a·b over GF(2)[x], degree ≤ 14, by one `pclmulqdq` (fixed latency).
inline fn clmul8(a: u8, b: u8) u16 {
    const av: @Vector(2, u64) = .{ a, 0 };
    const bv: @Vector(2, u64) = .{ b, 0 };
    const rv: @Vector(2, u64) = asm (
        \\ pclmulqdq $0, %[b], %[r]
        : [r] "=x" (-> @Vector(2, u64)),
        : [a] "0" (av),
          [b] "x" (bv),
    );
    return @truncate(rv[0]);
}

/// a·b over GF(2)[x] portably: eight masked shift-and-xor steps. `0 -% bit`
/// is 0 or 0xFFFF, so both arms of "add this shifted copy or don't" always
/// execute.
inline fn carrylessMul(a: u8, b: u8) u16 {
    var acc: u16 = 0;
    const av: u16 = a;
    inline for (0..8) |i| {
        const bit: u16 = (@as(u16, b) >> i) & 1;
        acc ^= (av << i) & (0 -% bit);
    }
    return acc;
}

/// x mod `poly` for deg(x) ≤ 14 (the reference's `gf_reduce`): x^8 ≡
/// x^4 + x^3 + x^2 + 1, so the bits above 7 (`hi`) fold back as
/// hi ⊕ hi·x^2 ⊕ hi·x^3 ⊕ hi·x^4. Twice: after the first fold the degree is
/// at most 10, after the second at most 7. Shifts and XORs only.
inline fn reduce(x0: u16) u8 {
    var x = x0;
    inline for (0..2) |_| {
        const hi = x >> 8;
        x = (x & 0xff) ^ hi ^ (hi << 2) ^ (hi << 3) ^ (hi << 4);
    }
    return @truncate(x);
}

/// a^2 in GF(2^8) (reference: `gf_square`, a bit-doubling-then-reduce
/// shortcut not needed here — `mul(a, a)` is the same value).
pub fn square(a: u8) u8 {
    return mul(a, a);
}

/// Multiplicative inverse of `a` in GF(2^8)\{0}: `inverse(a) * a == 1`.
/// `inverse(0) == 0` by convention, matching the reference's addition-
/// chain `gf_inverse(0)` (which mechanically evaluates to 0 — 0 has no
/// true inverse, and every call site in the RS decoder that could reach
/// `a == 0` is expected to mask the result out via the surrounding
/// constant-time selection rather than rely on this value being
/// meaningful — see reedsolomon.zig's `decode` doc contract).
pub fn inverse(a: u8) u8 {
    // a^254, by square-and-multiply over a COMPILE-TIME exponent: the six
    // `r = r^2 * a` steps take r from a^1 through a^127, and the final squaring
    // gives a^254 = a^-1. Every step is `mul`, so this inherits its
    // branch-free, table-free shape, and `inverse(0) == 0` still falls out
    // mechanically (every product of 0 is 0) as the doc above promises.
    var r = a;
    inline for (0..6) |_| {
        r = mul(mul(r, r), a);
    }
    return mul(r, r);
}

// ── tests ──────────────────────────────────────────────────────────────

test "mul/inverse are byte-exact against the exp/log tables (all 65536 pairs)" {
    // The tables stay in this file (reedsolomon.zig indexes them at PUBLIC
    // positions), so the algorithm `mul` used previously is still
    // available as an oracle. This is the direct equivalence proof for the
    // switch to a carryless multiply: same field, same product, for every
    // input pair — not a sample, and not an appeal to the field axioms.
    const t = std.testing;
    for (0..256) |ai| {
        const a: u8 = @intCast(ai);
        for (0..256) |bi| {
            const b: u8 = @intCast(bi);
            const want: u8 = if (a == 0 or b == 0) 0 else blk: {
                var sm: u16 = log[a] + log[b];
                if (sm >= 255) sm -= 255;
                break :blk @intCast(exp[sm]);
            };
            try t.expectEqual(want, mul(a, b));
        }
        const want_inv: u8 = if (a == 0) 0 else @intCast(exp[(510 - log[a]) % 255]);
        try t.expectEqual(want_inv, inverse(a));
    }
}

test "exp/log round-trip (table self-consistency)" {
    const t = std.testing;
    for (1..256) |a| {
        try t.expectEqual(@as(u16, @intCast(a)), exp[log[a]]);
    }
    for (0..255) |i| {
        try t.expectEqual(@as(u16, @intCast(i)), log[exp[i]]);
    }
}

/// Independent re-derivation of `exp`/`log` from `poly` alone, mirroring
/// the reference's `gf_generate` (`gf.c`) — NOT called by `mul`/`inverse`
/// above (those use the transcribed tables directly), only by the test
/// below, as a from-scratch cross-check that the transcribed tables
/// really are `poly`'s exp/log tables and not a transcription slip.
fn generateTables() struct { exp: [258]u16, log: [256]u16 } {
    var e: [258]u16 = @as([258]u16, @splat(0));
    var l: [256]u16 = @as([256]u16, @splat(0));
    var elt: u16 = 1;
    for (0..255) |i| {
        e[i] = elt;
        l[elt] = @intCast(i);
        elt <<= 1; // multiply by alpha=2, i.e. by "x": a left shift by 1
        if (elt >= 256) elt ^= poly; // reduce mod `poly` if it overflowed GF(2^8)
    }
    e[255] = 1;
    e[256] = 2;
    e[257] = 4;
    l[0] = 0;
    return .{ .exp = e, .log = l };
}

test "generateTables independently reproduces the transcribed exp/log tables byte-exact" {
    const t = std.testing;
    const gen = generateTables();
    try t.expectEqualSlices(u16, &exp, &gen.exp);
    try t.expectEqualSlices(u16, &log, &gen.log);
}

test "mul: identity, zero, commutativity" {
    const t = std.testing;
    var rng = std.Random.DefaultPrng.init(1);
    const random = rng.random();
    for (0..64) |_| {
        const a = random.int(u8);
        try t.expectEqual(a, mul(a, 1));
        try t.expectEqual(@as(u8, 0), mul(a, 0));
        try t.expectEqual(@as(u8, 0), mul(0, a));
        const b = random.int(u8);
        try t.expectEqual(mul(a, b), mul(b, a));
    }
}

test "mul: associativity and distributivity over add (field axioms)" {
    const t = std.testing;
    var rng = std.Random.DefaultPrng.init(2);
    const random = rng.random();
    for (0..64) |_| {
        const a = random.int(u8);
        const b = random.int(u8);
        const c = random.int(u8);
        try t.expectEqual(mul(mul(a, b), c), mul(a, mul(b, c)));
        try t.expectEqual(mul(a, add(b, c)), add(mul(a, b), mul(a, c)));
    }
}

test "inverse: a * inverse(a) == 1 for every nonzero a" {
    const t = std.testing;
    for (1..256) |a| {
        const av: u8 = @intCast(a);
        try t.expectEqual(@as(u8, 1), mul(av, inverse(av)));
    }
    try t.expectEqual(@as(u8, 0), inverse(0));
}

test "square matches mul(a,a) for every a" {
    const t = std.testing;
    for (0..256) |a| {
        const av: u8 = @intCast(a);
        try t.expectEqual(mul(av, av), square(av));
    }
}
