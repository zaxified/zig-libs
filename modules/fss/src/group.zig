// SPDX-License-Identifier: MIT

//! group — the DPF output group. **Fully real and ungated** (mechanical
//! modular arithmetic, no cryptographic judgment): `Z2k(L)` is the additive
//! group Z_{2^{8L}} represented as an `L`-byte little-endian integer, with
//! wrapping `add`/`sub`/`neg`. This is the standard DPF output group (a
//! point function f_{α,β} whose non-zero value β lives in an additive group;
//! Z_{2^k} is the canonical choice — see SPEC.md §"Output group").
//!
//! The two DPF shares reconstruct by ADDING in this group
//! (`Eval0(x) + Eval1(x) == f(x)`), with party 1 contributing the negation
//! (`neg`) so that off-target the two shares cancel to `0` and on-target
//! they sum to β. Everything here is ordinary wrapping integer arithmetic;
//! the subtlety lives in the correction-word core (`dpf.zig`), not here.

const std = @import("std");
const lew = @import("wide.zig");

/// The additive group Z_{2^{8L}} of `L`-byte little-endian integers.
/// `L` must be > 0. Common choices: `L=4` (Z_{2^32}), `L=8` (Z_{2^64}),
/// `L=16` (Z_{2^128}). Arbitrary-width via `@Int`.
pub fn Z2k(comptime L: usize) type {
    if (L == 0) @compileError("Z2k: L must be > 0");
    return struct {
        pub const byte_len = L;
        /// The group element type: an unsigned integer of exactly `8*L` bits,
        /// so ordinary `+%`/`-%` already reduce mod 2^{8L}.
        pub const Int = @Int(.unsigned, 8 * L);

        pub const Elem = Int;

        /// A PRG seed's element: `convert`'s `8L` uniform bits.
        // secret-api-ok: a group primitive like add/sub; dpf/dcf/idpf/mpf call it only inside their burned bodies (burn.run)
        pub fn fromPrg(p: anytype, seed: [16]u8) Int {
            return p.convert(L, seed);
        }

        /// group addition (mod 2^{8L})
        pub fn add(a: Int, b: Int) Int {
            return a +% b;
        }

        /// group subtraction (mod 2^{8L})
        pub fn sub(a: Int, b: Int) Int {
            return a -% b;
        }

        /// additive inverse (mod 2^{8L})
        pub fn neg(a: Int) Int {
            return 0 -% a;
        }

        /// little-endian encoding of a group element
        pub fn toBytes(a: Int) [L]u8 {
            var out: [L]u8 = undefined;
            lew.writeLe(Int, &out, a);
            return out;
        }

        /// decode a group element from its little-endian encoding
        pub fn fromBytes(b: [L]u8) Int {
            return lew.readLe(Int, &b);
        }
    };
}

/// The XOR group `({0,1}^{8L}, ⊕)`: `add == sub == ⊕`, `neg` the identity.
/// With it the two DPF shares reconstruct by XOR (PIR-by-XOR: a server's
/// answer is the XOR of the records its share selects).
pub fn Xor(comptime L: usize) type {
    if (L == 0) @compileError("Xor: L must be > 0");
    return struct {
        pub const byte_len = L;
        pub const Int = @Int(.unsigned, 8 * L);
        pub const Elem = Int;

        // secret-api-ok: a group primitive like add/sub; dpf/dcf/idpf/mpf call it only inside their burned bodies (burn.run)
        pub fn fromPrg(p: anytype, seed: [16]u8) Int {
            return p.convert(L, seed);
        }
        pub fn add(a: Int, b: Int) Int {
            return a ^ b;
        }
        pub fn sub(a: Int, b: Int) Int {
            return a ^ b;
        }
        pub fn neg(a: Int) Int {
            return a;
        }
    };
}

/// The additive group `Z_N` for a modulus `2 ≤ N ≤ 2^64` (a prime field's
/// additive group for a prime `N`, e.g. a VDAF field), elements `u64` in
/// `[0, N)`, 8 bytes on the wire. `fromPrg` reduces 192 PRG bits mod `N`
/// (statistical distance from uniform `< 2^-128`), bit-serially. `add`/`sub`/`neg` reduce
/// with a mask, never a branch on an element.
pub fn ZMod(comptime N: u65) type {
    if (N < 2 or N > (1 << 64)) @compileError("ZMod: N must be in 2..2^64");
    return struct {
        pub const byte_len = 8;
        pub const modulus = N;
        pub const Elem = u64;

        // secret-api-ok: a group primitive like add/sub; dpf/dcf/idpf/mpf call it only inside their burned bodies (burn.run)
        pub fn fromPrg(p: anytype, seed: [16]u8) u64 {
            const wide: u192 = p.convert(24, seed);
            // Bit-serial reduction with a masked subtract: a `%` on a 192-bit
            // value is a library division whose time depends on its operands,
            // and the PRG output is secret.
            var r: u66 = 0;
            var i: usize = 192;
            while (i > 0) {
                i -= 1;
                r = (r << 1) | @as(u66, @as(u1, @truncate(wide >> @intCast(i))));
                const d: u66 = r -% N;
                const keep_r: u66 = 0 -% (d >> 65); // borrow ⇒ r < N
                r = (r & keep_r) | (d & ~keep_r);
            }
            return @intCast(r);
        }
        /// `a + b mod N` for canonical `a, b`.
        pub fn add(a: u64, b: u64) u64 {
            const s: u65 = @as(u65, a) + b;
            const r: u65 = s -% N;
            // r's top bit set (borrow) iff s < N: keep s, else r.
            const keep_s: u65 = 0 -% (r >> 64);
            return @truncate((s & keep_s) | (r & ~keep_s));
        }
        pub fn neg(a: u64) u64 {
            const r: u65 = @as(u65, N) - a; // in (0, N]
            const is_n: u65 = 0 -% @as(u65, @intFromBool(r == N));
            return @truncate(r & ~is_n);
        }
        pub fn sub(a: u64, b: u64) u64 {
            return add(a, neg(b));
        }
    };
}

/// A vector of `k` independent `Z_{2^{8L}}` components (Google's tuple value
/// types for a homogeneous tuple), packed little-endian into one `8·L·k`-bit
/// integer, component `i` in bits `[8L·i, 8L·(i+1))`. Group operations act per
/// component, with no carry between components. Up to `L·k = 32` bytes one PRG
/// `convert` fills it; a wider vector takes one `convert` per 32-byte chunk,
/// the chunk seeds chained as `s_0 = seed`, `s_{j+1} = expand(s_j).s_l` (so every
/// chunk is an independent PRG output; `L·k ≤ 32` is unchanged byte for byte).
pub fn Vector(comptime L: usize, comptime k: usize) type {
    if (L == 0 or k == 0) @compileError("Vector: need L, k > 0");
    return struct {
        pub const byte_len = L * k;
        pub const components = k;
        pub const Comp = @Int(.unsigned, 8 * L);
        pub const Elem = @Int(.unsigned, 8 * L * k);

        // secret-api-ok: a group primitive like add/sub; dpf/dcf/idpf/mpf call it only inside their burned bodies (burn.run)
        pub fn fromPrg(p: anytype, seed: [16]u8) Elem {
            return prgWide(Elem, byte_len, p, seed);
        }
        /// Component `i`. `i < components` is the caller's: a larger one shifts
        /// past the element (a panic in a safe build, undefined in ReleaseFast).
        pub fn get(a: Elem, i: usize) Comp {
            return @truncate(a >> @intCast(8 * L * i));
        }
        pub fn pack(c: [k]Comp) Elem {
            var out: Elem = 0;
            for (c, 0..) |x, i| out |= @as(Elem, x) << @intCast(8 * L * i);
            return out;
        }
        pub fn add(a: Elem, b: Elem) Elem {
            var c: [k]Comp = undefined;
            for (&c, 0..) |*x, i| x.* = get(a, i) +% get(b, i);
            return pack(c);
        }
        pub fn sub(a: Elem, b: Elem) Elem {
            var c: [k]Comp = undefined;
            for (&c, 0..) |*x, i| x.* = get(a, i) -% get(b, i);
            return pack(c);
        }
        pub fn neg(a: Elem) Elem {
            return sub(0, a);
        }
    };
}

/// `bytes` uniform PRG bytes as one little-endian integer: one `convert` per
/// 32-byte chunk, chunk seeds chained through `expand(..).s_l` (see `Vector`).
fn prgWide(comptime E: type, comptime bytes: usize, p: anytype, seed: [16]u8) E {
    var out: E = 0;
    var s = seed;
    inline for (0..(bytes + 31) / 32) |j| {
        const n = comptime @min(32, bytes - 32 * j);
        out |= @as(E, p.convert(n, s)) << (8 * 32 * j);
        if (comptime 32 * (j + 1) < bytes) s = p.expand(s).s_l;
    }
    return out;
}

/// The additive group `Z_N` for a modulus `2 ≤ N ≤ 2^128` (a 128-bit prime
/// field, e.g. a VDAF `Field128`): elements `u128` in `[0, N)`, 16 bytes on the
/// wire. `fromPrg` reduces 256 PRG bits mod `N` (distance from uniform
/// `< 2^-128`) bit-serially with a masked subtract, like `ZMod`.
pub fn ZModWide(comptime N: u129) type {
    if (N < 2 or N > (1 << 128)) @compileError("ZModWide: N must be in 2..2^128");
    return struct {
        pub const byte_len = 16;
        pub const modulus = N;
        pub const Elem = u128;

        // secret-api-ok: a group primitive like add/sub; dpf/dcf/idpf/mpf call it only inside their burned bodies (burn.run)
        pub fn fromPrg(p: anytype, seed: [16]u8) u128 {
            const wide: u256 = p.convert(32, seed);
            var r: u130 = 0;
            var i: usize = 256;
            while (i > 0) {
                i -= 1;
                r = (r << 1) | @as(u130, @as(u1, @truncate(wide >> @intCast(i))));
                const d: u130 = r -% N;
                const keep_r: u130 = 0 -% (d >> 129); // borrow => r < N
                r = (r & keep_r) | (d & ~keep_r);
            }
            return @intCast(r);
        }
        /// `a + b mod N` for canonical `a, b`.
        pub fn add(a: u128, b: u128) u128 {
            const s: u129 = @as(u129, a) + b;
            const r: u129 = s -% N;
            const keep_s: u129 = 0 -% (r >> 128); // borrow => s < N
            return @truncate((s & keep_s) | (r & ~keep_s));
        }
        pub fn neg(a: u128) u128 {
            const r: u129 = @as(u129, N) - a; // in (0, N]
            const is_n: u129 = 0 -% @as(u129, @intFromBool(r == N));
            return @truncate(r & ~is_n);
        }
        pub fn sub(a: u128, b: u128) u128 {
            return add(a, neg(b));
        }
    };
}

/// A heterogeneous tuple of output groups (Google's `Tuple<...>`): `gs` is a
/// tuple of group types, e.g. `Tuple(.{ Z2k(4), ZMod(97), Xor(8) })`. The
/// elements are packed little-endian into one integer of `8·Σ byte_len` bits,
/// component `i` after components `0..i`; the operations act per component with
/// no carry between them. `fromPrg` gives component `i` its own seed
/// (`s_0 = seed`, `s_{i+1} = expand(s_i).s_l`) so the components are independent
/// PRG outputs and each keeps its own group's reduction. Every component's
/// `Elem` must be an unsigned integer of exactly `8·byte_len` bits.
pub fn Tuple(comptime gs: anytype) type {
    const n = gs.len;
    if (n == 0) @compileError("Tuple: need at least one component group");
    comptime var total: usize = 0;
    comptime var offs: [n]usize = undefined;
    inline for (gs, 0..) |G, i| {
        if (@typeInfo(G.Elem) != .int or @typeInfo(G.Elem).int.signedness != .unsigned or @bitSizeOf(G.Elem) != 8 * G.byte_len)
            @compileError("Tuple: component Elem must be an unsigned integer of 8*byte_len bits");
        offs[i] = total;
        total += G.byte_len;
    }
    const offsets = offs;
    return struct {
        pub const byte_len = total;
        pub const components = n;
        pub const Elem = @Int(.unsigned, 8 * total);

        // secret-api-ok: a group primitive like add/sub; dpf/dcf/idpf/mpf call it only inside their burned bodies (burn.run)
        pub fn fromPrg(p: anytype, seed: [16]u8) Elem {
            var out: Elem = 0;
            var s = seed;
            inline for (gs, 0..) |G, i| {
                out |= @as(Elem, G.fromPrg(p, s)) << (8 * offsets[i]);
                if (comptime i + 1 < n) s = p.expand(s).s_l;
            }
            return out;
        }
        /// component `i`
        pub fn get(a: Elem, comptime i: usize) gs[i].Elem {
            return @truncate(a >> (8 * offsets[i]));
        }
        /// build an element from one value per component (a tuple of the components' `Elem`s)
        pub fn pack(parts: anytype) Elem {
            var out: Elem = 0;
            inline for (gs, 0..) |G, i| out |= @as(Elem, @as(G.Elem, parts[i])) << (8 * offsets[i]);
            return out;
        }
        pub fn add(a: Elem, b: Elem) Elem {
            var out: Elem = 0;
            inline for (gs, 0..) |G, i| out |= @as(Elem, G.add(get(a, i), get(b, i))) << (8 * offsets[i]);
            return out;
        }
        pub fn sub(a: Elem, b: Elem) Elem {
            var out: Elem = 0;
            inline for (gs, 0..) |G, i| out |= @as(Elem, G.sub(get(a, i), get(b, i))) << (8 * offsets[i]);
            return out;
        }
        pub fn neg(a: Elem) Elem {
            var out: Elem = 0;
            inline for (gs, 0..) |G, i| out |= @as(Elem, G.neg(get(a, i))) << (8 * offsets[i]);
            return out;
        }
    };
}

// ── tests (REAL, ungated — prove the group law holds) ─────────────────────

test "Z2k add/sub/neg wrap mod 2^{8L}" {
    const G = Z2k(4); // Z_{2^32}
    try std.testing.expectEqual(@as(G.Int, 0), G.add(std.math.maxInt(G.Int), 1));
    try std.testing.expectEqual(@as(G.Int, std.math.maxInt(G.Int)), G.sub(0, 1));
    // a + neg(a) == 0 for all a
    for ([_]G.Int{ 0, 1, 42, 0xDEADBEEF, std.math.maxInt(G.Int) }) |a| {
        try std.testing.expectEqual(@as(G.Int, 0), G.add(a, G.neg(a)));
    }
    // sub is add of neg
    try std.testing.expectEqual(G.sub(7, 12), G.add(7, G.neg(12)));
}

test "Z2k byte round-trip is little-endian" {
    const G = Z2k(8); // Z_{2^64}
    const v: G.Int = 0x0102030405060708;
    const b = G.toBytes(v);
    try std.testing.expectEqual(@as(u8, 0x08), b[0]); // LSB first
    try std.testing.expectEqual(@as(u8, 0x01), b[7]);
    try std.testing.expectEqual(v, G.fromBytes(b));
}

test "Z2k works at multiple widths" {
    inline for ([_]usize{ 1, 2, 4, 8, 16 }) |L| {
        const G = Z2k(L);
        try std.testing.expectEqual(@as(usize, L), G.byte_len);
        try std.testing.expectEqual(@as(G.Int, 0), G.add(G.neg(3), 3));
    }
}

test "Xor and ZMod obey the group law" {
    const X = Xor(4);
    try std.testing.expectEqual(@as(X.Int, 0), X.add(0xabcd, 0xabcd));
    try std.testing.expectEqual(@as(X.Int, 0x1234), X.neg(0x1234));
    const P = ZMod(0xffff_ffff_0000_0001); // the Goldilocks prime
    const Z7 = ZMod(7);
    for (0..7) |a| for (0..7) |b| {
        try std.testing.expectEqual(@as(u64, (a + b) % 7), Z7.add(a, b));
        try std.testing.expectEqual(@as(u64, (a + 7 - b) % 7), Z7.sub(a, b));
    };
    try std.testing.expectEqual(@as(u64, 0), Z7.neg(0));
    const big: u64 = 0xffff_ffff_0000_0000;
    try std.testing.expectEqual(@as(u64, big - 1), P.add(big, big));
    try std.testing.expectEqual(@as(u64, 0), P.add(big, P.neg(big)));
    const Full = ZMod(1 << 64);
    try std.testing.expectEqual(@as(u64, 1), Full.add(std.math.maxInt(u64), 2));
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), Full.neg(1));
}

test "ZMod.fromPrg equals the 192-bit value mod N" {
    const prg = @import("prg.zig");
    const p = prg.Sha256Prg.init();
    inline for (.{ 7, 0xffff_ffff_0000_0001, 1 << 64, 3 }) |N| {
        const Z = ZMod(N);
        for (0..20) |i| {
            const seed: [16]u8 = @splat(@intCast(i * 13));
            const wide: u192 = p.convert(24, seed);
            try std.testing.expectEqual(@as(u64, @intCast(wide % N)), Z.fromPrg(p, seed));
        }
    }
}

test "Vector adds per component with no carry between components" {
    const V = Vector(2, 3);
    const a = V.pack(.{ 0xffff, 1, 0x8000 });
    const b = V.pack(.{ 1, 2, 0x8000 });
    const c = V.add(a, b);
    try std.testing.expectEqual(@as(V.Comp, 0), V.get(c, 0));
    try std.testing.expectEqual(@as(V.Comp, 3), V.get(c, 1));
    try std.testing.expectEqual(@as(V.Comp, 0), V.get(c, 2));
    try std.testing.expectEqual(@as(V.Elem, 0), V.add(a, V.neg(a)));
    try std.testing.expectEqual(V.sub(a, b), V.add(a, V.neg(b)));
}

test "Vector wider than 32 bytes: chunked fromPrg, per-component add" {
    const prg = @import("prg.zig");
    inline for (.{ prg.Sha256Prg, prg.Aes128Mmo }) |P| {
        const p = P.init();
        const V = Vector(8, 10); // 80 bytes = chunks of 32, 32, 16
        const seed: [16]u8 = @splat(0x5a);
        const e = V.fromPrg(p, seed);
        const s1 = p.expand(seed).s_l;
        const s2 = p.expand(s1).s_l;
        try std.testing.expectEqual(@as(u256, @truncate(e)), p.convert(32, seed));
        try std.testing.expectEqual(@as(u256, @truncate(e >> 256)), p.convert(32, s1));
        try std.testing.expectEqual(@as(u128, @truncate(e >> 512)), p.convert(16, s2));
        // chunks differ (independent seeds)
        try std.testing.expect(p.convert(32, seed) != p.convert(32, s1));
        const a = V.pack(.{ std.math.maxInt(u64), 1, 2, 3, 4, 5, 6, 7, 8, 9 });
        const b = V.pack(.{ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 });
        const c = V.add(a, b);
        try std.testing.expectEqual(@as(u64, 0), V.get(c, 0));
        try std.testing.expectEqual(@as(u64, 10), V.get(c, 9));
        try std.testing.expectEqual(@as(V.Elem, 0), V.add(a, V.neg(a)));
    }
    // L*k <= 32 keeps the single-convert path, byte for byte
    const p = prg_default();
    const V2 = Vector(2, 3);
    const seed: [16]u8 = @splat(7);
    try std.testing.expectEqual(@as(V2.Elem, p.convert(6, seed)), V2.fromPrg(p, seed));
}

fn prg_default() @import("prg.zig").Sha256Prg {
    return @import("prg.zig").Sha256Prg.init();
}

test "ZModWide: group law, boundary moduli, fromPrg equals the 256-bit value mod N" {
    const prg = @import("prg.zig");
    const p = prg.Sha256Prg.init();
    const Z7 = ZModWide(7);
    for (0..7) |a| for (0..7) |b| {
        try std.testing.expectEqual(@as(u128, (a + b) % 7), Z7.add(a, b));
        try std.testing.expectEqual(@as(u128, (a + 7 - b) % 7), Z7.sub(a, b));
    };
    try std.testing.expectEqual(@as(u128, 0), Z7.neg(0));
    const Full = ZModWide(1 << 128);
    try std.testing.expectEqual(@as(u128, 1), Full.add(std.math.maxInt(u128), 2));
    try std.testing.expectEqual(@as(u128, std.math.maxInt(u128)), Full.neg(1));
    const P = ZModWide((1 << 128) - 159); // the largest prime below 2^128
    const big: u128 = (1 << 128) - 160;
    try std.testing.expectEqual(@as(u128, big - 1), P.add(big, big));
    try std.testing.expectEqual(@as(u128, 0), P.add(big, P.neg(big)));
    try std.testing.expectEqual(@as(u128, 1), P.neg(big));
    // a modulus that straddles 2^64
    const M = ZModWide((1 << 64) + 13);
    try std.testing.expectEqual(@as(u128, 5), M.add(1 << 64, 18));
    inline for (.{ 7, (1 << 128) - 159, 1 << 128, (1 << 64) + 13, 3 }) |N| {
        const Z = ZModWide(N);
        for (0..20) |i| {
            const seed: [16]u8 = @splat(@intCast(i * 13));
            const wide: u256 = p.convert(32, seed);
            try std.testing.expectEqual(@as(u128, @intCast(wide % N)), Z.fromPrg(p, seed));
        }
    }
}

test "Tuple: heterogeneous components, per-component laws, independent fromPrg" {
    const prg = @import("prg.zig");
    const T = Tuple(.{ Z2k(4), ZMod(97), Xor(8), ZModWide((1 << 128) - 159) });
    try std.testing.expectEqual(@as(usize, 4 + 8 + 8 + 16), T.byte_len);
    const a = T.pack(.{ @as(u32, 0xffff_ffff), @as(u64, 96), @as(u64, 0xf0f0), @as(u128, 5) });
    const b = T.pack(.{ @as(u32, 2), @as(u64, 3), @as(u64, 0x0ff0), @as(u128, (1 << 128) - 160) });
    const c = T.add(a, b);
    try std.testing.expectEqual(@as(u32, 1), T.get(c, 0)); // wraps mod 2^32, no carry into the next
    try std.testing.expectEqual(@as(u64, 2), T.get(c, 1)); // 99 mod 97
    try std.testing.expectEqual(@as(u64, 0xff00), T.get(c, 2));
    try std.testing.expectEqual(@as(u128, 5 - 1), T.get(c, 3)); // 5 + (N-1) mod N
    try std.testing.expectEqual(@as(T.Elem, 0), T.add(a, T.neg(a)));
    try std.testing.expectEqual(T.sub(a, b), T.add(a, T.neg(b)));
    inline for (.{ prg.Sha256Prg, prg.Aes128Mmo }) |P| {
        const p = P.init();
        const seed: [16]u8 = @splat(0x21);
        const e = T.fromPrg(p, seed);
        const s1 = p.expand(seed).s_l;
        const s2 = p.expand(s1).s_l;
        const s3 = p.expand(s2).s_l;
        try std.testing.expectEqual(Z2k(4).fromPrg(p, seed), T.get(e, 0));
        try std.testing.expectEqual(ZMod(97).fromPrg(p, s1), T.get(e, 1));
        try std.testing.expectEqual(Xor(8).fromPrg(p, s2), T.get(e, 2));
        try std.testing.expectEqual(ZModWide((1 << 128) - 159).fromPrg(p, s3), T.get(e, 3));
        try std.testing.expect(T.get(e, 1) < 97);
    }
}
