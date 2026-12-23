// SPDX-License-Identifier: MIT

//! Integers of this module (Paillier, ring-Pedersen, the proofs).
//!
//! `Int` is a fixed-width (8192-bit) two's-complement integer: every value the proofs
//! handle fits (the widest, Πfac's `v`, is below 2^6914), and fixed width keeps the
//! arithmetic on secrets (witnesses, nonces) constant time — every loop runs over all
//! limbs, no branch looks at a value. The crate (`num-bigint`) does not care about timing;
//! we match its OUTPUT, not its timing.
//!
//! Modular arithmetic runs on `montint.DynModint(6144)` (`Dm`), which takes the 256-bit
//! group order, the 1536-bit primes, the 3072-bit `N`, `N̂` and the 6144-bit `N²` alike.

const std = @import("std");
const montint = @import("montint");
const params = @import("params.zig");

pub const limbs: usize = 128;
pub const bits: usize = 64 * limbs;
/// The modular type of every modulus here (q, p, N, N̂, N²).
pub const Dm = montint.DynModint(6144);
pub const Elem = Dm.Elem;

pub const Error = error{
    /// A value does not fit `Int` or the modulus it is meant for.
    Overflow,
    /// An inverse that must exist does not.
    NotInvertible,
};

inline fn mask(b: bool) u64 {
    return 0 -% @as(u64, @intFromBool(b));
}

pub const Int = struct {
    v: [limbs]u64,

    pub const zero: Int = .{ .v = @splat(0) };

    pub fn fromU64(x: u64) Int {
        var r = zero;
        r.v[0] = x;
        return r;
    }

    /// `2^k`, `k < 8191`: asserted (undefined behaviour in ReleaseFast), because every
    /// exponent is a constant of the protocol, not data.
    pub fn pow2(k: usize) Int {
        std.debug.assert(k < bits - 1);
        var r = zero;
        r.v[k / 64] = @as(u64, 1) << @intCast(k % 64);
        return r;
    }

    /// From a sign and a big-endian magnitude (leading zeros allowed). No branch on the
    /// byte values; `error.Overflow` if the magnitude needs the sign bit or more.
    pub fn fromMagnitudeBE(negative: bool, mag: []const u8) Error!Int {
        var r = zero;
        var excess: u8 = 0;
        for (mag, 0..) |b, i| {
            const pos = mag.len - 1 - i;
            if (pos / 8 < limbs) {
                r.v[pos / 8] |= @as(u64, b) << @intCast(8 * (pos % 8));
            } else excess |= b;
        }
        if (excess != 0 or r.v[limbs - 1] >> 63 != 0) return error.Overflow;
        return r.condNegate(negative);
    }

    /// From the fixtures' signed hex (`-` prefix for negative, odd length allowed).
    /// Tests and tools only.
    pub fn fromHex(s: []const u8) Error!Int {
        const neg = s.len > 0 and s[0] == '-';
        const h = if (neg) s[1..] else s;
        var r = zero;
        for (h, 0..) |c, i| {
            const pos = h.len - 1 - i; // nibble position
            const d: u64 = std.fmt.charToDigit(c, 16) catch return error.Overflow;
            if (pos / 16 >= limbs) {
                if (d != 0) return error.Overflow;
                continue;
            }
            r.v[pos / 16] |= d << @intCast(4 * (pos % 16));
        }
        if (r.v[limbs - 1] >> 63 != 0) return error.Overflow;
        return r.condNegate(neg);
    }

    pub fn isNeg(self: *const Int) bool {
        return self.v[limbs - 1] >> 63 == 1;
    }

    pub fn isZero(self: *const Int) bool {
        var acc: u64 = 0;
        for (self.v) |w| acc |= w;
        return acc == 0;
    }

    pub fn eql(a: *const Int, b: *const Int) bool {
        var acc: u64 = 0;
        for (a.v, b.v) |x, y| acc |= x ^ y;
        return acc == 0;
    }

    pub fn add(a: *const Int, b: *const Int) Int {
        var r: Int = undefined;
        var c: u1 = 0;
        for (&r.v, a.v, b.v) |*o, x, y| {
            const s1 = @addWithOverflow(x, y);
            const s2 = @addWithOverflow(s1[0], c);
            o.* = s2[0];
            c = s1[1] | s2[1];
        }
        return r;
    }

    pub fn sub(a: *const Int, b: *const Int) Int {
        var r: Int = undefined;
        var c: u1 = 0;
        for (&r.v, a.v, b.v) |*o, x, y| {
            const d1 = @subWithOverflow(x, y);
            const d2 = @subWithOverflow(d1[0], c);
            o.* = d2[0];
            c = d1[1] | d2[1];
        }
        return r;
    }

    pub fn negate(self: *const Int) Int {
        return zero.sub(self);
    }

    /// `-self` if `on`, else `self`, without a branch on `on`.
    pub fn condNegate(self: Int, on: bool) Int {
        const msk = montint.nt.blackBox(mask(on));
        var r: Int = undefined;
        var c: u64 = msk & 1;
        for (&r.v, self.v) |*o, x| {
            const s = @addWithOverflow(x ^ msk, c);
            o.* = s[0];
            c = s[1];
        }
        return r;
    }

    /// `on ? a : b`, without a branch on `on`.
    pub fn select(on: bool, a: *const Int, b: *const Int) Int {
        const msk = montint.nt.blackBox(mask(on));
        var r: Int = undefined;
        for (&r.v, a.v, b.v) |*o, x, y| o.* = (x & msk) | (y & ~msk);
        return r;
    }

    pub fn abs(self: *const Int) Int {
        return self.condNegate(self.isNeg());
    }

    /// `a·b mod 2^8192` — the exact signed product whenever it fits, which every caller's
    /// bounds guarantee. Constant time (full schoolbook).
    pub fn mul(a: *const Int, b: *const Int) Int {
        var r = zero;
        for (0..limbs) |i| {
            var carry: u64 = 0;
            const ai: u128 = a.v[i];
            for (0..limbs - i) |j| {
                const t: u128 = ai * b.v[j] + r.v[i + j] + carry;
                r.v[i + j] = @truncate(t);
                carry = @truncate(t >> 64);
            }
        }
        return r;
    }

    /// `self >> 1` toward −∞ (arithmetic shift).
    pub fn shr1(self: *const Int) Int {
        var r: Int = undefined;
        for (0..limbs) |i| {
            const hi: u64 = if (i + 1 < limbs) self.v[i + 1] else (0 -% (self.v[limbs - 1] >> 63));
            r.v[i] = (self.v[i] >> 1) | (hi << 63);
        }
        return r;
    }

    /// Bit length of `|self|`. Branches on the value: public values only.
    pub fn bitLen(self: *const Int) usize {
        const m = self.abs();
        var i: usize = limbs;
        while (i > 0) : (i -= 1) {
            if (m.v[i - 1] != 0) return (i - 1) * 64 + (64 - @clz(m.v[i - 1]));
        }
        return 0;
    }

    /// Order of `|a|` and `|b|`. Public values only.
    pub fn cmpAbs(a: *const Int, b: *const Int) std.math.Order {
        const x = a.abs();
        const y = b.abs();
        var i: usize = limbs;
        while (i > 0) : (i -= 1) {
            if (x.v[i - 1] != y.v[i - 1]) return std.math.order(x.v[i - 1], y.v[i - 1]);
        }
        return .eq;
    }

    /// `a < b` for signed values, constant time.
    pub fn lessThan(a: *const Int, b: *const Int) bool {
        const d = a.sub(b);
        // overflow-free: |a|,|b| < 2^8190 for every caller
        return d.isNeg();
    }

    /// Writes the minimal big-endian magnitude (`num-bigint`'s `to_bytes_be`: zero is one
    /// `0x00` byte) into `buf` and returns it. Public values only.
    pub fn magnitudeBE(self: *const Int, buf: *[bits / 8]u8) []const u8 {
        const m = self.abs();
        for (0..bits / 8) |i| {
            const pos = bits / 8 - 1 - i;
            buf[i] = @truncate(m.v[pos / 8] >> @intCast(8 * (pos % 8)));
        }
        const n = (m.bitLen() + 7) / 8;
        return buf[bits / 8 - @max(n, 1) ..];
    }

    /// `|self|` as big-endian bytes zero-padded to all of `out`; `error.Overflow` if it
    /// does not fit. No branch on the value up to that verdict.
    pub fn toBytesBE(self: *const Int, out: []u8) Error!void {
        const m = self.abs();
        var excess: u64 = 0;
        for (out, 0..) |*o, i| {
            const pos = out.len - 1 - i;
            o.* = if (pos / 8 < limbs) @truncate(m.v[pos / 8] >> @intCast(8 * (pos % 8))) else 0;
        }
        // limbs above out.len*8 bits must be zero
        for (0..limbs) |li| {
            const lo_bit = li * 64;
            if (lo_bit >= out.len * 8) {
                excess |= m.v[li];
            } else if (lo_bit + 64 > out.len * 8) {
                excess |= m.v[li] >> @intCast(out.len * 8 - lo_bit);
            }
        }
        if (excess != 0) return error.Overflow;
    }

    /// The value as a `Dm.Elem` when it is non-negative and fits (`error.Overflow`
    /// otherwise). Not reduced.
    pub fn toElem(self: *const Int) Error!Elem {
        var acc: u64 = self.v[limbs - 1] >> 63;
        for (self.v[Dm.max_limbs..]) |w| acc |= w;
        if (acc != 0) return error.Overflow;
        return self.v[0..Dm.max_limbs].*;
    }

    pub fn fromElem(e: *const Elem) Int {
        var r = zero;
        r.v[0..Dm.max_limbs].* = e.*;
        return r;
    }

    pub fn wipe(self: *Int) void {
        std.crypto.secureZero(u64, &self.v);
    }
};

/// The crate's `validate_public_paillier_in_range` for `SecurityLevel128`
/// (`cggmp24/src/suite.rs:249-257`): odd, positive, 3071..3072 bits. Public values only.
/// Every entry point that takes a peer's `N` or `N̂` runs it before anything else.
pub fn inModulusRange(n: *const Int) bool {
    return !n.isNeg() and n.v[0] & 1 == 1 and params.modulusBitLenOk(n.bitLen());
}

/// The crate's `validate_secret_paillier_prime_size` (`cggmp24/src/suite.rs:263-268`) for a
/// SECRET prime: odd, positive, exactly `params.prime_bits` bits. Constant time (no branch
/// on the value until the verdict).
pub fn isSecretPrimeSize(p: *const Int) bool {
    const top = params.prime_bits / 64; // 1536 = 24 limbs exactly
    var high: u64 = 0;
    for (p.v[top..]) |w| high |= w;
    const ok = (p.v[0] & 1) & (p.v[top - 1] >> 63) & @intFromBool(high == 0);
    return ok == 1;
}

/// `⌊√n⌋` of a PUBLIC non-negative `n` of at most 4096 bits (num-bigint's `sqrt`), bit by
/// bit. `error.Overflow` outside that domain (the aux-info moduli are 3072 bits). The
/// caller computes it once per modulus (Πfac's `n_root` is trusted input, as in the crate).
pub fn isqrt(n: *const Int) Error!Int {
    if (n.isNeg() or n.bitLen() > 4096) return error.Overflow;
    var r = Int.zero;
    var k: usize = (n.bitLen() + 1) / 2 + 1;
    while (k > 0) {
        k -= 1;
        var cand = r;
        cand.v[k / 64] |= @as(u64, 1) << @intCast(k % 64);
        const sq = cand.mul(&cand);
        if (!n.lessThan(&sq)) r = cand;
    }
    return r;
}

/// `x mod m` (the least non-negative residue) of a signed `x`, constant time.
pub fn reduce(m: *const Dm, x: *const Int) Elem {
    var a = x.abs();
    defer a.wipe();
    var r = m.reduceLimbs(&a.v);
    defer std.crypto.secureZero(u64, &r);
    var n = m.neg(&r);
    defer std.crypto.secureZero(u64, &n);
    return Dm.select(x.isNeg(), &n, &r);
}

/// Whether `0 < x < m` and `gcd(x, m) = 1` — the crate's `in_mult_group_of`. Public
/// values only.
pub fn inMultGroup(m: *const Dm, x: *const Int) bool {
    if (x.isNeg() or x.isZero()) return false;
    const e = x.toElem() catch return false;
    if (Dm.compare(&e, &m.m) != .lt) return false;
    var inv: Elem = undefined;
    return m.inverse(&e, &inv);
}

/// `base^e mod m` for a PUBLIC signed exponent (`num-bigint`'s `modpow`, with the
/// inverse of `base` for a negative `e`). `error.NotInvertible` as the crate's `None`.
pub fn powPublic(m: *const Dm, base: *const Elem, e: *const Int) Error!Elem {
    var b = base.*;
    if (e.isNeg()) {
        if (!m.inverse(base, &b)) return error.NotInvertible;
    }
    var buf: [bits / 8]u8 = undefined;
    const mag = e.magnitudeBE(&buf);
    return m.powPublic(&b, mag);
}

/// `base^|e| mod m` for a SECRET exponent whose magnitude is below `2^nbits` (`nbits`
/// public, a protocol bound). Constant time in `base`, `e` and `m`: the exponent is
/// walked in slot-wide chunks, high to low, each chunk by `powBits`, with `64·L`
/// squarings between chunks.
fn powMagnitude(m: *const Dm, base: *const Elem, mag: *const Int, nbits: usize) Elem {
    const chunk = 64 * m.L;
    const n_chunks = @max(1, (nbits + chunk - 1) / chunk);
    var acc = Dm.one();
    defer std.crypto.secureZero(u64, &acc);
    var k: usize = n_chunks;
    while (k > 0) {
        k -= 1;
        if (k + 1 != n_chunks) {
            for (0..chunk) |_| acc = m.sq(&acc);
        }
        var c: Elem = @splat(0);
        defer std.crypto.secureZero(u64, &c);
        for (0..m.L) |j| {
            const li = k * m.L + j;
            c[j] = if (li < limbs) mag.v[li] else 0;
        }
        const width = @min(chunk, nbits - @min(nbits, k * chunk));
        var p = m.powBits(base, &c, width);
        defer std.crypto.secureZero(u64, &p);
        acc = m.mul(&acc, &p);
    }
    return acc;
}

/// `base^e mod m` for a SECRET signed exponent, `|e| < 2^nbits`. Constant time in `e`; the
/// inverse is computed and selected by the sign without a branch. `base` must be a unit
/// (a ring-Pedersen generator, a commitment): `error.NotInvertible` otherwise, a verdict on
/// the PUBLIC base only.
pub fn powSecret(m: *const Dm, base: *const Elem, e: *const Int, nbits: usize) Error!Elem {
    var mag = e.abs();
    defer mag.wipe();
    var r = powMagnitude(m, base, &mag, nbits);
    defer std.crypto.secureZero(u64, &r);
    var inv: Elem = Dm.zero;
    defer std.crypto.secureZero(u64, &inv);
    // `base` is public (or its unit-ness may be revealed): a non-unit base is refused
    // instead of selecting the garbage `inv`. `r` is a unit iff `base` is (or `e` is 0).
    if (!m.inverse(&r, &inv)) return error.NotInvertible;
    return Dm.select(e.isNeg(), &inv, &r);
}

/// A Paillier public key: `N`, `N²` as moduli.
pub const PaillierKey = struct {
    n: Dm,
    nn: Dm,
    n_int: Int,

    /// From `N` (public). Requires `inModulusRange(N)`: odd, 3071..3072 bits (the crate's
    /// bound on every Paillier modulus, `cggmp24/src/suite.rs:249-257`); `error.Overflow`
    /// otherwise.
    pub fn fromInt(n: *const Int) Error!PaillierKey {
        if (!inModulusRange(n)) return error.Overflow;
        const ne = try n.toElem();
        const dn = Dm.fromLimbsPublic(&ne) catch return error.Overflow;
        const sq = n.mul(n);
        const se = try sq.toElem();
        const dnn = Dm.fromLimbsPublic(&se) catch return error.Overflow;
        return .{ .n = dn, .nn = dnn, .n_int = n.* };
    }

    /// The crate's `in_signed_group`: `-⌊N/2⌋ ≤ x ≤ ⌊N/2⌋`. Constant time.
    pub fn inSignedGroup(self: *const PaillierKey, x: *const Int) bool {
        const half = self.n_int.shr1();
        const neg_half = half.negate();
        return !half.lessThan(x) and !x.lessThan(&neg_half);
    }

    /// `Enc(x; r) = (1 + x'·N) · r^N mod N²`, `x' = x mod N` — the crate's
    /// `encrypt_with`. `x` must be in the signed group and `r` a unit mod `N` (checked by
    /// callers: public values by `encryptChecked`, secrets by construction). Constant time
    /// in `x` and `r`.
    pub fn encrypt(self: *const PaillierKey, x: *const Int, r: *const Elem) Elem {
        var xr = Int.fromElem(&reduce(&self.n, x));
        defer xr.wipe();
        var t = xr.mul(&self.n_int);
        defer t.wipe();
        t = t.add(&Int.fromU64(1));
        var a = t.toElem() catch unreachable; // < N²
        defer std.crypto.secureZero(u64, &a);
        var nbuf: [bits / 8]u8 = undefined;
        const n_be = self.n_int.magnitudeBE(&nbuf);
        var b = self.nn.powPublic(r, n_be);
        defer std.crypto.secureZero(u64, &b);
        return self.nn.mul(&a, &b);
    }

    /// `encrypt` with the crate's input checks, for PUBLIC `x`, `r` (a verifier's `z`
    /// values): `x` in the signed group, `r` in `Z*_N`.
    pub fn encryptChecked(self: *const PaillierKey, x: *const Int, r: *const Int) Error!Elem {
        if (!self.inSignedGroup(x)) return error.Overflow;
        if (!inMultGroup(&self.n, r)) return error.NotInvertible;
        const re = try r.toElem();
        return self.encrypt(x, &re);
    }

    /// `c^e mod N²` — the crate's `omul(e, c)` for PUBLIC `e`, `c`, with its checks
    /// (`|e| < N`, `gcd(e, N) = 1`, `c ∈ Z*_{N²}`).
    pub fn omulPublic(self: *const PaillierKey, e: *const Int, c: *const Int) Error!Elem {
        if (e.cmpAbs(&self.n_int) != .lt) return error.Overflow;
        const ea = e.abs();
        if (!inMultGroup(&self.n, &ea)) return error.NotInvertible;
        if (!inMultGroup(&self.nn, c)) return error.NotInvertible;
        const ce = try c.toElem();
        return powPublic(&self.nn, &ce, e);
    }
};

const testing = std.testing;

test "Int: signed hex, arithmetic, magnitude bytes" {
    const a = try Int.fromHex("-0102");
    const b = try Int.fromHex("ff");
    try testing.expect(a.isNeg());
    const s = a.add(&b); // -258 + 255 = -3
    try testing.expect(s.eql(&(try Int.fromHex("-3"))));
    const p = a.mul(&b); // -65790
    try testing.expect(p.eql(&(try Int.fromHex("-100fe"))));
    var buf: [bits / 8]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{ 1, 0, 0xfe }, p.magnitudeBE(&buf));
    try testing.expectEqualSlices(u8, &.{0}, Int.zero.magnitudeBE(&buf));
    try testing.expect((try Int.fromHex("-5")).shr1().eql(&(try Int.fromHex("-3"))));
    try testing.expectError(error.Overflow, Int.fromHex("8" ++ @as([2047]u8, @splat('0'))));
}

test "powSecret equals powPublic, both signs, multi-chunk exponent" {
    const mod = try Int.fromHex("e8d6ca6163");
    const m = try Dm.fromLimbsPublic(&(try mod.toElem()));
    const base = (try Int.fromHex("1234567")).v[0..Dm.max_limbs].*;
    for ([_][]const u8{ "abcdef0123456789abcdef0123456789abcdef", "-abcdef0123456789abcdef0123456789abcdef", "0", "-1" }) |h| {
        const e = try Int.fromHex(h);
        const want = try powPublic(&m, &base, &e);
        const got = try powSecret(&m, &base, &e, 160);
        try testing.expectEqualSlices(u64, &want, &got);
    }
}

test "powSecret refuses a non-unit base" {
    const mod = try Int.fromHex("e8d6ca6163");
    const m = try Dm.fromLimbsPublic(&(try mod.toElem()));
    const base: Elem = @splat(0); // gcd(0, m) = m
    try testing.expectError(error.NotInvertible, powSecret(&m, &base, &Int.fromU64(5), 8));
    try testing.expectError(error.NotInvertible, powSecret(&m, &base, &(try Int.fromHex("-5")), 8));
}

test "inModulusRange: odd, positive, 3071..3072 bits; isqrt domain" {
    const one = Int.fromU64(1);
    try testing.expect(inModulusRange(&Int.pow2(3070).add(&one))); // 3071 bits
    try testing.expect(inModulusRange(&Int.pow2(3071).add(&one))); // 3072 bits
    try testing.expect(!inModulusRange(&Int.pow2(3069).add(&one))); // 3070 bits: too small
    try testing.expect(!inModulusRange(&Int.pow2(3072).add(&one))); // 3073 bits: too large
    try testing.expect(!inModulusRange(&Int.pow2(3071))); // even
    try testing.expect(!inModulusRange(&Int.pow2(3071).add(&one).negate())); // negative
    try testing.expectError(error.Overflow, PaillierKey.fromInt(&Int.pow2(3069).add(&one)));
    try testing.expectError(error.Overflow, PaillierKey.fromInt(&Int.pow2(3072).add(&one)));
    try testing.expectError(error.Overflow, isqrt(&Int.pow2(4096)));
    try testing.expect((try isqrt(&Int.fromU64(99))).eql(&Int.fromU64(9)));
}
