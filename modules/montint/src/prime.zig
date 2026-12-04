// SPDX-License-Identifier: MIT

//! prime — the constant-time prime-candidate toolkit that `rsa`, `paillier` and
//! `threshold_ecdsa` share (one copy; three before 2026-12-04).
//!
//! What a prime search needs besides Miller-Rabin (`DynModint.isProbablePrime`):
//!
//! * a trial-division sieve over the odd primes below 1024 whose remainders are
//!   computed WITHOUT a division instruction (`bytesModCt`: a multiplication by a
//!   precomputed reciprocal — a `%`'s latency depends on its operands, and the
//!   candidate that survives is the secret prime);
//! * the candidate drawer: random bytes, top two bits set (so `p·q` reaches
//!   exactly `2·prime_bits` bits), odd, sieved, optionally `gcd(e, p − 1) = 1`
//!   (`generate`);
//! * the small helpers around it: `setBitBe`, `topBitsMatch` (the FIPS 186-5
//!   §A.1.3 closeness guard), `bitLenBe`, `bitLenLimbs`, `limbsToBe`.
//!
//! ## Timing contract
//!
//! The search loop is data-dependent (every implementation's is): what it reveals
//! is about REJECTED candidates. Along the path a kept prime takes, `generate`'s
//! sieve and `e` filter use multiplications only, and Miller-Rabin is the
//! constant-time `DynModint.isProbablePrime`. Still observable: the early exit of
//! the sieve loop (which small factor a rejected candidate had) and the 2-adic
//! valuation of `p − 1` inside Miller-Rabin. `sieveRejectsCt` computes every
//! remainder and takes one branch on the verdict, for callers (`threshold_ecdsa`)
//! that test a candidate that may be the kept prime.
//!
//! `bitLenBe` and `bitLenLimbs` are for PUBLIC values (they scan for the top
//! non-zero word); `limbsToBe` depends on positions only.

const std = @import("std");
const nt = @import("nt.zig");

/// Odd primes below 1024 for the trial-division pre-sieve, generated at
/// comptime (sieve of Eratosthenes). Filters ~84% of random odd candidates
/// with cheap byte-wise remainders before any Miller-Rabin modexp runs.
pub const sieve_primes = blk: {
    @setEvalBranchQuota(20_000);
    const limit = 1024;
    var composite = @as([limit]bool, @splat(false));
    var count: usize = 0;
    var i: usize = 3;
    while (i < limit) : (i += 2) {
        if (composite[i]) continue;
        count += 1;
        var j = i * i;
        while (j < limit) : (j += 2 * i) composite[j] = true;
    }
    var list: [count]u16 = undefined;
    var idx: usize = 0;
    i = 3;
    while (i < limit) : (i += 2) {
        if (composite[i]) continue;
        list[idx] = i;
        idx += 1;
    }
    break :blk list;
};

/// `floor(2^80 / d) + 1`: the multiplier `bytesModCt` divides by `d` with
/// (Granlund–Montgomery; exact for every dividend below 2^40 and `d < 2^32`).
pub fn reciprocal(d: u64) u128 {
    std.debug.assert(d >= 3 and d < (1 << 32));
    return (@as(u128, 1) << 80) / d + 1;
}

/// The sieve primes' `reciprocal`s, computed once at comptime.
pub const sieve_reciprocals: [sieve_primes.len]u128 = blk: {
    var r: [sieve_primes.len]u128 = undefined;
    for (&r, sieve_primes) |*x, sp| x.* = (@as(u128, 1) << 80) / sp + 1;
    break :blk r;
};

/// Big-endian unsigned `bytes` mod `d` (`d < 2^32`, `m = reciprocal(d)`) with
/// no division instruction: each step's quotient is `(x·m) >> 80` for
/// `x = 256·r + byte < 2^40`, exact because `m·d − 2^80 ≤ d` and `x·d < 2^80`.
/// The candidate prime goes through here (the pre-sieve and `p mod e`), so
/// a `%` — whose latency depends on its operands — would time a kept prime's
/// residues; multiplication does not.
pub fn bytesModCt(bytes: []const u8, d: u64, m: u128) u64 {
    var r: u64 = 0;
    for (bytes) |b| {
        const x: u128 = (@as(u128, r) << 8) | b;
        const q = (x * m) >> 80;
        r = @intCast(x - q * d);
    }
    return r;
}

/// True when some sieve prime divides the big-endian `candidate`; returns at
/// the first hit (variable-time in WHICH factor a rejected candidate had).
/// Candidates must exceed 1023, so a zero remainder is a proper factor.
pub fn sieveRejects(candidate: []const u8) bool {
    for (sieve_primes, sieve_reciprocals) |sp, m| {
        if (bytesModCt(candidate, sp, m) == 0) return true;
    }
    return false;
}

/// `sieveRejects` with every remainder computed and the zero flags OR-ed, so
/// the one branch is the verdict: a candidate that survives (the secret prime)
/// takes the same path as every other survivor.
pub fn sieveRejectsCt(candidate: []const u8) bool {
    var hit: u64 = 0;
    for (sieve_primes, sieve_reciprocals) |sp, m| {
        const r = bytesModCt(candidate, sp, m);
        hit |= (r -% 1) >> 63; // 1 iff r == 0 (r < 2^10)
    }
    return nt.blackBox(hit) != 0;
}

/// Set bit `bit` (LSB = 0) of a big-endian byte string.
pub fn setBitBe(buf: []u8, bit: usize) void {
    buf[buf.len - 1 - bit / 8] |= @as(u8, 1) << @intCast(bit % 8);
}

/// FIPS 186-5 §A.1.3 closeness guard: true when the top 100 bits of the two
/// equal-length big-endian primes coincide (a sufficient condition for
/// `|p − q| <= 2^(plen − 100)`, which would expose `n` to Fermat factorization).
/// Also subsumes `p == q`. Needs `len >= 13`.
pub fn topBitsMatch(p: []const u8, q: []const u8) bool {
    std.debug.assert(p.len == q.len and p.len >= 13);
    if (!std.mem.eql(u8, p[0..12], q[0..12])) return false; // 96 bits
    return (p[12] ^ q[12]) & 0xf0 == 0; // + 4 more = 100 bits
}

/// Bit length of a stripped big-endian byte string (`be[0] != 0`): its
/// length, which for a key component is the public key size.
pub fn bitLenBe(be: []const u8) usize {
    return 8 * be.len - @clz(be[0]);
}

/// Bit length of a PUBLIC limb value (little-endian `u64` limbs; scans from
/// the top).
pub fn bitLenLimbs(v: []const u64) usize {
    var i: usize = v.len;
    while (i > 0) : (i -= 1) {
        if (v[i - 1] != 0) return 64 * (i - 1) + (64 - @clz(v[i - 1]));
    }
    return 0;
}

/// Little-endian limbs → big-endian bytes filling `out` (positions only; limbs
/// past `v.len` read as zero, bytes past `out.len` are dropped).
pub fn limbsToBe(v: []const u64, out: []u8) void {
    for (out, 0..) |*o, i| {
        const pos = out.len - 1 - i;
        o.* = if (pos / 8 < v.len) @truncate(v[pos / 8] >> @intCast(8 * (pos % 8))) else 0;
    }
}

/// Trial division for a PUBLIC `x < 2^32` (a public exponent).
pub fn isSmallPrime(x: u64) bool {
    if (x < 2) return false;
    if (x % 2 == 0) return x == 2;
    var d: u64 = 3;
    while (d * d <= x) : (d += 2) if (x % d == 0) return false;
    return true;
}

/// Draw random odd candidates of exactly `prime_bits` bits with the top two
/// bits set (so p·q of two such primes always reaches 2·`prime_bits` bits),
/// pre-sieve by trial division, with `e` enforce gcd(e, candidate − 1) = 1, and
/// Miller-Rabin test (`mr_rounds` witnesses from `random`) until a probable
/// prime lands in `out` (`out.len == (prime_bits + 7) / 8`).
///
/// `Mod` is the `DynModint(max_bits)` type the candidate is tested in
/// (`prime_bits` must fit; `max_bits` bytes of `out` at most). `e` is PUBLIC
/// (`null`: no coprimality filter; else odd, `3 <= e < 2^32`): its reciprocal
/// and primality are computed in the clear. `prime_bits >= 128` (candidates
/// are `>= 2^127`, so a zero sieve remainder is always a proper factor).
///
/// FIPS 186-5 Table B.1's largest Miller-Rabin requirement (no Lucas test) is
/// 44 rounds; the callers pass 64 (worst-case error 4^-64 = 2^-128).
pub fn generate(comptime Mod: type, random: std.Random, prime_bits: usize, out: []u8, e: ?u64, mr_rounds: usize) void {
    std.debug.assert(out.len == (prime_bits + 7) / 8);
    std.debug.assert(prime_bits >= 128);
    const top_mask = @as(u8, 0xff) >> @intCast(8 * out.len - prime_bits);
    // e is public: its reciprocal and primality are computed in the clear.
    const e_val: u64 = e orelse 3;
    const e_recip = reciprocal(e_val);
    const e_is_prime = isSmallPrime(e_val);
    candidates: while (true) {
        random.bytes(out);
        out[0] &= top_mask;
        setBitBe(out, prime_bits - 1); // exact bit length…
        setBitBe(out, prime_bits - 2); // …and p·q >= 2^(2·prime_bits - 1)
        out[out.len - 1] |= 1; // odd

        // Trial-division pre-sieve. Candidates are >= 2^127, so a zero
        // remainder always means a proper factor, never candidate == prime.
        for (sieve_primes, sieve_reciprocals) |sp, m| {
            if (bytesModCt(out, sp, m) == 0) continue :candidates;
        }

        if (e != null) {
            // gcd(e, p-1) = 1, via (p-1) mod e: e | p-1 (rem 0) or a shared
            // factor both make e non-invertible mod λ(n) — reject either way.
            // For a prime e (65537, 3) the rem-0 test is the whole condition, so
            // the variable-time Euclid runs only for a composite e.
            const p_mod_e = bytesModCt(out, e_val, e_recip);
            var p1_mod_e = p_mod_e + e_val - 1; // < 2e < 2^33
            p1_mod_e -= e_val & (@as(u64, 0) -% @intFromBool(p1_mod_e >= e_val));
            if (p1_mod_e == 0) continue :candidates;
            if (!e_is_prime and std.math.gcd(e_val, p1_mod_e) != 1) continue :candidates;
        }

        // Odd, exactly prime_bits bits (both set above): the candidate as a
        // montint modulus of known length, Miller-Rabin on it constant-time
        // in its value along a prime's path (`DynModint.isProbablePrime`).
        var v = Mod.loadBE(out) catch unreachable; // <= max_modulus_len bytes
        defer std.crypto.secureZero(u64, &v);
        var m = Mod.fromLimbsBits(&v, prime_bits) catch unreachable;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&m));
        if (m.isProbablePrime(random, mr_rounds)) return;
    }
}

const testing = std.testing;

fn bytesModSlow(bytes: []const u8, d: u64) u64 {
    var r: u64 = 0;
    for (bytes) |b| r = @intCast(((@as(u128, r) << 8) | b) % d);
    return r;
}

test "sieve table: the 171 odd primes below 1024, reciprocals match the definition" {
    try testing.expectEqual(@as(usize, 171), sieve_primes.len); // pi(1024) = 172, minus the prime 2
    try testing.expectEqual(@as(u16, 3), sieve_primes[0]);
    try testing.expectEqual(@as(u16, 1021), sieve_primes[sieve_primes.len - 1]);
    for (sieve_primes, sieve_reciprocals) |sp, m| {
        try testing.expect(isSmallPrime(sp));
        try testing.expectEqual(reciprocal(sp), m);
    }
    // Every odd prime below 1024 is present, nothing else.
    var i: u64 = 3;
    var k: usize = 0;
    while (i < 1024) : (i += 2) {
        if (isSmallPrime(i)) {
            try testing.expectEqual(@as(u16, @intCast(i)), sieve_primes[k]);
            k += 1;
        }
    }
    try testing.expectEqual(sieve_primes.len, k);
}

test "bytesModCt equals % for every sieve prime, e = 3, 65537 and 2^32 - 5, on edge and random inputs" {
    var prng = std.Random.DefaultPrng.init(0x51e7e);
    var buf: [128]u8 = undefined;
    const extra = [_]u64{ 3, 65537, 4294967291, 4294967295 };
    for (0..64) |round| {
        prng.random().bytes(&buf);
        if (round == 0) @memset(&buf, 0xff);
        if (round == 1) @memset(&buf, 0);
        for (sieve_primes, sieve_reciprocals) |sp, m| {
            try testing.expectEqual(bytesModSlow(&buf, sp), bytesModCt(&buf, sp, m));
        }
        for (extra) |d| try testing.expectEqual(bytesModSlow(&buf, d), bytesModCt(&buf, d, reciprocal(d)));
    }
}

test "sieveRejects and sieveRejectsCt agree and find every sieve prime as a factor" {
    var prng = std.Random.DefaultPrng.init(0x5173);
    var buf: [30]u8 = undefined;
    for (sieve_primes) |sp| {
        // a multiple of sp well above 1023: sp * a random 30-byte number (32-byte product)
        prng.random().bytes(&buf);
        buf[0] |= 0x80;
        var carry: u32 = 0;
        var i: usize = buf.len;
        var prod: [32]u8 = undefined;
        while (i > 0) {
            i -= 1;
            const t = @as(u32, buf[i]) * sp + carry;
            prod[i + 2] = @truncate(t);
            carry = t >> 8;
        }
        prod[1] = @truncate(carry);
        prod[0] = @truncate(carry >> 8);
        try testing.expect(sieveRejects(&prod));
        try testing.expect(sieveRejectsCt(&prod));
    }
    // 2^127 - 1 (a Mersenne prime) and 2^521 - 1 pass; its neighbours with a small factor do not.
    var m127: [16]u8 = @splat(0xff);
    m127[0] = 0x7f;
    try testing.expect(!sieveRejects(&m127));
    try testing.expect(!sieveRejectsCt(&m127));
    var m521: [66]u8 = @splat(0xff);
    m521[0] = 0x01;
    try testing.expect(!sieveRejects(&m521));
    try testing.expect(!sieveRejectsCt(&m521));
    var m128: [16]u8 = @splat(0xff); // 2^128 - 1 = 3 * 5 * 17 * 257 * ...
    try testing.expect(sieveRejects(&m128));
    try testing.expect(sieveRejectsCt(&m128));
}

test "setBitBe, bitLenBe, bitLenLimbs, limbsToBe" {
    var b = [_]u8{ 0, 0, 0 };
    setBitBe(&b, 0);
    setBitBe(&b, 9);
    try testing.expectEqualSlices(u8, &.{ 0, 0x02, 0x01 }, &b);
    try testing.expectEqual(@as(usize, 8), bitLenBe(&.{0x80}));
    try testing.expectEqual(@as(usize, 17), bitLenBe(&.{ 0x01, 0xff, 0xff }));
    try testing.expectEqual(@as(usize, 0), bitLenLimbs(&.{ 0, 0 }));
    try testing.expectEqual(@as(usize, 65), bitLenLimbs(&.{ 5, 1, 0 }));
    var out: [10]u8 = undefined;
    limbsToBe(&.{ 0x0102030405060708, 0x0a0b }, &out);
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x0b, 1, 2, 3, 4, 5, 6, 7, 8 }, &out);
    var short: [3]u8 = undefined;
    limbsToBe(&.{0x0102030405060708}, &short); // high bytes dropped
    try testing.expectEqualSlices(u8, &.{ 6, 7, 8 }, &short);
    var wide: [12]u8 = undefined;
    limbsToBe(&.{0x0102030405060708}, &wide); // limbs past v.len read as zero
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8 }, &wide);
}

test "topBitsMatch: the 100-bit closeness guard" {
    var p: [16]u8 = @splat(0xab);
    var q = p;
    try testing.expect(topBitsMatch(&p, &q));
    q[12] ^= 0x80;
    try testing.expect(!topBitsMatch(&p, &q));
    q = p;
    q[12] ^= 0x0f; // beyond bit 100
    try testing.expect(topBitsMatch(&p, &q));
    q[11] ^= 0x01;
    try testing.expect(!topBitsMatch(&p, &q));
    q = p;
    q[0] ^= 0x01;
    try testing.expect(!topBitsMatch(&p, &q));
}

test "isSmallPrime" {
    for ([_]u64{ 2, 3, 5, 17, 257, 65537, 4294967291 }) |x| try testing.expect(isSmallPrime(x));
    for ([_]u64{ 0, 1, 4, 9, 15, 65535, 4294967295 }) |x| try testing.expect(!isSmallPrime(x));
}

// Known-answer primality: the sieve plus Miller-Rabin as `generate` composes them, against
// known primes, Carmichael numbers and strong pseudoprimes.
const D256 = @import("dyn.zig").DynModint(256);

/// The sieve verdict, then 40 Miller-Rabin rounds: `true` iff the number looks prime.
fn looksPrime(be: []const u8) bool {
    if (sieveRejects(be)) return false;
    return millerRabin(be);
}

fn millerRabin(be: []const u8) bool {
    var v = D256.loadBE(be) catch return false;
    var m = D256.fromLimbsBits(&v, bitLenBe(be)) catch return false;
    var prng = std.Random.DefaultPrng.init(0x4b41);
    return m.isProbablePrime(prng.random(), 40);
}

fn fromHex(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

/// Big-endian bytes of `x` without leading zeros.
fn stripped(x: u128, buf: *[16]u8) []const u8 {
    std.mem.writeInt(u128, buf, x, .big);
    var start: usize = 0;
    while (buf[start] == 0) start += 1;
    return buf[start..];
}

test "KAT: known primes pass sieve + Miller-Rabin" {
    // 2^127 - 1, 2^255 - 19 (the Curve25519 field), the P-256 prime, secp256k1's prime.
    const m127 = fromHex("7fffffffffffffffffffffffffffffff");
    try testing.expect(looksPrime(&m127));
    const c25519 = fromHex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
    try testing.expect(looksPrime(&c25519));
    const p256 = fromHex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    try testing.expect(looksPrime(&p256));
    const k256 = fromHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    try testing.expect(looksPrime(&k256));
    // The primes themselves also pass the single-branch sieve.
    try testing.expect(!sieveRejectsCt(&k256));
}

test "KAT: Carmichael numbers and strong pseudoprimes are refused (by the sieve, or by Miller-Rabin alone)" {
    var buf: [16]u8 = undefined;
    // Carmichael numbers with a small prime factor: the sieve refuses them.
    for ([_]u128{ 561, 1105, 1729, 2465, 2821, 6601, 8911, 41041, 825265, 321197185 }) |c| {
        const be = stripped(c, &buf);
        try testing.expect(sieveRejects(be));
        try testing.expect(sieveRejectsCt(be));
        try testing.expect(!looksPrime(be));
    }
    // Composites whose prime factors all exceed 1023, so the sieve passes them and
    // only Miller-Rabin can refuse: 25326001 (strong pseudoprime to
    // bases 2, 3, 5), 3474749660383 (strong pseudoprime to bases
    // 2..13), 341550071728321 (to bases 2..17), 1122004669633 (to bases 2, 13, 23, 1662803), 2152302898747
    // (to bases 2,3,5,7,11), 3825123056546413051 (to the first 9 prime bases),
    // 318665857834031151167461 (to the first 12 prime bases).
    for ([_]u128{
        25326001,
        1122004669633,
        2152302898747,
        3474749660383,
        341550071728321,
        3825123056546413051,
        318665857834031151167461,
    }) |c| {
        const be = stripped(c, &buf);
        try testing.expect(!sieveRejects(be)); // the sieve alone cannot tell
        try testing.expect(!sieveRejectsCt(be));
        try testing.expect(!millerRabin(be)); // Miller-Rabin does
    }
}

test "generate: odd, exactly prime_bits bits, top two bits set, passes sieve and Miller-Rabin" {
    var prng = std.Random.DefaultPrng.init(0x6e65);
    var out: [32]u8 = undefined;
    for (0..4) |_| {
        generate(D256, prng.random(), 250, &out, null, 40);
        try testing.expectEqual(@as(usize, 250), bitLenBe(&out));
        try testing.expectEqual(@as(u8, 1), out[31] & 1);
        try testing.expectEqual(@as(u8, 0x03), out[0] & 0x03); // the top two bits of the 250-bit value
        try testing.expect(!sieveRejects(&out));
        try testing.expect(millerRabin(&out));
    }
}

test "generate with a public exponent: gcd(e, p - 1) = 1 (prime e = 3, 65537 and composite e = 15)" {
    var prng = std.Random.DefaultPrng.init(0x6e66);
    var out: [32]u8 = undefined;
    for ([_]u64{ 3, 65537, 15 }) |e| {
        for (0..3) |_| {
            generate(D256, prng.random(), 256, &out, e, 40);
            const rm1 = (bytesModSlow(&out, e) + e - 1) % e;
            try testing.expectEqual(@as(u64, 1), std.math.gcd(e, rm1));
        }
    }
}

test "generate with e = 3: half of all primes are 1 mod 3 and every one of them is refused" {
    // The refusal is `e | p - 1`; with 24 draws a filter that missed it (the `>=` of the
    // reduction, its masked subtraction, or the zero test) lets p = 1 (mod 3) through,
    // which a fixed seed then shows (2^-24 under the original's own distribution).
    var prng = std.Random.DefaultPrng.init(0x6e67);
    var out: [16]u8 = undefined;
    var seen_two: usize = 0;
    for (0..24) |_| {
        generate(D256, prng.random(), 128, &out, 3, 40);
        const r = bytesModSlow(&out, 3);
        try testing.expect(r != 1); // gcd(3, p - 1) = 1
        if (r == 2) seen_two += 1;
    }
    try testing.expectEqual(@as(usize, 24), seen_two); // p mod 3 is 2 for every kept prime
    // without a public exponent the filter is off: both classes appear.
    var ones: usize = 0;
    for (0..24) |_| {
        generate(D256, prng.random(), 128, &out, null, 40);
        if (bytesModSlow(&out, 3) == 1) ones += 1;
    }
    try testing.expect(ones > 0);
}
