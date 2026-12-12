// SPDX-License-Identifier: MIT

//! The challenge PRG `G` of the spec, instantiated as the crate does it:
//! `rand_hash::HashRng<Sha256, seed>` (rand_hash 0.1.1, `src/lib.rs:26-75`), and the
//! rules by which the crate turns its byte stream into challenges
//! (`tools/cggmp24/README.md` §2-§4):
//!
//! ```text
//! block_k = SHA-256( Encode( struct tag "dfns.rand_hash" { counter: k as u64, seed } ) )
//! G       = block_0 ‖ block_1 ‖ …            (consumed in order, nothing skipped)
//! ```
//!
//! Everything here works on PUBLIC data (Fiat–Shamir challenges), so the samplers may
//! branch on the values they draw.

const std = @import("std");
const encode = @import("encode.zig");
const num = @import("num.zig");
const params = @import("params.zig");
const Int = num.Int;
const Encoder = encode.Encoder;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Secp256k1 = std.crypto.ecc.Secp256k1;

/// A seed: an opaque context and the function that encodes the seed value from it.
pub const Seed = struct {
    ctx: *const anyopaque,
    encodeFn: *const fn (ctx: *const anyopaque, e: Encoder) void,

    /// A seed from a typed context with `fn encode(self: *const T, e: Encoder) void`.
    pub fn of(comptime T: type, ctx: *const T) Seed {
        const S = struct {
            fn f(c: *const anyopaque, e: Encoder) void {
                const t: *const T = @ptrCast(@alignCast(c));
                t.encode(e);
            }
        };
        return .{ .ctx = ctx, .encodeFn = S.f };
    }
};

/// `HashRng<Sha256, seed>`.
pub const HashRng = struct {
    seed: Seed,
    counter: u64 = 0,
    block: [32]u8 = undefined,
    offset: usize = 32,

    pub fn init(seed: Seed) HashRng {
        return .{ .seed = seed };
    }

    fn advance(self: *HashRng) void {
        var h = Sha256.init(.{});
        const e = Encoder.hashing(&h);
        e.leaf("counter");
        e.uint(self.counter);
        e.leaf("seed");
        self.seed.encodeFn(self.seed.ctx, e);
        e.structEnd(2, "dfns.rand_hash");
        self.block = h.finalResult();
        self.counter += 1;
        self.offset = 0;
    }

    /// `fill_bytes`.
    pub fn fill(self: *HashRng, out: []u8) void {
        var i: usize = 0;
        while (i < out.len) {
            if (self.offset == 32) self.advance();
            const n = @min(32 - self.offset, out.len - i);
            @memcpy(out[i..][0..n], self.block[self.offset..][0..n]);
            self.offset += n;
            i += n;
        }
    }

    /// `next_u32`: four stream bytes, little-endian.
    pub fn nextU32(self: *HashRng) u32 {
        var b: [4]u8 = undefined;
        self.fill(&b);
        return std.mem.readInt(u32, &b, .little);
    }
};

/// `num-bigint`'s `gen_biguint(bits)`: ⌈bits/32⌉ u32 words filled from the stream (each
/// little-endian, word 0 least significant), the top word shifted right by
/// `32 − bits mod 32` when that is non-zero (`num-bigint/src/bigrand.rs:42-84`).
pub fn genBits(src: anytype, nbits: usize) Int {
    std.debug.assert(nbits < num.bits - 1);
    const words = (nbits + 31) / 32;
    var r = Int.zero;
    var i: usize = 0;
    while (i < words) : (i += 1) {
        var b: [4]u8 = undefined;
        src.fill(&b);
        var w = std.mem.readInt(u32, &b, .little);
        if (i == words - 1 and nbits % 32 != 0) w >>= @intCast(32 - nbits % 32);
        r.v[i / 2] |= @as(u64, w) << @intCast(32 * (i % 2));
    }
    return r;
}

/// The crate's `random_below(B)` (`fast-paillier/src/backend/num_bigint.rs:262-275`):
/// `genBits(k)` when `B = 2^k`, else `gen_biguint_below(B)` — `genBits(bits(B))` until the
/// draw is below `B`. `B > 0`.
pub fn randomBelow(src: anytype, bound: *const Int) Int {
    std.debug.assert(!bound.isNeg() and !bound.isZero());
    // The bit length of a secret bound (φ) is the public key size: defined for ctgrind.
    var nbits = bound.bitLen();
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&nbits));
    if (Int.pow2(nbits - 1).eql(bound)) return genBits(src, nbits - 1);
    while (true) {
        const n = genBits(src, nbits);
        if (n.lessThan(bound)) return n;
    }
}

/// The crate's `from_rng_half_pm(R)` (`paillier-zk/src/common.rs:198-226`), `R > 0`:
/// `random_below(R + 1) − R/2` for even `R`, `random_below(R) − (R − 1)/2` for odd `R`.
pub fn halfPm(src: anytype, range: *const Int) Int {
    const half = range.shr1();
    if (range.v[0] & 1 == 0) {
        const r1 = range.add(&Int.fromU64(1));
        const x = randomBelow(src, &r1);
        return x.sub(&half);
    }
    const x = randomBelow(src, range);
    return x.sub(&half);
}

/// The challenge of Πenc, Πenc-elg and Πaff-g: `from_rng_half_pm(q)`, e ∈ ±(q−1)/2.
pub fn challengeQ(src: anytype) Int {
    const q = Int.fromMagnitudeBE(false, &params.q_be) catch unreachable;
    return halfPm(src, &q);
}

/// `sample_in_mult_group_of(N)` (`fast-paillier/src/backend.rs:78-92`): `random_below(N)`
/// until the draw is in `Z*_N` (positive, coprime to `N`).
pub fn multGroup(src: anytype, n: *const num.Dm) Int {
    const ni = Int.fromElem(&n.m);
    while (true) {
        const y = randomBelow(src, &ni);
        if (num.inMultGroup(n, &y)) return y;
    }
}

/// `generic_ec` `Scalar::random` / `NonZero::<Scalar>::random` and so `Scalar::from_hash`
/// (`generic-ec/src/scalar.rs:164-202`): 48 stream bytes, big-endian, reduced mod q;
/// a zero result takes the next 48 bytes (the crate gives up after 100 tries — a
/// probability-2^-25600 event, mirrored as a panic).
pub fn scalar(src: anytype) [32]u8 {
    for (0..100) |_| {
        var b: [48]u8 = undefined;
        src.fill(&b);
        const s = Secp256k1.scalar.reduce48(b, .big);
        // No early exit: `s` may be a secret (a nonce, a share), and `allEqual` would stop at
        // its first non-zero octet.
        var acc: u8 = 0;
        for (s) |o| acc |= o;
        if (acc != 0) return s;
    }
    @panic("cggmp24: hash-to-scalar produced zero 100 times");
}

/// `Scalar::from_hash::<Sha256>(seed)`.
pub fn hashToScalar(seed: Seed) [32]u8 {
    var g = HashRng.init(seed);
    return scalar(&g);
}

/// The Πprm challenge bits (`cggmp24/src/zk/ring_pedersen_parameters.rs:64-77`):
/// `next_u32` words, bits most significant first.
pub fn prmBits(g: *HashRng, out: []bool) void {
    var w: u32 = 0;
    for (out, 0..) |*o, i| {
        if (i % 32 == 0) w = g.nextU32();
        o.* = (w >> @intCast(31 - i % 32)) & 1 == 1;
    }
}

/// `DataToSign::digest(m) = Scalar::from_be_bytes_mod_order(SHA-256(m))`
/// (`cggmp24/src/signing.rs:48-52`).
pub fn dataToSign(msg: []const u8) [32]u8 {
    var d: [32]u8 = undefined;
    Sha256.hash(msg, &d, .{});
    var wide: [64]u8 = @splat(0);
    wide[32..].* = d;
    return Secp256k1.scalar.reduce64(wide, .big);
}

/// A byte source over `std.Random` for the prover's own sampling (not a KAT path).
pub const RandomSource = struct {
    random: std.Random,
    pub fn fill(self: *RandomSource, out: []u8) void {
        self.random.bytes(out);
    }
};
