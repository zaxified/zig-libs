// SPDX-License-Identifier: MIT

//! Πmod — `N` is a Paillier-Blum modulus (spec Πmod; crate
//! `paillier_zk::paillier_blum_modulus`, 0.7.0). Aux-info round 3 broadcasts one per
//! party over its own Paillier `N`.
//!
//! ```text
//! commit:  w ← Z*_N with Jacobi(w, N) = −1
//! ys     = m × sample_in_mult_group_of(HashRng(tag {security, shared_state, data, commitment}), N)
//! prove:   per y:  z = y^(N⁻¹ mod φ);  (a, b) with y' = (−1)^a·w^b·y a square mod p and q;
//!                  x = √(√y')  (the principal root, exponent (φ + 4)/8)
//! verify:  N odd and composite;  w ∈ Z*_N;  per point: x, z ∈ Z*_N,
//!          z^N == y,  x^4 == (−1)^a·w^b·y mod N
//! ```
//!
//! The challenge stream is regenerated point by point (prover and verifier alike), so
//! no list of the `m` values `y` is ever held.

const std = @import("std");
const common = @import("common.zig");
const encode = @import("encode.zig");
const num = @import("num.zig");
const params = @import("params.zig");
const hashrng = @import("hashrng.zig");
const burn = @import("burn.zig");
const Int = num.Int;
const Elem = num.Elem;
const Dm = num.Dm;
const Encoder = encode.Encoder;

pub const tag = "paillier_zk.blum_modulus.ni_challenge";

/// Miller-Rabin rounds of the verifier's "`N` is not prime" check. A composite `N`
/// fails on the first witness with overwhelming probability, so a valid proof pays
/// for one round.
const primality_rounds = 32;

pub const Security = struct {
    m: usize = params.m,

    fn encode(self: *const Security, e: Encoder) void {
        e.leaf("m");
        e.uint(self.m);
        e.structEnd(1, null);
    }
};

/// The statement: the prover's Paillier modulus `N`.
pub const Data = struct {
    n: Int,

    fn encode(self: *const Data, e: Encoder) void {
        e.leaf("n");
        e.int(&self.n);
        e.structEnd(1, null);
    }
};

pub const Commitment = struct {
    w: Int,

    fn encode(self: *const Commitment, e: Encoder) void {
        e.leaf("w");
        e.int(&self.w);
        e.structEnd(1, null);
    }
};

pub const Point = struct {
    x: Int,
    a: bool,
    b: bool,
    z: Int,
};

/// About 260 KB: allocate it, do not put it on the stack.
pub const Proof = struct {
    commitment: Commitment,
    points: [params.m]Point,
};

/// The factorization `N = p·q`, Blum primes (`p ≡ q ≡ 3 mod 4`).
pub const Secret = struct {
    p: Int,
    q: Int,
};

const Seed = struct {
    shared_state: []const u8,
    data: *const Data,
    security: *const Security,
    commitment: *const Commitment,
    pub fn encode(self: *const Seed, e: Encoder) void {
        e.leaf("security");
        self.security.encode(e);
        e.leaf("shared_state");
        e.raw(self.shared_state);
        e.leaf("data");
        self.data.encode(e);
        e.leaf("commitment");
        self.commitment.encode(e);
        e.structEnd(4, tag);
    }
};

/// The challenge values `y_1 … y_m`, one at a time. The PRG re-encodes its seed for
/// every block, so the seed lives here and the value must not move after `init`.
pub const Challenge = struct {
    seed: Seed,
    g: hashrng.HashRng,
    n: *const Dm,

    pub fn init(self: *Challenge, shared_state: []const u8, data: *const Data, security: *const Security, commitment: *const Commitment, n: *const Dm) void {
        self.seed = .{ .shared_state = shared_state, .data = data, .security = security, .commitment = commitment };
        self.g = .init(.of(Seed, &self.seed));
        self.n = n;
    }

    pub fn next(self: *Challenge) Int {
        return hashrng.multGroup(&self.g, self.n);
    }
};

/// `N` as a modulus: odd and 3071..3072 bits (`common.modulusDm`).
fn modulusOf(n: *const Int) ?Dm {
    return common.modulusDm(n);
}

/// The prover's per-prime state: the prime as a modulus and `(p − 1)/2`, for Euler's
/// criterion. Secret; wiped by `wipe`.
const PrimeCtx = struct {
    m: Dm,
    half: Elem,

    fn init(p: *const Int) common.ProveError!PrimeCtx {
        if (p.isNeg() or p.v[0] & 3 != 3) return error.InvalidInput;
        var pe = p.toElem() catch return error.InvalidInput;
        defer std.crypto.secureZero(u64, &pe);
        // The bit length of a prime of a fixed key size is public.
        const m = Dm.fromLimbsBits(&pe, p.bitLen()) catch return error.InvalidInput;
        var h = p.shr1();
        defer h.wipe();
        return .{ .m = m, .half = h.toElem() catch unreachable };
    }

    /// Whether `x mod p` is a non-residue (`x^((p−1)/2) ≠ 1`). Constant time.
    fn nonResidue(self: *const PrimeCtx, x: *const Elem) bool {
        var r = self.m.reduceLimbs(x);
        defer std.crypto.secureZero(u64, &r);
        var t = self.m.pow(&r, &self.half);
        defer std.crypto.secureZero(u64, &t);
        return !Dm.isOne(&t);
    }

    fn wipe(self: *PrimeCtx) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

/// The proof with the commitment `w` given (the KAT path). `w` must be a unit of
/// `Z_N` with Jacobi symbol −1, `secret` Blum primes with `p·q = N`.
/// KAT only: a fixed or reused commitment `w` breaks zero-knowledge; use `prove()`.
pub fn proveWithCommitment(shared_state: []const u8, data: *const Data, security: *const Security, secret: *const Secret, w: *const Int, out: *Proof) common.ProveError!void {
    const r = proveWithCommitmentUnburned(shared_state, data, security, secret, w, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveWithCommitmentUnburned(shared_state: []const u8, data: *const Data, security: *const Security, secret: *const Secret, w: *const Int, out: *Proof) common.ProveError!void {
    if (security.m != params.m) return error.InvalidParams;
    const dn = modulusOf(&data.n) orelse return error.InvalidInput;
    var pq = secret.p.mul(&secret.q);
    defer pq.wipe();
    if (!pq.eql(&data.n)) return error.InvalidInput;
    var cp = try PrimeCtx.init(&secret.p);
    defer cp.wipe();
    var cq = try PrimeCtx.init(&secret.q);
    defer cq.wipe();
    if (!num.inMultGroup(&dn, w)) return error.InvalidInput;
    const we = w.toElem() catch unreachable;
    const w_p = cp.nonResidue(&we);
    if (w_p == cq.nonResidue(&we)) return error.InvalidInput; // Jacobi(w, N) ≠ −1

    // φ, d = N⁻¹ mod φ, e = (φ + 4)/8
    const one = Int.fromU64(1);
    var pm1 = secret.p.sub(&one);
    defer pm1.wipe();
    var qm1 = secret.q.sub(&one);
    defer qm1.wipe();
    var phi = pm1.mul(&qm1);
    defer phi.wipe();
    var phi_e = phi.toElem() catch unreachable;
    defer std.crypto.secureZero(u64, &phi_e);
    var d: Elem = undefined;
    defer std.crypto.secureZero(u64, &d);
    if (!dn.inverseOfModulus(&phi_e, &d)) return error.InvalidInput;
    var e_int = phi.add(&Int.fromU64(4)).shr1().shr1().shr1();
    defer e_int.wipe();
    var e_b = e_int.toElem() catch unreachable;
    defer std.crypto.secureZero(u64, &e_b);

    out.commitment = .{ .w = w.* };
    common.declassify(&out.commitment);
    var ch: Challenge = undefined;
    ch.init(shared_state, data, security, &out.commitment, &dn);
    for (&out.points) |*pt| {
        const y = ch.next();
        const ye = y.toElem() catch unreachable;
        pt.z = Int.fromElem(&dn.pow(&ye, &d));
        const u_p = cp.nonResidue(&ye);
        const u_q = cq.nonResidue(&ye);
        const b = u_p != u_q;
        const a = u_p != (b and w_p);
        const neg = dn.neg(&ye);
        var ya = Dm.select(a, &neg, &ye);
        defer std.crypto.secureZero(u64, &ya);
        var yw = dn.mul(&ya, &we);
        defer std.crypto.secureZero(u64, &yw);
        var y2 = Dm.select(b, &yw, &ya);
        defer std.crypto.secureZero(u64, &y2);
        var r1 = dn.pow(&y2, &e_b);
        defer std.crypto.secureZero(u64, &r1);
        pt.x = Int.fromElem(&dn.pow(&r1, &e_b));
        pt.a = a;
        pt.b = b;
    }
}

/// The prover: samples `w` from `random` (a CSPRNG).
pub fn prove(shared_state: []const u8, data: *const Data, security: *const Security, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    const r = proveUnburned(shared_state, data, security, secret, random, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveUnburned(shared_state: []const u8, data: *const Data, security: *const Security, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    const dn = modulusOf(&data.n) orelse return error.InvalidInput;
    var cp = try PrimeCtx.init(&secret.p);
    defer cp.wipe();
    var cq = try PrimeCtx.init(&secret.q);
    defer cq.wipe();
    // `sample_invertible_with_neg_jacobi`: the Jacobi symbol through the factors.
    var w = common.sampleUnit(random, &dn);
    var tries: usize = 0;
    while (true) : (tries += 1) {
        if (tries > 256) return error.InvalidInput; // not a product of two odd primes
        const we = w.toElem() catch unreachable;
        if (cp.nonResidue(&we) != cq.nonResidue(&we)) break;
        w = common.sampleUnit(random, &dn);
    }
    return proveWithCommitmentUnburned(shared_state, data, security, secret, &w, out);
}

/// The verifier (the crate's checks; every proof value is held below `N` by the
/// `Z*_N` checks before it is exponentiated).
pub fn verify(shared_state: []const u8, data: *const Data, security: *const Security, proof: *const Proof) bool {
    if (security.m != params.m) return false;
    const dn = modulusOf(&data.n) orelse return false; // also rejects an even N
    var prng = std.Random.DefaultPrng.init(0x5eed_6d6f_64);
    if (dn.isProbablePrime(prng.random(), primality_rounds)) return false;
    if (!num.inMultGroup(&dn, &proof.commitment.w)) return false;
    const we = proof.commitment.w.toElem() catch return false;
    var nbuf: [num.bits / 8]u8 = undefined;
    const n_be = data.n.magnitudeBE(&nbuf);
    var ch: Challenge = undefined;
    ch.init(shared_state, data, security, &proof.commitment, &dn);
    for (&proof.points) |*pt| {
        const y = ch.next();
        if (!num.inMultGroup(&dn, &pt.x) or !num.inMultGroup(&dn, &pt.z)) return false;
        const ye = y.toElem() catch return false;
        const ze = pt.z.toElem() catch return false;
        if (!Dm.eql(&dn.powPublic(&ze, n_be), &ye)) return false;
        var want = if (pt.a) dn.neg(&ye) else ye;
        if (pt.b) want = dn.mul(&want, &we);
        const xe = pt.x.toElem() catch return false;
        if (!Dm.eql(&dn.sq(&dn.sq(&xe)), &want)) return false;
    }
    return true;
}

const testing = std.testing;
const tv = @import("testvec_test.zig");

test "cggmp24 Πmod: KAT challenge, prove, verify, tamper" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "mod" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const own = try encode.auxProofMod("zig-libs threshold_ecdsa cggmp24 oracle: proofs", &@as([32]u8, @splat('Z')), 0);
    try testing.expectEqualSlices(u8, ss, own.slice());
    const data: Data = .{ .n = tv.int(f, &.{ "public", "n" }) };
    const sec: Security = .{};
    const sk: Secret = .{ .p = tv.int(f, &.{ "witness", "p" }), .q = tv.int(f, &.{ "witness", "q" }) };
    const w = tv.int(f, &.{ "commitment", "w" });

    // the challenge stream: the first four values and a digest of all m
    const dn = modulusOf(&data.n).?;
    const cm: Commitment = .{ .w = w };
    var ch: Challenge = undefined;
    ch.init(ss, &data, &sec, &cm, &dn);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    const first4 = tv.get(f, &.{"challenge_first_4_ys"}).array.items;
    for (0..params.m) |i| {
        const y = ch.next();
        if (i < 4) try testing.expect(y.eql(&(try Int.fromHex(first4[i].string))));
        var buf: [num.bits / 8]u8 = undefined;
        h.update(y.magnitudeBE(&buf));
    }
    var want_digest: [32]u8 = undefined;
    _ = tv.bytes(&want_digest, tv.str(f, &.{"challenge_ys_sha256"}));
    try testing.expectEqualSlices(u8, &want_digest, &h.finalResult());

    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    try proveWithCommitment(ss, &data, &sec, &sk, &w, p);
    const pts = tv.get(f, &.{"points"}).array.items;
    try testing.expectEqual(params.m, pts.len);
    for (pts, &p.points) |j, *pt| {
        try testing.expect(pt.x.eql(&(try Int.fromHex(j.object.get("x").?.string))));
        try testing.expect(pt.z.eql(&(try Int.fromHex(j.object.get("z").?.string))));
        try testing.expectEqual(j.object.get("a").?.bool, pt.a);
        try testing.expectEqual(j.object.get("b").?.bool, pt.b);
    }
    try testing.expect(verify(ss, &data, &sec, p));

    const bad = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(bad);
    bad.* = p.*;
    bad.points[77].a = !bad.points[77].a;
    try testing.expect(!verify(ss, &data, &sec, bad));
    bad.* = p.*;
    bad.points[3].z = p.points[3].z.add(&Int.fromU64(1));
    try testing.expect(!verify(ss, &data, &sec, bad));
    bad.* = p.*;
    bad.points[0].x = data.n; // not below N
    try testing.expect(!verify(ss, &data, &sec, bad));
    // a prime "modulus" is refused before any point is looked at
    const prime_data: Data = .{ .n = sk.p };
    try testing.expect(!verify(ss, &prime_data, &sec, p));

    var prng = std.Random.DefaultPrng.init(0x30d);
    try prove(ss, &data, &sec, &sk, prng.random(), bad);
    try testing.expect(verify(ss, &data, &sec, bad));
    const wrong: Secret = .{ .p = sk.q, .q = sk.q };
    try testing.expectError(error.InvalidInput, proveWithCommitment(ss, &data, &sec, &wrong, &w, bad));
    // M2: a modulus outside 3071..3072 bits (or even) is refused by prover and verifier
    const too_small: Data = .{ .n = Int.pow2(params.modulus_bits_min - 2).add(&Int.fromU64(1)) };
    const too_large: Data = .{ .n = Int.pow2(params.modulus_bits_max).add(&Int.fromU64(1)) };
    for ([_]*const Data{ &too_small, &too_large }) |d| {
        try testing.expect(!verify(ss, d, &sec, p));
        try testing.expectError(error.InvalidInput, proveWithCommitment(ss, d, &sec, &sk, &w, bad));
        try testing.expectError(error.InvalidInput, prove(ss, d, &sec, &sk, prng.random(), bad));
    }
    try testing.expect(modulusOf(&data.n) != null);
    try testing.expect(modulusOf(&too_small.n) == null);
    try testing.expect(modulusOf(&too_large.n) == null);
}

test "cggmp24 Πmod: a proof whose commitment holds the twin w + N, correctly re-signed, is refused" {
    // The challenge hashes the commitment, so only a prover who signs the twin itself can make the
    // equations hold (they are mod N); `verify` must still refuse it: the value is not below N.
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "mod" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const data: Data = .{ .n = tv.int(f, &.{ "public", "n" }) };
    const sec: Security = .{};
    const sk: Secret = .{ .p = tv.int(f, &.{ "witness", "p" }), .q = tv.int(f, &.{ "witness", "q" }) };
    // The KAT `w` is as large as N, so its twin w + N is wider than the modulus' limbs and the
    // verifier's arithmetic would truncate it (`DynModint` reads only the low limbs of an operand).
    try twinOfWIsRefused(ss, &data, &sec, &sk, &tv.int(f, &.{ "commitment", "w" }));
    // A small non-residue `w` (the prover may pick any Jacobi -1 unit) has a twin w + N that
    // still fits the limbs: it is read at its true value, the equations hold, and ONLY the
    // `inMultGroup` guard on the commitment (the value is not below N) refuses it.
    var cp0 = try PrimeCtx.init(&sk.p);
    var cq0 = try PrimeCtx.init(&sk.q);
    var small: u64 = 2;
    while (small < 200) : (small += 1) {
        const we0 = Int.fromU64(small).toElem() catch unreachable;
        if (cp0.nonResidue(&we0) != cq0.nonResidue(&we0)) break;
    }
    try testing.expect(small < 200);
    const w_small = Int.fromU64(small);
    const limb_bits = ((data.n.bitLen() + 63) / 64) * 64;
    try testing.expect(w_small.add(&data.n).bitLen() <= limb_bits);
    try twinOfWIsRefused(ss, &data, &sec, &sk, &w_small);
}

fn twinOfWIsRefused(ss: []const u8, data: *const Data, sec: *const Security, sk: *const Secret, wp: *const Int) !void {
    const w = wp.*;
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    try proveWithCommitment(ss, data, sec, sk, &w, p);
    try testing.expect(verify(ss, data, sec, p));

    // The prover of `proveWithCommitmentUnburned`, with the challenge drawn over w + N.
    const dn = modulusOf(&data.n).?;
    var cp = try PrimeCtx.init(&sk.p);
    var cq = try PrimeCtx.init(&sk.q);
    const we = w.toElem() catch unreachable;
    const w_p = cp.nonResidue(&we);
    const one = Int.fromU64(1);
    const phi = sk.p.sub(&one).mul(&sk.q.sub(&one));
    var phi_e = phi.toElem() catch unreachable;
    var d: Elem = undefined;
    try testing.expect(dn.inverseOfModulus(&phi_e, &d));
    const e_int = phi.add(&Int.fromU64(4)).shr1().shr1().shr1();
    const e_b = e_int.toElem() catch unreachable;
    const tw = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(tw);
    tw.commitment = .{ .w = w.add(&data.n) };
    var ch: Challenge = undefined;
    ch.init(ss, data, sec, &tw.commitment, &dn);
    for (&tw.points) |*pt| {
        const y = ch.next();
        const ye = y.toElem() catch unreachable;
        pt.z = Int.fromElem(&dn.pow(&ye, &d));
        const u_p = cp.nonResidue(&ye);
        const u_q = cq.nonResidue(&ye);
        const b = u_p != u_q;
        const a = u_p != (b and w_p);
        const neg = dn.neg(&ye);
        const ya = Dm.select(a, &neg, &ye);
        const yw = dn.mul(&ya, &we);
        const y2 = Dm.select(b, &yw, &ya);
        const r1 = dn.pow(&y2, &e_b);
        pt.x = Int.fromElem(&dn.pow(&r1, &e_b));
        pt.a = a;
        pt.b = b;
    }
    try testing.expect(!verify(ss, data, sec, tw));
}
