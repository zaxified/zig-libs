// SPDX-License-Identifier: MIT

//! Πfac — no small factor: `N = p·q` with `p, q > 2^ℓ` (spec Πfac; crate
//! `paillier_zk::no_small_factor`, 0.7.0). Aux-info round 3 sends one per peer, under
//! that peer's ring-Pedersen parameters.
//!
//! ```text
//! commit:  α, β ← ±2^(ℓ+ε)·√N, μ, ν ← ±2^ℓ·N̂, r ← ±2^(ℓ+ε)·N·N̂, x, y ← ±2^(ℓ+ε)·N̂
//!          P = s^p t^μ, Q = s^q t^ν, A = s^α t^x, B = s^β t^y, T = Q^α t^r
//! e      = from_rng_half_pm(HashRng(tag {shared_state, security, aux, data, commitment}), 2^ℓ)
//! prove:   z1 = α + e·p, z2 = β + e·q, w1 = x + e·μ, w2 = y + e·ν, v = r − e·ν·p
//! verify:  P, Q, A, B, T ∈ Z*_N̂;  z1, z2 ∈ ±2^(ℓ+ε)·√N;  w1, w2 ∈ ±2^(ℓ+ε)·N̂;
//!          v ∈ ±2^(ℓ+ε)·N·N̂;  bits(N) ≥ 4ℓ;  with R = s^N:
//!          s^z1 t^w1 == A·P^e;  s^z2 t^w2 == B·Q^e;  Q^z1 t^v == T·R^e
//! ```
//!
//! `√N` is `⌊√N⌋`, TRUSTED input as in the crate (its aux data carries it): `Data.init`
//! computes it once, with `num.isqrt`, for a modulus that passed the size check; `verify`
//! does not recompute it. A `Data` built by hand with a wrong `n_root` only changes the
//! range bounds the verifier applies, never the algebraic checks.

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
const Aux = common.Aux;

pub const tag = "paillier_zk.no_small_factor.ni_challenge";

pub const Security = struct {
    l: usize = params.ell,
    epsilon: usize = params.epsilon,

    /// `ℓ + ε` stays below 1024: the widest value, `v ∈ ±2^(ℓ+ε)·N·N̂`, must fit `Int`.
    pub fn valid(self: *const Security) bool {
        return common.securityOk(&.{ self.l, self.epsilon }, 1024);
    }

    fn encode(self: *const Security, e: Encoder) void {
        e.leaf("l");
        e.uint(self.l);
        e.leaf("epsilon");
        e.uint(self.epsilon);
        e.structEnd(2, null);
    }
};

/// The statement: the prover's modulus `N` and `⌊√N⌋`.
pub const Data = struct {
    n: Int,
    n_root: Int,

    /// `error.InvalidParams` unless `N` is odd and 3071..3072 bits (the crate's bound,
    /// `cggmp24/src/suite.rs:249-257`).
    pub fn init(n: *const Int) common.ProveError!Data {
        if (!num.inModulusRange(n)) return error.InvalidParams;
        return .{ .n = n.*, .n_root = num.isqrt(n) catch return error.InvalidParams };
    }

    fn encode(self: *const Data, e: Encoder) void {
        e.leaf("n");
        e.int(&self.n);
        e.leaf("n_root");
        e.int(&self.n_root);
        e.structEnd(2, null);
    }
};

pub const Commitment = struct {
    p: Int,
    q: Int,
    a: Int,
    b: Int,
    t: Int,

    fn encode(self: *const Commitment, e: Encoder) void {
        e.leaf("p");
        e.int(&self.p);
        e.leaf("q");
        e.int(&self.q);
        e.leaf("a");
        e.int(&self.a);
        e.leaf("b");
        e.int(&self.b);
        e.leaf("t");
        e.int(&self.t);
        e.structEnd(5, null);
    }
};

pub const Proof = struct {
    commitment: Commitment,
    z1: Int,
    z2: Int,
    w1: Int,
    w2: Int,
    v: Int,
};

/// The factorization `N = p·q`.
pub const Secret = struct {
    p: Int,
    q: Int,
};

pub const NonceSecret = struct {
    alpha: Int,
    beta: Int,
    mu: Int,
    nu: Int,
    r: Int,
    x: Int,
    y: Int,
};

const Seed = struct {
    shared_state: []const u8,
    aux: *const Aux,
    data: *const Data,
    security: *const Security,
    commitment: *const Commitment,
    pub fn encode(self: *const Seed, e: Encoder) void {
        e.leaf("shared_state");
        e.raw(self.shared_state);
        e.leaf("security");
        self.security.encode(e);
        e.leaf("aux");
        self.aux.encode(e);
        e.leaf("data");
        self.data.encode(e);
        e.leaf("commitment");
        self.commitment.encode(e);
        e.structEnd(5, tag);
    }
};

/// `e = from_rng_half_pm(G, 2^ℓ)`, e ∈ [−2^(ℓ−1), 2^(ℓ−1)].
pub fn challenge(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, commitment: *const Commitment) Int {
    const seed: Seed = .{ .shared_state = shared_state, .aux = aux, .data = data, .security = security, .commitment = commitment };
    var g = hashrng.HashRng.init(.of(Seed, &seed));
    return hashrng.halfPm(&g, &Int.pow2(security.l));
}

const Ranges = struct {
    ab: Int, // 2^(ℓ+ε)·√N
    mn: Int, // 2^ℓ·N̂
    r: Int, // 2^(ℓ+ε)·N·N̂
    xy: Int, // 2^(ℓ+ε)·N̂

    fn of(aux: *const Aux, data: *const Data, security: *const Security) Ranges {
        const le = security.l + security.epsilon;
        const nn = data.n.mul(&aux.hat_n_int);
        return .{
            .ab = common.pow2Times(le, &data.n_root),
            .mn = common.pow2Times(security.l, &aux.hat_n_int),
            .r = common.pow2Times(le, &nn),
            .xy = common.pow2Times(le, &aux.hat_n_int),
        };
    }
};

/// KAT only: fixed or reused nonces break zero-knowledge; use `prove()`.
pub fn proveWithNonces(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, nonces: *const NonceSecret, out: *Proof) common.ProveError!void {
    const r = proveWithNoncesUnburned(shared_state, aux, data, security, secret, nonces, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveWithNoncesUnburned(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, nonces: *const NonceSecret, out: *Proof) common.ProveError!void {
    if (!security.valid() or !num.inModulusRange(&data.n)) return error.InvalidParams;
    var pq = secret.p.mul(&secret.q);
    defer pq.wipe();
    if (!pq.eql(&data.n) or secret.p.isNeg() or secret.q.isNeg()) return error.InvalidInput;
    const rg = Ranges.of(aux, data, security);
    if (!common.absAtMost(&nonces.alpha, &rg.ab) or !common.absAtMost(&nonces.beta, &rg.ab) or
        !common.absAtMost(&nonces.mu, &rg.mn) or !common.absAtMost(&nonces.nu, &rg.mn) or
        !common.absAtMost(&nonces.r, &rg.r) or
        !common.absAtMost(&nonces.x, &rg.xy) or !common.absAtMost(&nonces.y, &rg.xy))
        return error.InvalidInput;
    const pbits = data.n.bitLen();
    const ab_bits = rg.ab.bitLen() + 1;
    const mn_bits = rg.mn.bitLen() + 1;
    const xy_bits = rg.xy.bitLen() + 1;

    out.commitment.p = Int.fromElem(&(try aux.combineSecret(&secret.p, pbits, &nonces.mu, mn_bits)));
    out.commitment.q = Int.fromElem(&(try aux.combineSecret(&secret.q, pbits, &nonces.nu, mn_bits)));
    out.commitment.a = Int.fromElem(&(try aux.combineSecret(&nonces.alpha, ab_bits, &nonces.x, xy_bits)));
    out.commitment.b = Int.fromElem(&(try aux.combineSecret(&nonces.beta, ab_bits, &nonces.y, xy_bits)));
    const q_el = out.commitment.q.toElem() catch unreachable;
    var q_alpha = num.powSecret(&aux.hat_n, &q_el, &nonces.alpha, ab_bits) catch return error.InvalidParams;
    defer std.crypto.secureZero(u64, &q_alpha);
    var t_r = num.powSecret(&aux.hat_n, &aux.t, &nonces.r, rg.r.bitLen() + 1) catch return error.InvalidParams;
    defer std.crypto.secureZero(u64, &t_r);
    out.commitment.t = Int.fromElem(&aux.hat_n.mul(&q_alpha, &t_r));

    common.declassify(&out.commitment);
    const e = challenge(shared_state, aux, data, security, &out.commitment);
    var t = e.mul(&secret.p);
    defer t.wipe();
    out.z1 = nonces.alpha.add(&t);
    t = e.mul(&secret.q);
    out.z2 = nonces.beta.add(&t);
    t = e.mul(&nonces.mu);
    out.w1 = nonces.x.add(&t);
    t = e.mul(&nonces.nu);
    out.w2 = nonces.y.add(&t);
    var nu_p = nonces.nu.mul(&secret.p);
    defer nu_p.wipe();
    t = e.mul(&nu_p);
    out.v = nonces.r.sub(&t);
}

pub fn prove(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    const r = proveUnburned(shared_state, aux, data, security, secret, random, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveUnburned(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    if (!security.valid() or !num.inModulusRange(&data.n)) return error.InvalidParams;
    const rg = Ranges.of(aux, data, security);
    var n: NonceSecret = .{
        .alpha = common.sampleHalfPm(random, &rg.ab),
        .beta = common.sampleHalfPm(random, &rg.ab),
        .mu = common.sampleHalfPm(random, &rg.mn),
        .nu = common.sampleHalfPm(random, &rg.mn),
        .r = common.sampleHalfPm(random, &rg.r),
        .x = common.sampleHalfPm(random, &rg.xy),
        .y = common.sampleHalfPm(random, &rg.xy),
    };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&n));
    return proveWithNoncesUnburned(shared_state, aux, data, security, secret, &n, out);
}

pub fn verify(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, proof: *const Proof) bool {
    // size first (`N` 3071..3072 bits, `bits(N) >= 4ℓ`), before any range is built from it
    if (!security.valid() or !num.inModulusRange(&data.n)) return false;
    if (data.n.bitLen() < 4 * security.l) return false;
    const c = &proof.commitment;
    if (!aux.inMultGroup(&c.p) or !aux.inMultGroup(&c.q) or !aux.inMultGroup(&c.a) or
        !aux.inMultGroup(&c.b) or !aux.inMultGroup(&c.t)) return false;
    const le = security.l + security.epsilon;
    const r_z = common.pow2Times(le, &data.n_root);
    if (!common.inHalfPm(&proof.z1, &r_z) or !common.inHalfPm(&proof.z2, &r_z)) return false;
    const r_w = common.pow2Times(le + 1, &aux.hat_n_int);
    if (!common.inHalfPm(&proof.w1, &r_w) or !common.inHalfPm(&proof.w2, &r_w)) return false;
    const nn = data.n.mul(&aux.hat_n_int);
    if (!common.inHalfPm(&proof.v, &common.pow2Times(le + 1, &nn))) return false;

    const e = challenge(shared_state, aux, data, security, c);
    if (!ringCheck(aux, &proof.z1, &proof.w1, &c.a, &c.p, &e)) return false;
    if (!ringCheck(aux, &proof.z2, &proof.w2, &c.b, &c.q, &e)) return false;
    // Q^z1 · t^v == T · R^e,  R = s^N
    const r_pt = num.powPublic(&aux.hat_n, &aux.s, &data.n) catch return false;
    const qe = c.q.toElem() catch return false;
    const q_z1 = num.powPublic(&aux.hat_n, &qe, &proof.z1) catch return false;
    const t_v = num.powPublic(&aux.hat_n, &aux.t, &proof.v) catch return false;
    const lhs = aux.hat_n.mul(&q_z1, &t_v);
    const te = c.t.toElem() catch return false;
    const r_e = num.powPublic(&aux.hat_n, &r_pt, &e) catch return false;
    if (!Dm.eql(&lhs, &aux.hat_n.mul(&te, &r_e))) return false;
    return aux.inMultGroup(&Int.fromElem(&lhs));
}

/// `s^z t^w == base·stmt^e` and the left side a unit (crate checks 12–15).
fn ringCheck(aux: *const Aux, z: *const Int, w: *const Int, base: *const Int, stmt: *const Int, e: *const Int) bool {
    const lhs = aux.combinePublic(z, w) catch return false;
    const se = stmt.toElem() catch return false;
    const s_e = num.powPublic(&aux.hat_n, &se, e) catch return false;
    const be = base.toElem() catch return false;
    if (!Dm.eql(&lhs, &aux.hat_n.mul(&be, &s_e))) return false;
    return aux.inMultGroup(&Int.fromElem(&lhs));
}

const testing = std.testing;
const tv = @import("testvec_test.zig");

test "cggmp24 Πfac: KAT prove, challenge, verify, tamper" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "fac" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const own = try encode.auxProofFac("zig-libs threshold_ecdsa cggmp24 oracle: proofs", &@as([32]u8, @splat('Z')), 0);
    try testing.expectEqualSlices(u8, ss, own.slice());
    const aux = try tv.aux(f);
    const data = try Data.init(&tv.int(f, &.{ "public", "n" }));
    try testing.expect(data.n_root.eql(&tv.int(f, &.{ "public", "n_root" })));
    const sec: Security = .{};
    const sk: Secret = .{ .p = tv.int(f, &.{ "witness", "p" }), .q = tv.int(f, &.{ "witness", "q" }) };
    var nonces: NonceSecret = undefined;
    inline for (.{ "alpha", "beta", "mu", "nu", "r", "x", "y" }) |name| {
        @field(nonces, name) = tv.int(f, &.{ "private_commitment", name });
    }
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    try proveWithNonces(ss, &aux, &data, &sec, &sk, &nonces, p);
    inline for (.{ "p", "q", "a", "b", "t" }) |name| {
        try testing.expect(@field(p.commitment, name).eql(&tv.int(f, &.{ "commitment", name })));
    }
    try testing.expect(challenge(ss, &aux, &data, &sec, &p.commitment).eql(&tv.int(f, &.{"challenge"})));
    inline for (.{ "z1", "z2", "w1", "w2", "v" }) |name| {
        try testing.expect(@field(p, name).eql(&tv.int(f, &.{ "proof", name })));
    }
    try testing.expect(verify(ss, &aux, &data, &sec, p));
    const bad = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(bad);
    bad.* = p.*;
    bad.z1 = p.z1.add(&Int.fromU64(1));
    try testing.expect(!verify(ss, &aux, &data, &sec, bad));
    bad.* = p.*;
    bad.v = common.pow2Times(sec.l + sec.epsilon, &data.n.mul(&aux.hat_n_int)).add(&Int.fromU64(1));
    try testing.expect(!verify(ss, &aux, &data, &sec, bad));
    var prng = std.Random.DefaultPrng.init(0xfac);
    try prove(ss, &aux, &data, &sec, &sk, prng.random(), bad);
    try testing.expect(verify(ss, &aux, &data, &sec, bad));
    // a wrong factorization is refused by the prover
    const wrong: Secret = .{ .p = sk.p, .q = sk.p };
    try testing.expectError(error.InvalidInput, prove(ss, &aux, &data, &sec, &wrong, prng.random(), bad));
    // M2/M3: the modulus size is checked first, at `Data.init`, `prove` and `verify`
    try testing.expectError(error.InvalidParams, Data.init(&Int.fromU64(15)));
    try testing.expectError(error.InvalidParams, Data.init(&Int.pow2(params.modulus_bits_max).add(&Int.fromU64(1))));
    try testing.expectError(error.InvalidParams, Data.init(&Int.pow2(params.modulus_bits_min - 2).add(&Int.fromU64(1))));
    const small: Data = .{ .n = Int.fromU64(15), .n_root = Int.fromU64(3) };
    try testing.expect(!verify(ss, &aux, &small, &sec, p));
    try testing.expectError(error.InvalidParams, prove(ss, &aux, &small, &sec, &sk, prng.random(), bad));
    const large: Data = .{ .n = Int.pow2(params.modulus_bits_max).add(&Int.fromU64(1)), .n_root = data.n_root };
    try testing.expect(!verify(ss, &aux, &large, &sec, p));
    try testing.expectError(error.InvalidParams, prove(ss, &aux, &large, &sec, &sk, prng.random(), bad));
    // an n_root above the num.isqrt domain cannot even be produced
    try testing.expectError(error.Overflow, num.isqrt(&Int.pow2(4096)));
    // L3: ℓ + ε above the Πfac cap is refused
    const wide: Security = .{ .l = 600, .epsilon = 600 };
    try testing.expect(!verify(ss, &aux, &data, &wide, p));
    try testing.expectError(error.InvalidParams, prove(ss, &aux, &data, &wide, &sk, prng.random(), bad));
}

test "cggmp24 Πfac: a proof whose commitment holds the twin x + N̂ of q, b or t, correctly re-signed, is refused" {
    // The challenge hashes the commitment, so only a prover who signs the twin itself can make the
    // equations hold (they are mod N̂); `verify` must still refuse it: the value is not below N̂.
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "fac" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const aux = try tv.aux(f);
    const data = try Data.init(&tv.int(f, &.{ "public", "n" }));
    const sec: Security = .{};
    const sk: Secret = .{ .p = tv.int(f, &.{ "witness", "p" }), .q = tv.int(f, &.{ "witness", "q" }) };
    var nonces: NonceSecret = undefined;
    inline for (.{ "alpha", "beta", "mu", "nu", "r", "x", "y" }) |name| {
        @field(nonces, name) = tv.int(f, &.{ "private_commitment", name });
    }
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    try proveWithNonces(ss, &aux, &data, &sec, &sk, &nonces, p);
    try testing.expect(verify(ss, &aux, &data, &sec, p));
    const tw = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(tw);
    inline for (.{ "q", "b", "t" }) |name| {
        tw.* = p.*;
        @field(tw.commitment, name) = @field(p.commitment, name).add(&aux.hat_n_int);
        const e = challenge(ss, &aux, &data, &sec, &tw.commitment);
        tw.z1 = nonces.alpha.add(&e.mul(&sk.p));
        tw.z2 = nonces.beta.add(&e.mul(&sk.q));
        tw.w1 = nonces.x.add(&e.mul(&nonces.mu));
        tw.w2 = nonces.y.add(&e.mul(&nonces.nu));
        tw.v = nonces.r.sub(&e.mul(&nonces.nu.mul(&sk.p)));
        try testing.expect(!verify(ss, &aux, &data, &sec, tw));
    }
}

test "cggmp24 Πfac: a twin x + N̂ of q, b or t that still fits the modulus limbs, correctly re-signed, is refused by the group guard alone" {
    // `DynModint` reads only the low limbs of an operand, so a twin x + N̂ >= 2^(64·L) is truncated
    // and fails the equations by itself. A prover grinds one of the nonces behind the commitment
    // until x + N̂ < 2^(64·L) (probability (2^(64L) - N̂)/N̂ per draw, 0.45 for the KAT N̂); then
    // the twin is used at its true value, the equations hold and only `inMultGroup` refuses it.
    // A twin that is a pow BASE needs a non-negative exponent as well (`e`, and `z1` for q): a
    // negative one inverts the base first and `Dm.inverse` refuses an operand >= N̂ by itself.
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "fac" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const aux = try tv.aux(f);
    const data = try Data.init(&tv.int(f, &.{ "public", "n" }));
    const sec: Security = .{};
    const sk: Secret = .{ .p = tv.int(f, &.{ "witness", "p" }), .q = tv.int(f, &.{ "witness", "q" }) };
    var kat: NonceSecret = undefined;
    inline for (.{ "alpha", "beta", "mu", "nu", "r", "x", "y" }) |name| {
        @field(kat, name) = tv.int(f, &.{ "private_commitment", name });
    }
    const rg = Ranges.of(&aux, &data, &sec);
    const limb_bits = ((aux.hat_n_int.bitLen() + 63) / 64) * 64;
    var prng = std.Random.DefaultPrng.init(0xfac7);
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    const tw = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(tw);
    // commitment component -> the nonce that only shapes that component (and its response)
    inline for (.{ .{ "q", "nu", "mn" }, .{ "b", "y", "xy" }, .{ "t", "r", "r" } }) |spec| {
        var nonces = kat;
        var tries: usize = 0;
        while (true) : (tries += 1) {
            try testing.expect(tries < 2000);
            @field(nonces, spec[1]) = common.sampleHalfPm(prng.random(), &@field(rg, spec[2]));
            // z1 = alpha + e·p is dominated by alpha (2^(l+eps)·√N against 2^l·p): its sign is alpha's
            nonces.alpha = common.sampleHalfPm(prng.random(), &rg.ab);
            try proveWithNonces(ss, &aux, &data, &sec, &sk, &nonces, p);
            if (@field(p.commitment, spec[0]).add(&aux.hat_n_int).bitLen() > limb_bits) continue;
            tw.* = p.*;
            @field(tw.commitment, spec[0]) = @field(p.commitment, spec[0]).add(&aux.hat_n_int);
            const e = challenge(ss, &aux, &data, &sec, &tw.commitment);
            tw.z1 = nonces.alpha.add(&e.mul(&sk.p));
            tw.z2 = nonces.beta.add(&e.mul(&sk.q));
            tw.w1 = nonces.x.add(&e.mul(&nonces.mu));
            tw.w2 = nonces.y.add(&e.mul(&nonces.nu));
            tw.v = nonces.r.sub(&e.mul(&nonces.nu.mul(&sk.p)));
            if (!e.isNeg() and !tw.z1.isNeg()) break;
        }
        try testing.expect(verify(ss, &aux, &data, &sec, p));
        try testing.expect(!verify(ss, &aux, &data, &sec, tw));
    }
}
