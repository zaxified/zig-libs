// SPDX-License-Identifier: MIT

//! Πaff-g — Paillier affine operation with group commitment in range (spec Πaff-g;
//! crate `paillier_zk::paillier_affine_operation_in_range`, 0.7.0). Presigning round 2
//! sends ψ (with `X = Γ_i`) and ψ̂ (with the Lagrange-weighted public share). The
//! statement: `D = C^x · enc_{N_j}(y; ρ)`, `Y = enc_{N_i}(y; ρ_y)`, `X = x·G`,
//! `|x| ≤ 2^l_x`, `|y| ≤ 2^l_y`.
//!
//! ```text
//! commit:  α ← ±2^(lx+ε), β ← ±2^(ly+ε), r ← Z*_Nj, r_y ← Z*_Ni,
//!          γ, δ ← ±2^(lx+ε)·N̂, m, μ ← ±2^lx·N̂
//!          A = C^α·enc_j(β; r), B_x = α·G, B_y = enc_i(β; r_y),
//!          E = s^α t^γ, S = s^x t^m, F = s^β t^δ, T = s^y t^μ
//! e      = from_rng_half_pm(HashRng(tag {shared_state, aux, security, data, commitment}), q)
//! prove:   z1 = α + e·x, z2 = β + e·y, z3 = γ + e·m, z4 = δ + e·μ,
//!          w = r·ρ^e mod N_j, w_y = r_y·ρ_y^e mod N_i
//! verify:  C, D, A ∈ Z*_{Nj²};  Y, B_y ∈ Z*_{Ni²};  E, S, F, T ∈ Z*_N̂;
//!          z1 ∈ ±2^(lx+ε), z2 ∈ ±2^(ly+ε), z3, z4 ∈ ±2^(lx+ε)·N̂;
//!          C^z1·enc_j(z2; w) == A·D^e;  z1·G == B_x + e·X;  enc_i(z2; w_y) == B_y·Y^e;
//!          s^z1 t^z3 == E·S^e;  s^z2 t^z4 == F·T^e
//! ```

const std = @import("std");
const common = @import("common.zig");
const encode = @import("encode.zig");
const num = @import("num.zig");
const params = @import("params.zig");
const burn = @import("burn.zig");
const Int = num.Int;
const Elem = num.Elem;
const Encoder = encode.Encoder;
const Aux = common.Aux;
const PaillierKey = num.PaillierKey;
const Secp256k1 = common.Secp256k1;

pub const tag = "paillier_zk.paillier_affine_operation_in_range.ni_challenge";

pub const Security = struct {
    l_x: usize = params.ell,
    l_y: usize = params.ell_prime,
    epsilon: usize = params.epsilon,

    /// `ℓx + ε` and `ℓy + ε` at most `common.max_security_bits` (`Int.pow2` and the range
    /// products must fit the fixed-width integer).
    pub fn valid(self: *const Security) bool {
        return common.securityOk(&.{ self.l_x, self.epsilon }, common.max_security_bits) and
            common.securityOk(&.{ self.l_y, self.epsilon }, common.max_security_bits);
    }

    fn encode(self: *const Security, e: Encoder) void {
        e.leaf("l_x");
        e.uint(self.l_x);
        e.leaf("l_y");
        e.uint(self.l_y);
        e.leaf("epsilon");
        e.uint(self.epsilon);
        e.structEnd(3, null);
    }
};

/// The statement (crate `Data { key_j, key_i, c, d, y, x }`): `key_j` is the verifier's
/// Paillier key, `key_i` the prover's.
pub const Data = struct {
    key_j: *const PaillierKey,
    key_i: *const PaillierKey,
    c: Int,
    d: Int,
    y: Int,
    x: [33]u8,

    fn encode(self: *const Data, e: Encoder) void {
        e.leaf("key_j");
        e.int(&self.key_j.n_int);
        e.leaf("key_i");
        e.int(&self.key_i.n_int);
        e.leaf("c");
        e.int(&self.c);
        e.leaf("d");
        e.int(&self.d);
        e.leaf("y");
        e.int(&self.y);
        e.leaf("x");
        e.point(&self.x);
        e.structEnd(6, null);
    }
};

pub const Commitment = struct {
    a: Int,
    b_x: [33]u8,
    b_y: Int,
    e: Int,
    s: Int,
    f: Int,
    t: Int,

    fn encode(self: *const Commitment, e: Encoder) void {
        e.leaf("a");
        e.int(&self.a);
        e.leaf("b_x");
        e.point(&self.b_x);
        e.leaf("b_y");
        e.int(&self.b_y);
        e.leaf("e");
        e.int(&self.e);
        e.leaf("s");
        e.int(&self.s);
        e.leaf("f");
        e.int(&self.f);
        e.leaf("t");
        e.int(&self.t);
        e.structEnd(7, null);
    }
};

pub const Proof = struct {
    commitment: Commitment,
    z1: Int,
    z2: Int,
    z3: Int,
    z4: Int,
    w: Int,
    w_y: Int,
};

/// The witness (crate `PrivateData { x, y, nonce, nonce_y }`).
pub const Secret = struct {
    x: Int,
    y: Int,
    /// `ρ ∈ Z*_{N_j}`.
    nonce: Int,
    /// `ρ_y ∈ Z*_{N_i}`.
    nonce_y: Int,
};

pub const NonceSecret = struct {
    alpha: Int,
    beta: Int,
    r: Int,
    r_y: Int,
    gamma: Int,
    delta: Int,
    m: Int,
    mu: Int,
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
        e.leaf("aux");
        self.aux.encode(e);
        e.leaf("security");
        self.security.encode(e);
        e.leaf("data");
        self.data.encode(e);
        e.leaf("commitment");
        self.commitment.encode(e);
        e.structEnd(5, tag);
    }
};

pub fn challenge(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, commitment: *const Commitment) Int {
    const seed: Seed = .{ .shared_state = shared_state, .aux = aux, .data = data, .security = security, .commitment = commitment };
    return common.challengeQ(Seed, &seed);
}

/// KAT only: fixed or reused nonces break zero-knowledge; use `prove()`.
pub fn proveWithNonces(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, nonces: *const NonceSecret, out: *Proof) common.ProveError!void {
    const r = proveWithNoncesUnburned(shared_state, aux, data, security, secret, nonces, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveWithNoncesUnburned(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, nonces: *const NonceSecret, out: *Proof) common.ProveError!void {
    if (!security.valid()) return error.InvalidParams;
    const kj = data.key_j;
    const ki = data.key_i;
    const lx_eps = security.l_x + security.epsilon;
    const ly_eps = security.l_y + security.epsilon;
    const hat_bits = aux.hat_n.bits();
    const hat_lx = common.pow2Times(security.l_x, &aux.hat_n_int);
    const hat_lx_eps = common.pow2Times(lx_eps, &aux.hat_n_int);
    if (!common.absAtMost(&secret.x, &Int.pow2(security.l_x)) or
        !common.absAtMost(&secret.y, &Int.pow2(security.l_y)) or
        !common.absAtMost(&nonces.alpha, &Int.pow2(lx_eps)) or
        !common.absAtMost(&nonces.beta, &Int.pow2(ly_eps)) or
        !common.absAtMost(&nonces.gamma, &hat_lx_eps) or
        !common.absAtMost(&nonces.delta, &hat_lx_eps) or
        !common.absAtMost(&nonces.m, &hat_lx) or
        !common.absAtMost(&nonces.mu, &hat_lx))
        return error.InvalidInput;
    var rho = try common.elemBelow(&kj.n, &secret.nonce);
    defer std.crypto.secureZero(u64, &rho);
    var rho_y = try common.elemBelow(&ki.n, &secret.nonce_y);
    defer std.crypto.secureZero(u64, &rho_y);
    var r = try common.elemBelow(&kj.n, &nonces.r);
    defer std.crypto.secureZero(u64, &r);
    var r_y = try common.elemBelow(&ki.n, &nonces.r_y);
    defer std.crypto.secureZero(u64, &r_y);
    // `C` must be a unit of Z_{N_j²}, as the crate's `omul` requires (fast-paillier
    // `encryption_key.rs:126`): a non-unit base is refused, not exponentiated.
    if (!num.inMultGroup(&kj.nn, &data.c)) return error.InvalidInput;
    const c = data.c.toElem() catch return error.InvalidInput;

    // A = C^α · enc_j(β; r)
    var c_alpha = num.powSecret(&kj.nn, &c, &nonces.alpha, lx_eps + 1) catch return error.InvalidInput;
    defer std.crypto.secureZero(u64, &c_alpha);
    var enc_beta = kj.encrypt(&nonces.beta, &r);
    defer std.crypto.secureZero(u64, &enc_beta);
    out.commitment.a = Int.fromElem(&kj.nn.mul(&c_alpha, &enc_beta));
    var alpha_s = common.intToScalar(&nonces.alpha);
    defer std.crypto.secureZero(u8, &alpha_s);
    out.commitment.b_x = common.toSec1(common.mulSecret(Secp256k1.basePoint, &alpha_s));
    out.commitment.b_y = Int.fromElem(&ki.encrypt(&nonces.beta, &r_y));
    out.commitment.e = Int.fromElem(&(try aux.combineSecret(&nonces.alpha, lx_eps + 1, &nonces.gamma, lx_eps + hat_bits)));
    out.commitment.s = Int.fromElem(&(try aux.combineSecret(&secret.x, security.l_x + 1, &nonces.m, security.l_x + hat_bits)));
    out.commitment.f = Int.fromElem(&(try aux.combineSecret(&nonces.beta, ly_eps + 1, &nonces.delta, lx_eps + hat_bits)));
    out.commitment.t = Int.fromElem(&(try aux.combineSecret(&secret.y, security.l_y + 1, &nonces.mu, security.l_x + hat_bits)));

    common.declassify(&out.commitment);
    const e = challenge(shared_state, aux, data, security, &out.commitment);
    var t = e.mul(&secret.x);
    defer t.wipe();
    out.z1 = nonces.alpha.add(&t);
    t = e.mul(&secret.y);
    out.z2 = nonces.beta.add(&t);
    t = e.mul(&nonces.m);
    out.z3 = nonces.gamma.add(&t);
    t = e.mul(&nonces.mu);
    out.z4 = nonces.delta.add(&t);
    var pe = num.powPublic(&kj.n, &rho, &e) catch return error.InvalidInput;
    defer std.crypto.secureZero(u64, &pe);
    out.w = Int.fromElem(&kj.n.mul(&r, &pe));
    pe = num.powPublic(&ki.n, &rho_y, &e) catch return error.InvalidInput;
    out.w_y = Int.fromElem(&ki.n.mul(&r_y, &pe));
}

pub fn prove(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    const r = proveUnburned(shared_state, aux, data, security, secret, random, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveUnburned(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    if (!security.valid()) return error.InvalidParams;
    const lx_eps = security.l_x + security.epsilon;
    const hat_lx = common.pow2Times(security.l_x, &aux.hat_n_int);
    const hat_lx_eps = common.pow2Times(lx_eps, &aux.hat_n_int);
    var n: NonceSecret = .{
        .alpha = common.sampleHalfPm(random, &Int.pow2(lx_eps)),
        .beta = common.sampleHalfPm(random, &Int.pow2(security.l_y + security.epsilon)),
        .r = common.sampleUnit(random, &data.key_j.n),
        .r_y = common.sampleUnit(random, &data.key_i.n),
        .gamma = common.sampleHalfPm(random, &hat_lx_eps),
        .delta = common.sampleHalfPm(random, &hat_lx_eps),
        .m = common.sampleHalfPm(random, &hat_lx),
        .mu = common.sampleHalfPm(random, &hat_lx),
    };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&n));
    return proveWithNoncesUnburned(shared_state, aux, data, security, secret, &n, out);
}

pub fn verify(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, proof: *const Proof) bool {
    if (!security.valid()) return false;
    const kj = data.key_j;
    const ki = data.key_i;
    const cm = &proof.commitment;
    if (!num.inMultGroup(&kj.nn, &data.c) or !num.inMultGroup(&kj.nn, &data.d) or
        !num.inMultGroup(&ki.nn, &data.y) or !num.inMultGroup(&kj.nn, &cm.a) or
        !num.inMultGroup(&ki.nn, &cm.b_y) or !aux.inMultGroup(&cm.e) or
        !aux.inMultGroup(&cm.s) or !aux.inMultGroup(&cm.f) or !aux.inMultGroup(&cm.t)) return false;
    const lx_eps = security.l_x + security.epsilon;
    if (!common.inHalfPm(&proof.z1, &Int.pow2(lx_eps))) return false;
    if (!common.inHalfPm(&proof.z2, &Int.pow2(security.l_y + security.epsilon))) return false;
    const r34 = common.pow2Times(lx_eps + 1, &aux.hat_n_int);
    if (!common.inHalfPm(&proof.z3, &r34) or !common.inHalfPm(&proof.z4, &r34)) return false;
    const x_pt = common.pointFromSec1(&data.x) catch return false;
    const bx_pt = common.pointFromSec1(&cm.b_x) catch return false;

    const e = challenge(shared_state, aux, data, security, cm);
    // C^z1 · enc_j(z2; w) == A · D^e
    const z1_at_c = kj.omulPublic(&proof.z1, &data.c) catch return false;
    const enc = kj.encryptChecked(&proof.z2, &proof.w) catch return false;
    const lhs = kj.nn.mul(&z1_at_c, &enc);
    const e_at_d = kj.omulPublic(&e, &data.d) catch return false;
    const ae = cm.a.toElem() catch return false;
    if (!num.Dm.eql(&lhs, &kj.nn.mul(&ae, &e_at_d))) return false;
    // z1·G == B_x + e·X
    const z1s = common.intToScalar(&proof.z1);
    const es = common.intToScalar(&e);
    if (!common.pointEql(common.mulPublic(Secp256k1.basePoint, &z1s), bx_pt.add(common.mulPublic(x_pt, &es)))) return false;
    // enc_i(z2; w_y) == B_y · Y^e
    const lhs3 = ki.encryptChecked(&proof.z2, &proof.w_y) catch return false;
    const e_at_y = ki.omulPublic(&e, &data.y) catch return false;
    const bye = cm.b_y.toElem() catch return false;
    if (!num.Dm.eql(&lhs3, &ki.nn.mul(&bye, &e_at_y))) return false;
    // s^z1 t^z3 == E · S^e;  s^z2 t^z4 == F · T^e
    if (!ringCheck(aux, &proof.z1, &proof.z3, &cm.e, &cm.s, &e)) return false;
    return ringCheck(aux, &proof.z2, &proof.z4, &cm.f, &cm.t, &e);
}

fn ringCheck(aux: *const Aux, z_s: *const Int, z_t: *const Int, base: *const Int, stmt: *const Int, e: *const Int) bool {
    const lhs = aux.combinePublic(z_s, z_t) catch return false;
    const se = stmt.toElem() catch return false;
    const s_e = num.powPublic(&aux.hat_n, &se, e) catch return false;
    const be = base.toElem() catch return false;
    return num.Dm.eql(&lhs, &aux.hat_n.mul(&be, &s_e));
}

const testing = std.testing;
const tv = @import("testvec_test.zig");

test "cggmp24 Πaff-g: KAT prove, challenge, verify, tamper" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "aff_g" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const own = try encode.proofPsi("zig-libs threshold_ecdsa cggmp24 oracle: proofs", 0, false);
    try testing.expectEqualSlices(u8, ss, own.slice());
    const aux = try tv.aux(f);
    const kj = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n_j" }));
    const ki = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n_i" }));
    const data: Data = .{
        .key_j = &kj,
        .key_i = &ki,
        .c = tv.int(f, &.{ "public", "c" }),
        .d = tv.int(f, &.{ "public", "d" }),
        .y = tv.int(f, &.{ "public", "y" }),
        .x = tv.fixed(33, f, &.{ "public", "x" }),
    };
    const sec: Security = .{};
    const sk: Secret = .{
        .x = tv.int(f, &.{ "witness", "x" }),
        .y = tv.int(f, &.{ "witness", "y" }),
        .nonce = tv.int(f, &.{ "witness", "nonce" }),
        .nonce_y = tv.int(f, &.{ "witness", "nonce_y" }),
    };
    const nonces: NonceSecret = .{
        .alpha = tv.int(f, &.{ "private_commitment", "alpha" }),
        .beta = tv.int(f, &.{ "private_commitment", "beta" }),
        .r = tv.int(f, &.{ "private_commitment", "r" }),
        .r_y = tv.int(f, &.{ "private_commitment", "r_y" }),
        .gamma = tv.int(f, &.{ "private_commitment", "gamma" }),
        .delta = tv.int(f, &.{ "private_commitment", "delta" }),
        .m = tv.int(f, &.{ "private_commitment", "m" }),
        .mu = tv.int(f, &.{ "private_commitment", "mu" }),
    };
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    try proveWithNonces(ss, &aux, &data, &sec, &sk, &nonces, p);
    inline for (.{ "a", "b_y", "e", "s", "f", "t" }) |name| {
        try testing.expect(@field(p.commitment, name).eql(&tv.int(f, &.{ "commitment", name })));
    }
    try testing.expectEqualSlices(u8, &tv.fixed(33, f, &.{ "commitment", "b_x" }), &p.commitment.b_x);
    try testing.expect(challenge(ss, &aux, &data, &sec, &p.commitment).eql(&tv.int(f, &.{"challenge"})));
    inline for (.{ "z1", "z2", "z3", "z4", "w", "w_y" }) |name| {
        try testing.expect(@field(p, name).eql(&tv.int(f, &.{ "proof", name })));
    }
    try testing.expect(verify(ss, &aux, &data, &sec, p));
    const bad = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(bad);
    bad.* = p.*;
    bad.z1 = p.z1.add(&Int.fromU64(1));
    try testing.expect(!verify(ss, &aux, &data, &sec, bad));
    bad.* = p.*;
    bad.z2 = Int.pow2(sec.l_y + sec.epsilon - 1).add(&Int.fromU64(1)).negate();
    try testing.expect(!verify(ss, &aux, &data, &sec, bad));
    var prng = std.Random.DefaultPrng.init(0xaff);
    try prove(ss, &aux, &data, &sec, &sk, prng.random(), bad);
    try testing.expect(verify(ss, &aux, &data, &sec, bad));
    // L2: a non-unit base C (N_j is not a unit mod N_j²) is refused by the prover
    var non_unit = data;
    non_unit.c = kj.n_int;
    try testing.expectError(error.InvalidInput, prove(ss, &aux, &non_unit, &sec, &sk, prng.random(), bad));
    try testing.expectError(error.InvalidInput, proveWithNonces(ss, &aux, &non_unit, &sec, &sk, &nonces, bad));
    // L3: security parameters that would overflow `Int` are refused at the entry
    const wide: Security = .{ .l_x = 3000 };
    try testing.expectError(error.InvalidParams, prove(ss, &aux, &data, &wide, &sk, prng.random(), bad));
    try testing.expect(!verify(ss, &aux, &data, &wide, p));
}

test "cggmp24 Πaff-g: a proof whose commitment holds the twin x + N̂ of s, f or t, correctly re-signed, is refused" {
    // The challenge hashes the commitment, so only a prover who signs the twin itself can make the
    // equations hold (they are mod N̂); `verify` must still refuse it: the value is not below N̂.
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "aff_g" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const aux = try tv.aux(f);
    const kj = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n_j" }));
    const ki = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n_i" }));
    const data: Data = .{
        .key_j = &kj,
        .key_i = &ki,
        .c = tv.int(f, &.{ "public", "c" }),
        .d = tv.int(f, &.{ "public", "d" }),
        .y = tv.int(f, &.{ "public", "y" }),
        .x = tv.fixed(33, f, &.{ "public", "x" }),
    };
    const sec: Security = .{};
    const sk: Secret = .{
        .x = tv.int(f, &.{ "witness", "x" }),
        .y = tv.int(f, &.{ "witness", "y" }),
        .nonce = tv.int(f, &.{ "witness", "nonce" }),
        .nonce_y = tv.int(f, &.{ "witness", "nonce_y" }),
    };
    const nonces: NonceSecret = .{
        .alpha = tv.int(f, &.{ "private_commitment", "alpha" }),
        .beta = tv.int(f, &.{ "private_commitment", "beta" }),
        .r = tv.int(f, &.{ "private_commitment", "r" }),
        .r_y = tv.int(f, &.{ "private_commitment", "r_y" }),
        .gamma = tv.int(f, &.{ "private_commitment", "gamma" }),
        .delta = tv.int(f, &.{ "private_commitment", "delta" }),
        .m = tv.int(f, &.{ "private_commitment", "m" }),
        .mu = tv.int(f, &.{ "private_commitment", "mu" }),
    };
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    try proveWithNonces(ss, &aux, &data, &sec, &sk, &nonces, p);
    try testing.expect(verify(ss, &aux, &data, &sec, p));
    const rho = try common.elemBelow(&kj.n, &sk.nonce);
    const rho_y = try common.elemBelow(&ki.n, &sk.nonce_y);
    const r = try common.elemBelow(&kj.n, &nonces.r);
    const r_y = try common.elemBelow(&ki.n, &nonces.r_y);
    const tw = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(tw);
    inline for (.{ "s", "f", "t" }) |name| {
        tw.* = p.*;
        @field(tw.commitment, name) = @field(p.commitment, name).add(&aux.hat_n_int);
        const e = challenge(ss, &aux, &data, &sec, &tw.commitment);
        tw.z1 = nonces.alpha.add(&e.mul(&sk.x));
        tw.z2 = nonces.beta.add(&e.mul(&sk.y));
        tw.z3 = nonces.gamma.add(&e.mul(&nonces.m));
        tw.z4 = nonces.delta.add(&e.mul(&nonces.mu));
        const pe = try num.powPublic(&kj.n, &rho, &e);
        tw.w = Int.fromElem(&kj.n.mul(&r, &pe));
        const pe_y = try num.powPublic(&ki.n, &rho_y, &e);
        tw.w_y = Int.fromElem(&ki.n.mul(&r_y, &pe_y));
        try testing.expect(!verify(ss, &aux, &data, &sec, tw));
    }
}

test "cggmp24 Πaff-g: a twin x + N̂ of s, f or t that still fits the modulus limbs, correctly re-signed, is refused by the group guard alone" {
    // `DynModint` reads only the low limbs of an operand, so a twin x + N̂ >= 2^(64·L) is truncated
    // and fails the equations by itself. A prover grinds the nonce behind the commitment until
    // x + N̂ < 2^(64·L) (probability (2^(64L) - N̂)/N̂ per draw, 0.45 for the KAT N̂); then the
    // twin is used at its true value, the equations hold and only `inMultGroup` refuses it.
    // A twin that is a pow BASE (s, t: raised to e) needs e >= 0 as well: a negative exponent
    // inverts the base first and `Dm.inverse` refuses an operand >= N̂ by itself.
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "aff_g" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const aux = try tv.aux(f);
    const kj = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n_j" }));
    const ki = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n_i" }));
    const data: Data = .{
        .key_j = &kj,
        .key_i = &ki,
        .c = tv.int(f, &.{ "public", "c" }),
        .d = tv.int(f, &.{ "public", "d" }),
        .y = tv.int(f, &.{ "public", "y" }),
        .x = tv.fixed(33, f, &.{ "public", "x" }),
    };
    const sec: Security = .{};
    const sk: Secret = .{
        .x = tv.int(f, &.{ "witness", "x" }),
        .y = tv.int(f, &.{ "witness", "y" }),
        .nonce = tv.int(f, &.{ "witness", "nonce" }),
        .nonce_y = tv.int(f, &.{ "witness", "nonce_y" }),
    };
    const kat: NonceSecret = .{
        .alpha = tv.int(f, &.{ "private_commitment", "alpha" }),
        .beta = tv.int(f, &.{ "private_commitment", "beta" }),
        .r = tv.int(f, &.{ "private_commitment", "r" }),
        .r_y = tv.int(f, &.{ "private_commitment", "r_y" }),
        .gamma = tv.int(f, &.{ "private_commitment", "gamma" }),
        .delta = tv.int(f, &.{ "private_commitment", "delta" }),
        .m = tv.int(f, &.{ "private_commitment", "m" }),
        .mu = tv.int(f, &.{ "private_commitment", "mu" }),
    };
    const hat_lx = common.pow2Times(sec.l_x, &aux.hat_n_int);
    const hat_lx_eps = common.pow2Times(sec.l_x + sec.epsilon, &aux.hat_n_int);
    const limb_bits = ((aux.hat_n_int.bitLen() + 63) / 64) * 64;
    const rho = try common.elemBelow(&kj.n, &sk.nonce);
    const rho_y = try common.elemBelow(&ki.n, &sk.nonce_y);
    var prng = std.Random.DefaultPrng.init(0xaff6);
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    const tw = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(tw);
    // commitment component -> the nonce that only shapes that component (and its response)
    const specs = .{ .{ "s", "m", &hat_lx }, .{ "f", "delta", &hat_lx_eps }, .{ "t", "mu", &hat_lx } };
    inline for (specs) |spec| {
        var nonces = kat;
        var e: Int = undefined;
        var tries: usize = 0;
        while (true) : (tries += 1) {
            try testing.expect(tries < 2000);
            @field(nonces, spec[1]) = common.sampleHalfPm(prng.random(), spec[2]);
            try proveWithNonces(ss, &aux, &data, &sec, &sk, &nonces, p);
            if (@field(p.commitment, spec[0]).add(&aux.hat_n_int).bitLen() > limb_bits) continue;
            tw.* = p.*;
            @field(tw.commitment, spec[0]) = @field(p.commitment, spec[0]).add(&aux.hat_n_int);
            e = challenge(ss, &aux, &data, &sec, &tw.commitment);
            if (!e.isNeg()) break;
        }
        try testing.expect(verify(ss, &aux, &data, &sec, p));
        const r = try common.elemBelow(&kj.n, &nonces.r);
        const r_y = try common.elemBelow(&ki.n, &nonces.r_y);
        tw.z1 = nonces.alpha.add(&e.mul(&sk.x));
        tw.z2 = nonces.beta.add(&e.mul(&sk.y));
        tw.z3 = nonces.gamma.add(&e.mul(&nonces.m));
        tw.z4 = nonces.delta.add(&e.mul(&nonces.mu));
        const pe = try num.powPublic(&kj.n, &rho, &e);
        tw.w = Int.fromElem(&kj.n.mul(&r, &pe));
        const pe_y = try num.powPublic(&ki.n, &rho_y, &e);
        tw.w_y = Int.fromElem(&ki.n.mul(&r_y, &pe_y));
        try testing.expect(!verify(ss, &aux, &data, &sec, tw));
    }
}
