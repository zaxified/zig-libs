// SPDX-License-Identifier: MIT

//! Πenc-elg — Paillier encryption in range with an ElGamal commitment (spec Πenc-elg;
//! crate `paillier_zk::paillier_encryption_in_range_with_el_gamal`, 0.7.0). Presigning
//! round 1 sends two of them, ψ⁰ for `K` and ψ¹ for `G`. The statement: `C = enc_{N0}(x; ρ)`,
//! `B = b·G`, `X = b·A + x·G`, `|x| ≤ 2^ℓ`.
//!
//! ```text
//! commit:  α ← ±2^(ℓ+ε), μ ← ±2^ℓ·N̂, r ← Z*_N0, β ← Z_q, γ ← ±2^(ℓ+ε)·N̂
//!          S = s^x t^μ,  T = s^α t^γ,  D = enc(α; r),  Y = β·A + α·G,  Z = β·G
//! e      = from_rng_half_pm(HashRng(tag {shared_state, aux, security, data, commitment}), q)
//! prove:   z1 = α + e·x,  z2 = r·ρ^e mod N0,  z3 = γ + e·μ,  w = β + e·b
//! verify:  C, D ∈ Z*_{N0²};  S, T ∈ Z*_N̂;  z1 ∈ ±2^(ℓ+ε);  z3 ∈ ±2^(ℓ+ε)·N̂
//!          enc(z1; z2) == D·C^e;  w·A + z1·G == Y + e·X;  w·G == Z + e·B;  s^z1 t^z3 == T·S^e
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
const Fq = common.Fq;

pub const tag = "paillier_zk.encryption_in_range_with_el_gamal.ni_challenge";

pub const Security = struct {
    l: usize = params.ell,
    epsilon: usize = params.epsilon,

    /// `ℓ`, `ε` and `ℓ + ε` at most `common.max_security_bits` (`Int.pow2` and the range
    /// products must fit the fixed-width integer).
    pub fn valid(self: *const Security) bool {
        return common.securityOk(&.{ self.l, self.epsilon }, common.max_security_bits);
    }

    fn encode(self: *const Security, e: Encoder) void {
        e.leaf("l");
        e.uint(self.l);
        e.leaf("epsilon");
        e.uint(self.epsilon);
        e.structEnd(2, null);
    }
};

/// The statement (crate `Data { key, ciphertext, a, b, x }`).
pub const Data = struct {
    key: *const PaillierKey,
    ciphertext: Int,
    a: [33]u8,
    b: [33]u8,
    x: [33]u8,

    fn encode(self: *const Data, e: Encoder) void {
        e.leaf("key");
        e.int(&self.key.n_int);
        e.leaf("ciphertext");
        e.int(&self.ciphertext);
        e.leaf("a");
        e.point(&self.a);
        e.leaf("b");
        e.point(&self.b);
        e.leaf("x");
        e.point(&self.x);
        e.structEnd(5, null);
    }
};

pub const Commitment = struct {
    s: Int,
    t: Int,
    d: Int,
    y: [33]u8,
    z: [33]u8,

    fn encode(self: *const Commitment, e: Encoder) void {
        e.leaf("s");
        e.int(&self.s);
        e.leaf("t");
        e.int(&self.t);
        e.leaf("d");
        e.int(&self.d);
        e.leaf("y");
        e.point(&self.y);
        e.leaf("z");
        e.point(&self.z);
        e.structEnd(5, null);
    }
};

pub const Proof = struct {
    commitment: Commitment,
    z1: Int,
    z2: Int,
    z3: Int,
    w: [32]u8,
};

/// The witness: plaintext `x` (|x| ≤ 2^ℓ), nonce `ρ ∈ Z*_N0`, ElGamal randomness `b`.
pub const Secret = struct {
    plaintext: Int,
    nonce: Int,
    b: [32]u8,
};

pub const NonceSecret = struct {
    alpha: Int,
    mu: Int,
    r: Int,
    beta: [32]u8,
    gamma: Int,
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
    const n0 = data.key;
    const l_eps = security.l + security.epsilon;
    const hat_bits = aux.hat_n.bits();
    const a_pt = common.pointFromSec1(&data.a) catch return error.InvalidInput;
    if (!common.absAtMost(&secret.plaintext, &Int.pow2(security.l))) return error.InvalidInput;
    var rho = try common.elemBelow(&n0.n, &secret.nonce);
    defer std.crypto.secureZero(u64, &rho);
    var r = try common.elemBelow(&n0.n, &nonces.r);
    defer std.crypto.secureZero(u64, &r);
    if (!common.absAtMost(&nonces.alpha, &Int.pow2(l_eps)) or
        !common.absAtMost(&nonces.mu, &common.pow2Times(security.l, &aux.hat_n_int)) or
        !common.absAtMost(&nonces.gamma, &common.pow2Times(l_eps, &aux.hat_n_int)))
        return error.InvalidInput;
    var b = common.scalarFromBytes(&secret.b) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&b));
    var beta = common.scalarFromBytes(&nonces.beta) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&beta));

    out.commitment.s = Int.fromElem(&(try aux.combineSecret(&secret.plaintext, security.l + 1, &nonces.mu, security.l + hat_bits)));
    out.commitment.t = Int.fromElem(&(try aux.combineSecret(&nonces.alpha, l_eps + 1, &nonces.gamma, l_eps + hat_bits)));
    out.commitment.d = Int.fromElem(&n0.encrypt(&nonces.alpha, &r));
    var alpha_s = common.intToScalar(&nonces.alpha);
    defer std.crypto.secureZero(u8, &alpha_s);
    out.commitment.y = common.toSec1(common.mulSecret(a_pt, &nonces.beta).add(common.mulSecret(Secp256k1.basePoint, &alpha_s)));
    out.commitment.z = common.toSec1(common.mulSecret(Secp256k1.basePoint, &nonces.beta));

    common.declassify(&out.commitment);
    const e = challenge(shared_state, aux, data, security, &out.commitment);
    var t = e.mul(&secret.plaintext);
    defer t.wipe();
    out.z1 = nonces.alpha.add(&t);
    var rho_e = num.powPublic(&n0.n, &rho, &e) catch return error.InvalidInput;
    defer std.crypto.secureZero(u64, &rho_e);
    out.z2 = Int.fromElem(&n0.n.mul(&r, &rho_e));
    t = e.mul(&nonces.mu);
    out.z3 = nonces.gamma.add(&t);
    const es = Fq.fromBytes(common.intToScalar(&e), .big) catch unreachable;
    out.w = beta.add(es.mul(b)).toBytes(.big);
}

pub fn prove(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    const r = proveUnburned(shared_state, aux, data, security, secret, random, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveUnburned(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    if (!security.valid()) return error.InvalidParams;
    const l_eps = security.l + security.epsilon;
    var n: NonceSecret = .{
        .alpha = common.sampleHalfPm(random, &Int.pow2(l_eps)),
        .mu = common.sampleHalfPm(random, &common.pow2Times(security.l, &aux.hat_n_int)),
        .r = common.sampleUnit(random, &data.key.n),
        .beta = common.sampleScalar(random),
        .gamma = common.sampleHalfPm(random, &common.pow2Times(l_eps, &aux.hat_n_int)),
    };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&n));
    return proveWithNoncesUnburned(shared_state, aux, data, security, secret, &n, out);
}

pub fn verify(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, proof: *const Proof) bool {
    if (!security.valid()) return false;
    const n0 = data.key;
    const c = &proof.commitment;
    if (!num.inMultGroup(&n0.nn, &data.ciphertext) or !aux.inMultGroup(&c.s) or
        !aux.inMultGroup(&c.t) or !num.inMultGroup(&n0.nn, &c.d)) return false;
    const l_eps = security.l + security.epsilon;
    if (!common.inHalfPm(&proof.z1, &Int.pow2(l_eps))) return false;
    if (!common.inHalfPm(&proof.z3, &common.pow2Times(l_eps + 1, &aux.hat_n_int))) return false;
    const a_pt = common.pointFromSec1(&data.a) catch return false;
    const b_pt = common.pointFromSec1(&data.b) catch return false;
    const x_pt = common.pointFromSec1(&data.x) catch return false;
    const y_pt = common.pointFromSec1(&c.y) catch return false;
    const z_pt = common.pointFromSec1(&c.z) catch return false;
    _ = common.scalarFromBytes(&proof.w) catch return false;

    const e = challenge(shared_state, aux, data, security, c);
    const lhs = n0.encryptChecked(&proof.z1, &proof.z2) catch return false;
    const e_at_c = n0.omulPublic(&e, &data.ciphertext) catch return false;
    const de = c.d.toElem() catch return false;
    if (!num.Dm.eql(&lhs, &n0.nn.mul(&de, &e_at_c))) return false;

    const es = common.intToScalar(&e);
    const z1s = common.intToScalar(&proof.z1);
    const g = Secp256k1.basePoint;
    const lhs8 = common.mulPublic(a_pt, &proof.w).add(common.mulPublic(g, &z1s));
    if (!common.pointEql(lhs8, y_pt.add(common.mulPublic(x_pt, &es)))) return false;
    if (!common.pointEql(common.mulPublic(g, &proof.w), z_pt.add(common.mulPublic(b_pt, &es)))) return false;

    const lhs10 = aux.combinePublic(&proof.z1, &proof.z3) catch return false;
    const se = c.s.toElem() catch return false;
    const s_e = num.powPublic(&aux.hat_n, &se, &e) catch return false;
    const te = c.t.toElem() catch return false;
    return num.Dm.eql(&lhs10, &aux.hat_n.mul(&te, &s_e));
}

const testing = std.testing;
const tv = @import("testvec_test.zig");

test "cggmp24 Πenc-elg: KAT prove, challenge, verify, tamper" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "enc_elg" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const own = try encode.proofEnc("zig-libs threshold_ecdsa cggmp24 oracle: proofs", 0, 0);
    try testing.expectEqualSlices(u8, ss, own.slice());
    const aux = try tv.aux(f);
    const key = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n0" }));
    const data: Data = .{
        .key = &key,
        .ciphertext = tv.int(f, &.{ "public", "k" }),
        .a = tv.fixed(33, f, &.{ "public", "a" }),
        .b = tv.fixed(33, f, &.{ "public", "b" }),
        .x = tv.fixed(33, f, &.{ "public", "x" }),
    };
    const sec: Security = .{};
    const sk: Secret = .{
        .plaintext = tv.int(f, &.{ "witness", "k" }),
        .nonce = tv.int(f, &.{ "witness", "rho" }),
        .b = tv.fixed(32, f, &.{ "witness", "b" }),
    };
    const nonces: NonceSecret = .{
        .alpha = tv.int(f, &.{ "private_commitment", "alpha" }),
        .mu = tv.int(f, &.{ "private_commitment", "mu" }),
        .r = tv.int(f, &.{ "private_commitment", "r" }),
        .beta = tv.fixed(32, f, &.{ "private_commitment", "beta" }),
        .gamma = tv.int(f, &.{ "private_commitment", "gamma" }),
    };
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    try proveWithNonces(ss, &aux, &data, &sec, &sk, &nonces, p);
    try testing.expect(p.commitment.s.eql(&tv.int(f, &.{ "commitment", "s" })));
    try testing.expect(p.commitment.t.eql(&tv.int(f, &.{ "commitment", "t" })));
    try testing.expect(p.commitment.d.eql(&tv.int(f, &.{ "commitment", "d" })));
    try testing.expectEqualSlices(u8, &tv.fixed(33, f, &.{ "commitment", "y" }), &p.commitment.y);
    try testing.expectEqualSlices(u8, &tv.fixed(33, f, &.{ "commitment", "z" }), &p.commitment.z);
    try testing.expect(challenge(ss, &aux, &data, &sec, &p.commitment).eql(&tv.int(f, &.{"challenge"})));
    try testing.expect(p.z1.eql(&tv.int(f, &.{ "proof", "z1" })));
    try testing.expect(p.z2.eql(&tv.int(f, &.{ "proof", "z2" })));
    try testing.expect(p.z3.eql(&tv.int(f, &.{ "proof", "z3" })));
    try testing.expectEqualSlices(u8, &tv.fixed(32, f, &.{ "proof", "w" }), &p.w);
    try testing.expect(verify(ss, &aux, &data, &sec, p));
    const bad = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(bad);
    bad.* = p.*;
    bad.z1 = p.z1.add(&Int.fromU64(1));
    try testing.expect(!verify(ss, &aux, &data, &sec, bad));
    var prng = std.Random.DefaultPrng.init(0xe1e);
    try prove(ss, &aux, &data, &sec, &sk, prng.random(), bad);
    try testing.expect(verify(ss, &aux, &data, &sec, bad));
}
