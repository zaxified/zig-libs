// SPDX-License-Identifier: MIT

//! Πenc — Paillier encryption in range (spec Πenc; crate
//! `paillier_zk::paillier_encryption_in_range`, 0.7.0): `K = enc_{N0}(k; ρ)` with
//! `|k| ≤ 2^ℓ`. cggmp24 0.7.0's protocols do not use it (presigning uses Πenc-elg); it is
//! kept, as in the oracle, as a KAT of the shared machinery.
//!
//! ```text
//! commit:  α ← ±2^(ℓ+ε), μ ← ±2^ℓ·N̂, r ← Z*_N0, γ ← ±2^(ℓ+ε)·N̂
//!          S = s^k t^μ,  A = enc(α; r),  C = s^α t^γ
//! e      = from_rng_half_pm(HashRng(tag {security, shared_state, aux, data, commitment}), q)
//! prove:   z1 = α + e·k,  z2 = r·ρ^e mod N0,  z3 = γ + e·μ
//! verify:  K, A ∈ Z*_{N0²};  S, C ∈ Z*_N̂;  z1 ∈ ±2^(ℓ+ε);  z3 ∈ ±2^(ℓ+ε)·N̂
//!          enc(z1; z2) == A·K^e;  s^z1 t^z3 == C·S^e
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

pub const tag = "paillier_zk.encryption_in_range.ni_challenge";

pub const Security = struct {
    l: usize = params.ell,
    epsilon: usize = params.epsilon,

    /// `ℓ`, `ε` and `ℓ + ε` at most `common.max_security_bits` (`Int.pow2` and the range
    /// products must fit the fixed-width integer).
    pub fn valid(self: *const Security) bool {
        return common.securityOk(&.{ self.l, self.epsilon }, common.max_security_bits);
    }

    fn encode(self: *const Security, e: Encoder) void {
        const q = Int.fromMagnitudeBE(false, &params.q_be) catch unreachable;
        e.leaf("l");
        e.uint(self.l);
        e.leaf("epsilon");
        e.uint(self.epsilon);
        e.leaf("q");
        e.int(&q);
        e.structEnd(3, null);
    }
};

/// The statement: the prover's Paillier key `N0` and the ciphertext `K`.
pub const Data = struct {
    key: *const PaillierKey,
    k: Int,

    fn encode(self: *const Data, e: Encoder) void {
        e.leaf("key");
        e.int(&self.key.n_int);
        e.leaf("ciphertext");
        e.int(&self.k);
        e.structEnd(2, null);
    }
};

pub const Commitment = struct {
    s: Int,
    a: Int,
    c: Int,

    fn encode(self: *const Commitment, e: Encoder) void {
        e.leaf("s");
        e.int(&self.s);
        e.leaf("a");
        e.int(&self.a);
        e.leaf("c");
        e.int(&self.c);
        e.structEnd(3, null);
    }
};

pub const Proof = struct {
    commitment: Commitment,
    z1: Int,
    z2: Int,
    z3: Int,
};

/// The witness: plaintext `k` (|k| ≤ 2^ℓ) and nonce `ρ ∈ Z*_N0`.
pub const Secret = struct {
    plaintext: Int,
    nonce: Int,
};

/// The prover's nonces (crate `PrivateCommitment`).
pub const NonceSecret = struct {
    alpha: Int,
    mu: Int,
    r: Int,
    gamma: Int,
};

const Seed = struct {
    shared_state: []const u8,
    aux: *const Aux,
    data: *const Data,
    security: *const Security,
    commitment: *const Commitment,
    pub fn encode(self: *const Seed, e: Encoder) void {
        e.leaf("security");
        self.security.encode(e);
        e.leaf("shared_state");
        e.raw(self.shared_state);
        e.leaf("aux");
        self.aux.encode(e);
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
    if (!common.absAtMost(&secret.plaintext, &Int.pow2(security.l))) return error.InvalidInput;
    var rho = try common.elemBelow(&n0.n, &secret.nonce);
    defer std.crypto.secureZero(u64, &rho);
    var r = try common.elemBelow(&n0.n, &nonces.r);
    defer std.crypto.secureZero(u64, &r);
    if (!common.absAtMost(&nonces.alpha, &Int.pow2(l_eps)) or
        !common.absAtMost(&nonces.mu, &common.pow2Times(security.l, &aux.hat_n_int)) or
        !common.absAtMost(&nonces.gamma, &common.pow2Times(l_eps, &aux.hat_n_int)))
        return error.InvalidInput;

    out.commitment.s = Int.fromElem(&(try aux.combineSecret(&secret.plaintext, security.l + 1, &nonces.mu, security.l + hat_bits)));
    out.commitment.a = Int.fromElem(&n0.encrypt(&nonces.alpha, &r));
    out.commitment.c = Int.fromElem(&(try aux.combineSecret(&nonces.alpha, l_eps + 1, &nonces.gamma, l_eps + hat_bits)));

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
}

/// The prover: samples the nonces from `random` (a CSPRNG).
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
        .gamma = common.sampleHalfPm(random, &common.pow2Times(l_eps, &aux.hat_n_int)),
    };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&n));
    return proveWithNoncesUnburned(shared_state, aux, data, security, secret, &n, out);
}

/// The verifier, with the crate's domain checks and the spec's upper bounds on `z1`,
/// `z3` before any exponentiation.
pub fn verify(shared_state: []const u8, aux: *const Aux, data: *const Data, security: *const Security, proof: *const Proof) bool {
    if (!security.valid()) return false;
    const n0 = data.key;
    const c = &proof.commitment;
    if (!num.inMultGroup(&n0.nn, &data.k) or !aux.inMultGroup(&c.s) or
        !num.inMultGroup(&n0.nn, &c.a) or !aux.inMultGroup(&c.c)) return false;
    const l_eps = security.l + security.epsilon;
    if (!common.inHalfPm(&proof.z1, &Int.pow2(l_eps))) return false;
    if (!common.inHalfPm(&proof.z3, &common.pow2Times(l_eps + 1, &aux.hat_n_int))) return false;

    const e = challenge(shared_state, aux, data, security, c);
    const lhs = n0.encryptChecked(&proof.z1, &proof.z2) catch return false;
    const e_at_k = n0.omulPublic(&e, &data.k) catch return false;
    const ae = c.a.toElem() catch return false;
    const rhs = n0.nn.mul(&ae, &e_at_k);
    if (!num.Dm.eql(&lhs, &rhs)) return false;

    const lhs2 = aux.combinePublic(&proof.z1, &proof.z3) catch return false;
    const se = c.s.toElem() catch return false;
    const s_e = num.powPublic(&aux.hat_n, &se, &e) catch return false;
    const ce = c.c.toElem() catch return false;
    return num.Dm.eql(&lhs2, &aux.hat_n.mul(&ce, &s_e));
}

const testing = std.testing;
const tv = @import("testvec_test.zig");

test "cggmp24 Πenc: KAT prove, challenge, verify, tamper" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "enc" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const aux = try tv.aux(f);
    const key = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n0" }));
    const data: Data = .{ .key = &key, .k = tv.int(f, &.{ "public", "k" }) };
    const sec: Security = .{};
    const sk: Secret = .{ .plaintext = tv.int(f, &.{ "witness", "k" }), .nonce = tv.int(f, &.{ "witness", "rho" }) };
    const nonces: NonceSecret = .{
        .alpha = tv.int(f, &.{ "private_commitment", "alpha" }),
        .mu = tv.int(f, &.{ "private_commitment", "mu" }),
        .r = tv.int(f, &.{ "private_commitment", "r" }),
        .gamma = tv.int(f, &.{ "private_commitment", "gamma" }),
    };
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    try proveWithNonces(ss, &aux, &data, &sec, &sk, &nonces, p);
    try testing.expect(p.commitment.s.eql(&tv.int(f, &.{ "commitment", "s" })));
    try testing.expect(p.commitment.a.eql(&tv.int(f, &.{ "commitment", "a" })));
    try testing.expect(p.commitment.c.eql(&tv.int(f, &.{ "commitment", "c" })));
    try testing.expect(challenge(ss, &aux, &data, &sec, &p.commitment).eql(&tv.int(f, &.{"challenge"})));
    try testing.expect(p.z1.eql(&tv.int(f, &.{ "proof", "z1" })));
    try testing.expect(p.z2.eql(&tv.int(f, &.{ "proof", "z2" })));
    try testing.expect(p.z3.eql(&tv.int(f, &.{ "proof", "z3" })));
    try testing.expect(verify(ss, &aux, &data, &sec, p));
    const bad = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(bad);
    bad.* = p.*;
    bad.z1 = p.z1.add(&Int.fromU64(1));
    try testing.expect(!verify(ss, &aux, &data, &sec, bad));
    // a z1 one past the bound is rejected before any exponentiation
    bad.* = p.*;
    bad.z1 = Int.pow2(sec.l + sec.epsilon - 1).add(&Int.fromU64(1));
    try testing.expect(!verify(ss, &aux, &data, &sec, bad));
    var prng = std.Random.DefaultPrng.init(0xe4c);
    try prove(ss, &aux, &data, &sec, &sk, prng.random(), bad);
    try testing.expect(verify(ss, &aux, &data, &sec, bad));
    // L3: security parameters that would overflow `Int` are refused at the entry
    const wide: Security = .{ .epsilon = 1 << 20 };
    try testing.expectError(error.InvalidParams, prove(ss, &aux, &data, &wide, &sk, prng.random(), bad));
    try testing.expect(!verify(ss, &aux, &data, &wide, bad));
}

test "cggmp24 Πenc: a proof whose commitment c holds its twin c + N̂, correctly re-signed, is refused" {
    // The challenge hashes the commitment, so only a prover who signs the twin itself can make the
    // equations hold (they are mod N̂); `verify` must still refuse it: the value is not below N̂.
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "enc" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const aux = try tv.aux(f);
    const key = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n0" }));
    const data: Data = .{ .key = &key, .k = tv.int(f, &.{ "public", "k" }) };
    const sec: Security = .{};
    const sk: Secret = .{ .plaintext = tv.int(f, &.{ "witness", "k" }), .nonce = tv.int(f, &.{ "witness", "rho" }) };
    const nonces: NonceSecret = .{
        .alpha = tv.int(f, &.{ "private_commitment", "alpha" }),
        .mu = tv.int(f, &.{ "private_commitment", "mu" }),
        .r = tv.int(f, &.{ "private_commitment", "r" }),
        .gamma = tv.int(f, &.{ "private_commitment", "gamma" }),
    };
    const p = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(p);
    try proveWithNonces(ss, &aux, &data, &sec, &sk, &nonces, p);
    try testing.expect(verify(ss, &aux, &data, &sec, p));
    const tw = try testing.allocator.create(Proof);
    defer testing.allocator.destroy(tw);
    tw.* = p.*;
    tw.commitment.c = p.commitment.c.add(&aux.hat_n_int);
    const e = challenge(ss, &aux, &data, &sec, &tw.commitment);
    tw.z1 = nonces.alpha.add(&e.mul(&sk.plaintext));
    const rho = try common.elemBelow(&key.n, &sk.nonce);
    const r = try common.elemBelow(&key.n, &nonces.r);
    const rho_e = try num.powPublic(&key.n, &rho, &e);
    tw.z2 = Int.fromElem(&key.n.mul(&r, &rho_e));
    tw.z3 = nonces.gamma.add(&e.mul(&nonces.mu));
    try testing.expect(!verify(ss, &aux, &data, &sec, tw));
}
