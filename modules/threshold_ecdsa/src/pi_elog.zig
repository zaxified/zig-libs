// SPDX-License-Identifier: MIT

//! Πelog — knowledge of the discrete log `y` of `Y = y·h` that also opens the ElGamal
//! commitment `(L, M) = (λ·G, λ·X + y·G)` (spec Πelog; crate
//! `paillier_zk::dlog_with_el_gamal_commitment`, 0.7.0). Used by presigning round 2
//! (ψ̃, `h = G`) and round 3 (ψ′, `h = Γ`).
//!
//! ```text
//! commit:  α, m ← Z_q;  A = α·G,  N = m·G + α·X,  B = m·h
//! e      = Scalar::random(HashRng(tag {shared_state, data{l,m,x,y,h}, commitment{a,n,b}}))
//! prove:   z = α + e·λ,  u = m + e·y
//! verify:  z·G == A + e·L;  u·G + z·X == N + e·M;  u·h == B + e·Y
//! ```

const std = @import("std");
const common = @import("common.zig");
const encode = @import("encode.zig");
const hashrng = @import("hashrng.zig");
const burn = @import("burn.zig");
const Secp256k1 = common.Secp256k1;
const Fq = common.Fq;
const Encoder = encode.Encoder;

pub const tag = "paillier_zk.dlog_with_el_gamal.ni_challenge";

/// The statement (crate `Data { l, m, x, y, h }`), compressed SEC1 points.
pub const Data = struct {
    l: [33]u8,
    m: [33]u8,
    x: [33]u8,
    y: [33]u8,
    h: [33]u8,

    fn encode(self: *const Data, e: Encoder) void {
        e.leaf("l");
        e.point(&self.l);
        e.leaf("m");
        e.point(&self.m);
        e.leaf("x");
        e.point(&self.x);
        e.leaf("y");
        e.point(&self.y);
        e.leaf("h");
        e.point(&self.h);
        e.structEnd(5, null);
    }
};

pub const Commitment = struct {
    a: [33]u8,
    n: [33]u8,
    b: [33]u8,

    fn encode(self: *const Commitment, e: Encoder) void {
        e.leaf("a");
        e.point(&self.a);
        e.leaf("n");
        e.point(&self.n);
        e.leaf("b");
        e.point(&self.b);
        e.structEnd(3, null);
    }
};

pub const Proof = struct {
    commitment: Commitment,
    z: [32]u8,
    u: [32]u8,
};

/// The witness: `y` (`Y = y·h`) and `λ` (`L = λ·G`).
pub const Secret = struct {
    y: [32]u8,
    lambda: [32]u8,
};

/// The prover's nonces (crate `PrivateCommitment`).
pub const NonceSecret = struct {
    alpha: [32]u8,
    m: [32]u8,
};

const Seed = struct {
    shared_state: []const u8,
    data: *const Data,
    commitment: *const Commitment,
    pub fn encode(self: *const Seed, e: Encoder) void {
        e.leaf("shared_state");
        e.raw(self.shared_state);
        e.leaf("data");
        self.data.encode(e);
        e.leaf("commitment");
        self.commitment.encode(e);
        e.structEnd(3, tag);
    }
};

/// The challenge `e` (48-byte `Scalar::random` rule).
pub fn challenge(shared_state: []const u8, data: *const Data, commitment: *const Commitment) [32]u8 {
    const seed: Seed = .{ .shared_state = shared_state, .data = data, .commitment = commitment };
    return hashrng.hashToScalar(.of(Seed, &seed));
}

/// The prover with given nonces (KAT path). `shared_state` is the encoded udigest value.
/// KAT only: fixed or reused nonces break zero-knowledge; use `prove()`.
pub fn proveWithNonces(shared_state: []const u8, data: *const Data, secret: *const Secret, nonces: *const NonceSecret, out: *Proof) common.ProveError!void {
    const r = proveWithNoncesUnburned(shared_state, data, secret, nonces, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveWithNoncesUnburned(shared_state: []const u8, data: *const Data, secret: *const Secret, nonces: *const NonceSecret, out: *Proof) common.ProveError!void {
    const x = common.pointFromSec1(&data.x) catch return error.InvalidInput;
    const h = common.pointFromSec1(&data.h) catch return error.InvalidInput;
    var lambda = common.scalarFromBytes(&secret.lambda) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&lambda));
    var y = common.scalarFromBytes(&secret.y) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&y));
    var alpha = common.scalarFromBytes(&nonces.alpha) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&alpha));
    var m = common.scalarFromBytes(&nonces.m) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&m));

    out.commitment.a = common.toSec1(common.mulSecret(Secp256k1.basePoint, &nonces.alpha));
    out.commitment.n = common.toSec1(common.mulSecret(Secp256k1.basePoint, &nonces.m).add(common.mulSecret(x, &nonces.alpha)));
    out.commitment.b = common.toSec1(common.mulSecret(h, &nonces.m));
    common.declassify(&out.commitment);
    const e = Fq.fromBytes(challenge(shared_state, data, &out.commitment), .big) catch unreachable;
    out.z = alpha.add(e.mul(lambda)).toBytes(.big);
    out.u = m.add(e.mul(y)).toBytes(.big);
}

/// The prover: samples `α, m` from `random` (a CSPRNG).
pub fn prove(shared_state: []const u8, data: *const Data, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    const r = proveUnburned(shared_state, data, secret, random, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveUnburned(shared_state: []const u8, data: *const Data, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    var n: NonceSecret = .{ .alpha = common.sampleScalar(random), .m = common.sampleScalar(random) };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&n));
    return proveWithNoncesUnburned(shared_state, data, secret, &n, out);
}

pub fn verify(shared_state: []const u8, data: *const Data, proof: *const Proof) bool {
    const l = common.pointFromSec1(&data.l) catch return false;
    const m = common.pointFromSec1(&data.m) catch return false;
    const x = common.pointFromSec1(&data.x) catch return false;
    const y = common.pointFromSec1(&data.y) catch return false;
    const h = common.pointFromSec1(&data.h) catch return false;
    const a = common.pointFromSec1(&proof.commitment.a) catch return false;
    const n = common.pointFromSec1(&proof.commitment.n) catch return false;
    const b = common.pointFromSec1(&proof.commitment.b) catch return false;
    _ = common.scalarFromBytes(&proof.z) catch return false;
    _ = common.scalarFromBytes(&proof.u) catch return false;
    const e = challenge(shared_state, data, &proof.commitment);
    const g = Secp256k1.basePoint;
    if (!common.pointEql(common.mulPublic(g, &proof.z), a.add(common.mulPublic(l, &e)))) return false;
    const lhs2 = common.mulPublic(g, &proof.u).add(common.mulPublic(x, &proof.z));
    if (!common.pointEql(lhs2, n.add(common.mulPublic(m, &e)))) return false;
    return common.pointEql(common.mulPublic(h, &proof.u), b.add(common.mulPublic(y, &e)));
}

const testing = std.testing;
const tv = @import("testvec_test.zig");

fn dataOf(f: std.json.Value) Data {
    return .{
        .l = tv.fixed(33, f, &.{ "public", "l" }),
        .m = tv.fixed(33, f, &.{ "public", "m" }),
        .x = tv.fixed(33, f, &.{ "public", "x" }),
        .y = tv.fixed(33, f, &.{ "public", "y" }),
        .h = tv.fixed(33, f, &.{ "public", "h" }),
    };
}

test "cggmp24 Πelog: KAT prove, challenge, verify, tamper" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "elog" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const own = try encode.proofElog("zig-libs threshold_ecdsa cggmp24 oracle: proofs", 0, false);
    try testing.expectEqualSlices(u8, ss, own.slice());
    const data = dataOf(f);
    const sk: Secret = .{ .y = tv.fixed(32, f, &.{ "witness", "y" }), .lambda = tv.fixed(32, f, &.{ "witness", "lambda" }) };
    const nonces: NonceSecret = .{ .alpha = tv.fixed(32, f, &.{ "private_commitment", "alpha" }), .m = tv.fixed(32, f, &.{ "private_commitment", "m" }) };
    var p: Proof = undefined;
    try proveWithNonces(ss, &data, &sk, &nonces, &p);
    try testing.expectEqualSlices(u8, &tv.fixed(33, f, &.{ "commitment", "a" }), &p.commitment.a);
    try testing.expectEqualSlices(u8, &tv.fixed(33, f, &.{ "commitment", "n" }), &p.commitment.n);
    try testing.expectEqualSlices(u8, &tv.fixed(33, f, &.{ "commitment", "b" }), &p.commitment.b);
    try testing.expectEqualSlices(u8, &tv.fixed(32, f, &.{"challenge"}), &challenge(ss, &data, &p.commitment));
    try testing.expectEqualSlices(u8, &tv.fixed(32, f, &.{ "proof", "z" }), &p.z);
    try testing.expectEqualSlices(u8, &tv.fixed(32, f, &.{ "proof", "u" }), &p.u);
    try testing.expect(verify(ss, &data, &p));
    var bad = p;
    bad.z = tv.scalarPlusOne(&p.z);
    try testing.expect(!verify(ss, &data, &bad));
    var prng = std.Random.DefaultPrng.init(0xe10);
    var p2: Proof = undefined;
    try prove(ss, &data, &sk, prng.random(), &p2);
    try testing.expect(verify(ss, &data, &p2));
}
