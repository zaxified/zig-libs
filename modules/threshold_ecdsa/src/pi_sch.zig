// SPDX-License-Identifier: MIT

//! Πsch — Schnorr proof of knowledge of `x` with `X = x·G`, as cggmp24 0.7.0's threshold
//! keygen runs it (`generic_ec_zkp::schnorr_pok`, `cggmp24-keygen/src/threshold.rs:113-123,
//! 389-397`; spec "Schnorr PoK"):
//!
//! ```text
//! A = r·G                                   (sent, hash-committed, in round 2)
//! e = Scalar::from_hash::<Sha256>(SchnorrPok { sid, prover, rid, y: NonZero(X), h: A })
//!     tag "dfns.cggmp24.keygen.threshold.schnorr_pok"
//! z = r + e·x                               (round 3)
//! verify: z·G == A + e·X
//! ```

const std = @import("std");
const common = @import("common.zig");
const encode = @import("encode.zig");
const hashrng = @import("hashrng.zig");
const burn = @import("burn.zig");
const Secp256k1 = common.Secp256k1;
const Fq = common.Fq;
const Encoder = encode.Encoder;

pub const tag = "dfns.cggmp24.keygen.threshold.schnorr_pok";

/// What the challenge binds: the keygen execution id, the prover's index, the joint
/// `rid` and the prover's public share `X` (non-zero).
pub const Statement = struct {
    sid: []const u8,
    prover: u16,
    rid: []const u8,
    x: [33]u8,
};

pub const Proof = struct {
    /// The commitment `A = r·G`.
    a: [33]u8,
    z: [32]u8,
};

/// The secret `x` (`X = x·G`) and the nonce `r`.
pub const Secret = struct {
    x: [32]u8,
};
pub const NonceSecret = struct {
    r: [32]u8,
};

const ChallengeSeed = struct {
    st: *const Statement,
    a: *const [33]u8,
    pub fn encode(self: *const ChallengeSeed, e: Encoder) void {
        e.leaf("sid");
        e.executionId(self.st.sid);
        e.leaf("prover");
        e.uint(self.st.prover);
        e.leaf("rid");
        e.leaf(self.st.rid);
        e.leaf("y");
        e.nonZeroPoint(&self.st.x);
        e.leaf("h");
        e.point(self.a);
        e.structEnd(5, tag);
    }
};

/// `e = Scalar::from_hash(SchnorrPok{..})`.
pub fn challenge(st: *const Statement, a: *const [33]u8) [32]u8 {
    const seed: ChallengeSeed = .{ .st = st, .a = a };
    return hashrng.hashToScalar(.of(ChallengeSeed, &seed));
}

/// The prover with a given nonce (the fixtures' KAT path; `prove` samples it).
/// KAT only: fixed or reused nonces break zero-knowledge; use `prove()`.
pub fn proveWithNonce(st: *const Statement, secret: *const Secret, nonce: *const NonceSecret, out: *Proof) common.ProveError!void {
    const r = proveWithNonceUnburned(st, secret, nonce, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveWithNonceUnburned(st: *const Statement, secret: *const Secret, nonce: *const NonceSecret, out: *Proof) common.ProveError!void {
    var x = common.scalarFromBytes(&secret.x) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&x));
    var r = common.scalarFromBytes(&nonce.r) catch return error.InvalidInput;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&r));
    out.a = common.toSec1(common.mulSecret(Secp256k1.basePoint, &nonce.r));
    common.declassify(&out.a);
    const e = try (Fq.fromBytes(challenge(st, &out.a), .big) catch error.InvalidInput);
    out.z = r.add(e.mul(x)).toBytes(.big);
}

/// The prover: samples `r` from `random` (a CSPRNG: CONVENTIONS §2.2).
pub fn prove(st: *const Statement, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    const r = proveUnburned(st, secret, random, out);
    burn.stack(common.prove_stack_burn);
    return r;
}

noinline fn proveUnburned(st: *const Statement, secret: *const Secret, random: std.Random, out: *Proof) common.ProveError!void {
    var nonce: NonceSecret = .{ .r = common.sampleScalar(random) };
    defer std.crypto.secureZero(u8, &nonce.r);
    return proveWithNonceUnburned(st, secret, &nonce, out);
}

/// `z·G == A + e·X`, `X` non-zero.
pub fn verify(st: *const Statement, proof: *const Proof) bool {
    const x = common.pointFromSec1(&st.x) catch return false;
    if (common.isIdentity(x)) return false;
    const a = common.pointFromSec1(&proof.a) catch return false;
    _ = common.scalarFromBytes(&proof.z) catch return false;
    const e = challenge(st, &proof.a);
    const lhs = common.mulPublic(Secp256k1.basePoint, &proof.z);
    const rhs = a.add(common.mulPublic(x, &e));
    return common.pointEql(lhs, rhs);
}

const testing = std.testing;
const tv = @import("testvec_test.zig");

test "cggmp24 Πsch: KAT prove, challenge preimage, verify, tamper" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "sch" });
    const st: Statement = .{
        .sid = "zig-libs threshold_ecdsa cggmp24 oracle: proofs",
        .prover = 0,
        .rid = &@as([32]u8, @splat(0xa5)),
        .x = tv.fixed(33, f, &.{ "public", "x" }),
    };
    const a = tv.fixed(33, f, &.{ "commitment", "a" });
    var b: encode.Buffer(1024) = .{};
    (ChallengeSeed{ .st = &st, .a = &a }).encode(b.encoder());
    var want: [1024]u8 = undefined;
    try testing.expectEqualSlices(u8, tv.bytes(&want, tv.str(f, &.{"challenge_preimage_encoding"})), b.slice());
    try testing.expectEqualSlices(u8, &tv.fixed(32, f, &.{"challenge"}), &challenge(&st, &a));

    var p: Proof = undefined;
    const sk: Secret = .{ .x = tv.fixed(32, f, &.{ "witness", "x" }) };
    const nonce: NonceSecret = .{ .r = tv.fixed(32, f, &.{ "private_commitment", "r" }) };
    try proveWithNonce(&st, &sk, &nonce, &p);
    try testing.expectEqualSlices(u8, &a, &p.a);
    try testing.expectEqualSlices(u8, &tv.fixed(32, f, &.{ "proof", "z" }), &p.z);
    try testing.expect(verify(&st, &p));
    // tampered: z += 1
    var bad = p;
    bad.z = tv.scalarPlusOne(&p.z);
    try testing.expect(!verify(&st, &bad));
    // fresh randomness round trip
    var p2: Proof = undefined;
    var prng = std.Random.DefaultPrng.init(0x5c4);
    try prove(&st, &sk, prng.random(), &p2);
    try testing.expect(verify(&st, &p2));
}
