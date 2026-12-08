// SPDX-License-Identifier: MIT

//! Forged-proof and malformed-input tests for Πsch, Πelog, Πenc, Πenc-elg and Πaff-g (the
//! mutation audit of 2026-12; see `audit_proofs_test.zig`). A forged proof is an honest
//! proof with ONE thing changed: one unhashed response field, one public value of the
//! statement (the prover never reads it), a nonce at the prover's cap (the verifier's
//! half-range is tighter than the prover's own gate) or a commitment value moved by the
//! modulus (re-hashed and re-answered by a local prover). Expected verdicts come from the
//! spec ("Upper bounds on proof values", the crate's domain checks), not from the code.

const std = @import("std");
const num = @import("num.zig");
const common = @import("common.zig");
const hashrng = @import("hashrng.zig");
const tv = @import("testvec_test.zig");
const pi_sch = @import("pi_sch.zig");
const pi_elog = @import("pi_elog.zig");
const pi_enc = @import("pi_enc.zig");
const pi_enc_elg = @import("pi_enc_elg.zig");
const pi_aff_g = @import("pi_aff_g.zig");
const Int = num.Int;
const PaillierKey = num.PaillierKey;
const testing = std.testing;

fn one() Int {
    return Int.fromU64(1);
}

/// `|z| > range/2`: outside the verifier's half-range, computed without `common`.
fn exceedsHalf(z: *const Int, range: *const Int) bool {
    return z.cmpAbs(&range.shr1()) == .gt;
}

fn dbl(p: [33]u8) [33]u8 {
    const pt = common.pointFromSec1(&p) catch unreachable;
    return common.toSec1(pt.add(pt));
}

// ── Πsch ────────────────────────────────────────────────────────────────────────────

test "audit_proofs: Πsch refuses the identity as public share (m3)" {
    const st: pi_sch.Statement = .{
        .sid = "zig-libs threshold_ecdsa cggmp24 oracle: proofs",
        .prover = 0,
        .rid = &@as([32]u8, @splat(0xa5)),
        .x = common.identity_sec1,
    };
    const sk: pi_sch.Secret = .{ .x = @splat(0) };
    var r: [32]u8 = @splat(0);
    r[31] = 5;
    var p: pi_sch.Proof = undefined;
    try pi_sch.proveWithNonce(&st, &sk, &.{ .r = r }, &p);
    // the proof is arithmetically valid (z = r, A = r·G) but X = 0 is no public share
    try testing.expect(!pi_sch.verify(&st, &p));
}

// ── Πelog: a false statement is rejected by exactly the equation that reads the value ──

fn elogData(f: std.json.Value) pi_elog.Data {
    return .{
        .l = tv.fixed(33, f, &.{ "public", "l" }),
        .m = tv.fixed(33, f, &.{ "public", "m" }),
        .x = tv.fixed(33, f, &.{ "public", "x" }),
        .y = tv.fixed(33, f, &.{ "public", "y" }),
        .h = tv.fixed(33, f, &.{ "public", "h" }),
    };
}

test "audit_proofs: Πelog false statement per public point (m28 m31 m33)" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "elog" });
    var ssb: [512]u8 = undefined;
    const ss = tv.bytes(&ssb, tv.str(f, &.{"shared_state_encoding"}));
    const data = elogData(f);
    const sk: pi_elog.Secret = .{ .y = tv.fixed(32, f, &.{ "witness", "y" }), .lambda = tv.fixed(32, f, &.{ "witness", "lambda" }) };
    const nonces: pi_elog.NonceSecret = .{ .alpha = tv.fixed(32, f, &.{ "private_commitment", "alpha" }), .m = tv.fixed(32, f, &.{ "private_commitment", "m" }) };
    var p: pi_elog.Proof = undefined;
    try pi_elog.proveWithNonces(ss, &data, &sk, &nonces, &p);
    try testing.expect(pi_elog.verify(ss, &data, &p));
    // L := 2L (only z·G = A + e·L reads L)
    var d = data;
    d.l = dbl(data.l);
    try pi_elog.proveWithNonces(ss, &d, &sk, &nonces, &p);
    try testing.expect(!pi_elog.verify(ss, &d, &p));
    // M := 2M (only u·G + z·X = N + e·M reads M)
    d = data;
    d.m = dbl(data.m);
    try pi_elog.proveWithNonces(ss, &d, &sk, &nonces, &p);
    try testing.expect(!pi_elog.verify(ss, &d, &p));
    // Y := 2Y (only u·H = B + e·Y reads Y)
    d = data;
    d.y = dbl(data.y);
    try pi_elog.proveWithNonces(ss, &d, &sk, &nonces, &p);
    try testing.expect(!pi_elog.verify(ss, &d, &p));
}

// ── Πenc and Πenc-elg ───────────────────────────────────────────────────────────────

const EncFx = struct {
    v: tv.Vectors,
    ssb: [512]u8,
    ss: []const u8,
    aux: common.Aux,
    key: PaillierKey,
    data: pi_enc.Data,
    sec: pi_enc.Security,
    sk: pi_enc.Secret,
    nonces: pi_enc.NonceSecret,

    fn init(self: *EncFx, alloc: std.mem.Allocator) !void {
        self.v = try tv.Vectors.load(alloc);
        errdefer self.v.deinit();
        const f = tv.get(self.v.root(), &.{ "proofs", "enc" });
        self.ss = tv.bytes(&self.ssb, tv.str(f, &.{"shared_state_encoding"}));
        self.aux = try tv.aux(f);
        self.key = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n0" }));
        self.data = .{ .key = &self.key, .k = tv.int(f, &.{ "public", "k" }) };
        self.sec = .{};
        self.sk = .{ .plaintext = tv.int(f, &.{ "witness", "k" }), .nonce = tv.int(f, &.{ "witness", "rho" }) };
        self.nonces = .{
            .alpha = tv.int(f, &.{ "private_commitment", "alpha" }),
            .mu = tv.int(f, &.{ "private_commitment", "mu" }),
            .r = tv.int(f, &.{ "private_commitment", "r" }),
            .gamma = tv.int(f, &.{ "private_commitment", "gamma" }),
        };
    }

    fn deinit(self: *EncFx) void {
        self.v.deinit();
    }
};

const ElgFx = struct {
    v: tv.Vectors,
    ssb: [512]u8,
    ss: []const u8,
    aux: common.Aux,
    key: PaillierKey,
    data: pi_enc_elg.Data,
    sec: pi_enc_elg.Security,
    sk: pi_enc_elg.Secret,
    nonces: pi_enc_elg.NonceSecret,

    fn init(self: *ElgFx, alloc: std.mem.Allocator) !void {
        self.v = try tv.Vectors.load(alloc);
        errdefer self.v.deinit();
        const f = tv.get(self.v.root(), &.{ "proofs", "enc_elg" });
        self.ss = tv.bytes(&self.ssb, tv.str(f, &.{"shared_state_encoding"}));
        self.aux = try tv.aux(f);
        self.key = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n0" }));
        self.data = .{
            .key = &self.key,
            .ciphertext = tv.int(f, &.{ "public", "k" }),
            .a = tv.fixed(33, f, &.{ "public", "a" }),
            .b = tv.fixed(33, f, &.{ "public", "b" }),
            .x = tv.fixed(33, f, &.{ "public", "x" }),
        };
        self.sec = .{};
        self.sk = .{
            .plaintext = tv.int(f, &.{ "witness", "k" }),
            .nonce = tv.int(f, &.{ "witness", "rho" }),
            .b = tv.fixed(32, f, &.{ "witness", "b" }),
        };
        self.nonces = .{
            .alpha = tv.int(f, &.{ "private_commitment", "alpha" }),
            .mu = tv.int(f, &.{ "private_commitment", "mu" }),
            .r = tv.int(f, &.{ "private_commitment", "r" }),
            .beta = tv.fixed(32, f, &.{ "private_commitment", "beta" }),
            .gamma = tv.int(f, &.{ "private_commitment", "gamma" }),
        };
    }

    fn deinit(self: *ElgFx) void {
        self.v.deinit();
    }
};

/// The prover-side gates and the verifier's z1 / z3 half-ranges, shared by Πenc and
/// Πenc-elg (same nonce names, same ranges).
fn encFamilyChecks(comptime M: type, fx: anytype) !void {
    const le = fx.sec.l + fx.sec.epsilon;
    var p: M.Proof = undefined;
    // control: the KAT proof verifies
    try M.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &fx.nonces, &p);
    try testing.expect(M.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &p));

    // prover gates (one past each bound)
    const wide: M.Security = .{ .epsilon = 1 << 20 };
    try testing.expectError(error.InvalidParams, M.proveWithNonces(fx.ss, &fx.aux, &fx.data, &wide, &fx.sk, &fx.nonces, &p));
    var sk = fx.sk;
    sk.plaintext = Int.pow2(fx.sec.l).add(&one());
    try testing.expectError(error.InvalidInput, M.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &sk, &fx.nonces, &p));
    var n = fx.nonces;
    n.alpha = Int.pow2(le).add(&one());
    try testing.expectError(error.InvalidInput, M.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &n, &p));
    n = fx.nonces;
    n.mu = common.pow2Times(fx.sec.l, &fx.aux.hat_n_int).add(&one());
    try testing.expectError(error.InvalidInput, M.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &n, &p));
    n = fx.nonces;
    n.gamma = common.pow2Times(le, &fx.aux.hat_n_int).add(&one());
    try testing.expectError(error.InvalidInput, M.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &n, &p));

    // verifier: wide security is refused (the mutant trips the Int.pow2 assert)
    try testing.expect(!M.verify(fx.ss, &fx.aux, &fx.data, &wide, &p));

    // z1: alpha below the prover cap 2^le, so z1 in (2^(le-1), 2^le); |e·x| < 2^511 < 2^520.
    // Control first: the same construction one bit lower is in range.
    n = fx.nonces;
    n.alpha = Int.pow2(le - 1).sub(&Int.pow2(520));
    try M.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &n, &p);
    try testing.expect(!exceedsHalf(&p.z1, &Int.pow2(le)));
    try testing.expect(M.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &p));
    n.alpha = Int.pow2(le).sub(&Int.pow2(520));
    try M.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &n, &p);
    try testing.expect(exceedsHalf(&p.z1, &Int.pow2(le)));
    try testing.expect(p.z1.cmpAbs(&Int.pow2(le)) != .gt); // still within one extra bit
    try testing.expect(!M.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &p));

    // z3: gamma at the prover cap B = 2^le·N̂ and mu of the sign of e, so z3 in (B, 2B)
    const big_b = common.pow2Times(le, &fx.aux.hat_n_int);
    var found = false;
    var k: u64 = 1;
    while (k <= 8 and !found) : (k += 1) {
        for ([2]bool{ false, true }) |neg| {
            n = fx.nonces;
            n.gamma = big_b;
            n.mu = Int.fromU64(k).condNegate(neg);
            try M.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &n, &p);
            if (p.z3.cmpAbs(&big_b) == .gt) {
                found = true;
                break;
            }
        }
    }
    try testing.expect(found);
    try testing.expect(p.z3.cmpAbs(&big_b.add(&big_b)) != .gt);
    try testing.expect(!M.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &p));
}

test "audit_proofs: Πenc prover gates and z1/z3 half-ranges (m7 m8 m9 m10 m11 m18 m19 m20 m21)" {
    var fx: EncFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    try encFamilyChecks(pi_enc, &fx);
}

test "audit_proofs: Πenc-elg prover gates and z1/z3 half-ranges (m35 m36 m37 m38 m39 m41 m46 m47)" {
    var fx: ElgFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    try encFamilyChecks(pi_enc_elg, &fx);
}

test "audit_proofs: Πenc unhashed responses z2 and z3 tampered alone (m22 m23)" {
    var fx: EncFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_enc.Proof = undefined;
    try pi_enc.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &fx.nonces, &p);
    var bad = p;
    // z2 -> 2·z2 mod N0 stays a unit: only the Paillier equation sees it
    const z2e = try p.z2.toElem();
    bad.z2 = Int.fromElem(&fx.key.n.mul(&z2e, &(try Int.fromU64(2).toElem())));
    try testing.expect(!bad.z2.eql(&p.z2));
    try testing.expect(!pi_enc.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &bad));
    // z3 + 1 stays in range: only the ring equation sees it
    bad = p;
    bad.z3 = p.z3.add(&one());
    try testing.expect(!pi_enc.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &bad));
}

test "audit_proofs: Πenc-elg z2 tampered, false X and false B (m49 m51 m52)" {
    var fx: ElgFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_enc_elg.Proof = undefined;
    try pi_enc_elg.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &fx.nonces, &p);
    var bad = p;
    const z2e = try p.z2.toElem();
    bad.z2 = Int.fromElem(&fx.key.n.mul(&z2e, &(try Int.fromU64(2).toElem())));
    try testing.expect(!pi_enc_elg.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &bad));
    // X := 2X (the prover ignores data.x; only w·A + z1·G = Y + e·X reads it)
    var d = fx.data;
    d.x = dbl(fx.data.x);
    try pi_enc_elg.proveWithNonces(fx.ss, &fx.aux, &d, &fx.sec, &fx.sk, &fx.nonces, &p);
    try testing.expect(!pi_enc_elg.verify(fx.ss, &fx.aux, &d, &fx.sec, &p));
    // B := 2B (only w·G = Z + e·B reads it)
    d = fx.data;
    d.b = dbl(fx.data.b);
    try pi_enc_elg.proveWithNonces(fx.ss, &fx.aux, &d, &fx.sec, &fx.sk, &fx.nonces, &p);
    try testing.expect(!pi_enc_elg.verify(fx.ss, &fx.aux, &d, &fx.sec, &p));
}

/// Πenc with one commitment value moved by its modulus: `which` 0 = s (+N̂), 1 = a (+N0²),
/// 2 = c (+N̂), 3 = none. Responses are recomputed for the new challenge.
fn encForge(fx: *const EncFx, which: u2, tweak: u64, out: *pi_enc.Proof) !bool {
    var nn = fx.nonces;
    nn.gamma = nn.gamma.add(&Int.fromU64(tweak));
    try pi_enc.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &nn, out);
    switch (which) {
        0 => out.commitment.s = out.commitment.s.add(&fx.aux.hat_n_int),
        1 => out.commitment.a = out.commitment.a.add(&Int.fromElem(&fx.key.nn.m)),
        2 => out.commitment.c = out.commitment.c.add(&fx.aux.hat_n_int),
        3 => {},
    }
    const e = pi_enc.challenge(fx.ss, &fx.aux, &fx.data, &fx.sec, &out.commitment);
    out.z1 = nn.alpha.add(&e.mul(&fx.sk.plaintext));
    const rho = try fx.sk.nonce.toElem();
    const r = try nn.r.toElem();
    const rho_e = try num.powPublic(&fx.key.n, &rho, &e);
    out.z2 = Int.fromElem(&fx.key.n.mul(&r, &rho_e));
    out.z3 = nn.gamma.add(&e.mul(&nn.mu));
    return !e.isNeg() and !e.isZero();
}

test "audit_proofs: Πenc commitment not reduced below its modulus (m15 m16 m17)" {
    var fx: EncFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_enc.Proof = undefined;
    _ = try encForge(&fx, 3, 0, &p);
    try testing.expect(pi_enc.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &p)); // the forger is sound
    // a positive challenge e: a base not reduced below its modulus is only refused for a
    // negative e by the inverse; the explicit range check is what stops it for e > 0
    for ([_]u2{ 0, 1, 2 }) |which| {
        var tweak: u64 = 0;
        while (!(try encForge(&fx, which, tweak, &p))) : (tweak += 1) try testing.expect(tweak < 40);
        try testing.expect(!pi_enc.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &p));
    }
}

fn elgForge(fx: *const ElgFx, which: u2, tweak: u64, out: *pi_enc_elg.Proof) !bool {
    var nn = fx.nonces;
    nn.gamma = nn.gamma.add(&Int.fromU64(tweak));
    try pi_enc_elg.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &nn, out);
    switch (which) {
        0 => out.commitment.s = out.commitment.s.add(&fx.aux.hat_n_int),
        1 => out.commitment.t = out.commitment.t.add(&fx.aux.hat_n_int),
        2 => out.commitment.d = out.commitment.d.add(&Int.fromElem(&fx.key.nn.m)),
        3 => {},
    }
    const e = pi_enc_elg.challenge(fx.ss, &fx.aux, &fx.data, &fx.sec, &out.commitment);
    out.z1 = nn.alpha.add(&e.mul(&fx.sk.plaintext));
    const rho = try fx.sk.nonce.toElem();
    const r = try nn.r.toElem();
    const rho_e = try num.powPublic(&fx.key.n, &rho, &e);
    out.z2 = Int.fromElem(&fx.key.n.mul(&r, &rho_e));
    out.z3 = nn.gamma.add(&e.mul(&nn.mu));
    // w = beta + e·b is unchanged by the commitment's integers only if e is: recompute
    const Fq = common.Fq;
    const es = Fq.fromBytes(common.intToScalar(&e), .big) catch unreachable;
    const beta = Fq.fromBytes(fx.nonces.beta, .big) catch unreachable;
    const b = Fq.fromBytes(fx.sk.b, .big) catch unreachable;
    out.w = beta.add(es.mul(b)).toBytes(.big);
    return !e.isNeg() and !e.isZero();
}

test "audit_proofs: Πenc-elg commitment not reduced below its modulus (m43 m44 m45)" {
    var fx: ElgFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_enc_elg.Proof = undefined;
    _ = try elgForge(&fx, 3, 0, &p);
    try testing.expect(pi_enc_elg.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &p));
    for ([_]u2{ 0, 1, 2 }) |which| {
        var tweak: u64 = 0;
        while (!(try elgForge(&fx, which, tweak, &p))) : (tweak += 1) try testing.expect(tweak < 40);
        try testing.expect(!pi_enc_elg.verify(fx.ss, &fx.aux, &fx.data, &fx.sec, &p));
    }
}

// ── Πaff-g ──────────────────────────────────────────────────────────────────────────

const AffFx = struct {
    v: tv.Vectors,
    ssb: [512]u8,
    ss: []const u8,
    aux: common.Aux,
    kj: PaillierKey,
    ki: PaillierKey,
    data: pi_aff_g.Data,
    sec: pi_aff_g.Security,
    sk: pi_aff_g.Secret,
    nonces: pi_aff_g.NonceSecret,

    fn init(self: *AffFx, alloc: std.mem.Allocator) !void {
        self.v = try tv.Vectors.load(alloc);
        errdefer self.v.deinit();
        const f = tv.get(self.v.root(), &.{ "proofs", "aff_g" });
        self.ss = tv.bytes(&self.ssb, tv.str(f, &.{"shared_state_encoding"}));
        self.aux = try tv.aux(f);
        self.kj = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n_j" }));
        self.ki = try PaillierKey.fromInt(&tv.int(f, &.{ "public", "n_i" }));
        self.data = .{
            .key_j = &self.kj,
            .key_i = &self.ki,
            .c = tv.int(f, &.{ "public", "c" }),
            .d = tv.int(f, &.{ "public", "d" }),
            .y = tv.int(f, &.{ "public", "y" }),
            .x = tv.fixed(33, f, &.{ "public", "x" }),
        };
        self.sec = .{};
        self.sk = .{
            .x = tv.int(f, &.{ "witness", "x" }),
            .y = tv.int(f, &.{ "witness", "y" }),
            .nonce = tv.int(f, &.{ "witness", "nonce" }),
            .nonce_y = tv.int(f, &.{ "witness", "nonce_y" }),
        };
        self.nonces = .{
            .alpha = tv.int(f, &.{ "private_commitment", "alpha" }),
            .beta = tv.int(f, &.{ "private_commitment", "beta" }),
            .r = tv.int(f, &.{ "private_commitment", "r" }),
            .r_y = tv.int(f, &.{ "private_commitment", "r_y" }),
            .gamma = tv.int(f, &.{ "private_commitment", "gamma" }),
            .delta = tv.int(f, &.{ "private_commitment", "delta" }),
            .m = tv.int(f, &.{ "private_commitment", "m" }),
            .mu = tv.int(f, &.{ "private_commitment", "mu" }),
        };
    }

    fn deinit(self: *AffFx) void {
        self.v.deinit();
    }

    fn prove(self: *const AffFx, data: *const pi_aff_g.Data, n: *const pi_aff_g.NonceSecret, out: *pi_aff_g.Proof) !void {
        try pi_aff_g.proveWithNonces(self.ss, &self.aux, data, &self.sec, &self.sk, n, out);
    }

    fn verify(self: *const AffFx, data: *const pi_aff_g.Data, p: *const pi_aff_g.Proof) bool {
        return pi_aff_g.verify(self.ss, &self.aux, data, &self.sec, p);
    }
};

test "audit_proofs: Πaff-g prover gates, one past each bound (m54 m55 m56 m57 m58 m59 m60 m61 m62 m63)" {
    var fx: AffFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_aff_g.Proof = undefined;
    try fx.prove(&fx.data, &fx.nonces, &p);
    try testing.expect(fx.verify(&fx.data, &p));

    const s = fx.sec;
    const lx_eps = s.l_x + s.epsilon;
    const ly_eps = s.l_y + s.epsilon;
    const hat_lx = common.pow2Times(s.l_x, &fx.aux.hat_n_int);
    const hat_lx_eps = common.pow2Times(lx_eps, &fx.aux.hat_n_int);
    // security parameters that overflow Int (m54)
    const wide: pi_aff_g.Security = .{ .epsilon = 1 << 20 };
    try testing.expectError(error.InvalidParams, pi_aff_g.proveWithNonces(fx.ss, &fx.aux, &fx.data, &wide, &fx.sk, &fx.nonces, &p));
    // secrets: x (m55), y (m56)
    var sk = fx.sk;
    sk.x = Int.pow2(s.l_x).add(&one());
    try testing.expectError(error.InvalidInput, pi_aff_g.proveWithNonces(fx.ss, &fx.aux, &fx.data, &s, &sk, &fx.nonces, &p));
    sk = fx.sk;
    sk.y = Int.pow2(s.l_y).add(&one());
    try testing.expectError(error.InvalidInput, pi_aff_g.proveWithNonces(fx.ss, &fx.aux, &fx.data, &s, &sk, &fx.nonces, &p));
    // nonces: alpha (m57), beta (m58), gamma (m59), delta (m60), m (m61), mu (m62)
    const names = [_][]const u8{ "alpha", "beta", "gamma", "delta", "m", "mu" };
    const bounds = [_]Int{ Int.pow2(lx_eps), Int.pow2(ly_eps), hat_lx_eps, hat_lx_eps, hat_lx, hat_lx };
    inline for (names, 0..) |name, i| {
        var n = fx.nonces;
        @field(n, name) = bounds[i].add(&one());
        try testing.expectError(error.InvalidInput, pi_aff_g.proveWithNonces(fx.ss, &fx.aux, &fx.data, &s, &fx.sk, &n, &p));
    }
    // C a non-unit of Z_{N_j²} with alpha = 0: only the explicit check refuses it (m63)
    var d = fx.data;
    d.c = fx.kj.n_int;
    var n = fx.nonces;
    n.alpha = Int.zero;
    try testing.expectError(error.InvalidInput, pi_aff_g.proveWithNonces(fx.ss, &fx.aux, &d, &s, &fx.sk, &n, &p));
}

test "audit_proofs: Πaff-g verifier: wide security and z1..z4 half-ranges (m65 m75 m76 m77 m78)" {
    var fx: AffFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_aff_g.Proof = undefined;
    try fx.prove(&fx.data, &fx.nonces, &p);
    const wide: pi_aff_g.Security = .{ .epsilon = 1 << 20 };
    try testing.expect(!pi_aff_g.verify(fx.ss, &fx.aux, &fx.data, &wide, &p));

    const s = fx.sec;
    const lx_eps = s.l_x + s.epsilon;
    const ly_eps = s.l_y + s.epsilon;
    // z1 = alpha + e·x with alpha just below the cap 2^lx_eps: |e·x| < 2^511 < 2^520
    var n = fx.nonces;
    n.alpha = Int.pow2(lx_eps - 1).sub(&Int.pow2(520));
    try fx.prove(&fx.data, &n, &p);
    try testing.expect(!exceedsHalf(&p.z1, &Int.pow2(lx_eps)));
    try testing.expect(fx.verify(&fx.data, &p)); // control: in range
    n.alpha = Int.pow2(lx_eps).sub(&Int.pow2(520));
    try fx.prove(&fx.data, &n, &p);
    try testing.expect(exceedsHalf(&p.z1, &Int.pow2(lx_eps)));
    try testing.expect(!fx.verify(&fx.data, &p));
    // z2 = beta + e·y, |e·y| < 2^1535 < 2^1540
    n = fx.nonces;
    n.beta = Int.pow2(ly_eps).sub(&Int.pow2(1540));
    try fx.prove(&fx.data, &n, &p);
    try testing.expect(exceedsHalf(&p.z2, &Int.pow2(ly_eps)));
    try testing.expect(!fx.verify(&fx.data, &p));
    // z3 = gamma + e·m and z4 = delta + e·mu: the nonce at the cap B, the secondary one of
    // the sign of e
    const big_b = common.pow2Times(lx_eps, &fx.aux.hat_n_int);
    var found3 = false;
    var found4 = false;
    var k: u64 = 1;
    while (k <= 8 and !(found3 and found4)) : (k += 1) {
        for ([2]bool{ false, true }) |neg| {
            if (!found3) {
                n = fx.nonces;
                n.gamma = big_b;
                n.m = Int.fromU64(k).condNegate(neg);
                try fx.prove(&fx.data, &n, &p);
                if (p.z3.cmpAbs(&big_b) == .gt) {
                    found3 = true;
                    try testing.expect(!fx.verify(&fx.data, &p));
                }
            }
            if (!found4) {
                n = fx.nonces;
                n.delta = big_b;
                n.mu = Int.fromU64(k).condNegate(neg);
                try fx.prove(&fx.data, &n, &p);
                if (p.z4.cmpAbs(&big_b) == .gt) {
                    found4 = true;
                    try testing.expect(!fx.verify(&fx.data, &p));
                }
            }
        }
    }
    try testing.expect(found3 and found4);
}

test "audit_proofs: Πaff-g false statement per value and unhashed z3 (m79 m80 m81 m82)" {
    var fx: AffFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_aff_g.Proof = undefined;
    try fx.prove(&fx.data, &fx.nonces, &p);
    try testing.expect(fx.verify(&fx.data, &p));
    // D := D² (the prover never reads D; only C^z1·enc_j(z2; w) = A·D^e does)
    var d = fx.data;
    const de = try fx.data.d.toElem();
    d.d = Int.fromElem(&fx.kj.nn.sq(&de));
    try fx.prove(&d, &fx.nonces, &p);
    try testing.expect(!fx.verify(&d, &p));
    // X := 2X (only z1·G = B_x + e·X)
    d = fx.data;
    d.x = dbl(fx.data.x);
    try fx.prove(&d, &fx.nonces, &p);
    try testing.expect(!fx.verify(&d, &p));
    // Y := Y² (only enc_i(z2; w_y) = B_y·Y^e)
    d = fx.data;
    const ye = try fx.data.y.toElem();
    d.y = Int.fromElem(&fx.ki.nn.sq(&ye));
    try fx.prove(&d, &fx.nonces, &p);
    try testing.expect(!fx.verify(&d, &p));
    // z3 + 1 (not hashed, in range; only the ring equation s^z1 t^z3 = E·S^e sees it)
    try fx.prove(&fx.data, &fx.nonces, &p);
    var bad = p;
    bad.z3 = p.z3.add(&one());
    try testing.expect(!fx.verify(&fx.data, &bad));
}

/// Πaff-g with one commitment value moved by its modulus: 0 = a (+N_j²), 1 = b_y (+N_i²),
/// 2 = e, 3 = s, 4 = f, 5 = t (+N̂), 6 = none; responses recomputed for the new challenge.
fn affForge(fx: *const AffFx, which: u3, tweak: u64, out: *pi_aff_g.Proof) !bool {
    var nn = fx.nonces;
    nn.gamma = nn.gamma.add(&Int.fromU64(tweak));
    try fx.prove(&fx.data, &nn, out);
    const cm = &out.commitment;
    switch (which) {
        0 => cm.a = cm.a.add(&Int.fromElem(&fx.kj.nn.m)),
        1 => cm.b_y = cm.b_y.add(&Int.fromElem(&fx.ki.nn.m)),
        2 => cm.e = cm.e.add(&fx.aux.hat_n_int),
        3 => cm.s = cm.s.add(&fx.aux.hat_n_int),
        4 => cm.f = cm.f.add(&fx.aux.hat_n_int),
        5 => cm.t = cm.t.add(&fx.aux.hat_n_int),
        else => {},
    }
    const e = pi_aff_g.challenge(fx.ss, &fx.aux, &fx.data, &fx.sec, cm);
    const n = &nn;
    out.z1 = n.alpha.add(&e.mul(&fx.sk.x));
    out.z2 = n.beta.add(&e.mul(&fx.sk.y));
    out.z3 = n.gamma.add(&e.mul(&n.m));
    out.z4 = n.delta.add(&e.mul(&n.mu));
    const rho = try fx.sk.nonce.toElem();
    const rho_y = try fx.sk.nonce_y.toElem();
    const r = try n.r.toElem();
    const r_y = try n.r_y.toElem();
    out.w = Int.fromElem(&fx.kj.n.mul(&r, &(try num.powPublic(&fx.kj.n, &rho, &e))));
    out.w_y = Int.fromElem(&fx.ki.n.mul(&r_y, &(try num.powPublic(&fx.ki.n, &rho_y, &e))));
    return !e.isNeg() and !e.isZero();
}

test "audit_proofs: Πaff-g commitment not reduced below its modulus (m69 m70 m71 m72 m73 m74)" {
    var fx: AffFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_aff_g.Proof = undefined;
    _ = try affForge(&fx, 6, 0, &p);
    try testing.expect(fx.verify(&fx.data, &p)); // the forger is sound
    for ([_]u3{ 0, 1, 2, 3, 4, 5 }) |which| {
        var tweak: u64 = 0;
        while (!(try affForge(&fx, which, tweak, &p))) : (tweak += 1) try testing.expect(tweak < 40);
        try testing.expect(!fx.verify(&fx.data, &p));
    }
}
