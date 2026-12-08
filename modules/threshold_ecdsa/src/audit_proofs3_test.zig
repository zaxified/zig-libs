// SPDX-License-Identifier: MIT

//! Forged-proof and malformed-input tests for Πfac, Πmod and Πprm (the mutation audit of
//! 2026-12; see `audit_proofs_test.zig` and `audit_proofs2_test.zig`). Where a proof the
//! honest prover refuses to make is needed (a prime modulus, a proof under another
//! security level, a commitment moved by its modulus), a local prover builds it from the
//! protocol's equations; its soundness is checked first against the real verifier.

const std = @import("std");
const num = @import("num.zig");
const common = @import("common.zig");
const params = @import("params.zig");
const hashrng = @import("hashrng.zig");
const tv = @import("testvec_test.zig");
const pi_fac = @import("pi_fac.zig");
const pi_mod = @import("pi_mod.zig");
const pi_prm = @import("pi_prm.zig");
const Int = num.Int;
const Dm = num.Dm;
const Elem = num.Elem;
const testing = std.testing;

fn one() Int {
    return Int.fromU64(1);
}

fn exceedsHalf(z: *const Int, range: *const Int) bool {
    return z.cmpAbs(&range.shr1()) == .gt;
}

// ── Πfac ────────────────────────────────────────────────────────────────────────────

const FacFx = struct {
    v: tv.Vectors,
    ssb: [512]u8,
    ss: []const u8,
    aux: common.Aux,
    data: pi_fac.Data,
    sec: pi_fac.Security,
    sk: pi_fac.Secret,
    nonces: pi_fac.NonceSecret,

    fn init(self: *FacFx, alloc: std.mem.Allocator) !void {
        self.v = try tv.Vectors.load(alloc);
        errdefer self.v.deinit();
        const f = tv.get(self.v.root(), &.{ "proofs", "fac" });
        self.ss = tv.bytes(&self.ssb, tv.str(f, &.{"shared_state_encoding"}));
        self.aux = try tv.aux(f);
        self.data = try pi_fac.Data.init(&tv.int(f, &.{ "public", "n" }));
        self.sec = .{};
        self.sk = .{ .p = tv.int(f, &.{ "witness", "p" }), .q = tv.int(f, &.{ "witness", "q" }) };
        inline for (.{ "alpha", "beta", "mu", "nu", "r", "x", "y" }) |name| {
            @field(self.nonces, name) = tv.int(f, &.{ "private_commitment", name });
        }
    }

    fn deinit(self: *FacFx) void {
        self.v.deinit();
    }

    fn prove(self: *const FacFx, n: *const pi_fac.NonceSecret, out: *pi_fac.Proof) !void {
        try pi_fac.proveWithNonces(self.ss, &self.aux, &self.data, &self.sec, &self.sk, n, out);
    }

    fn verify(self: *const FacFx, p: *const pi_fac.Proof) bool {
        return pi_fac.verify(self.ss, &self.aux, &self.data, &self.sec, p);
    }
};

test "audit_proofs: Πfac prover gates (m104 m105 m109 m110 m111 m112 m113 m114 m115)" {
    var fx: FacFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_fac.Proof = undefined;
    try fx.prove(&fx.nonces, &p);
    try testing.expect(fx.verify(&p));
    // security parameters that overflow Int (m104)
    const wide: pi_fac.Security = .{ .epsilon = 1 << 20 };
    try testing.expectError(error.InvalidParams, pi_fac.proveWithNonces(fx.ss, &fx.aux, &fx.data, &wide, &fx.sk, &fx.nonces, &p));
    // a modulus outside 3071..3072 bits, called directly with a consistent factorization (m105)
    const small: pi_fac.Data = .{ .n = Int.fromU64(15), .n_root = Int.fromU64(3) };
    const small_sk: pi_fac.Secret = .{ .p = Int.fromU64(3), .q = Int.fromU64(5) };
    try testing.expectError(error.InvalidParams, pi_fac.proveWithNonces(fx.ss, &fx.aux, &small, &fx.sec, &small_sk, &fx.nonces, &p));
    // every nonce one past its bound (m109..m115)
    const le = fx.sec.l + fx.sec.epsilon;
    const ab = common.pow2Times(le, &fx.data.n_root);
    const mn = common.pow2Times(fx.sec.l, &fx.aux.hat_n_int);
    const rr = common.pow2Times(le, &fx.data.n.mul(&fx.aux.hat_n_int));
    const xy = common.pow2Times(le, &fx.aux.hat_n_int);
    const names = [_][]const u8{ "alpha", "beta", "mu", "nu", "r", "x", "y" };
    const bounds = [_]Int{ ab, ab, mn, mn, rr, xy, xy };
    inline for (names, 0..) |name, i| {
        var n = fx.nonces;
        @field(n, name) = bounds[i].add(&one());
        try testing.expectError(error.InvalidInput, pi_fac.proveWithNonces(fx.ss, &fx.aux, &fx.data, &fx.sec, &fx.sk, &n, &p));
    }
}

test "audit_proofs: Πfac verifier: wide security, z/w/v half-ranges (m117 m126 m127 m128 m129 m130)" {
    var fx: FacFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_fac.Proof = undefined;
    try fx.prove(&fx.nonces, &p);
    const wide: pi_fac.Security = .{ .epsilon = 1 << 20 };
    try testing.expect(!pi_fac.verify(fx.ss, &fx.aux, &fx.data, &wide, &p));

    const le = fx.sec.l + fx.sec.epsilon;
    const ab = common.pow2Times(le, &fx.data.n_root);
    const xy = common.pow2Times(le, &fx.aux.hat_n_int);
    const rr = common.pow2Times(le, &fx.data.n.mul(&fx.aux.hat_n_int));
    // z1 = alpha + e·p, |e·p| < 2^1791 < 2^1800; alpha below the cap ab (m126)
    var n = fx.nonces;
    n.alpha = ab.shr1().sub(&Int.pow2(1800));
    try fx.prove(&n, &p);
    try testing.expect(!exceedsHalf(&p.z1, &ab));
    try testing.expect(fx.verify(&p)); // control: in range
    n.alpha = ab.sub(&Int.pow2(1800));
    try fx.prove(&n, &p);
    try testing.expect(exceedsHalf(&p.z1, &ab));
    try testing.expect(!fx.verify(&p));
    // z2 likewise (m127)
    n = fx.nonces;
    n.beta = ab.sub(&Int.pow2(1800));
    try fx.prove(&n, &p);
    try testing.expect(exceedsHalf(&p.z2, &ab));
    try testing.expect(!fx.verify(&p));
    // w1 = x + e·mu with x at the cap and mu of the sign of e (m128); w2 likewise (m129)
    var found1 = false;
    var found2 = false;
    var k: u64 = 1;
    while (k <= 8 and !(found1 and found2)) : (k += 1) {
        for ([2]bool{ false, true }) |neg| {
            if (!found1) {
                n = fx.nonces;
                n.x = xy;
                n.mu = Int.fromU64(k).condNegate(neg);
                try fx.prove(&n, &p);
                if (p.w1.cmpAbs(&xy) == .gt) {
                    found1 = true;
                    try testing.expect(!fx.verify(&p));
                }
            }
            if (!found2) {
                n = fx.nonces;
                n.y = xy;
                n.nu = Int.fromU64(k).condNegate(neg);
                try fx.prove(&n, &p);
                if (p.w2.cmpAbs(&xy) == .gt) {
                    found2 = true;
                    try testing.expect(!fx.verify(&p));
                }
            }
        }
    }
    try testing.expect(found1 and found2);
    // v = r − e·nu·p with r at the cap and nu of the opposite sign of e (m130)
    var found_v = false;
    k = 1;
    while (k <= 8 and !found_v) : (k += 1) {
        for ([2]bool{ false, true }) |neg| {
            n = fx.nonces;
            n.r = rr;
            n.nu = Int.fromU64(k).condNegate(neg);
            try fx.prove(&n, &p);
            if (p.v.cmpAbs(&rr) == .gt) {
                found_v = true;
                try testing.expect(!fx.verify(&p));
                break;
            }
        }
    }
    try testing.expect(found_v);
}

test "audit_proofs: Πfac unhashed responses tampered alone (m131 m132 m133 m135)" {
    var fx: FacFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_fac.Proof = undefined;
    try fx.prove(&fx.nonces, &p);
    var bad = p;
    bad.w1 = p.w1.add(&one());
    try testing.expect(!fx.verify(&bad));
    bad = p;
    bad.w2 = p.w2.add(&one());
    try testing.expect(!fx.verify(&bad));
    bad = p;
    bad.v = p.v.add(&one());
    try testing.expect(!fx.verify(&bad));
}

test "audit_proofs: Πfac bits(N) against 4·l (m119 m120)" {
    var fx: FacFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_fac.Proof = undefined;
    // l = 770: 4l = 3080 > bits(N); a proof with small mu, nu (so e·mu stays in range) is
    // otherwise valid but must be refused (m119)
    const big_l: pi_fac.Security = .{ .l = 770, .epsilon = 200 };
    var n = fx.nonces;
    n.mu = one();
    n.nu = one();
    try pi_fac.proveWithNonces(fx.ss, &fx.aux, &fx.data, &big_l, &fx.sk, &n, &p);
    try testing.expect(!pi_fac.verify(fx.ss, &fx.aux, &fx.data, &big_l, &p));
    // N of exactly 3072 bits and l = 768: bits(N) == 4l passes (m120)
    const pp = Int.pow2(1536).sub(&one());
    const qq = Int.pow2(1536).sub(&Int.fromU64(3));
    const data2 = try pi_fac.Data.init(&pp.mul(&qq));
    try testing.expectEqual(@as(usize, 3072), data2.n.bitLen());
    const edge: pi_fac.Security = .{ .l = 768, .epsilon = 200 };
    const sk2: pi_fac.Secret = .{ .p = pp, .q = qq };
    try pi_fac.proveWithNonces(fx.ss, &fx.aux, &data2, &edge, &sk2, &n, &p);
    try testing.expect(pi_fac.verify(fx.ss, &fx.aux, &data2, &edge, &p));
}

/// Πfac with one commitment value moved by N̂: 0 = p, 1 = q, 2 = a, 3 = b, 4 = t, 5 = none.
/// `tweak` shifts the nonce r so the caller can search for a positive challenge.
fn facForge(fx: *const FacFx, which: u3, tweak: u64, out: *pi_fac.Proof) !bool {
    var n = fx.nonces;
    n.r = n.r.add(&Int.fromU64(tweak));
    try fx.prove(&n, out);
    const c = &out.commitment;
    switch (which) {
        0 => c.p = c.p.add(&fx.aux.hat_n_int),
        1 => c.q = c.q.add(&fx.aux.hat_n_int),
        2 => c.a = c.a.add(&fx.aux.hat_n_int),
        3 => c.b = c.b.add(&fx.aux.hat_n_int),
        4 => c.t = c.t.add(&fx.aux.hat_n_int),
        else => {},
    }
    const e = pi_fac.challenge(fx.ss, &fx.aux, &fx.data, &fx.sec, c);
    out.z1 = n.alpha.add(&e.mul(&fx.sk.p));
    out.z2 = n.beta.add(&e.mul(&fx.sk.q));
    out.w1 = n.x.add(&e.mul(&n.mu));
    out.w2 = n.y.add(&e.mul(&n.nu));
    out.v = n.r.sub(&e.mul(&n.nu.mul(&fx.sk.p)));
    return !e.isNeg() and !e.isZero();
}

test "audit_proofs: Πfac commitment not reduced below N̂ (m121 m122 m123 m124 m125)" {
    var fx: FacFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_fac.Proof = undefined;
    _ = try facForge(&fx, 5, 0, &p);
    try testing.expect(fx.verify(&p)); // the forger is sound
    for ([_]u3{ 0, 1, 2, 3, 4 }) |which| {
        var tweak: u64 = 0;
        while (!(try facForge(&fx, which, tweak, &p))) : (tweak += 1) try testing.expect(tweak < 40);
        try testing.expect(!fx.verify(&p));
    }
}

/// The honest Πfac prover without any of its input gates, so it can answer for a modulus
/// outside the crate's 3071..3072-bit odd range.
fn facProveNoGate(fx: *const FacFx, data: *const pi_fac.Data, sk: *const pi_fac.Secret, n: *const pi_fac.NonceSecret, out: *pi_fac.Proof) !void {
    const aux = &fx.aux;
    const le = fx.sec.l + fx.sec.epsilon;
    const ab = common.pow2Times(le, &data.n_root);
    const mn = common.pow2Times(fx.sec.l, &aux.hat_n_int);
    const rbig = common.pow2Times(le, &data.n.mul(&aux.hat_n_int));
    const xy = common.pow2Times(le, &aux.hat_n_int);
    const pbits = data.n.bitLen();
    const ab_bits = ab.bitLen() + 1;
    const mn_bits = mn.bitLen() + 1;
    const xy_bits = xy.bitLen() + 1;
    const c = &out.commitment;
    c.p = Int.fromElem(&(try aux.combineSecret(&sk.p, pbits, &n.mu, mn_bits)));
    c.q = Int.fromElem(&(try aux.combineSecret(&sk.q, pbits, &n.nu, mn_bits)));
    c.a = Int.fromElem(&(try aux.combineSecret(&n.alpha, ab_bits, &n.x, xy_bits)));
    c.b = Int.fromElem(&(try aux.combineSecret(&n.beta, ab_bits, &n.y, xy_bits)));
    const q_el = try c.q.toElem();
    const q_alpha = try num.powSecret(&aux.hat_n, &q_el, &n.alpha, ab_bits);
    const t_r = try num.powSecret(&aux.hat_n, &aux.t, &n.r, rbig.bitLen() + 1);
    c.t = Int.fromElem(&aux.hat_n.mul(&q_alpha, &t_r));
    const e = pi_fac.challenge(fx.ss, aux, data, &fx.sec, c);
    out.z1 = n.alpha.add(&e.mul(&sk.p));
    out.z2 = n.beta.add(&e.mul(&sk.q));
    out.w1 = n.x.add(&e.mul(&n.mu));
    out.w2 = n.y.add(&e.mul(&n.nu));
    out.v = n.r.sub(&e.mul(&n.nu.mul(&sk.p)));
}

test "audit_proofs: Πfac verifier refuses N outside 3071..3072 bits even for an honest proof (m118)" {
    var fx: FacFx = undefined;
    try fx.init(testing.allocator);
    defer fx.deinit();
    var p: pi_fac.Proof = undefined;
    try facProveNoGate(&fx, &fx.data, &fx.sk, &fx.nonces, &p);
    try testing.expect(fx.verify(&p)); // the local prover is sound
    // N' = 2N = p·(2q): even (and 3072 or 3073 bits): no valid Paillier modulus
    const n2 = fx.data.n.add(&fx.data.n);
    try testing.expect(!num.inModulusRange(&n2));
    const data2: pi_fac.Data = .{ .n = n2, .n_root = try num.isqrt(&n2) };
    const sk2: pi_fac.Secret = .{ .p = fx.sk.p, .q = fx.sk.q.add(&fx.sk.q) };
    try facProveNoGate(&fx, &data2, &sk2, &fx.nonces, &p);
    try testing.expect(!pi_fac.verify(fx.ss, &fx.aux, &data2, &fx.sec, &p));
}

// ── Πmod ────────────────────────────────────────────────────────────────────────────

const ModFx = struct {
    v: tv.Vectors,
    ssb: [512]u8,
    ss: []const u8,
    data: pi_mod.Data,
    sec: pi_mod.Security,
    sk: pi_mod.Secret,
    w: Int,

    fn init(self: *ModFx, alloc: std.mem.Allocator) !void {
        self.v = try tv.Vectors.load(alloc);
        errdefer self.v.deinit();
        const f = tv.get(self.v.root(), &.{ "proofs", "mod" });
        self.ss = tv.bytes(&self.ssb, tv.str(f, &.{"shared_state_encoding"}));
        self.data = .{ .n = tv.int(f, &.{ "public", "n" }) };
        self.sec = .{};
        self.sk = .{ .p = tv.int(f, &.{ "witness", "p" }), .q = tv.int(f, &.{ "witness", "q" }) };
        self.w = tv.int(f, &.{ "commitment", "w" });
    }

    fn deinit(self: *ModFx) void {
        self.v.deinit();
    }
};

/// `x^((p−1)/2) ≠ 1 mod p`: the non-residue test the prover applies to each prime.
fn nonRes(p: *const Int, x: *const Int) !bool {
    const pe = try p.toElem();
    const m = try Dm.fromLimbsBits(&pe, p.bitLen());
    const half = try p.shr1().toElem();
    var xe = try x.toElem();
    const r = m.reduceLimbs(&xe);
    const t = m.pow(&r, &half);
    return !Dm.isOne(&t);
}

/// The smallest `w ≥ 2` that is a unit with `nonRes(p, w) == want_p` and `nonRes(q, w) != want_p`.
fn findW(p: *const Int, q: *const Int, want_p: ?bool) !Int {
    var k: u64 = 2;
    while (k < 400) : (k += 1) {
        const w = Int.fromU64(k);
        const a = try nonRes(p, &w);
        const b = try nonRes(q, &w);
        if (a == b) continue;
        if (want_p) |wp| if (a != wp) continue;
        return w;
    }
    return error.TestUnexpectedResult;
}

/// The first probable prime at or above `start`, stepping by 4 (so the residue mod 4 is kept).
fn primeFrom(start: Int) !Int {
    var prng = std.Random.DefaultPrng.init(0x9f1);
    var c = start;
    while (true) : (c = c.add(&Int.fromU64(4))) {
        const m = try Dm.fromLimbsPublic(&(try c.toElem()));
        if (m.isProbablePrime(prng.random(), 4)) return c;
    }
}

test "audit_proofs: Πmod prover gates (m84 m85 m87 m88 m89 m90)" {
    const alloc = testing.allocator;
    var fx: ModFx = undefined;
    try fx.init(alloc);
    defer fx.deinit();
    const out = try alloc.create(pi_mod.Proof);
    defer alloc.destroy(out);
    // control
    try pi_mod.proveWithCommitment(fx.ss, &fx.data, &fx.sec, &fx.sk, &fx.w, out);
    try testing.expect(pi_mod.verify(fx.ss, &fx.data, &fx.sec, out));

    // Security.m must be the crate's m (m87)
    const sec79: pi_mod.Security = .{ .m = 79 };
    try testing.expectError(error.InvalidParams, pi_mod.proveWithCommitment(fx.ss, &fx.data, &sec79, &fx.sk, &fx.w, out));

    // p ≡ 1 mod 4 is no Blum prime (m84 m85); q ≡ 3 mod 4, N = p·q of 3071 bits, and a w
    // that passes every later check
    const p1 = try primeFrom(Int.pow2(1535).add(&one()));
    const q1 = try primeFrom(Int.pow2(1535).add(&Int.fromU64(3)));
    try testing.expectEqual(@as(u64, 1), p1.v[0] & 3);
    try testing.expectEqual(@as(u64, 3), q1.v[0] & 3);
    const d1: pi_mod.Data = .{ .n = p1.mul(&q1) };
    const w1 = try findW(&p1, &q1, null);
    try testing.expectError(error.InvalidInput, pi_mod.proveWithCommitment(fx.ss, &d1, &fx.sec, &.{ .p = p1, .q = q1 }, &w1, out));

    // p·q must equal N (m88): another Blum prime in place of q
    const q2 = try primeFrom(Int.pow2(1535).add(&Int.fromU64(7)));
    try testing.expectEqual(@as(u64, 3), q2.v[0] & 3);
    try testing.expect(!q2.eql(&fx.sk.q));
    const w2 = try findW(&fx.sk.p, &q2, null);
    try testing.expectError(error.InvalidInput, pi_mod.proveWithCommitment(fx.ss, &fx.data, &fx.sec, &.{ .p = fx.sk.p, .q = q2 }, &w2, out));

    // w a non-unit (m89): w = p·k, a non-residue mod p and a residue mod q
    var k: u64 = 1;
    const w3 = while (k < 400) : (k += 1) {
        const cand = fx.sk.p.mul(&Int.fromU64(k));
        if (!try nonRes(&fx.sk.q, &cand)) break cand;
    } else return error.TestUnexpectedResult;
    try testing.expectError(error.InvalidInput, pi_mod.proveWithCommitment(fx.ss, &fx.data, &fx.sec, &fx.sk, &w3, out));

    // w with Jacobi symbol +1 (m90)
    try testing.expectError(error.InvalidInput, pi_mod.proveWithCommitment(fx.ss, &fx.data, &fx.sec, &fx.sk, &one(), out));
    try testing.expectError(error.InvalidInput, pi_mod.proveWithCommitment(fx.ss, &fx.data, &fx.sec, &fx.sk, &Int.fromU64(4), out));
}

test "audit_proofs: Πmod prove gives up on N = p² (m93)" {
    const alloc = testing.allocator;
    var fx: ModFx = undefined;
    try fx.init(alloc);
    defer fx.deinit();
    const out = try alloc.create(pi_mod.Proof);
    defer alloc.destroy(out);
    const sq: pi_mod.Data = .{ .n = fx.sk.p.mul(&fx.sk.p) };
    try testing.expect(common.modulusDm(&sq.n) != null);
    var prng = std.Random.DefaultPrng.init(0x93);
    try testing.expectError(error.InvalidInput, pi_mod.prove(fx.ss, &sq, &fx.sec, &.{ .p = fx.sk.p, .q = fx.sk.p }, prng.random(), out));
}

test "audit_proofs: Πmod prove sets a = u_p ≠ (b ∧ w_p) when w is a non-residue mod p (m92)" {
    const alloc = testing.allocator;
    var fx: ModFx = undefined;
    try fx.init(alloc);
    defer fx.deinit();
    const out = try alloc.create(pi_mod.Proof);
    defer alloc.destroy(out);
    // a commitment with w_p = true, w_q = false (the KAT's w has w_p = false)
    const w = try findW(&fx.sk.p, &fx.sk.q, true);
    try pi_mod.proveWithCommitment(fx.ss, &fx.data, &fx.sec, &fx.sk, &w, out);
    try testing.expect(pi_mod.verify(fx.ss, &fx.data, &fx.sec, out));
}

test "audit_proofs: Πmod points not reduced below N (m98 m99)" {
    const alloc = testing.allocator;
    var fx: ModFx = undefined;
    try fx.init(alloc);
    defer fx.deinit();
    const out = try alloc.create(pi_mod.Proof);
    defer alloc.destroy(out);
    try pi_mod.proveWithCommitment(fx.ss, &fx.data, &fx.sec, &fx.sk, &fx.w, out);
    try testing.expect(pi_mod.verify(fx.ss, &fx.data, &fx.sec, out));
    // x + N and z + N (not hashed) denote the same residues but are no canonical elements
    for ([_]usize{ 0, 1, 40, 79 }) |i| {
        const keep = out.points[i];
        out.points[i].x = keep.x.add(&fx.data.n);
        try testing.expect(!pi_mod.verify(fx.ss, &fx.data, &fx.sec, out));
        out.points[i] = keep;
        out.points[i].z = keep.z.add(&fx.data.n);
        try testing.expect(!pi_mod.verify(fx.ss, &fx.data, &fx.sec, out));
        out.points[i] = keep;
    }
}

/// The honest Πmod prover with its gates removed: `w_eff` is the unit the points are built
/// from, `w_commit` the integer the commitment (and so the challenge) carries.
fn modForge(ss: []const u8, data: *const pi_mod.Data, sec: *const pi_mod.Security, sk: *const pi_mod.Secret, w_eff: *const Int, w_commit: *const Int, out: *pi_mod.Proof) !void {
    const dn = common.modulusDm(&data.n).?;
    const pe = try sk.p.toElem();
    const qe = try sk.q.toElem();
    const mp = try Dm.fromLimbsBits(&pe, sk.p.bitLen());
    const mq = try Dm.fromLimbsBits(&qe, sk.q.bitLen());
    const hp = try sk.p.shr1().toElem();
    const hq = try sk.q.shr1().toElem();
    const we = try w_eff.toElem();
    const w_p = !Dm.isOne(&mp.pow(&mp.reduceLimbs(&we), &hp));
    const phi = sk.p.sub(&one()).mul(&sk.q.sub(&one()));
    const phi_e = try phi.toElem();
    var d: Elem = undefined;
    if (!dn.inverseOfModulus(&phi_e, &d)) return error.TestUnexpectedResult;
    const e_b = try phi.add(&Int.fromU64(4)).shr1().shr1().shr1().toElem();
    out.commitment = .{ .w = w_commit.* };
    var ch: pi_mod.Challenge = undefined;
    ch.init(ss, data, sec, &out.commitment, &dn);
    for (&out.points) |*pt| {
        const y = ch.next();
        const ye = try y.toElem();
        pt.z = Int.fromElem(&dn.pow(&ye, &d));
        const u_p = !Dm.isOne(&mp.pow(&mp.reduceLimbs(&ye), &hp));
        const u_q = !Dm.isOne(&mq.pow(&mq.reduceLimbs(&ye), &hq));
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
}

test "audit_proofs: Πmod security.m and commitment w gates, proofs built without the prover's gates (m95 m97)" {
    const alloc = testing.allocator;
    var fx: ModFx = undefined;
    try fx.init(alloc);
    defer fx.deinit();
    const out = try alloc.create(pi_mod.Proof);
    defer alloc.destroy(out);
    try modForge(fx.ss, &fx.data, &fx.sec, &fx.sk, &fx.w, &fx.w, out);
    try testing.expect(pi_mod.verify(fx.ss, &fx.data, &fx.sec, out)); // the forger is sound
    // a proof honest under m = 79 is refused by a verifier that expects the crate's m (m95)
    const sec79: pi_mod.Security = .{ .m = 79 };
    try modForge(fx.ss, &fx.data, &sec79, &fx.sk, &fx.w, &fx.w, out);
    try testing.expect(!pi_mod.verify(fx.ss, &fx.data, &sec79, out));
    // a commitment w + N: the same residue but not an element of Z*_N (m97)
    const w_big = fx.w.add(&fx.data.n);
    try modForge(fx.ss, &fx.data, &fx.sec, &fx.sk, &fx.w, &w_big, out);
    try testing.expect(!pi_mod.verify(fx.ss, &fx.data, &fx.sec, out));
}

test "audit_proofs: Πmod refuses a prime modulus whatever the points (m96)" {
    const alloc = testing.allocator;
    var fx: ModFx = undefined;
    try fx.init(alloc);
    defer fx.deinit();
    const out = try alloc.create(pi_mod.Proof);
    defer alloc.destroy(out);
    var prng = std.Random.DefaultPrng.init(0x96);
    // a 3072-bit prime N ≡ 3 mod 4 (2^3072 − 1103717; the loop only matters if that is wrong)
    var n = Int.pow2(3072).sub(&Int.fromU64(1103717));
    var dn = try Dm.fromLimbsPublic(&(try n.toElem()));
    while (!dn.isProbablePrime(prng.random(), 8)) {
        n = n.sub(&Int.fromU64(4));
        dn = try Dm.fromLimbsPublic(&(try n.toElem()));
    }
    try testing.expectEqual(@as(u64, 3), n.v[0] & 3);
    const data: pi_mod.Data = .{ .n = n };
    // for a prime N, z = y satisfies z^N = y, and ±y is a quadratic residue whose fourth
    // root is u^(((N+1)/4)²): every round of the proof can be satisfied with b = false
    const e4 = try n.add(&one()).shr1().shr1().toElem();
    const half = try n.shr1().toElem();
    out.commitment = .{ .w = Int.fromU64(2) };
    var ch: pi_mod.Challenge = undefined;
    ch.init(fx.ss, &data, &fx.sec, &out.commitment, &dn);
    for (&out.points) |*pt| {
        const y = ch.next();
        const ye = try y.toElem();
        const qr = Dm.isOne(&dn.pow(&ye, &half));
        const u = if (qr) ye else dn.neg(&ye);
        const s = dn.pow(&u, &e4);
        pt.x = Int.fromElem(&dn.pow(&s, &e4));
        pt.z = y;
        pt.a = !qr;
        pt.b = false;
    }
    try testing.expect(!pi_mod.verify(fx.ss, &data, &fx.sec, out));
}

// ── Πprm ────────────────────────────────────────────────────────────────────────────

const PrmFx = struct {
    v: tv.Vectors,
    ssb: [512]u8,
    ss: []const u8,
    data: pi_prm.Data,
    sec: pi_prm.Security,
    sk: pi_prm.Secret,

    fn init(self: *PrmFx, alloc: std.mem.Allocator) !void {
        self.v = try tv.Vectors.load(alloc);
        errdefer self.v.deinit();
        const f = tv.get(self.v.root(), &.{ "proofs", "prm" });
        self.ss = tv.bytes(&self.ssb, tv.str(f, &.{"shared_state_encoding"}));
        // N̂ = p·q from the Πmod witness, t = r², s = t^λ (as pi_prm.zig's own test)
        const fm = tv.get(self.v.root(), &.{ "proofs", "mod" });
        const pp = tv.int(fm, &.{ "witness", "p" });
        const qq = tv.int(fm, &.{ "witness", "q" });
        const hat_n = pp.mul(&qq);
        const phi = pp.sub(&one()).mul(&qq.sub(&one()));
        const dn = common.modulusDm(&hat_n).?;
        var prng = std.Random.DefaultPrng.init(0x9e4);
        const r = common.sampleUnit(prng.random(), &dn);
        const te = dn.sq(&(try r.toElem()));
        var src: hashrng.RandomSource = .{ .random = prng.random() };
        const lambda = hashrng.randomBelow(&src, &phi);
        const s_el = try num.powSecret(&dn, &te, &lambda, hat_n.bitLen());
        self.data = .{ .hat_n = hat_n, .s = Int.fromElem(&s_el), .t = Int.fromElem(&te) };
        self.sk = .{ .phi = phi, .lambda = lambda };
        self.sec = .{};
    }

    fn deinit(self: *PrmFx) void {
        self.v.deinit();
    }
};

test "audit_proofs: Πprm prover gates (m137 m138 m139 m141 m142)" {
    const alloc = testing.allocator;
    var fx: PrmFx = undefined;
    try fx.init(alloc);
    defer fx.deinit();
    const out = try alloc.create(pi_prm.Proof);
    defer alloc.destroy(out);
    var prng = std.Random.DefaultPrng.init(0x137);
    const rnd = prng.random();
    try pi_prm.prove(fx.ss, &fx.data, &fx.sec, &fx.sk, rnd, out);
    try testing.expect(pi_prm.verify(fx.ss, &fx.data, &fx.sec, out));
    // Security.m must be the crate's m (m137)
    const sec79: pi_prm.Security = .{ .m = 79 };
    try testing.expectError(error.InvalidParams, pi_prm.prove(fx.ss, &fx.data, &sec79, &fx.sk, rnd, out));
    // s and t must be units of Z*_N̂ (m138, m139; the prover never reads s)
    var d = fx.data;
    d.s = Int.zero;
    try testing.expectError(error.InvalidParams, pi_prm.prove(fx.ss, &d, &fx.sec, &fx.sk, rnd, out));
    d = fx.data;
    d.t = Int.fromU64(1).negate();
    try testing.expectError(error.InvalidParams, pi_prm.prove(fx.ss, &d, &fx.sec, &fx.sk, rnd, out));
    // λ < 0 with a valid φ (m141); φ ≥ N̂ with λ = 0 (m142)
    var sk = fx.sk;
    sk.lambda = Int.fromU64(1).negate();
    try testing.expectError(error.InvalidInput, pi_prm.prove(fx.ss, &fx.data, &fx.sec, &sk, rnd, out));
    sk = .{ .phi = fx.data.hat_n, .lambda = Int.zero };
    try testing.expectError(error.InvalidInput, pi_prm.prove(fx.ss, &fx.data, &fx.sec, &sk, rnd, out));
}

test "audit_proofs: Πprm responses must lie in [0, N̂) (m150 m151)" {
    const alloc = testing.allocator;
    var fx: PrmFx = undefined;
    try fx.init(alloc);
    defer fx.deinit();
    const out = try alloc.create(pi_prm.Proof);
    defer alloc.destroy(out);
    var prng = std.Random.DefaultPrng.init(0x150);
    try pi_prm.prove(fx.ss, &fx.data, &fx.sec, &fx.sk, prng.random(), out);
    try testing.expect(pi_prm.verify(fx.ss, &fx.data, &fx.sec, out));
    // t^φ = 1, so z − φ and z + φ satisfy t^z = A·s^e as well; the range alone refuses them
    const z = out.zs[0];
    out.zs[0] = z.sub(&fx.sk.phi);
    try testing.expect(out.zs[0].isNeg());
    try testing.expect(!pi_prm.verify(fx.ss, &fx.data, &fx.sec, out));
    out.zs[0] = z.add(&fx.sk.phi);
    try testing.expect(!out.zs[0].lessThan(&fx.data.hat_n));
    try testing.expect(!pi_prm.verify(fx.ss, &fx.data, &fx.sec, out));
}

const PrmPre = struct {
    a: [params.m]Int,
    big: [params.m]Int,
};

fn prmPre(fx: *const PrmFx, pre: *PrmPre) !void {
    var prng = std.Random.DefaultPrng.init(0x147);
    var src: hashrng.RandomSource = .{ .random = prng.random() };
    const dn = common.modulusDm(&fx.data.hat_n).?;
    const te = try fx.data.t.toElem();
    for (&pre.a, &pre.big) |*a, *big| {
        a.* = hashrng.randomBelow(&src, &fx.sk.phi);
        big.* = Int.fromElem(&(try num.powSecret(&dn, &te, a, fx.data.hat_n.bitLen())));
    }
}

/// Πprm from the precomputed `a_i`, `A_i` with `data` (possibly moved by N̂), security `sec`,
/// and optionally commitment `a_mod` moved by N̂. Returns the challenge bit of `a_mod`.
fn prmForge(fx: *const PrmFx, pre: *const PrmPre, data: *const pi_prm.Data, sec: *const pi_prm.Security, a_mod: ?usize, out: *pi_prm.Proof) bool {
    out.commitment = pre.big;
    if (a_mod) |i| out.commitment[i] = out.commitment[i].add(&fx.data.hat_n);
    var es: [params.m]bool = undefined;
    pi_prm.challenge(fx.ss, data, sec, &out.commitment, &es);
    for (&out.zs, pre.a, es) |*z, a, e| {
        z.* = a;
        if (e) {
            var s = a.add(&fx.sk.lambda);
            if (!s.lessThan(&fx.sk.phi)) s = s.sub(&fx.sk.phi);
            z.* = s;
        }
    }
    return if (a_mod) |i| es[i] else true;
}

test "audit_proofs: Πprm s, t, A_i not reduced below N̂, and security.m (m146 m147 m148 m149)" {
    const alloc = testing.allocator;
    var fx: PrmFx = undefined;
    try fx.init(alloc);
    defer fx.deinit();
    const out = try alloc.create(pi_prm.Proof);
    defer alloc.destroy(out);
    const pre = try alloc.create(PrmPre);
    defer alloc.destroy(pre);
    try prmPre(&fx, pre);
    _ = prmForge(&fx, pre, &fx.data, &fx.sec, null, out);
    try testing.expect(pi_prm.verify(fx.ss, &fx.data, &fx.sec, out)); // the forger is sound
    // a proof honest under m = 79 is refused by a verifier that expects the crate's m (m146)
    const sec79: pi_prm.Security = .{ .m = 79 };
    _ = prmForge(&fx, pre, &fx.data, &sec79, null, out);
    try testing.expect(!pi_prm.verify(fx.ss, &fx.data, &sec79, out));
    // s + N̂ and t + N̂ (hashed, so the challenge is recomputed; m147, m148)
    var d = fx.data;
    d.s = fx.data.s.add(&fx.data.hat_n);
    _ = prmForge(&fx, pre, &d, &fx.sec, null, out);
    try testing.expect(!pi_prm.verify(fx.ss, &d, &fx.sec, out));
    d = fx.data;
    d.t = fx.data.t.add(&fx.data.hat_n);
    _ = prmForge(&fx, pre, &d, &fx.sec, null, out);
    try testing.expect(!pi_prm.verify(fx.ss, &d, &fx.sec, out));
    // A_i + N̂ for several i, the ones whose challenge bit is set among them (m149)
    var with_bit: usize = 0;
    for (0..12) |i| {
        const bit = prmForge(&fx, pre, &fx.data, &fx.sec, i, out);
        if (bit) with_bit += 1;
        try testing.expect(!pi_prm.verify(fx.ss, &fx.data, &fx.sec, out));
    }
    try testing.expect(with_bit > 0);
}
