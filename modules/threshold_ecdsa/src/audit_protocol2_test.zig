// SPDX-License-Identifier: MIT

//! Negative tests for the round functions of `aux_info`, `keygen` and `share_refresh`
//! (mutation audit 2026-12-08), the second half of `audit_protocol_test.zig` (same rules:
//! every test names its mutant ids, expected values never come from the code under test).
//! Peers' messages come from an honest run of the protocol; a test re-creates the party
//! under test from the same seed (the protocols are deterministic in their random stream),
//! drives it to the stage under test and feeds it those messages with ONE thing corrupted.
//! Aux info runs on the crate's transcript (`protocols.json`, party 1's view), as
//! `protocol_test.zig` does.

const std = @import("std");
const encode = @import("encode.zig");
const common = @import("common.zig");
const num = @import("num.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const keygen = @import("keygen.zig");
const sr = @import("share_refresh.zig");
const refresh = @import("refresh.zig");
const sim = @import("sim.zig");
const pt = @import("protocol_test.zig");
const tv = @import("testvec_test.zig");
const a1 = @import("audit_protocol_test.zig");
const Int = num.Int;
const Fq = protocol.Fq;
const Allocator = std.mem.Allocator;
const testing = std.testing;

fn bit(j: usize) protocol.Blame {
    return protocol.bit(j);
}

// ── aux info ─────────────────────────────────────────────────────────────────────────

/// Party 1's view of the crate's aux-info transcript, all messages decoded.
const AuxCtx = struct {
    d: pt.Data,
    view: std.json.Value,
    sid: []const u8,
    me: usize,
    peer: usize,
    r1: [3]aux_info.Round1,
    ech: [3]aux_info.Echo,
    r2: []aux_info.Round2,
    r2p: [3]*const aux_info.Round2,
    r3: []aux_info.Round3,
    r3p: [3]*const aux_info.Round3,
    out: []aux_info.Round3,
    outp: [3]*aux_info.Round3,

    fn create(alloc: Allocator) !*AuxCtx {
        const c = try alloc.create(AuxCtx);
        errdefer alloc.destroy(c);
        c.d = try pt.Data.load(alloc);
        errdefer c.d.deinit();
        c.view = tv.get(c.d.root(), &.{"aux_view"});
        c.sid = tv.str(c.view, &.{"sid"});
        c.me = pt.idx(c.view, "party");
        c.peer = (c.me + 1) % 3;
        try testing.expectEqual(@as(usize, 3), pt.idx(c.view, "n"));
        c.r2 = try alloc.alloc(aux_info.Round2, 3);
        errdefer alloc.free(c.r2);
        c.r3 = try alloc.alloc(aux_info.Round3, 3);
        errdefer alloc.free(c.r3);
        c.out = try alloc.alloc(aux_info.Round3, 3);
        errdefer alloc.free(c.out);
        for (0..3) |j| {
            c.r1[j] = .{ .commitment = pt.hex32(tv.get(c.view, &.{"round1"}).array.items[j].string) };
            c.ech[j] = .{ .hash = pt.hex32(tv.get(c.view, &.{"echo"}).array.items[j].string) };
            pt.auxRound2(tv.get(c.view, &.{"round2"}).array.items[j], &c.r2[j]);
            c.r2p[j] = &c.r2[j];
            if (j != c.me) pt.auxRound3(tv.get(c.view, &.{"round3"}).array.items[j], &c.r3[j]) else c.r3[j] = undefined;
            c.r3p[j] = &c.r3[j];
            c.outp[j] = &c.out[j];
        }
        return c;
    }

    fn destroy(c: *AuxCtx, alloc: Allocator) void {
        alloc.free(c.out);
        alloc.free(c.r3);
        alloc.free(c.r2);
        c.d.deinit();
        alloc.destroy(c);
    }

    fn party(c: *const AuxCtx, alloc: Allocator) !aux_info.Party {
        return pt.auxParty(alloc, c.view, c.d.root());
    }
};

test "audit_protocol2 aux_info paramsValid: modulus range, units, ±1 (ids 300 302 303 304 305)" {
    const alloc = testing.allocator;
    const c = try AuxCtx.create(alloc);
    defer c.destroy(alloc);
    const d = &c.r2[c.peer];
    try testing.expect(aux_info.paramsValid(d));
    const one = Int.fromU64(1);
    const minus_one = d.hat_n.sub(&one);
    // 300: an even N
    const n0 = d.n;
    d.n.v[0] ^= 1;
    try testing.expect(!aux_info.paramsValid(d));
    d.n = n0;
    const s0 = d.s;
    const t0 = d.t;
    // 302 / 303: s = 0, t = 0 are not units
    d.s = Int.fromU64(0);
    try testing.expect(!aux_info.paramsValid(d));
    d.s = s0;
    d.t = Int.fromU64(0);
    try testing.expect(!aux_info.paramsValid(d));
    d.t = t0;
    // 304: s = 1, t = 1
    d.s = one;
    try testing.expect(!aux_info.paramsValid(d));
    d.s = s0;
    d.t = one;
    try testing.expect(!aux_info.paramsValid(d));
    d.t = t0;
    // 305: s = -1, t = -1
    d.s = minus_one;
    try testing.expect(!aux_info.paramsValid(d));
    d.s = s0;
    d.t = minus_one;
    try testing.expect(!aux_info.paramsValid(d));
    d.t = t0;
    try testing.expect(aux_info.paramsValid(d));
}

fn auxInitResult(sid: []const u8, primes: *const aux_info.Primes) aux_info.Error!void {
    var prng = a1.rng(21, 0);
    var p: aux_info.Party = undefined;
    try aux_info.Party.init(testing.allocator, 0, 3, sid, primes, prng.random(), &p);
    p.deinit();
}

test "audit_protocol2 aux_info Party.init: prime sizes, p = q, execution id (ids 309 310 311)" {
    var d = try pt.Data.load(testing.allocator);
    defer d.deinit();
    const pr = pt.primes(d.root(), 0);
    const sid = "audit-aux-init";
    const one = Int.fromU64(1);
    // 309: p one bit too long, q one bit too short (both odd; the product stays in range)
    {
        var bad = pr;
        bad.p = pr.p.add(&pr.p).add(&one);
        bad.q = pr.q.shr1();
        bad.q.v[0] |= 1;
        try testing.expect(num.inModulusRange(&bad.p.mul(&bad.q)));
        try testing.expectError(error.InvalidInput, auxInitResult(sid, &bad));
    }
    // 310: p = q (sizes fine, N = p² in range)
    {
        var bad = pr;
        bad.q = pr.p;
        try testing.expect(num.inModulusRange(&bad.p.mul(&bad.q)));
        try testing.expectError(error.InvalidInput, auxInitResult(sid, &bad));
    }
    // the same for the ring-Pedersen primes: N̂ = p̂² is in range and would pass the size check (delta id 148)
    {
        var bad = pr;
        bad.hat_q = pr.hat_p;
        try testing.expect(num.inModulusRange(&bad.hat_p.mul(&bad.hat_q)));
        try testing.expectError(error.InvalidInput, auxInitResult(sid, &bad));
    }
    // 311: an execution id that Πprm's shared state still encodes but Πmod/Πfac's (which
    // carries ρ as well) does not: refused at init, not by an `unreachable` in round 3
    {
        var buf: [700]u8 = @splat('a');
        const rho: [32]u8 = @splat(0);
        const len = for (1..buf.len) |l| {
            const mod_ok = if (encode.auxProofMod(buf[0..l], &rho, 0)) |_| true else |_| false;
            const prm_ok = if (encode.auxProofPrm(buf[0..l], 0)) |_| true else |_| false;
            if (!mod_ok and prm_ok) break l;
        } else return error.TestUnexpectedResult;
        try testing.expectError(error.InvalidInput, auxInitResult(buf[0..len], &pr));
    }
}

/// `p` aborted: failed, primes wiped. Puts `before` (a copy from before the failed call)
/// back for the next negative case; a caller has no such way back.
fn auxAbortedThenRestore(p: *aux_info.Party, before: *const aux_info.Party) !void {
    try testing.expectEqual(aux_info.Stage.failed, p.stage);
    try testing.expect(p.p.isZero() and p.q.isZero());
    p.* = before.*;
}

test "audit_protocol2 aux_info rounds 1-3: stages, lengths, ring-Pedersen and Πprm blame (ids 315 316 318 319 322 323 324 328 329 332 333 336)" {
    const alloc = testing.allocator;
    const c = try AuxCtx.create(alloc);
    defer c.destroy(alloc);
    var prng = a1.rng(22, 0);
    var p = try c.party(alloc);
    defer p.deinit();
    var aux_out: protocol.AuxInfo = undefined;

    // 318: round2 before echo
    try testing.expectError(error.WrongStage, p.round2(&c.ech));
    // 316: echo with n - 1 commitments
    try testing.expectError(error.InvalidInput, p.echo(c.r1[0..2]));
    _ = try p.echo(&c.r1);
    // 315: a second echo
    try testing.expectError(error.WrongStage, p.echo(&c.r1));
    // 322: round3 on an echoed party
    try testing.expectError(error.WrongStage, p.round3(&c.r2p, prng.random(), &c.outp));
    // 319: n - 1 echoes
    try testing.expectError(error.InvalidInput, p.round2(c.ech[0..2]));
    _ = try p.round2(&c.ech);
    // 323 / 324: n - 1 decommitments, n - 1 output slots
    try testing.expectError(error.InvalidInput, p.round3(c.r2p[0..2], prng.random(), &c.outp));
    try testing.expectError(error.InvalidInput, p.round3(&c.r2p, prng.random(), c.outp[0..2]));
    // 336: finish before round 3
    try testing.expectError(error.WrongStage, p.finish(&c.r3p, &aux_out));

    const peer = c.peer;
    const saved_commit = p.commitments[peer];
    const before = p;
    // 328 / 329: peer's s = 1 under a matching hash commitment -> InvalidRingPedersenParameters
    {
        const s0 = c.r2[peer].s;
        c.r2[peer].s = Int.fromU64(1);
        p.commitments[peer].commitment = aux_info.hashCommitment(c.sid, @intCast(peer), &c.r2[peer]);
        try testing.expectError(error.InvalidRingPedersenParameters, p.round3(&c.r2p, prng.random(), &c.outp));
        try testing.expectEqual(bit(peer), p.blame);
        try auxAbortedThenRestore(&p, &before);
        c.r2[peer].s = s0;
        p.commitments[peer] = saved_commit;
    }
    // 332 / 333: a corrupted Πprm response under a matching hash commitment -> InvalidPrmProof
    {
        const z0 = c.r2[peer].params_proof.zs[9];
        c.r2[peer].params_proof.zs[9] = z0.add(&Int.fromU64(1));
        p.commitments[peer].commitment = aux_info.hashCommitment(c.sid, @intCast(peer), &c.r2[peer]);
        try testing.expectError(error.InvalidPrmProof, p.round3(&c.r2p, prng.random(), &c.outp));
        try testing.expectEqual(bit(peer), p.blame);
        try auxAbortedThenRestore(&p, &before);
        c.r2[peer].params_proof.zs[9] = z0;
        p.commitments[peer] = saved_commit;
    }
}

test "audit_protocol2 aux_info round3/finish: own slot, sentinel, finish blame (ids 330 335 337 339 340 342 343)" {
    const alloc = testing.allocator;
    const c = try AuxCtx.create(alloc);
    defer c.destroy(alloc);
    var prng = a1.rng(23, 0);
    var p = try c.party(alloc);
    defer p.deinit();
    _ = try p.echo(&c.r1);
    _ = try p.round2(&c.ech);

    // garbage in the own slot of the decommitments, a sentinel in the own output slot
    const garbage = try alloc.create(aux_info.Round2);
    defer alloc.destroy(garbage);
    @memset(std.mem.asBytes(garbage), 0xa5);
    var r2p = c.r2p;
    r2p[c.me] = garbage;
    @memset(std.mem.asBytes(&c.out[c.me]), 0x5a);
    try p.round3(&r2p, prng.random(), &c.outp);
    // 335: out[i] is untouched
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&c.out[c.me]), 0x5a));
    // 330: the own N and ring-Pedersen parameters are the party's own, not the slot's
    try testing.expect(p.n_list[c.me].eql(&c.r2[c.me].n));
    try testing.expect(p.pedersen[c.me].hat_n.eql(&c.r2[c.me].hat_n));
    try testing.expect(p.pedersen[c.me].s.eql(&c.r2[c.me].s));
    try testing.expect(p.pedersen[c.me].t.eql(&c.r2[c.me].t));

    var aux_out: protocol.AuxInfo = undefined;
    const peer = c.peer;
    const one = Int.fromU64(1);
    // 337: n - 1 messages
    try testing.expectError(error.InvalidInput, p.finish(c.r3p[0..2], &aux_out));
    const before = p;
    // 339 / 340: a corrupted Πmod proof (Πfac intact) -> InvalidModProof
    {
        const z0 = c.r3[peer].mod_proof.points[0].z;
        c.r3[peer].mod_proof.points[0].z = z0.add(&one);
        try testing.expectError(error.InvalidModProof, p.finish(&c.r3p, &aux_out));
        try testing.expectEqual(bit(peer), p.blame);
        try auxAbortedThenRestore(&p, &before);
        c.r3[peer].mod_proof.points[0].z = z0;
    }
    // 342 / 343: a corrupted Πfac proof (Πmod intact) -> InvalidFacProof
    {
        const z0 = c.r3[peer].fac_proof.z1;
        c.r3[peer].fac_proof.z1 = z0.add(&one);
        try testing.expectError(error.InvalidFacProof, p.finish(&c.r3p, &aux_out));
        try testing.expectEqual(bit(peer), p.blame);
        try auxAbortedThenRestore(&p, &before);
        c.r3[peer].fac_proof.z1 = z0;
    }
    // and the honest messages finish from the state before the failures, with the crate's output
    try p.finish(&c.r3p, &aux_out);
    defer aux_out.deinit();
    const want = tv.get(c.view, &.{"output"});
    for (tv.get(want, &.{"N"}).array.items, aux_out.n) |w, *got| try testing.expect(pt.b64(w.string).eql(got));
}

// ── keygen ───────────────────────────────────────────────────────────────────────────

const kg_sid = "audit-protocol-keygen";

/// An honest 3-party (t = 2) keygen run up to the end of round 3, all messages kept.
const Kg = struct {
    p: [3]keygen.Party,
    r1: [3]keygen.Round1,
    ec: [3]keygen.Echo,
    bro: [3]keygen.Round2Broad,
    /// `[from][to]`
    uni: [3][3]keygen.Round2Uni,
    r3: [3]keygen.Round3,

    fn run(alloc: Allocator) !*Kg {
        const k = try alloc.create(Kg);
        errdefer alloc.destroy(k);
        var inited: usize = 0;
        errdefer for (k.p[0..inited]) |*p| p.deinit();
        for (0..3) |i| {
            var prng = a1.rng(30, i);
            try keygen.Party.init(alloc, @intCast(i), 2, 3, kg_sid, prng.random(), &k.p[i]);
            inited += 1;
            k.r1[i] = k.p[i].round1();
        }
        for (0..3) |i| k.ec[i] = try k.p[i].echo(&k.r1);
        for (0..3) |i| k.bro[i] = try k.p[i].round2(&k.ec, &k.uni[i]);
        for (0..3) |i| {
            const recv = [3]keygen.Round2Uni{ k.uni[0][i], k.uni[1][i], k.uni[2][i] };
            try k.p[i].round3(&k.bro, &recv, &k.r3[i]);
        }
        return k;
    }

    fn destroy(k: *Kg, alloc: Allocator) void {
        for (&k.p) |*p| p.deinit();
        alloc.destroy(k);
    }

    /// What party 0 is sent: the honest σ_j0 (own slot zero).
    fn recv0(k: *const Kg) [3]keygen.Round2Uni {
        return .{ .{ .sigma = @splat(0) }, k.uni[1][0], k.uni[2][0] };
    }

    /// A fresh party 0 (same seed as the honest run) at `upto`: `.round1` (just created),
    /// `.echoed`, `.sent` (round 2 done) or `.proved` (round 3 done).
    fn party0(k: *const Kg, alloc: Allocator, upto: keygen.Stage) !keygen.Party {
        var prng = a1.rng(30, 0);
        var p: keygen.Party = undefined;
        try keygen.Party.init(alloc, 0, 2, 3, kg_sid, prng.random(), &p);
        errdefer p.deinit();
        if (upto == .round1) return p;
        _ = try p.echo(&k.r1);
        if (upto == .echoed) return p;
        var out: [3]keygen.Round2Uni = undefined;
        _ = try p.round2(&k.ec, &out);
        if (upto == .sent) return p;
        var r3: keygen.Round3 = undefined;
        const recv = k.recv0();
        try p.round3(&k.bro, &recv, &r3);
        try testing.expectEqualSlices(u8, &k.r3[0].sch_proof, &r3.sch_proof);
        return p;
    }
};

/// `p` aborted: failed, secrets wiped.
fn kgAborted(p: *const keygen.Party) !void {
    try testing.expectEqual(keygen.Stage.failed, p.stage);
    try testing.expect(std.mem.allEqual(u8, &p.x, 0) and std.mem.allEqual(u8, &p.r, 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.sliceAsBytes(p.sigmas), 0));
}

fn kgInitResult(sid: []const u8) keygen.Error!void {
    var prng = a1.rng(31, 0);
    var p: keygen.Party = undefined;
    try keygen.Party.init(testing.allocator, 0, 2, 3, sid, prng.random(), &p);
    p.deinit();
}

test "audit_protocol2 keygen init, echo, round2: stages and lengths (ids 257 261 262 264 265 266)" {
    const alloc = testing.allocator;
    const k = try Kg.run(alloc);
    defer k.destroy(alloc);
    // 257: an execution id of 257 bytes
    {
        const long: [257]u8 = @splat('a');
        try testing.expectError(error.InvalidInput, kgInitResult(&long));
    }
    var p = try k.party0(alloc, .round1);
    defer p.deinit();
    var out: [3]keygen.Round2Uni = undefined;
    // 264: round2 before echo
    try testing.expectError(error.WrongStage, p.round2(&k.ec, &out));
    // 262: n - 1 commitments
    try testing.expectError(error.InvalidInput, p.echo(k.r1[0..2]));
    _ = try p.echo(&k.r1);
    // 261: a second echo
    try testing.expectError(error.WrongStage, p.echo(&k.r1));
    // 265 / 266: n - 1 echoes, n - 1 output slots
    try testing.expectError(error.InvalidInput, p.round2(k.ec[0..2], &out));
    try testing.expectError(error.InvalidInput, p.round2(&k.ec, out[0..2]));
    _ = try p.round2(&k.ec, &out);
}

test "audit_protocol2 keygen round3: stage, lengths, F size, own rid (ids 270 271 272 276 277 282)" {
    const alloc = testing.allocator;
    const k = try Kg.run(alloc);
    defer k.destroy(alloc);
    const recv = k.recv0();
    var out: keygen.Round3 = undefined;
    // 270: round3 on an echoed party
    {
        var p = try k.party0(alloc, .echoed);
        defer p.deinit();
        try testing.expectError(error.WrongStage, p.round3(&k.bro, &recv, &out));
        try testing.expect(p.stage != .failed); // a call out of order is no abort
    }
    var p = try k.party0(alloc, .sent);
    defer p.deinit();
    // 271 / 272: n - 1 decommitments, n - 1 shares
    try testing.expectError(error.InvalidInput, p.round3(k.bro[0..2], &recv, &out));
    try testing.expectError(error.InvalidInput, p.round3(&k.bro, recv[0..2], &out));
    // 276 / 277: peer 1's F has t - 1 (and t + 1) points under a matching hash commitment
    {
        var f3: [3][33]u8 = .{ k.bro[1].f[0], k.bro[1].f[1], k.bro[1].f[1] };
        const shapes = [_][]const [33]u8{ k.bro[1].f[0..1], &f3 };
        for (shapes) |f| {
            var bad = k.bro;
            bad[1].f = f;
            var q = try k.party0(alloc, .sent); // an abort is final: a party of its own
            defer q.deinit();
            q.commitments[1].commitment = keygen.hashCommitmentHd(kg_sid, 1, &bad[1], .off);
            try testing.expectError(error.InvalidDataSize, q.round3(&bad, &recv, &out));
            try testing.expectEqual(bit(1), q.blame);
            try kgAborted(&q);
        }
    }
    // 282: garbage in the own slot (rid included) changes nothing: ρ = ⊕ of the honest rids
    {
        var d = k.bro;
        d[0] = .{ .rid = @splat(0xee), .f = &.{}, .sch_commit = @splat(0), .decommit = @splat(0) };
        try p.round3(&d, &recv, &out);
        var want: [32]u8 = @splat(0);
        for (k.bro) |m| protocol.xorInto(&want, &m.rid);
        try testing.expectEqualSlices(u8, &want, &p.rid);
        try testing.expectEqualSlices(u8, &k.r3[0].sch_proof, &out.sch_proof);
    }
}

test "audit_protocol2 keygen finish: stage, length, Schnorr blame, own slot (ids 290 291 292 293 294)" {
    const alloc = testing.allocator;
    const k = try Kg.run(alloc);
    defer k.destroy(alloc);
    var share: protocol.CoreKeyShare = undefined;
    // 290: finish before round 3
    {
        var p = try k.party0(alloc, .sent);
        defer p.deinit();
        try testing.expectError(error.WrongStage, p.finish(&k.r3, &share));
        try testing.expect(p.stage != .failed); // a call out of order is no abort
    }
    var p = try k.party0(alloc, .proved);
    defer p.deinit();
    // 291: n - 1 proofs
    try testing.expectError(error.InvalidInput, p.finish(k.r3[0..2], &share));
    // 293 / 294: a corrupted Schnorr response of party 1 -> InvalidSchnorrProof, blame bit 1
    {
        var bad = k.r3;
        bad[1].sch_proof = tv.scalarPlusOne(&bad[1].sch_proof);
        var q = try k.party0(alloc, .proved); // an abort is final: a party of its own
        defer q.deinit();
        try testing.expectError(error.InvalidSchnorrProof, q.finish(&bad, &share));
        try testing.expectEqual(bit(1), q.blame);
        try kgAborted(&q);
    }
    // 292: garbage in the own slot is ignored
    {
        var d = k.r3;
        d[0].sch_proof = @splat(0xff);
        try p.finish(&d, &share);
        defer share.deinit();
        try share.validate();
        try testing.expectEqualSlices(u8, &k.p[0].x, &share.x);
        try testing.expectEqualSlices(u8, &k.p[0].shared_public_key, &share.shared_public_key);
    }
}

/// f(x) = a0 + a1·x of an honest keygen party, from its shares σ_j = f(j + 1).
fn kgPoly(p: *const keygen.Party) struct { a0: Fq, a1: Fq } {
    const s1 = protocol.scalar(&p.sigmas[0]) catch unreachable;
    const s2 = protocol.scalar(&p.sigmas[1]) catch unreachable;
    const a1_ = s2.sub(s1);
    return .{ .a0 = s1.sub(a1_), .a1 = a1_ };
}

fn pointOf(s: Fq) [33]u8 {
    const b = s.toBytes(.big);
    return common.toSec1(protocol.gTimes(&b));
}

/// Party 0 against two peers, one of which (party 2) is a rushing adversary that commits
/// AFTER seeing the others' polynomials, so that a sum of F_j cancels. Not reachable in a
/// real run (the commitments of round 1 come first); the test builds the world in which
/// the guard has to hold.
fn kgRushing(zero_key: bool) !void {
    const alloc = testing.allocator;
    var pr_a = a1.rng(40, 0);
    var pr_b = a1.rng(40, 1);
    var a: keygen.Party = undefined;
    try keygen.Party.init(alloc, 0, 2, 3, kg_sid, pr_a.random(), &a);
    defer a.deinit();
    var b: keygen.Party = undefined;
    try keygen.Party.init(alloc, 1, 2, 3, kg_sid, pr_b.random(), &b);
    defer b.deinit();
    const pa_ = kgPoly(&a);
    const pb_ = kgPoly(&b);
    const sum0 = pa_.a0.add(pb_.a0);
    const sum1 = pa_.a1.add(pb_.a1);
    const c1 = protocol.scalarFromU64(17);
    // zero_key: Σ F_j(0) = 0, so the key is the identity; else Σ F_j(3) = 0: X_2 is the identity
    const c0 = if (zero_key) sum0.neg() else sum0.neg().sub(protocol.scalarFromU64(3).mul(sum1.add(c1)));
    const f_c = [2][33]u8{ pointOf(c0), pointOf(c1) };
    const c_msg: keygen.Round2Broad = .{ .rid = @splat(0x77), .f = &f_c, .sch_commit = common.toSec1(protocol.Secp256k1.basePoint), .decommit = @splat(0x33) };
    var r1: [3]keygen.Round1 = .{ a.round1(), b.round1(), .{ .commitment = keygen.hashCommitmentHd(kg_sid, 2, &c_msg, .off) } };
    const e = try a.echo(&r1);
    const ec: [3]keygen.Echo = .{ e, e, e };
    var out_uni: [3]keygen.Round2Uni = undefined;
    const own = try a.round2(&ec, &out_uni);
    const dec: [3]keygen.Round2Broad = .{ own, b.own, c_msg };
    // σ_BA = f_B(1), σ_CA = f_C(1) = c0 + c1
    const unis: [3]keygen.Round2Uni = .{ .{ .sigma = @splat(0) }, .{ .sigma = b.sigmas[0] }, .{ .sigma = c0.add(c1).toBytes(.big) } };
    var out: keygen.Round3 = undefined;
    try testing.expectError(error.ZeroShare, a.round3(&dec, &unis, &out));
}

test "audit_protocol2 keygen round3: an identity public share / an identity key is refused (ids 285 286)" {
    try kgRushing(false); // 285: X_2 = Σ_j F_j(3) is the identity, the key is not
    try kgRushing(true); // 286: the key Σ_j F_j(0) is the identity, no X_l is
}

// ── share refresh ────────────────────────────────────────────────────────────────────

const sr_sid = "audit-protocol-share-refresh";

/// An honest 3-party (t = 2) share refresh, every message kept.
const Sr = struct {
    keys: [3]protocol.CoreKeyShare,
    p: [3]sr.Party,
    r1: [3]sr.Round1,
    ec: [3]sr.Echo,
    r2: [3]sr.Round2,
    proofs: [3][1][32]u8,
    /// `[from][to]`
    unis: [3][3]sr.Round3Unicast,
    rid: [32]u8,
    refreshed: [3]protocol.CoreKeyShare,

    fn run(alloc: Allocator) !*Sr {
        const s = try alloc.create(Sr);
        errdefer alloc.destroy(s);
        {
            var prng = a1.rng(50, 0);
            var sm: sim.Sim = .{ .allocator = alloc, .random = prng.random() };
            try sm.keygen("audit-sr-keygen", 2, .{}, &s.keys);
        }
        for (0..3) |i| {
            var prng = a1.rng(51, i);
            try sr.Party.init(alloc, &s.keys[i], sr_sid, prng.random(), &s.p[i]);
            s.r1[i] = s.p[i].round1();
        }
        for (0..3) |i| s.ec[i] = try s.p[i].echo(&s.r1);
        for (0..3) |i| s.r2[i] = try s.p[i].round2(&s.ec);
        for (0..3) |i| try s.p[i].round3(&s.r2, &s.proofs[i], &s.unis[i]);
        for (0..3) |i| {
            var bc: [3]sr.Round3Broadcast = undefined;
            var un: [3]sr.Round3Unicast = undefined;
            for (0..3) |j| {
                bc[j] = .{ .sch_proofs = s.proofs[j][0..1] };
                un[j] = if (j == i) .{ .c = @splat(0) } else s.unis[j][i];
            }
            s.rid = try s.p[i].finish(&bc, &un, &s.refreshed[i]);
        }
        return s;
    }

    fn destroy(s: *Sr, alloc: Allocator) void {
        for (&s.p) |*p| p.deinit();
        for (&s.refreshed) |*r| r.deinit();
        for (&s.keys) |*key| key.deinit();
        alloc.destroy(s);
    }

    /// A fresh party 0 (same seed) at `.round1`, `.echoed`, `.decommitted` or `.sent`.
    fn party0(s: *const Sr, alloc: Allocator, upto: sr.Stage) !sr.Party {
        var prng = a1.rng(51, 0);
        var p: sr.Party = undefined;
        try sr.Party.init(alloc, &s.keys[0], sr_sid, prng.random(), &p);
        errdefer p.deinit();
        if (upto == .round1) return p;
        _ = try p.echo(&s.r1);
        if (upto == .echoed) return p;
        _ = try p.round2(&s.ec);
        if (upto == .decommitted) return p;
        var proofs: [1][32]u8 = undefined;
        var unis: [3]sr.Round3Unicast = undefined;
        try p.round3(&s.r2, &proofs, &unis);
        return p;
    }
};

test "audit_protocol2 share_refresh echo, round2, round3: stages and lengths (ids 463 467 470 471 472 473)" {
    const alloc = testing.allocator;
    const s = try Sr.run(alloc);
    defer s.destroy(alloc);
    var p = try s.party0(alloc, .round1);
    defer p.deinit();
    var proofs: [1][32]u8 = undefined;
    var unis: [3]sr.Round3Unicast = undefined;
    _ = try p.echo(&s.r1);
    // 463: a second echo
    try testing.expectError(error.WrongStage, p.echo(&s.r1));
    // 470: round3 on an echoed party
    try testing.expectError(error.WrongStage, p.round3(&s.r2, &proofs, &unis));
    // 467: n - 1 echoes
    try testing.expectError(error.InvalidInput, p.round2(s.ec[0..2]));
    _ = try p.round2(&s.ec);
    // 471 / 472 / 473: n - 1 decommitments, n - 1 unicast slots, no proof slot
    try testing.expectError(error.InvalidInput, p.round3(s.r2[0..2], &proofs, &unis));
    try testing.expectError(error.InvalidInput, p.round3(&s.r2, &proofs, unis[0..2]));
    try testing.expectError(error.InvalidInput, p.round3(&s.r2, proofs[0..0], &unis));
    // none of the refusals consumed the party
    try p.round3(&s.r2, &proofs, &unis);
    try testing.expectEqualSlices(u8, &s.proofs[0][0], &proofs[0]);
}

test "audit_protocol2 share_refresh round3: malformed peer decommitments are blamed (ids 475 476 477 478)" {
    const alloc = testing.allocator;
    const s = try Sr.run(alloc);
    defer s.destroy(alloc);
    // a compressed point that is not on the curve (an x without a square root)
    var off_curve: [33]u8 = @splat(0);
    off_curve[0] = 2;
    off_curve[32] = for (1..255) |x| {
        off_curve[32] = @intCast(x);
        if (common.pointFromSec1(&off_curve)) |_| {} else |_| break @intCast(x);
    } else return error.TestUnexpectedResult;
    const bad_s = [1][33]u8{off_curve};

    const Case = enum { s_len, y_len, a_len, s_point };
    for ([_]Case{ .s_len, .y_len, .a_len, .s_point }) |case| {
        var p = try s.party0(alloc, .decommitted);
        defer p.deinit();
        var d = s.r2;
        switch (case) {
            .s_len => d[1].s_points = s.r2[1].s_points[0..0], // 475
            .y_len => d[1].y_points = s.r2[1].y_points[0..1], // 476
            .a_len => d[1].sch_commits = s.r2[1].sch_commits[0..0], // 477
            .s_point => d[1].s_points = &bad_s, // 478
        }
        // the hash commitment matches the corrupted message: only its shape can be blamed
        p.commitments[1].commitment = sr.hashCommitment(sr_sid, 1, &d[1]);
        var proofs: [1][32]u8 = undefined;
        var unis: [3]sr.Round3Unicast = undefined;
        try testing.expectError(error.InvalidDecommitment, p.round3(&d, &proofs, &unis));
        try testing.expectEqual(bit(1), p.blame);
    }
}

test "audit_protocol2 share_refresh: own slots are ignored, finish lengths (ids 474 481 486 487 491)" {
    const alloc = testing.allocator;
    const s = try Sr.run(alloc);
    defer s.destroy(alloc);
    var p = try s.party0(alloc, .decommitted);
    defer p.deinit();
    // 474 / 481: the own decommitment slot holds garbage (a wrong shape, another rid)
    var d = s.r2;
    d[0] = .{ .rid = @splat(0xee), .s_points = &.{}, .y_points = &.{}, .sch_commits = &.{}, .decommit = @splat(0) };
    var proofs: [1][32]u8 = undefined;
    var unis: [3]sr.Round3Unicast = undefined;
    try p.round3(&d, &proofs, &unis);
    try testing.expectEqualSlices(u8, &s.proofs[0][0], &proofs[0]);

    var bc: [3]sr.Round3Broadcast = undefined;
    var un: [3]sr.Round3Unicast = undefined;
    for (0..3) |j| {
        bc[j] = .{ .sch_proofs = s.proofs[j][0..1] };
        un[j] = if (j == 0) .{ .c = @splat(0xff) } else s.unis[j][0];
    }
    var out: protocol.CoreKeyShare = undefined;
    // 486 / 487: n - 1 broadcasts, n - 1 unicasts
    try testing.expectError(error.InvalidInput, p.finish(bc[0..2], &un, &out));
    try testing.expectError(error.InvalidInput, p.finish(&bc, un[0..2], &out));
    // 491: the own broadcast slot has the wrong shape: ignored
    bc[0] = .{ .sch_proofs = &.{} };
    const rid = try p.finish(&bc, &un, &out);
    defer out.deinit();
    // 481: ρ is the honest one, the own rid of the party (not the garbage of its slot)
    try testing.expectEqualSlices(u8, &s.rid, &rid);
    try testing.expectEqualSlices(u8, &s.refreshed[0].x, &out.x);
    try testing.expectEqual(s.refreshed[0].public_shares.len, out.public_shares.len);
    for (s.refreshed[0].public_shares, out.public_shares) |w, g| try testing.expectEqualSlices(u8, &w, &g);
}

// ── no-panic sweep 2026-12-22 ────────────────────────────────────────────────────────

test "sweep: keygen and aux info parties that aborted refuse the same round with other messages" {
    const alloc = testing.allocator;
    const k = try Kg.run(alloc);
    defer k.destroy(alloc);
    const recv = k.recv0();
    var out: keygen.Round3 = undefined;
    var share: protocol.CoreKeyShare = undefined;
    {
        var p = try k.party0(alloc, .echoed);
        defer p.deinit();
        var uni: [3]keygen.Round2Uni = undefined;
        var e2 = k.ec;
        e2[2].hash[0] ^= 1;
        try testing.expectError(error.Round1NotReliable, p.round2(&e2, &uni));
        try testing.expectError(error.WrongStage, p.round2(&k.ec, &uni));
        try kgAborted(&p);
    }
    {
        var p = try k.party0(alloc, .sent);
        defer p.deinit();
        var r2 = recv;
        r2[1].sigma = tv.scalarPlusOne(&r2[1].sigma);
        try testing.expectError(error.FeldmanVerificationFailed, p.round3(&k.bro, &r2, &out));
        try testing.expectError(error.WrongStage, p.round3(&k.bro, &recv, &out));
        try testing.expectEqual(bit(1), p.blame);
        try kgAborted(&p);
    }
    {
        var p = try k.party0(alloc, .proved);
        defer p.deinit();
        p.allocator = testing.failing_allocator; // out of memory is no abort
        try testing.expectError(error.OutOfMemory, p.finish(&k.r3, &share));
        p.allocator = alloc;
        try testing.expectEqual(keygen.Stage.proved, p.stage);
        var r3 = k.r3;
        r3[1].sch_proof = tv.scalarPlusOne(&r3[1].sch_proof);
        try testing.expectError(error.InvalidSchnorrProof, p.finish(&r3, &share));
        try testing.expectError(error.WrongStage, p.finish(&k.r3, &share));
        try kgAborted(&p);
    }

    const c = try AuxCtx.create(alloc);
    defer c.destroy(alloc);
    var prng = a1.rng(24, 0);
    var p = try c.party(alloc);
    defer p.deinit();
    _ = try p.echo(&c.r1);
    const echoed = p;
    var e2 = c.ech;
    e2[c.peer].hash[0] ^= 1;
    try testing.expectError(error.Round1NotReliable, p.round2(&e2));
    try testing.expectError(error.WrongStage, p.round2(&c.ech));
    try auxAbortedThenRestore(&p, &echoed);
    _ = try p.round2(&c.ech);

    // More decommitments than parties: the surplus belongs to nobody.
    const four = [4]*const aux_info.Round2{ c.r2p[0], c.r2p[1], c.r2p[2], c.r2p[0] };
    try testing.expectEqual(bit(c.peer), refresh.peerReuse(&p, &four, &.{c.r2[c.peer].n}));

    const decommitted = p;
    const rid0 = c.r2[c.peer].n;
    c.r2[c.peer].n = rid0.sub(&Int.fromU64(2));
    try testing.expectError(error.InvalidDecommitment, p.round3(&c.r2p, prng.random(), &c.outp));
    c.r2[c.peer].n = rid0;
    try testing.expectError(error.WrongStage, p.round3(&c.r2p, prng.random(), &c.outp));
    try auxAbortedThenRestore(&p, &decommitted);
    try p.round3(&c.r2p, prng.random(), &c.outp);
    var aux_out: protocol.AuxInfo = undefined;
    p.allocator = testing.failing_allocator; // out of memory is no abort
    try testing.expectError(error.OutOfMemory, p.finish(&c.r3p, &aux_out));
    p.allocator = alloc;
    try testing.expectEqual(aux_info.Stage.proved, p.stage);
    const z0 = c.r3[c.peer].mod_proof.points[0].z;
    c.r3[c.peer].mod_proof.points[0].z = z0.add(&Int.fromU64(1));
    try testing.expectError(error.InvalidModProof, p.finish(&c.r3p, &aux_out));
    c.r3[c.peer].mod_proof.points[0].z = z0;
    try testing.expectError(error.WrongStage, p.finish(&c.r3p, &aux_out));
}
