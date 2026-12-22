// SPDX-License-Identifier: MIT

//! Negative tests for the protocol-round and codec guards (mutation audit 2026-12-08):
//! malformed peer messages, mismatched lengths, tampered proofs at the call site, garbage
//! in the own slot. Every test names the mutant ids (`TECDSA_MUT`) it targets. Expected
//! values come from the spec / the crate's semantics or from ONE field of a valid object
//! being corrupted, never from what the code outputs. This file: signing (`Signer`,
//! `combine`, `verify`), `protocol` (Lagrange, Paillier decrypt, aux / key validation) and
//! `codec`; `audit_protocol2_test.zig`: aux_info, keygen, share_refresh.
//!
//! One honest 2-signer fixture (`signFx`, built once) holds every message of a full
//! signing; a test re-derives signer 0 up to a stage from the same per-call seeds (the
//! protocol is deterministic in its random stream) and feeds it the honest messages of
//! signer 1 with exactly one thing corrupted.

const std = @import("std");
const common = @import("common.zig");
const num = @import("num.zig");
const params = @import("params.zig");
const protocol = @import("protocol.zig");
const signing = @import("signing.zig");
const codec = @import("codec.zig");
const refresh = @import("refresh.zig");
const reshare_feldman = @import("reshare_feldman.zig");
const pt = @import("protocol_test.zig");
const tv = @import("testvec_test.zig");
const Int = num.Int;
const Fq = protocol.Fq;
const Secp256k1 = protocol.Secp256k1;
const testing = std.testing;
const pa = std.heap.page_allocator; // global-alloc-ok: process-lifetime signing fixture cached across tests, outlives testing.allocator

pub fn rng(tag: u64, k: u64) std.Random.DefaultPrng {
    return std.Random.DefaultPrng.init(0xa0d1700000 + tag * 64 + k);
}

fn bit(j: usize) protocol.Blame {
    return protocol.bit(j);
}

// ── the honest signing fixture ───────────────────────────────────────────────────────

const SignFx = struct {
    data: pt.Data,
    sid: []const u8,
    signers: [2]u16,
    key: [2]protocol.CoreKeyShare,
    aux: [2]protocol.AuxInfo,
    message: signing.AnyDataToSign,
    r1a: [2]signing.Round1a,
    /// `[from][to]`
    r1b: [2][2]signing.Round1b,
    ec: [2]signing.Echo,
    /// `[from][to]`
    r2: [2][2]signing.Round2,
    r3: [2]signing.Round3,
    r4: [2]signing.Round4,
    public: signing.PresignaturePublicData,
    sig: signing.Signature,
    scratch1b: [2]signing.Round1b,
    scratch2: [2]signing.Round2,
};

var sign_fx: ?*SignFx = null;

fn signFx() !*SignFx {
    if (sign_fx) |f| return f;
    const f = try pa.create(SignFx);
    f.data = try pt.Data.load(pa);
    const root = f.data.root();
    const tr = tv.get(root, &.{"presign"});
    f.sid = tv.str(tr, &.{"sid"});
    for (tv.get(tr, &.{"signers"}).array.items, &f.signers) |s, *o| o.* = @intCast(s.integer);
    for (0..2) |k| {
        try pt.keyShare(pa, root, f.signers[k], &f.key[k]);
        try pt.auxInfo(pa, root, f.signers[k], &f.aux[k]);
    }
    f.message = .{ .data = signing.DataToSign.digest(pt.fixture_message) };

    var sg: [2]signing.Signer = undefined;
    for (0..2) |k| {
        var o: [2]*signing.Round1b = .{ &f.r1b[k][0], &f.r1b[k][1] };
        var pr = rng(1, k);
        try signing.Signer.init(pa, @intCast(k), &f.signers, &f.key[k], &f.aux[k], f.sid, f.message, pr.random(), &sg[k], &f.r1a[k], &o);
    }
    const p1a = [2]*const signing.Round1a{ &f.r1a[0], &f.r1a[1] };
    for (0..2) |k| f.ec[k] = try sg[k].echo(&p1a);
    for (0..2) |k| {
        const in = [2]*const signing.Round1b{ &f.r1b[0][k], &f.r1b[1][k] };
        var out = [2]*signing.Round2{ &f.r2[k][0], &f.r2[k][1] };
        var pr = rng(2, k);
        try sg[k].round2(&in, &f.ec, pr.random(), &out);
    }
    for (0..2) |k| {
        const in = [2]*const signing.Round2{ &f.r2[0][k], &f.r2[1][k] };
        var pr = rng(3, k);
        try sg[k].round3(&in, pr.random(), &f.r3[k]);
    }
    const p3 = [2]*const signing.Round3{ &f.r3[0], &f.r3[1] };
    var pub_: [2]signing.PresignaturePublicData = undefined;
    for (0..2) |k| try sg[k].presign(&p3, null, &pub_[k]);
    f.public = pub_[0];
    pub_[1].deinit();
    for (0..2) |k| try sg[k].round4(&f.r4[k]);
    f.sig = try sg[0].finishSign(&f.r4, &f.public);
    for (0..2) |k| sg[k].deinit();
    try testing.expect(signing.verify(&f.key[0].shared_public_key, f.message, &f.sig));
    sign_fx = f;
    return f;
}

const SStage = enum { init, echoed, round2, round3, presigned, signed };

fn round2Honest(f: *SignFx, s: *signing.Signer) !void {
    const in = [2]*const signing.Round1b{ &f.r1b[0][0], &f.r1b[1][0] };
    var out = [2]*signing.Round2{ &f.scratch2[0], &f.scratch2[1] };
    var pr = rng(2, 0);
    try s.round2(&in, &f.ec, pr.random(), &out);
    // deterministic re-derivation: the same Γ_0 as the fixture's signer 0 sent
    try testing.expectEqualSlices(u8, &f.r2[0][1].gamma, &f.scratch2[1].gamma);
}

fn round3Honest(f: *SignFx, s: *signing.Signer) !void {
    const in = [2]*const signing.Round2{ &f.r2[0][0], &f.r2[1][0] };
    var out: signing.Round3 = undefined;
    var pr = rng(3, 0);
    try s.round3(&in, pr.random(), &out);
    try testing.expectEqualSlices(u8, &f.r3[0].delta, &out.delta);
}

/// `s` aborted: failed and wiped. Puts `before` (a copy from before the failed call) back,
/// so one derivation serves several negative cases; a caller has no such way back.
fn abortedThenRestore(s: *signing.Signer, before: *const signing.Signer) !void {
    try testing.expectEqual(signing.Stage.failed, s.stage);
    inline for (.{ "x_i", "gamma", "k", "a", "b", "beta_sum", "hat_beta_sum", "delta_i", "chi_i" }) |name| {
        try testing.expect(std.mem.allEqual(u8, &@field(s, name), 0));
    }
    try testing.expect(s.v.isZero() and s.rho.isZero());
    s.* = before.*;
}

/// Signer position 0 of the fixture, driven to `upto` with the honest messages of signer 1.
fn deriveA(f: *SignFx, upto: SStage) !signing.Signer {
    var s: signing.Signer = undefined;
    var a1: signing.Round1a = undefined;
    var o: [2]*signing.Round1b = .{ &f.scratch1b[0], &f.scratch1b[1] };
    var pr = rng(1, 0);
    try signing.Signer.init(testing.allocator, 0, &f.signers, &f.key[0], &f.aux[0], f.sid, f.message, pr.random(), &s, &a1, &o);
    errdefer s.deinit();
    try testing.expect(a1.k.eql(&f.r1a[0].k));
    if (upto == .init) return s;
    const p1a = [2]*const signing.Round1a{ &f.r1a[0], &f.r1a[1] };
    const e = try s.echo(&p1a);
    try testing.expectEqualSlices(u8, &f.ec[0].hash, &e.hash);
    if (upto == .echoed) return s;
    try round2Honest(f, &s);
    if (upto == .round2) return s;
    try round3Honest(f, &s);
    if (upto == .round3) return s;
    const p3 = [2]*const signing.Round3{ &f.r3[0], &f.r3[1] };
    var pub_: signing.PresignaturePublicData = undefined;
    try s.presign(&p3, null, &pub_);
    pub_.deinit();
    if (upto == .presigned) return s;
    var r4: signing.Round4 = undefined;
    try s.round4(&r4);
    return s;
}

// ── Signer.init ──────────────────────────────────────────────────────────────────────

fn initResult(f: *SignFx, signers: []const u16, key: *const protocol.CoreKeyShare, aux: *const protocol.AuxInfo, sid: []const u8, msg: ?signing.AnyDataToSign, out1b: []const *signing.Round1b) signing.Error!void {
    var s: signing.Signer = undefined;
    var a1: signing.Round1a = undefined;
    var pr = rng(9, 0);
    _ = f;
    try signing.Signer.init(testing.allocator, 0, signers, key, aux, sid, msg, pr.random(), &s, &a1, out1b);
    s.deinit();
}

fn dupAux(src: *const protocol.AuxInfo, count: usize) !protocol.AuxInfo {
    const a = testing.allocator;
    var out = src.*;
    out.allocator = a;
    out.n = try a.alloc(Int, count);
    errdefer a.free(out.n);
    out.pedersen = try a.alloc(protocol.PedersenParams, count);
    for (out.n, out.pedersen, 0..) |*n, *p, k| {
        n.* = src.n[k % src.n.len];
        p.* = src.pedersen[k % src.pedersen.len];
    }
    return out;
}

fn freeAux(x: *protocol.AuxInfo) void {
    testing.allocator.free(x.n);
    testing.allocator.free(x.pedersen);
}

test "audit_protocol signing init: argument and key-material guards (ids 180 181 182 184 185 189 190 192 199)" {
    const f = try signFx();
    var scratch: [2]signing.Round1b = undefined;
    var o: [2]*signing.Round1b = .{ &scratch[0], &scratch[1] };
    const key = &f.key[0];
    const aux = &f.aux[0];
    const msg = f.message;

    // 199: the own slot of out1b is not written (only peers get ψ⁰, ψ¹); a honest init
    // succeeds and leaves the sentinel alone
    @memset(std.mem.asBytes(&scratch[0]), 0x5a);
    try initResult(f, &f.signers, key, aux, f.sid, msg, &o);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&scratch[0]), 0x5a));
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&scratch[1]), 0x5a));

    // 180: aux.n shorter than aux.pedersen -> InvalidInput (not validate's InvalidAuxInfo)
    {
        var a2 = aux.*;
        a2.n = aux.n[0..2];
        try testing.expectError(error.InvalidInput, initResult(f, &f.signers, key, &a2, f.sid, msg, &o));
    }
    // 181: key for 3 parties, aux for 4, a signer with keygen index 3 (the guard is the
    // only comparison of the two lengths)
    {
        var a4 = try dupAux(aux, 4);
        defer freeAux(&a4);
        const sg4 = [2]u16{ f.signers[0], 3 };
        try testing.expectError(error.InvalidInput, initResult(f, &sg4, key, &a4, f.sid, msg, &o));
    }
    // 182: key and aux both with 65 parties (> max_parties): InvalidInput, not
    // CoreKeyShare.validate's InvalidKeyShare
    {
        var a65 = try dupAux(aux, 65);
        defer freeAux(&a65);
        var shares: [65][33]u8 = undefined;
        for (&shares) |*s| s.* = key.public_shares[0];
        var k65 = key.*;
        k65.public_shares = &shares;
        try testing.expectError(error.InvalidInput, initResult(f, &f.signers, &k65, &a65, f.sid, msg, &o));
    }
    // 184: |signers| != t
    {
        const third: u16 = for (0..3) |c| {
            if (c != f.signers[0] and c != f.signers[1]) break @intCast(c);
        } else unreachable;
        const sg3 = [3]u16{ f.signers[0], f.signers[1], third };
        try testing.expectError(error.InvalidInput, initResult(f, &sg3, key, aux, f.sid, msg, &o));
        try testing.expectError(error.InvalidInput, initResult(f, f.signers[0..1], key, aux, f.sid, msg, &o));
    }
    // 185: |out1b| != t
    {
        var o3: [3]*signing.Round1b = .{ &scratch[0], &scratch[1], &scratch[1] };
        try testing.expectError(error.InvalidInput, initResult(f, &f.signers, key, aux, f.sid, msg, &o3));
        try testing.expectError(error.InvalidInput, initResult(f, &f.signers, key, aux, f.sid, msg, o[0..1]));
    }
    // 189: an execution id the proofs cannot encode
    {
        const long: [700]u8 = @splat('a');
        try testing.expectError(error.InvalidInput, initResult(f, &f.signers, key, aux, &long, msg, &o));
    }
    // 190: a non-canonical prehashed message scalar is refused at init
    {
        const bad: signing.AnyDataToSign = .{ .prehashed = .{ .scalar = @splat(0xff) } };
        try testing.expectError(error.InvalidInput, initResult(f, &f.signers, key, aux, f.sid, bad, &o));
    }
    // 192: aux info that fails AuxInfo.validate (s_j = 1 of a signer) -> InvalidAuxInfo
    {
        var a2 = try dupAux(aux, aux.n.len);
        defer freeAux(&a2);
        a2.pedersen[f.signers[1]].s = Int.fromU64(1);
        try testing.expectError(error.InvalidAuxInfo, initResult(f, &f.signers, key, &a2, f.sid, msg, &o));
    }
}

// ── echo / round 2 ───────────────────────────────────────────────────────────────────

test "audit_protocol signing round2: stage, lengths, echo and ψ⁰/ψ¹ blame (ids 207 208 210 211 212 213 214 215 217 218 219 221)" {
    const f = try signFx();
    var s = try deriveA(f, .init);
    defer s.deinit();
    const p1a = [2]*const signing.Round1a{ &f.r1a[0], &f.r1a[1] };
    const in = [2]*const signing.Round1b{ &f.r1b[0][0], &f.r1b[1][0] };
    var out = [2]*signing.Round2{ &f.scratch2[0], &f.scratch2[1] };
    var pr = rng(2, 0);

    // 208: echo with t - 1 or t + 1 messages
    try testing.expectError(error.InvalidInput, s.echo(p1a[0..1]));
    const p1a3 = [3]*const signing.Round1a{ &f.r1a[0], &f.r1a[1], &f.r1a[1] };
    try testing.expectError(error.InvalidInput, s.echo(&p1a3));
    // 210: round2 before echo
    try testing.expectError(error.WrongStage, s.round2(&in, &f.ec, pr.random(), &out));
    _ = try s.echo(&p1a);
    // 207: a second echo
    try testing.expectError(error.WrongStage, s.echo(&p1a));
    // 221: round3 straight after echo
    {
        const in2 = [2]*const signing.Round2{ &f.r2[0][0], &f.r2[1][0] };
        var r3o: signing.Round3 = undefined;
        try testing.expectError(error.WrongStage, s.round3(&in2, pr.random(), &r3o));
    }
    // 211 / 212 / 213: one of r1b, echoes, out one short
    try testing.expectError(error.InvalidInput, s.round2(in[0..1], &f.ec, pr.random(), &out));
    try testing.expectError(error.InvalidInput, s.round2(&in, f.ec[0..1], pr.random(), &out));
    try testing.expectError(error.InvalidInput, s.round2(&in, &f.ec, pr.random(), out[0..1]));
    const before = s;
    // 214 / 215: signer 1 echoed another hash -> Round1aNotReliable, blame bit 1
    {
        var e2 = f.ec;
        e2[1].hash[3] ^= 1;
        try testing.expectError(error.Round1aNotReliable, s.round2(&in, &e2, pr.random(), &out));
        try testing.expectEqual(bit(1), s.blame);
        try abortedThenRestore(&s, &before);
    }
    // 217 / 219: only ψ⁰ of signer 1 tampered -> EncProofOfK, blame bit 1
    {
        var bad = f.r1b[1][0];
        bad.psi0.z1 = bad.psi0.z1.add(&Int.fromU64(1));
        const in2 = [2]*const signing.Round1b{ &f.r1b[0][0], &bad };
        try testing.expectError(error.EncProofOfK, s.round2(&in2, &f.ec, pr.random(), &out));
        try testing.expectEqual(bit(1), s.blame);
        try abortedThenRestore(&s, &before);
    }
    // 218 / 219: only ψ¹
    {
        var bad = f.r1b[1][0];
        bad.psi1.z1 = bad.psi1.z1.add(&Int.fromU64(1));
        const in2 = [2]*const signing.Round1b{ &f.r1b[0][0], &bad };
        try testing.expectError(error.EncProofOfK, s.round2(&in2, &f.ec, pr.random(), &out));
        try testing.expectEqual(bit(1), s.blame);
        try abortedThenRestore(&s, &before);
    }
    // the honest messages go through from the state before the failures
    try round2Honest(f, &s);
}

// ── round 3 ──────────────────────────────────────────────────────────────────────────

test "audit_protocol signing round3: length, ψ blame, presign before round3 (ids 222 225 236)" {
    const f = try signFx();
    var s = try deriveA(f, .round2);
    defer s.deinit();
    const in2 = [2]*const signing.Round2{ &f.r2[0][0], &f.r2[1][0] };
    var out: signing.Round3 = undefined;
    var pr = rng(3, 0);

    // 236: presign while still in round 2
    {
        const p3 = [2]*const signing.Round3{ &f.r3[0], &f.r3[1] };
        var pub_: signing.PresignaturePublicData = undefined;
        try testing.expectError(error.WrongStage, s.presign(&p3, null, &pub_));
    }
    // 222: t - 1 messages
    try testing.expectError(error.InvalidInput, s.round3(in2[0..1], pr.random(), &out));
    // 225: only ψ (the first Πaff-g proof) of signer 1 tampered -> InvalidPsi, blame bit 1
    {
        var bad = f.r2[1][0];
        bad.psi.z1 = bad.psi.z1.add(&Int.fromU64(1));
        const in3 = [2]*const signing.Round2{ &f.r2[0][0], &bad };
        const before = s;
        try testing.expectError(error.InvalidPsi, s.round3(&in3, pr.random(), &out));
        try testing.expectEqual(bit(1), s.blame);
        try abortedThenRestore(&s, &before);
    }
    try round3Honest(f, &s);
}

// ── presign / round 4 / finishSign ───────────────────────────────────────────────────

test "audit_protocol signing presign and finishSign: guards, δ/S checks, ψ′, own slot (ids 238 239 240 242 243 249 250 251)" {
    const f = try signFx();
    var s = try deriveA(f, .round3);
    defer s.deinit();
    const p3 = [2]*const signing.Round3{ &f.r3[0], &f.r3[1] };
    var pub_: signing.PresignaturePublicData = undefined;

    // 238: t - 1 messages
    try testing.expectError(error.InvalidInput, s.presign(p3[0..1], null, &pub_));
    const before = s;
    // 239 / 240: only ψ′ of signer 1 tampered -> InvalidPsiPrimePrime, blame bit 1
    {
        var bad = f.r3[1];
        bad.psi_prime.z = tv.scalarPlusOne(&bad.psi_prime.z);
        const p = [2]*const signing.Round3{ &f.r3[0], &bad };
        try testing.expectError(error.InvalidPsiPrimePrime, s.presign(&p, null, &pub_));
        try testing.expectEqual(bit(1), s.blame);
        try abortedThenRestore(&s, &before);
    }
    // 242: δ_1 + 1 and S_1 + pk (δ·pk = ΣS still holds, ψ′ covers neither): only δ·G = ΣΔ fails
    {
        var bad = f.r3[1];
        bad.delta = tv.scalarPlusOne(&bad.delta);
        const s1 = protocol.point(&bad.s) catch unreachable;
        const pk = protocol.point(&s.pk) catch unreachable;
        bad.s = common.toSec1(s1.add(pk));
        const p = [2]*const signing.Round3{ &f.r3[0], &bad };
        try testing.expectError(error.MismatchedDelta, s.presign(&p, null, &pub_));
        try abortedThenRestore(&s, &before);
    }
    // 243: only S_1 replaced by another valid point: δ·G = ΣΔ holds, δ·pk = ΣS fails
    {
        var bad = f.r3[1];
        const s1 = protocol.point(&bad.s) catch unreachable;
        bad.s = common.toSec1(s1.add(Secp256k1.basePoint));
        const p = [2]*const signing.Round3{ &f.r3[0], &bad };
        try testing.expectError(error.MismatchedDelta, s.presign(&p, null, &pub_));
        try abortedThenRestore(&s, &before);
    }
    try s.presign(&p3, null, &pub_);
    defer pub_.deinit();
    try testing.expectEqualSlices(u8, &f.public.gamma, &pub_.gamma);

    // 249: finishSign before round 4
    try testing.expectError(error.WrongStage, s.finishSign(&f.r4, &pub_));
    var r4: signing.Round4 = undefined;
    try s.round4(&r4);
    try testing.expectEqualSlices(u8, &f.r4[0].sigma, &r4.sigma);
    // 250: t - 1 partial signatures
    try testing.expectError(error.InvalidInput, s.finishSign(f.r4[0..1], &pub_));
    // 251: garbage in the own slot is ignored (σ_0 is the signer's own, not the received one)
    var recv = f.r4;
    recv[0].sigma = @splat(0xff);
    const sig = try s.finishSign(&recv, &pub_);
    try testing.expectEqualSlices(u8, &f.sig.r, &sig.r);
    try testing.expectEqualSlices(u8, &f.sig.s, &sig.s);
}

// ── combine / verify ─────────────────────────────────────────────────────────────────

/// A presignature public data that is honest for one partial signature σ_0 = 1 (and zero
/// for the rest): `tilde_s_0 = r⁻¹·μΓ`, every other commitment the identity.
fn handPublic(gamma: [33]u8, comm: []signing.PresignatureCommitment, msg: *const [32]u8) !signing.PresignaturePublicData {
    const id: [33]u8 = @splat(0);
    for (comm) |*c| c.* = .{ .tilde_delta = id, .tilde_s = id };
    const mu = signing.rerandomizer(&gamma, msg);
    const g = try protocol.point(&gamma);
    const gamma2 = common.mulPublic(g, &mu);
    const r = try protocol.scalar(&protocol.xScalar(gamma2));
    comm[0].tilde_s = common.toSec1(common.mulPublic(gamma2, &r.invert().toBytes(.big)));
    return .{ .allocator = testing.allocator, .gamma = gamma, .commitments = comm };
}

test "audit_protocol signing combine: lengths, message, blame, r = 0, s = 0 (ids 161 162 163 164 165 170)" {
    const f = try signFx();
    const data = f.message.data;
    const partials = [2][32]u8{ f.r4[0].sigma, f.r4[1].sigma };
    var blame: protocol.Blame = 0xdead;

    // control: the honest partial signatures combine to the fixture's signature
    {
        const sig = signing.combine(&partials, &f.public, data, &blame) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(protocol.Blame, 0), blame);
        try testing.expectEqualSlices(u8, &f.sig.s, &sig.s);
    }
    // 161: t - 1 partials for t commitments -> null, blame 0
    blame = 0xdead;
    try testing.expect(signing.combine(partials[0..1], &f.public, data, &blame) == null);
    try testing.expectEqual(@as(protocol.Blame, 0), blame);
    // 163: a non-canonical message scalar -> null and nobody blamed
    blame = 0xdead;
    try testing.expect(signing.combine(&partials, &f.public, .{ .scalar = @splat(0xff) }, &blame) == null);
    try testing.expectEqual(@as(protocol.Blame, 0), blame);
    // 165: a non-canonical σ_1 -> null, blame bit 1 (and only it)
    {
        var bad = partials;
        bad[1] = @splat(0xff);
        blame = 0;
        try testing.expect(signing.combine(&bad, &f.public, data, &blame) == null);
        try testing.expectEqual(bit(1), blame);
    }
    // 162: 65 partials (> max_parties) for 65 commitments that are all consistent
    {
        var comm: [65]signing.PresignatureCommitment = undefined;
        const pd = try handPublic(f.public.gamma, &comm, &data.scalar);
        var many: [65][32]u8 = @splat(@splat(0));
        many[0] = protocol.scalarFromU64(1).toBytes(.big);
        // control: the same data with 2 entries is accepted
        const ok = signing.combine(many[0..2], &.{ .allocator = pd.allocator, .gamma = pd.gamma, .commitments = comm[0..2] }, data, null);
        try testing.expect(ok != null);
        try testing.expect(signing.combine(&many, &pd, data, null) == null);
    }
    // 170: all-zero partials against identity commitments: sum 0 -> null (not s = 0)
    {
        var comm: [2]signing.PresignatureCommitment = undefined;
        var pd = try handPublic(f.public.gamma, &comm, &data.scalar);
        pd.commitments[0].tilde_s = @splat(0);
        const zero: [2][32]u8 = @splat(@splat(0));
        try testing.expect(signing.combine(&zero, &pd, data, null) == null);
    }
    // 164: Γ = identity gives r = 0 -> null
    {
        const id: [33]u8 = @splat(0);
        try testing.expect(std.mem.allEqual(u8, &protocol.xScalar(Secp256k1.identityElement), 0));
        var comm: [2]signing.PresignatureCommitment = undefined;
        for (&comm) |*c| c.* = .{ .tilde_delta = id, .tilde_s = id };
        const pd: signing.PresignaturePublicData = .{ .allocator = testing.allocator, .gamma = id, .commitments = &comm };
        var one_zero: [2][32]u8 = @splat(@splat(0));
        one_zero[0] = protocol.scalarFromU64(1).toBytes(.big);
        try testing.expect(signing.combine(&one_zero, &pd, data, null) == null);
    }
}

test "audit_protocol signing verify: a prehashed scalar >= q is refused (id 174)" {
    const sk = protocol.scalarFromU64(3);
    const nonce = protocol.scalarFromU64(5);
    const m = protocol.scalarFromU64(7);
    const pk = common.toSec1(protocol.gTimes(&sk.toBytes(.big)));
    const r_b = protocol.xScalar(protocol.gTimes(&nonce.toBytes(.big)));
    const r = try protocol.scalar(&r_b);
    // s = k⁻¹ (m + r·sk)
    const s_b = nonce.invert().mul(m.add(r.mul(sk))).toBytes(.big);
    const sig: signing.Signature = .{ .r = r_b, .s = s_b };
    const m_b = m.toBytes(.big);
    try testing.expect(signing.verify(&pk, .{ .prehashed = .{ .scalar = m_b } }, &sig));
    // a signature for the message scalar 0 (s = k⁻¹·r·sk); q ≡ 0 and q + 7 ≡ 7 (mod q) are not
    // canonical scalars, so verify must refuse them, whatever a point multiplication
    // by such a scalar yields
    const s0_b = nonce.invert().mul(r.mul(sk)).toBytes(.big);
    const sig0: signing.Signature = .{ .r = r_b, .s = s0_b };
    try testing.expect(signing.verify(&pk, .{ .prehashed = .{ .scalar = @splat(0) } }, &sig0));
    try testing.expect(!signing.verify(&pk, .{ .prehashed = .{ .scalar = params.q_be } }, &sig0));
    var big = params.q_be;
    var carry: u16 = 7;
    var k: usize = 32;
    while (k > 0) {
        k -= 1;
        const v = @as(u16, big[k]) + carry;
        big[k] = @truncate(v);
        carry = v >> 8;
    }
    try testing.expectEqual(@as(u16, 0), carry);
    try testing.expect(!signing.verify(&pk, .{ .prehashed = .{ .scalar = big } }, &sig));
}

// ── protocol: Lagrange, Paillier, key and aux validation ────────────────────────────

test "audit_protocol protocol: Lagrange coefficients refuse a zero or a repeated point (ids 604 606)" {
    const one = protocol.scalarFromU64(1);
    // 604: x = 0 among the shares: λ_0(0) = 0 -> null
    try testing.expect(protocol.lagrangeAtZero(0, &.{ one, Fq.zero }) == null);
    // 606: duplicate xs: no coefficient
    const two = protocol.scalarFromU64(2);
    try testing.expect(protocol.lagrangeAt(protocol.scalarFromU64(5), 0, &.{ two, two }) == null);
}

test "audit_protocol protocol: Paillier decrypt refuses c outside Z*_{N²} (id 610)" {
    const f = try signFx();
    var dec: protocol.PaillierSecret = undefined;
    try protocol.PaillierSecret.init(&f.aux[0].p, &f.aux[0].q, &dec);
    defer dec.wipe();
    var m: Int = undefined;
    try testing.expectError(error.InvalidInput, dec.decrypt(&Int.fromU64(0), &m));
    // a multiple of p is not a unit mod N²
    try testing.expectError(error.InvalidInput, dec.decrypt(&f.aux[0].p, &m));
    // c ≥ N² is not a residue mod N² either (N² + 1 ≡ 1 would otherwise decrypt to 0)
    const nn = dec.key.n_int.mul(&dec.key.n_int);
    try testing.expectError(error.InvalidInput, dec.decrypt(&nn.add(&Int.fromU64(1)), &m));
    try testing.expectError(error.InvalidInput, dec.decrypt(&Int.fromU64(1).negate(), &m));
}

test "audit_protocol protocol AuxInfo.validate: sizes, primes, ring-Pedersen units (ids 611 612 613 615 619 620 622 623 624)" {
    const f = try signFx();
    const aux = &f.aux[0];
    try aux.validate();
    const E = error.InvalidAuxInfo;
    // 611: n.len != pedersen.len
    {
        var a = aux.*;
        a.n = aux.n[0..2];
        try testing.expectError(E, a.validate());
    }
    // 612: a single party
    {
        var a = aux.*;
        a.n = aux.n[0..1];
        a.pedersen = aux.pedersen[0..1];
        try testing.expectError(E, a.validate());
    }
    // 613: 65 parties
    {
        var a = try dupAux(aux, 65);
        defer freeAux(&a);
        try testing.expectError(E, a.validate());
    }
    // 615: q is not an odd 1536-bit number (1535 bits)
    {
        var a = aux.*;
        var q = aux.q.shr1();
        q.v[0] |= 1;
        a.q = q;
        try testing.expectError(E, a.validate());
    }
    var a = try dupAux(aux, aux.n.len);
    defer freeAux(&a);
    const one = Int.fromU64(1);
    const orig = a.pedersen[1];
    const minus_one = orig.hat_n.sub(&one);
    // 619 / 620: s = 0 and t = 0 are not units
    a.pedersen[1].s = Int.fromU64(0);
    try testing.expectError(E, a.validate());
    a.pedersen[1] = orig;
    a.pedersen[1].t = Int.fromU64(0);
    try testing.expectError(E, a.validate());
    // 622: t = 1; 623: s = -1; 624: t = -1
    a.pedersen[1] = orig;
    a.pedersen[1].t = one;
    try testing.expectError(E, a.validate());
    a.pedersen[1] = orig;
    a.pedersen[1].s = minus_one;
    try testing.expectError(E, a.validate());
    a.pedersen[1] = orig;
    a.pedersen[1].t = minus_one;
    try testing.expectError(E, a.validate());
    a.pedersen[1] = orig;
    try a.validate();
}

/// f(x) = c0 + c1·x at x = 1, 2, 3 (a key of t = 2, n = 3).
const Line = struct {
    ys: [3][33]u8,
    pk: [33]u8,
    xs: [3][32]u8,

    fn make(c0: Fq, c1: Fq) Line {
        var l: Line = undefined;
        l.pk = sec1Of(c0);
        for (0..3) |k| {
            const v = c0.add(c1.mul(protocol.scalarFromU64(k + 1)));
            l.xs[k] = v.toBytes(.big);
            l.ys[k] = sec1Of(v);
        }
        return l;
    }

    fn share(l: *Line, i: u16, t: u16) protocol.CoreKeyShare {
        return .{ .allocator = testing.allocator, .i = i, .t = t, .shared_public_key = l.pk, .public_shares = l.ys[0..], .x = l.xs[i] };
    }

    fn info(l: *Line, t: u16) codec.KeyInfo {
        return .{ .allocator = testing.allocator, .t = t, .shared_public_key = l.pk, .public_shares = l.ys[0..] };
    }
};

fn sec1Of(s: Fq) [33]u8 {
    const b = s.toBytes(.big);
    return common.toSec1(protocol.gTimes(&b));
}

fn lineHonest() Line {
    return Line.make(protocol.scalarFromU64(11), protocol.scalarFromU64(5));
}

/// f(x) = a·(3 − x): f(3) = 0, so the third public share is the identity.
fn lineZeroShare() Line {
    const a = protocol.scalarFromU64(7);
    return Line.make(a.mul(protocol.scalarFromU64(3)), a.neg());
}

/// f(x) = a·x: the shared key f(0) is the identity.
fn lineZeroKey() Line {
    return Line.make(Fq.zero, protocol.scalarFromU64(7));
}

test "audit_protocol protocol CoreKeyShare.validate: t, i, identity shares and key, wrong key (ids 629 630 631 632 633 636)" {
    const E = error.InvalidKeyShare;
    var h = lineHonest();
    try h.share(0, 2).validate();
    // 629: t = 1 with every share equal to the key is polynomial-consistent: still refused
    {
        var l = Line.make(protocol.scalarFromU64(9), Fq.zero);
        try testing.expectError(E, l.share(0, 1).validate());
    }
    // 630: t > n (t = 65 would slice past the 64-point scratch)
    try testing.expectError(E, h.share(0, 65).validate());
    // 631: i >= n (an i past the scratch array would index out of bounds)
    {
        var k = h.share(0, 2);
        k.i = 3;
        try testing.expectError(E, k.validate());
        k.i = 1000;
        try testing.expectError(E, k.validate());
    }
    // 632: a consistent key whose third public share is the identity
    {
        var l = lineZeroShare();
        try testing.expectError(E, l.share(0, 2).validate());
    }
    // 633: a consistent key whose shared key is the identity
    {
        var l = lineZeroKey();
        try testing.expectError(E, l.share(0, 2).validate());
    }
    // 636: valid shares, a different valid key
    {
        var k = h.share(0, 2);
        k.shared_public_key = common.toSec1(Secp256k1.basePoint);
        try testing.expectError(E, k.validate());
    }
}

// ── codec ────────────────────────────────────────────────────────────────────────────

test "audit_protocol codec KeyInfo.validate: n, t, identity, wrong key, off-polynomial share (ids 499 500 502 503 504 505)" {
    const E = error.InvalidValue;
    var h = lineHonest();
    try h.info(2).validate();
    // 499: 65 shares
    {
        var shares: [65][33]u8 = undefined;
        for (&shares) |*s| s.* = h.ys[0];
        const ki: codec.KeyInfo = .{ .allocator = testing.allocator, .t = 2, .shared_public_key = h.pk, .public_shares = &shares };
        try testing.expectError(E, ki.validate());
    }
    // 500: t = 1, all shares equal to the key
    {
        var l = Line.make(protocol.scalarFromU64(9), Fq.zero);
        try testing.expectError(E, l.info(1).validate());
    }
    // 502: identity public share (f(3) = 0); 503: identity key (f(0) = 0)
    {
        var l = lineZeroShare();
        try testing.expectError(E, l.info(2).validate());
        var z = lineZeroKey();
        try testing.expectError(E, z.info(2).validate());
    }
    // 504: valid shares, other valid key
    {
        var ki = h.info(2);
        ki.shared_public_key = common.toSec1(Secp256k1.basePoint);
        try testing.expectError(E, ki.validate());
    }
    // 505: the third share is another valid point, off the polynomial
    {
        var l = h;
        l.ys[2] = common.toSec1(Secp256k1.basePoint);
        try testing.expectError(E, l.info(2).validate());
    }
}

test "audit_protocol codec PublicAuxInfo.validate: counts, N_j, ring-Pedersen units (ids 506 507 508 509 510 511 513 514 515)" {
    const f = try signFx();
    const aux = &f.aux[0];
    const view = codec.PublicAuxInfo.of(aux);
    try view.validate();
    const E = error.InvalidValue;
    // 506 / 507 / 508
    {
        var v = view;
        v.n = aux.n[0..2];
        try testing.expectError(E, v.validate());
        v.n = aux.n[0..1];
        v.pedersen = aux.pedersen[0..1];
        try testing.expectError(E, v.validate());
        var a = try dupAux(aux, 65);
        defer freeAux(&a);
        try testing.expectError(E, codec.PublicAuxInfo.of(&a).validate());
    }
    var a = try dupAux(aux, aux.n.len);
    defer freeAux(&a);
    const pub_view = codec.PublicAuxInfo.of(&a);
    // 509: an even N_j
    const n0 = a.n[0];
    a.n[0].v[0] ^= 1;
    try testing.expectError(E, pub_view.validate());
    a.n[0] = n0;
    const one = Int.fromU64(1);
    const orig = a.pedersen[1];
    const minus_one = orig.hat_n.sub(&one);
    // 510 / 511: s = 0, t = 0
    a.pedersen[1].s = Int.fromU64(0);
    try testing.expectError(E, pub_view.validate());
    a.pedersen[1] = orig;
    a.pedersen[1].t = Int.fromU64(0);
    try testing.expectError(E, pub_view.validate());
    // 513: t = 1; 514: s = -1; 515: t = -1
    a.pedersen[1] = orig;
    a.pedersen[1].t = one;
    try testing.expectError(E, pub_view.validate());
    a.pedersen[1] = orig;
    a.pedersen[1].s = minus_one;
    try testing.expectError(E, pub_view.validate());
    a.pedersen[1] = orig;
    a.pedersen[1].t = minus_one;
    try testing.expectError(E, pub_view.validate());
    a.pedersen[1] = orig;
    try pub_view.validate();
}

test "audit_protocol codec presignature public data: commitment count (ids 516 517)" {
    const g = common.toSec1(Secp256k1.basePoint);
    const c: signing.PresignatureCommitment = .{ .tilde_delta = g, .tilde_s = g };
    var many: [65]signing.PresignatureCommitment = @splat(c);
    const mk = struct {
        fn pd(n: usize, comm: []signing.PresignatureCommitment, gamma: [33]u8) signing.PresignaturePublicData {
            return .{ .allocator = testing.allocator, .gamma = gamma, .commitments = comm[0..n] };
        }
    }.pd;
    try codec.validatePresignaturePublicData(&mk(2, &many, g));
    try codec.validatePresignaturePublicData(&mk(64, &many, g));
    try testing.expectError(error.InvalidValue, codec.validatePresignaturePublicData(&mk(1, &many, g)));
    try testing.expectError(error.InvalidValue, codec.validatePresignaturePublicData(&mk(65, &many, g)));
}

test "audit_protocol codec: peekKind of short input (id 519)" {
    try testing.expect(codec.peekKind(&[_]u8{}) == null);
    try testing.expect(codec.peekKind(&[_]u8{1}) == null);
    try testing.expectEqual(codec.Kind.key_info, codec.peekKind(&[_]u8{ 1, 0x32 }).?);
}

test "audit_protocol codec: identity share and zero x are Malformed, not a validation error (ids 541 542)" {
    var l = lineHonest();
    const key = l.share(1, 2);
    var buf: [codec.max_core_key_share_secret]u8 = undefined;
    const enc = try codec.encodeSecret(&key, &buf);
    defer std.crypto.secureZero(u8, &buf);
    {
        var out: protocol.CoreKeyShare = undefined;
        try codec.decodeSecret(protocol.CoreKeyShare, testing.allocator, enc, &out);
        out.deinit();
    }
    // layout: version, kind, i (2), key (33), count (2), shares (33 each), t (2), chain code option (1), x (32)
    var bytes: [codec.max_core_key_share_secret]u8 = undefined;
    @memcpy(bytes[0..enc.len], enc);
    {
        var b = bytes;
        @memset(b[39 + 33 .. 39 + 66], 0); // share 1 = identity
        var out: protocol.CoreKeyShare = undefined;
        try testing.expectError(error.InvalidEncoding, codec.decodeSecret(protocol.CoreKeyShare, testing.allocator, b[0..enc.len], &out));
    }
    {
        var b = bytes;
        @memset(b[enc.len - 32 .. enc.len], 0); // x = 0
        var out: protocol.CoreKeyShare = undefined;
        try testing.expectError(error.InvalidEncoding, codec.decodeSecret(protocol.CoreKeyShare, testing.allocator, b[0..enc.len], &out));
    }
}

test "audit_protocol codec: list count below the minimum, over-long, too long a count and short inputs (ids 525 544 545 546)" {
    const g = common.toSec1(Secp256k1.basePoint);
    const kind: u8 = @backingInt(codec.Kind.key_info);
    // 544: a list of one share, otherwise a well-formed KeyInfo (t = 1, no chain code):
    // refused as an encoding (count < 2), not accepted and then failed by validate
    {
        var b: [2 + 33 + 2 + 33 + 2 + 1]u8 = undefined;
        b[0] = codec.version;
        b[1] = kind;
        @memcpy(b[2..35], &g);
        std.mem.writeInt(u16, b[35..37], 1, .big);
        @memcpy(b[37..70], &g);
        std.mem.writeInt(u16, b[70..72], 1, .big);
        b[72] = 0;
        var out: codec.KeyInfo = undefined;
        try testing.expectError(error.InvalidEncoding, codec.decode(codec.KeyInfo, testing.allocator, &b, &out));
    }
    // 525: more than max_key_info bytes: refused before anything is parsed (no allocation
    // is even attempted); the allocator fails its first request
    {
        var b: [codec.max_key_info + 1]u8 = @splat(0);
        b[0] = codec.version;
        b[1] = kind;
        @memcpy(b[2..35], &g);
        std.mem.writeInt(u16, b[35..37], 2, .big);
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        var out: codec.KeyInfo = undefined;
        try testing.expectError(error.InvalidEncoding, codec.decode(codec.KeyInfo, fa.allocator(), &b, &out));
    }
    // 545: a count of 65 shares (> max_parties) with the bytes for them behind it (the whole
    // input is still below max_key_info): refused before the allocation
    {
        var b: [2 + 33 + 2 + 65 * 33]u8 = @splat(0);
        b[0] = codec.version;
        b[1] = kind;
        @memcpy(b[2..35], &g);
        std.mem.writeInt(u16, b[35..37], 65, .big);
        try testing.expect(b.len <= codec.max_key_info);
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        var out: codec.KeyInfo = undefined;
        try testing.expectError(error.InvalidEncoding, codec.decode(codec.KeyInfo, fa.allocator(), &b, &out));
    }
    // 546: a count of 64 shares with no bytes behind it: refused before the allocation
    {
        var b: [2 + 33 + 2]u8 = undefined;
        b[0] = codec.version;
        b[1] = kind;
        @memcpy(b[2..35], &g);
        std.mem.writeInt(u16, b[35..37], 64, .big);
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        var out: codec.KeyInfo = undefined;
        try testing.expectError(error.InvalidEncoding, codec.decode(codec.KeyInfo, fa.allocator(), &b, &out));
    }
}

// ── no-panic sweep 2026-12-22 ────────────────────────────────────────────────────────

test "sweep: a signer that aborted refuses the same round with other messages" {
    const f = try signFx();
    const p1a = [2]*const signing.Round1a{ &f.r1a[0], &f.r1a[1] };
    var pr = rng(2, 0);
    { // round 2: the ψ proofs of round 1 fail
        var s = try deriveA(f, .init);
        defer s.deinit();
        _ = try s.echo(&p1a);
        var bad = f.r1b[1][0];
        bad.psi0.z1 = bad.psi0.z1.add(&Int.fromU64(1));
        const in = [2]*const signing.Round1b{ &f.r1b[0][0], &bad };
        var out = [2]*signing.Round2{ &f.scratch2[0], &f.scratch2[1] };
        try testing.expectError(error.EncProofOfK, s.round2(&in, &f.ec, pr.random(), &out));
        try testing.expectError(error.WrongStage, round2Honest(f, &s));
        try testing.expectError(error.WrongStage, s.echo(&p1a));
        try testing.expectEqual(bit(1), s.blame);
    }
    { // round 3, then the presignature
        var s = try deriveA(f, .round2);
        defer s.deinit();
        const before = s;
        var bad = f.r2[1][0];
        bad.psi.z1 = bad.psi.z1.add(&Int.fromU64(1));
        const in = [2]*const signing.Round2{ &f.r2[0][0], &bad };
        var out: signing.Round3 = undefined;
        try testing.expectError(error.InvalidPsi, s.round3(&in, pr.random(), &out));
        try testing.expectError(error.WrongStage, round3Honest(f, &s));

        s = before;
        try round3Honest(f, &s);
        var bad3 = f.r3[1];
        bad3.delta = tv.scalarPlusOne(&bad3.delta);
        const p3 = [2]*const signing.Round3{ &f.r3[0], &bad3 };
        const good3 = [2]*const signing.Round3{ &f.r3[0], &f.r3[1] };
        var pub_: signing.PresignaturePublicData = undefined;
        // Out of memory is no abort: the same call goes through afterwards.
        const at_round3 = s;
        s.allocator = testing.failing_allocator;
        try testing.expectError(error.OutOfMemory, s.presign(&good3, null, &pub_));
        s.allocator = testing.allocator;
        try testing.expectEqual(signing.Stage.round3, s.stage);
        try s.presign(&good3, null, &pub_);
        pub_.deinit();
        // Round 4 over a presignature that is none.
        s.presig.gamma = @splat(0xff);
        var broken: signing.Round4 = undefined;
        try testing.expectError(error.InternalError, s.round4(&broken));
        try abortedThenRestore(&s, &at_round3);

        try testing.expectError(error.MismatchedDelta, s.presign(&p3, null, &pub_));
        try testing.expectError(error.WrongStage, s.presign(&good3, null, &pub_));
        var r4: signing.Round4 = undefined;
        try testing.expectError(error.WrongStage, s.round4(&r4));
    }
}

test "sweep: verifyRound2 before round 2 or with a wrong count, normalizeS of a non-canonical s, an identity presignature" {
    const f = try signFx();
    var s = try deriveA(f, .init);
    defer s.deinit();
    const in = [3]*const signing.Round2{ &f.r2[0][0], &f.r2[1][0], &f.r2[1][0] };
    try testing.expectError(error.WrongStage, s.verifyRound2(in[0..2]));
    const p1a = [2]*const signing.Round1a{ &f.r1a[0], &f.r1a[1] };
    _ = try s.echo(&p1a);
    try round2Honest(f, &s);
    try testing.expectError(error.InvalidInput, s.verifyRound2(&in));
    try testing.expectError(error.InvalidInput, s.verifyRound2(in[0..1]));
    try s.verifyRound2(in[0..2]); // control
    try testing.expectEqual(signing.Stage.round2, s.stage);

    try testing.expectError(error.InvalidInput, signing.normalizeS(@splat(0xff)));
    try testing.expectEqualSlices(u8, &f.sig.s, &(try signing.normalizeS(f.sig.s)));
    var one: [32]u8 = @splat(0);
    one[31] = 1;
    const minus_one = (try protocol.scalar(&one)).neg().toBytes(.big);
    try testing.expectEqualSlices(u8, &one, &(try signing.normalizeS(one)));
    try testing.expectEqualSlices(u8, &one, &(try signing.normalizeS(minus_one)));

    var id: signing.Presignature = .{ .gamma = common.toSec1(Secp256k1.identityElement), .tilde_k = @splat(1), .tilde_chi = @splat(1) };
    var sigma: [32]u8 = @splat(0x5a);
    try testing.expectError(error.InvalidInput, signing.issuePartialSignature(&id, .{ .scalar = @splat(2) }, &sigma));
    try testing.expect(id.used and std.mem.allEqual(u8, &id.tilde_k, 0));
    try testing.expect(std.mem.allEqual(u8, &sigma, 0x5a));
    try testing.expectError(error.PresignatureUsed, signing.issuePartialSignature(&id, .{ .scalar = @splat(2) }, &sigma));
}

test "sweep: public helpers bound a party number, an interpolation index and a table length" {
    try testing.expectEqual(@as(protocol.Blame, 1) << 63, protocol.bit(63));
    try testing.expectEqual(@as(protocol.Blame, 0), protocol.bit(64));
    try testing.expectEqual(@as(protocol.Blame, 0), protocol.bit(std.math.maxInt(usize)));
    const xs = [_]Fq{ Fq.one, Fq.one.add(Fq.one) };
    try testing.expect(protocol.lagrangeAtZero(1, &xs) != null);
    try testing.expect(protocol.lagrangeAtZero(2, &xs) == null);
    try testing.expect(protocol.lagrangeAt(Fq.zero, 1, &xs) != null);
    try testing.expect(protocol.lagrangeAt(Fq.zero, 2, &xs) == null);

    // A key share with more public shares than a party number holds (the tables are never read).
    const f = try signFx();
    const many = 65536 + 3;
    var key = f.key[0];
    key.public_shares = key.public_shares.ptr[0..many];
    var aux = f.aux[0];
    aux.n = aux.n.ptr[0..many];
    aux.pedersen = aux.pedersen.ptr[0..many];
    const primes = pt.primes(f.data.root(), 1);
    var pr = rng(9, 1);
    var party: refresh.Party = undefined;
    try testing.expectError(error.InvalidKeyShare, refresh.Party.init(testing.allocator, &key, &aux, &primes, "sweep", pr.random(), &party));
    // 64 parties are allowed: there the aux info of 3 is what is wrong.
    key.public_shares = key.public_shares.ptr[0..64];
    try testing.expectError(error.InvalidInput, refresh.Party.init(testing.allocator, &key, &f.aux[0], &primes, "sweep", pr.random(), &party));
    key.public_shares = key.public_shares.ptr[0..many];
    const from: reshare_feldman.Params = .{ .old_t = 2, .old_public_shares = key.public_shares, .shared_public_key = key.shared_public_key, .dealers = &.{ 0, 1 }, .new_t = 2, .new_n = 3 };
    try testing.expectEqual(@as(u16, 65535), from.oldN());
}
