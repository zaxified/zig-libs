// SPDX-License-Identifier: MIT

//! No-panic sweep 2026-12-22: rounds of the multi-party protocol out of order or
//! repeated, challenges no transcript produces, hand-built generator sets and
//! proofs. Every one of them is an error, and a party that refuses keeps nothing.

const std = @import("std");
const testing = std.testing;
const talloc = testing.allocator;
const mpc = @import("mpc.zig");
const rp = @import("rangeproof.zig");
const ipa = @import("ipa.zig");
const scalarvec = @import("scalarvec.zig");
const Generators = @import("generators.zig").Generators;
const Transcript = @import("transcript.zig").Transcript;
const Ristretto255 = std.crypto.ecc.Ristretto255;

fn sc(v: u8) [32]u8 {
    var s = scalarvec.zero;
    s[0] = v;
    return s;
}

/// The group order: a non-canonical encoding of zero.
const order: [32]u8 = blk: {
    var s: [32]u8 = undefined;
    std.mem.writeInt(u256, &s, Ristretto255.scalar.field_order, .little);
    break :blk s;
};
/// The group order plus one: a non-canonical encoding of one.
const order_plus_one: [32]u8 = blk: {
    var s: [32]u8 = undefined;
    std.mem.writeInt(u256, &s, Ristretto255.scalar.field_order + 1, .little);
    break :blk s;
};
const bad_challenges = [_][32]u8{ scalarvec.zero, order, order_plus_one, @splat(0xff) };

fn newParty(p: *mpc.Party, gens: Generators) !mpc.BitCommitment {
    return mpc.Party.init(p, talloc, testing.io, gens, 1, 0xA5, &sc(77));
}

fn expectWiped(p: *const mpc.Party) !void {
    for ([_]*const [32]u8{ &p.gamma, &p.alpha, &p.rho, &p.tau1, &p.tau2 }) |s| try testing.expectEqualSlices(u8, &scalarvec.zero, s);
    for ([_][][32]u8{ p.a_l, p.a_r, p.s_l, p.s_r, p.l0, p.r0, p.r1 }) |v| {
        for (v) |s| try testing.expectEqualSlices(u8, &scalarvec.zero, &s);
    }
}

/// The run is over: both rounds are refused from now on.
fn expectEnded(p: *mpc.Party) !void {
    try expectWiped(p);
    var share: mpc.ProofShare = undefined;
    try testing.expectError(error.WrongStage, p.applyBitChallenge(.{ .y = sc(2), .z = sc(3) }));
    try testing.expectError(error.WrongStage, p.applyPolyChallenge(.{ .x = sc(5) }, &share));
}

test "sweep: a party refuses a zero or non-canonical y or z and ends the run" {
    const gens = try Generators.initParties(talloc, 8, 2);
    defer gens.deinit(talloc);
    for (bad_challenges) |bad| {
        for ([_]mpc.BitChallenge{ .{ .y = bad, .z = sc(3) }, .{ .y = sc(2), .z = bad } }) |c| {
            var p: mpc.Party = undefined;
            _ = try newParty(&p, gens);
            defer p.deinit();
            try testing.expectError(error.MaliciousDealer, p.applyBitChallenge(c));
            try testing.expectEqual(.failed, p.stage);
            try expectEnded(&p);
        }
    }
}

test "sweep: a party refuses a zero or non-canonical x and ends the run" {
    const gens = try Generators.initParties(talloc, 8, 2);
    defer gens.deinit(talloc);
    for (bad_challenges) |bad| {
        var p: mpc.Party = undefined;
        _ = try newParty(&p, gens);
        defer p.deinit();
        _ = try p.applyBitChallenge(.{ .y = sc(2), .z = sc(3) });
        var share: mpc.ProofShare = undefined;
        try testing.expectError(error.MaliciousDealer, p.applyPolyChallenge(.{ .x = bad }, &share));
        try testing.expectEqual(.failed, p.stage);
        try expectEnded(&p);
    }
}

test "sweep: a party whose randomness fails keeps nothing" {
    const gens = try Generators.initParties(talloc, 8, 2);
    defer gens.deinit(talloc);
    var p: mpc.Party = undefined;
    try testing.expectError(error.EntropyUnavailable, mpc.Party.init(&p, talloc, std.Io.failing, gens, 1, 0xA5, &sc(77)));
    for ([_]*const [32]u8{ &p.gamma, &p.alpha, &p.rho, &p.tau1, &p.tau2 }) |s| try testing.expectEqualSlices(u8, &scalarvec.zero, s);
}

test "sweep: a party answers each round once and in order" {
    const gens = try Generators.initParties(talloc, 8, 2);
    defer gens.deinit(talloc);
    var share: mpc.ProofShare = undefined;
    { // round 3 before round 2
        var p: mpc.Party = undefined;
        _ = try newParty(&p, gens);
        defer p.deinit();
        try testing.expectError(error.WrongStage, p.applyPolyChallenge(.{ .x = sc(5) }, &share));
        try expectEnded(&p);
    }
    { // round 2 twice
        var p: mpc.Party = undefined;
        _ = try newParty(&p, gens);
        defer p.deinit();
        _ = try p.applyBitChallenge(.{ .y = sc(2), .z = sc(3) });
        try testing.expectError(error.WrongStage, p.applyBitChallenge(.{ .y = sc(2), .z = sc(4) }));
        try expectEnded(&p);
    }
    { // round 3 twice; the share of the first call stays valid
        var p: mpc.Party = undefined;
        _ = try newParty(&p, gens);
        defer p.deinit();
        _ = try p.applyBitChallenge(.{ .y = sc(2), .z = sc(3) });
        try p.applyPolyChallenge(.{ .x = sc(5) }, &share);
        defer share.deinit(talloc);
        try testing.expectEqual(.done, p.stage);
        try expectWiped(&p);
        var second: mpc.ProofShare = undefined;
        try testing.expectError(error.WrongStage, p.applyPolyChallenge(.{ .x = sc(6) }, &second));
        try testing.expectEqual(.done, p.stage);
        try testing.expectEqualSlices(u8, &share.t_x, &try scalarvec.innerProduct(share.l_vec, share.r_vec));
    }
}

test "sweep: round 3 can be repeated after OutOfMemory, and gives one share" {
    const gens = try Generators.initParties(talloc, 8, 2);
    defer gens.deinit(talloc);
    var fa = testing.FailingAllocator.init(talloc, .{});
    var p: mpc.Party = undefined;
    _ = try mpc.Party.init(&p, fa.allocator(), testing.io, gens, 0, 9, &sc(77));
    defer p.deinit();
    _ = try p.applyBitChallenge(.{ .y = sc(2), .z = sc(3) });
    var share: mpc.ProofShare = undefined;
    for (0..2) |k| {
        fa.fail_index = fa.alloc_index + k;
        try testing.expectError(error.OutOfMemory, p.applyPolyChallenge(.{ .x = sc(5) }, &share));
        try testing.expectEqual(.poly_challenge, p.stage);
    }
    fa.fail_index = std.math.maxInt(usize);
    try p.applyPolyChallenge(.{ .x = sc(5) }, &share);
    defer share.deinit(talloc);
    try expectWiped(&p);
}

test "sweep: the dealer refuses rounds out of order, and audits nothing before the commitments are in" {
    const gens = try Generators.initParties(talloc, 8, 2);
    defer gens.deinit(talloc);
    var t = Transcript.init("sweep");
    var dealer = try mpc.Dealer.init(gens, &t, 2);
    var bcs: [2]mpc.BitCommitment = undefined;
    var pcs: [2]mpc.PolyCommitment = undefined;
    var shares: [2]mpc.ProofShare = undefined;
    var parties: [2]mpc.Party = undefined;
    for (&parties, &bcs, 0..) |*p, *bc, j| bc.* = try mpc.Party.init(p, talloc, testing.io, gens, j, 3, &sc(9));
    defer for (&parties) |*p| p.deinit();
    var bad: [2]bool = undefined;
    var zeros: [8][32]u8 = @splat(scalarvec.zero);
    const blank: mpc.ProofShare = .{ .t_x = scalarvec.zero, .t_x_blinding = scalarvec.zero, .e_blinding = scalarvec.zero, .l_vec = &zeros, .r_vec = &zeros };

    try testing.expect(!dealer.auditShare(0, blank));
    try testing.expectError(error.WrongStage, dealer.receivePolyCommitments(&pcs));
    try testing.expectError(error.WrongStage, dealer.receiveShares(talloc, &.{ blank, blank }, &bad));
    const bit_c = try dealer.receiveBitCommitments(&bcs);
    try testing.expect(!dealer.auditShare(0, blank));
    try testing.expectError(error.WrongStage, dealer.receiveBitCommitments(&bcs));
    try testing.expectError(error.WrongStage, dealer.receiveShares(talloc, &.{ blank, blank }, &bad));
    for (&parties, &pcs) |*p, *pc| pc.* = try p.applyBitChallenge(bit_c);
    const poly_c = try dealer.receivePolyCommitments(&pcs);
    try testing.expectError(error.WrongStage, dealer.receivePolyCommitments(&pcs));
    for (&parties, &shares) |*p, *s| try p.applyPolyChallenge(poly_c, s);
    defer for (shares) |s| s.deinit(talloc);
    try testing.expect(dealer.auditShare(1, shares[1]));
    try testing.expect(!dealer.auditShare(2, shares[1])); // no such party
    var short = dealer; // a hand-changed dealer: fewer bit than poly commitments
    short.bcs = bcs[0..1];
    try testing.expect(!short.auditShare(1, shares[1]));
    // None of the refused calls touched the transcript.
    const proof = try dealer.receiveShares(talloc, &shares, &bad);
    defer proof.deinit(talloc);
    try testing.expectError(error.WrongStage, dealer.receiveShares(talloc, &shares, &bad));
}

test "generators for no bits are empty however many parties are asked for" {
    const parties: usize = 1 << (@bitSizeOf(usize) - 24); // on 64 bits one walk over the chains per party would not end
    const gens = try Generators.initParties(talloc, 0, parties);
    defer gens.deinit(talloc);
    try testing.expectEqual(0, gens.g_vec.len);
    try testing.expectEqual(parties, gens.parties);
}

test "a width of 256 bits is refused by the prover and both verifiers" {
    // Every scalar has a 256-bit representation, so the claim would be empty.
    const wide = try Generators.initParties(talloc, 256, 1);
    defer wide.deinit(talloc);
    const values = [_]u64{ 1, 2, 3, 4 };
    const gammas = [_][32]u8{ sc(1), sc(2), sc(3), sc(4) };
    {
        var t = Transcript.init("wide");
        try testing.expectError(error.InvalidGenerators, rp.proveMultiple(talloc, testing.io, wide, &t, values[0..1], gammas[0..1]));
    }
    // A proof with the round count of 256 bits, so the width is what refuses:
    // the transcript is still as it was.
    const gens = try Generators.initParties(talloc, 64, 4);
    defer gens.deinit(talloc);
    var tp = Transcript.init("wide");
    var proof = try rp.proveMultiple(talloc, testing.io, gens, &tp, &values, &gammas);
    defer proof.deinit(talloc);
    var fresh = Transcript.init("wide");
    const want = fresh.challengeScalar("c");
    const v = [_]std.crypto.ecc.Ristretto255{wide.g};
    var t1 = Transcript.init("wide");
    try testing.expect(!rp.verifyMultiple(wide, &t1, &v, proof));
    try testing.expectEqual(want, t1.challengeScalar("c"));
    var t2 = Transcript.init("wide");
    try testing.expect(!try rp.verifyBatch(wide, testing.io, &.{.{ .transcript = &t2, .commitments = &v, .proof = proof }}));
    try testing.expectEqual(want, t2.challengeScalar("c"));
    // 128 is a claim (a value below 2^128) and still one the prover makes.
    const half = try Generators.init(talloc, 128);
    defer half.deinit(talloc);
    var t3 = Transcript.init("half");
    var ok = try rp.proveMultiple(talloc, testing.io, half, &t3, values[0..1], gammas[0..1]);
    ok.deinit(talloc);
}

test "sweep: a hand-built generator set is InvalidGenerators for the prover, the party and the dealer" {
    const good = try Generators.initParties(talloc, 8, 2);
    defer good.deinit(talloc);
    const odd = try Generators.initParties(talloc, 6, 2);
    defer odd.deinit(talloc);
    const empty = try Generators.initParties(talloc, 0, 2);
    defer empty.deinit(talloc);
    var short_g = good;
    short_g.g_vec = good.g_vec[0..15];
    var short_h = good;
    short_h.h_vec = good.h_vec[0..15];
    var huge = good;
    huge.n = 1 << (@bitSizeOf(usize) - 1);

    const values = [_]u64{ 0, 0 };
    const gammas = [_][32]u8{ sc(1), sc(2) };
    for ([_]Generators{ odd, empty, short_g, short_h, huge }) |g| {
        var t = Transcript.init("gens");
        try testing.expectError(error.InvalidGenerators, rp.proveMultiple(talloc, testing.io, g, &t, &values, &gammas));
        try testing.expectError(error.InvalidGenerators, mpc.Dealer.init(g, &t, 2));
        var p: mpc.Party = undefined;
        try testing.expectError(error.InvalidGenerators, mpc.Party.init(&p, talloc, testing.io, g, 1, 0, &sc(1)));
    }
    // One value too: `prove` over an odd width and over a set for no party.
    var none = good;
    none.parties = 0;
    for ([_]Generators{ odd, none }) |g| {
        var t = Transcript.init("gens");
        try testing.expectError(error.InvalidGenerators, rp.prove(talloc, testing.io, g, &t, &values[0], gammas[0]));
    }
    // Exactly enough generators is enough.
    var one = short_g;
    one.g_vec = good.g_vec[0..8];
    one.h_vec = good.h_vec[0..8];
    var t = Transcript.init("gens");
    const proof = try rp.prove(talloc, testing.io, one, &t, &values[0], gammas[0]);
    proof.deinit(talloc);
}

test "sweep: a proof whose L and R vectors differ in length has no encoding" {
    const pts = [_]Ristretto255{Ristretto255.basePoint} ++ [_]Ristretto255{Ristretto255.basePoint};
    var l = pts;
    var r = pts;
    const inner: ipa.InnerProductProof = .{ .l_vec = &l, .r_vec = r[0..1], .a = sc(1), .b = sc(1) };
    try testing.expectError(error.InvalidEncoding, inner.toBytesAlloc(talloc));
    const outer: rp.RangeProof = .{ .a = pts[0], .s = pts[0], .t1 = pts[0], .t2 = pts[0], .tau_x = sc(1), .mu = sc(1), .t_hat = sc(1), .ipa = inner };
    try testing.expectError(error.InvalidEncoding, outer.toBytesAlloc(talloc));
}
