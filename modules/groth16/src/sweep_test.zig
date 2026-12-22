// SPDX-License-Identifier: MIT

//! No-panic sweep 2026-12-22: lengths, indexes and keys a caller can get wrong
//! are errors, and a pair of randomizers serves one proof.

const std = @import("std");
const testing = std.testing;
const bn254 = @import("bn254");
const field = @import("field.zig");
const fft = @import("fft.zig");
const poly = @import("poly.zig");
const msm = @import("msm.zig");
const domain = @import("domain.zig");
const r1cs = @import("r1cs.zig");
const qap = @import("qap.zig");
const prover = @import("prover.zig");
const zkprove = @import("zkprove.zig");
const zkey = @import("zkey.zig");
const circom = @import("circom.zig");
const ptau = @import("ptau.zig");
const solidity = @import("solidity.zig");
const snarkjs_export = @import("snarkjs_export.zig");
const Fr = field.Fr;
const G1 = bn254.G1;
const G2 = bn254.G2;

const t1_zkey = @embedFile("testdata/snarkjs/t1.zkey");
const t_wtns = @embedFile("testdata/snarkjs/t.wtns");
const pot_ptau = @embedFile("testdata/snarkjs/pot.ptau");

fn u(v: u64) Fr {
    return field.frFromU64(v);
}

/// x·x = out: w = [1, out, x], one public input.
const square = [_]r1cs.Constraint{.{
    .a = &.{.{ .index = 2, .coeff = Fr.one }},
    .b = &.{.{ .index = 2, .coeff = Fr.one }},
    .c = &.{.{ .index = 1, .coeff = Fr.one }},
}};
const square_sys: r1cs.System = .{ .num_vars = 3, .constraints = &square };
/// The same with one term outside the three variables, in A, B or C.
const outside = [_][1]r1cs.Constraint{
    .{.{ .a = &.{.{ .index = 3, .coeff = Fr.one }}, .b = square[0].b, .c = square[0].c }},
    .{.{ .a = square[0].a, .b = &.{.{ .index = 3, .coeff = Fr.one }}, .c = square[0].c }},
    .{.{ .a = square[0].a, .b = square[0].b, .c = &.{.{ .index = 3, .coeff = Fr.one }} }},
};
const square_wit = [_]Fr{ Fr.one, u(25), u(5) };

fn toxic() prover.ToxicWaste {
    return .{ .tau = u(7), .alpha = u(11), .beta = u(13), .gamma = u(17), .delta = u(19) };
}

test "sweep: fft and poly refuse lengths they are not defined for" {
    var v: [9]Fr = @splat(Fr.one);
    try testing.expectError(error.InvalidLength, fft.ntt(v[0..0], Fr.one));
    try testing.expectError(error.InvalidLength, fft.ntt(v[0..3], Fr.one));
    try testing.expectError(error.InvalidLength, fft.ntt(v[0..6], Fr.one));
    try fft.ntt(v[0..1], Fr.one);
    try testing.expectError(error.InvalidLength, fft.intt(4, v[0..2]));
    try testing.expectError(error.InvalidLength, fft.nttOverDomain(4, v[0..8]));

    try testing.expectError(error.InvalidLength, fft.mulViaFFT(4, v[0..0], v[0..0], v[0..0]));
    try testing.expectError(error.InvalidLength, fft.mulViaFFT(4, v[0..3], v[3..5], v[5..8])); // out one short
    try testing.expectError(error.InvalidLength, fft.mulViaFFT(4, v[0..5], v[3..6], v[6..9])); // 5 > 4 coefficients
    try testing.expectError(error.InvalidLength, fft.mulViaFFT(4, v[0..4], v[0..5], v[0..0])); // operand longer than the domain
    try testing.expectError(error.InvalidLength, fft.mulViaFFT(4, v[0..4], v[0..0], v[0..5]));
    var four: [4]Fr = undefined;
    try fft.mulViaFFT(4, &four, v[0..2], v[2..5]); // exactly the domain

    try testing.expectError(error.LengthMismatch, poly.add(v[0..2], v[0..3], v[0..1]));
    try testing.expectError(error.LengthMismatch, poly.sub(v[0..4], v[0..3], v[0..1]));
    try testing.expectError(error.LengthMismatch, poly.mulSchoolbook(v[0..1], v[0..0], v[0..1]));
    try testing.expectError(error.LengthMismatch, poly.mulSchoolbook(v[0..2], v[0..2], v[0..2]));
    try testing.expectError(error.LengthMismatch, poly.divByVanishing(v[0..0], v[0..3], 4));
    try testing.expectError(error.LengthMismatch, poly.divByVanishing(v[0..2], v[0..5], 4));
}

test "sweep: a multi-scalar multiplication over unequal slices is LengthMismatch" {
    const p1: [9]G1.Affine = @splat(G1.Affine.generator);
    const p2: [9]G2.Affine = @splat(G2.Affine.generator);
    const s: [9]Fr = @splat(Fr.one);
    try testing.expectError(error.LengthMismatch, msm.msmG1(p1[0..2], s[0..3]));
    try testing.expectError(error.LengthMismatch, msm.msmG2(p2[0..3], s[0..2]));
    // Below and above the size where the buckets take over.
    for ([_]usize{ 2, 8 }) |n| {
        try testing.expectError(error.LengthMismatch, msm.pippengerG1(testing.allocator, p1[0..n], s[0 .. n + 1]));
        try testing.expectError(error.LengthMismatch, msm.pippengerG2(testing.allocator, p2[0 .. n + 1], s[0..n]));
    }
}

test "sweep: rootOfUnity above the field's 2-adicity is DomainTooLarge" {
    try testing.expectError(error.DomainTooLarge, domain.rootOfUnity(29));
    try testing.expectError(error.DomainTooLarge, domain.rootOfUnity(31));
    _ = try domain.rootOfUnity(28);
}

test "sweep: a constraint over a missing variable and a witness of the wrong length" {
    const gpa = testing.allocator;
    var tw = toxic();
    var ev: r1cs.System.Eval = undefined;
    const kp = try prover.setup(2, gpa, square_sys, 1, &tw);
    defer prover.freeKeyPair(gpa, kp);
    try testing.expect(square_sys.isWellFormed());
    try testing.expect(square_sys.isSatisfied(&square_wit));
    try testing.expect(!square_sys.isSatisfied(square_wit[0..2]));
    try testing.expectError(error.InvalidCircuit, square_sys.evalConstraint(&ev, 0, square_wit[0..2]));
    try testing.expectError(error.InvalidCircuit, square_sys.evalConstraint(&ev, 1, &square_wit));
    try testing.expectError(error.InvalidCircuit, qap.checkDivisible(2, square_sys, square_wit[0..2]));
    // One value too many is refused as well, although every constraint fits.
    const long = square_wit ++ [_]Fr{Fr.one};
    try testing.expect(!square_sys.isSatisfied(&long));
    try testing.expectError(error.InvalidCircuit, qap.checkDivisible(2, square_sys, &long));
    for (&outside) |*cons| {
        const sys: r1cs.System = .{ .num_vars = 3, .constraints = cons };
        var rand: prover.Randomizers = .{ .r = u(3), .s = u(4) };
        try testing.expect(!sys.isWellFormed());
        try testing.expect(!sys.isSatisfied(&square_wit));
        try testing.expectError(error.InvalidCircuit, sys.evalConstraint(&ev, 0, &square_wit));
        try testing.expectError(error.InvalidCircuit, qap.checkDivisible(2, sys, &square_wit));
        try testing.expectError(error.InvalidCircuit, prover.setup(2, gpa, sys, 1, &tw));
        try testing.expectError(error.WitnessMismatch, prover.prove(2, kp.pk, sys, 1, &square_wit, &rand));
    }
}

test "sweep: setup refuses more public inputs than variables and a tau on the domain" {
    const gpa = testing.allocator;
    var tw = toxic();
    try testing.expectError(error.InvalidCircuit, prover.setup(2, gpa, square_sys, 3, &tw));
    try testing.expectError(error.InvalidCircuit, prover.setup(2, gpa, square_sys, std.math.maxInt(usize), &tw));
    // Two public inputs of three variables: no private one, still a circuit.
    prover.freeKeyPair(gpa, try prover.setup(2, gpa, square_sys, 2, &tw));
    for (domain.Domain(4).points()) |p| {
        tw.tau = p;
        try testing.expectError(error.DegenerateToxicWaste, prover.setup(4, gpa, square_sys, 1, &tw));
    }
}

test "sweep: prove refuses a key of another circuit" {
    const gpa = testing.allocator;
    const tw = toxic();
    const kp = try prover.setup(2, gpa, square_sys, 1, &tw);
    defer prover.freeKeyPair(gpa, kp);
    var rand: prover.Randomizers = .{ .r = u(3), .s = u(4) };
    var bad: [6]prover.ProvingKey = @splat(kp.pk);
    bad[0].domain_size = 4;
    bad[1].a_query = kp.pk.a_query[0..2];
    bad[2].b_g1_query = kp.pk.b_g1_query[0..2];
    bad[3].b_g2_query = kp.pk.b_g2_query[0..2];
    bad[4].l_query = kp.pk.l_query[0..0];
    bad[5].h_query = kp.pk.h_query[0..0];
    for (bad) |pk| try testing.expectError(error.InvalidKey, prover.prove(2, pk, square_sys, 1, &square_wit, &rand));
    for ([_]usize{ 0, 2, 3, std.math.maxInt(usize) }) |np|
        try testing.expectError(error.InvalidKey, prover.prove(2, kp.pk, square_sys, np, &square_wit, &rand));
    try testing.expectError(error.WitnessMismatch, prover.prove(2, kp.pk, square_sys, 1, square_wit[0..2], &rand));
    // None of the refusals consumed the pair.
    const proof = try prover.prove(2, kp.pk, square_sys, 1, &square_wit, &rand);
    try testing.expect(try bn254.groth16Verify(kp.vk, proof, square_wit[1..2]));
}

test "sweep: zkprove refuses a hand-changed key" {
    const gpa = testing.allocator;
    var z = try zkey.parse(gpa, t1_zkey);
    defer z.deinit(gpa);
    const w = try circom.parseWitness(gpa, t_wtns);
    defer circom.freeWitness(gpa, w);
    var rand: prover.Randomizers = .{ .r = u(3), .s = u(4) };

    var bad: [10]zkey.ZKey = @splat(z);
    bad[0].domain_size = 0;
    bad[1].domain_size = z.domain_size + 1;
    bad[2].domain_size = z.domain_size * 2; // the H section is half as long
    bad[3].n_public = z.n_vars;
    bad[4].n_public = z.n_public + 1;
    bad[5].a = z.a[1..];
    bad[6].b_g1 = z.b_g1[1..];
    bad[7].b_g2 = z.b_g2[1..];
    bad[8].c = z.c[1..];
    bad[9].h = z.h[1..];
    for (bad) |k| try testing.expectError(error.InvalidKey, zkprove.prove(gpa, k, w, &rand));
    // Three evaluations with sections that fit them: only the size is wrong.
    var three = z;
    three.domain_size = 3;
    three.h = z.h[0..3];
    three.coefs = z.coefs[0..0];
    try testing.expectError(error.InvalidKey, zkprove.prove(gpa, three, w, &rand));
    var huge = z;
    huge.domain_size = 1 << 31;
    try testing.expectError(error.DomainTooLarge, zkprove.prove(gpa, huge, w, &rand));

    const last = &z.coefs[z.coefs.len - 1];
    const kept = last.*;
    last.constraint = z.domain_size;
    try testing.expectError(error.InvalidKey, zkprove.prove(gpa, z, w, &rand));
    last.* = kept;
    last.signal = z.n_vars;
    try testing.expectError(error.InvalidKey, zkprove.prove(gpa, z, w, &rand));
    last.* = kept;

    const proof = try zkprove.prove(gpa, z, w, &rand); // the refusals left the pair alone
    try testing.expect(try bn254.groth16Verify(z.verifyingKey(), proof, w[1 .. z.n_public + 1]));
}

test "sweep: a pair of randomizers serves one proof, and a zero in it is refused" {
    const gpa = testing.allocator;
    const tw = toxic();
    const kp = try prover.setup(2, gpa, square_sys, 1, &tw);
    defer prover.freeKeyPair(gpa, kp);
    var z = try zkey.parse(gpa, t1_zkey);
    defer z.deinit(gpa);
    const w = try circom.parseWitness(gpa, t_wtns);
    defer circom.freeWitness(gpa, w);

    for ([_]prover.Randomizers{ .{ .r = Fr.zero, .s = u(4) }, .{ .r = u(3), .s = Fr.zero } }) |pair| {
        var rand = pair;
        try testing.expect(rand.hasZero());
        try testing.expectError(error.InvalidRandomizers, prover.prove(2, kp.pk, square_sys, 1, &square_wit, &rand));
        try testing.expectError(error.InvalidRandomizers, zkprove.prove(gpa, z, w, &rand));
    }
    var rand: prover.Randomizers = .{ .r = u(3), .s = u(4) };
    try testing.expect(!rand.hasZero());
    _ = try prover.prove(2, kp.pk, square_sys, 1, &square_wit, &rand);
    try testing.expect(rand.r.isZero() and rand.s.isZero());
    try testing.expectError(error.InvalidRandomizers, prover.prove(2, kp.pk, square_sys, 1, &square_wit, &rand));

    rand = .{ .r = u(3), .s = u(4) };
    _ = try zkprove.prove(gpa, z, w, &rand);
    try testing.expect(rand.r.isZero() and rand.s.isZero());
    try testing.expectError(error.InvalidRandomizers, zkprove.prove(gpa, z, w, &rand));

    // Out of memory after the pair was taken: consumed as well.
    var fa = testing.FailingAllocator.init(gpa, .{ .fail_index = 1 });
    rand = .{ .r = u(3), .s = u(4) };
    try testing.expectError(error.OutOfMemory, zkprove.prove(fa.allocator(), z, w, &rand));
    try testing.expect(rand.r.isZero() and rand.s.isZero());
}

test "sweep: a verifying key without ic[0] and a contract name that is no identifier" {
    var vk = prover.bogusVerifyingKey(&.{});
    var buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expectError(error.InvalidKey, solidity.writeVerifier(&w, vk, "Verifier"));
    try testing.expectError(error.InvalidKey, snarkjs_export.verifyingKeyJson(testing.allocator, vk));
    vk.ic = &.{G1.Affine.generator};
    for ([_][]const u8{ "", "9lives", "A {} contract B", "a-b", "a\n" }) |name|
        try testing.expectError(error.InvalidName, solidity.writeVerifier(&w, vk, name));
    try testing.expectEqual(@as(usize, 0), w.end); // refused before anything was written
    for ([_][]const u8{ "Groth16Verifier", "_v2", "$z9" }) |name|
        try testing.expectError(error.WriteFailed, solidity.writeVerifier(&w, vk, name)); // accepted, the buffer is short
}

test "sweep: the G1 accessor of a .ptau refuses the G2 basis" {
    const p = try ptau.Ptau.parse(pot_ptau);
    try testing.expectError(error.BadIndex, p.lagrangeG1(.tau_g2, 0, 0));
    _ = try p.lagrangeG2(0, 0);
}

// `Allocator.free` poisons the block in the safe modes, so the missing wipe
// shows only in ReleaseFast and ReleaseSmall.
test "sweep: a refused witness file is wiped before its memory is freed" {
    // The second value is not below r: the first one is decoded and then dropped.
    const file = try testing.allocator.dupe(u8, t_wtns);
    defer testing.allocator.free(file);
    const n = (try circomWitnessLen(file));
    @memset(file[file.len - 32 ..], 0xff);
    var buf: [4096]u8 align(16) = @splat(0);
    var fba: std.heap.FixedBufferAllocator = .init(&buf);
    if (circom.parseWitness(fba.allocator(), file)) |_| return error.BadWitnessAccepted else |_| {}
    const one = std.mem.asBytes(&Fr.one);
    try testing.expect(n * @sizeOf(Fr) <= buf.len);
    try testing.expect(std.mem.find(u8, &buf, one) == null);
}

fn circomWitnessLen(file: []const u8) !usize {
    const w = try circom.parseWitness(testing.allocator, file);
    defer circom.freeWitness(testing.allocator, w);
    return w.len;
}
