// SPDX-License-Identifier: MIT

//! Every proof the P0 oracle re-verified out of the cggmp24 0.7.0 protocol transcripts
//! (`tools/cggmp24/README.md`, "What the harness checks"): keygen Πsch ×3, and per
//! presign/sign transcript Πenc-elg ×4, Πelog ×4 (ψ̃ with `h = G`, ψ′ with `h = Γ`) and
//! Πaff-g ψ ×2 — each verified here with this layer's shared states, and each rejected
//! after a one-unit tamper. The aux-info proofs (Πprm ×3, Πmod ×6, Πfac ×6) live in the
//! uncommitted `fixtures/full/aux_info.json` (2.2 MB); proofs.json carries one of each.

const std = @import("std");
const common = @import("common.zig");
const encode = @import("encode.zig");
const num = @import("num.zig");
const pi_sch = @import("pi_sch.zig");
const pi_elog = @import("pi_elog.zig");
const pi_enc_elg = @import("pi_enc_elg.zig");
const pi_aff_g = @import("pi_aff_g.zig");
const tv = @import("testvec_test.zig");
const Int = num.Int;
const Secp256k1 = common.Secp256k1;
const testing = std.testing;

fn sch(t: std.json.Value) !void {
    var rid: [32]u8 = undefined;
    _ = tv.bytes(&rid, tv.str(t, &.{"rid"}));
    const st: pi_sch.Statement = .{
        .sid = tv.str(t, &.{"sid"}),
        .prover = @intCast(tv.get(t, &.{"prover"}).integer),
        .rid = &rid,
        .x = tv.fixed(33, t, &.{ "public", "x" }),
    };
    const p: pi_sch.Proof = .{ .a = tv.fixed(33, t, &.{ "commitment", "a" }), .z = tv.fixed(32, t, &.{ "proof", "z" }) };
    try testing.expect(pi_sch.verify(&st, &p));
    var bad = p;
    bad.z = tv.scalarPlusOne(&p.z);
    try testing.expect(!pi_sch.verify(&st, &bad));
}

fn elog(t: std.json.Value) !void {
    const prime = tv.get(t, &.{"flag"}).integer == 1;
    var data: pi_elog.Data = .{
        .l = tv.fixed(33, t, &.{ "public", "l" }),
        .m = tv.fixed(33, t, &.{ "public", "m" }),
        .x = tv.fixed(33, t, &.{ "public", "x" }),
        .y = tv.fixed(33, t, &.{ "public", "y" }),
        .h = undefined,
    };
    if (prime) {
        // ψ′: h = Γ = Σ_j Γ_j
        var sum = Secp256k1.identityElement;
        for (tv.get(t, &.{"gammas"}).array.items) |g| {
            var b: [33]u8 = undefined;
            _ = tv.bytes(&b, g.string);
            sum = sum.add(try common.pointFromSec1(&b));
        }
        data.h = common.toSec1(sum);
    } else data.h = tv.fixed(33, t, &.{ "public", "h" });
    const ss = try encode.proofElog(tv.str(t, &.{"sid"}), @intCast(tv.get(t, &.{"prover"}).integer), prime);
    const p: pi_elog.Proof = .{
        .commitment = .{
            .a = tv.fixed(33, t, &.{ "commitment", "a" }),
            .n = tv.fixed(33, t, &.{ "commitment", "n" }),
            .b = tv.fixed(33, t, &.{ "commitment", "b" }),
        },
        .z = tv.fixed(32, t, &.{ "proof", "z" }),
        .u = tv.fixed(32, t, &.{ "proof", "u" }),
    };
    try testing.expect(pi_elog.verify(ss.slice(), &data, &p));
    var bad = p;
    bad.u = tv.scalarPlusOne(&p.u);
    try testing.expect(!pi_elog.verify(ss.slice(), &data, &bad));
}

fn encElg(t: std.json.Value) !void {
    const aux = try tv.aux(t);
    const key = try num.PaillierKey.fromInt(&tv.int(t, &.{ "public", "n0" }));
    const data: pi_enc_elg.Data = .{
        .key = &key,
        .ciphertext = tv.int(t, &.{ "public", "k" }),
        .a = tv.fixed(33, t, &.{ "public", "a" }),
        .b = tv.fixed(33, t, &.{ "public", "b" }),
        .x = tv.fixed(33, t, &.{ "public", "x" }),
    };
    const ss = try encode.proofEnc(tv.str(t, &.{"sid"}), @intCast(tv.get(t, &.{"prover"}).integer), @intCast(tv.get(t, &.{"flag"}).integer));
    const p = try testing.allocator.create(pi_enc_elg.Proof);
    defer testing.allocator.destroy(p);
    p.* = .{
        .commitment = .{
            .s = tv.int(t, &.{ "commitment", "s" }),
            .t = tv.int(t, &.{ "commitment", "t" }),
            .d = tv.int(t, &.{ "commitment", "d" }),
            .y = tv.fixed(33, t, &.{ "commitment", "y" }),
            .z = tv.fixed(33, t, &.{ "commitment", "z" }),
        },
        .z1 = tv.int(t, &.{ "proof", "z1" }),
        .z2 = tv.int(t, &.{ "proof", "z2" }),
        .z3 = tv.int(t, &.{ "proof", "z3" }),
        .w = tv.fixed(32, t, &.{ "proof", "w" }),
    };
    const sec: pi_enc_elg.Security = .{};
    try testing.expect(pi_enc_elg.verify(ss.slice(), &aux, &data, &sec, p));
    p.z3 = p.z3.add(&Int.fromU64(1));
    try testing.expect(!pi_enc_elg.verify(ss.slice(), &aux, &data, &sec, p));
}

fn affG(t: std.json.Value) !void {
    const aux = try tv.aux(t);
    const kj = try num.PaillierKey.fromInt(&tv.int(t, &.{ "public", "n_j" }));
    const ki = try num.PaillierKey.fromInt(&tv.int(t, &.{ "public", "n_i" }));
    const data: pi_aff_g.Data = .{
        .key_j = &kj,
        .key_i = &ki,
        .c = tv.int(t, &.{ "public", "c" }),
        .d = tv.int(t, &.{ "public", "d" }),
        .y = tv.int(t, &.{ "public", "y" }),
        .x = tv.fixed(33, t, &.{ "public", "x" }),
    };
    const ss = try encode.proofPsi(tv.str(t, &.{"sid"}), @intCast(tv.get(t, &.{"prover"}).integer), false);
    const p = try testing.allocator.create(pi_aff_g.Proof);
    defer testing.allocator.destroy(p);
    p.commitment.b_x = tv.fixed(33, t, &.{ "commitment", "b_x" });
    inline for (.{ "a", "b_y", "e", "s", "f", "t" }) |name| {
        @field(p.commitment, name) = tv.int(t, &.{ "commitment", name });
    }
    inline for (.{ "z1", "z2", "z3", "z4", "w", "w_y" }) |name| {
        @field(p, name) = tv.int(t, &.{ "proof", name });
    }
    const sec: pi_aff_g.Security = .{};
    try testing.expect(pi_aff_g.verify(ss.slice(), &aux, &data, &sec, p));
    p.z4 = p.z4.sub(&Int.fromU64(1));
    try testing.expect(!pi_aff_g.verify(ss.slice(), &aux, &data, &sec, p));
}

test "cggmp24 transcripts: every replica-checked proof of keygen, presign and sign verifies" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    var counts = [_]usize{ 0, 0, 0, 0 };
    for (tv.get(v.root(), &.{"transcripts"}).array.items) |t| {
        const kind = tv.str(t, &.{"kind"});
        if (std.mem.eql(u8, kind, "sch")) {
            try sch(t);
            counts[0] += 1;
        } else if (std.mem.eql(u8, kind, "elog")) {
            try elog(t);
            counts[1] += 1;
        } else if (std.mem.eql(u8, kind, "enc_elg")) {
            try encElg(t);
            counts[2] += 1;
        } else if (std.mem.eql(u8, kind, "aff_g")) {
            try affG(t);
            counts[3] += 1;
        } else return error.TestUnexpectedResult;
    }
    // keygen Πsch ×3; presign + sign: Πelog ×4, Πenc-elg ×4, Πaff-g ψ ×2 each
    try testing.expectEqualSlices(usize, &.{ 3, 8, 8, 4 }, &counts);
}
