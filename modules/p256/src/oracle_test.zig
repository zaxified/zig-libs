// SPDX-License-Identifier: MIT

//! oracle_test — the std-anchored differential harness.
//!
//! The field/group differentials live co-located in `field.zig` and `group.zig`
//! (each `p256.op == std.op` on thousands of random inputs). This file adds the
//! things that need their own surface:
//!
//!   1. **ECDSA end-to-end vs std's SIGNER + VERIFIER.** `sign.ecdsaVerify` must
//!      accept every signature produced by
//!      `std.crypto.sign.ecdsa.EcdsaP256Sha256` and reject tampered ones; and
//!      every signature `sign.ecdsaSign` produces (random key + nonce) must be
//!      accepted by BOTH p256 and std — proving sign+verify agree with std
//!      end-to-end (the double-base multiply + scalar inverse + x-mod-n path).
//!   2. **The GATED Fable-core differentials** — LIVE (both gates are now
//!      `true`). They pin the amd64 field core / the fast scalar multiplies
//!      bit-for-bit to the proven portable paths + std. On a non-amd64 host the
//!      field differential skips — a skip there means "core not present on this
//!      build", NOT a green light.

const std = @import("std");
const builtin = @import("builtin");
const gate = @import("gate.zig");
const fast_core = @import("fast_core.zig");
const field = @import("field.zig");
const group = @import("group.zig");
const sign = @import("sign.zig");

const P256 = group.P256;
const StdEcdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const StdCurve = std.crypto.ecc.P256;

// Debug: each draw does a std deterministic keygen + std sign + two p256
// verifies -- measured ~21s for this test ALONE, isolated, over the
// campaign's 10s per-test budget (`gate-all-2026091{d,e}.log` show
// `p256`'s module lane running 4-9m under full-gate load; this and the
// sibling ECDSA test below are part of that total). ReleaseFast/
// ReleaseSafe/ReleaseSmall keep the full count.
const ecdsa_verify_iters: usize = if (builtin.mode == .debug) 80 else 200;

test "ECDSA: p256 verifies every std-produced signature, rejects tampering" {
    var seed: [StdEcdsa.KeyPair.seed_length]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0xEC_D5A_9256);
    const rand = prng.random();

    var i: usize = 0;
    while (i < ecdsa_verify_iters) : (i += 1) {
        rand.bytes(&seed);
        const kp = StdEcdsa.KeyPair.generateDeterministic(seed) catch continue;

        var msg: [40]u8 = undefined;
        rand.bytes(&msg);
        const sig = kp.sign(&msg, null) catch continue; // std deterministic nonce
        const sig_rs = sig.toBytes();
        const pk_sec1 = kp.public_key.toUncompressedSec1();

        // p256 must accept the genuine signature (both SEC1 encodings).
        try std.testing.expect(sign.ecdsaVerify(&pk_sec1, &msg, sig_rs));
        const pk_compressed = kp.public_key.p.toCompressedSec1();
        try std.testing.expect(sign.ecdsaVerify(&pk_compressed, &msg, sig_rs));

        // Tamper with one message byte → must reject.
        var bad_msg = msg;
        bad_msg[0] ^= 0x01;
        try std.testing.expect(!sign.ecdsaVerify(&pk_sec1, &bad_msg, sig_rs));

        // Tamper with one signature byte → must reject.
        var bad_sig = sig_rs;
        bad_sig[10] ^= 0x01;
        try std.testing.expect(!sign.ecdsaVerify(&pk_sec1, &msg, bad_sig));
    }
}

// Debug: measured ~16s for this test ALONE, isolated -- over the campaign's
// 10s per-test budget. `produced_min` below is scaled with it (was
// `> 150` at 200 draws, i.e. >75%; the degenerate-k skip rate does not
// depend on the draw count, so the same ratio applies at the smaller count).
const ecdsa_sign_iters: usize = if (builtin.mode == .debug) 100 else 200;
const ecdsa_sign_produced_min: usize = if (builtin.mode == .debug) 75 else 150;

test "ECDSA: p256-produced signatures verify under BOTH p256 and std" {
    var prng = std.Random.DefaultPrng.init(0x516E_9256);
    const rand = prng.random();

    var produced: usize = 0;
    var i: usize = 0;
    while (i < ecdsa_sign_iters) : (i += 1) {
        var sk: [32]u8 = undefined;
        var k: [32]u8 = undefined;
        var msg: [24]u8 = undefined;
        rand.bytes(&sk);
        rand.bytes(&k);
        rand.bytes(&msg);

        const sig = sign.ecdsaSign(&sk, &msg, &k) catch continue; // skip degenerate k
        produced += 1;

        // p256's own verifier accepts it.
        const pk = (P256.combMulBase(sk, .big) catch continue).toUncompressedSec1();
        try std.testing.expect(sign.ecdsaVerify(&pk, &msg, sig));

        // std's independent verifier accepts the SAME signature + key.
        const std_pk = try StdEcdsa.PublicKey.fromSec1(&pk);
        try StdEcdsa.Signature.fromBytes(sig).verify(&msg, std_pk);
    }
    // Sanity: the random nonces almost never degenerate; make sure we actually
    // exercised the sign path rather than skipping everything.
    try std.testing.expect(produced > ecdsa_sign_produced_min);
}

// ── gated Fable-core differentials (LIVE: both gates on; SKIP ≠ pass) ─────────

fn eqAffineStd(k: P256, s: StdCurve) !void {
    const ka = k.affineCoordinates();
    const sa = s.affineCoordinates();
    try std.testing.expectEqualSlices(u8, &sa.x.toBytes(.big), &ka.x.toBytes(.big));
    try std.testing.expectEqualSlices(u8, &sa.y.toBytes(.big), &ka.y.toBytes(.big));
}

test "GATED differential: fast_core.fieldMul/fieldSq == portable Solinas" {
    if (!gate.field_asm_implemented) return error.SkipZigTest; // core not filled (scaffold)
    if (!fast_core.supported) return error.SkipZigTest; // non-amd64 target

    var prng = std.Random.DefaultPrng.init(0xA5_F1E1D_92);
    const rand = prng.random();
    var i: usize = 0;
    while (i < 5000) : (i += 1) {
        var ab: [32]u8 = undefined;
        var bb: [32]u8 = undefined;
        rand.bytes(&ab);
        rand.bytes(&bb);
        const a = field.Fe.fromBytes(ab, .big) catch continue;
        const b = field.Fe.fromBytes(bb, .big) catch continue;

        const want_mul = field.mulPortable(a.limbs, b.limbs);
        var got_mul: [4]u64 = undefined;
        fast_core.fieldMul(&got_mul, &a.limbs, &b.limbs);
        try std.testing.expectEqualSlices(u64, &want_mul, &got_mul);

        const want_sq = field.sqPortable(a.limbs);
        var got_sq: [4]u64 = undefined;
        fast_core.fieldSq(&got_sq, &a.limbs);
        try std.testing.expectEqualSlices(u64, &want_sq, &got_sq);
    }
}

// The Montgomery field (what `Fe.mul`/`Fe.sq` run since 2026-10-10): the asm
// core vs the portable REDC, and BOTH vs a third, naive REDC written here from
// the textbook definition (`m = t mod 2^64`, `t = (t + m·p)/2^64`, four times,
// one subtract) — the portable REDC uses the `(p+1)/2^64` shortcut, so the two
// oracles do not share a derivation. Random draws plus the operand edges a
// carry-chain bug hits first.
fn redcNaive(t0: u512) [4]u64 {
    const p: u512 = field.field_order;
    var t = t0;
    inline for (0..4) |_| {
        const m: u512 = t & 0xFFFF_FFFF_FFFF_FFFF;
        t = (t + m * p) >> 64;
    }
    if (t >= p) t -= p;
    const v: u256 = @intCast(t);
    return .{ @truncate(v), @truncate(v >> 64), @truncate(v >> 128), @truncate(v >> 192) };
}

fn limbsOf(v: u256) [4]u64 {
    return .{ @truncate(v), @truncate(v >> 64), @truncate(v >> 128), @truncate(v >> 192) };
}

fn u256Of(l: [4]u64) u256 {
    return @as(u256, l[0]) | (@as(u256, l[1]) << 64) | (@as(u256, l[2]) << 128) | (@as(u256, l[3]) << 192);
}

test "GATED differential: fast_core.montMul/montSq == portable REDC == naive REDC" {
    const p = field.field_order;
    const edges = [_]u256{
        0,             1,              2,             p - 1,          p - 2,
        p >> 1,        (p >> 1) + 1,   (1 << 64) - 1, 1 << 64,        (1 << 96) - 1,
        1 << 192,      (1 << 224) - 1, (1 << 255),    (1 << 255) - 1, 0xFFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000 % p,
        p - (1 << 64),
    };
    const asm_on = gate.field_asm_implemented and fast_core.supported;
    var prng = std.Random.DefaultPrng.init(0x3A0E_7256);
    const rand = prng.random();
    var i: usize = 0;
    while (i < 20_000 + edges.len * edges.len) : (i += 1) {
        const av: u256, const bv: u256 = if (i < edges.len * edges.len)
            .{ edges[i % edges.len], edges[i / edges.len] }
        else
            .{ rand.int(u256) % p, rand.int(u256) % p };
        const a = limbsOf(av);
        const b = limbsOf(bv);
        const want_mul = redcNaive(@as(u512, av) * bv);
        const want_sq = redcNaive(@as(u512, av) * av);
        try std.testing.expectEqualSlices(u64, &want_mul, &field.montMulPortable(a, b));
        try std.testing.expectEqualSlices(u64, &want_sq, &field.montSqPortable(a));
        if (asm_on) {
            var got: [4]u64 = undefined;
            fast_core.montMul(&got, &a, &b);
            try std.testing.expectEqualSlices(u64, &want_mul, &got);
            fast_core.montSq(&got, &a);
            try std.testing.expectEqualSlices(u64, &want_sq, &got);
        }
    }
    // The representation itself: `Fe` stores `x·2^256 mod p`.
    const x: u256 = 0x1234_5678_9ABC_DEF0_0FED_CBA9_8765_4321_1122_3344_5566_7788_99AA_BBCC_DDEE_FF00 % p;
    var xb: [32]u8 = undefined;
    std.mem.writeInt(u256, &xb, x, .big);
    const fe = try field.Fe.fromBytes(xb, .big);
    try std.testing.expectEqual(@as(u256, @truncate((@as(u512, x) << 256) % p)), u256Of(fe.limbs));
    try std.testing.expectEqual(x, fe.toInt());
    // `toInt`/`toBytes` use a scalar REDC (`fromMontLimbs`), not the asm core:
    // pin it to the naive REDC on the edges and random limbs.
    for (edges) |ev| {
        const e = field.Fe{ .limbs = limbsOf(ev) };
        try std.testing.expectEqual(u256Of(redcNaive(ev)), e.toInt());
        var eb: [32]u8 = undefined;
        std.mem.writeInt(u256, &eb, u256Of(redcNaive(ev)), .little);
        try std.testing.expectEqualSlices(u8, &eb, &e.toBytes(.little));
    }
    for (0..2000) |_| {
        const v = rand.int(u256) % p;
        try std.testing.expectEqual(u256Of(redcNaive(v)), (field.Fe{ .limbs = limbsOf(v) }).toInt());
    }
    try std.testing.expectEqual(@as(u256, @truncate((@as(u512, 1) << 256) % p)), u256Of(field.Fe.one.limbs));
}

// Debug: this is the single heaviest test in the module -- each draw calls
// std's unoptimized Debug `basePoint.mul` (plain double-and-add, no comb
// table there) on top of the module's own comb + portable-ladder paths.
// Measured ~95s for this test ALONE, isolated (`scripts/modtest p256
// -Dtest-filter="combMulBaseFast(k)"`), which is exactly why the full gate's
// per-test 3-minute timeout also hit `p256` (same shape as the sibling
// `group.zig` differential above and the k256 `oracle_test.comb` fix,
// `14b2e983`). ReleaseFast/ReleaseSafe/ReleaseSmall keep the full count.
const comb_fast_std_iters: usize = if (builtin.mode == .debug) 150 else 2000;

test "GATED differential: group.combMulBaseFast(k)·G == portable ladder + std" {
    if (!gate.fast_scalarmul_implemented) return error.SkipZigTest; // core not filled (scaffold)

    var prng = std.Random.DefaultPrng.init(0xC0FB_9256);
    const rand = prng.random();
    var i: usize = 0;
    while (i < comb_fast_std_iters) : (i += 1) {
        var kb: [32]u8 = undefined;
        rand.bytes(&kb);
        if (P256.combMulBaseFast(kb, .big)) |kp| {
            const want = try P256.basePoint.mulDoubleAddCt(kb, .big);
            try std.testing.expect(want.equivalent(kp));
            const sp = try StdCurve.basePoint.mul(kb, .big);
            try eqAffineStd(kp, sp);
        } else |_| {
            try std.testing.expectError(error.IdentityElement, P256.basePoint.mulDoubleAddCt(kb, .big));
        }
    }
}

// Debug: 12.8 s for 500 draws isolated, nearly all of it std's unoptimized
// Debug `basePoint.mul` (the same cost the differential above was scaled
// for). The property is a RATE -- a table with one window dropped must
// disagree on ~15/16 of scalars -- and a rate needs a sample, not 500 of
// them: 60 draws at the same >80% threshold (48; expected ~56, fixed PRNG
// seed, so deterministic) still fail on a harness that could not see the
// corruption. ReleaseFast/ReleaseSafe/ReleaseSmall keep 500.
const comb_control_iters: usize = if (builtin.mode == .debug) 60 else 500;
const comb_control_min_disagree: usize = comb_control_iters * 4 / 5;

test "comb positive control: a corrupted table DISAGREES with std (harness has teeth)" {
    if (!gate.fast_scalarmul_implemented) return error.SkipZigTest; // core not filled

    // Corrupt a whole window (window 10 → every tooth = G itself, a valid
    // affine point in the wrong place), i.e. digit 10 contributes ±G instead
    // of ±m·2^60·G no matter its value. Any scalar with a nonzero digit-10
    // (~63/64 of them) then yields the wrong point — so this must diverge
    // from std on the large majority of inputs. Proves the comb differential
    // would catch a wrong-table comb. (The table is affine now, so "identity"
    // is not an expressible corruption; a misplaced point is the realistic one.)
    var bad = group.base_table;
    for (&bad[10]) |*e| e.* = group.base_table[0][0];

    var prng = std.Random.DefaultPrng.init(0xBADC_0FFE_9256);
    const rand = prng.random();
    var disagreements: usize = 0;
    var i: usize = 0;
    while (i < comb_control_iters) : (i += 1) {
        var kb: [32]u8 = undefined;
        rand.bytes(&kb);
        const sp = StdCurve.basePoint.mul(kb, .big) catch continue;
        const kp = P256.combMulBaseFastWithTable(&bad, kb, .big) catch continue;
        const ka = kp.affineCoordinates();
        const sa = sp.affineCoordinates();
        if (!std.mem.eql(u8, &ka.x.toBytes(.big), &sa.x.toBytes(.big))) disagreements += 1;
    }
    try std.testing.expect(disagreements > comb_control_min_disagree);
}

test "GATED differential: group.mulCtWindowed == portable CT ladder" {
    if (!gate.fast_scalarmul_implemented) return error.SkipZigTest; // core not filled (scaffold)

    var prng = std.Random.DefaultPrng.init(0x61F_9256A2);
    const rand = prng.random();
    var i: usize = 0;
    while (i < 500) : (i += 1) {
        var kb: [32]u8 = undefined;
        var sb: [32]u8 = undefined;
        rand.bytes(&kb);
        rand.bytes(&sb);
        const p = P256.combMulBase(kb, .big) catch continue;
        const want = p.mulDoubleAddCt(sb, .big) catch continue;
        const got = P256.mulCtWindowed(p, sb, .big) catch continue;
        try std.testing.expect(want.equivalent(got));
    }
}

// The recoding/identity edges of the w = 5 Jacobian-doubling core (2026-10-10):
// leading zero windows (the accumulator sits in the identity across several
// projective↔Jacobian conversions), every-digit-negative patterns (the carry
// ripples through all 52 windows), the top window's carry-in, and the scalars
// that reduce to the identity. Outcome (point or `IdentityElement`) must match
// the ladder exactly.
test "GATED differential: mulCtWindowed edge scalars == portable CT ladder" {
    if (!gate.fast_scalarmul_implemented) return error.SkipZigTest;
    const n: u256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    const edges = [_]u256{
        0,                     1,                          2,                                                                  3,                                                                  15,
        16,                    17,                         31,                                                                 32,                                                                 33,
        1 << 5,                (1 << 10) - 1,              1 << 250,                                                           (1 << 255),                                                         (1 << 255) - 1,
        (1 << 255) + 16,       n - 1,                      n - 2,                                                              n,                                                                  n + 1,
        std.math.maxInt(u256), std.math.maxInt(u256) - 16, 0x8421084210842108421084210842108421084210842108421084210842108421, 0xF7BDEF7BDEF7BDEF7BDEF7BDEF7BDEF7BDEF7BDEF7BDEF7BDEF7BDEF7BDEF7BD, 0x1084210842108421084210842108421084210842108421084210842108421084,
    };
    const bases = [_]P256{ P256.basePoint.dbl(), P256.basePoint.dbl().add(P256.basePoint) };
    for (bases) |p| {
        for (edges) |e| {
            var sb: [32]u8 = undefined;
            std.mem.writeInt(u256, &sb, e, .big);
            const want = p.mulDoubleAddCt(sb, .big);
            const got = P256.mulCtWindowed(p, sb, .big);
            if (want) |w| {
                try std.testing.expect(w.equivalent(try got));
            } else |err| {
                try std.testing.expectError(err, got);
            }
        }
    }
}

// s2n-bignum's aarch64 `p256_montjscalarmul` (SPEC.md § s2n-bignum on aarch64):
// the same edges as the windowed core (s2n reduces the scalar mod n and negates
// it past n/2 itself, so n − 1, n, n + 1 and 2^256 − 1 are its own edges), a
// point with Z ≠ 1 (the projective → Jacobian entry and the way back), the
// identity, and random points and scalars; `mul` must dispatch to it for a
// point other than G. Outcome (point or `IdentityElement`) must match the ladder.
test "s2n aarch64: mulCtS2n == portable CT ladder on edge and random scalars, Z != 1, identity" {
    if (!group.s2n_arm64_active) return error.SkipZigTest;
    const n: u256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    const edges = [_]u256{
        0,                     1,                          2,                                                                  3,               15,          16,    17,    31, 32,    33,
        (1 << 255),            (1 << 255) - 1,             (n - 1) / 2,                                                        (n - 1) / 2 + 1, (n + 1) / 2, n - 1, n - 2, n,  n + 1, n + 2,
        std.math.maxInt(u256), std.math.maxInt(u256) - 16, 0x8421084210842108421084210842108421084210842108421084210842108421,
    };
    const g2 = P256.basePoint.dbl();
    // Z != 1: an RCB sum keeps a projective Z; checked below that it is not 1.
    const g3 = g2.add(P256.basePoint);
    try std.testing.expect(!g3.z.equivalent(field.Fe.one));
    const bases = [_]P256{ g2, g3 };
    for (bases) |p| {
        for (edges) |e| {
            var sb: [32]u8 = undefined;
            inline for (.{ std.builtin.Endian.big, std.builtin.Endian.little }) |endian| {
                std.mem.writeInt(u256, &sb, e, endian);
                const want = p.mulDoubleAddCt(sb, endian);
                const got = P256.mulCtS2n(p, sb, endian);
                const via_mul = p.mul(sb, endian);
                if (want) |w| {
                    try std.testing.expect(w.equivalent(try got));
                    try std.testing.expect(w.equivalent(try via_mul));
                } else |err| {
                    try std.testing.expectError(err, got);
                    try std.testing.expectError(err, via_mul);
                }
            }
        }
    }
    var one: [32]u8 = @splat(0);
    one[31] = 1;
    try std.testing.expectError(error.IdentityElement, P256.mulCtS2n(P256.identityElement, one, .big));

    var prng = std.Random.DefaultPrng.init(0x52E_9256_A64);
    const rand = prng.random();
    for (0..200) |_| {
        var kb: [32]u8 = undefined;
        var sb: [32]u8 = undefined;
        rand.bytes(&kb);
        rand.bytes(&sb);
        const p = (P256.combMulBase(kb, .big) catch continue).add(P256.basePoint);
        const want = p.mulDoubleAddCt(sb, .big) catch continue;
        try std.testing.expect(want.equivalent(try P256.mulCtS2n(p, sb, .big)));
    }
}

// Debug: 6.5 s for 256 draws isolated, again std's Debug `basePoint.mul`.
// Only claim 2 below (the redirect changes no answer) is sampled; claims 1
// and 3 are asserted unconditionally in every mode, and claim 3 is what a
// deleted redirect breaks. 40 draws in Debug still put the
// module's `mul`, its comb and std on the same random points;
// ReleaseFast/ReleaseSafe/ReleaseSmall keep 256.
const redirect_std_iters: usize = if (builtin.mode == .debug) 40 else 256;

test "basePoint.mul takes the comb redirect, and the redirect changes no answer" {
    // Two separate claims, and it is worth being precise about which is which
    // because the first attempt at this test checked only the second and
    // reported success while the redirect was deleted.
    //
    // The redirect exists because `std.crypto.sign.ecdsa.Ecdsa.sign` computes
    // its `R` as `Curve.basePoint.mul(k, .big)`. Before it, the fixed-base
    // comb -- this module's headline optimisation, ~4x the variable-base path
    // -- had NO call site on the signing path, so every signature took the
    // slow road.
    //
    // 1. The predicate that chooses. Both branches of `mul` return identical
    //    points by construction, so no assertion on a result can distinguish
    //    them. ⚠ This claim alone does NOT catch a deleted redirect: the
    //    predicate still answers correctly with nothing calling it, which is
    //    how the test passed with the redirect line removed until 2026-09-18.
    //    Claim 3 below watches the redirect itself.
    try std.testing.expect(group.P256.isBasePointRepr(group.P256.basePoint));
    try std.testing.expect(!group.P256.isBasePointRepr(group.P256.basePoint.dbl()));
    try std.testing.expect(!group.P256.isBasePointRepr(group.P256.identityElement));
    // A point equal to G but in another projective representation is allowed
    // to miss the redirect -- it must not be *claimed*, because the comb table
    // belongs to this exact representation.
    const g_scaled = blk: {
        const two = try group.P256.Fe.fromInt(2);
        break :blk group.P256{
            .x = group.P256.basePoint.x.mul(two).mul(two),
            .y = group.P256.basePoint.y.mul(two).mul(two).mul(two),
            .z = group.P256.basePoint.z.mul(two),
        };
    };
    try std.testing.expect(!group.P256.isBasePointRepr(g_scaled));

    // 2. The consequence: taking the redirect must not change what comes back,
    //    against the comb (so the two agree) and against std (so both are
    //    right). A shared mistake between this module's two paths cannot pass
    //    the std leg.
    var prng = std.Random.DefaultPrng.init(0x9E37_79B9_7F4A_7C15);
    const rand = prng.random();

    var i: usize = 0;
    while (i < redirect_std_iters) : (i += 1) {
        var s: [32]u8 = undefined;
        rand.bytes(&s);
        s[0] &= 0x7f; // stay inside the group order for both implementations

        const via_mul = group.P256.basePoint.mul(s, .big) catch continue;
        const via_comb = try group.P256.combMulBase(s, .big);
        const via_std = try std.crypto.ecc.P256.basePoint.mul(s, .big);

        const a = via_mul.affineCoordinates();
        const b = via_comb.affineCoordinates();
        const c = via_std.affineCoordinates();

        try std.testing.expectEqualSlices(u8, &b.x.toBytes(.big), &a.x.toBytes(.big));
        try std.testing.expectEqualSlices(u8, &b.y.toBytes(.big), &a.y.toBytes(.big));
        try std.testing.expectEqualSlices(u8, &c.x.toBytes(.big), &a.x.toBytes(.big));
        try std.testing.expectEqualSlices(u8, &c.y.toBytes(.big), &a.y.toBytes(.big));
    }

    // 3. The redirect itself, through the counter `combMulBase` keeps in test
    //    builds: `basePoint.mul` runs the comb once, a point that is not G
    //    does not, and ECDSA signing -- the caller the redirect exists for --
    //    reaches it.
    group.comb_calls_for_testing = 0;
    _ = try group.P256.basePoint.mul(@as([32]u8, @splat(7)), .big);
    try std.testing.expectEqual(@as(usize, 1), group.comb_calls_for_testing);
    _ = try group.P256.basePoint.dbl().mul(@as([32]u8, @splat(7)), .big);
    try std.testing.expectEqual(@as(usize, 1), group.comb_calls_for_testing);
    const kp = try sign.EcdsaP256Sha256.KeyPair.generateDeterministic(@as([StdEcdsa.KeyPair.seed_length]u8, @splat(0x37)));
    group.comb_calls_for_testing = 0;
    _ = try kp.sign("redirect", null);
    try std.testing.expect(group.comb_calls_for_testing >= 1);

    // And a point that is not G must still be multiplied the ordinary way:
    // the comb table is G's alone, so answering with it here would be wrong
    // rather than merely fast.
    const other = try group.P256.basePoint.dbl().mul(@as([32]u8, @splat(3)), .big);
    const other_ref = try std.crypto.ecc.P256.basePoint.dbl().mul(@as([32]u8, @splat(3)), .big);
    try std.testing.expectEqualSlices(
        u8,
        &other_ref.affineCoordinates().x.toBytes(.big),
        &other.affineCoordinates().x.toBytes(.big),
    );
}
