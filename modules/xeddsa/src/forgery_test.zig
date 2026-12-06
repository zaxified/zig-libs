// SPDX-License-Identifier: MIT
//! Mutation-audit tests (2026-12-06): signatures built WITHOUT this module's
//! signer, from the XEdDSA spec's equations over std's Edwards25519, that
//! differ from the valid ones in exactly one place the verifier must catch.
//! A signer that knows the secret scalar can make `R_check` equal `R` in all
//! but one byte of its encoding (pick `R'`, derive `h'` from it, solve for
//! `s`), so a verifier comparing fewer than 32 bytes of `R` accepts it.

const std = @import("std");
const xeddsa = @import("root.zig");
const shim = @import("test_shim.zig");
const Edwards25519 = std.crypto.ecc.Edwards25519;
const scalar = Edwards25519.scalar;
const Sha512 = std.crypto.hash.sha2.Sha512;
const X25519 = std.crypto.dh.X25519;

const Keys = struct { a: scalar.CompressedScalar, a_enc: [32]u8, natural_sign: u8 };

/// Spec `calculate_key_pair` (forced sign 0) when `force0`, else the natural pair.
fn keys(seed: [32]u8, force0: bool) !Keys {
    var t = seed;
    scalar.clamp(&t);
    const k = scalar.reduce(t);
    var a_enc = (try Edwards25519.basePoint.mul(k)).toBytes();
    const sign: u8 = a_enc[31] >> 7;
    if (!force0 or sign == 0) return .{ .a = k, .a_enc = a_enc, .natural_sign = sign };
    a_enc[31] &= 0x7f;
    return .{ .a = scalar.neg(k), .a_enc = a_enc, .natural_sign = sign };
}

fn seedOf(i: u8) [32]u8 {
    var h: [64]u8 = undefined;
    Sha512.hash(&[_]u8{ 'f', 'o', 'r', 'g', 'e', i }, &h, .{});
    return h[0..32].*;
}

/// `R' || s` with `R'` = encoding of `r*B` XOR `flip`, `s = r + H(R'||A||M)*a`.
fn forge(kp: Keys, msg: []const u8, r_seed: u8, flip: [32]u8) [64]u8 {
    var rh: [64]u8 = undefined;
    Sha512.hash(&[_]u8{ 'n', 'o', 'n', 'c', 'e', r_seed }, &rh, .{});
    const r = scalar.reduce64(rh);
    var r_enc = (Edwards25519.basePoint.mul(r) catch unreachable).toBytes();
    for (&r_enc, flip) |*b, f| b.* ^= f;
    var st = Sha512.init(.{});
    st.update(&r_enc);
    st.update(&kp.a_enc);
    st.update(msg);
    var h64: [64]u8 = undefined;
    st.final(&h64);
    var sig: [64]u8 = undefined;
    sig[0..32].* = r_enc;
    sig[32..64].* = scalar.mulAdd(scalar.reduce64(h64), kp.a, r);
    return sig;
}

test "verify compares all 32 bytes of R: a signature whose R differs from R_check in one byte or bit is refused" {
    const msg = "R is compared in full";
    var seen = [2]bool{ false, false };
    for (0..6) |si| {
        const seed = seedOf(@intCast(si));
        const pub_u = X25519.recoverPublicKey(seed);
        for ([2]bool{ true, false }) |spec| {
            const kp = try keys(seed, spec);
            seen[kp.natural_sign] = true;
            // control: the construction itself yields a valid signature
            var ctl = forge(kp, msg, 1, @splat(0));
            if (spec) {
                try std.testing.expect(xeddsa.verify(pub_u, msg, ctl));
            } else {
                ctl[63] |= kp.natural_sign << 7;
                try std.testing.expect(xeddsa.libsignal.verify(pub_u, msg, ctl));
            }
            for (0..32) |byte| {
                for ([_]u8{ 0x01, 0x80 }) |bit| {
                    var flip: [32]u8 = @splat(0);
                    flip[byte] = bit;
                    var sig = forge(kp, msg, 1, flip);
                    if (spec) {
                        try std.testing.expect(!xeddsa.verify(pub_u, msg, sig));
                    } else {
                        sig[63] |= kp.natural_sign << 7;
                        try std.testing.expect(!xeddsa.libsignal.verify(pub_u, msg, sig));
                    }
                }
            }
        }
    }
    try std.testing.expect(seen[0] and seen[1]);
}

test "libsignal.verify refuses s + L (non-canonical s), with the sign bit set and clear" {
    const msg = "libsignal s + L";
    var seen = [2]bool{ false, false };
    for (0..8) |si| {
        const seed = seedOf(@intCast(si));
        const pub_u = X25519.recoverPublicKey(seed);
        const sig = shim.xeddsa.libsignal.sign(seed, msg, @splat(3));
        try std.testing.expect(xeddsa.libsignal.verify(pub_u, msg, sig));
        const sign_bit = sig[63] >> 7;
        seen[sign_bit] = true;
        var s_bytes = sig[32..64].*;
        s_bytes[31] &= 0x7f;
        var bad = sig;
        std.mem.writeInt(u256, bad[32..64], std.mem.readInt(u256, &s_bytes, .little) + scalar.field_order, .little);
        bad[63] |= sign_bit << 7;
        try std.testing.expect(!xeddsa.libsignal.verify(pub_u, msg, bad));
    }
    try std.testing.expect(seen[0] and seen[1]);
}

test "edwardsFromMontgomery and verify refuse a u whose bit 255 is set, whatever the low bits" {
    const seed = seedOf(0);
    var u = X25519.recoverPublicKey(seed);
    const sig = shim.xeddsa.sign(seed, "m", @splat(5));
    try std.testing.expect(xeddsa.verify(u, "m", sig));
    _ = try xeddsa.edwardsFromMontgomery(u);
    u[31] |= 0x80; // u + 2^255 is the same field element after masking; refused anyway
    try std.testing.expectError(error.InvalidPublicKey, xeddsa.edwardsFromMontgomery(u));
    try std.testing.expect(!xeddsa.verify(u, "m", sig));
    try std.testing.expect(!xeddsa.libsignal.verify(u, "m", sig));
}
