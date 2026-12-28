// SPDX-License-Identifier: MIT

//! The functions `binsec.sh` analyses, each a call without arguments over the
//! globals below. BINSEC marks `secret` as secret and `public` as unknown but
//! public, so a verdict holds for every value of both at these lengths. The
//! `neg_` functions leak on purpose, one per kind of leak: a run that calls one
//! of them secure proves nothing.

const std = @import("std");
const aesct = @import("aesct");
const b64ct = @import("b64ct");
const chachapoly = @import("chachapoly");
const falcon = @import("falcon");
const hqc = @import("hqc");

export var secret: [64]u8 = @splat(1);
export var public: [64]u8 = @splat(2);
export var out: [512]u8 align(64) = @splat(0);
export var table: [256]u8 = @splat(7);

export fn neg_branch() void {
    out[0] = @intFromBool(std.mem.eql(u8, secret[0..32], public[0..32]));
}

export fn neg_index() void {
    out[0] = table[secret[0]];
}

export fn neg_division() void {
    out[0] = secret[0] / (public[0] | 1);
}

export fn timing_safe_eql() void {
    out[0] = @intFromBool(std.crypto.timing_safe.eql([32]u8, secret[0..32].*, public[0..32].*));
}

export fn b64_encode() void {
    _ = b64ct.standard.encode(&out, secret[0..32]);
}

export fn aes128_expand_key() void {
    aesct.expandKey(4, @ptrCast(@alignCast(&out)), secret[0..16]);
}

export fn chacha20poly1305_seal() void {
    chachapoly.ChaCha20Poly1305.encryptInto(out[0..32], out[64..80], secret[32..64], public[0..12], public[16..28].*, secret[0..32]);
}

export fn gf256_mul() void {
    out[0] = hqc.gf256.mul(secret[0], secret[1]);
}

export fn gf256_inverse() void {
    out[0] = hqc.gf256.inverse(secret[0]);
}

/// Falcon's NTT and pointwise product at degree 16: the arithmetic of
/// `computePublic` at a size the analysis can hold.
export fn falcon_ntt16() void {
    const Ring = falcon.poly.Ring(4);
    var small: [2][16]i8 = undefined;
    for (&small, 0..) |*s, k| {
        for (s, secret[16 * k ..][0..16]) |*c, b| c.* = @as(i8, @intCast(b & 63)) - 32;
    }
    var f: Ring.Poly = undefined;
    var g: Ring.Poly = undefined;
    Ring.fromSmall(&f, &small[0]);
    Ring.fromSmall(&g, &small[1]);
    Ring.ntt(&f);
    Ring.ntt(&g);
    Ring.pointwiseMul(&f, &g);
    Ring.intt(&f);
    @memcpy(out[0..32], std.mem.asBytes(&f)[0..32]);
}

pub fn main() void {
    // Reached through volatile pointers: no call is inlined or dropped.
    inline for (.{
        &neg_branch,        &neg_index,             &neg_division, &timing_safe_eql, &b64_encode,
        &aes128_expand_key, &chacha20poly1305_seal, &gf256_mul,    &gf256_inverse,   &falcon_ntt16,
    }) |f| {
        const p: *const volatile *const fn () callconv(.c) void = &@as(*const fn () callconv(.c) void, f);
        p.*();
    }
}
