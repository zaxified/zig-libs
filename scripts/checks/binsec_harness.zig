// SPDX-License-Identifier: MIT

//! The functions `binsec.sh` analyses, each a call without arguments over the
//! globals below. BINSEC marks `secret` as secret and `public` as unknown but
//! public, so a verdict holds for every value of both at these lengths. The
//! `neg_` functions leak on purpose, one per kind of leak: a run that calls one
//! of them secure proves nothing.

const std = @import("std");
const aesct = @import("aesct");
const b64ct = @import("b64ct");
const bech32 = @import("bech32");
const bls12_381 = @import("bls12_381");
const bn254 = @import("bn254");
const chachapoly = @import("chachapoly");
const ed448 = @import("ed448");
const falcon = @import("falcon");
const hqc = @import("hqc");
const mlkem_poly = @import("mlkem_poly");
const otp = @import("otp");

export var secret: [512]u8 = @splat(1);
export var public: [64]u8 = @splat(2);
export var out: [1024]u8 align(64) = @splat(0);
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

/// The inversions of `computePublic`. No coefficient is zero: a zero ends the
/// loop, a rejection the caller sees.
export fn falcon_div4() void {
    const Ring = falcon.poly.Ring(2);
    var f: Ring.Poly = undefined;
    var g: Ring.Poly = undefined;
    for (&f, &g, 0..) |*x, *y, i| {
        x.* = @as(u16, secret[i]) + 1;
        y.* = secret[16 + i];
    }
    Ring.pointwiseDiv(&f, &g) catch {};
    out[0..8].* = @bitCast(f);
}

/// Coefficients in [0, q), which compression requires.
fn secretPoly(p: *mlkem_poly.Poly) void {
    for (p.coeffs(), 0..) |*c, i| {
        const x: i16 = @intCast(std.mem.readInt(u16, secret[2 * i ..][0..2], .little) & 0xfff);
        const y = x - 3329;
        c.* = y + ((y >> 15) & 3329);
    }
}

/// The ciphertext compression where KyberSlash was.
export fn mlkem_compress() void {
    var p: mlkem_poly.Poly = undefined;
    secretPoly(&p);
    p.compress(4, out[0..128]);
    p.compress(5, out[128..288]);
    p.compress(10, out[288..608]);
    p.compress(11, out[608..960]);
}

export fn mlkem_to_msg() void {
    var p: mlkem_poly.Poly = undefined;
    secretPoly(&p);
    p.toMsg(out[0..32]);
}

export fn mlkem_from_msg() void {
    mlkem_poly.Poly.fromMsg(@ptrCast(&out), secret[0..32]);
}

export fn mlkem_cbd() void {
    mlkem_poly.Poly.cbd(@ptrCast(&out), 2, secret[0..128]);
    mlkem_poly.Poly.cbd(@ptrCast(out[512..]), 3, secret[128..320]);
}

/// `public` makes the number of digits a run-time value: with a constant one
/// ReleaseFast has no division to find.
export fn hotp() void {
    const digits: u5 = if (public[0] & 1 == 1) 6 else 8;
    _ = otp.hotpFmt(.sha1, secret[0..20], 7, digits, &out) catch {};
}

export fn otp_digits() void {
    const code = std.mem.readInt(u32, secret[0..4], .little) & 0x7ff_ffff;
    _ = otp.fmtCode(code, 9, out[0..9]) catch {};
}

export fn base58_encode() void {
    _ = bech32.base58.encodeSecret(secret[0..8], &out) catch {};
}

/// The selects of a scalar multiplication: the compiler has turned such a mask
/// back into a jump before (bn254 and bls12_381 `ctSelect`).
fn select(comptime Fe: type) void {
    const n = @sizeOf(@FieldType(Fe, "limbs"));
    const a: Fe = .{ .limbs = @bitCast(secret[64..][0..n].*) };
    const b: Fe = .{ .limbs = @bitCast(secret[192..][0..n].*) };
    const r = Fe.ctSelect(secret[0] & 1 == 1, a, b);
    out[0..n].* = @bitCast(r.limbs);
}

export fn bn254_select() void {
    select(bn254.fp.Fp);
}

export fn bls12_381_select() void {
    select(bls12_381.fp.Fp);
}

export fn ed448_select() void {
    select(ed448.field.Fe);
}

pub fn main() void {
    // Reached through volatile pointers: no call is inlined or dropped.
    inline for (.{
        &neg_branch,
        &neg_index,
        &neg_division,
        &timing_safe_eql,
        &b64_encode,
        &aes128_expand_key,
        &chacha20poly1305_seal,
        &gf256_mul,
        &gf256_inverse,
        &falcon_ntt16,
        &falcon_div4,
        &mlkem_compress,
        &mlkem_to_msg,
        &mlkem_from_msg,
        &mlkem_cbd,
        &hotp,
        &otp_digits,
        &base58_encode,
        &bn254_select,
        &bls12_381_select,
        &ed448_select,
    }) |f| {
        const p: *const volatile *const fn () callconv(.c) void = &@as(*const fn () callconv(.c) void, f);
        p.*();
    }
}
