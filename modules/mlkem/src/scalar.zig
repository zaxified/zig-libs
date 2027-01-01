// SPDX-License-Identifier: MIT
//! The ring arithmetic of `poly.zig` one coefficient at a time, for targets
//! without vector registers. There LLVM expands every 16-lane operation of
//! the vector code into scalar instructions, unrolled: on MIPS32 that was
//! about 540 KB of code for what these loops do in a few.
//!
//! **Layout.** Plain FIPS 203 order in both domains (the vector code keeps
//! its NTT domain deinterleaved), so the conversions at the encoding boundary
//! are nothing. Montgomery and Barrett steps are the vector code's formulas
//! on one lane: the same inputs give the same representatives, not only the
//! same residues. Constant-time the same way: no branch and no memory index
//! depends on a coefficient.

const std = @import("std");
const poly = @import("poly.zig");

const q = poly.q;
const zetas = &poly.zetas;
const Coeffs = [256]i16;

fn mulhi(a: i16, b: i16) i16 {
    return @truncate((@as(i32, a) * b) >> 16);
}

/// Montgomery product a·b·2^-16 mod q. Needs |a·b| < q·2^15; returns |r| < q.
fn fqmul(a: i16, b: i16) i16 {
    return mulhi(a, b) -% mulhi(a *% (b *% poly.qinv), q);
}

/// Any i16 to a representative in [0, q].
fn barrett(a: i16) i16 {
    return a -% (mulhi(a, poly.barrett_v) >> 10) *% q;
}

pub fn add(r: *Coeffs, a: *const Coeffs, b: *const Coeffs) void {
    for (r, a, b) |*x, y, z| x.* = y +% z;
}

pub fn sub(r: *Coeffs, a: *const Coeffs, b: *const Coeffs) void {
    for (r, a, b) |*x, y, z| x.* = y -% z;
}

/// `Poly.reduce`.
pub fn reduce(p: *Coeffs) void {
    for (p) |*x| x.* = barrett(x.*);
}

/// `Poly.normalize`.
pub fn normalize(p: *Coeffs) void {
    for (p) |*x| {
        const t = barrett(x.*) -% q;
        x.* = t +% ((t >> 15) & q);
    }
}

/// Multiply by c·2^-16; |c| < q, |r| < q.
pub fn scale(p: *Coeffs, c: i16) void {
    for (p) |*x| x.* = fqmul(x.*, c);
}

/// `Poly.ntt` (FIPS 203 Algorithm 9). Input |a| < q; output in [0, q].
pub fn ntt(p: *Coeffs) void {
    var k: usize = 1;
    var len: usize = 128;
    while (len >= 2) : (len >>= 1) {
        var start: usize = 0;
        while (start < 256) : (start += 2 * len) {
            const z = zetas[k];
            k += 1;
            for (p[start..][0..len], p[start + len ..][0..len]) |*a, *b| {
                const t = fqmul(b.*, z);
                b.* = a.* -% t;
                a.* = a.* +% t;
            }
        }
    }
    reduce(p);
}

/// `Poly.invNtt` (FIPS 203 Algorithm 10), times R. Input |a| ≤ q; output |r| < q.
pub fn invNtt(p: *Coeffs) void {
    var k: usize = 127;
    var len: usize = 2;
    while (len <= 128) : (len <<= 1) {
        var start: usize = 0;
        while (start < 256) : (start += 2 * len) {
            const z = zetas[k];
            k -= 1;
            for (p[start..][0..len], p[start + len ..][0..len]) |*a, *b| {
                const t = a.*;
                a.* = barrett(t +% b.*);
                b.* = fqmul(b.* -% t, z);
            }
        }
    }
    scale(p, poly.f_inv);
}

/// `Poly.baseMulAcc` (FIPS 203 Algorithm 11, times R^-1).
pub fn baseMulAcc(r: *Coeffs, a: *const Coeffs, b: *const Coeffs) void {
    for (0..64) |i| {
        const z = zetas[64 + i];
        pairMulAcc(r[4 * i ..][0..2], a[4 * i ..][0..2], b[4 * i ..][0..2], z);
        pairMulAcc(r[4 * i + 2 ..][0..2], a[4 * i + 2 ..][0..2], b[4 * i + 2 ..][0..2], -z);
    }
}

/// r += a·b in Z_q[X]/(X^2 − z), times R^-1 (FIPS 203 Algorithm 12).
fn pairMulAcc(r: *[2]i16, a: *const [2]i16, b: *const [2]i16, z: i16) void {
    r[0] +%= fqmul(fqmul(a[1], b[1]), z) +% fqmul(a[0], b[0]);
    r[1] +%= fqmul(a[0], b[1]) +% fqmul(a[1], b[0]);
}
