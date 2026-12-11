// SPDX-License-Identifier: MIT
//! RFC 9380 hashing to the NIST curves, the part of the P256-SHA256 /
//! P384-SHA384 / P521-SHA512 ciphersuites (RFC 9497 §4.3-§4.5) that neither
//! `std` nor the `p256`/`p384`/`p521` siblings provide:
//!
//!   - `expandMessageXmd` — §5.3.1 over any std SHA-2 hash, any `ell` up to
//!     255 (`sha2.expandMessageXmd`, re-exported);
//!   - `expandMessageXof` — §5.3.2 over SHAKE256 (decaf448-SHAKE256);
//!   - `Nist(...)` — `hash_to_field` (§5.2, `m = 1`), the simplified SWU map
//!     (§6.6.2) with `sqrt_ratio` for `q = 3 (mod 4)` (Appendix F.2.1.2),
//!     and `hash_to_curve` (§3, `_RO_`: two field elements, two maps, one
//!     addition; `h_eff = 1`, so no cofactor clearing).
//!
//! Built only on the siblings' public `Fe` API (`add`/`sub`/`mul`/`sq`/
//! `invert`/`cMov`/`equivalent`/`isOdd`/`fromBytes`/`fromInt`), so no
//! sibling is edited. Validated against RFC 9380 Appendix J.1.1/J.2.1/J.3.1
//! (every `u[0]`/`u[1]`, `Q0`/`Q1` and `P` of all five messages per curve)
//! and Appendix K.1/K.3 (`h2c_test.zig`).
//!
//! Constant time: the message is SECRET in OPRF use (it is the client's
//! private input, e.g. a password), so nothing below branches on the
//! message, the uniform bytes, `u`, or any field value derived from them —
//! every data-dependent choice is a `cMov`. The only branches are on
//! comptime constants (exponent bits, lengths).

const std = @import("std");
const sha2 = @import("sha2");

/// An optimization barrier on a byte: the result is `x`, but the compiler
/// can no longer prove it is 0 or 1, so a mask built from it is not turned
/// back into a branch.
pub fn launder(x: u8) u8 {
    var v = x;
    asm volatile (""
        : [v] "+r" (v),
    );
    return v;
}

/// RFC 9380 §5.3.1 `expand_message_xmd(msg, DST, len_in_bytes)` with hash
/// `Hash` (a `std.crypto.hash.sha2` type): `sha2.expandMessageXmd`, the
/// collection's one generic copy. `msg` is given as consecutive parts
/// (`parts[0] || parts[1] || ...`, never concatenated in memory);
/// `len_in_bytes` out of §5.3.1's range is a compile error; a `dst` over
/// 255 bytes is reduced to `H("H2C-OVERSIZE-DST-" || DST)` (§5.3.3).
/// It branches only on the lengths, never on the message.
pub const expandMessageXmd = sha2.expandMessageXmd;

/// RFC 9380 §5.3.2 `expand_message_xof` with SHAKE256 (the decaf448-SHAKE256
/// expander, RFC 9497 §4.2), message as parts, comptime length and DST.
pub fn expandMessageXof(
    comptime len_in_bytes: usize,
    parts: []const []const u8,
    comptime dst: []const u8,
) [len_in_bytes]u8 {
    comptime {
        if (len_in_bytes > 65535) @compileError("expand_message_xof: len_in_bytes out of range");
        if (dst.len == 0 or dst.len > 255) @compileError("expand_message_xof: DST must be 1..255 bytes");
    }
    // `dst` is at most 255 bytes, so the oversize reduction (k = 224, RFC 9496
    // §5) never runs; the bytes are `sha2.expandMessageXof`'s.
    return sha2.expandMessageXof(std.crypto.hash.sha3.Shake256, 224, len_in_bytes, parts, dst);
}

/// `OS2IP(bytes) mod m` for a big-endian `bytes` of even length `L` into a
/// field type `F` with `F.fromBytes(.big)`/`mul`/`add`: the two halves are
/// each below `2^(4L) < m` (asserted at comptime), so each is a canonical
/// element as is, and `hi * 2^(4L) + lo` is one multiply and one add — no
/// wide reduction needed, nothing data-dependent. `r` is `2^(4L) mod m` as
/// an element of `F`. `fromBytes` cannot fail on a value below `m`; its
/// error arm returns zero so no panic path exists.
pub fn reduceHalves(comptime F: type, comptime enc_len: usize, comptime L: usize, bytes: *const [L]u8, r: F) F {
    comptime std.debug.assert(L % 2 == 0 and L / 2 <= enc_len);
    const half = L / 2;
    var hi_buf = @as([enc_len]u8, @splat(0));
    var lo_buf = @as([enc_len]u8, @splat(0));
    @memcpy(hi_buf[enc_len - half ..], bytes[0..half]);
    @memcpy(lo_buf[enc_len - half ..], bytes[half..]);
    const hi = F.fromBytes(hi_buf, .big) catch F.zero;
    const lo = F.fromBytes(lo_buf, .big) catch F.zero;
    std.crypto.secureZero(u8, &hi_buf);
    std.crypto.secureZero(u8, &lo_buf);
    return hi.mul(r).add(lo);
}

/// The big-endian `[n]u8` encoding of a comptime integer `x < 2^(8n)`;
/// call it in a `comptime` context.
pub fn beBytes(comptime n: usize, comptime x: u1024) [n]u8 {
    @setEvalBranchQuota(10_000);
    var out: [n]u8 = undefined;
    var v = x;
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        out[i] = @intCast(v & 0xff);
        v >>= 8;
    }
    if (v != 0) @compileError("beBytes: value does not fit");
    return out;
}

/// Hash-to-curve for a short-Weierstrass NIST curve `y^2 = x^3 - 3x + B`
/// over `GF(p)`, `p = 3 (mod 4)`, with suite parameters from RFC 9380 §8.2-§8.4.
///
///   - `Point`: the sibling's projective point type (fields `x`, `y`, `z` of
///     type `Fe`, method `add`).
///   - `p`: the field prime; `z`: the SSWU constant `Z` (negative);
///     `c2`: `sqrt(-Z) mod p` (precomputed; `c2^2 == -Z` is a unit test);
///   - `L`: the `hash_to_field` length; `Hash`: the XMD hash.
pub fn Nist(
    comptime Point: type,
    comptime p: u1024,
    comptime z: comptime_int,
    comptime c2_int: comptime_int,
    comptime L: usize,
    comptime Hash: type,
) type {
    return struct {
        pub const Fe = Point.Fe;
        const field_len = Fe.encoded_length;
        const A = Fe.fromInt(@intCast(p - 3)) catch unreachable; // comptime
        pub const Z = Fe.fromInt(@intCast(p - (-z))) catch unreachable; // comptime
        pub const c2 = Fe.fromInt(c2_int) catch unreachable; // comptime
        const B = Point.B;
        const R = Fe.fromInt(@intCast((@as(u1024, 1) << (4 * L)) % p)) catch unreachable; // comptime
        /// `c1 = (p - 3) / 4` of Appendix F.2.1.2.
        const c1 = (p - 3) / 4;

        /// `CMOV(a, b, c)`: `b` if `c == 1`, else `a`, without a branch:
        /// the sibling's `Fe.cMov`, which launders its mask in all three
        /// (`p256`, `p384`, `p521`; an unlaundered mask compiled to a jump on
        /// `c` at ReleaseFast in `p521`, ctgrind `voprf/p521-client`).
        fn sel(a: Fe, b: Fe, c: u1) Fe {
            var r = a;
            r.cMov(b, c);
            return r;
        }

        /// One step of `powC1`'s schedule: square `sq` times, then multiply by
        /// `x^(2*idx+1)` when `mul`.
        const PowStep = struct { sq: u16, idx: u8, mul: bool };
        const pow_window = 5;

        /// Left-to-right sliding-window schedule of the PUBLIC exponent `c1`,
        /// computed at comptime: each window is at most `pow_window` bits, starts
        /// and ends on a set bit, and becomes one multiply by an odd power.
        /// Square-and-multiply took one multiply per set bit: 127 for P-256,
        /// 518 for P-521 (`c1 = 2^519 - 1`); this takes about one per 6 bits.
        const pow_schedule = blk: {
            @setEvalBranchQuota(200_000);
            const e: comptime_int = c1;
            var steps: [1024]PowStep = undefined;
            var n: usize = 0;
            var i: comptime_int = @as(comptime_int, 1024 - @clz(@as(u1024, c1))) - 1;
            var pending: u16 = 0;
            while (i >= 0) {
                if ((e >> i) & 1 == 0) {
                    pending += 1;
                    i -= 1;
                    continue;
                }
                var j: comptime_int = @max(i - pow_window + 1, 0);
                while ((e >> j) & 1 == 0) j += 1;
                const len = i - j + 1;
                const val = (e >> j) & ((1 << len) - 1);
                steps[n] = .{ .sq = pending + len, .idx = val >> 1, .mul = true };
                n += 1;
                pending = 0;
                i = j - 1;
            }
            if (pending > 0) {
                steps[n] = .{ .sq = pending, .idx = 0, .mul = false };
                n += 1;
            }
            break :blk steps[0..n].*;
        };

        /// `x^c1` by the comptime sliding-window schedule above: the table index,
        /// the square counts and every multiply are fixed by the public exponent,
        /// so nothing branches or indexes on `x`.
        fn powC1(x: Fe) Fe {
            var t: [1 << (pow_window - 1)]Fe = undefined; // t[k] = x^(2k+1)
            t[0] = x;
            const x2 = x.sq();
            for (1..t.len) |k| t[k] = t[k - 1].mul(x2);
            // The top window starts the result (its squares would square one).
            var r = t[pow_schedule[0].idx];
            inline for (pow_schedule[1..]) |s| {
                for (0..s.sq) |_| r = r.sq();
                if (s.mul) r = r.mul(t[s.idx]);
            }
            return r;
        }

        /// The square-and-multiply `powC1` replaced 2026-12-11 (O12): the
        /// oracle of the differential test.
        fn powC1Ref(x: Fe) Fe {
            const e: u1024 = c1;
            const bits = comptime 1024 - @clz(e);
            var r = Fe.one;
            var i: usize = bits;
            while (i > 0) {
                i -= 1;
                r = r.sq();
                if (((e >> @intCast(i)) & 1) == 1) r = r.mul(x);
            }
            return r;
        }

        pub const test_hooks = if (@import("builtin").is_test) struct {
            pub const pow = powC1;
            pub const powRef = powC1Ref;
        } else struct {};

        /// Appendix F.2.1.2 `sqrt_ratio(u, v)` for `q = 3 (mod 4)`.
        fn sqrtRatio(u: Fe, v: Fe, y_out: *Fe) u1 {
            var tv1 = v.sq(); // 1
            const tv2 = u.mul(v); // 2
            tv1 = tv1.mul(tv2); // 3
            var y1 = powC1(tv1); // 4
            y1 = y1.mul(tv2); // 5
            const y2 = y1.mul(c2); // 6
            var tv3 = y1.sq(); // 7
            tv3 = tv3.mul(v); // 8
            const is_qr: u1 = @intFromBool(tv3.equivalent(u)); // 9
            y_out.* = sel(y2, y1, is_qr); // 10
            return is_qr;
        }

        pub const Affine = struct { x: Fe, y: Fe };

        /// §6.6.2 `map_to_curve_simple_swu(u)`, the straight-line version.
        pub fn mapToCurve(u: Fe) Affine {
            var tv1 = u.sq(); // 1
            tv1 = Z.mul(tv1); // 2
            var tv2 = tv1.sq(); // 3
            tv2 = tv2.add(tv1); // 4
            var tv3 = tv2.add(Fe.one); // 5
            tv3 = B.mul(tv3); // 6
            const tv2_nz: u1 = 1 - @as(u1, @intFromBool(tv2.isZero()));
            var tv4 = sel(Z, tv2.neg(), tv2_nz); // 7
            tv4 = A.mul(tv4); // 8
            tv2 = tv3.sq(); // 9
            var tv6 = tv4.sq(); // 10
            var tv5 = A.mul(tv6); // 11
            tv2 = tv2.add(tv5); // 12
            tv2 = tv2.mul(tv3); // 13
            tv6 = tv6.mul(tv4); // 14
            tv5 = B.mul(tv6); // 15
            tv2 = tv2.add(tv5); // 16
            var x = tv1.mul(tv3); // 17
            var y1: Fe = undefined;
            const is_gx1_square = sqrtRatio(tv2, tv6, &y1); // 18
            var y = tv1.mul(u); // 19
            y = y.mul(y1); // 20
            x = sel(x, tv3, is_gx1_square); // 21
            y = sel(y, y1, is_gx1_square); // 22
            const e1: u1 = ~(@as(u1, @intFromBool(u.isOdd())) ^ @as(u1, @intFromBool(y.isOdd()))); // 23
            y = sel(y.neg(), y, e1); // 24
            x = x.mul(tv4.invert()); // 25
            return .{ .x = x, .y = y };
        }

        /// §5.2 `hash_to_field(msg, count)` with `m = 1`.
        pub fn hashToField(comptime count: usize, parts: []const []const u8, comptime dst: []const u8) [count]Fe {
            var uniform = expandMessageXmd(Hash, count * L, parts, dst);
            defer std.crypto.secureZero(u8, &uniform);
            var out: [count]Fe = undefined;
            inline for (0..count) |i| out[i] = reduceHalves(Fe, field_len, L, uniform[i * L ..][0..L], R);
            return out;
        }

        /// §3 `hash_to_curve(msg)` (the `_RO_` encoding): never the
        /// identity for these curves except with negligible probability, but
        /// the caller still checks (RFC 9497 §3.3.1 InvalidInputError).
        pub fn hashToCurve(parts: []const []const u8, comptime dst: []const u8) Point {
            const u = hashToField(2, parts, dst);
            const q0 = mapToCurve(u[0]);
            const q1 = mapToCurve(u[1]);
            const p0 = Point{ .x = q0.x, .y = q0.y, .z = Fe.one };
            const p1 = Point{ .x = q1.x, .y = q1.y, .z = Fe.one };
            return p0.add(p1);
        }
    };
}
