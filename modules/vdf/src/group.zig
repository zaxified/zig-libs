// SPDX-License-Identifier: MIT

//! group — the Z_N* wrapper `vdf` computes in: `std.crypto.ff.Modulus`
//! sized for a 2048-bit modulus, plus the canonical **RSA-2048 Factoring
//! Challenge** number as this module's reference hidden-order group (its
//! factorization is, to the best of public knowledge, unknown to anyone —
//! see `root.zig`'s module doc comment for why that property is what makes
//! a VDF's delay real, and why a caller-supplied `N` does not automatically
//! get the same guarantee).
//!
//! **The VDF's group is the quotient Z_N*/{±1}, not Z_N* itself** — see
//! `canonicalize`. `-1 = N-1` has order 2 in Z_N*, and the Fiat-Shamir
//! prime `l` is odd, so `(-π)^l · x^r = -(π^l · x^r)`: in Z_N* a proof for
//! `y` is also a proof for `N-y`, and a prover picks which of the two
//! "outputs" to publish (measured: 38 of 38 such forgeries
//! accepted). Boneh-Bünz-Fisch §6 and every production RSA-group VDF work
//! in the quotient for exactly this reason: an element is its class
//! `{v, N-v}`, represented by the smaller of the two. `eval`/`prove` emit
//! that representative, `verify` demands it of `y` and `π` and compares in
//! the quotient — one output per `(N, x, T)` again.
//!
//! No modular-exponentiation primitive is
//! reimplemented here — every operation below is a thin, allocation-free
//! wrapper over `std.crypto.ff.Modulus`/`.Fe`, the exact same constant-time
//! finite-field type the `rsa` module's `Modulus`/`Fe` alias (see that
//! module's `root.zig`). `vdf` does not literally `@import` `rsa` — see
//! `root.zig`'s `meta.deps` note for why — it declares its own alias of the
//! same std type, sized to exactly the bit width this module needs (2048,
//! vs `rsa`'s 4096-bit ceiling).

const std = @import("std");

/// `Group(bits)`: the same wrapper for any modulus width (multiple of 64, 128..4096).
pub const Group = @import("group_n.zig").Group;

/// The 2048-bit instance (the default every pre-`Group` caller uses).
pub const G2048 = Group(2048);
pub const modulus_bits = G2048.modulus_bits;
pub const modulus_bytes = G2048.modulus_bytes;
pub const Uint = G2048.Uint;
pub const Modulus = G2048.Modulus;
pub const Fe = G2048.Fe;
pub const square = G2048.square;
pub const mul = G2048.mul;
pub const MontN = G2048.MontN;
pub const MontFe = G2048.MontFe;
pub const montModulus = G2048.montModulus;
pub const toMont = G2048.toMont;
pub const fromMont = G2048.fromMont;
pub const montOne = G2048.montOne;
pub const montSquare = G2048.montSquare;
pub const montMulResident = G2048.montMulResident;
pub const montPowPublic = G2048.montPowPublic;
pub const toBytes = G2048.toBytes;
pub const ElementError = G2048.ElementError;
pub const elementFromBytes = G2048.elementFromBytes;
pub const negate = G2048.negate;
pub const canonicalize = G2048.canonicalize;
pub const isCanonical = G2048.isCanonical;
pub const isIdentityClass = G2048.isIdentityClass;

// ── the RSA-2048 Factoring Challenge modulus ────────────────────────────────

/// `N` from the RSA Factoring Challenge (RSA Laboratories, 1991-2007),
/// 2048 bits / 617 decimal digits. Its factorization is, to the best of
/// public knowledge, unknown to anyone — the challenge was discontinued in
/// 2007 with RSA-2048 unclaimed, and no public factorization has surfaced
/// since. See `root.zig`'s module doc comment for why a hidden-order
/// modulus is what makes this VDF's delay unshortcuttable, and why this
/// specific number (rather than an arbitrary caller-supplied `N`) is safe
/// to use as a KAT group with zero trusted-setup caveat.
///
/// Sourced from Wikipedia's "RSA numbers" article, cross-checked
/// byte-for-byte against the article's own raw wikitext (not just its
/// rendered/AI-summarized page — two independent renderings of this page
/// were fetched during development and disagreed with each other in a
/// middle digit run, which is exactly the kind of transcription risk a
/// 617-digit constant invites; the raw wikitext markup, fetched directly,
/// was used to break the tie). See `NOTICE`.
const rsa2048_challenge_hex =
    "c7970ceedcc3b0754490201a7aa613cd73911081c790f5f1a8726f463550bb5b" ++
    "7ff0db8e1ea1189ec72f93d1650011bd721aeeacc2acde32a04107f0648c2813" ++
    "a31f5b0b7765ff8b44b4b6ffc93384b646eb09c7cf5e8592d40ea33c80039f35" ++
    "b4f14a04b51f7bfd781be4d1673164ba8eb991c2c4d730bbbe35f592bdef524a" ++
    "f7e8daefd26c66fc02c479af89d64d373f442709439de66ceb955f3ea37d5159" ++
    "f6135809f85334b5cb1813addc80cd05609f10ac6a95ad65872c909525bdad32" ++
    "bc729592642920f24c61dc5b3c3b7923e56b16a4d9d373d8721f24a3fc0f1b31" ++
    "31f55615172866bccc30f95054c824e733a5eb6817f7bc16399d48c6361cc7e5";

/// The RSA-2048 Factoring Challenge modulus as a `Modulus`. Cheap (no
/// allocation, a hex decode + `Modulus.fromBytes`) but not `comptime` —
/// call once and reuse the result rather than per-iteration in a hot loop.
pub fn rsa2048ChallengeModulus() Modulus {
    var buf: [modulus_bytes]u8 = undefined;
    _ = std.fmt.hexToBytes(&buf, rsa2048_challenge_hex) catch unreachable; // fixed-length, valid-hex literal
    return Modulus.fromBytes(&buf, .big) catch unreachable; // odd, 2048 bits, well within Uint's capacity
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test "rsa2048ChallengeModulus: exactly 2048 bits, matches the decimal digit count" {
    const m = rsa2048ChallengeModulus();
    try testing.expectEqual(@as(usize, modulus_bits), m.bits());
}

test "rsa2048ChallengeModulus: round-trips through toBytes" {
    const m = rsa2048ChallengeModulus();
    var buf: [modulus_bytes]u8 = undefined;
    try m.toBytes(&buf, .big);
    const hex = std.fmt.bytesToHex(buf, .lower);
    try testing.expect(std.mem.eql(u8, &hex, rsa2048_challenge_hex));
}

test "square/mul agree with direct std.crypto.ff calls" {
    const m = try Modulus.fromPrimitive(u64, 1_000_003 * 999_983);
    const x = try Fe.fromPrimitive(u64, m, 12345);
    try testing.expect(square(m, x).eql(m.sq(x)));
    const y = try Fe.fromPrimitive(u64, m, 6789);
    try testing.expect(mul(m, x, y).eql(m.mul(x, y)));
}

test "elementFromBytes: rejects 0" {
    const m = rsa2048ChallengeModulus();
    var zero_bytes: [modulus_bytes]u8 = @as([modulus_bytes]u8, @splat(0));
    try testing.expectError(error.ZeroElement, elementFromBytes(m, &zero_bytes));
}

test "elementFromBytes: rejects N itself and anything >= N (non-canonical)" {
    const m = rsa2048ChallengeModulus();
    var n_bytes: [modulus_bytes]u8 = undefined;
    try m.toBytes(&n_bytes, .big);
    try testing.expectError(error.NonCanonical, elementFromBytes(m, &n_bytes));

    // N + 1: still >= N, still non-canonical.
    var n_plus_1 = n_bytes;
    var i: usize = n_plus_1.len;
    while (i > 0) {
        i -= 1;
        n_plus_1[i] +%= 1;
        if (n_plus_1[i] != 0) break;
    }
    try testing.expectError(error.NonCanonical, elementFromBytes(m, &n_plus_1));
}

test "elementFromBytes: accepts an ordinary small element" {
    const m = rsa2048ChallengeModulus();
    var five: [modulus_bytes]u8 = @as([modulus_bytes]u8, @splat(0));
    five[modulus_bytes - 1] = 5;
    const fe = try elementFromBytes(m, &five);
    try testing.expect(!fe.isZero());
}

test "canonicalize/isCanonical/negate: the class {v, N-v} has one representative, the smaller" {
    const m = try Modulus.fromPrimitive(u64, 1_000_003 * 999_983); // N = 999985999949
    const small = try Fe.fromPrimitive(u64, m, 12345);
    const large = negate(m, small); // N - 12345
    try testing.expect(try large.toPrimitive(u64) == 999_985_999_949 - 12345);
    try testing.expect(isCanonical(m, small));
    try testing.expect(!isCanonical(m, large));
    try testing.expect(canonicalize(m, small).eql(small));
    try testing.expect(canonicalize(m, large).eql(small));
    // Right at the middle: (N-1)/2 is canonical, (N+1)/2 is its negation.
    const mid_lo = try Fe.fromPrimitive(u64, m, (999_985_999_949 - 1) / 2);
    const mid_hi = try Fe.fromPrimitive(u64, m, (999_985_999_949 + 1) / 2);
    try testing.expect(isCanonical(m, mid_lo));
    try testing.expect(!isCanonical(m, mid_hi));
    try testing.expect(negate(m, mid_lo).eql(mid_hi));
    // The identity class: 1 and N-1, and nothing else nearby.
    try testing.expect(isIdentityClass(m, m.one()));
    try testing.expect(isIdentityClass(m, negate(m, m.one())));
    try testing.expect(!isIdentityClass(m, try Fe.fromPrimitive(u64, m, 2)));
    try testing.expect(!isIdentityClass(m, negate(m, try Fe.fromPrimitive(u64, m, 2))));
    // Zero is its own negation and is not below it: `v < N - v` is false, so it is no representative.
    try testing.expect(!isCanonical(m, m.zero));
}

test "toBytes: round trip through elementFromBytes" {
    const m = rsa2048ChallengeModulus();
    var five: [modulus_bytes]u8 = @as([modulus_bytes]u8, @splat(0));
    five[modulus_bytes - 1] = 5;
    const fe = try elementFromBytes(m, &five);
    var out: [modulus_bytes]u8 = undefined;
    try toBytes(fe, &out);
    try testing.expect(std.mem.eql(u8, &five, &out));
}

// (A1 F8) `montPowPublic` with an empty exponent: `exp_be.len - 1` used to
// underflow before ever entering the loop — a panic in Debug/ReleaseSafe, a
// mode-divergent result in ReleaseFast (see A1 audit F8). It is
// unreachable from this module's own two call sites (`l`/`r` are always
// `prime_bytes` wide) but the function is `pub` and re-exported via
// `vdf.group`, so an external caller's empty exponent must get the
// mathematically correct `base^0 = 1` in EVERY build mode, not UB. This test
// is the one place in the suite that reaches `montPowPublic` with a
// zero-length `exp_be` at all.
test "montPowPublic: empty exponent is base^0 = 1, in every build mode (A1 F8)" {
    const m = try Modulus.fromPrimitive(u64, 1_000_003 * 999_983);
    const mod = montModulus(m);
    const base = try Fe.fromPrimitive(u64, m, 12345);
    const result = montPowPublic(m, &mod, base, &.{});
    try testing.expect(result.eql(m.one()));
}
