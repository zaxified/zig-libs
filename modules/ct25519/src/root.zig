// SPDX-License-Identifier: MIT
//! ct25519 — scalar multiplication on Edwards25519 / Ristretto255 that is
//! safe for a **SECRET** scalar, because it does not branch on one.
//!
//! ## Why this module exists
//!
//! `std.crypto.ecc.Edwards25519.mul` (and `Ristretto255.mul`, which is a
//! thin wrapper over it) IS internally constant-time — a 4-bit fixed window
//! over a 16-entry precomputed table selected with `Fe.cMov`, 64
//! unconditional iterations whatever the scalar — EXCEPT for one thing: its
//! `pcMul16` ladder ends with
//!
//! ```zig
//! try q.rejectIdentity();   // std/crypto/25519/edwards25519.zig
//! ```
//!
//! which turns "the product is the neutral element" into
//! `error.IdentityElement`. That is a **branch on a scalar-derived value**
//! — and worse, it is contagious: because the function returns an error
//! union, EVERY caller has to branch again to handle it, and the idioms
//! that fall out (`catch continue`, `catch return error.X`,
//! `catch @panic(...)`) make the two paths take visibly different work.
//!
//! When the scalar is a public one (a signature's `s`, a Fiat-Shamir
//! challenge replayed by a verifier) none of that matters and std's `mul`
//! /`mulPublic` are the right call. When the scalar is a **secret** — an
//! OPRF blind, a private key, a DH ratchet scalar, a proof nonce, a
//! blinding factor — the branch reveals whether that secret was zero, and
//! the caller-side branch that follows it can reveal far more.
//!
//! `mul` below is std's own ladder with the trailing rejection removed: the
//! neutral element is returned as an ordinary **value**. There is no error
//! union, so no call site can branch on the scalar, and the control flow
//! (precompute, then 64 window iterations, each an unconditional 15-entry
//! `cMov` select + add + 4 doublings) is identical for every scalar
//! including zero.
//!
//! Same algorithm, same table size, same iteration count as std — so the
//! same cost. This is not a faster multiply and not a different one; it is
//! the same multiply with a leak taken out of its tail.
//!
//! ## What this module deliberately does NOT do
//!
//! - **No identity rejection on the output.** That is the whole point. If a
//!   protocol genuinely needs "the result must not be the neutral element",
//!   it has to establish that from its inputs (see below) rather than by
//!   branching on the output.
//! - **No `WeakPublicKey` rejection on the input point.** std's `mul`
//!   checks `pc[4]` for a small-order base and errors; that is a branch on
//!   the POINT, which in every caller here is public wire data, but it is
//!   still an error union this module refuses to have. **The caller
//!   validates the point.** For ristretto255 that is free: the group is of
//!   PRIME order `L`, so it has no small-order elements at all, and a
//!   decoded `Ristretto255` that is not the identity generates the whole
//!   group. For raw Edwards25519 (cofactor 8) the caller must apply
//!   `rejectLowOrder`/`rejectIdentity` itself where the point is
//!   attacker-supplied — the callers in this repo multiply the fixed base
//!   point, where the question does not arise.
//!
//! Consequence worth stating once, because three callers rely on it: over
//! a prime-order group with a validated non-identity point `P`, the product
//! `s·P` is the identity **iff `s ≡ 0 (mod L)`** — i.e. iff the caller's
//! own secret scalar is degenerate, never because of anything a peer sent.
//! A protocol's "shared secret MUST NOT be the identity" rule is therefore
//! discharged structurally by validating `P` and generating `s` properly,
//! not by a runtime branch on secret-derived data.
//!
//! ## Verification
//!
//! **The tests below are NOT the constant-time oracle.** They compare
//! outputs, and the defect class this module exists to remove — a branch
//! on a secret that changes no output byte — is invisible to all of them:
//! injecting `if (s == 0) return identityElement;` into `mul` leaves
//! `zig build test-ct25519` green. Constant time is checked with a
//! ctgrind-style valgrind run instead; `SPEC.md` carries the harness, the
//! two flags without which it reports a false clean, and the limits of
//! the claim. What the tests DO establish:
//!
//! `mul`/`mulRistretto` are held **bit-exact** against `std`'s own
//! `Edwards25519.mul`/`Ristretto255.mul` wherever std is willing to answer
//! (i.e. every non-degenerate case) over random and edge scalars, on both
//! the base point and random points; RFC 8032 §7.1's published Ed25519
//! public keys are re-derived as `[clamp(H(sk))]B` byte-exactly; and the
//! cases where std refuses (`s = 0`, `s = L`) are pinned to the neutral
//! element as a value. The inputs std refuses *outright* — the identity
//! and an order-8 torsion point, where this module deliberately answers
//! and std returns `error.WeakPublicKey` — are checked against repeated
//! addition, an oracle independent of both ladders; and scalar bits
//! 250..255 are checked against a doubling chain, because every other
//! test here feeds a reduced or clamped scalar in which the top bits are
//! never set. See the tests at the bottom of this file.

const std = @import("std");
const builtin = @import("builtin");
const burn = @import("burn.zig");
const s2n_x25519 = @import("s2n_x25519.zig");
const s2n_x25519_arm64 = @import("s2n_x25519_arm64.zig");
const entropy = @import("entropy");

/// Re-exported so callers can name the types without a second std path.
pub const Edwards25519 = std.crypto.ecc.Edwards25519;
pub const Ristretto255 = std.crypto.ecc.Ristretto255;

const Fe = Edwards25519.Fe;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Constant-time-on-secrets scalar multiplication for Edwards25519/Ristretto255 (ladder `mul`/`mulRistretto`, fixed-base comb `mulBase`/`mulRistrettoBase`, Straus `mulMulti`/`mulMultiRistretto`) — drops std's secret-dependent `rejectIdentity` branch. Caller must validate points. `X25519` (key generation on the comb, 2.4× std; shared secret on s2n-bignum's verified ladders: x86-64 MULX/ADX, aarch64 scalar+NEON), `verifyEd25519Strict`, `signEd25519` (std's `KeyPair.sign` bytes on the comb), `mulBaseEncode` encoders.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation — no I/O, no allocation; RNG only in `X25519.KeyPair.generate` (fail-closed via `entropy`)
    .concurrency = .reentrant, // no globals; all types are plain values
    .model_after = "std.crypto.ecc.Edwards25519's own pcMul16 4-bit-window constant-time ladder (std/crypto/25519/edwards25519.zig), with the trailing rejectIdentity removed so the neutral element is a value and the function carries no error union; the ladder itself is the classic fixed-window scalar multiplication of RFC 8032 / Curve25519 implementations",
    .deps = .{"entropy"}, // entropy: the fail-closed seed draw of `X25519.KeyPair.generate`
};

/// `pc[i] = i*p` for `i` in `0..15`, `pc[0]` the neutral element — std's
/// private `Edwards25519.precompute(p, 15)`, which we cannot reach.
fn precompute(p: Edwards25519) [16]Edwards25519 {
    var pc: [16]Edwards25519 = undefined;
    pc[0] = Edwards25519.identityElement;
    pc[1] = p;
    comptime var i: usize = 2;
    inline while (i < 16) : (i += 1) {
        pc[i] = if (i % 2 == 0) pc[i / 2].dbl() else pc[i - 1].add(p);
    }
    return pc;
}

/// The base point's table, folded at comptime exactly as std folds its own
/// private `basePointPc` — so `mul(Edwards25519.basePoint, s)` costs the
/// same 64 window iterations and no online precomputation.
const base_pc: [16]Edwards25519 = pc: {
    @setEvalBranchQuota(20_000);
    break :pc precompute(Edwards25519.basePoint);
};

/// Branch-free select of `pc[slot]` (`slot == 0` selects the neutral
/// element), mirroring std's private `Edwards25519.pcSelect`: every entry
/// is touched with a `cMov` whose mask is `1` exactly when `slot ^ i == 0`.
///
/// The mask is `((slot ^ i) -% 1) >> 8`: `slot ^ i` is in `0..15`, so
/// `-% 1` borrows to `~0` only for `slot == i`, and the shift keeps bit 0
/// of that. The `>> 8` is what makes the borrow visible without a compare;
/// `>> 9` and above happen to be equivalent on a 64-bit `usize`, so a
/// mutation there is not a fault injection — mutate the `& 1` or the `-% 1`
/// instead if you want to see this select break.
fn pcSelect(pc: *const [16]Edwards25519, slot: u4) Edwards25519 {
    var t = Edwards25519.identityElement;
    comptime var i: u8 = 1;
    inline while (i < 16) : (i += 1) {
        const c: u64 = ((@as(usize, @as(u8, slot) ^ i) -% 1) >> 8) & 1;
        Fe.cMov(&t.x, pc[i].x, c);
        Fe.cMov(&t.y, pc[i].y, c);
        Fe.cMov(&t.z, pc[i].z, c);
        Fe.cMov(&t.t, pc[i].t, c);
    }
    return t;
}

/// `s * p` on Edwards25519, **constant-time in `s` and total**, with the
/// neutral element returned as an ordinary value rather than raised as
/// `error.IdentityElement`. Safe for a SECRET `s`.
///
/// `s` is used as-is (no clamping, no reduction) — the same contract as
/// std's `Edwards25519.mul`. **All 256 bits are read**: the top window sits
/// at `pos = 252` and covers bits 252..255, so an unreduced `s` yields
/// `s·P` for the full 256-bit integer, NOT for `s mod L`. A protocol that
/// needs the reduced value must reduce first (`scalar.reduce`/`reduce64`),
/// exactly as it must for std. (This comment previously said "only the low
/// 253 bits are read", which was false; the audit's `I2` fault injection —
/// masking bit 255 off inside `mul` — left the whole suite green, because
/// every scalar the tests used was either reduced mod `L` or clamped.)
///
/// The input point is NOT validated: see the module doc comment. Use
/// std's `mulPublic`/`mulDoubleBasePublic` when `s` is public and speed
/// matters — those are variable-time by design and correct there.
pub fn mul(p: Edwards25519, s: [32]u8) Edwards25519 {
    var sc = s;
    defer std.crypto.secureZero(u8, &sc);
    const r = mulBody(p, &sc);
    burn.stack(burn.mul_burn);
    return r;
}

/// `mul` with the scalar by pointer and the point written to `out`: the same
/// result as `mul(p, s.*)` for every 256-bit `s`. The form for a secret `s`,
/// for the reason `mulBaseInto` gives: a by-value scalar is a copy in the
/// caller's frame, and a build for size keeps it there (stack probe, x86_64
/// ReleaseSmall, 2026-12-30). The point is taken by value: it is not validated
/// and not treated as a secret here.
pub fn mulInto(out: *Edwards25519, p: Edwards25519, s: *const [32]u8) void {
    out.* = mulBody(p, s);
    burn.stack(burn.mul_burn);
}

/// `mul` without the burn, one frame down (the callers burn). A runtime point
/// goes to the 4×64 field (`fastMulVar`) where the target has MULX; the base
/// point (a PUBLIC flag) and every other target take the std-field ladder.
noinline fn mulBody(p: Edwards25519, s: *const [32]u8) Edwards25519 {
    if (comptime fast_ed) {
        if (!p.is_base) return if (comptime fe64.adx) fastMulVar(true, p, s) else fastMulVar(false, p, s);
    }
    return ladderBody(p, s);
}

/// The 4-bit window ladder on std's 5×51 field: the reference `fastMulVar`
/// is differentially tested against, and the fallback without MULX.
fn ladderBody(p: Edwards25519, s: *const [32]u8) Edwards25519 {
    const sc = s;
    const pc = if (p.is_base) base_pc else precompute(p);
    var q = Edwards25519.identityElement;
    var pos: usize = 252;
    while (true) : (pos -= 4) {
        const slot: u4 = @truncate(sc[pos >> 3] >> @as(u3, @truncate(pos)));
        q = q.add(pcSelect(&pc, slot));
        if (pos == 0) break;
        q = q.dbl().dbl().dbl().dbl();
    }
    return q;
}

// ── fixed-base comb (audit C3, a DECISIONS.md P5 algorithm change) ────────
//
// `mul(basePoint, s)` spends 71 % of its time in 252 doublings (audit C3:
// 34.4 of 48.2 µs), because the base point runs the same 16-entry window
// ladder as an arbitrary point. `mulBase`/`mulRistrettoBase` instead use the
// fixed-base comb of Bernstein, Duif, Lange, Schwabe and Yang, "High-speed
// high-security signatures" (CHES 2011, J. Cryptogr. Eng. 2012) §4 — the
// algorithm of ref10's `ge_scalarmult_base`, which libsodium ships as
// `ge25519_scalarmult_base`:
//
//   * recode `s` into signed radix-16 digits `e[0..64]`, each in `[-8, 7]`,
//     so `s = Σ e[i]·16^i + carry·16^64`;
//   * `comb_table[j][k] = (k+1)·16^(2j)·B` for `j < 32`, `k < 8`;
//   * `q = Σ_{i odd} e[i]·16^(i-1)·B`, then `q = 16·q` (4 doublings), then
//     add `Σ_{i even} e[i]·16^i·B` — 64 additions and 4 doublings instead of
//     64 additions and 252 doublings.
//
// ⚠ ONE DELIBERATE DIFFERENCE FROM ref10. ref10 requires `s[31] <= 127` (its
// top digit absorbs the carry and must stay in `[-8, 8]`). This module's
// contract is that **all 256 bits are read** (see `mul`), so the carry out of
// digit 63 is kept as its own secret bit and one extra, always-performed add
// selects between the identity and the constant `2^256·B` (`comb_carry`).
//
// Constant time: the digit loop runs 64 times whatever `s` is; the digit
// recoding is shift/mask arithmetic; each table row is gathered by a
// full-row `cMov` scan (the same mask shape as `pcSelect`) and the sign by a
// `cMov` onto the negated coordinates; the carry add is unconditional.
// Table indices are loop counters only. The source is not the evidence —
// `ctgrind_harness.zig`'s `comb` target is (SPEC.md § "C3").

const comb_rows = 32;
const comb_teeth = 8;
const CombTable = [comb_rows][comb_teeth]Edwards25519;

/// `[j][k] = (k+1)·16^(2j)·B`, extended coordinates, folded at comptime —
/// plus `2^256·B` for the recoding carry. 32·(7 multiples + 8 doublings to
/// the next row) ≈ 480 point operations at comptime, the same shape as
/// `k256`'s and `p256`'s `buildCombTable`.
const comb = blk: {
    @setEvalBranchQuota(100_000_000);
    var tab: CombTable = undefined;
    var row_base = Edwards25519.basePoint;
    row_base.is_base = false;
    for (0..comb_rows) |j| {
        tab[j][0] = row_base;
        for (1..comb_teeth) |k| {
            const m = k + 1; // multiple held in tab[j][k]
            tab[j][k] = if (m % 2 == 0) tab[j][m / 2 - 1].dbl() else tab[j][k - 1].add(row_base);
        }
        // next row: 256·row_base = 32·(8·row_base)
        var nb = tab[j][comb_teeth - 1];
        for (0..5) |_| nb = nb.dbl();
        row_base = nb;
    }
    // After the last row `row_base` is 16^64·B = 2^256·B.
    break :blk .{ .table = tab, .carry = row_base };
};
const comb_table: CombTable = comb.table;
const comb_carry: Edwards25519 = comb.carry;

/// Signed radix-16 recoding of the full 256-bit `s`: `e[i]` in `[-8, 7]`
/// and the returned carry in `{0, 1}`, with `s = Σ e[i]·16^i + carry·16^64`.
/// Branch-free: `x = nibble + carry` is in `0..16`, `(x + 8) >> 4` is 1
/// exactly when `x >= 8`, and subtracting `16·carry` lands `x` in `[-8, 7]`.
fn combRecode(s: *const [32]u8, e: *[64]i8) u8 {
    var carry: u8 = 0;
    for (e, 0..) |*d, i| {
        const nibble: u8 = (s[i >> 1] >> @as(u3, @intCast(4 * (i & 1)))) & 15;
        const x: u8 = nibble + carry; // 0..16
        carry = (x + 8) >> 4;
        d.* = @bitCast(x -% (carry << 4));
    }
    return carry;
}

/// `e·row[0]` for a signed digit `e` in `[-8, 8]`, touching every entry of
/// the row: `|e|` selects by a full `cMov` scan (`|e| == 0` leaves the
/// identity), then the sign selects `-x`/`-t` by `cMov`. ref10's
/// `negative`/`babs`/`equal` shape.
fn combSelect(row: *const [comb_teeth]Edwards25519, e: i8) Edwards25519 {
    const eu: u8 = @bitCast(e);
    const neg: u8 = eu >> 7; // 1 iff e < 0
    const abs: u8 = eu -% ((0 -% neg) & (eu << 1)); // |e|, 0..8
    var t = Edwards25519.identityElement;
    comptime var k: u8 = 1;
    inline while (k <= comb_teeth) : (k += 1) {
        const c: u64 = ((@as(usize, abs ^ k) -% 1) >> 8) & 1;
        const entry = &row[k - 1];
        Fe.cMov(&t.x, entry.x, c);
        Fe.cMov(&t.y, entry.y, c);
        Fe.cMov(&t.z, entry.z, c);
        Fe.cMov(&t.t, entry.t, c);
    }
    const minus_x = t.x.neg();
    const minus_t = t.t.neg();
    Fe.cMov(&t.x, minus_x, neg);
    Fe.cMov(&t.t, minus_t, neg);
    return t;
}

/// `s·B` by the fixed-base comb; see the section comment above. Every
/// secret-derived buffer it owns is wiped before return.
fn combMulBase(s: *const [32]u8) Edwards25519 {
    var e: [64]i8 = undefined;
    defer std.crypto.secureZero(i8, &e);
    var carry = combRecode(s, &e);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&carry));

    var q = Edwards25519.identityElement;
    var i: usize = 1;
    while (i < 64) : (i += 2) q = q.add(combSelect(&comb_table[i >> 1], e[i]));
    q = q.dbl().dbl().dbl().dbl();
    i = 0;
    while (i < 64) : (i += 2) q = q.add(combSelect(&comb_table[i >> 1], e[i]));

    var c = Edwards25519.identityElement;
    const cm: u64 = carry;
    Fe.cMov(&c.x, comb_carry.x, cm);
    Fe.cMov(&c.y, comb_carry.y, cm);
    Fe.cMov(&c.z, comb_carry.z, cm);
    Fe.cMov(&c.t, comb_carry.t, cm);
    return q.add(c);
}

/// `s * B` on Edwards25519 against the fixed base point, **constant-time in
/// `s` and total** — the same result as `mul(Edwards25519.basePoint, s)` for
/// every 256-bit `s` (all bits read, no reduction), computed with the
/// fixed-base comb above instead of the window ladder (audit C3, ~3× faster;
/// SPEC.md § "C3"). `mul(Edwards25519.basePoint, s)` deliberately stays on
/// the ladder: it is the reference the comb is differentially tested against.
pub fn mulBase(s: [32]u8) Edwards25519 {
    var sc = s;
    defer std.crypto.secureZero(u8, &sc);
    const r = baseMul(&sc);
    burn.stack(fixed_base_burn);
    return r;
}

/// `mulBase` with the scalar by pointer and the point written to `out`: the
/// same result as `mulBase(s.*)` for every 256-bit `s`. Use this one where
/// `s` is a secret: a by-value scalar is a copy in the CALLER's frame, which
/// this module cannot reach, and a build for size keeps it there (stack
/// probe, x86_64 ReleaseSmall, 2026-12-29). Nothing here copies `s`; the
/// comb's frames are burned as `mulBase`'s are.
pub fn mulBaseInto(out: *Edwards25519, s: *const [32]u8) void {
    out.* = baseMul(s);
    burn.stack(fixed_base_burn);
}

/// Whether the fixed-base scalar multiplications (`mulBase`,
/// `mulRistrettoBase`, `X25519.recoverPublicKey`) use the comb.
///
/// **Consumer build option** (CONVENTIONS §4.2; the router-tool consumer request 2026-10-17):
/// `-Dct25519-base-comb=false`, or `-Dprofile=small`, drops the comb — its
/// 43 008-byte table and the select/recode code — and runs those on `mul`'s
/// window ladder over `base_pc` instead: the same results for every 256-bit
/// `s` (the ladder is what the comb is differentially tested against), the
/// same constant-time shape, ~3× slower (the comb's audit-C3 speedup). For a
/// consumer that generates one keypair per enrollment on a device with a few
/// MB of flash, size wins. The default keeps the comb: the grade is measured
/// on it.
pub const base_comb: bool = zl_options.ct25519_base_comb orelse switch (zl_options.profile) {
    .default => true,
    .small => false,
};
const zl_options = @import("zl_options");

/// What a fixed-base entry point burns: the comb's frames, or the window
/// ladder's where the comb is compiled out (`baseMul` is `mul`'s body
/// there). Until 2026-12-31 these burned `burn.base_burn` in either build,
/// and a ReleaseFast build without the comb left 0.5 KiB of the ladder's
/// frames below it (the probe's residue rule; no image of the scalar).
const fixed_base_burn: usize = if (base_comb) burn.base_burn else burn.mul_burn;

/// The same for signing, whose nonce multiplication is `baseMul`.
const signing_burn: usize = if (base_comb) burn.sign_burn else burn.sign_ladder_burn;

/// `s·B` through the comb or the ladder, per `base_comb`.
/// `noinline`: its frames lie below the public callers', which burn them.
noinline fn baseMul(s: *const [32]u8) Edwards25519 {
    if (comptime base_comb and fast_ed) return fastBaseMul(s);
    return if (comptime base_comb) combMulBase(s) else mulBody(Edwards25519.basePoint, s);
}

/// The 4×64 comb in a frame of its own (`noinline`: keeps the callers'
/// frames, and so their stack burns, as small as they were).
noinline fn fastBaseMul(s: *const [32]u8) Edwards25519 {
    var st: fe64.State = undefined;
    defer wipeState(&st);
    if (comptime fe64.adx) {
        const E = EdOps(true);
        E.combMulBase(&st, s);
        return E.toStd(&st);
    } else {
        const E = EdOps(false);
        E.combMulBase(&st, s);
        return E.toStd(&st);
    }
}

/// The 4×64 comb with its result as the Montgomery `u` (X25519's public
/// key), computed without leaving the 4×64 field. Only where `fast_ed`.
noinline fn fastBaseMulU(s: *const [32]u8) [32]u8 {
    var st: fe64.State = undefined;
    defer wipeState(&st);
    const E = EdOps(fe64.adx);
    E.combMulBase(&st, s);
    return E.montgomeryU(&st);
}

/// `s * p` over Ristretto255 — `mul` on the underlying Edwards25519 point.
/// Constant-time in `s`, no error union, neutral element as a value.
///
/// ristretto255 is a PRIME-ORDER group, so there is no low-order input to
/// reject and the product is the neutral element iff `s ≡ 0 (mod L)` for a
/// non-identity `p`.
pub fn mulRistretto(p: Ristretto255, s: [32]u8) Ristretto255 {
    var sc = s;
    defer std.crypto.secureZero(u8, &sc);
    const r: Ristretto255 = .{ .p = mulBody(p.p, &sc) };
    burn.stack(burn.mul_burn);
    return r;
}

/// `mulRistretto` with the scalar by pointer and the element written to `out`
/// (see `mulInto`): the form for a secret `s`.
pub fn mulRistrettoInto(out: *Ristretto255, p: Ristretto255, s: *const [32]u8) void {
    out.* = .{ .p = mulBody(p.p, s) };
    burn.stack(burn.mul_burn);
}

// ── X25519 key generation on the comb ────────────────────────────────────
//
// `std.crypto.dh.X25519` derives a public key with the Montgomery ladder over
// the base point `u = 9` — 255 ladder steps, the same work as a shared-secret
// computation against a peer's point. A TLS server pays both per handshake
// (ephemeral key pair, then the shared secret), so the base-point half was
// measured at ~28 %/2 of a web-server consumer ECDHE handshake's CPU (2026-09-28). The base
// point is fixed, and the fixed-base comb above already computes `s·B` on
// Edwards25519 in a third of the ladder's time; Montgomery `u = 9` IS
// Edwards `B` under the birational map (RFC 7748 §4.1), so the X25519
// public key is `u = (1 + y) / (1 - y)` of the comb's result — in extended
// coordinates `(Z + Y) / (Z - Y)`, one field inversion. std's own
// `Curve25519.fromEdwards25519` does the same map with two inversions.
//
// The scalar is clamped exactly as std clamps it (`scalar.clamp`: bits 0-2
// cleared, bit 255 cleared, bit 254 set), so the public key is bit-exact
// with `std.crypto.dh.X25519.recoverPublicKey` — a differential test below
// holds that over random seeds, and RFC 7748 §6.1's vectors pin it.
//
// Constant time: the comb is the C3-audited path; the map is field
// arithmetic with a fixed-chain `Fe.invert`, and there is NO identity check
// on the result — std's `recoverPublicKey` branches on `rejectIdentity`
// (ctgrind sees it: a third context, `curve25519.zig`), this one does not,
// because the identity is **unreachable for a clamped scalar**:
// `k ∈ [2^254, 2^255)` with `8 | k`, and `k·B = O` iff `L | k`; the only
// multiples of `L` in that range are `4L`..`7L`, none divisible by 8 (`L`
// is odd). The `IdentityElementError` in the signatures is kept so the type
// is a drop-in for std's, whose `KeyPair.generateDeterministic` can fail;
// this module never produces it. ctgrind target `x25519` (SPEC.md § "X25519
// key generation") shows the same two out-of-file contexts as `comb`.

/// `std.crypto.dh.X25519` with key generation on the fixed-base comb.
///
/// Same declarations, lengths and byte formats as std's `X25519`.
/// `recoverPublicKey` — and through it `KeyPair.generateDeterministic` /
/// `generate` — takes the comb. `scalarmult` (the shared secret against a
/// peer's public key) is the RFC 7748 Montgomery ladder on a 4×64-bit field
/// core in x86-64 MULX (BMI2) / ADCX+ADOX (ADX) assembly where the build
/// target has those features, else std's ladder (§ "X25519 shared secret"
/// below, SPEC.md § P6).
pub const X25519 = struct {
    const Std = std.crypto.dh.X25519;

    pub const Curve = Std.Curve;
    pub const secret_length = Std.secret_length;
    pub const public_length = Std.public_length;
    pub const shared_length = Std.shared_length;
    pub const seed_length = Std.seed_length;

    pub const IdentityElementError = std.crypto.errors.IdentityElementError;

    pub const KeyPair = struct {
        public_key: [public_length]u8,
        secret_key: [secret_length]u8,

        /// Deterministically derive a key pair from a cryptographically
        /// secure secret seed — std's `generateDeterministic`, on the comb.
        /// std's shape (the web-server consumer's TLS shim swaps this type in for std's): the
        /// seed goes in by value and the key pair comes back in an error
        /// union, so the caller's frame keeps a copy of both. A caller that
        /// owns its frame should use `generateDeterministicInto`.
        // secret-api-ok: std.crypto.dh.X25519 shape (the web-server consumer's TLS shim swaps this type in for std's); `generateDeterministicInto` is the pointer twin and the body runs under its burn
        pub fn generateDeterministic(seed: [seed_length]u8) IdentityElementError!KeyPair {
            var kp: KeyPair = undefined;
            try generateDeterministicInto(&kp, &seed);
            return kp;
        }

        /// `generateDeterministic` with the seed by pointer and the key pair
        /// into `out` (zeroed on error); the body's frames are burned.
        pub fn generateDeterministicInto(out: *KeyPair, seed: *const [seed_length]u8) IdentityElementError!void {
            errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
            try X25519.recoverPublicKeyInto(&out.public_key, seed);
            out.secret_key = seed.*;
        }

        /// Generate a new, random key pair.
        // secret-api-ok: std.crypto.dh.X25519 shape (the web-server consumer's TLS shim swaps this type in for std's); `generateInto` is the pointer twin
        pub fn generate(io: std.Io) KeyPair {
            var kp: KeyPair = undefined;
            generateInto(&kp, io);
            return kp;
        }

        /// `generate` into `out`; the seed is burned with the body.
        pub fn generateInto(out: *KeyPair, io: std.Io) void {
            var random_seed: [seed_length]u8 = undefined;
            defer std.crypto.secureZero(u8, &random_seed);
            while (true) {
                // Fail-closed (CONVENTIONS.md §2.2): `io.random` silently
                // degrades to a guessable seed when the kernel has no entropy,
                // and this seed IS the private key (an ECDHE share under the web-server consumer's
                // TLS shim). `generate` mirrors std's infallible shape, so the
                // draw aborts instead of returning an error (audit 2026-10-19).
                entropy.fill(io, &random_seed);
                generateDeterministicInto(out, &random_seed) catch {
                    @branchHint(.unlikely);
                    continue;
                };
                return;
            }
        }
    };

    /// Compute the public key for a given private key — `clamp(sk)·B` as the
    /// Montgomery `u`-coordinate, byte-exact with std's `recoverPublicKey`.
    // secret-api-ok: std.crypto.dh.X25519 shape (the web-server consumer's TLS shim swaps this type in for std's); `recoverPublicKeyInto` is the pointer twin
    pub fn recoverPublicKey(secret_key: [secret_length]u8) IdentityElementError![public_length]u8 {
        var out: [public_length]u8 = undefined;
        try recoverPublicKeyInto(&out, &secret_key);
        return out;
    }

    /// `recoverPublicKey` with the key by pointer and the public key into
    /// `out`; the body's frames are burned (`stackprobe2_test.zig`).
    pub fn recoverPublicKeyInto(out: *[public_length]u8, secret_key: *const [secret_length]u8) IdentityElementError!void {
        const r = recoverPublicKeyUnburned(out, secret_key);
        burn.stack(burn.x25519_base_burn);
        return r;
    }

    noinline fn recoverPublicKeyUnburned(out: *[public_length]u8, secret_key: *const [secret_length]u8) IdentityElementError!void {
        var sc = secret_key.*;
        defer std.crypto.secureZero(u8, &sc);
        Edwards25519.scalar.clamp(&sc);
        // u = (1 + y) / (1 - y) with y = Y / Z, i.e. (Z + Y) / (Z - Y). No
        // identity branch: unreachable for a clamped scalar (see above).
        if (comptime base_comb and fast_ed) {
            // On the comb's own 4×64 field, inversion included (§ P15: std's
            // field inversion was 36 % of a key generation).
            out.* = fastBaseMulU(&sc);
            return;
        }
        const q = baseMul(&sc);
        out.* = q.z.add(q.y).mul(q.z.sub(q.y).invert()).toBytes();
    }

    /// Compute the X25519 shared secret — byte-exact with std's `scalarmult`,
    /// including `error.IdentityElement` for an all-zero result (which, for
    /// a clamped scalar, happens iff `public_key` is a small-order point).
    /// The backend is fixed at compile time: `x25519_backend`.
    ///
    /// Burned (`burn.zig`): the ladder left the shared secret on the dead
    /// stack twice per call (`stackprobe_test.zig`, 2026-10-08).
    ///
    /// std's shape is a contract (the web-server consumer's TLS shim swaps this type in for
    /// std's): the key goes in by value and the secret comes back in an error
    /// union, so the caller's frame keeps a copy of both (measured by
    /// `stackprobe_test.zig`, 2026-10-08) — the body's own frames are burned.
    /// A caller that owns its frame should use `scalarmultInto`.
    pub fn scalarmult(secret_key: [secret_length]u8, public_key: [public_length]u8) IdentityElementError![shared_length]u8 {
        var out: [shared_length]u8 = undefined;
        try scalarmultInto(&out, &secret_key, public_key);
        return out;
    }

    /// `scalarmult` with the key by pointer and the shared secret into `out`
    /// (zeroed on error): no copy of either lands in the caller's frame, and
    /// the body's frames are burned (`stackprobe_test.zig`, 2026-10-08).
    pub fn scalarmultInto(out: *[shared_length]u8, secret_key: *const [secret_length]u8, public_key: [public_length]u8) IdentityElementError!void {
        const r = scalarmultUnburned(out, secret_key, public_key);
        burn.stack(burn.x25519_burn);
        return r;
    }

    noinline fn scalarmultUnburned(out: *[shared_length]u8, secret_key_ptr: *const [secret_length]u8, public_key: [public_length]u8) IdentityElementError!void {
        errdefer std.crypto.secureZero(u8, out);
        const secret_key = secret_key_ptr.*;
        out.* = try scalarmultValue(secret_key, public_key);
    }

    fn scalarmultValue(secret_key: [secret_length]u8, public_key: [public_length]u8) IdentityElementError![shared_length]u8 {
        const b: X25519Backend = if (builtin.is_test) (test_hooks.forced orelse x25519_backend) else x25519_backend;
        switch (b) {
            .stdlib => return Std.scalarmult(secret_key, public_key),
            .mulx => if (comptime fe64.bmi2) return sharedSecret(.mulx, secret_key, public_key) else unreachable,
            .s2n => if (comptime s2n_x25519_ok) return sharedSecret(.s2n, secret_key, public_key) else unreachable,
        }
    }
};

// ── X25519 shared secret: a 4×64-bit field core in MULX/ADX assembly (P6) ─
//
// the web-server consumer's TLS churn lane (2026-09-29) had the shared-secret ladder as its
// largest single item, 18.65 % of CPU. std's field is 5×51-bit limbs with
// u128 products (25 multiplies per field multiplication); on x86-64 with
// BMI2 the natural representation is 4×64-bit limbs, 16 `mulx` per
// multiplication and 10 per squaring, with the 512-bit product folded by
// `2^256 ≡ 38 (mod p)`. This is the representation of the published x86-64
// Curve25519 work (Oliveira, López, Hışıl, Faz-Hernández, Rodríguez-
// Henríquez, "How to (pre-)compute a ladder", SAC 2017; Nath & Sarkar,
// "Efficient arithmetic in (pseudo-)Mersenne prime order fields", 2018) and
// is implemented here from that description and from RFC 7748 §5 — no code
// from any implementation was read or transcribed (SPEC.md § P6,
// provenance), with one exception: the ADX squaring `sq_adx` is
// fiat-crypto's CryptOpt assembly, under BSD-1-Clause (NOTICE, SPEC.md § P11).
//
// Representation: `[4]u64`, little-endian limbs, value in `[0, 2^256)`,
// only CONGRUENT mod p = 2^255 − 19 — never reduced below p until `toBytes`.
// Every operation maps `[0, 2^256)` into `[0, 2^256)`; there is no
// intermediate bound to track, which is what makes the arithmetic total.
//
// Constant time: every asm block is straight-line (no jump; every address
// is the one state pointer plus a compile-time offset), and uses only
// `mov`, `add`/`adc`/`sub`/`sbb`, `adcx`/`adox`, `mulx`, `imul` by a
// constant, `and`, `xor` — instruction classes Intel lists as having data-
// operand-independent timing. That is a statement about the instructions,
// not a guarantee about any microarchitecture (SPEC.md § Threat model).
// Conditional folds of a carry are a mask (`sbb r,r; and $38,r`), never a
// branch. The ladder swap is an xor mask; the inversion is a fixed Fermat
// chain. Evidence: ctgrind target `x25519` (SPEC.md § P6), not this comment.

/// Which implementation computes `X25519.scalarmult`.
const X25519Backend = enum {
    /// `std.crypto.dh.X25519.scalarmult`, unchanged.
    stdlib,
    /// 4×64-bit field, `mulx` with single `adc` carry chains (BMI2).
    mulx,
    /// s2n-bignum's formally verified `curve25519_x25519`: on x86-64 the
    /// BMI2+ADX code (lazy reduction below 2p, a mux instead of the swap,
    /// divstep inversion; § P12, `s2n_x25519.zig`), on aarch64 the scalar+NEON
    /// code (§ P14, `s2n_x25519_arm64.zig`).
    s2n,
};

/// The backend `X25519.scalarmult` uses in this build (tests read it as
/// `test_hooks.default`): fixed at compile
/// time from the target's CPU features, and only where the LLVM backend
/// emits the code (the self-hosted backends are for the edit loop only,
/// `.claude/rules/zig-pitfalls.md`). A baseline `x86_64` target — or any
/// architecture other than x86-64 and little-endian aarch64 — gets std's ladder.
const x25519_backend: X25519Backend = if (s2n_x25519_ok) .s2n else if (fe64.bmi2) .mulx else .stdlib;

/// Whether s2n-bignum's X25519 is compiled in: x86-64 with BMI2+ADX, or
/// aarch64 (little-endian) with Advanced SIMD, on an LLVM build.
const s2n_x25519_ok = fe64.adx or arm64_neon;

/// aarch64 inline asm only where LLVM emits it (§ P14); Advanced SIMD is part
/// of every Linux aarch64 baseline but a bare-metal target may drop it.
const arm64_neon = builtin.cpu.arch == .aarch64 and builtin.zig_backend == .stage2_llvm and
    std.Target.aarch64.featureSetHas(builtin.cpu.features, .neon);

/// Test-only: force a backend so one test run holds every compiled path to
/// std. Empty outside `zig test`, so no production path can read it.
pub const test_hooks = if (builtin.is_test) struct {
    pub var forced: ?X25519Backend = null;

    /// The backend this build dispatches to when nothing is forced.
    pub const default = x25519_backend;

    /// Whether `b` is compiled into this build.
    pub fn available(b: X25519Backend) bool {
        return switch (b) {
            .stdlib => true,
            .mulx => fe64.bmi2,
            .s2n => s2n_x25519_ok,
        };
    }
} else struct {};

/// RFC 7748 §5 `X25519(k, u)` on the 4×64 field, then std's all-zero check.
fn sharedSecret(comptime b: X25519Backend, secret_key: [32]u8, public_key: [32]u8) std.crypto.errors.IdentityElementError![32]u8 {
    var k = secret_key;
    defer std.crypto.secureZero(u8, &k);
    Edwards25519.scalar.clamp(&k); // std's clamp: bits 0-2 and 255 cleared, 254 set
    const out = switch (b) {
        .mulx => ladder(&k, &public_key),
        .s2n => s2nLadder(&k, &public_key),
        .stdlib => comptime unreachable,
    };
    // std returns `error.IdentityElement` when the result is zero, and the
    // shape is kept. The zero flag is computed without a branch; the one
    // branch is on that flag, which is a function of the PUBLIC point alone:
    // a clamped `k` is `8·m` with `k ∈ [2^254, 2^255)`, so `k·P = O` iff the
    // order of `P` divides 8 (curve) or 4 (twist) — the prime-order parts `L`
    // and `L'` cannot divide `k` (`8L`, `4L'` fall outside the range or are
    // not multiples of 8; SPEC.md § P6). It is therefore declassified for
    // memcheck (a no-op without `-fvalgrind`), so the ctgrind harness keeps
    // measuring the secret instead of flagging an RFC 7748 §6.1 check.
    var acc: u8 = 0;
    for (out) |byte| acc |= byte;
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&acc));
    if (acc == 0) return error.IdentityElement;
    return out;
}

/// The Montgomery ladder of RFC 7748 §5 over bits 254..0 of the clamped `k`
/// (bit 255 is zero after clamping — std's `ladder(p, s, 255)` does the same
/// 255 steps), `u` with its top bit masked. The BMI2-only path: on BMI2+ADX
/// the whole ladder is s2n-bignum's (`s2nLadder`, § P12), and this one's
/// former ADX instance was dropped with it (2026-12-04).
fn ladder(k: *const [32]u8, u: *const [32]u8) [32]u8 {
    const F = fe64.Ops(false);
    var st: fe64.State = undefined;
    st[@backingInt(fe64.Slot.x1)] = fe64.fromBytes(u);
    st[@backingInt(fe64.Slot.x2)] = .{ 1, 0, 0, 0 };
    st[@backingInt(fe64.Slot.z2)] = .{ 0, 0, 0, 0 };
    st[@backingInt(fe64.Slot.x3)] = st[@backingInt(fe64.Slot.x1)];
    st[@backingInt(fe64.Slot.z3)] = .{ 1, 0, 0, 0 };
    var swap: u64 = 0;
    var t: usize = 255;
    while (t > 0) {
        t -= 1;
        const bit: u64 = (k[t >> 3] >> @as(u3, @truncate(t))) & 1;
        swap ^= bit;
        fe64.cswap(swap, &st, .x2, .x3);
        fe64.cswap(swap, &st, .z2, .z3);
        swap = bit;
        // RFC 7748 §5 in its own order, each operation issued as soon as its
        // inputs exist and paired with an independent one (AA ∥ BB, DA ∥ CB,
        // E ∥ x2, ...), so the core overlaps their multiply chains; the
        // fully dependent order kept IPC at 1.6 (2026-10-31).
        F.addsub(&st, .a, .b, .x2, .z2); // A = x2 + z2, B = x2 − z2
        F.addsub(&st, .c, .d, .x3, .z3); // C = x3 + z3, D = x3 − z3
        F.sq(&st, .aa, .a); // AA = A²
        F.sq(&st, .bb, .b); // BB = B²
        F.fmul(&st, .da, .d, .a); // DA = D·A
        F.fmul(&st, .cb, .c, .b); // CB = C·B
        F.sub(&st, .e, .aa, .bb); // E = AA − BB
        F.fmul(&st, .x2, .aa, .bb); // x2 = AA·BB
        F.addsub(&st, .x3, .t, .da, .cb); // DA + CB, DA − CB
        F.mul121665(&st, .c, .e); // a24·E
        F.sq(&st, .x3, .x3); // x3 = (DA + CB)²
        F.sq(&st, .t, .t); // (DA − CB)²
        F.add(&st, .c, .aa, .c); // AA + a24·E
        F.fmul(&st, .z3, .x1, .t); // z3 = x1·(DA − CB)²
        F.fmul(&st, .z2, .e, .c); // z2 = E·(AA + a24·E)
    }
    fe64.cswap(swap, &st, .x2, .x3);
    fe64.cswap(swap, &st, .z2, .z3);
    F.invert(&st, .zi, .z2);
    F.fmul(&st, .r, .x2, .zi);
    return fe64.toBytes(&st[@backingInt(fe64.Slot.r)]);
}

/// s2n-bignum's whole X25519 (`s2n_x25519.zig`, MIT-0): the clamped `k`
/// (s2n ignores bits 0-2 and 255 and takes 254 as set, so the clamp above is
/// a no-op for it), `u` with its top bit masked, the result fully reduced.
/// One asm block that saves every callee-saved register it uses and keeps its
/// ≈ 0.6 KiB below rsp (the 128-byte red zone it steps over, 72 B of saved
/// registers, 416 B of temporaries) unseen by LLVM; the caller's
/// `x25519_burn` covers them. Contract test: "P12 X25519: the s2n block
/// restores ...". `asm volatile` is only reached when `s2n_x25519_ok`.
/// On aarch64 (§ P14): one block that saves x0..x2, then s2n's own
/// save/restore of x19..x30 and d8..d15, its 384-byte frame below sp (AAPCS64
/// on Linux has no red zone), covered by `x25519_burn` the same way. Contract
/// test: "P14 X25519: the aarch64 s2n block restores ...".
fn s2nLadder(k: *const [32]u8, u: *const [32]u8) [32]u8 {
    var out: [32]u8 = undefined;
    if (comptime arm64_neon) {
        asm volatile (s2n_x25519_arm64.x25519
            :
            : [res] "{x0}" (&out),
              [k] "{x1}" (k),
              [u] "{x2}" (u),
            : arm64_s2n_clobbers);
        return out;
    }
    asm volatile (s2n_x25519.x25519
        :
        : [res] "{rdi}" (&out),
          [k] "{rsi}" (k),
          [u] "{rdx}" (u),
        : .{ .rax = true, .rcx = true, .r8 = true, .r9 = true, .r10 = true, .r11 = true, .cc = true, .memory = true });
    return out;
}

/// What the aarch64 s2n block does not restore: x3..x17, every vector
/// register (it saves only the low halves of v8..v15, as AAPCS64 asks of a
/// function; an asm block must declare the upper halves too), the flags and
/// memory.
const arm64_s2n_clobbers = blk: {
    @setEvalBranchQuota(20_000);
    var c: std.builtin.assembly.Clobbers = .{ .memory = true };
    if (builtin.cpu.arch == .aarch64) {
        c.nzcv = true;
        for (3..18) |i| @field(c, std.fmt.comptimePrint("x{d}", .{i})) = true;
        for (0..32) |i| @field(c, std.fmt.comptimePrint("v{d}", .{i})) = true;
    }
    break :blk c;
};

/// GF(2^255 − 19) on four 64-bit limbs; see the section comment above.
const fe64 = struct {
    const Limbs = [4]u64;

    /// Inline asm only where LLVM emits it — never the self-hosted backend.
    const x86_asm = builtin.cpu.arch == .x86_64 and builtin.zig_backend == .stage2_llvm;
    const bmi2 = x86_asm and std.Target.x86.featureSetHas(builtin.cpu.features, .bmi2);
    const adx = bmi2 and std.Target.x86.featureSetHas(builtin.cpu.features, .adx);

    /// Every field element the ladder and the inversion touch lives in ONE
    /// array, and an operation names its operands by slot: the asm then
    /// needs a single base register and addresses each operand at a
    /// compile-time offset from it. Three pointer operands plus the eleven
    /// registers the multiplication uses do not fit once LLVM reserves a
    /// frame/base pointer (ReleaseFast: "inline assembly requires more
    /// registers than available").
    const Slot = enum(u8) {
        x1,
        x2,
        z2,
        x3,
        z3,
        a,
        aa,
        b,
        bb,
        e,
        c,
        d,
        da,
        cb,
        t,
        zi,
        r, // ladder
        v2,
        v9,
        v11,
        v5,
        v10,
        v20,
        v40,
        v50,
        v100,
        v200,
        v250, // inversion chain
        p,
        q, // tests only
        // Edwards25519 point arithmetic (`EdOps`): the accumulator point,
        // temporaries, the table entry being added, constants.
        px,
        py,
        pz,
        pt,
        ta,
        tb,
        tc,
        td,
        te,
        tf,
        tg,
        n0,
        n1,
        n2,
        n3,
        zero,
        d2,
    };
    const State = [@typeInfo(Slot).@"enum".field_names.len]Limbs;

    /// RFC 7748 §5 decodeUCoordinate: little-endian, top bit masked. A value
    /// in `[p, 2^255)` is kept as is — it is congruent, which is all the
    /// arithmetic needs.
    fn fromBytes(s: *const [32]u8) Limbs {
        return .{
            std.mem.readInt(u64, s[0..8], .little),
            std.mem.readInt(u64, s[8..16], .little),
            std.mem.readInt(u64, s[16..24], .little),
            std.mem.readInt(u64, s[24..32], .little) & 0x7fff_ffff_ffff_ffff,
        };
    }

    /// Fully reduce `[0, 2^256)` to `[0, p)` and encode — branch-free.
    fn toBytes(a: *const Limbs) [32]u8 {
        // v = a mod 2^255 + 19·a[255]  ∈ [0, 2^255 + 19)
        const top = a[3] >> 63;
        var v: u256 = @as(u256, a[3] & 0x7fff_ffff_ffff_ffff) << 192 |
            @as(u256, a[2]) << 128 | @as(u256, a[1]) << 64 | a[0];
        v += (0 -% top) & 19;
        // v ≥ p  ⇔  bit 255 of v + 19 is set; then the answer is v + 19 − 2^255.
        const w = v + 19;
        const ge: u256 = 0 -% (w >> 255);
        const r = ((w & ~(@as(u256, 1) << 255)) & ge) | (v & ~ge);
        var out: [32]u8 = undefined;
        std.mem.writeInt(u256, &out, r, .little);
        return out;
    }

    /// Swap slots `a` and `b` iff `swap == 1`, by an xor mask (RFC 7748 §5
    /// cswap).
    ///
    /// On the asm path the swap is asm too, in 64-bit loads and stores: the
    /// blocks around it write each limb with a 64-bit store, and LLVM turned
    /// the loop below into 256-bit `vmovdqu` loads of those limbs — a load
    /// wider than the stores it reads cannot be forwarded from them, so every
    /// swap waited for the four stores to retire (the hottest instruction of
    /// the ladder in `perf annotate`, 2026-11-13).
    fn cswap(swap: u64, st: *State, comptime a: Slot, comptime b: Slot) void {
        const m = 0 -% swap;
        if (x86_asm) {
            asm volatile (rebase(cswap_asm, a, a, b)
                :
                : [p] "r" (st),
                  [m] "r" (m),
                : .{ .r8 = true, .r9 = true, .r10 = true, .cc = true, .memory = true });
            return;
        }
        for (&st[@backingInt(a)], &st[@backingInt(b)]) |*x, *y| {
            const t = m & (x.* ^ y.*);
            x.* ^= t;
            y.* ^= t;
        }
    }

    const clobbers: std.builtin.assembly.Clobbers = .{
        .rax = true,
        .rbx = true,
        .rcx = true,
        .rdx = true,
        .r8 = true,
        .r9 = true,
        .r10 = true,
        .r11 = true,
        .r12 = true,
        .r13 = true,
        .r14 = true,
        .r15 = true,
        .cc = true,
        .memory = true,
    };

    /// The asm bodies below address their operands as `N(%[o])`, `N(%[a])`,
    /// `N(%[b])`; this rewrites each to `N+<slot offset>(%[p])` against the
    /// one state pointer.
    fn rebase(comptime src: []const u8, comptime o: Slot, comptime a: Slot, comptime b: Slot) []const u8 {
        comptime {
            @setEvalBranchQuota(10_000_000);
            var s = src;
            for (.{ .{ "(%[o])", o }, .{ "(%[a])", a }, .{ "(%[b])", b } }) |r| {
                s = replace(s, r[0], std.fmt.comptimePrint("+{d}(%[p])", .{@as(usize, @backingInt(r[1])) * @sizeOf(Limbs)}));
            }
            return s;
        }
    }

    fn replace(comptime s: []const u8, comptime needle: []const u8, comptime with: []const u8) []const u8 {
        comptime {
            @setEvalBranchQuota(10_000_000);
            var buf: [std.mem.replacementSize(u8, s, needle, with)]u8 = undefined;
            _ = std.mem.replace(u8, s, needle, with, &buf);
            const final = buf;
            return &final;
        }
    }

    fn Ops(comptime use_adx: bool) type {
        return struct {
            inline fn run(comptime body: []const u8, st: *State, comptime o: Slot, comptime a: Slot, comptime b: Slot) void {
                asm volatile (rebase(body, o, a, b)
                    :
                    : [p] "r" (st),
                    : clobbers);
            }

            /// `o = a · b`. `o` may alias an input on the ADX path, which
            /// writes `o` only after its last read; the MULX-only path parks
            /// finished product words in `o` mid-way, so there it must not.
            inline fn fmul(st: *State, comptime o: Slot, comptime a: Slot, comptime b: Slot) void {
                if (use_adx) {
                    run(mul_adx, st, o, a, b);
                } else {
                    comptime std.debug.assert(o != a and o != b);
                    run(mul_mulx, st, o, a, b);
                }
            }

            /// `o = a²`; `o` may alias `a` (written after the last read).
            inline fn sq(st: *State, comptime o: Slot, comptime a: Slot) void {
                run(if (use_adx) sq_adx else sq_mulx, st, o, a, a);
            }

            /// `o = a + b`; `o` may alias either input.
            inline fn add(st: *State, comptime o: Slot, comptime a: Slot, comptime b: Slot) void {
                run(add_asm, st, o, a, b);
            }

            /// `o = a − b`; `o` may alias either input.
            inline fn sub(st: *State, comptime o: Slot, comptime a: Slot, comptime b: Slot) void {
                run(sub_asm, st, o, a, b);
            }

            /// `o = a + b` and `q = a − b` (one block, `a` loaded once);
            /// `o`/`q` may alias either input.
            inline fn addsub(st: *State, comptime o: Slot, comptime q: Slot, comptime a: Slot, comptime b: Slot) void {
                asm volatile (replace(rebase(addsub_asm, o, a, b), "(%[q])", std.fmt.comptimePrint("+{d}(%[p])", .{@as(usize, @backingInt(q)) * @sizeOf(Limbs)}))
                    :
                    : [p] "r" (st),
                    : clobbers);
            }

            /// `o = a · 121665` — RFC 7748's `a24 = (486662 − 2) / 4`.
            inline fn mul121665(st: *State, comptime o: Slot, comptime a: Slot) void {
                run(mul121665_asm, st, o, a, a);
            }

            /// `o = a^(2^n)`, `n ≥ 1`.
            inline fn sqN(st: *State, comptime o: Slot, comptime a: Slot, comptime n: usize) void {
                sq(st, o, a);
                for (1..n) |_| sq(st, o, o);
            }

            /// `o = z^(p−2)` by a fixed chain of 254 squarings and 11
            /// multiplications (the count Bernstein gives in "Curve25519: new
            /// Diffie-Hellman speed records", PKC 2006); `0 ↦ 0`, as std's
            /// `invert`. The exponent of each intermediate is in the comments.
            /// Uses slots `t` and `v*`; `o` must be none of them.
            fn invert(st: *State, comptime o: Slot, comptime z: Slot) void {
                chain250(st, z);
                sqN(st, .t, .v250, 5); // 2^255 − 2^5
                fmul(st, o, .t, .v11); // 2^255 − 21 = p − 2
            }

            /// `o = z^((p−5)/8)`, which is `z^(2^252 − 3)`: the power an
            /// inverse square root is made of (std's `pow2523`); `0 ↦ 0`.
            /// 252 squarings and 11 multiplications. Uses slots `t` and
            /// `v*`; `o` and `z` must be none of them.
            fn pow2523(st: *State, comptime o: Slot, comptime z: Slot) void {
                chain250(st, z);
                sqN(st, .t, .v250, 2); // 2^252 − 4
                fmul(st, o, .t, z); // 2^252 − 3
            }

            /// `v250 = z^(2^250 − 1)` and `v11 = z^11`: what `invert` and
            /// `pow2523` share.
            fn chain250(st: *State, comptime z: Slot) void {
                sq(st, .v2, z); // 2
                sqN(st, .t, .v2, 2); // 8
                fmul(st, .v9, .t, z); // 9
                fmul(st, .v11, .v9, .v2); // 11
                sq(st, .t, .v11); // 22
                fmul(st, .v5, .t, .v9); // 2^5 − 1
                sqN(st, .t, .v5, 5);
                fmul(st, .v10, .t, .v5); // 2^10 − 1
                sqN(st, .t, .v10, 10);
                fmul(st, .v20, .t, .v10); // 2^20 − 1
                sqN(st, .t, .v20, 20);
                fmul(st, .v40, .t, .v20); // 2^40 − 1
                sqN(st, .t, .v40, 10);
                fmul(st, .v50, .t, .v10); // 2^50 − 1
                sqN(st, .t, .v50, 50);
                fmul(st, .v100, .t, .v50); // 2^100 − 1
                sqN(st, .t, .v100, 100);
                fmul(st, .v200, .t, .v100); // 2^200 − 1
                sqN(st, .t, .v200, 50);
                fmul(st, .v250, .t, .v50); // 2^250 − 1
            }
        };
    }

    // ── the asm bodies (AT&T syntax: `op src, dst`; `mulx src, lo, hi`) ──
    //
    // All read their operands through `N(%[a])`/`N(%[b])` and write the
    // result through `N(%[o])` — `rebase` turns those into offsets from the
    // one state pointer. Every body reads its inputs completely before its
    // first store to `o` except `mul_mulx`, which parks the three finished
    // low words of the product in `o` to free registers (so `Ops.fmul`
    // asserts `o` distinct from its inputs there).

    /// Fold a 5-word value `r8,r9,r10,r11 + 2^256·<top>` (top < 2^32) into
    /// four words: `+38·top`, then one more `+38` if that carried (a second
    /// carry is impossible: after a wrap the low words are < 38·2^32).
    fn foldTop(comptime top: []const u8, comptime w: [4][]const u8) []const u8 {
        return "imulq $38, " ++ top ++ ", %%rax\n" ++
            "addq %%rax, " ++ w[0] ++ "\n" ++
            "adcq $0, " ++ w[1] ++ "\n" ++
            "adcq $0, " ++ w[2] ++ "\n" ++
            "adcq $0, " ++ w[3] ++ "\n" ++
            "sbbq %%rax, %%rax\n" ++
            "andq $38, %%rax\n" ++
            "addq %%rax, " ++ w[0] ++ "\n" ++
            "movq " ++ w[0] ++ ", 0(%[o])\n" ++
            "movq " ++ w[1] ++ ", 8(%[o])\n" ++
            "movq " ++ w[2] ++ ", 16(%[o])\n" ++
            "movq " ++ w[3] ++ ", 24(%[o])\n";
    }

    /// 512-bit product in r8..r15 (t0..t7) → `t0..t3 + 38·(t4..t7)`, single
    /// carry chain (MULX only). The five-word `38·high` is formed first in
    /// rax,rbx,r12,r13,r15, then added to the low half.
    const reduce_r8_r15 =
        \\movl $38, %%edx
        \\mulxq %%r12, %%rax, %%r12
        \\mulxq %%r13, %%rbx, %%r13
        \\addq %%r12, %%rbx
        \\mulxq %%r14, %%r12, %%r14
        \\adcq %%r13, %%r12
        \\mulxq %%r15, %%r13, %%r15
        \\adcq %%r14, %%r13
        \\adcq $0, %%r15
        \\addq %%rax, %%r8
        \\adcq %%rbx, %%r9
        \\adcq %%r12, %%r10
        \\adcq %%r13, %%r11
        \\adcq $0, %%r15
        \\
    ++ foldTop("%%r15", .{ "%%r8", "%%r9", "%%r10", "%%r11" });

    /// Same reduction with two interleaved carry chains (ADX): CF carries
    /// the low words of `38·t_{4+j}` into t_j, OF the high words into
    /// t_{j+1}; rbx is the zero register.
    const reduce_r8_r15_adx =
        \\movl $38, %%edx
        \\xorl %%ebx, %%ebx
        \\mulxq %%r12, %%rax, %%r12
        \\adcxq %%rax, %%r8
        \\adoxq %%r12, %%r9
        \\mulxq %%r13, %%rax, %%r13
        \\adcxq %%rax, %%r9
        \\adoxq %%r13, %%r10
        \\mulxq %%r14, %%rax, %%r14
        \\adcxq %%rax, %%r10
        \\adoxq %%r14, %%r11
        \\mulxq %%r15, %%rax, %%r15
        \\adcxq %%rax, %%r11
        \\adoxq %%rbx, %%r15
        \\adcxq %%rbx, %%r15
        \\
    ++ foldTop("%%r15", .{ "%%r8", "%%r9", "%%r10", "%%r11" });

    /// Row 0 of a schoolbook product, `a · b0` into r8..r12 (one chain).
    const row0 =
        \\movq 0(%[b]), %%rdx
        \\mulxq 0(%[a]), %%r8, %%r9
        \\mulxq 8(%[a]), %%rax, %%r10
        \\addq %%rax, %%r9
        \\mulxq 16(%[a]), %%rax, %%r11
        \\adcq %%rax, %%r10
        \\mulxq 24(%[a]), %%rax, %%r12
        \\adcq %%rax, %%r11
        \\adcq $0, %%r12
        \\
    ;

    /// Row `i` (1..3) with ADX: `a · b_i` accumulated into t_i..t_{i+4};
    /// `xor` zeroes the fresh top word t_{i+4} and clears CF and OF.
    fn rowAdx(comptime i: u8, comptime t: [5][]const u8) []const u8 {
        const off = std.fmt.comptimePrint("{d}", .{8 * @as(u32, i)});
        var s: []const u8 = "movq " ++ off ++ "(%[b]), %%rdx\n" ++
            "xorl " ++ t[4] ++ "d, " ++ t[4] ++ "d\n";
        for (0..4) |j| {
            const aoff = std.fmt.comptimePrint("{d}", .{8 * j});
            s = s ++ "mulxq " ++ aoff ++ "(%[a]), %%rax, %%rbx\n" ++
                "adcxq %%rax, " ++ t[j] ++ "\n" ++
                "adoxq %%rbx, " ++ t[j + 1] ++ "\n";
        }
        return s ++ "adcq $0, " ++ t[4] ++ "\n";
    }

    const mul_adx = row0 ++
        rowAdx(1, .{ "%%r9", "%%r10", "%%r11", "%%r12", "%%r13" }) ++
        rowAdx(2, .{ "%%r10", "%%r11", "%%r12", "%%r13", "%%r14" }) ++
        rowAdx(3, .{ "%%r11", "%%r12", "%%r13", "%%r14", "%%r15" }) ++
        reduce_r8_r15_adx;

    /// Row `i` (1..3), MULX only: the row product `a · b_i` is formed as five
    /// words in r13,r14,r15,rbx,<top> with one chain, then added into
    /// t_i..t_{i+3},<top> with a second. `top` holds t_{i−1} on entry, which
    /// is final by then: it is parked in `o[i−1]` and the register reused as
    /// the new top word t_{i+4}.
    fn rowMulx(comptime i: u8, comptime t: [4][]const u8, comptime top: []const u8) []const u8 {
        const off = std.fmt.comptimePrint("{d}", .{8 * @as(u32, i)});
        const park = std.fmt.comptimePrint("{d}", .{8 * (@as(u32, i) - 1)});
        return "movq " ++ top ++ ", " ++ park ++ "(%[o])\n" ++
            "movq " ++ off ++ "(%[b]), %%rdx\n" ++
            \\mulxq 0(%[a]), %%r13, %%r14
            \\mulxq 8(%[a]), %%rax, %%r15
            \\addq %%rax, %%r14
            \\mulxq 16(%[a]), %%rax, %%rbx
            \\adcq %%rax, %%r15
            \\
        ++ "mulxq 24(%[a]), %%rax, " ++ top ++ "\n" ++
            "adcq %%rax, %%rbx\n" ++
            "adcq $0, " ++ top ++ "\n" ++
            "addq %%r13, " ++ t[0] ++ "\n" ++
            "adcq %%r14, " ++ t[1] ++ "\n" ++
            "adcq %%r15, " ++ t[2] ++ "\n" ++
            "adcq %%rbx, " ++ t[3] ++ "\n" ++
            "adcq $0, " ++ top ++ "\n";
    }

    // Register walk (t_k = product word k): after row 0 t0..t4 = r8..r12;
    // row 1 parks t0 and reuses r8 as t5; row 2 parks t1, r9 = t6; row 3
    // parks t2, r10 = t7. Product: o[0..3) = t0..t2, r11 = t3, and
    // t4..t7 = r12, r8, r9, r10.
    const mul_mulx = row0 ++
        rowMulx(1, .{ "%%r9", "%%r10", "%%r11", "%%r12" }, "%%r8") ++
        rowMulx(2, .{ "%%r10", "%%r11", "%%r12", "%%r8" }, "%%r9") ++
        rowMulx(3, .{ "%%r11", "%%r12", "%%r8", "%%r9" }, "%%r10") ++
        // 38·(t4..t7) as five words r13,r14,r15,rbx,r12, then + (t0..t3).
        \\movl $38, %%edx
        \\mulxq %%r12, %%r13, %%r14
        \\mulxq %%r8, %%rax, %%r15
        \\addq %%rax, %%r14
        \\mulxq %%r9, %%rax, %%rbx
        \\adcq %%rax, %%r15
        \\mulxq %%r10, %%rax, %%r12
        \\adcq %%rax, %%rbx
        \\adcq $0, %%r12
        \\addq 0(%[o]), %%r13
        \\adcq 8(%[o]), %%r14
        \\adcq 16(%[o]), %%r15
        \\adcq %%r11, %%rbx
        \\adcq $0, %%r12
        \\
    ++ foldTop("%%r12", .{ "%%r13", "%%r14", "%%r15", "%%rbx" });

    /// Squaring: the six cross products a_i·a_j (i < j) into t1..t6, doubled
    /// by an add chain into t1..t7, plus the four squares a_i² on the
    /// diagonal — 10 `mulx`. One chain at a time, so MULX only.
    const sq_mulx =
        // a0·(a1, a2, a3) → t1..t4 = r9..r12
        \\movq 0(%[a]), %%rdx
        \\mulxq 8(%[a]), %%r9, %%r10
        \\mulxq 16(%[a]), %%rax, %%r11
        \\addq %%rax, %%r10
        \\mulxq 24(%[a]), %%rax, %%r12
        \\adcq %%rax, %%r11
        \\adcq $0, %%r12
        // a1·(a2, a3): three words (rax, r15, r13) at t3..t5
        \\movq 8(%[a]), %%rdx
        \\mulxq 16(%[a]), %%rax, %%rbx
        \\mulxq 24(%[a]), %%r15, %%r13
        \\addq %%rbx, %%r15
        \\adcq $0, %%r13
        \\addq %%rax, %%r11
        \\adcq %%r15, %%r12
        \\adcq $0, %%r13
        // a2·a3 → t5, t6 = r13, r14
        \\movq 16(%[a]), %%rdx
        \\mulxq 24(%[a]), %%rax, %%r14
        \\addq %%rax, %%r13
        \\adcq $0, %%r14
        // ×2 into t1..t7 (r15 = t7 = the bit shifted out)
        \\xorl %%r15d, %%r15d
        \\addq %%r9, %%r9
        \\adcq %%r10, %%r10
        \\adcq %%r11, %%r11
        \\adcq %%r12, %%r12
        \\adcq %%r13, %%r13
        \\adcq %%r14, %%r14
        \\adcq $0, %%r15
        // + a0², a1², a2², a3² on the diagonal (t0 = r8); `mov` and `mulx`
        // leave CF alone, so this is one chain
        \\movq 0(%[a]), %%rdx
        \\mulxq %%rdx, %%r8, %%rax
        \\addq %%rax, %%r9
        \\movq 8(%[a]), %%rdx
        \\mulxq %%rdx, %%rax, %%rbx
        \\adcq %%rax, %%r10
        \\adcq %%rbx, %%r11
        \\movq 16(%[a]), %%rdx
        \\mulxq %%rdx, %%rax, %%rbx
        \\adcq %%rax, %%r12
        \\adcq %%rbx, %%r13
        \\movq 24(%[a]), %%rdx
        \\mulxq %%rdx, %%rax, %%rbx
        \\adcq %%rax, %%r14
        \\adcq %%rbx, %%r15
        \\
    ++ reduce_r8_r15;

    /// `a²` with ADX: fiat-crypto's CryptOpt-generated 4×64 Solinas squaring
    /// for p = 2^255 − 19 (`fiat-amd64/fiat_curve25519_solinas_square/
    /// seed0000000983879581_ratio13284.asm`, mit-plv/fiat-crypto at
    /// `2da19aafedbfde7d10130abb74895db4a16f1782`, used under the BSD-1-Clause
    /// option of its `MIT OR Apache-2.0 OR BSD-1-Clause` licence; see
    /// NOTICE). CryptOpt checked that instruction sequence equivalent to
    /// fiat-crypto's verified Solinas squaring; this port keeps every
    /// instruction and its order and changes only what the inline-asm form
    /// needs: Intel → AT&T syntax, operands at `N(%[a])` / `N(%[o])` instead
    /// of rsi/rdi, the callee-save and out-pointer spills dropped (the
    /// clobber list covers them), and registers renamed by a liveness pass
    /// so the sequence fits the twelve registers of `clobbers`. Input any
    /// `[0, 2^256)`, output in `[0, 2^256)` congruent to `a²` (the
    /// representation above); every read of `a`
    /// precedes the first store to `o`, so `o` may alias `a`. Uses `setcc`,
    /// `movzx`, `lea`, `inc`, `clc`, `test` and `cmovo` besides the classes in the
    /// section comment — all data-operand-independent on Intel's list.
    const sq_adx =
        \\movq 16(%[a]), %%rdx
        \\mulxq 0(%[a]), %%rax, %%r10
        \\movq 0(%[a]), %%rdx
        \\mulxq 8(%[a]), %%r11, %%rcx
        \\xorq %%rdx, %%rdx
        \\adoxq %%rcx, %%rax
        \\movq 0(%[a]), %%rdx
        \\mulxq %%rdx, %%r8, %%r9
        \\movq 0(%[a]), %%rdx
        \\mulxq 24(%[a]), %%rcx, %%rbx
        \\adoxq %%r10, %%rcx
        \\movq 8(%[a]), %%rdx
        \\mulxq 24(%[a]), %%r12, %%r10
        \\movq 16(%[a]), %%rdx
        \\mulxq 8(%[a]), %%r14, %%r13
        \\adoxq %%rbx, %%r12
        \\adcxq %%rcx, %%r14
        \\movq 24(%[a]), %%rdx
        \\mulxq 16(%[a]), %%rbx, %%rcx
        \\adcxq %%r12, %%r13
        \\adoxq %%r10, %%rbx
        \\movq $0, %%rdx
        \\adoxq %%rdx, %%rcx
        \\movq $-3, %%r10
        \\incq %%r10
        \\adoxq %%r11, %%r11
        \\adoxq %%rax, %%rax
        \\adoxq %%r14, %%r14
        \\adoxq %%r13, %%r13
        \\movq %%rdx, %%r10
        \\adcxq %%rbx, %%r10
        \\movq %%rdx, %%rbx
        \\adcxq %%rcx, %%rbx
        \\adoxq %%r10, %%r10
        \\setc %%cl
        \\clc
        \\adcxq %%r11, %%r9
        \\movq 8(%[a]), %%rdx
        \\mulxq %%rdx, %%r12, %%r11
        \\adcxq %%rax, %%r12
        \\movq 16(%[a]), %%rdx
        \\mulxq %%rdx, %%rax, %%r15
        \\adoxq %%rbx, %%rbx
        \\adcxq %%r14, %%r11
        \\movzbq %%cl, %%rdx
        \\movq $0, %%r14
        \\adoxq %%r14, %%rdx
        \\adcxq %%r13, %%rax
        \\movzbq %%cl, %%r13
        \\leaq (%%r13,%%rdx), %%r13
        \\adcxq %%r10, %%r15
        \\movq 24(%[a]), %%rdx
        \\mulxq %%rdx, %%rcx, %%r10
        \\adcxq %%rbx, %%rcx
        \\movq $38, %%rdx
        \\mulxq %%r15, %%r14, %%rbx
        \\mulxq %%rax, %%r15, %%rax
        \\adcxq %%r10, %%r13
        \\xorq %%r10, %%r10
        \\adoxq %%r8, %%r15
        \\mulxq %%r13, %%r13, %%r8
        \\adcxq %%r9, %%r14
        \\mulxq %%rcx, %%r9, %%rcx
        \\adcxq %%r12, %%r9
        \\adoxq %%r14, %%rax
        \\adoxq %%r9, %%rbx
        \\adcxq %%r11, %%r13
        \\adoxq %%r13, %%rcx
        \\adcxq %%r10, %%r8
        \\adoxq %%r10, %%r8
        \\mulxq %%r8, %%r11, %%r14
        \\testb %%r10b, %%r10b
        \\adoxq %%r15, %%r11
        \\movq %%r10, %%r14
        \\adoxq %%rax, %%r14
        \\movq %%r10, %%rax
        \\adoxq %%rbx, %%rax
        \\movq %%r10, %%r15
        \\adoxq %%rcx, %%r15
        \\movq %%r15, 24(%[o])
        \\movq %%r10, %%rbx
        \\cmovoq %%rdx, %%rbx
        \\adcxq %%rbx, %%r11
        \\movq %%r11, 0(%[o])
        \\movq %%r14, 8(%[o])
        \\movq %%rax, 16(%[o])
        \\
    ;

    /// `a + b`: a 257-bit sum, the carry folded as +38, and a second +38 if
    /// that fold carried (then the low words are < 38, so no third).
    /// `cswap` of slots `a` and `b` under the mask `%[m]` (0 or all ones),
    /// limb by limb: `t = m & (x ^ y); x ^= t; y ^= t`.
    const cswap_asm = blk: {
        var s: []const u8 = "";
        for (0..4) |i| {
            const off = std.fmt.comptimePrint("{d}", .{8 * i});
            s = s ++
                "movq " ++ off ++ "(%[a]), %%r8\n" ++
                "movq " ++ off ++ "(%[b]), %%r9\n" ++
                "movq %%r8, %%r10\n" ++
                "xorq %%r9, %%r10\n" ++
                "andq %[m], %%r10\n" ++
                "xorq %%r10, %%r8\n" ++
                "xorq %%r10, %%r9\n" ++
                "movq %%r8, " ++ off ++ "(%[a])\n" ++
                "movq %%r9, " ++ off ++ "(%[b])\n";
        }
        break :blk s;
    };

    const add_asm =
        \\movq 0(%[a]), %%r8
        \\movq 8(%[a]), %%r9
        \\movq 16(%[a]), %%r10
        \\movq 24(%[a]), %%r11
        \\addq 0(%[b]), %%r8
        \\adcq 8(%[b]), %%r9
        \\adcq 16(%[b]), %%r10
        \\adcq 24(%[b]), %%r11
        \\sbbq %%rax, %%rax
        \\andq $38, %%rax
        \\addq %%rax, %%r8
        \\adcq $0, %%r9
        \\adcq $0, %%r10
        \\adcq $0, %%r11
        \\sbbq %%rax, %%rax
        \\andq $38, %%rax
        \\addq %%rax, %%r8
        \\movq %%r8, 0(%[o])
        \\movq %%r9, 8(%[o])
        \\movq %%r10, 16(%[o])
        \\movq %%r11, 24(%[o])
    ;

    /// `a − b`: a borrow means `+2^256 ≡ +38` was added, so 38 is taken off;
    /// if that borrows again the value was < 38 and one more −38 cannot.
    const sub_asm =
        \\movq 0(%[a]), %%r8
        \\movq 8(%[a]), %%r9
        \\movq 16(%[a]), %%r10
        \\movq 24(%[a]), %%r11
        \\subq 0(%[b]), %%r8
        \\sbbq 8(%[b]), %%r9
        \\sbbq 16(%[b]), %%r10
        \\sbbq 24(%[b]), %%r11
        \\sbbq %%rax, %%rax
        \\andq $38, %%rax
        \\subq %%rax, %%r8
        \\sbbq $0, %%r9
        \\sbbq $0, %%r10
        \\sbbq $0, %%r11
        \\sbbq %%rax, %%rax
        \\andq $38, %%rax
        \\subq %%rax, %%r8
        \\movq %%r8, 0(%[o])
        \\movq %%r9, 8(%[o])
        \\movq %%r10, 16(%[o])
        \\movq %%r11, 24(%[o])
    ;

    /// `o = a + b` and `q = a − b` in one block: `add_asm` then `sub_asm`
    /// with `a` loaded once (the ladder takes both from the same pair three
    /// times a step). Every store comes after every load, so `o`/`q` may
    /// alias `a` or `b`.
    const addsub_asm =
        \\movq 0(%[a]), %%r8
        \\movq 8(%[a]), %%r9
        \\movq 16(%[a]), %%r10
        \\movq 24(%[a]), %%r11
        \\movq %%r8, %%r12
        \\movq %%r9, %%r13
        \\movq %%r10, %%r14
        \\movq %%r11, %%r15
        \\addq 0(%[b]), %%r8
        \\adcq 8(%[b]), %%r9
        \\adcq 16(%[b]), %%r10
        \\adcq 24(%[b]), %%r11
        \\sbbq %%rax, %%rax
        \\andq $38, %%rax
        \\addq %%rax, %%r8
        \\adcq $0, %%r9
        \\adcq $0, %%r10
        \\adcq $0, %%r11
        \\sbbq %%rax, %%rax
        \\andq $38, %%rax
        \\addq %%rax, %%r8
        \\subq 0(%[b]), %%r12
        \\sbbq 8(%[b]), %%r13
        \\sbbq 16(%[b]), %%r14
        \\sbbq 24(%[b]), %%r15
        \\sbbq %%rbx, %%rbx
        \\andq $38, %%rbx
        \\subq %%rbx, %%r12
        \\sbbq $0, %%r13
        \\sbbq $0, %%r14
        \\sbbq $0, %%r15
        \\sbbq %%rbx, %%rbx
        \\andq $38, %%rbx
        \\subq %%rbx, %%r12
        \\movq %%r8, 0(%[o])
        \\movq %%r9, 8(%[o])
        \\movq %%r10, 16(%[o])
        \\movq %%r11, 24(%[o])
        \\movq %%r12, 0(%[q])
        \\movq %%r13, 8(%[q])
        \\movq %%r14, 16(%[q])
        \\movq %%r15, 24(%[q])
    ;

    /// `a · 121665`: a five-word product (top < 2^17), folded.
    const mul121665_asm =
        \\movl $121665, %%edx
        \\mulxq 0(%[a]), %%r8, %%r9
        \\mulxq 8(%[a]), %%rax, %%r10
        \\addq %%rax, %%r9
        \\mulxq 16(%[a]), %%rax, %%r11
        \\adcq %%rax, %%r10
        \\mulxq 24(%[a]), %%rax, %%r12
        \\adcq %%rax, %%r11
        \\adcq $0, %%r12
        \\
    ++ foldTop("%%r12", .{ "%%r8", "%%r9", "%%r10", "%%r11" });
};

// ── Edwards25519 on the 4×64 field: fixed-base comb and Ed25519 verify ────
//
// The same asm field operations as the X25519 ladder (`fe64`), driving the
// textbook extended-coordinate formulas of Hisil–Wong–Carter–Dawson
// ("Twisted Edwards curves revisited", 2008) for a = −1, in the shape ref10
// uses (Bernstein–Duif–Lange–Schwabe–Yang, CHES 2011):
//
//   * `addNiels` — mixed addition of an *affine* table entry
//     `(y+x, y−x, 2d·x·y)`: 7 field multiplications (std's `add` spends 9 and
//     keeps four coordinates per entry), or the same with a projective
//     "cached" entry `(y+x, y−x, 2z, 2d·t)`: 8;
//   * `dbl` — 4 squarings + 3 multiplications (+1 when `t` is wanted).
//
// What it replaces: `mulBase` (the secret-scalar comb below) now runs 64
// mixed additions per call instead of 64 full ones with 4-coordinate
// `cMov` selects, and `verifyEd25519Strict` is a variable-time double-scalar
// multiplication `[s]B − [h]A` (wNAF, all inputs public) with byte-for-byte
// `std.crypto.sign.Ed25519.Signature.verifyStrict` semantics. Where the
// target has no MULX (or the backend is not LLVM) everything falls back to
// the std-field code above, unchanged.

/// Whether the 4×64 Edwards paths exist in this build.
const fast_ed = fe64.bmi2;

/// An affine table entry `(y+x, y−x, 2d·x·y)` — ref10's `ge_precomp`.
const Niels = struct { ypx: fe64.Limbs, ymx: fe64.Limbs, xy2d: fe64.Limbs };

/// A projective table entry `(y+x, y−x, 2z, 2d·t)` — ref10's `ge_cached`.
const Cached = struct { ypx: fe64.Limbs, ymx: fe64.Limbs, z2: fe64.Limbs, t2d: fe64.Limbs };

fn limbsOfFe(f: Fe) fe64.Limbs {
    const b = f.toBytes();
    return fe64.fromBytes(&b);
}

const ed_d2: fe64.Limbs = limbsOfFe(Fe.edwards25519d.add(Fe.edwards25519d));

/// √−1 and 1/√(a−d), the two constants of the ristretto255 encoding
/// (RFC 9496 §4.1: SQRT_M1 and INVSQRT_A_MINUS_D).
const fe_sqrtm1: fe64.Limbs = limbsOfFe(Fe.sqrtm1);
const fe_invsqrt_a_minus_d: fe64.Limbs = limbsOfFe(Fe.edwards25519sqrtamd);

/// Affine `Niels` form of `pts` with ONE field inversion (Montgomery's
/// simultaneous-inversion trick) — comptime only.
fn nielsBatch(comptime N: usize, pts: *const [N]Edwards25519) [N]Niels {
    @setEvalBranchQuota(100_000_000);
    const d2 = Fe.edwards25519d.add(Fe.edwards25519d);
    var prefix: [N]Fe = undefined;
    var acc = Fe.one;
    for (pts, 0..) |p, i| {
        prefix[i] = acc;
        acc = acc.mul(p.z);
    }
    var inv = acc.invert();
    var out: [N]Niels = undefined;
    var i: usize = N;
    while (i > 0) {
        i -= 1;
        const zi = inv.mul(prefix[i]);
        inv = inv.mul(pts[i].z);
        const x = pts[i].x.mul(zi);
        const y = pts[i].y.mul(zi);
        out[i] = .{ .ypx = limbsOfFe(y.add(x)), .ymx = limbsOfFe(y.sub(x)), .xy2d = limbsOfFe(x.mul(y).mul(d2)) };
    }
    return out;
}

/// The 4×64 comb's table: signed radix-32 digits (5 bits), `[j][k] =
/// (k+1)·32^(2j)·B` for `j < 26`, `k < 16`, as affine entries. 52 digits cover
/// 260 bits, so a 256-bit scalar's recoding never carries out of the top digit
/// (it is at most 1 + 1) and there is no `2^256·B` term; 52 additions where
/// the 4-bit comb needs 65 (the extra 8 table entries per row cost a longer
/// select, which the saved additions repay: 13.7 → 12.4 µs sign).
const comb5_rows = 26;
const comb5_teeth = 16;
const comb_niels: [comb5_rows][comb5_teeth]Niels = blk: {
    @setEvalBranchQuota(1_000_000_000);
    var flat: [comb5_rows * comb5_teeth]Edwards25519 = undefined;
    var row_base = Edwards25519.basePoint;
    row_base.is_base = false;
    for (0..comb5_rows) |j| {
        const o = j * comb5_teeth;
        flat[o] = row_base;
        for (1..comb5_teeth) |k| {
            const m = k + 1;
            flat[o + k] = if (m % 2 == 0) flat[o + m / 2 - 1].dbl() else flat[o + k - 1].add(row_base);
        }
        // next row: 1024·row_base = 64·(16·row_base)
        var nb = flat[o + comb5_teeth - 1];
        for (0..6) |_| nb = nb.dbl();
        row_base = nb;
    }
    const all = nielsBatch(flat.len, &flat);
    var t: [comb5_rows][comb5_teeth]Niels = undefined;
    for (0..comb5_rows) |j| for (0..comb5_teeth) |k| {
        t[j][k] = all[j * comb5_teeth + k];
    };
    break :blk t;
};

/// Signed radix-32 recoding of a 256-bit `s`: `e[i]` in `[-16, 15]`,
/// `s = Σ e[i]·32^i`. Branch-free, as `combRecode`.
fn combRecode5(s: *const [32]u8, e: *[comb5_rows * 2]i8) void {
    // Bytewise (not one u256 load): a 256-bit copy of the scalar left a
    // spilled image on the dead stack (stack probe, 2026-11-01).
    var carry: u8 = 0;
    for (e, 0..) |*d, i| {
        const bit = 5 * i;
        const lo: u16 = s[bit >> 3];
        const hi: u16 = if ((bit >> 3) + 1 < 32) s[(bit >> 3) + 1] else 0;
        const raw: u8 = @truncate(((lo | hi << 8) >> @as(u4, @intCast(bit & 7))) & 31);
        const v: u8 = raw + carry; // 0..32
        carry = (v + 16) >> 5;
        d.* = @bitCast(v -% (carry << 5));
    }
}

/// Verification window for the base point: odd multiples `1, 3, …, 127`.
const base_wnaf_w = 8;
const base_odd_niels: [64]Niels = blk: {
    @setEvalBranchQuota(100_000_000);
    var pts: [64]Edwards25519 = undefined;
    var b = Edwards25519.basePoint;
    b.is_base = false;
    const b2 = b.dbl();
    pts[0] = b;
    for (1..64) |i| pts[i] = pts[i - 1].add(b2);
    break :blk nielsBatch(64, &pts);
};

/// Zero a whole `fe64.State` (1.5 KiB) with volatile 16-byte stores:
/// `secureZero` is a volatile BYTE loop (~3 B/ns, ~0.5 µs here -- 4 % of an
/// Ed25519 signature; see `burn.stack`).
fn wipeState(st: *fe64.State) void {
    const V = @Vector(2, u64);
    const p: [*]align(8) volatile V = @ptrCast(st);
    for (0..@sizeOf(fe64.State) / @sizeOf(V)) |i| p[i] = @splat(0);
}

fn EdOps(comptime use_adx: bool) type {
    return struct {
        const F = fe64.Ops(use_adx);
        const Slot = fe64.Slot;
        const Limbs = fe64.Limbs;

        /// An all-ones/all-zeros mask the optimizer cannot see through: left
        /// alone, LLVM recognises `(a & ~m) | (b & m)` over a 0/1-derived `m`
        /// as a select and may compile it to a branch on the secret digit.
        inline fn opaque_mask(m: u64) u64 {
            var r = m;
            asm volatile (""
                : [r] "+r" (r),
            );
            return r;
        }

        fn slot(st: *fe64.State, comptime s: Slot) *Limbs {
            return &st[@backingInt(s)];
        }

        fn init(st: *fe64.State) void {
            slot(st, .zero).* = .{ 0, 0, 0, 0 };
            slot(st, .d2).* = ed_d2;
            setIdentity(st);
        }

        fn setIdentity(st: *fe64.State) void {
            slot(st, .px).* = .{ 0, 0, 0, 0 };
            slot(st, .py).* = .{ 1, 0, 0, 0 };
            slot(st, .pz).* = .{ 1, 0, 0, 0 };
            slot(st, .pt).* = .{ 0, 0, 0, 0 };
        }

        /// `p = 2p`; `t` is produced only when `with_t` (the next operation
        /// is an addition).
        fn dbl(st: *fe64.State, comptime with_t: bool) void {
            // A = X², B = Y², C = 2Z², s = A + B, G = A − B, F = G + C,
            // E = s − (X+Y)²; X' = E·F, Y' = G·s, Z' = F·G, T' = E·s
            // (the textbook dbl-2008-hwcd with E, F, G, H negated, which keeps
            // every product positive).
            F.add(st, .ta, .px, .py);
            F.sq(st, .tb, .px);
            F.sq(st, .tc, .py);
            F.sq(st, .td, .pz);
            F.add(st, .td, .td, .td);
            F.add(st, .te, .tb, .tc);
            F.sub(st, .tf, .tb, .tc);
            F.add(st, .tg, .tf, .td);
            F.sq(st, .ta, .ta);
            F.sub(st, .ta, .te, .ta);
            F.fmul(st, .px, .ta, .tg);
            F.fmul(st, .py, .tf, .te);
            F.fmul(st, .pz, .tg, .tf);
            if (with_t) F.fmul(st, .pt, .ta, .te);
        }

        /// `p ± entry`, the entry in `n0 = y+x`, `n1 = y−x`, `n3 = 2d·t`
        /// (and `n2 = 2z` when not `affine`). `sub` adds the negated entry.
        fn addEntry(st: *fe64.State, comptime sub: bool, comptime is_affine: bool) void {
            F.add(st, .ta, .py, .px);
            F.sub(st, .tb, .py, .px);
            F.fmul(st, .tc, .ta, if (sub) .n1 else .n0); // A
            F.fmul(st, .td, .tb, if (sub) .n0 else .n1); // B
            F.fmul(st, .te, .pt, .n3); // C
            if (is_affine) F.add(st, .tf, .pz, .pz) else F.fmul(st, .tf, .pz, .n2); // D
            F.sub(st, .ta, .tc, .td); // E = A − B
            F.add(st, .tb, .tc, .td); // H = A + B
            F.sub(st, .tc, .tf, .te); // D − C
            F.add(st, .td, .tf, .te); // D + C
            const f: Slot = if (sub) .td else .tc;
            const g: Slot = if (sub) .tc else .td;
            F.fmul(st, .px, .ta, f);
            F.fmul(st, .py, g, .tb);
            F.fmul(st, .pz, f, g);
            F.fmul(st, .pt, .ta, .tb);
        }

        fn loadNiels(st: *fe64.State, e: *const Niels) void {
            slot(st, .n0).* = e.ypx;
            slot(st, .n1).* = e.ymx;
            slot(st, .n3).* = e.xy2d;
        }

        fn loadCached(st: *fe64.State, e: *const Cached) void {
            slot(st, .n0).* = e.ypx;
            slot(st, .n1).* = e.ymx;
            slot(st, .n2).* = e.z2;
            slot(st, .n3).* = e.t2d;
        }

        fn toCached(st: *fe64.State) Cached {
            F.add(st, .n0, .py, .px);
            F.sub(st, .n1, .py, .px);
            F.add(st, .n2, .pz, .pz);
            F.fmul(st, .n3, .pt, .d2);
            return .{ .ypx = slot(st, .n0).*, .ymx = slot(st, .n1).*, .z2 = slot(st, .n2).*, .t2d = slot(st, .n3).* };
        }

        /// Constant-time `n ← e·row[0]` for a signed digit in `[-16, 16]`:
        /// every entry is touched by a masked move, the sign is applied by
        /// swapping `y+x`/`y−x` and negating `2d·t`.
        fn selectComb(st: *fe64.State, row: *const [comb5_teeth]Niels, e: i8) void {
            const eu: u8 = @bitCast(e);
            const neg8: u8 = eu >> 7; // 1 iff e < 0 (u8, as `combSelect`: a u64 mask here became a branch)
            const abs: u8 = eu -% ((0 -% neg8) & (eu << 1));
            const neg: u64 = neg8;
            const V = @Vector(4, u64);
            var ypx: V = .{ 1, 0, 0, 0 };
            var ymx: V = .{ 1, 0, 0, 0 };
            var xy2d: V = .{ 0, 0, 0, 0 };
            comptime var k: u8 = 1;
            inline while (k <= comb5_teeth) : (k += 1) {
                const c: u64 = ((@as(usize, abs ^ k) -% 1) >> 8) & 1;
                const m: V = @splat(opaque_mask(0 -% c));
                const ent = &row[k - 1];
                const ey: V = ent.ypx;
                const em: V = ent.ymx;
                const ex: V = ent.xy2d;
                ypx ^= (ypx ^ ey) & m;
                ymx ^= (ymx ^ em) & m;
                xy2d ^= (xy2d ^ ex) & m;
            }
            const nm: V = @splat(opaque_mask(0 -% neg));
            const swap = (ypx ^ ymx) & nm;
            slot(st, .n0).* = ypx ^ swap;
            slot(st, .n1).* = ymx ^ swap;
            slot(st, .n3).* = xy2d;
            F.sub(st, .n2, .zero, .n3);
            const negated: V = slot(st, .n2).*;
            slot(st, .n3).* = xy2d ^ ((xy2d ^ negated) & nm);
        }

        /// `p ← s·B`, constant time in `s` (all 256 bits).
        fn combMulBase(st: *fe64.State, s: *const [32]u8) void {
            var e: [comb5_rows * 2]i8 = undefined;
            defer std.crypto.secureZero(i8, &e);
            combRecode5(s, &e);
            init(st);
            var i: usize = 1;
            while (i < e.len) : (i += 2) {
                selectComb(st, &comb_niels[i >> 1], e[i]);
                addEntry(st, false, true);
            }
            dbl(st, false);
            dbl(st, false);
            dbl(st, false);
            dbl(st, false);
            dbl(st, true);
            i = 0;
            while (i < e.len) : (i += 2) {
                selectComb(st, &comb_niels[i >> 1], e[i]);
                addEntry(st, false, true);
            }
        }

        /// Constant-time `n ← row[digit − 1]` over the 15 non-neutral multiples
        /// (digit 0 leaves the neutral element `(1, 1, 2, 0)`): every entry is
        /// touched by a masked move, nothing is indexed or branched on `digit`.
        fn selectCached(st: *fe64.State, tab: *const [15]Cached, digit: u4) void {
            const V = @Vector(4, u64);
            var ypx: V = .{ 1, 0, 0, 0 };
            var ymx: V = .{ 1, 0, 0, 0 };
            var z2: V = .{ 2, 0, 0, 0 };
            var t2d: V = .{ 0, 0, 0, 0 };
            comptime var k: u8 = 1;
            inline while (k <= 15) : (k += 1) {
                const c: u64 = ((@as(usize, @as(u8, digit) ^ k) -% 1) >> 8) & 1;
                const m: V = @splat(opaque_mask(0 -% c));
                const ent = &tab[k - 1];
                const e0: V = ent.ypx;
                const e1: V = ent.ymx;
                const e2: V = ent.z2;
                const e3: V = ent.t2d;
                ypx ^= (ypx ^ e0) & m;
                ymx ^= (ymx ^ e1) & m;
                z2 ^= (z2 ^ e2) & m;
                t2d ^= (t2d ^ e3) & m;
            }
            slot(st, .n0).* = ypx;
            slot(st, .n1).* = ymx;
            slot(st, .n2).* = z2;
            slot(st, .n3).* = t2d;
        }

        /// `p ← s·P` for a runtime point, constant time in `s` (all 256 bits,
        /// no reduction): the 4-bit window ladder of `ladderBody` on the 4×64
        /// field. `tab[i − 1] = i·P` for `i` in `1..15`, built with 14 additions.
        fn mulVar(st: *fe64.State, tab: *[15]Cached, pt: Edwards25519, s: *const [32]u8) void {
            init(st);
            slot(st, .px).* = limbsOfFe(pt.x);
            slot(st, .py).* = limbsOfFe(pt.y);
            slot(st, .pz).* = limbsOfFe(pt.z);
            slot(st, .pt).* = limbsOfFe(pt.t);
            tab[0] = toCached(st);
            for (1..15) |i| {
                loadCached(st, &tab[0]);
                addEntry(st, false, false);
                tab[i] = toCached(st);
            }
            setIdentity(st);
            var pos: usize = 252;
            while (true) : (pos -= 4) {
                const digit: u4 = @truncate(s[pos >> 3] >> @as(u3, @truncate(pos)));
                selectCached(st, tab, digit);
                addEntry(st, false, false);
                if (pos == 0) break;
                dbl(st, false);
                dbl(st, false);
                dbl(st, false);
                dbl(st, true);
            }
        }

        /// Canonical affine `x` and `y` of the point in the `p` slots.
        fn affine(st: *fe64.State) struct { x: [32]u8, y: [32]u8 } {
            F.invert(st, .zi, .pz);
            F.fmul(st, .ta, .px, .zi);
            F.fmul(st, .tb, .py, .zi);
            return .{ .x = fe64.toBytes(slot(st, .ta)), .y = fe64.toBytes(slot(st, .tb)) };
        }

        /// The canonical Montgomery `u` of the point in the `p` slots:
        /// `(Z + Y) / (Z − Y)`, which is `(1 + y) / (1 − y)`. The inversion
        /// maps 0 to 0 as std's does, so the neutral element (`Y = Z`) gives
        /// `u = 0`, the value std's field arithmetic gives for it.
        fn montgomeryU(st: *fe64.State) [32]u8 {
            F.add(st, .ta, .pz, .py);
            F.sub(st, .tb, .pz, .py);
            F.invert(st, .zi, .tb);
            F.fmul(st, .tc, .ta, .zi);
            return fe64.toBytes(slot(st, .tc));
        }

        fn encode(st: *fe64.State) [32]u8 {
            const a = affine(st);
            var out = a.y;
            out[31] ^= (a.x[0] & 1) << 7;
            return out;
        }

        /// Encodings of the point in `first` (x, y, z) and of the point in the
        /// `p` slots with ONE field inversion (simultaneous inversion).
        fn encodeTwo(st: *fe64.State, first: *const [3]Limbs) [2][32]u8 {
            slot(st, .n0).* = first[0];
            slot(st, .n1).* = first[1];
            slot(st, .n2).* = first[2];
            F.fmul(st, .tc, .pz, .n2); // z1·z2
            F.invert(st, .zi, .tc);
            F.fmul(st, .td, .zi, .pz); // 1/z1
            F.fmul(st, .te, .zi, .n2); // 1/z2
            F.fmul(st, .ta, .n0, .td);
            F.fmul(st, .tb, .n1, .td);
            F.fmul(st, .tf, .px, .te);
            F.fmul(st, .tg, .py, .te);
            var out: [2][32]u8 = .{ fe64.toBytes(slot(st, .tb)), fe64.toBytes(slot(st, .tg)) };
            out[0][31] ^= (fe64.toBytes(slot(st, .ta))[0] & 1) << 7;
            out[1][31] ^= (fe64.toBytes(slot(st, .tf))[0] & 1) << 7;
            return out;
        }

        /// All ones iff the canonical value of slot `a` is odd ("negative",
        /// RFC 9496 §4.1), as a mask the optimizer cannot turn into a branch.
        fn negMask(st: *fe64.State, comptime a: Slot) u64 {
            const b = fe64.toBytes(slot(st, a));
            return opaque_mask(0 -% @as(u64, b[0] & 1));
        }

        /// All ones iff slot `a` is zero mod p.
        fn zeroMask(st: *fe64.State, comptime a: Slot) u64 {
            const b = fe64.toBytes(slot(st, a));
            var acc: u8 = 0;
            for (b) |x| acc |= x;
            return opaque_mask(0 -% ((@as(u64, acc) -% 1) >> 63));
        }

        /// `dst ← src` iff `m` is all ones (`m` is all ones or zero).
        fn cmov(st: *fe64.State, comptime dst: Slot, comptime src: Slot, m: u64) void {
            const V = @Vector(4, u64);
            const d: V = slot(st, dst).*;
            const s: V = slot(st, src).*;
            const mv: V = @splat(m);
            slot(st, dst).* = d ^ ((d ^ s) & mv);
        }

        /// `a ← |a|`: the negation where the canonical value is odd.
        /// Uses slot `tmp`.
        fn absSlot(st: *fe64.State, comptime a: Slot, comptime tmp: Slot) void {
            F.sub(st, tmp, .zero, a);
            cmov(st, a, tmp, negMask(st, a));
        }

        /// The ristretto255 encoding (RFC 9496 §4.3.2) of the point in the
        /// `p` slots, `pt` included: std's `Ristretto255.toBytes` step by
        /// step, on this field. Every choice is a masked move; nothing
        /// branches on or indexes by a value of the point. `zero` must be
        /// set (`init`). Overwrites the temporaries, the `n` slots, `zi`
        /// and the inversion chain's slots; the `p` slots stay.
        fn ristrettoEncode(st: *fe64.State) [32]u8 {
            slot(st, .n0).* = fe_sqrtm1;
            slot(st, .n1).* = fe_invsqrt_a_minus_d;

            F.add(st, .ta, .pz, .py);
            F.sub(st, .tb, .pz, .py);
            F.fmul(st, .tc, .ta, .tb); // u1 = (Z+Y)(Z−Y)
            F.fmul(st, .td, .px, .py); // u2 = X·Y
            F.sq(st, .te, .td);
            F.fmul(st, .tf, .te, .tc); // v = u1·u2²

            // 1/√v as std's `sqrtRatioM1(1, v)`: x = v³·(v⁷)^((p−5)/8), then
            // x·√−1 where v·x² is −1 or −√−1, then |x|. RFC 9496 does not
            // ask whether v was a square (it is for an element of the
            // group); −√−1 is the non-square case, kept so the bytes are
            // std's for any point a caller put into the struct.
            F.sq(st, .te, .tf);
            F.fmul(st, .tg, .te, .tf); // v³
            F.sq(st, .te, .tg);
            F.fmul(st, .n2, .te, .tf); // v⁷
            F.pow2523(st, .zi, .n2);
            F.fmul(st, .n3, .zi, .tg); // x
            F.sq(st, .te, .n3);
            F.fmul(st, .n2, .te, .tf); // v·x²
            slot(st, .zi).* = .{ 1, 0, 0, 0 };
            F.add(st, .te, .n2, .zi);
            const minus_one = zeroMask(st, .te); // v·x² = −1
            F.add(st, .te, .n2, .n0);
            const minus_i = zeroMask(st, .te); // v·x² = −√−1
            F.fmul(st, .zi, .n3, .n0);
            cmov(st, .n3, .zi, minus_one | minus_i);
            absSlot(st, .n3, .zi);

            F.fmul(st, .te, .n3, .tc); // den1 = u1/√v
            F.fmul(st, .tg, .n3, .td); // den2 = u2/√v
            F.fmul(st, .zi, .te, .tg);
            F.fmul(st, .n2, .zi, .pt); // z_inv = den1·den2·T
            F.fmul(st, .ta, .px, .n0); // X·√−1
            F.fmul(st, .tb, .py, .n0); // Y·√−1
            F.fmul(st, .tc, .te, .n1); // den1/√(a−d)
            F.fmul(st, .td, .pt, .n2); // T·z_inv

            // Where T·z_inv is negative the point is rotated by a 4-torsion
            // point: x ← Y·√−1, y ← X·√−1, den_inv ← den1/√(a−d).
            const rotate = negMask(st, .td);
            slot(st, .zi).* = slot(st, .px).*;
            slot(st, .te).* = slot(st, .py).*;
            cmov(st, .zi, .tb, rotate);
            cmov(st, .te, .ta, rotate);
            cmov(st, .tg, .tc, rotate);

            F.fmul(st, .td, .zi, .n2); // x·z_inv
            F.sub(st, .ta, .zero, .te);
            cmov(st, .te, .ta, negMask(st, .td)); // y ← −y where x·z_inv is negative

            F.sub(st, .ta, .pz, .te);
            F.fmul(st, .tb, .ta, .tg); // s = (Z − y)·den_inv
            absSlot(st, .tb, .tc);
            return fe64.toBytes(slot(st, .tb));
        }

        fn toStd(st: *fe64.State) Edwards25519 {
            const x = fe64.toBytes(slot(st, .px));
            const y = fe64.toBytes(slot(st, .py));
            const z = fe64.toBytes(slot(st, .pz));
            const t = fe64.toBytes(slot(st, .pt));
            return .{ .x = Fe.fromBytes(x), .y = Fe.fromBytes(y), .z = Fe.fromBytes(z), .t = Fe.fromBytes(t) };
        }
    };
}

/// `s·p` for a runtime (non-base) point on the 4×64 field; same group element
/// as `ladderBody` (possibly another projective representative). The multiples
/// table and the working state are wiped.
noinline fn fastMulVar(comptime adx: bool, p: Edwards25519, s: *const [32]u8) Edwards25519 {
    const E = EdOps(adx);
    var st: fe64.State = undefined;
    var tab: [15]Cached = undefined;
    defer wipeState(&st);
    defer {
        const V = @Vector(2, u64);
        const w: [*]align(8) volatile V = @ptrCast(&tab);
        for (0..@sizeOf([15]Cached) / @sizeOf(V)) |i| w[i] = @splat(0);
    }
    E.mulVar(&st, &tab, p, s);
    return E.toStd(&st);
}

/// Signed odd-digit width-`w` representation of a PUBLIC scalar below 2^255:
/// `k = Σ out[i]·2^i`, every nonzero `out[i]` odd with `|out[i]| < 2^(w-1)`.
fn wnaf(comptime w: u6, k: *const [32]u8, out: *[257]i8) void {
    @memset(out, 0);
    var n: u256 = std.mem.readInt(u256, k, .little);
    std.debug.assert(n >> 255 == 0);
    const mask: u256 = (1 << w) - 1;
    var i: usize = 0;
    while (n != 0) : (i += 1) {
        if (n & 1 == 1) {
            var d: i32 = @intCast(n & mask);
            if (d >= (1 << (w - 1))) d -= 1 << w;
            out[i] = @intCast(d);
            if (d > 0) n -= @intCast(d) else n += @intCast(-d);
        }
        n >>= 1;
    }
}

/// Everything `Ed25519.Signature.verifyStrict` can answer.
pub const Ed25519VerifyError = std.crypto.errors.NonCanonicalError ||
    std.crypto.errors.EncodingError ||
    std.crypto.errors.IdentityElementError ||
    std.crypto.errors.WeakPublicKeyError ||
    std.crypto.errors.SignatureVerificationError;

/// `std.crypto.sign.Ed25519.Signature.verifyStrict`, faster: the same accept
/// and reject set and the same error for every input (differentially tested
/// against std), with the double-scalar multiplication `[s]B − [h]A` on the
/// 4×64 field where the target has MULX. Variable time — every input is
/// public.
///
/// `sig` is `R || S`, `pk` the encoded public key `A`. Checks, in std's order:
/// `S < L`; `A` decodes (std's lenient decoding) and is not the identity;
/// `R` is a canonical encoding; `R` decodes and is not the identity; `A` is
/// not of small order; `[S]B = R + [h]A` (cofactorless).
pub fn verifyEd25519Strict(sig: [64]u8, msg: []const u8, pk: [32]u8) Ed25519VerifyError!void {
    const r: [32]u8 = sig[0..32].*;
    const s: [32]u8 = sig[32..64].*;
    try Edwards25519.scalar.rejectNonCanonical(s);
    const a = try Edwards25519.fromBytes(pk);
    try a.rejectIdentity();
    try Edwards25519.rejectNonCanonical(r);
    var h = std.crypto.hash.sha2.Sha512.init(.{});
    h.update(&r);
    h.update(&pk);
    h.update(msg);
    var hram64: [64]u8 = undefined;
    h.final(&hram64);
    const hram = Edwards25519.scalar.reduce64(hram64);
    if (comptime !fast_ed) return verifyTailStd(a, r, s, hram);
    return if (comptime fe64.adx) verifyTailFast(true, a, r, s, hram) else verifyTailFast(false, a, r, s, hram);
}

/// `verifyEd25519Strict` plus the one refusal ed25519-dalek's
/// `VerifyingKey::verify_strict` (2.x) adds: a signature whose `R` is of
/// small order (in the 8-torsion) is `SignatureVerificationFailed`. That is
/// the verifier vodozemac uses for every Matrix signature (Olm, Megolm). A
/// small-order `A` is already refused by the strict check (`WeakPublicKey`);
/// with a prime-order `A` a small-order `R` cannot satisfy the cofactorless
/// equation, so the extra refusal only bites when `A` carries a torsion
/// component. Variable time — every input is public.
pub fn verifyEd25519Dalek(sig: [64]u8, msg: []const u8, pk: [32]u8) Ed25519VerifyError!void {
    try verifyEd25519Strict(sig, msg, pk);
    // `R` decoded and was not the identity inside the strict check.
    const r = Edwards25519.fromBytes(sig[0..32].*) catch return error.SignatureVerificationFailed;
    r.clearCofactor().rejectIdentity() catch return error.SignatureVerificationFailed;
}

/// What `verifyEd25519Zip215` can answer.
pub const Ed25519Zip215Error = std.crypto.errors.NonCanonicalError ||
    std.crypto.errors.EncodingError ||
    std.crypto.errors.SignatureVerificationError;

/// Ed25519 verification under the ZIP-215 rules (zcash/zips, BSD-2-Clause;
/// the acceptance set of ed25519-zebra and of consensus systems that follow
/// it): `A` and `R` may be non-canonical encodings (`y >= p`, or `x = 0` with
/// the sign bit set) and of any order, `S < L`, and the cofactored equation
/// `[8][S]B = [8]R + [8][k]A` with `k` over the bytes as given. Looser than
/// `verifyEd25519Strict`, so use it only where the protocol specifies it.
/// Variable time: every input is public.
pub fn verifyEd25519Zip215(sig: [64]u8, msg: []const u8, pk: [32]u8) Ed25519Zip215Error!void {
    const r: [32]u8 = sig[0..32].*;
    const s: [32]u8 = sig[32..64].*;
    try Edwards25519.scalar.rejectNonCanonical(s);
    const a = try decodeZip215(pk);
    const r_point = try decodeZip215(r);
    var h = std.crypto.hash.sha2.Sha512.init(.{});
    h.update(&r);
    h.update(&pk);
    h.update(msg);
    var hram64: [64]u8 = undefined;
    h.final(&hram64);
    const hram = Edwards25519.scalar.reduce64(hram64);

    // [8S]B - [k]([8]A) - [8]R = identity. std's double-base multiplication
    // refuses a low-order point, so a low-order A (its [8]A is the identity)
    // drops out of the sum.
    const a8 = a.clearCofactor();
    const low_order = isIdentityPoint(a8);
    const second = if (low_order) Edwards25519.basePoint else a8.neg();
    const second_scalar: [32]u8 = if (low_order) @splat(0) else hram;
    const sum = Edwards25519.basePoint.mulDoubleBasePublic(Edwards25519.scalar.mul8(s), second, second_scalar) catch
        unreachable; // both points are the base point or of prime order
    if (!isIdentityPoint(sum.sub(r_point.clearCofactor()))) return error.SignatureVerificationFailed;
}

fn isIdentityPoint(p: Edwards25519) bool {
    return p.x.isZero() and p.y.equivalent(p.z);
}

/// ZIP-215 point decoding: std's (which already takes `y >= p`), except that
/// `x = 0` with the sign bit set is accepted too.
fn decodeZip215(bytes: [32]u8) std.crypto.errors.EncodingError!Edwards25519 {
    var unsigned = bytes;
    unsigned[31] &= 0x7f;
    const p = try Edwards25519.fromBytes(unsigned); // the even-x root
    return if (bytes[31] >> 7 != 0) p.neg() else p;
}

/// The part of `verifyStrict` after the hash — std's own arithmetic.
fn verifyTailStd(a: Edwards25519, r: [32]u8, s: [32]u8, hram: [32]u8) Ed25519VerifyError!void {
    const expected_r = try Edwards25519.fromBytes(r);
    try expected_r.rejectIdentity();
    const sb_ah = try Edwards25519.basePoint.mulDoubleBasePublic(s, a.neg(), hram);
    const check = sb_ah.sub(expected_r);
    if (!(check.x.isZero() and check.y.equivalent(check.z))) return error.SignatureVerificationFailed;
}

/// The error std reports for an undecodable or identity `R`, if any.
fn rError(r: [32]u8) ?Ed25519VerifyError {
    const p = Edwards25519.fromBytes(r) catch |e| return e;
    p.rejectIdentity() catch |e| return e;
    return null;
}

fn verifyTailFast(comptime adx: bool, a: Edwards25519, r: [32]u8, s: [32]u8, hram: [32]u8) Ed25519VerifyError!void {
    const E = EdOps(adx);
    var st: fe64.State = undefined;
    E.init(&st);

    // A as a 4×64 point (z = 1).
    E.slot(&st, .px).* = limbsOfFe(a.x);
    E.slot(&st, .py).* = limbsOfFe(a.y);
    E.slot(&st, .pz).* = .{ 1, 0, 0, 0 };
    E.slot(&st, .pt).* = limbsOfFe(a.t);
    const a_cached = E.toCached(&st);
    const a_point = [4]fe64.Limbs{ E.slot(&st, .px).*, E.slot(&st, .py).*, E.slot(&st, .pz).*, E.slot(&st, .pt).* };

    // 2A, and the small-order test std makes on 4A: its x must not be zero.
    E.dbl(&st, true);
    const a2_cached = E.toCached(&st);
    E.dbl(&st, false);
    if (std.mem.allEqual(u8, &fe64.toBytes(E.slot(&st, .px)), 0)) {
        if (rError(r)) |e| return e;
        return error.WeakPublicKey;
    }

    // Odd multiples A, 3A, …, 15A.
    var tab: [8]Cached = undefined;
    tab[0] = a_cached;
    E.slot(&st, .px).* = a_point[0];
    E.slot(&st, .py).* = a_point[1];
    E.slot(&st, .pz).* = a_point[2];
    E.slot(&st, .pt).* = a_point[3];
    for (1..8) |i| {
        E.loadCached(&st, &a2_cached);
        E.addEntry(&st, false, false);
        tab[i] = E.toCached(&st);
    }

    var ea: [257]i8 = undefined;
    var eb: [257]i8 = undefined;
    wnaf(5, &hram, &ea);
    wnaf(base_wnaf_w, &s, &eb);
    var top: usize = 256;
    while (top > 0 and ea[top] == 0 and eb[top] == 0) top -= 1;

    E.setIdentity(&st);
    var i: usize = top + 1;
    while (i > 0) {
        i -= 1;
        const da = ea[i];
        const db = eb[i];
        if (i != top) {
            if (da != 0 or db != 0) E.dbl(&st, true) else E.dbl(&st, false);
        }
        if (da != 0) {
            // The equation is [s]B + [h](−A): A's digits are applied negated.
            if (da > 0) {
                E.loadCached(&st, &tab[@intCast(@divTrunc(da - 1, 2))]);
                E.addEntry(&st, true, false);
            } else {
                E.loadCached(&st, &tab[@intCast(@divTrunc(-da - 1, 2))]);
                E.addEntry(&st, false, false);
            }
        }
        if (db != 0) {
            if (db > 0) {
                E.loadNiels(&st, &base_odd_niels[@intCast(@divTrunc(db - 1, 2))]);
                E.addEntry(&st, false, true);
            } else {
                E.loadNiels(&st, &base_odd_niels[@intCast(@divTrunc(-db - 1, 2))]);
                E.addEntry(&st, true, true);
            }
        }
    }

    const aff = E.affine(&st);
    var enc = aff.y;
    enc[31] ^= (aff.x[0] & 1) << 7;
    if (std.mem.eql(u8, &enc, &r)) {
        // R = Q. std rejects an R with x = 0 (the identity and the order-2
        // point) as IdentityElement before it ever multiplies.
        if (std.mem.allEqual(u8, &aff.x, 0)) return error.IdentityElement;
        return;
    }
    if (rError(r)) |e| return e;
    return error.SignatureVerificationFailed;
}

/// `s·B` as the 32-byte Edwards encoding, constant time in `s` (all 256
/// bits read, as `mulBase`). With a 4×64 field this skips std's field
/// inversion in `toBytes`.
pub fn mulBaseEncode(s: [32]u8) [32]u8 {
    var sc = s;
    defer std.crypto.secureZero(u8, &sc);
    const r = mulBaseEncodeBody(&sc);
    burn.stack(fixed_base_burn);
    return r;
}

noinline fn mulBaseEncodeBody(sc: *const [32]u8) [32]u8 {
    if (comptime base_comb and fast_ed) {
        var st: fe64.State = undefined;
        defer wipeState(&st);
        if (comptime fe64.adx) {
            const E = EdOps(true);
            E.combMulBase(&st, sc);
            return E.encode(&st);
        } else {
            const E = EdOps(false);
            E.combMulBase(&st, sc);
            return E.encode(&st);
        }
    }
    return baseMul(sc).toBytes();
}

/// `mulBaseEncode(s1)` and `mulBaseEncode(s2)` with one shared field
/// inversion (Ed25519 signing encodes two points).
pub fn mulBaseEncode2(s1: [32]u8, s2: [32]u8) [2][32]u8 {
    if (comptime base_comb and fast_ed) {
        const r = fastBaseEncode2(s1, s2);
        burn.stack(fixed_base_burn);
        return r;
    }
    return .{ mulBaseEncode(s1), mulBaseEncode(s2) };
}

noinline fn fastBaseEncode2(s1: [32]u8, s2: [32]u8) [2][32]u8 {
    var a = s1;
    var b = s2;
    defer std.crypto.secureZero(u8, &a);
    defer std.crypto.secureZero(u8, &b);
    var st: fe64.State = undefined;
    defer wipeState(&st);
    const E = EdOps(fe64.adx);
    E.combMulBase(&st, &a);
    const first = [3]fe64.Limbs{ E.slot(&st, .px).*, E.slot(&st, .py).*, E.slot(&st, .pz).* };
    E.combMulBase(&st, &b);
    return E.encodeTwo(&st, &first);
}

/// `s * B` over Ristretto255 against the ristretto255 base point — the
/// fixed-base comb of `mulBase` (ristretto255's base point IS Edwards25519's,
/// `Ristretto255.basePoint.p`; pinned by a test below).
pub fn mulRistrettoBase(s: [32]u8) Ristretto255 {
    var sc = s;
    defer std.crypto.secureZero(u8, &sc);
    const r: Ristretto255 = .{ .p = baseMul(&sc) };
    burn.stack(fixed_base_burn);
    return r;
}

/// `mulRistrettoBase` with the scalar by pointer and the element written to
/// `out` (see `mulBaseInto`): the form for a secret `s`.
pub fn mulRistrettoBaseInto(out: *Ristretto255, s: *const [32]u8) void {
    out.* = .{ .p = baseMul(s) };
    burn.stack(fixed_base_burn);
}

/// The ristretto255 encoding of `p` (RFC 9496 §4.3.2): the 32 bytes that
/// std's `Ristretto255.toBytes` gives, for every point the struct can hold.
/// With a 4×64 field (`x86_64` with BMI2, built by LLVM) the inverse square
/// root, which is nearly all of an encoding, runs there; elsewhere this is
/// std's code.
///
/// Constant time in `p`, which can be a secret (an OPRF output before it is
/// hashed): every choice the encoding makes is a masked move. The element is
/// taken by pointer so that no copy of it is made for the call, the working
/// state is wiped and the dead stack below is burned.
pub fn encodeRistretto(p: *const Ristretto255) [32]u8 {
    const r = encodeRistrettoBody(p);
    burn.stack(burn.encode_burn);
    return r;
}

noinline fn encodeRistrettoBody(p: *const Ristretto255) [32]u8 {
    if (comptime fast_ed) {
        var st: fe64.State = undefined;
        defer wipeState(&st);
        const E = EdOps(fe64.adx);
        E.init(&st);
        E.slot(&st, .px).* = limbsOfFe(p.p.x);
        E.slot(&st, .py).* = limbsOfFe(p.p.y);
        E.slot(&st, .pz).* = limbsOfFe(p.p.z);
        E.slot(&st, .pt).* = limbsOfFe(p.p.t);
        return E.ristrettoEncode(&st);
    }
    return p.toBytes();
}

/// `s·B` as its ristretto255 encoding: `mulRistrettoBase(s.*).toBytes()` for
/// every 256-bit `s`, constant time in `s` (all bits read, no reduction).
/// With the comb on a 4×64 field the point is encoded where it was computed,
/// without the conversion to std's field and std's inverse square root.
/// The scalar is taken by pointer and never copied (see `mulBaseInto`).
pub fn mulRistrettoBaseEncode(s: *const [32]u8) [32]u8 {
    const r = mulRistrettoBaseEncodeBody(s);
    burn.stack(fixed_base_burn);
    return r;
}

noinline fn mulRistrettoBaseEncodeBody(s: *const [32]u8) [32]u8 {
    if (comptime base_comb and fast_ed) {
        var st: fe64.State = undefined;
        defer wipeState(&st);
        const E = EdOps(fe64.adx);
        E.combMulBase(&st, s);
        return E.ristrettoEncode(&st);
    }
    var p: Ristretto255 = .{ .p = baseMul(s) };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p));
    return encodeRistrettoBody(&p);
}

/// Everything `std.crypto.sign.Ed25519.KeyPair.sign` can answer (the same
/// set, so `signEd25519` drops in where that function's error set is named
/// by type).
pub const Ed25519SignError = std.crypto.errors.IdentityElementError ||
    std.crypto.errors.NonCanonicalError ||
    std.crypto.errors.KeyMismatchError ||
    std.crypto.errors.WeakPublicKeyError;

/// RFC 8032 §5.1.6 Ed25519 signing: `std.crypto.sign.Ed25519.KeyPair.sign`,
/// faster. The same signature bytes and the same error for every key pair,
/// message and `noise` (differentially tested against std below), with
/// `[r]B` on the fixed-base comb (`mulBaseEncode`, no field inversion in
/// std's `toBytes`) instead of std's window ladder.
///
/// Constant time in the seed, the secret scalar and the nonce. Trusts
/// `key_pair.public_key` exactly as far as std does: it is compared with the
/// copy embedded in `secret_key` (`error.KeyMismatch`), not re-derived from
/// the seed. `noise = null` is the deterministic RFC 8032 signature.
/// Secret intermediates are wiped, and the body runs one frame down with its
/// dead stack burned after it (`burn.sign_burn`, or `burn.sign_ladder_burn`
/// in a build without the comb): SHA-512's frames, the
/// by-value scalar copies of `mulBaseEncode`/`reduce64`/`mulAdd` are below
/// the reach of any local wipe.
pub fn signEd25519(
    key_pair: *const std.crypto.sign.Ed25519.KeyPair,
    msg: []const u8,
    noise: ?[std.crypto.sign.Ed25519.noise_length]u8,
) Ed25519SignError!std.crypto.sign.Ed25519.Signature {
    const sig = signEd25519Unburned(key_pair, msg, noise);
    burn.stack(signing_burn);
    return sig;
}

noinline fn signEd25519Unburned(
    key_pair: *const std.crypto.sign.Ed25519.KeyPair,
    msg: []const u8,
    noise: ?[std.crypto.sign.Ed25519.noise_length]u8,
) Ed25519SignError!std.crypto.sign.Ed25519.Signature {
    const pk = key_pair.public_key.toBytes();
    // std's check, without its early-exit compare: both operands are PUBLIC
    // keys, so the verdict is declassified for memcheck (a caller that taints
    // its whole key pair, `mls`'s ctgrind rows, would otherwise see a branch).
    var keys_match = std.crypto.timing_safe.eql([32]u8, key_pair.secret_key.publicKeyBytes(), pk);
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&keys_match));
    if (!keys_match) return error.KeyMismatch;

    var a: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &a);
    var prefix: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &prefix);
    expandSeed(&key_pair.secret_key, &a, &prefix);
    return signCore(&a, &prefix, &pk, false, msg, if (noise) |*z| z else null);
}

/// `signEd25519` for a caller that trusts nothing but the seed: the public
/// key embedded in `secret_key` is RE-DERIVED from the seed in every call
/// (`[a]B`, sharing one field inversion with `[r]B` on the comb) and compared,
/// `error.KeyMismatch` when they differ. A public half corrupted in memory (a
/// fault, a bit flip) is caught before two signatures of one message under two
/// public keys could leak the scalar. One SHA-512 expansion per call; a key
/// that signs many times wants `Ed25519Signer`. Burned as `signEd25519` is.
pub fn signEd25519Checked(
    secret_key: *const std.crypto.sign.Ed25519.SecretKey,
    msg: []const u8,
    noise: ?[std.crypto.sign.Ed25519.noise_length]u8,
) Ed25519SignError!std.crypto.sign.Ed25519.Signature {
    const sig = signEd25519CheckedUnburned(secret_key, msg, noise);
    burn.stack(signing_burn);
    return sig;
}

noinline fn signEd25519CheckedUnburned(
    secret_key: *const std.crypto.sign.Ed25519.SecretKey,
    msg: []const u8,
    noise: ?[std.crypto.sign.Ed25519.noise_length]u8,
) Ed25519SignError!std.crypto.sign.Ed25519.Signature {
    var a: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &a);
    var prefix: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &prefix);
    expandSeed(secret_key, &a, &prefix);
    const pk = secret_key.publicKeyBytes();
    return signCore(&a, &prefix, &pk, true, msg, if (noise) |*z| z else null);
}

/// When an `Ed25519Signer` re-derives its public key from the scalar.
pub const Ed25519PkCheck = enum {
    /// Once, in `initInto` (the default): a signature is ONE base
    /// multiplication.
    once_at_load,
    /// Also in every signature, as `signEd25519Checked` does: a second base
    /// multiplication per call (sharing the field inversion), so a public
    /// half corrupted after load is still caught.
    every_sign,
};

/// An Ed25519 key prepared for many signatures: the SHA-512 expansion of the
/// seed and the check that the embedded public half is `[a]B` are done once,
/// in `initInto`. Signatures are byte-identical to `signEd25519`'s (and std's)
/// for the same key, message and `noise`. Holds secrets (the clamped scalar
/// and the nonce prefix): keep it in place, never copy it by value, and
/// `deinit` wipes it.
pub const Ed25519Signer = struct {
    a: [32]u8,
    prefix: [32]u8,
    public_key: [32]u8,
    pk_check: Ed25519PkCheck,

    pub const InitError = error{KeyMismatch};

    /// Expand `secret_key`'s seed into `out` and check `[a]B` against the
    /// embedded public half (`error.KeyMismatch`, `out` zeroed). Burned.
    pub fn initInto(out: *Ed25519Signer, secret_key: *const std.crypto.sign.Ed25519.SecretKey, pk_check: Ed25519PkCheck) InitError!void {
        const ok = initUnburned(out, secret_key, pk_check);
        burn.stack(signing_burn);
        if (!ok) {
            std.crypto.secureZero(u8, std.mem.asBytes(out));
            return error.KeyMismatch;
        }
    }

    noinline fn initUnburned(out: *Ed25519Signer, secret_key: *const std.crypto.sign.Ed25519.SecretKey, pk_check: Ed25519PkCheck) bool {
        out.pk_check = pk_check;
        out.public_key = secret_key.publicKeyBytes();
        expandSeed(secret_key, &out.a, &out.prefix);
        var derived = mulBaseEncode(out.a);
        defer std.crypto.secureZero(u8, &derived);
        // Both operands are public keys once they agree; the verdict is
        // declassified for memcheck, as `signEd25519`'s embedded-key check.
        var ok = std.crypto.timing_safe.eql([32]u8, derived, out.public_key);
        std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&ok));
        return ok;
    }

    /// Wipe the prepared scalar, prefix and public key.
    pub fn deinit(self: *Ed25519Signer) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    /// RFC 8032 §5.1.6 over the prepared key; `noise = null` is the
    /// deterministic signature. Burned as `signEd25519` is.
    pub fn sign(self: *const Ed25519Signer, msg: []const u8, noise: ?[std.crypto.sign.Ed25519.noise_length]u8) Ed25519SignError!std.crypto.sign.Ed25519.Signature {
        const sig = signUnburned(self, msg, noise);
        burn.stack(signing_burn);
        return sig;
    }

    noinline fn signUnburned(self: *const Ed25519Signer, msg: []const u8, noise: ?[std.crypto.sign.Ed25519.noise_length]u8) Ed25519SignError!std.crypto.sign.Ed25519.Signature {
        return signCore(&self.a, &self.prefix, &self.public_key, self.pk_check == .every_sign, msg, if (noise) |*z| z else null);
    }
};

/// RFC 8032 §5.1.5: `a` = clamp(low half of SHA-512(seed)), `prefix` = the
/// high half. The hash is wiped; `a`/`prefix` are the caller's to wipe.
fn expandSeed(secret_key: *const std.crypto.sign.Ed25519.SecretKey, a: *[32]u8, prefix: *[32]u8) void {
    const Sha512 = std.crypto.hash.sha2.Sha512;
    var az: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &az);
    var seed = secret_key.seed();
    defer std.crypto.secureZero(u8, &seed);
    Sha512.hash(&seed, &az, .{});
    a.* = az[0..32].*;
    prefix.* = az[32..64].*;
    Edwards25519.scalar.clamp(a);
}

/// RFC 8032 §5.1.6 from the expanded key, shared by `signEd25519`,
/// `signEd25519Checked` and `Ed25519Signer`. `check_public_key`: re-derive
/// `[a]B` (with `[r]B`, one shared inversion) and compare it with
/// `public_key`; without it `public_key` is trusted to be `[a]B`. Not burned
/// itself: every caller runs it inside its own burned body.
fn signCore(
    a: *const [32]u8,
    prefix: *const [32]u8,
    public_key: *const [32]u8,
    check_public_key: bool,
    msg: []const u8,
    noise: ?*const [std.crypto.sign.Ed25519.noise_length]u8,
) Ed25519SignError!std.crypto.sign.Ed25519.Signature {
    const Sha512 = std.crypto.hash.sha2.Sha512;
    const sc = Edwards25519.scalar;

    // r = SHA-512([noise] || prefix || M) mod L — std's order, noise first.
    var nh = Sha512.init(.{});
    // Its buffer holds the tail of [noise] || prefix || M.
    defer std.crypto.secureZero(u8, std.mem.asBytes(&nh));
    if (noise) |z| nh.update(z);
    nh.update(prefix);
    nh.update(msg);
    var r64: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &r64);
    nh.final(&r64);
    var r = sc.reduce64(r64);
    defer std.crypto.secureZero(u8, &r);

    var r_bytes: [32]u8 = undefined;
    if (check_public_key) {
        const enc = mulBaseEncode2(a.*, r);
        // A mismatch means a corrupted key; the verdict compares two public
        // encodings, so it is declassified for memcheck.
        var pk_ok = std.crypto.timing_safe.eql([32]u8, enc[0], public_key.*);
        std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&pk_ok));
        if (!pk_ok) return error.KeyMismatch;
        r_bytes = enc[1];
    } else {
        r_bytes = mulBaseEncode(r);
    }
    // std's `basePoint.mul` rejects R = O (r = 0 mod L, probability 2^-252);
    // O encodes as y = 1, x = 0. The flag is computed without a branch; the
    // one branch is on that flag, a function of `R` — the public half of the
    // signature this function returns. It is therefore declassified for
    // memcheck (a no-op without `-fvalgrind`), as `X25519.sharedSecret`'s.
    var identity_encoding: [32]u8 = @splat(0);
    identity_encoding[0] = 1;
    var is_identity = std.crypto.timing_safe.eql([32]u8, r_bytes, identity_encoding);
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&is_identity));
    if (is_identity) return error.IdentityElement;

    var kh = Sha512.init(.{});
    kh.update(&r_bytes);
    kh.update(public_key);
    kh.update(msg);
    var k64: [64]u8 = undefined;
    kh.final(&k64);
    const k = sc.reduce64(k64);
    return .{ .r = r_bytes, .s = sc.mulAdd(k, a.*, r) };
}

// ── constant-time multi-scalar multiplication (audit `bulletproofs` B9) ───
//
// `Σ s_i·P_i` for SECRET scalars over caller-validated points, by Straus's
// interleaving (E. G. Straus, "Addition chains of vectors", Amer. Math.
// Monthly 71, 1964) with the same fixed 4-bit window and the same `pcSelect`
// as `mul`: every term gets its own 16-entry table, and all terms SHARE one
// chain of doublings — per window, one `pcSelect`+add per term, then four
// doublings for the whole group. That is the constant-time counterpart of
// the bucket (Pippenger) method, which is not: bucket membership depends on
// the scalar digits. It is the shape dalek's `MultiscalarMul` documents as
// constant-time, implemented here from the description.
//
// Cost per term drops from 64 adds + 252 doublings + a 14-operation table to
// 64 adds + 252/k doublings + the table, for chunks of k terms.
//
// Chunking: tables for `msm_chunk` terms live on the stack at once
// (8 × 16 points ≈ 21.5 KiB), so the function needs no allocator; a longer
// input is summed chunk by chunk. The chunk count and every loop bound depend
// on `scalars.len` only — public. Nothing branches on a scalar or on a digit.

/// Terms whose tables are held at once; a stack-size bound, not a tuning knob
/// the result depends on (any value gives the same point).
const msm_chunk = 8;

/// `Σ scalars[i]·points[i]` over Ristretto255, **constant-time in every
/// scalar** and total — the neutral element is a value. Each scalar is used
/// as-is, all 256 bits, exactly as `mulRistretto` uses it, and the result is
/// the same group element as the sum of the `mulRistretto` products.
/// Points are not validated (module doc comment). `scalars.len` must equal
/// `points.len`; a mismatch is a caller bug and panics — the lengths are
/// public, but an error union here would be the shape this module refuses.
///
/// Burned (`burn.zig`): the Straus pass left every scalar on the dead stack
/// (`stackprobe_test.zig`, 2026-10-08).
pub fn mulMultiRistretto(scalars: []const [32]u8, points: []const Ristretto255) Ristretto255 {
    const r = mulMultiUnburned(Ristretto255, scalars, points);
    burn.stack(burn.msm_burn);
    return .{ .p = r };
}

/// `Σ scalars[i]·points[i]` over Edwards25519, **constant-time in every
/// scalar** and total: `mulMultiRistretto` on raw curve points, for protocols
/// with secret scalars on Edwards25519 itself (FROST-style signing shares,
/// adaptor signatures) that would otherwise loop `mul` and sum. Each scalar is
/// used as-is, all 256 bits, and the result is the same point as the sum of
/// the `mul` products — torsion components included, since nothing reduces
/// or clears the cofactor. Points are not validated; `scalars.len` must equal
/// `points.len` (a mismatch panics, as in `mulMultiRistretto`). Burned, as
/// `mulMultiRistretto` is. (std's `Edwards25519.mulMulti` is variable-time,
/// "for public data".)
pub fn mulMulti(scalars: []const [32]u8, points: []const Edwards25519) Edwards25519 {
    const r = mulMultiUnburned(Edwards25519, scalars, points);
    burn.stack(burn.msm_burn);
    return r;
}

noinline fn mulMultiUnburned(comptime P: type, scalars: []const [32]u8, points: []const P) Edwards25519 {
    if (scalars.len != points.len) @panic(if (P == Ristretto255)
        "ct25519.mulMultiRistretto: scalars.len != points.len"
    else
        "ct25519.mulMulti: scalars.len != points.len");
    var total = Edwards25519.identityElement;
    var start: usize = 0;
    while (start < scalars.len) {
        const k = @min(msm_chunk, scalars.len - start);
        total = total.add(strausChunk(P, scalars[start..][0..k], points[start..][0..k]));
        start += k;
    }
    return total;
}

/// One Straus pass over at most `msm_chunk` terms; `P` is `Edwards25519` or
/// `Ristretto255` (whose `.p` is the Edwards representative).
fn strausChunk(comptime P: type, scalars: []const [32]u8, points: []const P) Edwards25519 {
    var tabs: [msm_chunk][16]Edwards25519 = undefined;
    for (tabs[0..points.len], points) |*t, pt| {
        const p: Edwards25519 = if (P == Ristretto255) pt.p else pt;
        t.* = if (p.is_base) base_pc else precompute(p); // branch on a PUBLIC flag
    }
    var q = Edwards25519.identityElement;
    var pos: usize = 252;
    while (true) : (pos -= 4) {
        for (tabs[0..scalars.len], scalars) |*t, *s| {
            const slot: u4 = @truncate(s[pos >> 3] >> @as(u3, @truncate(pos)));
            q = q.add(pcSelect(t, slot));
        }
        if (pos == 0) break;
        q = q.dbl().dbl().dbl().dbl();
    }
    return q;
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;
const scalar = Edwards25519.scalar;

test {
    // Opt-in micro-benchmark (audit C9); skips unless CT25519_BENCH is set.
    _ = @import("bench.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
    _ = @import("mutation_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("verify_vectors_test.zig");
}

/// Deterministic scalars — this module has no RNG and its tests must be
/// reproducible, so the "random" scalars are a SHA-512 stream reduced mod L.
fn nthScalar(n: u32) [32]u8 {
    var seed: [4]u8 = undefined;
    std.mem.writeInt(u32, &seed, n, .little);
    var wide: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(&seed, &wide, .{});
    return scalar.reduce64(wide);
}

test "mul: bit-exact against std's Edwards25519.mul on the base point" {
    var i: u32 = 0;
    while (i < 64) : (i += 1) {
        const s = nthScalar(i);
        const want = try Edwards25519.basePoint.mul(s);
        try testing.expectEqualSlices(u8, &want.toBytes(), &mulBase(s).toBytes());
    }
}

test "mul: bit-exact against std's Edwards25519.mul on non-base points" {
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        const p = try Edwards25519.basePoint.mul(nthScalar(i +% 1_000));
        const s = nthScalar(i +% 2_000);
        const want = try p.mul(s);
        try testing.expectEqualSlices(u8, &want.toBytes(), &mul(p, s).toBytes());
    }
}

test "mulRistretto: bit-exact against std's Ristretto255.mul" {
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        const p = try Ristretto255.basePoint.mul(nthScalar(i +% 3_000));
        const s = nthScalar(i +% 4_000);
        const want = try p.mul(s);
        try testing.expect(mulRistretto(p, s).equivalent(want));
        try testing.expectEqualSlices(u8, &want.toBytes(), &mulRistretto(p, s).toBytes());
    }
}

fn u256Bytes(v: u256) [32]u8 {
    var out: [32]u8 = undefined;
    std.mem.writeInt(u256, &out, v, .little);
    return out;
}

// The 4×64 variable-base multiplication against the std-field ladder it
// replaces (`ladderBody`, the fallback), expected values from the ladder and
// from std's own `mul`, never from `fastMulVar`: edge scalars (0, 1, 2, L−1,
// L, 2^252, 2^255, all-ones: all 256 bits are read), random ones, and
// random / basepoint / neutral / small-order points. Both field paths.
test "fastMulVar: bit-exact against the std-field ladder, edge scalars and points" {
    if (comptime !fast_ed) return error.SkipZigTest;
    const L: u256 = (1 << 252) + 27742317777372353535851937790883648493;
    var ones: [32]u8 = @splat(0xff);
    ones[31] = 0xff;
    const edge = [_][32]u8{
        u256Bytes(0),        u256Bytes(1),        u256Bytes(2), u256Bytes(15),
        u256Bytes(16),       u256Bytes(L - 1),    u256Bytes(L), u256Bytes(L + 1),
        u256Bytes(1 << 252), u256Bytes(1 << 255), ones,         u256Bytes((1 << 255) - 19),
    };
    var y_minus_one: [32]u8 = @splat(0xff);
    y_minus_one[0] = 0xec;
    y_minus_one[31] = 0x7f;
    var base = Edwards25519.basePoint;
    base.is_base = false;
    var pts: [8]Edwards25519 = .{
        base,
        Edwards25519.identityElement,
        try Edwards25519.fromBytes(y_minus_one), // order 2
        try Edwards25519.fromBytes(@splat(0)), // order 4
        undefined,
        undefined,
        undefined,
        undefined,
    };
    for (4..8) |i| pts[i] = try Edwards25519.basePoint.mul(nthScalar(@intCast(7_000 + i)));
    inline for (.{ false, true }) |adx| {
        if (comptime (if (adx) fe64.adx else fe64.bmi2)) {
            for (pts) |p| {
                for (edge) |s| {
                    try testing.expectEqualSlices(u8, &ladderBody(p, &s).toBytes(), &fastMulVar(adx, p, &s).toBytes());
                }
                var i: u32 = 0;
                while (i < 12) : (i += 1) {
                    const s = if (i % 2 == 0) nthScalar(8_000 + i) else blk: {
                        var raw = nthScalar(9_000 + i);
                        raw[31] |= 0xe0; // unreduced: bits 253..255 set
                        break :blk raw;
                    };
                    const want = ladderBody(p, &s).toBytes();
                    try testing.expectEqualSlices(u8, &want, &fastMulVar(adx, p, &s).toBytes());
                }
            }
            // std's own multiplication, where std answers (reduced scalar, non-identity result).
            for (pts[4..]) |p| for (0..8) |i| {
                const s = nthScalar(@intCast(10_000 + i));
                const want = try p.mul(s);
                try testing.expectEqualSlices(u8, &want.toBytes(), &fastMulVar(adx, p, &s).toBytes());
            };
        }
    }
}

test "mulRistretto: the public mulBody dispatch agrees with the ladder, zero and identity included" {
    const zero: [32]u8 = @splat(0);
    const g = try Ristretto255.basePoint.mul(nthScalar(11_000));
    const ident_r: Ristretto255 = .{ .p = Edwards25519.identityElement };
    for ([_][32]u8{ zero, nthScalar(11_001), u256Bytes(1) }) |s| {
        try testing.expectEqualSlices(u8, &ladderBody(g.p, &s).toBytes(), &mulRistretto(g, s).p.toBytes());
        try testing.expectEqualSlices(u8, &ident_r.toBytes(), &mulRistretto(ident_r, s).toBytes());
    }
    try testing.expectEqualSlices(u8, &zero, &mulRistretto(g, zero).toBytes());
}

test "mul: the neutral element is a VALUE, where std raises an error" {
    // This is the entire reason the module exists. std refuses both of
    // these; the whole point is that we do not, because refusing means
    // branching on a secret-derived value.
    const zero = @as([32]u8, @splat(0));
    try testing.expectError(error.IdentityElement, Edwards25519.basePoint.mul(zero));
    try testing.expectError(error.IdentityElement, Ristretto255.basePoint.mul(zero));

    const id_bytes = Edwards25519.identityElement.toBytes();
    try testing.expectEqualSlices(u8, &id_bytes, &mulBase(zero).toBytes());
    // The ristretto255 identity encodes as 32 zero bytes (RFC 9496 §4.3.2).
    try testing.expectEqualSlices(u8, &zero, &mulRistrettoBase(zero).toBytes());

    // `s = L` (the group order) is the other scalar that lands on the
    // neutral element without being all-zero bytes — the case a "reject an
    // all-zero scalar up front" guard would miss.
    var order: [32]u8 = undefined;
    std.mem.writeInt(u256, &order, scalar.field_order, .little);
    try testing.expectError(error.IdentityElement, Edwards25519.basePoint.mul(order));
    try testing.expectEqualSlices(u8, &id_bytes, &mulBase(order).toBytes());
    try testing.expectEqualSlices(u8, &zero, &mulRistrettoBase(order).toBytes());
}

test "mul: carries no error set, so no call site can branch on the scalar" {
    // The contagious half of the finding: std's `mul` returns an error
    // union, which forces every caller to branch a second time. Pin that
    // these do not, for all four entry points.
    inline for (.{ mul, mulBase, mulRistretto, mulRistrettoBase }) |f| {
        const ret = @typeInfo(@TypeOf(f)).@"fn".return_type.?;
        try testing.expect(@typeInfo(ret) != .error_union);
    }
    // ...and that std really is the shape we are describing.
    const std_ret = @typeInfo(@TypeOf(Edwards25519.mul)).@"fn".return_type.?;
    try testing.expect(@typeInfo(std_ret) == .error_union);
}

test "mulBase: re-derives RFC 8032 §7.1's published Ed25519 public keys" {
    // External anchor: the Ed25519 public key of RFC 8032 §7.1's TEST 1 and
    // TEST 2 is `[clamp(SHA-512(sk)[0..32])]B` encoded — a value published
    // by the RFC, not by us and not by std. A typo in either constant makes
    // this test red immediately.
    const Vector = struct { sk: *const [64]u8, pk: *const [64]u8 };
    const vectors = [_]Vector{
        .{
            .sk = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            .pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        },
        .{
            .sk = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            .pk = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        },
    };
    for (vectors) |v| {
        var sk: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&sk, v.sk);
        var want: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&want, v.pk);

        var h: [64]u8 = undefined;
        std.crypto.hash.sha2.Sha512.hash(&sk, &h, .{});
        var a: [32]u8 = h[0..32].*;
        scalar.clamp(&a);
        try testing.expectEqualSlices(u8, &want, &mulBase(a).toBytes());
    }
}

test "mul: reads ALL 256 scalar bits (no silent truncation of the top window)" {
    // Every other test in this file feeds a scalar that is either reduced
    // mod `L` (`nthScalar` ⇒ < 2^253) or clamped (RFC 8032 ⇒ bit 255 forced
    // to 0), so bit 255 is set in NONE of them. Masking it off inside `mul`
    // therefore used to leave the suite green — the audit's `I2` injection.
    // Oracles here are BOTH std's `mul` and a doubling chain, so this pins
    // the value and not merely std's agreement with us.
    var bit: u16 = 250;
    while (bit < 256) : (bit += 1) {
        var s = @as([32]u8, @splat(0));
        s[bit >> 3] = @as(u8, 1) << @as(u3, @truncate(bit));
        const ours = mulBase(s).toBytes();
        const want = try Edwards25519.basePoint.mul(s);
        try testing.expectEqualSlices(u8, &want.toBytes(), &ours);
        var chain = Edwards25519.basePoint;
        var i: u16 = 0;
        while (i < bit) : (i += 1) chain = chain.dbl();
        try testing.expectEqualSlices(u8, &chain.toBytes(), &ours);
    }
    // 2^256 - 1: an unreduced scalar far above `L`, to pin that nothing
    // silently reduces or rejects it.
    const ones = @as([32]u8, @splat(0xff));
    const want_ones = try Edwards25519.basePoint.mul(ones);
    try testing.expectEqualSlices(u8, &want_ones.toBytes(), &mulBase(ones).toBytes());
}

test "mul: degenerate INPUT points, where std refuses to answer at all" {
    // This module deliberately drops std's `WeakPublicKey` check on the
    // point (see the module doc comment), so it answers on inputs std
    // rejects — and those answers were previously untested. The oracle is
    // repeated addition: independent of std's ladder AND of this one.
    const s = nthScalar(9_001);
    try testing.expectEqualSlices(
        u8,
        &Edwards25519.identityElement.toBytes(),
        &mul(Edwards25519.identityElement, s).toBytes(),
    );

    // A point of order exactly 8 (asserted below) — the RFC 8032 §5.1.7
    // "small order" shape. std's `mul` refuses it outright.
    const torsion_bytes = [_]u8{
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
        0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
        0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
    };
    const t8 = try Edwards25519.fromBytes(torsion_bytes);
    try testing.expectError(error.WeakPublicKey, t8.mul(s));
    try testing.expectError(error.WeakPublicKey, t8.rejectLowOrder());

    const id_bytes = Edwards25519.identityElement.toBytes();
    var acc = Edwards25519.identityElement; // acc == k*t8
    var k: u8 = 0;
    while (k < 10) : (k += 1) {
        var sk = @as([32]u8, @splat(0));
        sk[0] = k;
        try testing.expectEqualSlices(u8, &acc.toBytes(), &mul(t8, sk).toBytes());
        // order exactly 8: identity at k = 0 and k = 8, nowhere between.
        const is_id = std.mem.eql(u8, &acc.toBytes(), &id_bytes);
        try testing.expectEqual(k % 8 == 0, is_id);
        acc = acc.add(t8);
    }
}

test "mulBaseInto and mulRistrettoBaseInto give what the by-value forms give, edge and full-width scalars, and leave the scalar as it was" {
    var cases: [12][32]u8 = undefined;
    cases[0] = @splat(0);
    cases[1] = @splat(0xff);
    cases[2] = @splat(0);
    cases[2][0] = 1;
    cases[3] = @splat(0);
    cases[3][31] = 0x80;
    var i: u32 = 4;
    while (i < cases.len) : (i += 1) cases[i] = nthScalar(i +% 9_000);
    for (&cases) |*s| {
        const before = s.*;
        // Filled first, so a form that wrote nothing would be seen.
        var p: Edwards25519 = mulBase(nthScalar(1));
        mulBaseInto(&p, s);
        try testing.expectEqualSlices(u8, &mulBase(before).toBytes(), &p.toBytes());
        var r: Ristretto255 = mulRistrettoBase(nthScalar(1));
        mulRistrettoBaseInto(&r, s);
        try testing.expectEqualSlices(u8, &mulRistrettoBase(before).toBytes(), &r.toBytes());
        try testing.expectEqualSlices(u8, &before, s);
    }
}

test "mulInto and mulRistrettoInto give what the by-value forms give, runtime and base point, and leave the scalar as it was" {
    var cases: [10][32]u8 = undefined;
    cases[0] = @splat(0);
    cases[1] = @splat(0xff);
    cases[2] = @splat(0);
    cases[2][0] = 1;
    cases[3] = @splat(0);
    cases[3][31] = 0x80;
    var i: u32 = 4;
    while (i < cases.len) : (i += 1) cases[i] = nthScalar(i +% 11_000);
    // A runtime point (the 4x64 path where the target has it) and the base
    // point itself (the ladder: `is_base` is set).
    const points = [_]Edwards25519{ mulBase(nthScalar(77)), Edwards25519.basePoint };
    for (points) |pt| {
        for (&cases) |*s| {
            const before = s.*;
            // Filled first, so a form that wrote nothing would be seen.
            var p: Edwards25519 = mulBase(nthScalar(1));
            mulInto(&p, pt, s);
            try testing.expectEqualSlices(u8, &mul(pt, before).toBytes(), &p.toBytes());
            var r: Ristretto255 = mulRistrettoBase(nthScalar(1));
            mulRistrettoInto(&r, .{ .p = pt }, s);
            try testing.expectEqualSlices(u8, &mulRistretto(.{ .p = pt }, before).toBytes(), &r.toBytes());
            try testing.expectEqualSlices(u8, &before, s);
        }
    }
}

test "mulBase/mulRistrettoBase take the comptime base table, and both table paths agree" {
    // The comptime table is reached only while std still marks its own base
    // points `is_base` — a std internal this module cannot enforce. If a std
    // upgrade ever built `Ristretto255.basePoint` from bytes instead, every
    // `mulRistrettoBase` call would quietly start doing an online 15-entry
    // precomputation and no other test would notice. Pin the precondition.
    try testing.expect(Edwards25519.basePoint.is_base);
    try testing.expect(Ristretto255.basePoint.p.is_base);

    // ...and the comptime-folded table must agree with the online one, so a
    // future divergence is a red test rather than only a slowdown.
    const b = try Edwards25519.fromBytes(Edwards25519.basePoint.toBytes());
    try testing.expect(!b.is_base);
    var i: u32 = 0;
    while (i < 8) : (i += 1) {
        const s = nthScalar(i +% 7_000);
        try testing.expectEqualSlices(u8, &mulBase(s).toBytes(), &mul(b, s).toBytes());
    }
}

// ── C3 comb: P5 evidence 1 + 2 (bit-exact KAT set and randomized
// differential against the pre-C3 algorithm). The reference is
// `mul(Edwards25519.basePoint, s)` / `mulRistretto(Ristretto255.basePoint, s)`:
// that is, byte for byte, the ladder `mulBase`/`mulRistrettoBase` ran before
// C3 (`git show 74645800:modules/ct25519/src/root.zig`), and it stays in the
// module exactly so this comparison never loses its oracle. Every comparison
// is on the canonical 32-byte encoding.

fn expectCombMatchesLadder(s: [32]u8) !void {
    try testing.expectEqualSlices(
        u8,
        &mul(Edwards25519.basePoint, s).toBytes(),
        &mulBase(s).toBytes(),
    );
    // `mulBase` dispatches to the 4x64 comb on BMI2 targets, so the portable
    // 4-bit comb (`combMulBase`/`combSelect`, what every other target ships)
    // needs its own call (mutation audit 2026-11-01: six mutants in it survived).
    try testing.expectEqualSlices(
        u8,
        &mul(Edwards25519.basePoint, s).toBytes(),
        &combMulBase(&s).toBytes(),
    );
    try testing.expectEqualSlices(
        u8,
        &mulRistretto(Ristretto255.basePoint, s).toBytes(),
        &mulRistrettoBase(s).toBytes(),
    );
}

test "C3 comb: every nibble value at every position vs the ladder (all 256 table entries, both signs, every carry)" {
    // `v·16^pos` for pos 0..63, v 0..15. v in 1..7 selects `+tab[pos/2][v-1]`;
    // v in 8..15 recodes to `-(16-v)` (magnitudes 8..1, the negative half)
    // with a carry into pos+1 — or, at pos 63, into `comb_carry`. Odd `pos`
    // go through the doubling pass, even ones do not. So this set reaches
    // every entry of `comb_table` with both signs and the carry point.
    var n: usize = 0;
    for (0..64) |pos| {
        for (0..16) |v| {
            var s = @as([32]u8, @splat(0));
            s[pos >> 1] = @as(u8, @intCast(v)) << @as(u3, @intCast(4 * (pos & 1)));
            try expectCombMatchesLadder(s);
            n += 1;
        }
    }
    try testing.expectEqual(@as(usize, 1024), n);
}

test "C3 comb: carry-chain and boundary scalars vs the ladder" {
    var order: [32]u8 = undefined;
    std.mem.writeInt(u256, &order, scalar.field_order, .little);
    const L: u256 = scalar.field_order;
    const ints = [_]u256{
        0, 1, 2, 7, 8, 9, 15, 16, 17,
        L - 1,          L,              L + 1,    2 * L,          ~L +% 1, // 2^256 - L
        1 << 252,       (1 << 252) - 1, 1 << 253, (1 << 255) - 1, 1 << 255,
        (1 << 255) + 1,
        ~@as(u256, 0), // 2^256 - 1: all 64 digits carry
        ~@as(u256, 0) - 1,
        0x8888888888888888888888888888888888888888888888888888888888888888, // every digit -8, carry ripples through all 64
        0x7777777777777777777777777777777777777777777777777777777777777777, // every digit +7, no carry
        0x7878787878787878787878787878787878787878787878787878787878787878,
        0x8787878787878787878787878787878787878787878787878787878787878787,
        0xf0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0,
        0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f,
        0x8000000000000000000000000000000000000000000000000000000000000000,
        0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
        0x0000000000000000000000000000000000000000000000000000000000000008,
        0x00000000000000000000000000000000ffffffffffffffffffffffffffffffff,
        0xffffffffffffffffffffffffffffffff00000000000000000000000000000000,
    };
    for (ints) |x| {
        var s: [32]u8 = undefined;
        std.mem.writeInt(u256, &s, x, .little);
        try expectCombMatchesLadder(s);
    }
    try testing.expectEqualSlices(u8, &order, &blk: {
        var s: [32]u8 = undefined;
        std.mem.writeInt(u256, &s, ints[10], .little);
        break :blk s;
    });
}

test "C3 comb: randomized differential vs the ladder (full 256-bit and reduced scalars)" {
    // Debug is ~50x slower per multiply; the ReleaseFast lane carries the volume.
    const count: usize = if (@import("builtin").mode == .debug) 200 else 20_000;
    var prng = std.Random.DefaultPrng.init(0xC3_C0_4B_25_51_9E);
    const random = prng.random();
    for (0..count) |i| {
        var s: [32]u8 = undefined;
        random.bytes(&s); // unreduced, all 256 bits live
        if (i % 2 == 1) s = scalar.reduce(s);
        try expectCombMatchesLadder(s);
    }
}

test "C3 comb: the recoding reconstructs every 256-bit scalar, digits in [-8, 7]" {
    // Isolates `combRecode` from the table: a recoding fault that happens to
    // cancel in the point arithmetic still shows up here as an integer.
    var prng = std.Random.DefaultPrng.init(0x5EC0DE);
    const random = prng.random();
    const fixed = [_]u256{ 0, ~@as(u256, 0), 0x8888888888888888888888888888888888888888888888888888888888888888 };
    for (0..2000 + fixed.len) |i| {
        var s: [32]u8 = undefined;
        if (i < fixed.len) std.mem.writeInt(u256, &s, fixed[i], .little) else random.bytes(&s);
        var e: [64]i8 = undefined;
        const carry = combRecode(&s, &e);
        try testing.expect(carry <= 1);
        var acc: i512 = @as(i512, carry) << 256;
        var k: usize = 64;
        while (k > 0) {
            k -= 1;
            try testing.expect(e[k] >= -8 and e[k] <= 7);
            acc += @as(i512, e[k]) << @as(u9, @intCast(4 * k));
        }
        try testing.expectEqual(@as(i512, std.mem.readInt(u256, &s, .little)), acc);
    }
}

test "C3 comb: the table holds (k+1)·16^(2j)·B and the carry point is 2^256·B" {
    // Independent of the comb's evaluation order: each entry against the
    // ladder on the scalar it claims to be. 2^256·B has no 32-byte scalar, so
    // it is checked as 16·(2^252·B), i.e. four doublings of a ladder result.
    for (0..comb_rows) |j| {
        for (0..comb_teeth) |k| {
            var s = @as([32]u8, @splat(0));
            s[j] = @intCast(k + 1); // byte j = 16^(2j)
            try testing.expectEqualSlices(u8, &mul(Edwards25519.basePoint, s).toBytes(), &comb_table[j][k].toBytes());
        }
    }
    var s252 = @as([32]u8, @splat(0));
    s252[31] = 0x10;
    const want = mul(Edwards25519.basePoint, s252).dbl().dbl().dbl().dbl();
    try testing.expectEqualSlices(u8, &want.toBytes(), &comb_carry.toBytes());
    // ristretto255's base point is Edwards25519's, which `mulRistrettoBase`
    // relies on when it calls the Edwards comb.
    try testing.expectEqualSlices(u8, &Edwards25519.basePoint.toBytes(), &Ristretto255.basePoint.p.toBytes());
}

// ── B9 MSM: P5 evidence 1 + 2 against the loop it replaces ───────────────
// The reference is the sum of `mulRistretto` products — exactly what
// `bulletproofs`' `multiScalarMul` computed before B9, one ladder per term.

fn naiveMulMulti(scalars: []const [32]u8, points: []const Ristretto255) Ristretto255 {
    var acc = Edwards25519.identityElement;
    for (scalars, points) |s, p| acc = acc.add(mulRistretto(p, s).p);
    return .{ .p = acc };
}

fn edgeScalar(i: usize) [32]u8 {
    var s: [32]u8 = undefined;
    const L: u256 = scalar.field_order;
    const v: u256 = switch (i % 6) {
        0 => 0,
        1 => 1,
        2 => L - 1,
        3 => L,
        4 => ~@as(u256, 0),
        else => 0x8888888888888888888888888888888888888888888888888888888888888888,
    };
    std.mem.writeInt(u256, &s, v, .little);
    return s;
}

test "B9 mulMultiRistretto: bit-exact vs the per-term ladder sum across every chunk boundary" {
    const debug = @import("builtin").mode == .debug;
    const sizes = [_]usize{ 0, 1, 2, 7, 8, 9, 15, 16, 17, 24, 33, 64 };
    const trials: usize = if (debug) 2 else 40;
    var prng = std.Random.DefaultPrng.init(0xB9_5_7A_05);
    const random = prng.random();
    var scalars: [64][32]u8 = undefined;
    var points: [64]Ristretto255 = undefined;
    var compared: usize = 0;
    for (sizes) |n| {
        if (debug and n > 17) continue;
        for (0..trials) |trial| {
            for (0..n) |i| {
                // mix raw 256-bit, reduced and edge scalars
                random.bytes(&scalars[i]);
                if ((i + trial) % 3 == 1) scalars[i] = scalar.reduce(scalars[i]);
                if ((i + trial) % 5 == 2) scalars[i] = edgeScalar(i + trial);
                // mix random multiples, the flagged base point, a decoded (unflagged)
                // base point and the identity
                points[i] = switch ((i + 2 * trial) % 7) {
                    0 => Ristretto255.basePoint,
                    1 => .{ .p = Edwards25519.identityElement },
                    2 => try Ristretto255.fromBytes(Ristretto255.basePoint.toBytes()),
                    else => blk: {
                        var k: [64]u8 = undefined;
                        random.bytes(&k);
                        break :blk .{ .p = mulBase(scalar.reduce64(k)) };
                    },
                };
            }
            const want = naiveMulMulti(scalars[0..n], points[0..n]);
            const got = mulMultiRistretto(scalars[0..n], points[0..n]);
            try testing.expectEqualSlices(u8, &want.toBytes(), &got.toBytes());
            compared += 1;
        }
    }
    try testing.expect(compared >= if (debug) 18 else 480);
}

test "B9 mulMultiRistretto: one term equals mulRistretto; zero terms are the identity; no error set" {
    const zero = @as([32]u8, @splat(0));
    try testing.expectEqualSlices(u8, &zero, &mulMultiRistretto(&.{}, &.{}).toBytes());
    const p = try Ristretto255.fromBytes(Ristretto255.basePoint.toBytes());
    for (0..6) |i| {
        const s = edgeScalar(i);
        try testing.expectEqualSlices(u8, &mulRistretto(p, s).toBytes(), &mulMultiRistretto(&.{s}, &.{p}).toBytes());
    }
    const ret = @typeInfo(@TypeOf(mulMultiRistretto)).@"fn".return_type.?;
    try testing.expect(@typeInfo(ret) != .error_union);
}

test "mulMulti (Edwards): bit-exact vs the per-term mul sum, torsion points included, across every chunk boundary" {
    const debug = @import("builtin").mode == .debug;
    const sizes = [_]usize{ 0, 1, 2, 7, 8, 9, 16, 17, 33 };
    const trials: usize = if (debug) 2 else 30;
    var prng = std.Random.DefaultPrng.init(0xED_5_7A_05);
    const random = prng.random();
    // Low-order points: (0, -1) of order 2 and (√−1, 0) of order 4. Ristretto
    // hides them; on the raw curve they are a valid input, and the product
    // must carry their component exactly as `mul` does.
    var y_minus_one: [32]u8 = @splat(0xff);
    y_minus_one[0] = 0xec;
    y_minus_one[31] = 0x7f;
    const t2 = try Edwards25519.fromBytes(y_minus_one);
    const t4 = try Edwards25519.fromBytes(@splat(0));
    var scalars: [33][32]u8 = undefined;
    var points: [33]Edwards25519 = undefined;
    var compared: usize = 0;
    for (sizes) |n| {
        if (debug and n > 17) continue;
        for (0..trials) |trial| {
            for (0..n) |i| {
                random.bytes(&scalars[i]);
                if ((i + trial) % 3 == 1) scalars[i] = scalar.reduce(scalars[i]);
                if ((i + trial) % 5 == 2) scalars[i] = edgeScalar(i + trial);
                var k: [64]u8 = undefined;
                random.bytes(&k);
                const r = mulBase(scalar.reduce64(k));
                points[i] = switch ((i + 2 * trial) % 7) {
                    0 => Edwards25519.basePoint,
                    1 => Edwards25519.identityElement,
                    2 => try Edwards25519.fromBytes(Edwards25519.basePoint.toBytes()),
                    3 => r.add(t2),
                    4 => r.add(t4),
                    else => r,
                };
            }
            var want = Edwards25519.identityElement;
            for (scalars[0..n], points[0..n]) |sc, pt| want = want.add(mul(pt, sc));
            const got = mulMulti(scalars[0..n], points[0..n]);
            try testing.expectEqualSlices(u8, &want.toBytes(), &got.toBytes());
            compared += 1;
        }
    }
    try testing.expect(compared >= if (debug) 14 else 270);
}

test "mulMulti (Edwards): bit-exact vs std's variable-time Edwards25519.mulMulti on public data" {
    // std's MSM is an independent implementation (its own tables and
    // windowing, variable-time); on prime-order points and reduced scalars,
    // where it raises no error, the two must give the same point.
    var prng = std.Random.DefaultPrng.init(0x57D_3D);
    const random = prng.random();
    inline for (.{ 1, 2, 3, 5, 9 }) |n| {
        for (0..8) |_| {
            var ss: [n][32]u8 = undefined;
            var ps: [n]Edwards25519 = undefined;
            for (&ss, &ps) |*sc, *pt| {
                var k: [64]u8 = undefined;
                random.bytes(&k);
                sc.* = scalar.reduce64(k);
                random.bytes(&k);
                pt.* = mulBase(scalar.reduce64(k));
            }
            const want = try Edwards25519.mulMulti(n, ps, ss);
            try testing.expectEqualSlices(u8, &want.toBytes(), &mulMulti(&ss, &ps).toBytes());
        }
    }
}

test "verifyEd25519Zip215: the 196 small-order cases of ed25519-zebra's test set are all valid" {
    // tests/small_order.rs of ed25519-zebra (MIT OR Apache-2.0): A and R over the
    // 8 canonical torsion encodings and the 6 low-order non-canonical ones,
    // S = 0, message "Zcash"; all 196 are valid under ZIP-215.
    const generator = try Edwards25519.fromBytes(hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"));
    var encodings: [14][32]u8 = undefined;
    var point = Edwards25519.identityElement;
    for (encodings[0..8]) |*e| {
        e.* = point.toBytes();
        point = point.add(generator);
    }
    encodings[8] = hex32("0100000000000000000000000000000000000000000000000000000000000080");
    encodings[9] = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    encodings[10] = hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    encodings[11] = hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    encodings[12] = hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    encodings[13] = hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    for (encodings[0..8], 0..) |e, i| for (encodings[0..i]) |f| try testing.expect(!std.mem.eql(u8, &e, &f));

    var strict_refused: usize = 0;
    for (encodings) |a| for (encodings) |r| {
        const sig: [64]u8 = r ++ @as([32]u8, @splat(0));
        try verifyEd25519Zip215(sig, "Zcash", a);
        verifyEd25519Strict(sig, "Zcash", a) catch {
            strict_refused += 1;
        };
    };
    try testing.expectEqual(@as(usize, 196), strict_refused);
}

test "verifyEd25519Zip215: honest signatures, a changed message, S not below L, an undecodable point" {
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(11));
    const pk = kp.public_key.toBytes();
    const sig = (try kp.sign("message", null)).toBytes();
    try verifyEd25519Zip215(sig, "message", pk);
    try testing.expectError(error.SignatureVerificationFailed, verifyEd25519Zip215(sig, "messagf", pk));

    // S + L satisfies the equation but not the range.
    const order = hex32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    var big = sig;
    var carry: u16 = 0;
    for (big[32..], order) |*b, l| {
        const sum = @as(u16, b.*) + l + carry;
        b.* = @truncate(sum);
        carry = sum >> 8;
    }
    try testing.expectError(error.NonCanonical, verifyEd25519Zip215(big, "message", pk));

    // y = 2 is not on the curve.
    const off_curve = hex32("0200000000000000000000000000000000000000000000000000000000000000");
    try testing.expectError(error.InvalidEncoding, verifyEd25519Zip215(sig, "message", off_curve));
}

test "verifyEd25519Zip215: the hash takes R as it was sent, not its canonical encoding" {
    // R = the identity, once as y = 1 and once as y = p + 1. Then [S]B = [k]A, so S = k * a for the k over exactly
    // these octets; a verifier that hashed the canonical encoding would compute another k for the second one.
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(12));
    const pk = kp.public_key.toBytes();
    var az: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(&kp.secret_key.seed(), &az, .{});
    var a = az[0..32].*;
    Edwards25519.scalar.clamp(&a);
    var sigs: [2][64]u8 = undefined;
    for ([_][]const u8{
        "0100000000000000000000000000000000000000000000000000000000000000",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    }, &sigs) |encoding, *sig| {
        var r: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&r, encoding);
        var h = std.crypto.hash.sha2.Sha512.init(.{});
        h.update(&r);
        h.update(&pk);
        h.update("message");
        const k = Edwards25519.scalar.reduce64(h.finalResult());
        const s = Edwards25519.scalar.mul(k, a);
        sig.* = r ++ s;
        try verifyEd25519Zip215(sig.*, "message", pk);
    }
    // The two encodings give two different S: with the S of the one and the octets of the other it fails.
    try testing.expect(!std.mem.eql(u8, sigs[0][32..], sigs[1][32..]));
    const crossed: [64]u8 = sigs[1][0..32].* ++ sigs[0][32..].*;
    try testing.expectError(error.SignatureVerificationFailed, verifyEd25519Zip215(crossed, "message", pk));
}

test "mulMulti (Edwards): one term equals mul; zero terms are the identity; no error set" {
    const id_bytes = Edwards25519.identityElement.toBytes();
    try testing.expectEqualSlices(u8, &id_bytes, &mulMulti(&.{}, &.{}).toBytes());
    const p = try Edwards25519.fromBytes(Edwards25519.basePoint.toBytes());
    for (0..6) |i| {
        const s = edgeScalar(i);
        try testing.expectEqualSlices(u8, &mul(p, s).toBytes(), &mulMulti(&.{s}, &.{p}).toBytes());
    }
    const ret = @typeInfo(@TypeOf(mulMulti)).@"fn".return_type.?;
    try testing.expect(@typeInfo(ret) != .error_union);
}

test "mul: is additively homomorphic in the scalar (fold-boundary sanity)" {
    // Independent of std: `(a+b)*P == a*P + b*P` exercises the window
    // carry/fold seams that a differential over reduced scalars can miss.
    var i: u32 = 0;
    while (i < 16) : (i += 1) {
        const a = nthScalar(i +% 5_000);
        const b = nthScalar(i +% 6_000);
        const sum = scalar.add(a, b);
        const lhs = mulBase(sum);
        const rhs = mulBase(a).add(mulBase(b));
        try testing.expectEqualSlices(u8, &lhs.toBytes(), &rhs.toBytes());
    }
}

// ── X25519 on the comb ───────────────────────────────────────────────────

test "X25519: RFC 7748 §6.1's published key pairs and shared secret" {
    const alice_sk = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const alice_pk = hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    const bob_sk = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    const bob_pk = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    const shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    const alice = try X25519.KeyPair.generateDeterministic(alice_sk);
    const bob = try X25519.KeyPair.generateDeterministic(bob_sk);
    try testing.expectEqualSlices(u8, &alice_pk, &alice.public_key);
    try testing.expectEqualSlices(u8, &bob_pk, &bob.public_key);
    try testing.expectEqualSlices(u8, &alice_sk, &alice.secret_key);
    try testing.expectEqualSlices(u8, &shared, &(try x25519Value(&alice.secret_key, bob.public_key)));
    try testing.expectEqualSlices(u8, &shared, &(try x25519Value(&bob.secret_key, alice.public_key)));
}

test "X25519: recoverPublicKey is bit-exact with std over random and edge seeds" {
    // Raw 32-byte seeds, NOT reduced: X25519 clamps, so every bit pattern is a
    // legal secret and the top bits are exercised (bit 255 cleared, 254 set).
    var seed: [32]u8 = undefined;
    var n: u32 = 0;
    while (n < 512) : (n += 1) {
        var wide: [64]u8 = undefined;
        std.crypto.hash.sha2.Sha512.hash(std.mem.asBytes(&n), &wide, .{});
        seed = wide[0..32].*;
        try testing.expectEqualSlices(u8, &std.crypto.dh.X25519.recoverPublicKey(seed), &(try X25519.recoverPublicKey(seed)));
    }
    for ([_][32]u8{ @splat(0), @splat(0xff), [_]u8{1} ++ @as([31]u8, @splat(0)), @as([31]u8, @splat(0)) ++ [_]u8{0x80}, [_]u8{7} ++ @as([30]u8, @splat(0)) ++ [_]u8{0x40} }) |s| {
        try testing.expectEqualSlices(u8, &std.crypto.dh.X25519.recoverPublicKey(s), &(try X25519.recoverPublicKey(s)));
    }
}

test "X25519 key generation on the 4×64 field (P15): the comb's Montgomery u is std's conversion of the same point, for unclamped scalars and the neutral element too" {
    if (comptime !(base_comb and fast_ed)) return error.SkipZigTest;
    // Not clamped here, so the cases `recoverPublicKey` cannot reach are in:
    // 0 and the group order give the neutral element (Y = Z, the inversion of
    // 0), order − 1 the negated base point.
    var order: [32]u8 = undefined;
    std.mem.writeInt(u256, &order, scalar.field_order, .little);
    var order_m1 = order;
    order_m1[0] -= 1;
    var cases: [5 + 64][32]u8 = undefined;
    cases[0..5].* = .{ @splat(0), order, order_m1, [_]u8{1} ++ @as([31]u8, @splat(0)), @splat(0xff) };
    for (cases[5..], 0..) |*c, i| {
        var wide: [64]u8 = undefined;
        std.crypto.hash.sha2.Sha512.hash(std.mem.asBytes(&@as(u32, @intCast(i))), &wide, .{});
        c.* = wide[32..64].*;
    }
    for (cases, 0..) |s, i| {
        errdefer std.debug.print("case {d}: s={x}\n", .{ i, s });
        const want = montgomeryU(fastBaseMul(&s));
        try testing.expectEqualSlices(u8, &want, &fastBaseMulU(&s));
        // The same point by the window ladder on std's field, converted by std.
        try testing.expectEqualSlices(u8, &montgomeryU(ladderBody(Edwards25519.basePoint, &s)), &want);
    }
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &fastBaseMulU(&cases[0]));
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &fastBaseMulU(&order));
}

test "X25519: a key pair from the comb agrees with a std key pair on the shared secret" {
    const seed_a: [32]u8 = @splat(0x42);
    const seed_b: [32]u8 = @splat(0x24);
    const ours = try X25519.KeyPair.generateDeterministic(seed_a);
    const theirs = std.crypto.dh.X25519.KeyPair.generateDeterministic(seed_b);
    const k1 = try x25519Value(&ours.secret_key, theirs.public_key);
    const k2 = try std.crypto.dh.X25519.scalarmult(theirs.secret_key, ours.public_key);
    try testing.expectEqualSlices(u8, &k1, &k2);
    try testing.expectEqual(X25519.KeyPair, @TypeOf(X25519.KeyPair.generate(testing.io)));
}

const testkit = @import("testkit");
const hex32 = testkit.hex.literal;

// ── X25519 shared secret on the 4×64 field (P6) ──────────────────────────

const all_x25519_backends = [_]X25519Backend{ .stdlib, .mulx, .s2n };

/// Every backend compiled into this build, forced in turn. `.stdlib` is
/// always there; the asm ones exist on an x86-64 LLVM build whose target
/// has BMI2 (and ADX) — the native build on any x86-64 CI runner or laptop.
fn x25519BackendCount() usize {
    var n: usize = 0;
    for (all_x25519_backends) |b| n += @intFromBool(test_hooks.available(b));
    return n;
}

test "P6 X25519: the dispatch follows the target's CPU features" {
    const want: X25519Backend = if (s2n_x25519_ok) .s2n else if (fe64.bmi2) .mulx else .stdlib;
    try testing.expectEqual(want, test_hooks.default);
    if (builtin.cpu.arch == .x86_64 and builtin.zig_backend == .stage2_llvm) {
        const f = builtin.cpu.features;
        try testing.expectEqual(std.Target.x86.featureSetHas(f, .bmi2), test_hooks.available(.mulx));
        try testing.expectEqual(std.Target.x86.featureSetHas(f, .bmi2) and std.Target.x86.featureSetHas(f, .adx), test_hooks.available(.s2n));
    }
}

test "P12 X25519: the s2n block restores rbx, rbp, r12-r15, rdi/rsi/rdx and rsp, and leaves the red zone alone" {
    // The wrapper contract `s2nLadder` relies on (`tools/port_s2n_x25519.py`):
    // LLVM may keep values in callee-saved registers, in the three input
    // registers and below rsp (red zone) across the block. A Debug test of the
    // result alone cannot see a broken wrapper; this one runs the body inside
    // an asm block that plants canaries first and checks them after, in any mode.
    if (comptime !fe64.adx) return error.SkipZigTest;
    const k = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    const u = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    const want = hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    var out: [32]u8 = undefined;
    // Own 512-byte frame first, so the canaries below the new rsp are not in
    // LLVM's red zone of this test function. rbx = rsp, r12 = canary,
    // r13..r15 = the input registers, rbp saved at [rsp].
    const bad = asm volatile (".intel_syntax noprefix\n" ++
            \\lea rsp, [rsp-512]
            \\mov [rsp], rbp
            \\mov rbx, rsp
            \\mov r12, 0x5a5ac3c35a5ac3c3
            \\mov r13, rdi
            \\mov r14, rsi
            \\mov r15, rdx
            \\mov [rsp-8], r12
            \\mov [rsp-128], r12
            \\
        ++ "\n.att_syntax prefix\n" ++ s2n_x25519.x25519 ++ "\n.intel_syntax noprefix\n" ++
            \\xor eax, eax
            \\mov rcx, rsp
            \\xor rcx, rbx
            \\or rax, rcx
            \\mov rcx, 0x5a5ac3c35a5ac3c3
            \\xor rcx, r12
            \\or rax, rcx
            \\mov rcx, [rsp-8]
            \\xor rcx, r12
            \\or rax, rcx
            \\mov rcx, [rsp-128]
            \\xor rcx, r12
            \\or rax, rcx
            \\mov rcx, rdi
            \\xor rcx, r13
            \\or rax, rcx
            \\mov rcx, rsi
            \\xor rcx, r14
            \\or rax, rcx
            \\mov rcx, rdx
            \\xor rcx, r15
            \\or rax, rcx
            \\mov rcx, [rsp]
            \\xor rcx, rbp
            \\or rax, rcx
            \\lea rsp, [rsp+512]
            \\
        ++ "\n.att_syntax prefix\n"
        : [bad] "={rax}" (-> u64),
        : [res] "{rdi}" (&out),
          [k] "{rsi}" (&k),
          [u] "{rdx}" (&u),
        : .{ .rbx = true, .rcx = true, .r8 = true, .r9 = true, .r10 = true, .r11 = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true, .cc = true, .memory = true });
    try testing.expectEqual(@as(u64, 0), bad);
    try testing.expectEqualSlices(u8, &want, &out);
}

test "P14 X25519: the aarch64 s2n block restores x0-x2, x19-x30, d8-d15 and sp, and leaves the frame above sp alone" {
    // The wrapper contract `s2nLadder` relies on on aarch64
    // (`tools/port_s2n_x25519_arm64.py`): LLVM may keep values in callee-saved
    // registers (x19..x29, the low halves of v8..v15), in the three input
    // registers and in its frame across the block. The body runs inside an asm
    // block that plants canaries first and checks them after, in any mode.
    if (comptime !arm64_neon) return error.SkipZigTest;
    const k = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    const u = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    const want = hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    var out: [32]u8 = undefined;
    // Own 64-byte frame: [sp] canary, [sp+8] x29, [sp+16..40) x0..x2,
    // [sp+40] x30, [sp+56] canary. x28 = sp, x19..x27, x29 and x30 =
    // canary + 1..11, d8..d15 = x19..x26. x29/x30 are restored by hand.
    const bad = asm volatile (
        \\sub sp, sp, #64
        \\movz x9, #0xc3c3
        \\movk x9, #0x5a5a, lsl #16
        \\movk x9, #0xc3c3, lsl #32
        \\movk x9, #0x5a5a, lsl #48
        \\str x9, [sp]
        \\str x9, [sp, #56]
        \\str x29, [sp, #8]
        \\str x30, [sp, #40]
        \\stp x0, x1, [sp, #16]
        \\str x2, [sp, #32]
        \\mov x28, sp
        \\add x19, x9, #1
        \\add x20, x9, #2
        \\add x21, x9, #3
        \\add x22, x9, #4
        \\add x23, x9, #5
        \\add x24, x9, #6
        \\add x25, x9, #7
        \\add x26, x9, #8
        \\add x27, x9, #9
        \\add x29, x9, #10
        \\add x30, x9, #11
        \\fmov d8, x19
        \\fmov d9, x20
        \\fmov d10, x21
        \\fmov d11, x22
        \\fmov d12, x23
        \\fmov d13, x24
        \\fmov d14, x25
        \\fmov d15, x26
        \\
    ++ s2n_x25519_arm64.x25519 ++ "\n" ++
        \\mov x10, #0
        \\mov x11, sp
        \\eor x11, x11, x28
        \\orr x10, x10, x11
        \\ldr x9, [sp]
        \\ldr x11, [sp, #56]
        \\eor x11, x11, x9
        \\orr x10, x10, x11
        \\movz x12, #0xc3c3
        \\movk x12, #0x5a5a, lsl #16
        \\movk x12, #0xc3c3, lsl #32
        \\movk x12, #0x5a5a, lsl #48
        \\eor x11, x9, x12
        \\orr x10, x10, x11
        \\add x12, x9, #1
        \\eor x11, x19, x12
        \\orr x10, x10, x11
        \\fmov x11, d8
        \\eor x11, x11, x12
        \\orr x10, x10, x11
        \\add x12, x9, #2
        \\eor x11, x20, x12
        \\orr x10, x10, x11
        \\fmov x11, d9
        \\eor x11, x11, x12
        \\orr x10, x10, x11
        \\add x12, x9, #3
        \\eor x11, x21, x12
        \\orr x10, x10, x11
        \\fmov x11, d10
        \\eor x11, x11, x12
        \\orr x10, x10, x11
        \\add x12, x9, #4
        \\eor x11, x22, x12
        \\orr x10, x10, x11
        \\fmov x11, d11
        \\eor x11, x11, x12
        \\orr x10, x10, x11
        \\add x12, x9, #5
        \\eor x11, x23, x12
        \\orr x10, x10, x11
        \\fmov x11, d12
        \\eor x11, x11, x12
        \\orr x10, x10, x11
        \\add x12, x9, #6
        \\eor x11, x24, x12
        \\orr x10, x10, x11
        \\fmov x11, d13
        \\eor x11, x11, x12
        \\orr x10, x10, x11
        \\add x12, x9, #7
        \\eor x11, x25, x12
        \\orr x10, x10, x11
        \\fmov x11, d14
        \\eor x11, x11, x12
        \\orr x10, x10, x11
        \\add x12, x9, #8
        \\eor x11, x26, x12
        \\orr x10, x10, x11
        \\fmov x11, d15
        \\eor x11, x11, x12
        \\orr x10, x10, x11
        \\add x12, x9, #9
        \\eor x11, x27, x12
        \\orr x10, x10, x11
        \\add x12, x9, #10
        \\eor x11, x29, x12
        \\orr x10, x10, x11
        \\add x12, x9, #11
        \\eor x11, x30, x12
        \\orr x10, x10, x11
        \\ldp x11, x12, [sp, #16]
        \\eor x11, x11, x0
        \\orr x10, x10, x11
        \\eor x12, x12, x1
        \\orr x10, x10, x12
        \\ldr x11, [sp, #32]
        \\eor x11, x11, x2
        \\orr x10, x10, x11
        \\ldr x29, [sp, #8]
        \\ldr x30, [sp, #40]
        \\add sp, sp, #64
        : [bad] "={x10}" (-> u64),
        : [res] "{x0}" (&out),
          [k] "{x1}" (&k),
          [u] "{x2}" (&u),
        : arm64_contract_clobbers);
    try testing.expectEqual(@as(u64, 0), bad);
    try testing.expectEqualSlices(u8, &want, &out);
}

test "P12/P14 X25519: the s2n block clamps the scalar itself (bits 0-2, 254, 255), as its header says" {
    // `sharedSecret` clamps before the block, so the block's own clamp is
    // invisible through `scalarmult`; this calls it directly with scalars whose
    // bit 254 is clear, low bits set and bit 255 set, against std (which
    // clamps). Kills the "clamp dropped" mutants of both ports.
    if (comptime !s2n_x25519_ok) return error.SkipZigTest;
    const u = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    var prng = std.Random.DefaultPrng.init(0x2554_5141);
    for (0..16) |i| {
        var k: [32]u8 = undefined;
        prng.random().bytes(&k);
        k[31] = (k[31] & 0x3f) | 0x80; // bit 254 clear, bit 255 set
        k[0] |= @as(u8, @intCast(i % 7 + 1)); // some of bits 0-2 set
        const want = try std.crypto.dh.X25519.scalarmult(k, u);
        try testing.expectEqualSlices(u8, &want, &s2nLadder(&k, &u));
    }
}

/// The P14 contract test's block: the s2n block's clobbers plus the
/// callee-saved registers it plants canaries in (x29/x30 it restores itself).
const arm64_contract_clobbers = blk: {
    @setEvalBranchQuota(20_000);
    var c = arm64_s2n_clobbers;
    if (builtin.cpu.arch == .aarch64) {
        for (19..29) |i| @field(c, std.fmt.comptimePrint("x{d}", .{i})) = true;
        c.x10 = false; // the output register
    }
    break :blk c;
};

test "P6 X25519: RFC 7748 §5.2 vectors and the 1 / 1,000 iteration chains, every backend" {
    defer test_hooks.forced = null;
    const V = struct { k: [32]u8, u: [32]u8, out: [32]u8 };
    const vectors = [_]V{
        .{
            .k = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            .u = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
            .out = hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
        },
        .{
            .k = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
            // top bit of u set: RFC 7748 §5 masks it
            .u = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
            .out = hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
        },
    };
    const one = hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
    const thousand = hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    for (all_x25519_backends) |b| {
        if (!test_hooks.available(b)) continue;
        test_hooks.forced = b;
        for (vectors) |v| try testing.expectEqualSlices(u8, &v.out, &(try x25519Value(&v.k, v.u)));
        var k: [32]u8 = [_]u8{9} ++ @as([31]u8, @splat(0));
        var u = k;
        for (1..1001) |i| {
            const out = try x25519Value(&k, u);
            u = k;
            k = out;
            if (i == 1) try testing.expectEqualSlices(u8, &one, &k);
        }
        testing.expectEqualSlices(u8, &thousand, &k) catch |e| {
            std.debug.print("backend {t}\n", .{b});
            return e;
        };
    }
}

test "P6 X25519: RFC 7748 §5.2 1,000,000 iterations (opt-in: CT25519_RFC7748_MILLION)" {
    if (std.testing.environ.getPosix("CT25519_RFC7748_MILLION") == null) return error.SkipZigTest;
    // Only the build's own backend: ~35-50 s per backend at ReleaseFast.
    const million = hex32("7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424");
    var k: [32]u8 = [_]u8{9} ++ @as([31]u8, @splat(0));
    var u = k;
    for (0..1_000_000) |_| {
        const out = try x25519Value(&k, u);
        u = k;
        k = out;
    }
    try testing.expectEqualSlices(u8, &million, &k);
}

test "P6 X25519: RFC 7748 §6.1 Diffie-Hellman, every backend" {
    defer test_hooks.forced = null;
    const alice_sk = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const alice_pk = hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    const bob_sk = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    const bob_pk = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    const shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    const nine = [_]u8{9} ++ @as([31]u8, @splat(0));
    for (all_x25519_backends) |b| {
        if (!test_hooks.available(b)) continue;
        test_hooks.forced = b;
        // the public keys through the LADDER over u = 9, not the comb
        try testing.expectEqualSlices(u8, &alice_pk, &(try x25519Value(&alice_sk, nine)));
        try testing.expectEqualSlices(u8, &bob_pk, &(try x25519Value(&bob_sk, nine)));
        try testing.expectEqualSlices(u8, &shared, &(try x25519Value(&alice_sk, bob_pk)));
        try testing.expectEqualSlices(u8, &shared, &(try x25519Value(&bob_sk, alice_pk)));
    }
}

/// `std.crypto.dh.X25519.scalarmult` and the forced backend agree on the
/// value AND on `error.IdentityElement`.
/// Test convenience: `X25519.scalarmult` through its out-param, as a value.
fn x25519Value(k: *const [32]u8, u: [32]u8) X25519.IdentityElementError![32]u8 {
    var out: [32]u8 = undefined;
    try X25519.scalarmultInto(&out, k, u);
    return out;
}

fn expectScalarmultMatchesStd(b: X25519Backend, k: [32]u8, u: [32]u8) !void {
    const want = std.crypto.dh.X25519.scalarmult(k, u);
    test_hooks.forced = b;
    const got = x25519Value(&k, u);
    if (want) |w| {
        if (got) |g| {
            if (std.mem.eql(u8, &w, &g)) return;
        } else |_| {}
    } else |we| {
        if (got) |_| {} else |ge| if (we == ge) return;
    }
    std.debug.print("backend {t}\n  k={x}\n  u={x}\n  std={any}\n  got={any}\n", .{ b, k, u, want, got });
    return error.TestExpectedEqual;
}

/// Montgomery u of an Edwards25519 point, `(Z + Y)/(Z − Y)` — identity ↦ 0
/// (std's `invert(0) = 0`), so small-order Edwards points give small-order u.
fn montgomeryU(p: Edwards25519) [32]u8 {
    return p.z.add(p.y).mul(p.z.sub(p.y).invert()).toBytes();
}

/// u-coordinate edge cases: the canonical and non-canonical small values,
/// p−1, p, p+1, 2^255−1, every low-order point of the curve (from an
/// order-8 Edwards point), and their non-canonical `+p` twins where < 2^255.
fn edgeUs(buf: *[40][32]u8) []const [32]u8 {
    var n: usize = 0;
    const p: u256 = (1 << 255) - 19;
    const ints = [_]u256{ 0, 1, 2, 9, 19, p - 1, p, p + 1, p + 9, p + 18, (1 << 255) - 1, (1 << 256) - 1, (1 << 255), (1 << 64) - 1, 1 << 64, (1 << 128) - 1, (1 << 192) - 1 };
    for (ints) |x| {
        std.mem.writeInt(u256, &buf[n], x, .little);
        n += 1;
    }
    const torsion_bytes = [_]u8{
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
        0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
        0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
    };
    const t8 = Edwards25519.fromBytes(torsion_bytes) catch unreachable;
    var q = t8;
    for (1..8) |_| {
        buf[n] = montgomeryU(q);
        const v = std.mem.readInt(u256, &buf[n], .little);
        n += 1;
        if (v + p < (1 << 255)) {
            std.mem.writeInt(u256, &buf[n], v + p, .little);
            n += 1;
        }
        q = q.add(t8);
    }
    return buf[0..n];
}

test "P6 X25519: edge u-coordinates and low-order points agree with std, every backend" {
    defer test_hooks.forced = null;
    var buf: [40][32]u8 = undefined;
    const us = edgeUs(&buf);
    // The low-order points really are: std answers error.IdentityElement.
    var low_order: usize = 0;
    const k = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    for (us) |u| {
        if (std.crypto.dh.X25519.scalarmult(k, u)) |_| {} else |_| low_order += 1;
    }
    try testing.expect(low_order >= 6); // 0, 1, p−1, p, p+1 and the order-4/8 points
    var n: u32 = 0;
    for (all_x25519_backends) |b| {
        if (!test_hooks.available(b)) continue;
        for (us) |u| {
            for (0..8) |i| {
                var wide: [64]u8 = undefined;
                std.crypto.hash.sha2.Sha512.hash(std.mem.asBytes(&n), &wide, .{});
                n += 1;
                var sk = wide[0..32].*;
                if (i == 0) sk = @splat(0);
                if (i == 1) sk = @splat(0xff);
                try expectScalarmultMatchesStd(b, sk, u);
                // RFC 7748 §5: the top bit of u is ignored
                var u_hi = u;
                u_hi[31] |= 0x80;
                try expectScalarmultMatchesStd(b, sk, u_hi);
            }
        }
    }
}

test "P6 X25519: randomized differential vs std over raw scalars and raw u (thousands, every backend)" {
    defer test_hooks.forced = null;
    const trials: usize = if (builtin.mode == .debug) 300 else 5000;
    var prng = std.Random.DefaultPrng.init(0x7748_0006);
    const random = prng.random();
    for (all_x25519_backends) |b| {
        if (b == .stdlib or !test_hooks.available(b)) continue;
        for (0..trials) |_| {
            var k: [32]u8 = undefined;
            var u: [32]u8 = undefined;
            random.bytes(&k);
            random.bytes(&u); // raw: top bit set half the time, a few non-canonical
            try expectScalarmultMatchesStd(b, k, u);
        }
    }
}

// Field level: every 4×64 operation against u512 arithmetic mod p.

const p25519: u512 = (1 << 255) - 19;

fn limbsOf(x: u256) fe64.Limbs {
    return .{ @truncate(x), @truncate(x >> 64), @truncate(x >> 128), @truncate(x >> 192) };
}

fn canonical(a: fe64.Limbs) u512 {
    const bytes = fe64.toBytes(&a);
    return std.mem.readInt(u256, &bytes, .little);
}

/// Values that sit on every limb boundary and around p, 2p and 2^256.
const field_edges = blk: {
    const p: u256 = (1 << 255) - 19;
    break :blk [_]u256{
        0,              1,                  2,                  18,                                                                                19,                                                                                37,
        38,             39,                 p - 1,              p,                                                                                 p + 1,                                                                             p + 18,
        (1 << 255) - 1, 1 << 255,           2 * p - 1,          2 * p,                                                                             2 * p + 1,                                                                         2 * p + 37,
        ~@as(u256, 0),  ~@as(u256, 0) - 37, ~@as(u256, 0) - 38, (1 << 64) - 1,                                                                     1 << 64,                                                                           (1 << 128) - 1,
        1 << 128,       (1 << 192) - 1,     1 << 192,           0xffff_ffff_ffff_ffff_0000_0000_0000_0000_ffff_ffff_ffff_ffff_0000_0000_0000_0000, 0x8000_0000_0000_0000_8000_0000_0000_0000_8000_0000_0000_0000_8000_0000_0000_0000,
        0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffec, // p − 1 spelled out
    };
};

/// One operation on fresh copies of `x`, `y` in slots `p`, `q`; `o` chooses
/// the output slot, so the aliasing cases (`o` = an input) run too.
fn fieldOp(comptime adx: bool, comptime op: enum { mul, sq, add, sub, mul121665, invert, pow2523, addsub_sum, addsub_diff, addsub_sum_other, addsub_diff_other }, comptime o: fe64.Slot, x: u256, y: u256) u512 {
    const F = fe64.Ops(adx);
    var st: fe64.State = undefined;
    for (&st) |*l| l.* = .{ 0xdead, 0xbeef, 0xdead, 0xbeef }; // no stale answer to find
    st[@backingInt(fe64.Slot.p)] = limbsOf(x);
    st[@backingInt(fe64.Slot.q)] = limbsOf(y);
    switch (op) {
        .mul => F.fmul(&st, o, .p, .q),
        .sq => F.sq(&st, o, .p),
        .add => F.add(&st, o, .p, .q),
        .sub => F.sub(&st, o, .p, .q),
        .mul121665 => F.mul121665(&st, o, .p),
        .invert => F.invert(&st, o, .p),
        .pow2523 => F.pow2523(&st, o, .p),
        // the other output goes to `t` (or to `r` when `o` is `t`)
        .addsub_sum, .addsub_sum_other => F.addsub(&st, o, if (o == .t) .r else .t, .p, .q),
        .addsub_diff, .addsub_diff_other => F.addsub(&st, if (o == .t) .r else .t, o, .p, .q),
    }
    // mutation 2026-11-25: addsub must survive o/q aliasing a/b — the `_other`
    // variants read the OTHER output, so an add-then-sub (or sub-then-add)
    // that lets one output overwrite an input of the other is seen.
    const out: fe64.Slot = switch (op) {
        .addsub_sum_other, .addsub_diff_other => if (o == .t) .r else .t,
        else => o,
    };
    return canonical(st[@backingInt(out)]);
}

fn checkFieldPair(comptime adx: bool, x: u256, y: u256) !void {
    const X: u512 = x;
    const Y: u512 = y;
    const want_mul = (X * Y) % p25519;
    const want_sq = (X * X) % p25519;
    const want_add = (X + Y) % p25519;
    const want_sub = (X % p25519 + p25519 - Y % p25519) % p25519;
    const want_a24 = (X * 121665) % p25519;
    const cases = [_]struct { name: []const u8, got: u512, want: u512 }{
        .{ .name = "mul", .got = fieldOp(adx, .mul, .r, x, y), .want = want_mul },
        .{ .name = "sq", .got = fieldOp(adx, .sq, .r, x, y), .want = want_sq },
        .{ .name = "sq in place", .got = fieldOp(adx, .sq, .p, x, y), .want = want_sq },
        .{ .name = "add", .got = fieldOp(adx, .add, .r, x, y), .want = want_add },
        .{ .name = "add o=a", .got = fieldOp(adx, .add, .p, x, y), .want = want_add },
        .{ .name = "add o=b", .got = fieldOp(adx, .add, .q, x, y), .want = want_add },
        .{ .name = "sub", .got = fieldOp(adx, .sub, .r, x, y), .want = want_sub },
        .{ .name = "sub o=a", .got = fieldOp(adx, .sub, .p, x, y), .want = want_sub },
        .{ .name = "sub o=b", .got = fieldOp(adx, .sub, .q, x, y), .want = want_sub },
        .{ .name = "addsub +", .got = fieldOp(adx, .addsub_sum, .r, x, y), .want = want_add },
        .{ .name = "addsub + o=a", .got = fieldOp(adx, .addsub_sum, .p, x, y), .want = want_add },
        .{ .name = "addsub + o=b", .got = fieldOp(adx, .addsub_sum, .q, x, y), .want = want_add },
        .{ .name = "addsub -", .got = fieldOp(adx, .addsub_diff, .r, x, y), .want = want_sub },
        .{ .name = "addsub - q=a", .got = fieldOp(adx, .addsub_diff, .p, x, y), .want = want_sub },
        .{ .name = "addsub - q=b", .got = fieldOp(adx, .addsub_diff, .q, x, y), .want = want_sub },
        // mutation 2026-11-25: addsub must survive o/q aliasing a/b (the other output too)
        .{ .name = "addsub + other", .got = fieldOp(adx, .addsub_sum_other, .r, x, y), .want = want_sub },
        .{ .name = "addsub + o=a other", .got = fieldOp(adx, .addsub_sum_other, .p, x, y), .want = want_sub },
        .{ .name = "addsub + o=b other", .got = fieldOp(adx, .addsub_sum_other, .q, x, y), .want = want_sub },
        .{ .name = "addsub - other", .got = fieldOp(adx, .addsub_diff_other, .r, x, y), .want = want_add },
        .{ .name = "addsub - q=a other", .got = fieldOp(adx, .addsub_diff_other, .p, x, y), .want = want_add },
        .{ .name = "addsub - q=b other", .got = fieldOp(adx, .addsub_diff_other, .q, x, y), .want = want_add },
        .{ .name = "mul121665", .got = fieldOp(adx, .mul121665, .r, x, y), .want = want_a24 },
        .{ .name = "mul121665 in place", .got = fieldOp(adx, .mul121665, .p, x, y), .want = want_a24 },
        .{ .name = "toBytes", .got = canonical(limbsOf(x)), .want = X % p25519 },
    };
    for (cases) |c| if (c.got != c.want) {
        std.debug.print("adx={} {s}: x={x} y={x}\n  got  {x}\n  want {x}\n", .{ adx, c.name, x, y, c.got, c.want });
        return error.TestExpectedEqual;
    };
    if (adx) { // the ADX multiplication may write over an input
        try testing.expectEqual(want_mul, fieldOp(adx, .mul, .p, x, y));
        try testing.expectEqual(want_mul, fieldOp(adx, .mul, .q, x, y));
    }
}

test "P6 fe64: mul/sq/add/sub/mul121665/toBytes vs u512 mod p, edges × edges and random, every asm path" {
    if (!fe64.bmi2) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0xfe64_2559);
    const random = prng.random();
    const trials: usize = if (builtin.mode == .debug) 3000 else 100_000;
    inline for (.{ false, true }) |adx| {
        if (comptime (if (adx) fe64.adx else fe64.bmi2)) {
            for (field_edges) |x| for (field_edges) |y| try checkFieldPair(adx, x, y);
            for (0..trials) |i| {
                var x = random.int(u256);
                var y = random.int(u256);
                // bias two thirds of the draws towards saturated limbs, where
                // every carry chain runs its full length
                if (i % 3 == 1) x |= ~@as(u256, 0) << @intCast(random.uintLessThan(u9, 256));
                if (i % 3 == 2) y = ~(random.int(u256) & random.int(u256) & random.int(u256));
                try checkFieldPair(adx, x, y);
                try checkFieldPair(adx, x, field_edges[i % field_edges.len]);
            }
        }
    }
}

test "P6 fe64: invert is z^(p-2) — z·z⁻¹ ≡ 1, and 0, p ↦ 0" {
    if (!fe64.bmi2) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0x1_2559);
    const random = prng.random();
    inline for (.{ false, true }) |adx| {
        if (comptime (if (adx) fe64.adx else fe64.bmi2)) {
            for (0..field_edges.len + 64) |i| {
                const x = if (i < field_edges.len) field_edges[i] else random.int(u256);
                const inv = fieldOp(adx, .invert, .r, x, 0);
                const X: u512 = x;
                if (X % p25519 == 0) {
                    try testing.expectEqual(@as(u512, 0), inv);
                } else {
                    try testing.expectEqual(@as(u512, 1), (inv * (X % p25519)) % p25519);
                }
            }
        }
    }
}

fn powMod25519(x: u512, e: u256) u512 {
    var r: u512 = 1;
    var b = x % p25519;
    var k = e;
    while (k != 0) : (k >>= 1) {
        if (k & 1 == 1) r = (r * b) % p25519;
        b = (b * b) % p25519;
    }
    return r;
}

test "fe64: pow2523 is z^(2^252 − 3), the power of an inverse square root, and 0, p ↦ 0" {
    if (!fe64.bmi2) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0x2523_2559);
    const random = prng.random();
    inline for (.{ false, true }) |adx| {
        if (comptime (if (adx) fe64.adx else fe64.bmi2)) {
            for (0..field_edges.len + 48) |i| {
                const x = if (i < field_edges.len) field_edges[i] else random.int(u256);
                const got = fieldOp(adx, .pow2523, .r, x, 0);
                try testing.expectEqual(powMod25519(x, (1 << 252) - 3), got);
                if (@as(u512, x) % p25519 == 0) try testing.expectEqual(@as(u512, 0), got);
            }
        }
    }
}

test "P6 X25519: scalarmult keeps std's signature (drop-in for the web-server consumer's TLS shim)" {
    try testing.expectEqual(@TypeOf(std.crypto.dh.X25519.scalarmult), @TypeOf(X25519.scalarmult));
}

// ── tests: 4×64 Edwards comb and Ed25519 verify ───────────────────────────

fn edBackendCount() usize {
    return if (!fast_ed) 0 else if (fe64.adx) 2 else 1;
}

test "mulBaseEncode / fast comb equal the window ladder over random, edge and high-bit scalars" {
    if (comptime !fast_ed) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0xED25_5190);
    const rnd = prng.random();
    var n: usize = 0;
    while (n < 600) : (n += 1) {
        var k: [32]u8 = undefined;
        rnd.bytes(&k);
        if (n % 3 == 1) k[31] &= 0x0f; // small
        if (n % 7 == 2) @memset(k[8..], 0);
        if (n < 40) k = edgeScalar(n);
        const want = mul(Edwards25519.basePoint, k);
        try testing.expectEqualSlices(u8, &want.toBytes(), &mulBaseEncode(k));
        try testing.expectEqualSlices(u8, &want.toBytes(), &mulBase(k).toBytes());
        if (comptime fe64.adx) {
            var st: fe64.State = undefined;
            const E = EdOps(false);
            E.combMulBase(&st, &k);
            try testing.expectEqualSlices(u8, &want.toBytes(), &E.encode(&st));
        }
    }
}

const low_order_encodings = [_][32]u8{
    hex32("0100000000000000000000000000000000000000000000000000000000000000"), // identity
    hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // (0,-1)
    hex32("0000000000000000000000000000000000000000000000000000000000000000"), // order 4
    hex32("0000000000000000000000000000000000000000000000000000000000000080"),
    hex32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), // order 8
    hex32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    hex32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
    hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // y = p (non-canonical 0)
    hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // y = p+1 (non-canonical identity)
    hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    hex32("0100000000000000000000000000000000000000000000000000000000000080"), // identity, sign set
};

fn expectSameVerdict(sig: [64]u8, msg: []const u8, pk: [32]u8) !void {
    const Ed = std.crypto.sign.Ed25519;
    const want: anyerror!void = blk: {
        // Built directly: `PublicKey.fromBytes` would add a canonicity check
        // that `verifyStrict` itself does not make (A's y may exceed p).
        Ed.Signature.fromBytes(sig).verifyStrict(msg, .{ .bytes = pk }) catch |e| break :blk e;
    };
    const got: anyerror!void = verifyEd25519Strict(sig, msg, pk);
    if (want) |_| {
        got catch |e| {
            std.debug.print("std accepts, ours: {t}\n", .{e});
            return error.TestUnexpectedResult;
        };
    } else |we| {
        if (got) |_| {
            std.debug.print("std rejects ({t}), ours accepts\n", .{we});
            return error.TestUnexpectedResult;
        } else |ge| if (we != ge) {
            std.debug.print("std {t}, ours {t}\n", .{ we, ge });
            return error.TestUnexpectedResult;
        }
    }
}

test "mulBaseEncode2 equals two mulBaseEncode" {
    var prng = std.Random.DefaultPrng.init(0xED25_5192);
    for (0..200) |_| {
        var a: [32]u8 = undefined;
        var b: [32]u8 = undefined;
        prng.random().bytes(&a);
        prng.random().bytes(&b);
        const got = mulBaseEncode2(a, b);
        try testing.expectEqualSlices(u8, &mulBaseEncode(a), &got[0]);
        try testing.expectEqualSlices(u8, &mulBaseEncode(b), &got[1]);
    }
}

// ── tests: the ristretto255 encoding on the 4×64 field ─────────────────────

/// RFC 9496 Appendix A.1: the encodings of `0·B` to `15·B`.
const rfc9496_multiples = [16][32]u8{
    hex32("0000000000000000000000000000000000000000000000000000000000000000"),
    hex32("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
    hex32("6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919"),
    hex32("94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259"),
    hex32("da80862773358b466ffadfe0b3293ab3d9fd53c5ea6c955358f568322daf6a57"),
    hex32("e882b131016b52c1d3337080187cf768423efccbb517bb495ab812c4160ff44e"),
    hex32("f64746d3c92b13050ed8d80236a7f0007c3b3f962f5ba793d19a601ebb1df403"),
    hex32("44f53520926ec81fbd5a387845beb7df85a96a24ece18738bdcfa6a7822a176d"),
    hex32("903293d8f2287ebe10e2374dc1a53e0bc887e592699f02d077d5263cdd55601c"),
    hex32("02622ace8f7303a31cafc63f8fc48fdc16e1c8c8d234b2f0d6685282a9076031"),
    hex32("20706fd788b2720a1ed2a5dad4952b01f413bcf0e7564de8cdc816689e2db95f"),
    hex32("bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42"),
    hex32("e4549ee16b9aa03099ca208c67adafcafa4c3f3e4e5303de6026e3ca8ff84460"),
    hex32("aa52e000df2e16f55fb1032fc33bc42742dad6bd5a8fc0be0167436c5948501f"),
    hex32("46376b80f409b29dc2b5f6f0c52591990896e5716f41477cd30085ab7f10301e"),
    hex32("e0c418f7c8d9c4cdd7395b93ea124f3ad99021bb681dfc3302a9d99a2e53e64e"),
};

test "encodeRistretto and mulRistrettoBaseEncode give RFC 9496 Appendix A.1's sixteen multiples of the generator" {
    var acc: Ristretto255 = .{ .p = Edwards25519.identityElement };
    for (rfc9496_multiples, 0..) |want, i| {
        try testing.expectEqualSlices(u8, &want, &encodeRistretto(&acc));
        var s: [32]u8 = @splat(0);
        s[0] = @intCast(i);
        try testing.expectEqualSlices(u8, &want, &mulRistrettoBaseEncode(&s));
        acc = acc.add(Ristretto255.basePoint);
    }
}

/// The encoding on one named backend, with the point's limbs as they are
/// (`unreduced = false`) or each raised by p, which the arithmetic must not
/// notice.
fn ristrettoEncodeOn(comptime adx: bool, p: Edwards25519, unreduced: bool) [32]u8 {
    const E = EdOps(adx);
    var st: fe64.State = undefined;
    E.init(&st);
    inline for (.{ .px, .py, .pz, .pt }, .{ p.x, p.y, p.z, p.t }) |s, f| {
        var l = limbsOfFe(f);
        if (unreduced) l = limbsOf(@intCast(canonical(l) + p25519));
        E.slot(&st, s).* = l;
    }
    return E.ristrettoEncode(&st);
}

test "encodeRistretto is std's toBytes: elements in any projective form, shifted by every low-order point, limbs reduced or not, every backend" {
    var prng = std.Random.DefaultPrng.init(0x9496_0001);
    const rnd = prng.random();
    var torsion: [8]Edwards25519 = undefined;
    for (&torsion, low_order_encodings[0..8]) |*t, enc| t.* = try Edwards25519.fromBytes(enc);
    var n: usize = 0;
    while (n < 300) : (n += 1) {
        var wide: [64]u8 = undefined;
        rnd.bytes(&wide);
        var base: Edwards25519 = if (n == 0) Edwards25519.identityElement else Ristretto255.fromUniform(wide).p;
        if (n % 2 == 1) {
            // Another representative of the same point: every coordinate times λ.
            var lb: [32]u8 = undefined;
            rnd.bytes(&lb);
            lb[31] &= 0x7f;
            lb[0] |= 1;
            const l = Fe.fromBytes(lb);
            base = .{ .x = base.x.mul(l), .y = base.y.mul(l), .z = base.z.mul(l), .t = base.t.mul(l) };
        }
        const element = (Ristretto255{ .p = base }).toBytes();
        for (torsion, 0..) |t, ti| {
            const q: Ristretto255 = .{ .p = base.add(t) };
            const want = q.toBytes();
            // The four points of order 1, 2 and 4 are what ristretto255
            // divides out: the element and its encoding stay.
            if (ti < 4) try testing.expectEqualSlices(u8, &element, &want);
            try testing.expectEqualSlices(u8, &want, &encodeRistretto(&q));
            inline for (.{ false, true }) |adx| {
                if (comptime (if (adx) fe64.adx else fast_ed)) {
                    try testing.expectEqualSlices(u8, &want, &ristrettoEncodeOn(adx, q.p, false));
                    try testing.expectEqualSlices(u8, &want, &ristrettoEncodeOn(adx, q.p, true));
                }
            }
        }
    }
}

test "encodeRistretto is std's toBytes for four coordinates that are no point: every outcome of the inverse square root" {
    var prng = std.Random.DefaultPrng.init(0x9496_0003);
    const rnd = prng.random();
    var seen: [4]usize = @splat(0);
    var n: usize = 0;
    while (n < 400) : (n += 1) {
        var c: [4]Fe = undefined;
        for (&c) |*f| {
            var b: [32]u8 = undefined;
            rnd.bytes(&b);
            b[31] &= 0x7f;
            f.* = Fe.fromBytes(b);
        }
        const q: Ristretto255 = .{ .p = .{ .x = c[0], .y = c[1], .z = c[2], .t = c[3] } };
        // The outcome std's `sqrtRatioM1(1, v)` meets: v·r² is 1, −1, −√−1
        // or √−1 (the last two for a v that is no square, which no element of
        // the group gives).
        const v = c[2].add(c[1]).mul(c[2].sub(c[1])).mul(c[0].mul(c[1]).sq());
        const v3 = v.sq().mul(v);
        const r = v3.sq().mul(v).pow2523().mul(v3);
        const check = v.mul(r.sq());
        const outcomes = [4]Fe{ Fe.one, Fe.one.neg(), Fe.sqrtm1.neg(), Fe.sqrtm1 };
        for (outcomes, &seen) |o, *k| {
            if (check.sub(o).isZero()) k.* += 1;
        }
        const want = q.toBytes();
        try testing.expectEqualSlices(u8, &want, &encodeRistretto(&q));
        inline for (.{ false, true }) |adx| {
            if (comptime (if (adx) fe64.adx else fast_ed)) {
                try testing.expectEqualSlices(u8, &want, &ristrettoEncodeOn(adx, q.p, false));
                try testing.expectEqualSlices(u8, &want, &ristrettoEncodeOn(adx, q.p, true));
            }
        }
    }
    for (seen) |k| try testing.expect(k >= 50);
    try testing.expectEqual(@as(usize, 400), seen[0] + seen[1] + seen[2] + seen[3]);
}

test "the encoding's masks and moves: zeroMask, negMask, absSlot and cmov on the canonical value of reduced and unreduced limbs, every backend" {
    const p: u256 = @intCast(p25519);
    var vals: [48]u256 = undefined;
    var nv: usize = 0;
    for ([_]u256{ 0, p, 2 * p, 1, p + 1, 2 * p + 1, 2, p + 2, p - 1, 2 * p - 1, 19, 1 << 255, (1 << 256) - 1 }) |v| {
        vals[nv] = v;
        nv += 1;
    }
    // One octet set at a time: a zero test that skips an octet reads zero here.
    for (0..32) |k| {
        vals[nv] = @as(u256, 1) << @intCast(8 * k);
        nv += 1;
    }
    inline for (.{ false, true }) |adx| {
        if (comptime (if (adx) fe64.adx else fast_ed)) {
            const E = EdOps(adx);
            var st: fe64.State = undefined;
            E.init(&st);
            const ones = ~@as(u64, 0);
            for (vals[0..nv]) |v| {
                const c: u256 = v % p;
                E.slot(&st, .ta).* = limbsOf(v);
                try testing.expectEqual(if (c == 0) ones else 0, E.zeroMask(&st, .ta));
                try testing.expectEqual(if (c & 1 == 1) ones else 0, E.negMask(&st, .ta));
                // |v| is the even one of c and p − c.
                E.absSlot(&st, .ta, .tb);
                const want: u256 = if (c & 1 == 1) p - c else c;
                try testing.expectEqual(@as(u512, want), canonical(E.slot(&st, .ta).*));
                // A move takes all four limbs or none.
                E.slot(&st, .tc).* = limbsOf(v);
                E.slot(&st, .td).* = .{ 1, 2, 3, 4 };
                E.cmov(&st, .td, .tc, 0);
                try testing.expectEqual(fe64.Limbs{ 1, 2, 3, 4 }, E.slot(&st, .td).*);
                E.cmov(&st, .td, .tc, ones);
                try testing.expectEqual(limbsOf(v), E.slot(&st, .td).*);
            }
        }
    }
}

test "mulRistrettoBaseEncode is the encoding of mulRistrettoBase: edge, random and full-width scalars, every backend, the scalar left as it was" {
    var prng = std.Random.DefaultPrng.init(0x9496_0002);
    const rnd = prng.random();
    var n: usize = 0;
    while (n < 400) : (n += 1) {
        var k: [32]u8 = undefined;
        rnd.bytes(&k);
        if (n % 3 == 1) k[31] &= 0x0f; // small
        if (n % 7 == 2) @memset(k[8..], 0);
        if (n < 40) k = edgeScalar(n);
        const before = k;
        const want = (Ristretto255{ .p = mul(Edwards25519.basePoint, k) }).toBytes();
        try testing.expectEqualSlices(u8, &want, &mulRistrettoBaseEncode(&k));
        try testing.expectEqualSlices(u8, &before, &k);
        try testing.expectEqualSlices(u8, &want, &mulRistrettoBase(k).toBytes());
        if (comptime fe64.adx) {
            var st: fe64.State = undefined;
            const E = EdOps(false);
            E.combMulBase(&st, &k);
            try testing.expectEqualSlices(u8, &want, &E.ristrettoEncode(&st));
        }
    }
}

test "signEd25519 is byte-identical to std's KeyPair.sign on 4000 keys, messages and noises" {
    const Ed = std.crypto.sign.Ed25519;
    var prng = std.Random.DefaultPrng.init(0x5191_ED25);
    const rnd = prng.random();
    var n: usize = 0;
    while (n < 4000) : (n += 1) {
        var seed: [32]u8 = undefined;
        rnd.bytes(&seed);
        const kp = try Ed.KeyPair.generateDeterministic(seed);
        var msg: [300]u8 = undefined;
        rnd.bytes(&msg);
        // 0..299 bytes: the empty message, one SHA-512 block and past it.
        const m = msg[0..rnd.uintLessThan(usize, msg.len)];
        var noise: [Ed.noise_length]u8 = undefined;
        rnd.bytes(&noise);
        const z: ?[Ed.noise_length]u8 = if (n % 2 == 0) null else noise;
        const want = try kp.sign(m, z);
        const got = try signEd25519(&kp, m, z);
        try testing.expectEqualSlices(u8, &want.toBytes(), &got.toBytes());
        try got.verifyStrict(m, kp.public_key);
    }
}

test "signEd25519 reproduces RFC 8032 section 7.1 TEST 1 and refuses a key pair whose public halves disagree" {
    const Ed = std.crypto.sign.Ed25519;
    var seed: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&seed, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    var want: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    const kp = try Ed.KeyPair.generateDeterministic(seed);
    try testing.expectEqualSlices(u8, &want, &(try signEd25519(&kp, "", null)).toBytes());

    var other = kp;
    other.public_key = (try Ed.KeyPair.generateDeterministic(@splat(7))).public_key;
    try testing.expectError(error.KeyMismatch, other.sign("m", null));
    try testing.expectError(error.KeyMismatch, signEd25519(&other, "m", null));
}

test "Ed25519Signer (both checks) and signEd25519Checked are byte-identical to std's KeyPair.sign on 2000 keys, messages and noises" {
    const Ed = std.crypto.sign.Ed25519;
    var prng = std.Random.DefaultPrng.init(0xED25_9EED);
    const rnd = prng.random();
    var n: usize = 0;
    while (n < 2000) : (n += 1) {
        var seed: [32]u8 = undefined;
        rnd.bytes(&seed);
        const kp = try Ed.KeyPair.generateDeterministic(seed);
        var msg: [300]u8 = undefined;
        rnd.bytes(&msg);
        const m = msg[0..rnd.uintLessThan(usize, msg.len)];
        var noise: [Ed.noise_length]u8 = undefined;
        rnd.bytes(&noise);
        const z: ?[Ed.noise_length]u8 = if (n % 2 == 0) null else noise;
        const want = (try kp.sign(m, z)).toBytes();
        var once: Ed25519Signer = undefined;
        try Ed25519Signer.initInto(&once, &kp.secret_key, .once_at_load);
        defer once.deinit();
        var every: Ed25519Signer = undefined;
        try Ed25519Signer.initInto(&every, &kp.secret_key, .every_sign);
        defer every.deinit();
        try testing.expectEqualSlices(u8, &want, &(try once.sign(m, z)).toBytes());
        try testing.expectEqualSlices(u8, &want, &(try every.sign(m, z)).toBytes());
        try testing.expectEqualSlices(u8, &want, &(try signEd25519Checked(&kp.secret_key, m, z)).toBytes());
    }
}

test "Ed25519Signer and signEd25519Checked refuse a secret key whose embedded public half is not the seed's; every_sign also after load" {
    const Ed = std.crypto.sign.Ed25519;
    const kp = try Ed.KeyPair.generateDeterministic(@splat(0x31));
    const wrong = (try Ed.KeyPair.generateDeterministic(@splat(0x32))).public_key.toBytes();
    var bad = kp.secret_key;
    bad.bytes[32..64].* = wrong;

    var s: Ed25519Signer = undefined;
    try testing.expectError(error.KeyMismatch, Ed25519Signer.initInto(&s, &bad, .once_at_load));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&s), 0)); // zeroed on error
    try testing.expectError(error.KeyMismatch, Ed25519Signer.initInto(&s, &bad, .every_sign));
    try testing.expectError(error.KeyMismatch, signEd25519Checked(&bad, "m", null));

    // A public half corrupted AFTER load: `.every_sign` catches it, `.once_at_load` trusts it.
    var every: Ed25519Signer = undefined;
    try Ed25519Signer.initInto(&every, &kp.secret_key, .every_sign);
    every.public_key = wrong;
    try testing.expectError(error.KeyMismatch, every.sign("m", null));
    var once: Ed25519Signer = undefined;
    try Ed25519Signer.initInto(&once, &kp.secret_key, .once_at_load);
    once.public_key = wrong;
    _ = try once.sign("m", null);

    // deinit wipes.
    every.deinit();
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&every), 0));
}

test "verifyEd25519Strict agrees with std verifyStrict on 12000 valid, mutated and degenerate inputs" {
    const Ed = std.crypto.sign.Ed25519;
    var prng = std.Random.DefaultPrng.init(0xED25_5191);
    const rnd = prng.random();
    var accepted: usize = 0;
    var n: usize = 0;
    while (n < 12_000) : (n += 1) {
        var seed: [32]u8 = undefined;
        rnd.bytes(&seed);
        const kp = try Ed.KeyPair.generateDeterministic(seed);
        var msg: [96]u8 = undefined;
        rnd.bytes(&msg);
        const m = msg[0..rnd.uintLessThan(usize, 96)];
        var sig = (try kp.sign(m, null)).toBytes();
        var pk = kp.public_key.bytes;
        var mm = m;
        var msg2: [96]u8 = undefined;
        switch (n % 12) {
            0, 1 => {}, // valid
            2 => sig[rnd.uintLessThan(usize, 64)] ^= @as(u8, 1) << rnd.int(u3),
            3 => pk[rnd.uintLessThan(usize, 32)] ^= @as(u8, 1) << rnd.int(u3),
            4 => {
                @memcpy(msg2[0..m.len], m);
                if (m.len > 0) msg2[rnd.uintLessThan(usize, m.len)] ^= 1 else msg2[0] = 1;
                mm = msg2[0..@max(m.len, 1)];
            },
            5 => { // S + L: non-canonical, same point
                const s: u256 = std.mem.readInt(u256, sig[32..64], .little);
                std.mem.writeInt(u256, sig[32..64], s +% Edwards25519.scalar.field_order, .little);
            },
            6 => sig[0..32].* = low_order_encodings[rnd.uintLessThan(usize, low_order_encodings.len)],
            7 => pk = low_order_encodings[rnd.uintLessThan(usize, low_order_encodings.len)],
            8 => { // both degenerate, S small
                sig[0..32].* = low_order_encodings[rnd.uintLessThan(usize, low_order_encodings.len)];
                pk = low_order_encodings[rnd.uintLessThan(usize, low_order_encodings.len)];
                if (rnd.boolean()) @memset(sig[33..], 0);
            },
            9 => { // A + torsion (mixed order), R + torsion
                const t = try Edwards25519.fromBytes(low_order_encodings[4 + rnd.uintLessThan(usize, 4)]);
                pk = (try Edwards25519.fromBytes(pk)).add(t).toBytes();
            },
            10 => { // R + torsion
                const t = try Edwards25519.fromBytes(low_order_encodings[4 + rnd.uintLessThan(usize, 4)]);
                sig[0..32].* = (try Edwards25519.fromBytes(sig[0..32].*)).add(t).toBytes();
            },
            else => rnd.bytes(&sig),
        }
        if (n % 12 < 2) accepted += 1;
        try expectSameVerdict(sig, mm, pk);
    }
    try testing.expect(accepted > 1000);
}

test "verifyEd25519Dalek: a small-order R that the cofactorless equation accepts is refused" {
    // A = a·B + T with T of order 8 (low_order_encodings[4]); R = [k]T with
    // k + h ≡ 0 (mod 8) makes R + [h]A = [h]·a·B exactly, so s = h·a passes
    // the cofactorless check. ed25519-dalek's verify_strict refuses R anyway.
    const Sha512 = std.crypto.hash.sha2.Sha512;
    const t = try Edwards25519.fromBytes(low_order_encodings[4]);
    var multiples: [8]Edwards25519 = undefined;
    multiples[0] = Edwards25519.identityElement;
    for (1..8) |k| multiples[k] = multiples[k - 1].add(t);
    try testing.expect(!t.dbl().x.isZero()); // order 8: [2]T has order 4 (x ≠ 0); for order 4 it is (0,-1)
    const a = nthScalar(200);
    const pk = mulBase(a).add(t).toBytes();
    var hits: usize = 0;
    for (0..256) |i| {
        const msg = [_]u8{@intCast(i)};
        for (multiples, 0..) |rk, k| {
            if (rk.x.isZero()) continue; // identity and (0,-1): IdentityElement, covered elsewhere
            const r = rk.toBytes();
            var h = Sha512.init(.{});
            h.update(&r);
            h.update(&pk);
            h.update(&msg);
            var wide: [64]u8 = undefined;
            h.final(&wide);
            const hram = scalar.reduce64(wide);
            if ((hram[0] + k) % 8 != 0) continue;
            var sig: [64]u8 = undefined;
            sig[0..32].* = r;
            sig[32..64].* = scalar.mul(hram, a);
            try verifyEd25519Strict(sig, &msg, pk); // precondition: std's strict rule takes it
            try testing.expectError(error.SignatureVerificationFailed, verifyEd25519Dalek(sig, &msg, pk));
            hits += 1;
        }
    }
    try testing.expect(hits > 8);
}

test "verifyEd25519Dalek agrees with verifyEd25519Strict on honest, mutated and degenerate signatures" {
    const Ed = std.crypto.sign.Ed25519;
    var prng = std.Random.DefaultPrng.init(0xda1ec);
    const rnd = prng.random();
    for (0..400) |i| {
        var seed: [32]u8 = undefined;
        rnd.bytes(&seed);
        const kp = try Ed.KeyPair.generateDeterministic(seed);
        var msg: [24]u8 = undefined;
        rnd.bytes(&msg);
        var sig = (try kp.sign(&msg, null)).toBytes();
        var pk = kp.public_key.bytes;
        switch (i % 4) {
            0 => {},
            1 => sig[rnd.uintLessThan(usize, 64)] ^= @as(u8, 1) << rnd.int(u3),
            2 => sig[0..32].* = low_order_encodings[rnd.uintLessThan(usize, low_order_encodings.len)],
            else => pk = low_order_encodings[rnd.uintLessThan(usize, low_order_encodings.len)],
        }
        const want: anyerror!void = verifyEd25519Strict(sig, &msg, pk);
        const got: anyerror!void = verifyEd25519Dalek(sig, &msg, pk);
        if (want) |_| try got else |we| try testing.expectError(we, got);
    }
}

test "verifyEd25519Strict accepts the RFC 8032 section 7.1 vectors" {
    const Ed = std.crypto.sign.Ed25519;
    const sk1 = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const kp = try Ed.KeyPair.generateDeterministic(sk1);
    const sig = (try kp.sign("", null)).toBytes();
    try testing.expectEqualSlices(u8, &hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), &kp.public_key.bytes);
    try verifyEd25519Strict(sig, "", kp.public_key.bytes);
    try testing.expectError(error.SignatureVerificationFailed, verifyEd25519Strict(sig, "x", kp.public_key.bytes));
}

// ── mutation audit 2026-11-01: tests for the survivors ───────────────────

test "P6 fe64: mul121665 carries through every limb (a limb whose low product word is 2^64-1, over a large limb)" {
    if (!fe64.bmi2) return error.SkipZigTest;
    // `sat * 121665 == -1 (mod 2^64)`: the low word of that limb's product is
    // all ones, so the high word of the limb below (+ its own carry) overflows
    // into it. Random limbs reach this with probability ~2^-47.
    var inv: u64 = 121665; // c*c == 1 (mod 8); Newton doubles the correct bits
    for (0..5) |_| inv *%= 2 -% 121665 *% inv;
    try testing.expectEqual(@as(u64, 1), inv *% 121665);
    const sat: u64 = 0 -% inv;
    const lowers = [_]u64{ ~@as(u64, 0), 1 << 63, 1 << 48, 0x0123_4567_89ab_cdef };
    inline for (.{ false, true }) |adx| {
        if (comptime (if (adx) fe64.adx else fe64.bmi2)) {
            for (0..3) |j| for (lowers) |lo| for (lowers) |other| {
                var l = [4]u64{ other, other, other, other };
                l[j] = lo;
                l[j + 1] = sat;
                const x: u256 = @as(u256, l[3]) << 192 | @as(u256, l[2]) << 128 | @as(u256, l[1]) << 64 | l[0];
                try checkFieldPair(adx, x, 0);
            };
        }
    }
}

test "4x64 comb: combRecode5 reconstructs every 256-bit scalar, digits in [-16, 15]" {
    // The 4-bit twin is pinned above; this one is only exercised through the
    // point arithmetic otherwise, where a digit of +16 (instead of -16 with a
    // carry) is value-equivalent and invisible. The table holds 16 entries, so
    // +16 would still select correctly, but the documented range is [-16, 15].
    var prng = std.Random.DefaultPrng.init(0xC0DE_5555);
    const random = prng.random();
    const fixed = [_]u256{ 0, ~@as(u256, 0), 1 << 255, 0x1010101010101010101010101010101010101010101010101010101010101010 };
    for (0..2000 + fixed.len) |i| {
        var s: [32]u8 = undefined;
        if (i < fixed.len) std.mem.writeInt(u256, &s, fixed[i], .little) else random.bytes(&s);
        var e: [comb5_rows * 2]i8 = undefined;
        combRecode5(&s, &e);
        var acc: i512 = 0;
        for (e, 0..) |d, k| {
            try testing.expect(d >= -16 and d <= 15);
            acc += @as(i512, d) << @as(u9, @intCast(5 * k));
        }
        try testing.expectEqual(@as(i512, std.mem.readInt(u256, &s, .little)), acc);
    }
}

test "wipeState zeroes the whole 4x64 state" {
    var st: fe64.State = undefined;
    for (&st) |*l| l.* = .{ ~@as(u64, 0), ~@as(u64, 0), ~@as(u64, 0), ~@as(u64, 0) };
    wipeState(&st);
    for (st) |l| for (l) |w| try testing.expectEqual(@as(u64, 0), w);
}

test "verifyEd25519Strict: a forged signature with R = identity or R = (0,-1) is rejected as std does" {
    // [s]B == R + [h]A holds with s = h·a when A = a·B (and h is odd when A
    // carries the order-2 component), so the final comparison succeeds with
    // x(R) == 0. std rejects such an R as IdentityElement before multiplying;
    // the fast path must do the same after (mutation audit 2026-11-01).
    const Sha512 = std.crypto.hash.sha2.Sha512;
    for (0..2) |which| {
        const a = nthScalar(@intCast(100 + which));
        var pk = mulBase(a).toBytes();
        if (which == 1) pk = (try Edwards25519.fromBytes(pk)).add(try Edwards25519.fromBytes(low_order_encodings[1])).toBytes();
        const r = low_order_encodings[which];
        var found = false;
        for (0..64) |i| {
            const msg = [_]u8{@intCast(i)};
            var h = Sha512.init(.{});
            h.update(&r);
            h.update(&pk);
            h.update(&msg);
            var wide: [64]u8 = undefined;
            h.final(&wide);
            const hram = scalar.reduce64(wide);
            if (which == 1 and hram[0] & 1 == 0) continue; // h even: Q = O, not R
            var sig: [64]u8 = undefined;
            sig[0..32].* = r;
            sig[32..64].* = scalar.mul(hram, a);
            try expectSameVerdict(sig, &msg, pk);
            try testing.expectError(error.IdentityElement, verifyEd25519Strict(sig, &msg, pk));
            found = true;
            break;
        }
        try testing.expect(found);
    }
}
