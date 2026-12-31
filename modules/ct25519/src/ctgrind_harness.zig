// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s "Constant-time
//! check" section, as an actual committed program instead of a code block a
//! reader has to retype. Run it through `../../../scripts/checks/ctgrind.sh ct25519`, which
//! builds every mode/switch/taint combination and prints the control table;
//! that script's header has the exact commands. This file is deliberately
//! NOT wired into `zig build test-ct25519` — memcheck's context count is
//! valgrind's own output, not something a Zig test can observe, so there is
//! nothing for the ordinary test runner to assert on. It exists to be run
//! under valgrind by name, not to rot as an unbuilt recipe.
//!
//! ## What this measures
//!
//! `voprf` calls exactly two ct25519 entry points for every SECRET scalar
//! (`skS`, the client `blind` and its inverse, POPRF's `t`/`t_inv`, the DLEQ
//! nonce `r` — nine call sites, `modules/voprf/src/root.zig`):
//! `mulRistrettoBase` and `mulRistretto`. Both bottom out in this module's
//! `mul`, so tainting a scalar and driving it through `mulRistrettoBase`
//! exercises the same ladder + `pcSelect` + `precompute` code voprf relies
//! on. `--target=std` runs the SAME tainted scalar through
//! `std.crypto.ecc.Ristretto255.mul` instead — the function `ct25519` exists
//! to replace — as the negative control: `SPEC.md`'s narrative claim is that
//! std's ladder has a real branch on the scalar (`rejectIdentity`'s
//! `if (p.x.isZero())`) where this module has none, and that claim is only
//! evidence if the std run actually reports a nonzero count under the exact
//! same harness.
//!
//! ## The two traps (see `chachapoly`'s `poly1305.zig` for the same shape)
//!
//! 1. `std.valgrind.doClientRequest` opens with
//!    `if (!builtin.valgrind_support) return default;`, and the release
//!    optimize modes default that off. Built WITHOUT `-fvalgrind`, every
//!    client request compiles to nothing and `--taint=yes` silently behaves
//!    like `--taint=no` — a clean run that measures nothing. The driver
//!    script builds both ways so this shows up as its own row, not as a
//!    silent false clean.
//! 2. An optimizer is in principle free to keep a defined copy of the scalar
//!    in a register (or to CSE the multiply against a spilled copy from
//!    before `makeMemUndefined` ran), so the ladder would never read the
//!    memory that was marked and the whole table would read zero for the
//!    wrong reason. `reloadVolatile` below forces one real load from
//!    freshly-tainted memory immediately before the call under test.
//!    ⚠ Unlike trap 1, this one is **defensive, not demonstrated**: replacing
//!    `reloadVolatile` with a plain `return s.*` reproduces all six rows of
//!    the table byte-identically on zig 0.16.0 / x86_64 / ReleaseFast
//!    (measured 2026-08-11). It is insurance against a codegen change, and
//!    stating it as an observed requirement would be a claim this harness
//!    cannot back — which is the exact failure this file exists to end.
//!
//! ## The propagation proof
//!
//! A zero count in the code under test is only meaningful if the taint
//! reached somewhere observable — otherwise "zero" and "never touched" look
//! identical. After the call, this harness formats the result through
//! `std.debug.print`, which is NOT constant-time (digit/hex formatting
//! branches on the value it is printing). That print's contexts are
//! reported separately from the target's own contexts: seeing them nonzero
//! is what proves the taint travelled scalar -> point -> stdout, so a zero
//! count inside `ct25519`'s own code means "no branch found", not "taint
//! never arrived".

const std = @import("std");
const builtin = @import("builtin");
const ct25519 = @import("root.zig");
const Ristretto255 = std.crypto.ecc.Ristretto255;

/// Deterministic "random" scalar, reduced mod L so it is valid input to both
/// ladders. Computed at runtime (not folded at comptime) so tainting it
/// actually marks the memory the ladder reads. Not a KAT — this is a
/// diagnostic tool, not a correctness test, and a fixed seed just keeps
/// repeated runs of the table comparable.
fn secretScalar() [32]u8 {
    const msg = "ctgrind-ct25519-harness-secret-scalar-v1";
    var wide: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(msg, &wide, .{});
    return Ristretto255.scalar.reduce64(wide);
}

/// Forces one real load from `s` through a volatile pointer, one byte at a
/// time, so the ladder cannot be fed a copy that predates
/// `makeMemUndefined` — see trap 2 above, including the measurement showing
/// this is precaution rather than an observed requirement on today's
/// compiler.
fn reloadVolatile(s: *const [32]u8) [32]u8 {
    var out: [32]u8 = undefined;
    for (&out, s) |*o, *b| {
        const vb: *const volatile u8 = b;
        o.* = vb.*;
    }
    return out;
}

/// `ct25519` — `mulRistrettoBase` (since C3: the fixed-base comb, ristretto
///   encoding). Kept under its old name so its pinned output digest still
///   says "same point as before C3".
/// `std` — std's `Ristretto255.mul`, the negative control.
/// `comb` — `mulBase`, the fixed-base comb on Edwards25519 (audit C3), the
///   entry point `ecvrf` and `signal` call.
/// `ladderbase` — `mul(Edwards25519.basePoint, s)`: the window ladder over the
///   comptime table, i.e. the pre-C3 `mulBase` that the comb replaced and is
///   differentially tested against. Prints the same bytes as `comb`.
/// `ladder` — `mulRistretto` over a point decoded AT RUNTIME, so `precompute`
///   and `pcSelect` run over a runtime table (audit C4: the path `voprf`,
///   `opaque` and `bulletproofs` take, which no target measured).
/// `msm` — `mulMultiRistretto` over 9 terms (one full chunk of 8 plus one),
///   every scalar derived from the tainted secret, public runtime points
///   (audit `bulletproofs` B9: the prove-side MSM); then `mulMulti` over the
///   same scalars and the points' Edwards representatives (2026-10-10), its
///   result printed as `edwards=` so the witness covers both.
/// `x25519` — `X25519.recoverPublicKey`: the comb plus the Edwards→Montgomery
///   map (one `Fe.invert`), the tainted seed as the secret key; THEN
///   `X25519.scalarmult` of the same tainted key against a public peer key
///   decoded at run time (RFC 7748 §6.1 Bob's) — the shared-secret ladder on
///   whatever backend this build dispatches to (the 4×64 MULX/ADX asm on an
///   x86-64 target with BMI2, P6). Both results are printed (`result=`,
///   `shared=`), so the witness covers both paths.
/// `sign` — `signEd25519` (2026-11-25): a key pair derived untainted from the
///   fixed seed, then its whole `secret_key` tainted (seed and the embedded
///   public half the `KeyMismatch` check reads), so SHA-512 of
///   the seed, the clamped scalar `a`, the nonce `r`, the comb's `[r]B` and
///   `S = k·a + r` all run on secret data. `sig=` and `result=` (`S`) are the
///   printed witness.
/// `encode` — `mulRistrettoBaseEncode` (2026-12-31): the comb and the
///   ristretto255 encoding in one field state; THEN `encodeRistretto` of an
///   element computed from the tainted scalar over the runtime point, the
///   path `voprf` takes for every element it sends or hashes. The element is
///   a secret here (its coordinates are tainted), so the masks of the
///   encoding (the two root cases, the rotation, the two signs) are what is
///   measured. Both print the encoding of `s·B` (`result=`, `element=`), the
///   bytes of the `ct25519` row.
const Target = enum { ct25519, std_mul, comb, ladderbase, ladder, msm, x25519, sign, encode };
const Taint = enum { yes, no };

fn parseTarget(s: []const u8) !Target {
    if (std.mem.eql(u8, s, "ct25519")) return .ct25519;
    if (std.mem.eql(u8, s, "std")) return .std_mul;
    if (std.mem.eql(u8, s, "comb")) return .comb;
    if (std.mem.eql(u8, s, "ladderbase")) return .ladderbase;
    if (std.mem.eql(u8, s, "ladder")) return .ladder;
    if (std.mem.eql(u8, s, "msm")) return .msm;
    if (std.mem.eql(u8, s, "x25519")) return .x25519;
    if (std.mem.eql(u8, s, "sign")) return .sign;
    if (std.mem.eql(u8, s, "encode")) return .encode;
    return error.UnknownTarget;
}

/// RFC 9496 Appendix A.1: the encoding of the ristretto255 generator `B`.
/// Public; read back through a volatile pointer so the decode happens at run
/// time. A decoded point never carries std's `is_base` flag (checked below),
/// so `mulRistretto` over it builds its 16-entry table with the runtime
/// `precompute` — the C4 path — while computing the same product as
/// `mulRistrettoBase`. The `ladder` row therefore prints the same `result=`
/// as the `ct25519` row: a comb-versus-runtime-ladder cross-check for free.
const base_encoding = [32]u8{
    0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00, 0x51, 0x5f,
    0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45, 0xe0, 0x8d, 0x2d, 0x76,
};

/// RFC 7748 §6.1: Bob's public key, the `x25519` target's peer.
const x25519_peer = [32]u8{
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
    0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
};

fn runtimePoint() !Ristretto255 {
    const p = try Ristretto255.fromBytes(reloadVolatile(&base_encoding));
    if (p.p.is_base) return error.HarnessPointIsBase; // would measure the comptime table instead
    return p;
}

fn parseTaint(s: []const u8) !Taint {
    if (std.mem.eql(u8, s, "yes")) return .yes;
    if (std.mem.eql(u8, s, "no")) return .no;
    return error.UnknownTaint;
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target_arg = it.next() orelse return error.MissingTarget;
    const taint_arg = it.next() orelse return error.MissingTaint;
    const target = try parseTarget(target_arg);
    const taint = try parseTaint(taint_arg);

    std.debug.print("valgrind_support={}\n", .{builtin.valgrind_support});

    var s = secretScalar();
    if (taint == .yes) {
        std.valgrind.memcheck.makeMemUndefined(&s);
    }
    const sec = reloadVolatile(&s);

    // The call under test. `mulRistrettoBase` is what all nine voprf secret
    // call sites reduce to (base-point form for `skS`/`t`; `mulRistretto`
    // against a runtime point for `blind`/`blind_inv`/`t_inv`/`r` -- both
    // paths share the same `mul` ladder, so exercising the base-point entry
    // point exercises the same code).
    var out_bytes: [32]u8 = undefined;
    // Decoded before the switch so the public decode is not inside any
    // measured arm's own work; only `.ladder` uses it.
    const var_point = try runtimePoint();
    switch (target) {
        .ct25519 => {
            const q = ct25519.mulRistrettoBase(sec);
            out_bytes = q.toBytes();
        },
        .comb => {
            const q = ct25519.mulBase(sec);
            out_bytes = q.toBytes();
        },
        .ladderbase => {
            const q = ct25519.mul(ct25519.Edwards25519.basePoint, sec);
            out_bytes = q.toBytes();
        },
        .ladder => {
            const q = ct25519.mulRistretto(var_point, sec);
            out_bytes = q.toBytes();
        },
        .x25519 => {
            out_bytes = ct25519.X25519.recoverPublicKey(sec) catch @panic("identity: impossible for a clamped scalar");
            // Public, runtime: the peer's key must not fold at comptime.
            const peer = reloadVolatile(&x25519_peer);
            // A low-order peer key is the only way to get the error, and
            // this one is not — the branch is on a public outcome.
            const shared = ct25519.X25519.scalarmult(sec, peer) catch @panic("peer key is not low-order");
            std.debug.print("shared={x}\n", .{shared});
        },
        .msm => {
            var scalars: [9][32]u8 = undefined;
            var points: [9]Ristretto255 = undefined;
            var p = var_point;
            for (&scalars, &points, 0..) |*sc, *pt, i| {
                sc.* = sec;
                sc.*[0] ^= @intCast(i); // still tainted: xor with a constant
                pt.* = p;
                p = .{ .p = p.p.dbl().add(var_point.p) }; // public, runtime
            }
            const q = ct25519.mulMultiRistretto(&scalars, &points);
            out_bytes = q.toBytes();
            var epoints: [9]ct25519.Edwards25519 = undefined;
            for (&epoints, points) |*e, r| e.* = r.p;
            const qe = ct25519.mulMulti(&scalars, &epoints);
            std.debug.print("edwards={x}\n", .{qe.toBytes()});
        },
        .sign => {
            // A fresh, untainted copy of the seed: std's key generation is not
            // under test, only the signing that follows it.
            const clean = secretScalar();
            var kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(reloadVolatile(&clean)) catch @panic("seed gives the identity");
            // The WHOLE secret key, its embedded public half included (as
            // `mls`'s rows taint a key pair): the `KeyMismatch` compare reads it.
            if (taint == .yes) std.valgrind.memcheck.makeMemUndefined(&kp.secret_key.bytes);
            const sig = ct25519.signEd25519(&kp, "ctgrind sign target", null) catch @panic("key pair is consistent");
            std.debug.print("sig={x}\n", .{sig.toBytes()});
            out_bytes = sig.s;
        },
        .encode => {
            out_bytes = ct25519.mulRistrettoBaseEncode(&sec);
            var q: Ristretto255 = undefined;
            ct25519.mulRistrettoInto(&q, var_point, &sec);
            std.debug.print("element={x}\n", .{ct25519.encodeRistretto(&q)});
        },
        .std_mul => {
            if (Ristretto255.basePoint.mul(sec)) |q| {
                out_bytes = q.toBytes();
            } else |err| {
                // Reachable only if `sec` happens to reduce to 0 mod L,
                // which the fixed seed above does not. Handled anyway so a
                // future seed change fails loudly instead of silently
                // skipping the call under test.
                std.debug.print("std mul rejected: {t}\n", .{err});
                return err;
            }
        },
    }

    // Propagation proof: format the (tainted, if taint=yes) result through a
    // non-constant-time path. See the module doc comment above.
    std.debug.print("result={x}\n", .{out_bytes});
}
