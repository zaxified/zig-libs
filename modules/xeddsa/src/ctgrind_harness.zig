// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s "Constant-time"
//! paragraph (XEdDSA signing), as an actual committed program instead of a code
//! block a reader has to retype. Driven by `scripts/checks/ctgrind.sh`; by hand,
//! build and run it the way `ct25519`'s harness documents
//! (`modules/ct25519/src/ctgrind_harness.zig`'s header):
//!
//!     zig build ctgrind -Dctgrind-module=xeddsa -Dctgrind-valgrind=true -Doptimize=ReleaseFast
//!     valgrind --tool=memcheck --error-exitcode=99 --num-callers=20 \
//!         ./zig-out/ctgrind/ctgrind-xeddsa sign <yes|no>
//!
//! and again with `-Dctgrind-valgrind=false` for the no-`-fvalgrind` trap row.
//! NOT wired into `zig build test-xeddsa` for the same reason ct25519's isn't:
//! memcheck's context count is valgrind's own verdict, not something a Zig test
//! can observe.
//!
//! ## What this measures, and what it deliberately does NOT
//!
//! A triage pass flagged `calculateKeyPair`'s negate-if-sign-1 step as this
//! module's OWN branch on a secret scalar (point multiplication itself is
//! delegated to `ct25519`): `const e = ct25519.mulBase(k);` — someone else's
//! code — followed by
//!
//!     const mask: u8 = 0 -% sign_bit; // 0x00 or 0xFF — branchless select
//!     var a: scalar.CompressedScalar = undefined;
//!     for (&a, k, k_neg) |*out, plain, negated| out.* = (plain & ~mask) | (negated & mask);
//!
//! which is this module's own arithmetic select over the secret scalar
//! `k`/`k_neg` — a real place for its own code to leak, independent of
//! whatever ct25519 does. `target = .sign` exercises exactly this path.
//!
//! - **`target = .sign`** — `shim.xeddsa.sign(montgomery_priv, msg, z)`, tainting
//!   `montgomery_priv`: the identity-key or signed-prekey PRIVATE scalar (an
//!   X3DH signer passes its identity secret key here). Exercises
//!   `calculateKeyPair`'s clamp/reduce/negate-select, both `hash1`/plain
//!   SHA-512 derivations, `ct25519.mulBase` (twice: key point and nonce
//!   point `R`), and `scalar.mulAdd`. `msg` and `z` are NOT tainted: `msg`
//!   is the signed prekey's PUBLIC half (an adversary already sees it on
//!   the wire), and `z` is XEdDSA's caller-supplied auxiliary randomness,
//!   which the scheme tolerates being weak/observed (SPEC.md, "Constant-
//!   time" paragraph) — hashed alongside the secret scalar, never used
//!   alone. `montgomery_priv` IS both the identity/prekey private key and
//!   (after `calculateKeyPair`'s clamp+reduce+negate) the scalar XEdDSA signs
//!   with, so tainting it is tainting both.
//!
//! ## ctgrind.sh configuration
//!
//! `[xeddsa]="sign"` (TARGETS), `[xeddsa]="ReleaseFast"` (MODES) and
//! `[xeddsa/sign]` (PATTERN `root[.]zig|scalar[.]zig`: this module's own code
//! now lives in `root.zig`, ct25519's in its own `root.zig`/`scalar.zig` —
//! verify any `root.zig` hit by its QUALIFIED symbol, not the bare filename,
//! see the k256/blindrsa lesson in ctgrind.sh).
//!
//! ## The two traps (see ct25519's harness for the fuller writeup)
//!
//! 1. Built WITHOUT `-fvalgrind`, `doClientRequest` compiles to nothing —
//!    the no-`-fvalgrind` trap row below exists so a silent no-op reads as
//!    its own row, not as a false-clean claim row.
//! 2. `reloadInPlace` forces a genuine volatile load+store on every tainted
//!    byte right before the call under test, so the ladder cannot be fed a
//!    copy the optimizer kept from before `makeMemUndefined` ran — the same
//!    defensive (not demonstrated-necessary) insurance as ct25519's
//!    `reloadVolatile`.

const std = @import("std");
const builtin = @import("builtin");
const shim = @import("test_shim.zig");
const xeddsa = @import("root.zig");

/// Deterministic 32-byte "secret" — computed at runtime (not folded at
/// comptime) so tainting it actually marks memory the code under test
/// reads. Not a KAT, just a stable non-zero seed so repeated runs of the
/// table are comparable.
fn deterministic32(comptime label: []const u8) [32]u8 {
    var wide: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash("ctgrind-signal-harness-" ++ label, &wide, .{});
    return wide[0..32].*;
}

/// Forces a genuine volatile load+store on every byte of `field`, so a
/// value freshly marked undefined by `makeMemUndefined` cannot be served to
/// the code under test from a stale defined copy the optimizer kept in a
/// register. See ct25519's `ctgrind_harness.zig` ("trap 2") for the same
/// insurance and the same honesty about it being defensive, not measured as
/// necessary on today's compiler.
fn reloadInPlace(field: []u8) void {
    for (field) |*b| {
        const vb: *volatile u8 = b;
        vb.* = vb.*;
    }
}

const Target = enum { sign };
const Taint = enum { yes, no };

fn parseTarget(s: []const u8) !Target {
    if (std.mem.eql(u8, s, "sign")) return .sign;
    return error.UnknownTarget;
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

    switch (target) {
        .sign => {
            // The identity/signed-prekey PRIVATE scalar — see the module
            // doc comment: what an X3DH signer passes to `xeddsa.sign`.
            var priv = deterministic32("xeddsa-identity-priv-v1");
            if (taint == .yes) std.valgrind.memcheck.makeMemUndefined(&priv);
            reloadInPlace(&priv);

            // PUBLIC: the signed prekey's public half, what an
            // X3DH signer signs. Not tainted.
            const msg = "ctgrind-signal-harness-signed-prekey-public-placeholder";
            // PUBLIC-tolerant auxiliary randomness (SPEC.md's own claim).
            // Not tainted -- see the module doc comment.
            const z: xeddsa.RandomData = @as([64]u8, @splat(0x5A));

            const sig = shim.xeddsa.sign(priv, msg, z);
            // Propagation proof: std.debug.print is NOT constant-time.
            std.debug.print("sig={x}\n", .{sig});
        },
    }
}
