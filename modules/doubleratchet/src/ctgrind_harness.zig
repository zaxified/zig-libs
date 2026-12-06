// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s
//! "Const-time / zeroization" paragraph (the Double Ratchet's root-key /
//! chain-key KDF step), as an actual committed program instead of a code block
//! a reader has to retype. Driven by `scripts/checks/ctgrind.sh`; by hand,
//! build and run it the way `ct25519`'s harness documents
//! (`modules/ct25519/src/ctgrind_harness.zig`'s header):
//!
//!     zig build ctgrind -Dctgrind-module=doubleratchet -Dctgrind-valgrind=true -Doptimize=ReleaseFast
//!     valgrind --tool=memcheck --error-exitcode=99 --num-callers=20 \
//!         ./zig-out/ctgrind/ctgrind-doubleratchet ratchet <yes|no>
//!
//! and again with `-Dctgrind-valgrind=false` for the no-`-fvalgrind` trap row.
//! NOT wired into `zig build test-doubleratchet` for the same reason ct25519's
//! isn't: memcheck's context count is valgrind's own verdict, not something a
//! Zig test can observe.
//!
//! ## What this measures, and what it deliberately does NOT
//!
//! - **`target = .ratchet`** — the Double Ratchet's root-key/chain-key KDF
//!   step, driven through the REAL public API rather than calling the
//!   module's private `kdfRk`/`rootRatchet`/`kdfCk` directly (those aren't
//!   `pub`, so a harness in a different file cannot reach them any other
//!   way): `buildSession` seeds a real Alice/Bob `ratchet.State` pair from a
//!   fixed shared secret and associated data (the same shape as
//!   `ratchet.zig`'s own `seedSession` test helper), Alice `encrypt`s one
//!   message, and this harness taints Bob's `rk` (root key) and
//!   `dhs.secret_key` (his current ratchet private key — his signed-prekey
//!   secret) immediately before calling `bob.decrypt`. Bob has no `dhr` yet,
//!   so `decrypt` unconditionally drives the DH ratchet (`dhRatchet` ->
//!   `rootRatchet` -> two chained `kdfRkWithInfo` calls, root key first)
//!   before its `kdfCk` derives the message key and the AEAD opens.
//!   `makeMemUndefined` changes valgrind's SHADOW state only — the real bytes
//!   are untouched — so the DH ratchet computes the SAME keys Bob's side
//!   always would, and `decrypt` succeeds for real: the printed plaintext at
//!   the end is proof the taint propagated all the way through `rk` ->
//!   `dh_recv`/`dh_send` -> `rootRatchet`'s two `KDF_RK` calls -> `ckr` ->
//!   `kdfCk` -> `mk` -> the AEAD open, not just into some dead intermediate.
//!   Nothing here taints `header`/`ciphertext` (the wire message an
//!   adversary observes) or Alice's own state.
//!
//! ## ctgrind.sh configuration
//!
//! `[doubleratchet]="ratchet"` (TARGETS), `[doubleratchet]="ReleaseFast"`
//! (MODES) and `[doubleratchet/ratchet]` (PATTERN):
//!
//!     'ratchet[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig|root[.]zig|chacha20[.]zig|poly1305[.]zig'
//!
//! ratchet.zig: this module's own (it now also holds the key draw that used to
//! be `x3dh.zig`'s). x25519/curve25519/scalar: std's X25519 DH ladder the DH
//! ratchet calls (`X25519.scalarmult`, `X25519.KeyPair.generateDeterministic`).
//! hkdf/hmac/sha2: std's KDF_RK (HKDF-SHA256) and KDF_CK (HMAC-SHA256)
//! primitives. root/chacha20/poly1305: the `chachapoly` sibling's AEAD, which
//! this call also reaches (`aeadOpen`, keyed by the tainted-derived `mk`).
//! ⚠ `root[.]zig` can also match `chachapoly`'s own `root.zig` AND this
//! module's — verify any `root.zig` hit by its QUALIFIED symbol, not the bare
//! filename, see the k256/blindrsa lesson in ctgrind.sh.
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
const ratchet = @import("ratchet.zig");

const X25519 = std.crypto.dh.X25519;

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

const Target = enum { ratchet };
const Taint = enum { yes, no };

fn parseTarget(s: []const u8) !Target {
    if (std.mem.eql(u8, s, "ratchet")) return .ratchet;
    return error.UnknownTarget;
}

fn parseTaint(s: []const u8) !Taint {
    if (std.mem.eql(u8, s, "yes")) return .yes;
    if (std.mem.eql(u8, s, "no")) return .no;
    return error.UnknownTaint;
}

/// Builds a real Alice/Bob Double Ratchet pair from a fixed shared secret and
/// associated data, as a key agreement (e.g. X3DH) would hand them over —
/// body-equivalent to `ratchet.zig`'s own (private, test-only) `seedSession`
/// helper, reproduced here because a harness in a different file cannot
/// reach a private test helper any more than it can reach `kdfRk` itself.
/// Every call below is the module's real public API; nothing here computes
/// ratchet cryptography of its own.
fn buildSession(io: std.Io) !struct { alice: ratchet.State, bob: ratchet.State } {
    const sk = deterministic32("ratchet-shared-secret-v1");
    const ad: [ratchet.associated_data_length]u8 = deterministic32("ratchet-ad-a-v1") ++ deterministic32("ratchet-ad-b-v1");
    const bob_spk_kp = X25519.KeyPair.generate(io);

    const alice = try shim.State.initAlice(sk, ad, bob_spk_kp.public_key, io);
    const bob = shim.State.initBob(sk, ad, bob_spk_kp);
    return .{ .alice = alice, .bob = bob };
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
        .ratchet => {
            // ONE binding for the whole target. These six uses each named
            // `std.heap.page_allocator` at the call site, which meant six
            // separate gate exemptions alive for a single reason -- and an
            // exemption must not outlive its reason, so six of them is five
            // too many chances for one to. Same shape the bbs, bulletproofs
            // and coconut harnesses already use.
            const allocator = std.heap.page_allocator; // global-alloc-ok: one-shot ctgrind diagnostic binary, no caller to take one from

            var threaded = std.Io.Threaded.init(allocator, .{});
            defer threaded.deinit();
            const io = threaded.io();

            const session = try buildSession(io);
            var alice = session.alice;
            var bob = session.bob;

            var msg = try alice.encrypt(allocator, "ctgrind-signal-harness-plaintext");
            defer msg.deinit(allocator);

            // Bob's root key and his current ratchet private key -- both
            // secret, both inputs to the DH-ratchet's `rootRatchet` ->
            // `KDF_RK` step that `bob.decrypt` is about to run (see the
            // module doc comment for why `bob.dhr == null` forces that
            // path unconditionally on this first receive).
            if (taint == .yes) {
                std.valgrind.memcheck.makeMemUndefined(&bob.rk);
                std.valgrind.memcheck.makeMemUndefined(&bob.dhs.secret_key);
            }
            reloadInPlace(&bob.rk);
            reloadInPlace(&bob.dhs.secret_key);

            // Real bytes are untouched by makeMemUndefined (it only marks
            // valgrind's shadow state), so this succeeds for real and the
            // printed plaintext is the propagation witness -- proof the
            // taint travelled root key -> DH ratchet -> chain key ->
            // message key -> AEAD open, not just into a dead intermediate.
            const pt = try bob.decrypt(allocator, msg.header, msg.ciphertext, io);
            defer allocator.free(pt);
            std.debug.print("plaintext={x}\n", .{pt});
        },
    }
}
