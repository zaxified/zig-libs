// SPDX-License-Identifier: MIT

//! edverify.zig — strict Ed25519 verification, as vodozemac does it.
//!
//! vodozemac verifies every Megolm signature with `ed25519_dalek`'s
//! `verify_strict` (since 0.10.0 it is the only mode). That differs from
//! `std.crypto.sign.Ed25519.Signature.verify` in two ways that matter here:
//!
//!   1. `verify_strict` rejects a signature whose R, or a public key A, is of
//!      SMALL ORDER (the 8-torsion subgroup). std's `verify` rejects only the
//!      points with x = 0 (orders 1 and 2), and uses the cofactored
//!      equation, so an A and an R of order 4 or 8 with s = 0 verify for EVERY
//!      message ("universal signature"): the signature check proves nothing
//!      about such a key.
//!   2. `verify_strict` checks the cofactorless equation `[s]B = R + [h]A`,
//!      so mixed-order variants of one signature are not all accepted.
//!
//! `Signature.verifyStrict` in std covers (2); the small-order refusal of
//! (1) is added here. Both inputs are public data, so the branches are not
//! secret-dependent.

const std = @import("std");

const Ed25519 = std.crypto.sign.Ed25519;
const Edwards25519 = std.crypto.ecc.Edwards25519;

/// True when the encoded point is of order 1, 2, 4 or 8 (multiplying by the
/// cofactor 8 gives the identity). An encoding that is not a curve point at
/// all counts as not small (the caller's decoder refuses it separately).
fn isSmallOrder(encoded: [32]u8) bool {
    const p = Edwards25519.fromBytes(encoded) catch return false;
    p.clearCofactor().rejectIdentity() catch return true;
    return false;
}

/// Verify `sig` over `msg` under `pk` the way vodozemac 0.12.0 does:
/// small-order key or R refused, cofactorless equation.
pub fn verifyStrict(sig: Ed25519.Signature, msg: []const u8, pk: Ed25519.PublicKey) error{InvalidSignature}!void {
    if (isSmallOrder(pk.bytes) or isSmallOrder(sig.r)) return error.InvalidSignature;
    sig.verifyStrict(msg, pk) catch return error.InvalidSignature;
}

const testing = std.testing;
const shim = @import("test_shim.zig");

test "an honest signature verifies strictly; a flipped bit does not" {
    const kp = Ed25519.KeyPair.generateDeterministic(@splat(7)) catch unreachable;
    const sig = try kp.sign("hello", null);
    try verifyStrict(sig, "hello", kp.public_key);
    try testing.expectError(error.InvalidSignature, verifyStrict(sig, "hellp", kp.public_key));
}

test "a signature with a small-order R, valid under the cofactored equation, is refused" {
    const kp = Ed25519.KeyPair.generateDeterministic(@splat(9)) catch unreachable;
    const sig = shim.smallOrderRSignature(&kp, "m");
    // Precondition (what makes the helper necessary): std's cofactored
    // `verify` takes it, though it differs from the signature the key holder
    // normally issues (signatures are malleable without this check).
    try sig.verify("m", kp.public_key);
    try testing.expectError(error.InvalidSignature, verifyStrict(sig, "m", kp.public_key));
    try testing.expectError(error.InvalidSignature, verifyStrict(sig, "n", kp.public_key));
}

test "a small-order public key is refused" {
    const pk = try Ed25519.PublicKey.fromBytes(shim.order4);
    var raw: [64]u8 = @splat(0);
    raw[0..32].* = shim.order4;
    try testing.expectError(error.InvalidSignature, verifyStrict(Ed25519.Signature.fromBytes(raw), "x", pk));
}
