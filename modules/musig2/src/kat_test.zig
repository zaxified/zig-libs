// SPDX-License-Identifier: MIT
//! Tests against the official BIP327 test vectors (`kat_vectors.zig`).
//!
//! Coverage, by category:
//!
//!   - `keySort` and `nonceGen`: byte-exact against every official vector
//!     (`key_sort`, `nonce_gen`).
//!   - Every "valid" vector: byte-exact — `key_agg`'s 4 aggregate keys,
//!     `nonce_agg`'s 2 aggregate nonces (including the point-at-infinity
//!     encoding), `sign_verify`'s 6 partial signatures (each additionally
//!     re-checked through the top-level `partialSigVerify`), `tweak`'s 5
//!     tweaked partial signatures (each additionally re-checked through
//!     the tweak-aware `partialSigVerify`), and ALL 4 of `sig_agg`'s final
//!     signatures — untweaked and tweaked — (each additionally verified
//!     under plain `bip340.verify` against the possibly-tweaked aggregate
//!     key — the scheme's headline property).
//!   - Every official "invalid contribution"/failure vector: exercised
//!     against the real leaf codec (`PlainPublicKey.fromBytes` /
//!     `PubNonce.fromBytes` / `AggNonce.fromBytes` / `SecNonce.k1Scalar` /
//!     `PartialSignature.fromBytes` / `KeyAggContext.applyTweak`) AND —
//!     wherever the composite call's own blame ordering surfaces that same
//!     failure (see each test's comment) — the composite function itself
//!     (`keyAgg`, `nonceAgg`, `sign`, `partialSigVerify`,
//!     `partialSigAgg`), including both equation-level `verify_fail`
//!     rejections (wrong signature = the negation of a valid one, and
//!     wrong signer) and the tweak error cases (`t >= n` at both the
//!     `applyTweak` leaf and through `sign`; tweaked key at infinity).
//!   - Two end-to-end 3-signer protocol runs (not published vectors):
//!     untweaked, and with an x-only (Taproot-style) tweak — nonceGen →
//!     nonceAgg → sign → partialSigVerify → partialSigAgg →
//!     `bip340.verify` accepts the aggregate under the (tweaked) key.

const std = @import("std");
const musig2 = @import("root.zig");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): fuzz corpus framing
/// and the `Cursor` the perturbation harness reads its script from.
const testkit = @import("testkit");
const bip340 = @import("bip340");
const k256 = @import("k256");
const v = @import("kat_vectors.zig");

fn hexN(comptime n: usize, hex_str: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex_str) catch unreachable;
    return out;
}

fn hexAlloc(gpa: std.mem.Allocator, hex_str: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, hex_str.len / 2);
    _ = try std.fmt.hexToBytes(out, hex_str);
    return out;
}

/// Builds `PlainPublicKey`s directly from bytes (bypassing `fromBytes`'s
/// eager validation) so a list containing one deliberately-invalid entry
/// (an official error vector) can still be assembled for feeding to
/// `keyAgg`/`sign`/etc — those composite functions must do their OWN real
/// validation on a list built this way, exactly like an untrusted list
/// coming off the wire would be.
fn rawPubkeys(buf: []musig2.PlainPublicKey, hex_list: []const []const u8, indices: []const usize) []musig2.PlainPublicKey {
    for (indices, 0..) |idx, i| buf[i] = .{ .bytes = hexN(33, hex_list[idx]) };
    return buf[0..indices.len];
}

fn rawPubnonces(buf: []musig2.PubNonce, hex_list: []const []const u8, indices: []const usize) []musig2.PubNonce {
    for (indices, 0..) |idx, i| buf[i] = .{ .bytes = hexN(66, hex_list[idx]) };
    return buf[0..indices.len];
}

/// Assembles a `[]musig2.Tweak` from a vector's parallel
/// `tweak_indices`/`is_xonly` selections over its hex tweak list.
fn tweakList(buf: []musig2.Tweak, hex_list: []const []const u8, indices: []const usize, is_xonly: []const bool) []musig2.Tweak {
    for (indices, is_xonly, 0..) |idx, xo, i| buf[i] = .{ .tweak = hexN(32, hex_list[idx]), .is_xonly = xo };
    return buf[0..indices.len];
}

// ── key_agg ─────────────────────────────────────────────────────────────

test "KAT key_agg: error_test_cases — real cpoint parsing rejects the blamed signer (leaf AND composite)" {
    for (v.key_agg.error_test_cases) |case| {
        var buf: [8]musig2.PlainPublicKey = undefined;
        const pks = rawPubkeys(&buf, v.key_agg.pubkeys, case.key_indices);

        // Leaf: the specific blamed pubkey fails to parse.
        try std.testing.expectError(error.InvalidPublicKey, musig2.PlainPublicKey.fromBytes(pks[case.invalid_signer].bytes));
        try std.testing.expectEqual(@as(?usize, case.invalid_signer), musig2.findInvalidPubkey(pks));

        // Composite: `keyAgg`'s per-pubkey pre-validation reports this
        // same error before any aggregation arithmetic runs — the blamed
        // signer wins over any later failure.
        try std.testing.expectError(error.InvalidPublicKey, musig2.keyAgg(pks));
    }
}

test "KAT key_agg: valid_test_cases — aggregate x-only key is byte-exact" {
    for (v.key_agg.valid_test_cases) |case| {
        var buf: [8]musig2.PlainPublicKey = undefined;
        for (case.key_indices, 0..) |idx, i| {
            buf[i] = try musig2.PlainPublicKey.fromBytes(hexN(33, v.key_agg.pubkeys[idx]));
        }
        const ctx = try musig2.keyAgg(buf[0..case.key_indices.len]);
        try std.testing.expectEqualSlices(u8, &hexN(32, case.expected), &ctx.getXonlyPubkey());
    }
}

test "KAT key_agg: tweak_error_test_cases — out-of-range tweak and infinite tweaked key are rejected" {
    // Case 0: t = n exactly (x-only) → TweakOutOfRange. Case 1: a plain
    // tweak crafted so g·Q + t·G is EXACTLY the point at infinity →
    // TweakedKeyIsInfinite (the fail-closed "tweak cancelled the key"
    // rejection).
    const expected_errors = [_]anyerror{ error.TweakOutOfRange, error.TweakedKeyIsInfinite };
    for (v.key_agg.tweak_error_test_cases, expected_errors) |case, expected| {
        var buf: [8]musig2.PlainPublicKey = undefined;
        for (case.key_indices, 0..) |idx, i| {
            buf[i] = try musig2.PlainPublicKey.fromBytes(hexN(33, v.key_agg.pubkeys[idx]));
        }
        var ctx = try musig2.keyAgg(buf[0..case.key_indices.len]);
        var failed: ?anyerror = null;
        for (case.tweak_indices, case.is_xonly) |tweak_idx, is_xonly| {
            ctx = ctx.applyTweak(hexN(32, v.key_agg.tweaks[tweak_idx]), is_xonly) catch |err| {
                failed = err;
                break;
            };
        }
        try std.testing.expectEqual(@as(?anyerror, expected), failed);
    }
}

// ── key_sort — REAL, full pass ─────────────────────────────────────────────

test "KAT keySort: matches the official sorted_pubkeys byte-exactly" {
    var buf: [8]musig2.PlainPublicKey = undefined;
    for (v.key_sort.pubkeys, 0..) |hex, i| buf[i] = .{ .bytes = hexN(33, hex) };
    const pks = buf[0..v.key_sort.pubkeys.len];

    musig2.keySort(pks);

    for (pks, 0..) |pk, i| {
        try std.testing.expectEqualSlices(u8, &hexN(33, v.key_sort.sorted_pubkeys[i]), &pk.bytes);
    }
}

// ── nonce_gen — REAL, full pass ───────────────────────────────────────────

test "KAT nonceGen: byte-exact secnonce/pubnonce against all 4 official vectors" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    for (v.nonce_gen.test_cases) |case| {
        const sk: ?[32]u8 = if (case.sk) |s| hexN(32, s) else null;
        const pk = hexN(33, case.pk);
        const aggpk: ?[32]u8 = if (case.aggpk) |a| hexN(32, a) else null;

        const msg: ?[]u8 = if (case.msg) |m| try hexAlloc(gpa, m) else null;
        defer if (msg) |m| gpa.free(m);
        const extra_in: ?[]u8 = if (case.extra_in) |e| try hexAlloc(gpa, e) else null;
        defer if (extra_in) |e| gpa.free(e);

        const rand_prime = hexN(32, case.rand_);

        var result: musig2.NonceGenResult = undefined;
        try nonceGenCopy(&result, if (sk) |*s| s else null, pk, aggpk, msg, extra_in, rand_prime, io);

        try std.testing.expectEqualSlices(u8, &hexN(97, case.expected_secnonce), &result.secnonce.bytes);
        try std.testing.expectEqualSlices(u8, &hexN(66, case.expected_pubnonce), &result.pubnonce.bytes);
    }
}

// ── nonce_agg ───────────────────────────────────────────────────────────

test "KAT nonce_agg: error_test_cases — real cpoint parsing rejects the blamed signer (leaf AND composite)" {
    for (v.nonce_agg.error_test_cases) |case| {
        var buf: [8]musig2.PubNonce = undefined;
        const pns = rawPubnonces(&buf, v.nonce_agg.pnonces, case.pnonce_indices);

        try std.testing.expectError(error.InvalidPubNonce, musig2.PubNonce.fromBytes(pns[case.invalid_signer].bytes));
        try std.testing.expectEqual(@as(?usize, case.invalid_signer), musig2.findInvalidPubNonce(pns));

        // Composite: every case in this vector set has at least one
        // invalid pubnonce, caught by `nonceAgg`'s per-item validation
        // before any point summation.
        try std.testing.expectError(error.InvalidPubNonce, musig2.nonceAgg(pns));
    }
}

test "KAT nonce_agg: valid_test_cases — aggregate nonce is byte-exact (incl. the point-at-infinity encoding)" {
    for (v.nonce_agg.valid_test_cases) |case| {
        var buf: [8]musig2.PubNonce = undefined;
        for (case.pnonce_indices, 0..) |idx, i| {
            buf[i] = try musig2.PubNonce.fromBytes(hexN(66, v.nonce_agg.pnonces[idx]));
        }
        const agg = try musig2.nonceAgg(buf[0..case.pnonce_indices.len]);
        try std.testing.expectEqualSlices(u8, &hexN(66, case.expected), &agg.bytes);
    }
}

// ── sign_verify: sign_error_test_cases ─────────────────────────────────────
//
// Each sub-case below is annotated with WHERE its deliberately-broken
// ingredient is caught: `sign`'s check ordering (secnonce range → own-key
// match → session membership → per-pubkey validation inside
// `getSessionValues`) must report exactly the failure the vector blames —
// except the invalid-AGGNONCE cases, which the type system catches even
// earlier (an invalid aggnonce cannot construct an `AggNonce` at all).

test "KAT sign_verify: sign_error_test_cases (0) — signer's pubkey not in the session's pubkey list" {
    const case = v.sign_verify.sign_error_test_cases[0];
    const sk = try bip340.SecretKey.fromBytes(hexN(32, v.sign_verify.sk));

    var buf: [8]musig2.PlainPublicKey = undefined;
    const pks = rawPubkeys(&buf, v.sign_verify.pubkeys, case.key_indices);
    // Both pubkeys in this list ARE individually valid, and the aggnonce
    // IS valid too — but `sk`'s own derived pubkey is not among them, so
    // `sign`'s real "pubkey in session" check (step 3, before
    // `getSessionValues`/`keyAgg` are ever called) reports the error first.
    var secnonce = musig2.SecNonce.fromBytes(hexN(97, v.sign_verify.secnonces[case.secnonce_index]));
    const aggnonce = try musig2.AggNonce.fromBytes(hexN(66, v.sign_verify.aggnonces[case.aggnonce_index]));
    const msg = hexN(32, v.sign_verify.msgs[case.msg_index]);
    const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = pks, .msg = &msg };

    try std.testing.expectError(error.PubkeyNotInSession, musig2.sign(&secnonce, &sk, ctx));
}

test "KAT sign_verify: sign_error_test_cases (1) — signer 2 provided an invalid public key" {
    const case = v.sign_verify.sign_error_test_cases[1];
    const sk = try bip340.SecretKey.fromBytes(hexN(32, v.sign_verify.sk));

    var buf: [8]musig2.PlainPublicKey = undefined;
    const pks = rawPubkeys(&buf, v.sign_verify.pubkeys, case.key_indices);
    try std.testing.expectError(error.InvalidPublicKey, musig2.PlainPublicKey.fromBytes(pks[2].bytes));

    // Composite: the signer's own pubkey (key_indices[1] == pubkeys[0],
    // matching `sk`) IS in the list and the aggnonce IS valid, so `sign`
    // proceeds into `getSessionValues` -> `keyAgg`, whose per-pubkey
    // pre-validation finds pks[2] invalid.
    var secnonce = musig2.SecNonce.fromBytes(hexN(97, v.sign_verify.secnonces[case.secnonce_index]));
    const aggnonce = try musig2.AggNonce.fromBytes(hexN(66, v.sign_verify.aggnonces[case.aggnonce_index]));
    const msg = hexN(32, v.sign_verify.msgs[case.msg_index]);
    const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = pks, .msg = &msg };

    try std.testing.expectError(error.InvalidPublicKey, musig2.sign(&secnonce, &sk, ctx));
}

test "KAT sign_verify: sign_error_test_cases (2,3,4) — aggregate nonce is invalid" {
    // `AggNonce.fromBytes` is the check these vectors are actually about,
    // and — crucially — a `SessionContext` literally cannot be built with
    // an invalid `aggnonce` (the field's type is `AggNonce`, constructible
    // only via `fromBytes`), so the composite `sign()` is unreachable for
    // these by design; the leaf codec is the correct and only place to
    // exercise all three cases.
    for ([_]usize{ 2, 3, 4 }) |i| {
        const case = v.sign_verify.sign_error_test_cases[i];
        try std.testing.expectError(error.InvalidAggNonce, musig2.AggNonce.fromBytes(hexN(66, v.sign_verify.aggnonces[case.aggnonce_index])));
    }
}

test "KAT sign_verify: sign_error_test_cases (5) — secnonce is invalid (nonce reuse shape)" {
    const case = v.sign_verify.sign_error_test_cases[5];
    const sk = try bip340.SecretKey.fromBytes(hexN(32, v.sign_verify.sk));

    var buf: [8]musig2.PlainPublicKey = undefined;
    const pks = rawPubkeys(&buf, v.sign_verify.pubkeys, case.key_indices);
    var secnonce = musig2.SecNonce.fromBytes(hexN(97, v.sign_verify.secnonces[case.secnonce_index]));
    try std.testing.expectError(error.InvalidSecNonce, secnonce.k1Scalar());

    // Composite: safe — this secnonce's k1' is exactly zero, so `sign`'s
    // very first real check (step 1) reports it before anything else runs.
    const aggnonce = try musig2.AggNonce.fromBytes(hexN(66, v.sign_verify.aggnonces[case.aggnonce_index]));
    const msg = hexN(32, v.sign_verify.msgs[case.msg_index]);
    const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = pks, .msg = &msg };
    try std.testing.expectError(error.InvalidSecNonce, musig2.sign(&secnonce, &sk, ctx));
}

test "sign consumes the caller's secnonce: zeroed after a success AND after a failure, a second sign is InvalidSecNonce" {
    // BIP327 `Sign` overwrites secnonce[0:64] and libsecp256k1's
    // `musig_partial_sign` clears it on entry: a SecNonce signs once. Until
    // the audit `sign` took it by value, so the caller's copy
    // survived every call and a retry with a different message signed again
    // over the same nonce -- the two-equations key leak.
    const io = std.testing.io;
    const sk_bytes = @as([32]u8, @splat(0x5A));
    const sk = try bip340.SecretKey.fromBytes(sk_bytes);
    const pk = musig2.PlainPublicKey{ .bytes = (try k256.Secp256k1.combMulBase(sk_bytes, .big)).toCompressedSec1() };
    const pks = [_]musig2.PlainPublicKey{pk};
    const zero = @as([64]u8, @splat(0));

    var ng: musig2.NonceGenResult = undefined;
    try nonceGenCopy(&ng, &sk_bytes, pk.bytes, null, "msg", null, @splat(0x31), io);
    const ctx = musig2.SessionContext{ .aggnonce = try musig2.nonceAgg(&.{ng.pubnonce}), .pubkeys = &pks, .msg = "msg" };
    _ = try musig2.sign(&ng.secnonce, &sk, ctx);
    try std.testing.expectEqualSlices(u8, &zero, ng.secnonce.bytes[0..64]);
    const other = musig2.SessionContext{ .aggnonce = ctx.aggnonce, .pubkeys = &pks, .msg = "another message" };
    try std.testing.expectError(error.InvalidSecNonce, musig2.sign(&ng.secnonce, &sk, other));

    // A FAILED attempt consumes it too: the signer is not in this session.
    var ng2: musig2.NonceGenResult = undefined;
    try nonceGenCopy(&ng2, &sk_bytes, pk.bytes, null, "msg", null, @splat(0x32), io);
    const stranger = musig2.PlainPublicKey{ .bytes = (try k256.Secp256k1.combMulBase(@as([32]u8, @splat(0x6B)), .big)).toCompressedSec1() };
    const wrong = musig2.SessionContext{ .aggnonce = ctx.aggnonce, .pubkeys = &.{stranger}, .msg = "msg" };
    try std.testing.expectError(error.PubkeyNotInSession, musig2.sign(&ng2.secnonce, &sk, wrong));
    try std.testing.expectEqualSlices(u8, &zero, ng2.secnonce.bytes[0..64]);
    try std.testing.expectError(error.InvalidSecNonce, musig2.sign(&ng2.secnonce, &sk, ctx));
}

test "partialSigVerify: a signer index outside either list is an error, not a panic" {
    const pk = musig2.PlainPublicKey{ .bytes = (try k256.Secp256k1.combMulBase(@as([32]u8, @splat(0x5A)), .big)).toCompressedSec1() };
    var ng: musig2.NonceGenResult = undefined;
    try nonceGenCopy(&ng, null, pk.bytes, null, "m", null, @splat(0x33), std.testing.io);
    const psig = try musig2.PartialSignature.fromBytes(@as([32]u8, @splat(1)));
    try std.testing.expectError(error.InvalidPublicKey, musig2.partialSigVerify(psig, &.{ng.pubnonce}, &.{pk}, &.{}, "m", 1));
    // Two keys, one nonce: index 1 is inside `pubkeys` and outside `pubnonces`.
    const pk2 = musig2.PlainPublicKey{ .bytes = (try k256.Secp256k1.combMulBase(@as([32]u8, @splat(0x5B)), .big)).toCompressedSec1() };
    try std.testing.expectError(error.InvalidPubNonce, musig2.partialSigVerify(psig, &.{ng.pubnonce}, &.{ pk, pk2 }, &.{}, "m", 1));
}

test "sign REJECTS a secnonce bound to a DIFFERENT signer's pubkey (SecretKeyMismatch) — no official vector for this; module-added defense" {
    // BIP327's "Signing with Tweaked Individual Keys" remark: `secnonce`
    // carries the pubkey `nonceGen` was called with, and `sign` must
    // re-derive `sk`'s own pubkey and check it matches — this is NOT one
    // of the official sign_error_test_cases categories (those cover
    // "pubkey not in session"/"invalid pubkey"/"aggregate nonce
    // invalid"/"secnonce invalid" only), so it had zero test coverage
    // before this.
    const std_ecc = std.crypto.ecc.Secp256k1;
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const sk_a_bytes = @as([32]u8, @splat(0x11));
    const pk_a_point = try std_ecc.basePoint.mul(sk_a_bytes, .big);
    const pk_a = try musig2.PlainPublicKey.fromBytes(pk_a_point.toCompressedSec1());

    const sk_b_bytes = @as([32]u8, @splat(0x22));
    const sk_b = try bip340.SecretKey.fromBytes(sk_b_bytes);
    const pk_b_point = try std_ecc.basePoint.mul(sk_b_bytes, .big);
    const pk_b = try musig2.PlainPublicKey.fromBytes(pk_b_point.toCompressedSec1());
    try std.testing.expect(!std.mem.eql(u8, &pk_a.bytes, &pk_b.bytes));

    // secnonce is bound to pk_a (via nonceGen's `pk` argument)...
    const rand_prime = @as([32]u8, @splat(0xCC));
    var ng: musig2.NonceGenResult = undefined;
    try nonceGenCopy(&ng, &sk_a_bytes, pk_a.bytes, null, "msg", null, rand_prime, io);

    // ...but sign is called with sk_b — a genuine mismatch.
    const pks = [_]musig2.PlainPublicKey{ pk_a, pk_b };
    const pubnonces = [_]musig2.PubNonce{ng.pubnonce};
    const aggnonce = try musig2.nonceAgg(&pubnonces);
    const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = &pks, .msg = "msg" };
    try std.testing.expectError(error.SecretKeyMismatch, musig2.sign(&ng.secnonce, &sk_b, ctx));
}

// Mutation run: matching the session's pubkey list without the
// parity prefix left every test green. BIP327 Sign fails unless
// cbytes(d'·G) is IN the list byte for byte; 02‖x and 03‖x are different
// keys (P and −P), so a list holding only the other parity must refuse.
test "sign refuses when the session lists the signer's x with the other parity" {
    const std_ecc = std.crypto.ecc.Secp256k1;
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const sk_bytes = @as([32]u8, @splat(0x11));
    const sk = try bip340.SecretKey.fromBytes(sk_bytes);
    const own = (try std_ecc.basePoint.mul(sk_bytes, .big)).toCompressedSec1();
    var flipped = own;
    flipped[0] ^= 1; // 02 <-> 03: the same x, the negated point
    const other = (try std_ecc.basePoint.mul(@as([32]u8, @splat(0x22)), .big)).toCompressedSec1();

    var ng: musig2.NonceGenResult = undefined;
    try nonceGenCopy(&ng, &sk_bytes, own, null, "msg", null, @splat(0xCC), io);
    const aggnonce = try musig2.nonceAgg(&.{ng.pubnonce});
    const pks = [_]musig2.PlainPublicKey{ try .fromBytes(flipped), try .fromBytes(other) };
    const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = &pks, .msg = "msg" };
    try std.testing.expectError(error.PubkeyNotInSession, musig2.sign(&ng.secnonce, &sk, ctx));
}

// Mutation run: reducing a secnonce scalar mod n instead of
// refusing it left every test green (the official vector only has k1 = 0).
// BIP327 Sign: fail if k1' or k2' is not in [1, n − 1]. n + 1 would reduce
// to the valid-looking 1; n would reduce to 0.
test "SecNonce refuses k1 or k2 of n or n + 1, not only 0" {
    const n = std.crypto.ecc.Secp256k1.scalar.field_order;
    for ([_]u256{ n, n + 1 }) |k| {
        var kb: [32]u8 = undefined;
        std.mem.writeInt(u256, &kb, k, .big);
        const one = @as([31]u8, @splat(0)) ++ [_]u8{1};
        const pk = [_]u8{0x02} ++ @as([32]u8, @splat(0));
        const bad_k1 = musig2.SecNonce.fromBytes(kb ++ one ++ pk);
        const bad_k2 = musig2.SecNonce.fromBytes(one ++ kb ++ pk);
        try std.testing.expectError(error.InvalidSecNonce, bad_k1.k1Scalar());
        try std.testing.expectError(error.InvalidSecNonce, bad_k2.k2Scalar());
    }
}

// Mutation run: recognising the infinity encoding by the 32 x
// bytes alone left every test green. BIP327 cpoint_ext: infinity is
// bytes(33, 0) exactly; 02‖0^32 is cpoint's input, and x = 0 is on no
// secp256k1 point (7 is not a square mod p), so the aggnonce is invalid.
test "AggNonce: infinity is 33 zero bytes exactly; 02/03 followed by 32 zeros is invalid" {
    const g = std.crypto.ecc.Secp256k1.basePoint.toCompressedSec1();
    _ = try musig2.AggNonce.fromBytes((@as([33]u8, @splat(0))) ++ g);
    _ = try musig2.AggNonce.fromBytes(g ++ (@as([33]u8, @splat(0))));
    for ([_]u8{ 0x02, 0x03 }) |prefix| {
        const bad = [_]u8{prefix} ++ @as([32]u8, @splat(0));
        try std.testing.expectError(error.InvalidAggNonce, musig2.AggNonce.fromBytes(bad ++ g));
        try std.testing.expectError(error.InvalidAggNonce, musig2.AggNonce.fromBytes(g ++ bad));
    }
}

// Mutation run: dropping the `u > 0` guards left every test green.
// BIP327 KeyAgg, NonceAgg and PartialSigAgg all take 0 < u; without the
// guard keyAgg reports PointAtInfinity, nonceAgg returns an all-zero
// aggnonce and partialSigAgg returns a "signature" s = e·g·tacc.
test "keyAgg, nonceAgg and partialSigAgg refuse an empty input" {
    try std.testing.expectError(error.InvalidPublicKey, musig2.keyAgg(&.{}));
    try std.testing.expectError(error.InvalidPubNonce, musig2.nonceAgg(&.{}));

    const g = std.crypto.ecc.Secp256k1.basePoint.toCompressedSec1();
    const pks = [_]musig2.PlainPublicKey{try .fromBytes(g)};
    const ctx = musig2.SessionContext{
        .aggnonce = try musig2.AggNonce.fromBytes(g ++ g),
        .pubkeys = &pks,
        .msg = "msg",
    };
    try std.testing.expectError(error.InvalidPartialSignature, musig2.partialSigAgg(&.{}, ctx));
}

test "KAT sign_verify: valid_test_cases — partial signatures byte-exact; partialSigVerify accepts each" {
    const gpa = std.testing.allocator;
    const sk = try bip340.SecretKey.fromBytes(hexN(32, v.sign_verify.sk));

    for (v.sign_verify.valid_test_cases) |case| {
        var pk_buf: [8]musig2.PlainPublicKey = undefined;
        for (case.key_indices, 0..) |idx, i| pk_buf[i] = try musig2.PlainPublicKey.fromBytes(hexN(33, v.sign_verify.pubkeys[idx]));
        const pks = pk_buf[0..case.key_indices.len];

        var pn_buf: [8]musig2.PubNonce = undefined;
        for (case.nonce_indices, 0..) |idx, i| pn_buf[i] = try musig2.PubNonce.fromBytes(hexN(66, v.sign_verify.pnonces[idx]));
        const pns = pn_buf[0..case.nonce_indices.len];

        // The vector's published aggnonce is exactly NonceAgg over the
        // case's pubnonce list (including the all-zero infinity encoding
        // of the "Both halves ... point at infinity" case).
        const aggnonce = try musig2.AggNonce.fromBytes(hexN(66, v.sign_verify.aggnonces[case.aggnonce_index]));
        const computed_aggnonce = try musig2.nonceAgg(pns);
        try std.testing.expectEqualSlices(u8, &aggnonce.bytes, &computed_aggnonce.bytes);

        const msg = try hexAlloc(gpa, v.sign_verify.msgs[case.msg_index]);
        defer gpa.free(msg);
        const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = pks, .msg = msg };

        // The signing signer is always `sk`'s own (key_indices[signer_index]
        // == pubkeys[0]) and always uses secnonces[0] — the one whose
        // embedded pk is `sk`'s derived public key.
        var secnonce = musig2.SecNonce.fromBytes(hexN(97, v.sign_verify.secnonces[0]));
        const psig = try musig2.sign(&secnonce, &sk, ctx);
        try std.testing.expectEqualSlices(u8, &hexN(32, case.expected), &psig.bytes);

        // And the top-level PartialSigVerify accepts what sign produced.
        try musig2.partialSigVerify(psig, pns, pks, &.{}, msg, case.signer_index);
    }
}

test "KAT sign_verify: verify_fail_test_cases (2) — signature exceeds group size (real, s >= n)" {
    // Index 2's comment is "Signature exceeds group size": unlike indices
    // 0/1 (a genuinely canonical-but-wrong `s`, only catchable by the
    // verification equation), this one is caught right at
    // `PartialSignature.fromBytes`.
    const case = v.sign_verify.verify_fail_test_cases[2];
    try std.testing.expectError(error.InvalidPartialSignature, musig2.PartialSignature.fromBytes(hexN(32, case.sig)));
}

test "KAT sign_verify: verify_fail_test_cases (0,1) — wrong signature / wrong signer are rejected" {
    // "Wrong signature (negation of valid)" and "Wrong signer": both carry
    // a canonical (`s < n`) partial signature that is simply the wrong
    // value for the given signer/message — only the verification EQUATION
    // (and its parity/g' bookkeeping) can tell these apart from a genuine
    // one. Case 0 is the classic sign-flip: the negation of a valid
    // partial signature must NOT verify (a `g`/parity bug flips exactly
    // this case to "accept").
    const gpa = std.testing.allocator;
    for ([_]usize{ 0, 1 }) |i| {
        const case = v.sign_verify.verify_fail_test_cases[i];
        const psig = try musig2.PartialSignature.fromBytes(hexN(32, case.sig));
        var pk_buf: [8]musig2.PlainPublicKey = undefined;
        for (case.key_indices, 0..) |idx, j| pk_buf[j] = try musig2.PlainPublicKey.fromBytes(hexN(33, v.sign_verify.pubkeys[idx]));
        var pn_buf: [8]musig2.PubNonce = undefined;
        for (case.nonce_indices, 0..) |idx, j| pn_buf[j] = try musig2.PubNonce.fromBytes(hexN(66, v.sign_verify.pnonces[idx]));

        const msg = try hexAlloc(gpa, v.sign_verify.msgs[case.msg_index]);
        defer gpa.free(msg);
        try std.testing.expectError(error.InvalidPartialSignature, musig2.partialSigVerify(
            psig,
            pn_buf[0..case.nonce_indices.len],
            pk_buf[0..case.key_indices.len],
            &.{},
            msg,
            case.signer_index,
        ));
    }
}

test "KAT sign_verify: verify_error_test_cases (0) — invalid pubnonce" {
    const case = v.sign_verify.verify_error_test_cases[0];
    const psig = try musig2.PartialSignature.fromBytes(hexN(32, case.sig));

    var pn_buf: [8]musig2.PubNonce = undefined;
    const pns = rawPubnonces(&pn_buf, v.sign_verify.pnonces, case.nonce_indices);
    var pk_buf: [8]musig2.PlainPublicKey = undefined;
    const pks = rawPubkeys(&pk_buf, v.sign_verify.pubkeys, case.key_indices);

    try std.testing.expectError(error.InvalidPubNonce, musig2.PubNonce.fromBytes(pns[case.signer_index].bytes));

    // Composite: every pubkey is individually valid, so
    // `partialSigVerify`'s signer-pubkey pre-check passes and
    // `nonceAgg(pubnonces)` (computed next, per BIP327's own algorithm)
    // finds the invalid pubnonce before ever reaching `keyAgg`.
    const msg = hexN(32, v.sign_verify.msgs[case.msg_index]);
    try std.testing.expectError(error.InvalidPubNonce, musig2.partialSigVerify(psig, pns, pks, &.{}, &msg, case.signer_index));
}

test "KAT sign_verify: verify_error_test_cases (1) — invalid pubkey" {
    const case = v.sign_verify.verify_error_test_cases[1];
    const psig = try musig2.PartialSignature.fromBytes(hexN(32, case.sig));

    var pk_buf: [8]musig2.PlainPublicKey = undefined;
    const pks = rawPubkeys(&pk_buf, v.sign_verify.pubkeys, case.key_indices);
    try std.testing.expectError(error.InvalidPublicKey, musig2.PlainPublicKey.fromBytes(pks[case.signer_index].bytes));

    // Composite: `partialSigVerify` validates the blamed signer's own
    // pubkey up front (before `nonceAgg` — this vector's pubnonces are
    // all individually valid), so the composite reports exactly the
    // failure the vector blames.
    var pn_buf: [8]musig2.PubNonce = undefined;
    const pns = rawPubnonces(&pn_buf, v.sign_verify.pnonces, case.nonce_indices);
    const msg = hexN(32, v.sign_verify.msgs[case.msg_index]);
    try std.testing.expectError(error.InvalidPublicKey, musig2.partialSigVerify(psig, pns, pks, &.{}, &msg, case.signer_index));
}

// ── tweak (tweak_vectors.json) ───────────────────────────────────────────

test "KAT tweak: valid_test_cases — tweaked partial signatures byte-exact; tweak-aware partialSigVerify accepts" {
    // All 5 official cases: a single x-only tweak, a single plain tweak,
    // plain-then-x-only, and both 4-tweak orderings (including x-only
    // BEFORE plain — this module permits it, per the vector's own note) —
    // each pins the g/gacc/tacc composition through `sign`'s
    // `d = g·gacc·d'` for a different tweak-chain shape.
    const sk = try bip340.SecretKey.fromBytes(hexN(32, v.tweak.sk));
    for (v.tweak.valid_test_cases) |case| {
        var pk_buf: [8]musig2.PlainPublicKey = undefined;
        for (case.key_indices, 0..) |idx, i| pk_buf[i] = try musig2.PlainPublicKey.fromBytes(hexN(33, v.tweak.pubkeys[idx]));
        const pks = pk_buf[0..case.key_indices.len];

        // The vector's published aggnonce is NonceAgg over its pubnonces.
        var pn_buf: [8]musig2.PubNonce = undefined;
        for (case.nonce_indices, 0..) |idx, i| pn_buf[i] = try musig2.PubNonce.fromBytes(hexN(66, v.tweak.pnonces[idx]));
        const pns = pn_buf[0..case.nonce_indices.len];
        const aggnonce = try musig2.AggNonce.fromBytes(hexN(66, v.tweak.aggnonce));
        const computed_aggnonce = try musig2.nonceAgg(pns);
        try std.testing.expectEqualSlices(u8, &aggnonce.bytes, &computed_aggnonce.bytes);

        var tw_buf: [8]musig2.Tweak = undefined;
        const tweaks = tweakList(&tw_buf, v.tweak.tweaks, case.tweak_indices, case.is_xonly);

        const msg = hexN(32, v.tweak.msg);
        const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = pks, .tweaks = tweaks, .msg = &msg };

        var secnonce = musig2.SecNonce.fromBytes(hexN(97, v.tweak.secnonce));
        const psig = try musig2.sign(&secnonce, &sk, ctx);
        try std.testing.expectEqualSlices(u8, &hexN(32, case.expected), &psig.bytes);

        // The tweak-aware top-level PartialSigVerify accepts it (and its
        // internal `g' = g·gacc` must mirror sign's flip for EVERY chain).
        try musig2.partialSigVerify(psig, pns, pks, tweaks, &msg, case.signer_index);

        // Cross-check: the SAME partial signature must NOT verify with
        // the tweaks dropped (a verifier that ignores tweaks is broken).
        try std.testing.expectError(error.InvalidPartialSignature, musig2.partialSigVerify(psig, pns, pks, &.{}, &msg, case.signer_index));
    }
}

test "KAT tweak: error_test_cases — tweak >= n rejected (leaf applyTweak AND composite sign)" {
    const case = v.tweak.error_test_cases[0];
    const sk = try bip340.SecretKey.fromBytes(hexN(32, v.tweak.sk));

    var pk_buf: [8]musig2.PlainPublicKey = undefined;
    for (case.key_indices, 0..) |idx, i| pk_buf[i] = try musig2.PlainPublicKey.fromBytes(hexN(33, v.tweak.pubkeys[idx]));
    const pks = pk_buf[0..case.key_indices.len];

    // Leaf: ApplyTweak itself rejects t = n ("The tweak must be less
    // than n.").
    const keyagg_ctx = try musig2.keyAgg(pks);
    try std.testing.expectError(error.TweakOutOfRange, keyagg_ctx.applyTweak(hexN(32, v.tweak.tweaks[case.tweak_indices[0]]), case.is_xonly[0]));

    // Composite: `sign` hits the same rejection through
    // `getSessionValues`'s tweak loop (all other inputs are valid, so the
    // tweak check is genuinely what fires).
    var tw_buf: [8]musig2.Tweak = undefined;
    const tweaks = tweakList(&tw_buf, v.tweak.tweaks, case.tweak_indices, case.is_xonly);
    const aggnonce = try musig2.AggNonce.fromBytes(hexN(66, v.tweak.aggnonce));
    const msg = hexN(32, v.tweak.msg);
    const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = pks, .tweaks = tweaks, .msg = &msg };
    var secnonce = musig2.SecNonce.fromBytes(hexN(97, v.tweak.secnonce));
    try std.testing.expectError(error.TweakOutOfRange, musig2.sign(&secnonce, &sk, ctx));
}

// ── sig_agg ─────────────────────────────────────────────────────────────

test "KAT sig_agg: error_test_cases — real s<n check rejects the blamed signer (leaf AND composite)" {
    const case = v.sig_agg.error_test_cases[0];

    try std.testing.expectError(error.InvalidPartialSignature, musig2.PartialSignature.fromBytes(hexN(32, v.sig_agg.psigs[case.psig_indices[case.invalid_psig_signer]])));

    var ps_buf: [8]musig2.PartialSignature = undefined;
    for (case.psig_indices, 0..) |idx, i| ps_buf[i] = .{ .bytes = hexN(32, v.sig_agg.psigs[idx]) };
    const psigs = ps_buf[0..case.psig_indices.len];

    // Composite: safe — `partialSigAgg`'s real per-psig loop (added
    // specifically because BIP327's own `PartialSigAgg` algorithm
    // performs this check itself, not a caller-side precondition) finds
    // the out-of-range `s_i` before ever calling `getSessionValues`. The
    // vector's tweaks are passed through faithfully — irrelevant to the
    // outcome, since the psig check fires first regardless.
    var pk_buf: [8]musig2.PlainPublicKey = undefined;
    const pks = rawPubkeys(&pk_buf, v.sig_agg.pubkeys, case.key_indices);
    var tw_buf: [8]musig2.Tweak = undefined;
    const tweaks = tweakList(&tw_buf, v.sig_agg.tweaks, case.tweak_indices, case.is_xonly);
    const aggnonce = try musig2.AggNonce.fromBytes(hexN(66, case.aggnonce));
    const msg = hexN(32, v.sig_agg.msg);
    const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = pks, .tweaks = tweaks, .msg = &msg };

    try std.testing.expectError(error.InvalidPartialSignature, musig2.partialSigAgg(psigs, ctx));
}

test "KAT sig_agg: valid_test_cases — all 4 cases (untweaked AND tweaked) byte-exact AND verify under plain bip340" {
    // Cases 0/1 are untweaked; cases 2/3 carry non-empty `tweak_indices`
    // (one plain tweak; a plain+x-only+x-only chain) — all four assert
    // for real now that `applyTweak` exists.
    for (v.sig_agg.valid_test_cases) |case| {
        var pk_buf: [8]musig2.PlainPublicKey = undefined;
        for (case.key_indices, 0..) |idx, i| pk_buf[i] = try musig2.PlainPublicKey.fromBytes(hexN(33, v.sig_agg.pubkeys[idx]));
        const pks = pk_buf[0..case.key_indices.len];

        // The vector's aggnonce is NonceAgg over the case's pubnonces.
        var pn_buf: [8]musig2.PubNonce = undefined;
        for (case.nonce_indices, 0..) |idx, i| pn_buf[i] = try musig2.PubNonce.fromBytes(hexN(66, v.sig_agg.pnonces[idx]));
        const aggnonce = try musig2.AggNonce.fromBytes(hexN(66, case.aggnonce));
        const computed_aggnonce = try musig2.nonceAgg(pn_buf[0..case.nonce_indices.len]);
        try std.testing.expectEqualSlices(u8, &aggnonce.bytes, &computed_aggnonce.bytes);

        var ps_buf: [8]musig2.PartialSignature = undefined;
        for (case.psig_indices, 0..) |idx, i| ps_buf[i] = try musig2.PartialSignature.fromBytes(hexN(32, v.sig_agg.psigs[idx]));

        var tw_buf: [8]musig2.Tweak = undefined;
        const tweaks = tweakList(&tw_buf, v.sig_agg.tweaks, case.tweak_indices, case.is_xonly);

        const msg = hexN(32, v.sig_agg.msg);
        const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = pks, .tweaks = tweaks, .msg = &msg };
        const sig = try musig2.partialSigAgg(ps_buf[0..case.psig_indices.len], ctx);
        try std.testing.expectEqualSlices(u8, &hexN(64, case.expected), &sig);

        // The scheme's headline property: the aggregate is a plain BIP340
        // signature under the (tweaked) aggregate x-only key — a vanilla
        // `bip340.verify` accepts it with no MuSig2 (or tweak) knowledge.
        var keyagg_ctx = try musig2.keyAgg(pks);
        for (tweaks) |tw| keyagg_ctx = try keyagg_ctx.applyTweak(tw.tweak, tw.is_xonly);
        const aggpk = try bip340.XOnlyPublicKey.fromBytes(keyagg_ctx.getXonlyPubkey());
        try std.testing.expect(bip340.verify(aggpk, &msg, try bip340.Signature.fromBytes(sig)));
    }
}

// ── end-to-end (not a published vector: the full multi-signer protocol) ──

test "end-to-end: 3 signers, nonceGen→nonceAgg→sign→partialSigVerify→partialSigAgg→bip340.verify" {
    const Secp256k1 = std.crypto.ecc.Secp256k1;
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const msg = "MuSig2 end-to-end over zig-libs bip340";

    var sks: [3]bip340.SecretKey = undefined;
    var pks: [3]musig2.PlainPublicKey = undefined;
    var secnonces: [3]musig2.SecNonce = undefined;
    var pubnonces: [3]musig2.PubNonce = undefined;
    for (0..3) |i| {
        var sk_bytes = @as([32]u8, @splat(0x42)); // arbitrary fixed test keys, well in range
        sk_bytes[31] = @intCast(i + 1);
        sks[i] = try bip340.SecretKey.fromBytes(sk_bytes);
        const p = try Secp256k1.basePoint.mul(sk_bytes, .big);
        pks[i] = try musig2.PlainPublicKey.fromBytes(p.toCompressedSec1());

        var rand_prime = @as([32]u8, @splat(0xA7)); // per-signer distinct nonce randomness
        rand_prime[0] = @intCast(i);
        var ng: musig2.NonceGenResult = undefined;
        try nonceGenCopy(&ng, &sk_bytes, pks[i].bytes, null, msg, null, rand_prime, io);
        secnonces[i] = ng.secnonce;
        pubnonces[i] = ng.pubnonce;
    }

    const aggnonce = try musig2.nonceAgg(&pubnonces);
    const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = &pks, .msg = msg };

    var psigs: [3]musig2.PartialSignature = undefined;
    for (0..3) |i| {
        psigs[i] = try musig2.sign(&secnonces[i], &sks[i], ctx);
        try musig2.partialSigVerify(psigs[i], &pubnonces, &pks, &.{}, msg, i);
    }
    // Cross-signer sanity: signer 0's partial signature must NOT verify
    // as signer 1's (the "Wrong signer" failure shape, on fresh data).
    try std.testing.expectError(error.InvalidPartialSignature, musig2.partialSigVerify(psigs[0], &pubnonces, &pks, &.{}, msg, 1));

    const sig = try musig2.partialSigAgg(&psigs, ctx);
    const keyagg_ctx = try musig2.keyAgg(&pks);
    const aggpk = try bip340.XOnlyPublicKey.fromBytes(keyagg_ctx.getXonlyPubkey());
    try std.testing.expect(bip340.verify(aggpk, msg, try bip340.Signature.fromBytes(sig)));
}

test "end-to-end: 3 signers with an x-only (Taproot-style) tweak — aggregate verifies under the TWEAKED key" {
    const Secp256k1 = std.crypto.ecc.Secp256k1;
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const msg = "MuSig2 tweaked end-to-end over zig-libs bip340";

    var sks: [3]bip340.SecretKey = undefined;
    var pks: [3]musig2.PlainPublicKey = undefined;
    var secnonces: [3]musig2.SecNonce = undefined;
    var pubnonces: [3]musig2.PubNonce = undefined;
    for (0..3) |i| {
        var sk_bytes = @as([32]u8, @splat(0x51)); // arbitrary fixed test keys, well in range
        sk_bytes[31] = @intCast(i + 1);
        sks[i] = try bip340.SecretKey.fromBytes(sk_bytes);
        const p = try Secp256k1.basePoint.mul(sk_bytes, .big);
        pks[i] = try musig2.PlainPublicKey.fromBytes(p.toCompressedSec1());

        var rand_prime = @as([32]u8, @splat(0xC3)); // per-signer distinct nonce randomness
        rand_prime[0] = @intCast(i);
        var ng: musig2.NonceGenResult = undefined;
        try nonceGenCopy(&ng, &sk_bytes, pks[i].bytes, null, msg, null, rand_prime, io);
        secnonces[i] = ng.secnonce;
        pubnonces[i] = ng.pubnonce;
    }

    // Taproot-shaped x-only tweak: t = taggedHash("TapTweak", xbytes(Q))
    // over the untweaked aggregate key (BIP341's key-path-only commitment
    // shape — a deterministic public value, canonical for this fixed
    // signer set).
    const base_ctx = try musig2.keyAgg(&pks);
    const tweaks = [_]musig2.Tweak{
        .{ .tweak = bip340.taggedHash("TapTweak", &base_ctx.getXonlyPubkey()), .is_xonly = true },
    };

    const aggnonce = try musig2.nonceAgg(&pubnonces);
    const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = &pks, .tweaks = &tweaks, .msg = msg };

    var psigs: [3]musig2.PartialSignature = undefined;
    for (0..3) |i| {
        psigs[i] = try musig2.sign(&secnonces[i], &sks[i], ctx);
        try musig2.partialSigVerify(psigs[i], &pubnonces, &pks, &tweaks, msg, i);
    }

    // One partial signature per key, no more and no less.
    try std.testing.expectError(error.InvalidPartialSignature, musig2.partialSigAgg(psigs[0..2], ctx));
    try std.testing.expectError(error.InvalidPartialSignature, musig2.partialSigAgg(&(psigs ++ psigs[0..1].*), ctx));
    const sig = try musig2.partialSigAgg(&psigs, ctx);

    // The aggregate verifies under the TWEAKED x-only key (the Taproot
    // output key), and does NOT verify under the untweaked aggregate —
    // proof the tweak genuinely entered the signature, not just the tests.
    const tweaked_ctx = try base_ctx.applyTweak(tweaks[0].tweak, tweaks[0].is_xonly);
    const tweaked_pk = try bip340.XOnlyPublicKey.fromBytes(tweaked_ctx.getXonlyPubkey());
    try std.testing.expect(bip340.verify(tweaked_pk, msg, try bip340.Signature.fromBytes(sig)));
    const untweaked_pk = try bip340.XOnlyPublicKey.fromBytes(base_ctx.getXonlyPubkey());
    try std.testing.expect(!bip340.verify(untweaked_pk, msg, try bip340.Signature.fromBytes(sig)));
}

// ── fuzz: partialSigVerify on hostile partial-signature bytes ───────────
//
// `partialSigVerify` is a co-signer's untrusted-input entry point: any
// other participant in the session can hand it a `PartialSignature` over
// a fixed, already-agreed `(pubnonces, pubkeys, msg, signer_index)`, and
// it must reduce to a typed error — never panic, never read out of
// bounds — for any 32 bytes. Pinned to `sign_verify.valid_test_cases[0]`
// (a real, valid session); only the partial-signature bytes are mutated,
// starting from that case's own real published `expected` value and
// flipping a handful of bytes, so the fuzzer lands near the `s < n`
// boundary and the group equation rather than being rejected by the
// first range check on nearly every draw.
/// ⛔ The measurement that made this rewrite necessary: the first draw was
/// `smith.valueRangeAtMost(u8, 0, 4)` and there was no corpus, so `n_flips`
/// was the range MINIMUM — **0** — on every input this target ever ran outside
/// `--fuzz`. It verified the vector's own published, valid partial signature,
/// unmodified, every round: a harness named "never panics on corrupted
/// partial-signature bytes" had never corrupted a byte, and the `s < n`
/// boundary and group equation its own comment names were never approached.
///
/// ⛔ And the flip BUDGET was wrong even for a working draw. The comment above
/// this harness says the mutation lands "near the `s < n` boundary", but
/// secp256k1's `n` is `FFFFFFFF…FFFFFFFE BAAEDCE6…` — **fifteen leading 0xFF
/// octets**. No edit of four octets can raise a 32-octet scalar above it, so
/// `PartialSignature.fromBytes`'s range check could not have been made to fire
/// from this harness at any flip count it was able to draw. The cap is now 32,
/// and one seed spends sixteen flips on exactly that refusal.
///
/// The perturbation script comes out of one `smith.slice`, so the byte draw is
/// first. Layout: `[0]` flip count (`b % 33`), then per flip a position octet
/// (`b % 32`) and a replacement octet. A `PartialSignature` is one 32-octet
/// big-endian scalar, so position 0 is its most significant octet.
///
/// ⚠ The script buffer is 128, not 16: the sixteen-flip seed below is 33
/// octets, and a seed longer than the buffer does not arrive truncated, it
/// reads back EMPTY. Written at 16 first; the guard's `nonempty` count caught
/// it, which is what that count is for.
const psig_seeds = [_][]const u8{
    testkit.fuzz.seed(&[_]u8{0}), // no flips — what the target used to do
    // `s >= n`: the top sixteen octets forced to 0xFF, which is above `n`
    // because `n[15]` is 0xFE. Refused by `fromBytes`'s own range check —
    // the boundary this harness's comment claims and could not reach.
    testkit.fuzz.seed(&[_]u8{ 16, 0, 0xff, 1, 0xff, 2, 0xff, 3, 0xff, 4, 0xff, 5, 0xff, 6, 0xff, 7, 0xff, 8, 0xff, 9, 0xff, 10, 0xff, 11, 0xff, 12, 0xff, 13, 0xff, 14, 0xff, 15, 0xff }),
    // The bottom octet flipped to 0: still `< n`, so this parses and the
    // group equation is what has to reject it — the path a zero-flip harness
    // could never reach.
    testkit.fuzz.seed(&[_]u8{ 1, 31, 0x00 }),
    // The all-zero scalar: a legal encoding, an invalid partial signature.
    testkit.fuzz.seed(&[_]u8{ 4, 0, 0, 8, 0, 16, 0, 31, 0 }),
    // One octet in the middle.
    testkit.fuzz.seed(&[_]u8{ 1, 15, 0x5a }),
    // Four flips, the top of the OLD draw's range.
    testkit.fuzz.seed(&[_]u8{ 4, 1, 0x11, 9, 0x22, 20, 0x33, 30, 0x44 }),
    testkit.fuzz.seed(""), // the empty script: zero flips again
};

fn fuzzPartialSigVerify(_: void, smith: *std.testing.Smith) !void {
    // ⚠ The FIRST draw is a byte draw. See `psig_seeds`.
    var script: [128]u8 = undefined;
    const script_len: usize = smith.slice(&script);
    var cur: testkit.fuzz.Cursor = .{ .bytes = script[0..script_len] };

    const gpa = std.testing.allocator;
    const case = v.sign_verify.valid_test_cases[0];

    var pk_buf: [8]musig2.PlainPublicKey = undefined;
    for (case.key_indices, 0..) |idx, i| {
        pk_buf[i] = musig2.PlainPublicKey.fromBytes(hexN(33, v.sign_verify.pubkeys[idx])) catch return;
    }
    const pks = pk_buf[0..case.key_indices.len];

    var pn_buf: [8]musig2.PubNonce = undefined;
    for (case.nonce_indices, 0..) |idx, i| {
        pn_buf[i] = musig2.PubNonce.fromBytes(hexN(66, v.sign_verify.pnonces[idx])) catch return;
    }
    const pns = pn_buf[0..case.nonce_indices.len];

    const msg = hexAlloc(gpa, v.sign_verify.msgs[case.msg_index]) catch return;
    defer gpa.free(msg);

    var bytes = hexN(32, case.expected);
    const n_flips = cur.ranged(0, 32);
    var i: u32 = 0;
    while (i < n_flips) : (i += 1) {
        const pos = cur.ranged(0, bytes.len - 1);
        bytes[pos] = cur.byte();
    }

    const psig = musig2.PartialSignature.fromBytes(bytes) catch return;
    _ = musig2.partialSigVerify(psig, pns, pks, &.{}, msg, case.signer_index) catch return;
}

test "fuzz: partialSigVerify never panics on corrupted partial-signature bytes" {
    try std.testing.fuzz({}, fuzzPartialSigVerify, .{ .corpus = &psig_seeds });
}

test "corpus: the psig seeds actually corrupt the signature, and the counts are pinned" {
    const gpa = std.testing.allocator;
    const case = v.sign_verify.valid_test_cases[0];

    var pk_buf: [8]musig2.PlainPublicKey = undefined;
    for (case.key_indices, 0..) |idx, i| {
        pk_buf[i] = try musig2.PlainPublicKey.fromBytes(hexN(33, v.sign_verify.pubkeys[idx]));
    }
    const pks = pk_buf[0..case.key_indices.len];
    var pn_buf: [8]musig2.PubNonce = undefined;
    for (case.nonce_indices, 0..) |idx, i| {
        pn_buf[i] = try musig2.PubNonce.fromBytes(hexN(66, v.sign_verify.pnonces[idx]));
    }
    const pns = pn_buf[0..case.nonce_indices.len];
    const msg = try hexAlloc(gpa, v.sign_verify.msgs[case.msg_index]);
    defer gpa.free(msg);

    var nonempty: usize = 0;
    var flips_total: usize = 0;
    var parsed: usize = 0;
    var verified: usize = 0;
    for (psig_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [128]u8 = undefined;
        const script_len: usize = smith.slice(&script);
        if (script_len != 0) nonempty += 1;
        var cur: testkit.fuzz.Cursor = .{ .bytes = script[0..script_len] };
        var bytes = hexN(32, case.expected);
        const n_flips = cur.ranged(0, 32);
        flips_total += n_flips;
        var i: u32 = 0;
        while (i < n_flips) : (i += 1) {
            const pos = cur.ranged(0, bytes.len - 1);
            bytes[pos] = cur.byte();
        }
        const psig = musig2.PartialSignature.fromBytes(bytes) catch continue;
        parsed += 1;
        if (musig2.partialSigVerify(psig, pns, pks, &.{}, msg, case.signer_index)) |_| {
            verified += 1;
        } else |_| {}
    }
    try std.testing.expectEqual(psig_seeds.len - 1, nonempty); // all but the empty script
    // ⛔ `flips_total` is the number the collapsed draw could not produce: it
    // was **0** for every input this target had ever run. The gap between
    // `parsed` and `verified` is the other half — corrupted scalars that get
    // past the `s < n` check and are refused by the group equation.
    try std.testing.expectEqual(@as(usize, 26), flips_total);
    try std.testing.expectEqual(@as(usize, 6), parsed); // the s >= n seed is the one refused
    try std.testing.expectEqual(@as(usize, 2), verified);
}

// ── det_sign_vectors.json (DeterministicSign) ───────────────────────────

fn detSign(case_rand: ?[]const u8, aggother: []const u8, key_indices: []const usize, tweaks: []const []const u8, is_xonly: []const bool, msg_index: usize, out: *musig2.DeterministicSignResult) !void {
    const sk = try bip340.SecretKey.fromBytes(hexN(32, v.det_sign.sk));
    var pk_buf: [4]musig2.PlainPublicKey = undefined;
    const pks = rawPubkeys(&pk_buf, v.det_sign.pubkeys, key_indices);
    var tw_buf: [2]musig2.Tweak = undefined;
    for (tweaks, is_xonly, 0..) |t, xo, i| tw_buf[i] = .{ .tweak = hexN(32, t), .is_xonly = xo };
    const aggother_bytes = hexN(66, aggother);
    const msg = try hexAlloc(std.testing.allocator, v.det_sign.msgs[msg_index]);
    defer std.testing.allocator.free(msg);
    var rand_buf: [32]u8 = undefined;
    const rand: ?*const [32]u8 = if (case_rand) |r| blk: {
        rand_buf = hexN(32, r);
        break :blk &rand_buf;
    } else null;
    return musig2.deterministicSign(out, &sk, &aggother_bytes, pks, tw_buf[0..tweaks.len], msg, rand);
}

test "KAT det_sign: valid_test_cases — pubnonce and partial signature byte-exact" {
    for (v.det_sign.valid_test_cases) |case| {
        var out: musig2.DeterministicSignResult = undefined;
        try detSign(case.rand, case.aggothernonce, case.key_indices, case.tweaks, case.is_xonly, case.msg_index, &out);
        try std.testing.expectEqualSlices(u8, &hexN(66, case.expected_pubnonce), &out.pubnonce.bytes);
        try std.testing.expectEqualSlices(u8, &hexN(32, case.expected_psig), &out.psig.bytes);
    }
}

test "KAT det_sign: error_test_cases — each blamed failure is its own error" {
    for (v.det_sign.error_test_cases) |case| {
        var out: musig2.DeterministicSignResult = undefined;
        const res = detSign(case.rand, case.aggothernonce, case.key_indices, case.tweaks, case.is_xonly, case.msg_index, &out);
        switch (case.kind) {
            .invalid_pubkey => try std.testing.expectError(error.InvalidPublicKey, res),
            .signer_not_in_pubkeys => try std.testing.expectError(error.PubkeyNotInSession, res),
            .invalid_aggothernonce => try std.testing.expectError(error.InvalidAggOtherNonce, res),
            .tweak_out_of_range => try std.testing.expectError(error.TweakOutOfRange, res),
        }
    }
}

test "deterministicSign: the partial signature completes a session with the other signers' real nonces" {
    // A 2-signer session where signer B is the deterministic (last) signer.
    const sk_a = try bip340.SecretKey.fromBytes(@splat(0x11));
    const sk_b = try bip340.SecretKey.fromBytes(@splat(0x22));
    var pk_a: [33]u8 = undefined;
    var pk_b: [33]u8 = undefined;
    for ([_]struct { *const bip340.SecretKey, *[33]u8 }{ .{ &sk_a, &pk_a }, .{ &sk_b, &pk_b } }) |e| {
        const p = try k256.Secp256k1.combMulBase(e[0].bytes, .big);
        const aff = p.affineCoordinates();
        e[1][0] = if (aff.y.isOdd()) 3 else 2;
        e[1][1..33].* = aff.x.toBytes(.big);
    }
    const pks = [_]musig2.PlainPublicKey{ try musig2.PlainPublicKey.fromBytes(pk_a), try musig2.PlainPublicKey.fromBytes(pk_b) };
    const msg = "deterministic signer goes last";
    const agg = try musig2.keyAgg(&pks);
    const aggpk = agg.getXonlyPubkey();

    var na: musig2.NonceGenResult = undefined;
    try nonceGenCopy(&na, &sk_a.bytes, pk_a, aggpk, msg, null, @splat(0x33), std.testing.io);
    var det: musig2.DeterministicSignResult = undefined;
    try musig2.deterministicSign(&det, &sk_b, &na.pubnonce.bytes, &pks, &.{}, msg, null);
    const aggnonce = try musig2.nonceAgg(&.{ na.pubnonce, det.pubnonce });
    const ctx: musig2.SessionContext = .{ .aggnonce = aggnonce, .pubkeys = &pks, .msg = msg };
    const psig_a = try musig2.sign(&na.secnonce, &sk_a, ctx);
    try musig2.partialSigVerify(det.psig, &.{ na.pubnonce, det.pubnonce }, &pks, &.{}, msg, 1);
    const sig = try musig2.partialSigAgg(&.{ psig_a, det.psig }, ctx);
    try std.testing.expect(bip340.verify(try bip340.XOnlyPublicKey.fromBytes(aggpk), msg, try bip340.Signature.fromBytes(sig)));
}

test "mutation 2026-11-25: SessionContext.adaptor adds T to the final nonce, nonceNeedsNegation reads its parity, partialSigVerifyAdaptor checks against it" {
    const Secp256k1 = k256.Secp256k1;
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const msg = "MuSig2 adaptor session";
    var sks: [2]bip340.SecretKey = undefined;
    var pks: [2]musig2.PlainPublicKey = undefined;
    var secnonces: [2]musig2.SecNonce = undefined;
    var pubnonces: [2]musig2.PubNonce = undefined;
    for (0..2) |i| {
        var sk_bytes = @as([32]u8, @splat(0x37));
        sk_bytes[31] = @intCast(i + 1);
        sks[i] = try bip340.SecretKey.fromBytes(sk_bytes);
        pks[i] = try musig2.PlainPublicKey.fromBytes((try Secp256k1.combMulBase(sk_bytes, .big)).toCompressedSec1());
        var ng: musig2.NonceGenResult = undefined;
        try nonceGenCopy(&ng, &sk_bytes, pks[i].bytes, null, msg, null, @splat(@intCast(0x60 + i)), io);
        secnonces[i] = ng.secnonce;
        pubnonces[i] = ng.pubnonce;
    }
    const aggnonce = try musig2.nonceAgg(&pubnonces);
    const plain = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = &pks, .msg = msg };
    const sv_plain = try musig2.getSessionValues(plain);

    // R = R' + T for every adaptor point; nonceNeedsNegation is the parity of
    // that R's y, and over a few adaptor points both parities occur.
    var seen_odd = false;
    var seen_even = false;
    for (1..17) |t| {
        var t_bytes: [32]u8 = @splat(0);
        t_bytes[31] = @intCast(t);
        const t_point = try Secp256k1.combMulBase(t_bytes, .big);
        const T = try musig2.PlainPublicKey.fromBytes(t_point.toCompressedSec1());
        var ctx = plain;
        ctx.adaptor = T;
        const sv = try musig2.getSessionValues(ctx);
        const want = sv_plain.r.add(t_point);
        try std.testing.expectEqualSlices(u8, &want.toCompressedSec1(), &sv.r.toCompressedSec1());
        const odd = sv.r.affineCoordinates().y.isOdd();
        try std.testing.expectEqual(odd, try musig2.nonceNeedsNegation(ctx));
        if (odd) seen_odd = true else seen_even = true;
    }
    try std.testing.expect(seen_odd and seen_even);

    // A session with an adaptor: the partial signatures verify against it and
    // only against it.
    var t_bytes: [32]u8 = @splat(0);
    t_bytes[31] = 5;
    const T = try musig2.PlainPublicKey.fromBytes((try Secp256k1.combMulBase(t_bytes, .big)).toCompressedSec1());
    var ctx = plain;
    ctx.adaptor = T;
    const psig = try musig2.sign(&secnonces[0], &sks[0], ctx);
    try musig2.partialSigVerifyAdaptor(psig, &pubnonces, &pks, &.{}, msg, T, 0);
    try std.testing.expectError(error.InvalidPartialSignature, musig2.partialSigVerify(psig, &pubnonces, &pks, &.{}, msg, 0));
    try std.testing.expectError(error.InvalidPartialSignature, musig2.partialSigVerifyAdaptor(psig, &pubnonces, &pks, &.{}, msg, null, 0));
}

/// `nonceGen` over a mutable copy of `rand` (it zeroes its argument).
fn nonceGenCopy(out: *musig2.NonceGenResult, sk: ?*const [32]u8, pk: [33]u8, aggpk: ?[32]u8, msg: ?[]const u8, extra_in: ?[]const u8, rand: [32]u8, io: std.Io) !void {
    var r = rand;
    try musig2.nonceGen(out, sk, pk, aggpk, msg, extra_in, &r, io);
    try std.testing.expect(std.mem.allEqual(u8, &r, 0));
}

test "sweep: nonceGen consumes rand', and a second call with the same buffer is refused" {
    const io = std.testing.io;
    const sk_bytes: [32]u8 = @splat(0x5A);
    const pk = (try k256.Secp256k1.combMulBase(sk_bytes, .big)).toCompressedSec1();
    inline for (.{ true, false }) |with_sk| {
        const sk: ?*const [32]u8 = if (with_sk) &sk_bytes else null;
        var rand: [32]u8 = @splat(0x31);
        var first: musig2.NonceGenResult = undefined;
        try musig2.nonceGen(&first, sk, pk, null, "msg", null, &rand, io);
        try std.testing.expect(std.mem.allEqual(u8, &rand, 0));
        // Were it accepted, this call would return the nonce pair of a fixed,
        // publicly known rand': the same one at every signer with this bug.
        var second: musig2.NonceGenResult = undefined;
        try std.testing.expectError(error.InvalidNonce, musig2.nonceGen(&second, sk, pk, null, "msg", null, &rand, io));
        try std.testing.expect(std.mem.allEqual(u8, &second.secnonce.bytes, 0));
        try std.testing.expect(std.mem.allEqual(u8, &rand, 0));
    }
    // One set bit anywhere is a value, not "zero".
    for (0..32) |i| {
        var rand: [32]u8 = @splat(0);
        rand[i] = 0x80;
        var r: musig2.NonceGenResult = undefined;
        try musig2.nonceGen(&r, null, pk, null, null, null, &rand, io);
        try std.testing.expect(std.mem.allEqual(u8, &rand, 0));
    }
}

test "sweep: nonceGen refuses an extra_in of 2^32 bytes, and consumes rand' there too" {
    if (@sizeOf(usize) < 8) return error.SkipZigTest;
    const pk = (try k256.Secp256k1.combMulBase(@as([32]u8, @splat(0x5A)), .big)).toCompressedSec1();
    // Only the length is looked at: nothing of this slice may be read.
    const one = [1]u8{0};
    const huge = @as([*]const u8, &one)[0 .. @as(usize, 1) << 32];
    var rand: [32]u8 = @splat(0x31);
    var r: musig2.NonceGenResult = undefined;
    try std.testing.expectError(error.ExtraInputTooLong, musig2.nonceGen(&r, null, pk, null, null, huge, &rand, std.testing.io));
    try std.testing.expect(std.mem.allEqual(u8, &rand, 0));
    try std.testing.expect(std.mem.allEqual(u8, &r.secnonce.bytes, 0));
}

test "sweep: a hand-built PartialSignature at or above the group order is an error, not undefined" {
    const n_be = hexN(32, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    for ([_][32]u8{ n_be, @splat(0xff) }) |bytes| {
        const ps: musig2.PartialSignature = .{ .bytes = bytes };
        try std.testing.expectError(error.InvalidPartialSignature, ps.toScalar());
    }
    var below = n_be;
    below[31] -= 1;
    const top: musig2.PartialSignature = .{ .bytes = below };
    try std.testing.expectEqualSlices(u8, &below, &(try top.toScalar()).toBytes(.big));
}
