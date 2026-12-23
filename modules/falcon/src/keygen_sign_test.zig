// SPDX-License-Identifier: MIT
//! keygen_sign_test — byte-exact KEYGEN-side KAT harness (plus the full
//! keygen->sign pipeline and a keygen->sign->verify round trip), against
//! `root.zig`'s public API and the official NIST Round-3 vectors
//! (`kat_vectors.zig`).
//!
//! Randomness replay (matches PQCgenKAT_sign.c + nist.c exactly):
//!   randombytes_init(vector `seed`); then per vector the reference
//!   makes three randombytes() draws, each of which reseeds the DRBG:
//!     1. 48 bytes — crypto_sign_keypair's keygen seed. The reference
//!        injects those 48 bytes into a fresh SHAKE256 context and runs
//!        Zf(keygen) off it; `sign.ShakePrng` IS that construction, so
//!        feeding it the draw reproduces (f, g) — and hence pk/sk —
//!        bit-for-bit (NTRUSolve consumes no randomness).
//!     2. 40 bytes — the signature nonce.
//!     3. 48 bytes — the signer's SHAKE->ChaCha20 PRNG seed.
//!   Draws 2+3 are replayed through `kat_sign_test.FixedRng` so
//!   `signWithRng` consumes them in the reference's exact order.
//!
//! `kat_sign_test.zig` covers the signer in isolation (sk decoded from
//! the vector); this file covers keygen in isolation AND the two glued
//! together — the complete seed -> pk/sk/sm pipeline.

const std = @import("std");
const falcon = @import("root.zig");
const poly = @import("poly.zig");
const v = @import("kat_vectors.zig");
const kst = @import("kat_sign_test.zig");

fn hexAlloc(gpa: std.mem.Allocator, hex_str: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, hex_str.len / 2);
    _ = std.fmt.hexToBytes(out, hex_str) catch unreachable;
    return out;
}

test "Falcon-512 KAT: deterministic keygen reproduces pk/sk byte-exact" {
    const gpa = std.testing.allocator;
    for (v.falcon512) |vec| {
        const seed = try hexAlloc(gpa, vec.seed);
        defer gpa.free(seed);
        const want_pk = try hexAlloc(gpa, vec.pk);
        defer gpa.free(want_pk);
        const want_sk = try hexAlloc(gpa, vec.sk);
        defer gpa.free(want_sk);
        try std.testing.expectEqual(@as(usize, 48), seed.len);
        try std.testing.expectEqual(@as(usize, 897), want_pk.len);
        try std.testing.expectEqual(@as(usize, 1281), want_sk.len);

        var drbg = kst.Drbg.init(seed[0..48]);
        var kgseed: [48]u8 = undefined;
        drbg.bytes(&kgseed); // draw 1: the keygen seed
        var prng: falcon.sign.ShakePrng = undefined;
        prng.init(&kgseed);
        defer prng.deinit();
        var sk: falcon.SigningKey = undefined;
        var pk: falcon.PublicKey = undefined;
        try falcon.generateKeyPair(prng.random(), &sk, &pk);

        try std.testing.expectEqualSlices(u8, want_pk, &pk.toBytes());
        var got_sk: [1281]u8 = undefined;
        sk.toSecretKeyBytes(&got_sk);
        try std.testing.expectEqualSlices(u8, want_sk, &got_sk);
    }
}

test "Falcon-1024 KAT: deterministic keygen reproduces pk/sk byte-exact" {
    const gpa = std.testing.allocator;
    for (v.falcon1024) |vec| {
        const seed = try hexAlloc(gpa, vec.seed);
        defer gpa.free(seed);
        const want_pk = try hexAlloc(gpa, vec.pk);
        defer gpa.free(want_pk);
        const want_sk = try hexAlloc(gpa, vec.sk);
        defer gpa.free(want_sk);
        try std.testing.expectEqual(@as(usize, 48), seed.len);
        try std.testing.expectEqual(@as(usize, 1793), want_pk.len);
        try std.testing.expectEqual(@as(usize, 2305), want_sk.len);

        var drbg = kst.Drbg.init(seed[0..48]);
        var kgseed: [48]u8 = undefined;
        drbg.bytes(&kgseed);
        var prng: falcon.sign.ShakePrng = undefined;
        prng.init(&kgseed);
        defer prng.deinit();
        var sk: falcon.SigningKey1024 = undefined;
        var pk: falcon.PublicKey1024 = undefined;
        try falcon.generateKeyPair1024(prng.random(), &sk, &pk);

        try std.testing.expectEqualSlices(u8, want_pk, &pk.toBytes());
        var got_sk: [2305]u8 = undefined;
        sk.toSecretKeyBytes(&got_sk);
        try std.testing.expectEqualSlices(u8, want_sk, &got_sk);
    }
}

test "Falcon-512 KAT: full pipeline — keygen + sign from seed reproduces the sm envelope" {
    const gpa = std.testing.allocator;
    const Signer = falcon.sign.Signer(poly.Ring512);
    for (v.falcon512) |vec| {
        const seed = try hexAlloc(gpa, vec.seed);
        defer gpa.free(seed);
        const msg = try hexAlloc(gpa, vec.msg);
        defer gpa.free(msg);
        const sm = try hexAlloc(gpa, vec.sm);
        defer gpa.free(sm);

        // Expected nonce + signature field out of the sm envelope (the
        // same parse `openNistSignedMessage` — already KAT-verified —
        // performs internally).
        const sig_len = (@as(usize, sm[0]) << 8) | sm[1];
        try std.testing.expect(sig_len >= 1 and sig_len <= sm.len - 2 - falcon.nonce_length);
        const want_nonce = sm[2 .. 2 + falcon.nonce_length];
        const want_sig = sm[sm.len - sig_len ..];
        try std.testing.expectEqual(falcon.sig_header, want_sig[0]);

        // Replay all three DRBG draws.
        var drbg = kst.Drbg.init(seed[0..48]);
        var kgseed: [48]u8 = undefined;
        drbg.bytes(&kgseed); // draw 1: keygen
        var rng_stream: [falcon.nonce_length + 48]u8 = undefined;
        drbg.bytes(rng_stream[0..falcon.nonce_length]); // draw 2: nonce
        drbg.bytes(rng_stream[falcon.nonce_length..]); // draw 3: sign seed

        var prng: falcon.sign.ShakePrng = undefined;
        prng.init(&kgseed);
        defer prng.deinit();
        var sk: falcon.SigningKey = undefined;
        var pk: falcon.PublicKey = undefined;
        try falcon.generateKeyPair(prng.random(), &sk, &pk);

        var fixed = kst.FixedRng{ .buf = &rng_stream };
        var nonce_out: [falcon.nonce_length]u8 = undefined;
        var sig_out: [2000]u8 = undefined;
        const len = try Signer.signWithRng(&sk.tree, msg, fixed.random(), &nonce_out, &sig_out, falcon.sig_bound);

        try std.testing.expectEqualSlices(u8, want_nonce, &nonce_out);
        try std.testing.expectEqualSlices(u8, want_sig, sig_out[0..len]);
    }
}

test "randomized keygen -> sign -> verify round trip, fresh key" {
    // Not KAT-pinned: a fresh key from an arbitrary (deterministic-seed)
    // PRNG, signed with `signRandomized`, verified by this module's own
    // (already KAT-verified) `PublicKey.verify` — end-to-end
    // self-consistency independent of byte-exact reproduction.
    // (std.Random.DefaultPrng stands in for a CSPRNG; production callers
    // should seed from the OS.)
    var prng = std.Random.DefaultPrng.init(0xfa1c05eed);
    const rng = prng.random();
    var sk: falcon.SigningKey = undefined;
    var pk: falcon.PublicKey = undefined;
    try falcon.generateKeyPair(rng, &sk, &pk);
    const message = "falcon keygen round-trip";
    var nonce: [falcon.nonce_length]u8 = undefined;
    var sig_buf: [falcon.max_sig_field_length]u8 = undefined;
    const len = try falcon.signRandomized(&sk, message, rng, &nonce, &sig_buf);
    try pk.verify(message, &nonce, sig_buf[0..len]);
}

test "TEETH: an undersized sig_out is REFUSED, not spun on forever" {
    // The rejection-sampling loop used to be `while (true)` and checked only
    // `sig_out.len == 0`. Any other short buffer made `compEncode` fail,
    // `catch continue` swallow it, and the next draw fail identically — the
    // call never returned. Nothing in the suite passed a short buffer, so
    // nothing saw it; the first audit even recorded the opposite as a PASS.
    //
    // This test cannot hang: if the ceiling is removed it does not fail, it
    // never finishes, which is itself the report. Sizes bracket the boundary
    // — 1 byte holds the header and nothing else; 600 is below every
    // compressed Falcon-512 signature this key can produce.
    var prng = std.Random.DefaultPrng.init(0x5170e);
    const rng = prng.random();
    var sk: falcon.SigningKey = undefined;
    var pk: falcon.PublicKey = undefined;
    try falcon.generateKeyPair(rng, &sk, &pk);
    const message = "short buffer";
    var nonce: [falcon.nonce_length]u8 = undefined;
    var buf: [falcon.max_sig_field_length]u8 = undefined;

    // Below the shortest possible signature nothing is drawn at all: the
    // nonce buffer stays as it was.
    const min = falcon.sign.Signer(poly.Ring512).min_sig_len;
    try std.testing.expectEqual(@as(usize, 577), min);
    nonce = @splat(0xa5);
    for ([_]usize{ 1, 64, min - 1 }) |n| {
        try std.testing.expectError(error.NoSpaceLeft, falcon.signRandomized(&sk, message, rng, &nonce, buf[0..n]));
        try std.testing.expect(std.mem.allEqual(u8, &nonce, 0xa5));
    }

    for ([_]usize{ min, 600 }) |n| {
        nonce = @splat(0xa5);
        try std.testing.expectError(
            error.NoSpaceLeft,
            falcon.signRandomized(&sk, message, rng, &nonce, buf[0..n]),
        );
        // Long enough in principle, so it was tried.
        try std.testing.expect(!std.mem.allEqual(u8, &nonce, 0xa5));
    }
    // And the full-size buffer still signs, so the ceiling did not simply
    // break signing for everyone.
    const len = try falcon.signRandomized(&sk, message, rng, &nonce, &buf);
    try pk.verify(message, &nonce, buf[0..len]);
}

test "TEETH: signing with a zeroed key terminates instead of spinning" {
    // `SigningKey.secureZero()` leaves the key structurally callable. Before
    // the retry ceiling, signing with it spun forever inside the norm-bound
    // rejection arm — a wiped key was an availability hazard, not an error.
    var prng = std.Random.DefaultPrng.init(0x2e40ed);
    const rng = prng.random();
    var sk: falcon.SigningKey = undefined;
    var pk: falcon.PublicKey = undefined;
    try falcon.generateKeyPair(rng, &sk, &pk);
    sk.secureZero();

    var nonce: [falcon.nonce_length]u8 = undefined;
    var buf: [falcon.max_sig_field_length]u8 = undefined;
    // Either wall is acceptable — the point is that it hits one of them.
    const r = falcon.signRandomized(&sk, "after wipe", rng, &nonce, &buf);
    try std.testing.expect(std.meta.isError(r));
}

test "randomized keygen -> sign -> verify: a tampered message is rejected by PublicKey.verify directly" {
    // Every reject-path test elsewhere in this module's suite goes through
    // `openNistSignedMessage` against the ONE fixed NIST KAT public key —
    // never through `PublicKey.verify` directly on a freshly generated
    // keypair. A `verify` defect that happened to still reject that one
    // pinned vector's specific numeric range (by coincidence, or because
    // `openNistSignedMessage`'s own framing catches it first) would not
    // be caught by any of them.
    var prng = std.Random.DefaultPrng.init(0xfa1c05eed);
    const rng = prng.random();
    var sk: falcon.SigningKey = undefined;
    var pk: falcon.PublicKey = undefined;
    try falcon.generateKeyPair(rng, &sk, &pk);
    const message = "falcon keygen round-trip";
    var nonce: [falcon.nonce_length]u8 = undefined;
    var sig_buf: [falcon.max_sig_field_length]u8 = undefined;
    const len = try falcon.signRandomized(&sk, message, rng, &nonce, &sig_buf);

    try std.testing.expectError(
        error.SignatureVerificationFailed,
        pk.verify("a different message entirely", &nonce, sig_buf[0..len]),
    );
}

fn expandedMatches(
    comptime SK: type,
    comptime EK: type,
    comptime PK: type,
    comptime gen: anytype,
    comptime signR: anytype,
    comptime signP: anytype,
    comptime field_len: usize,
    comptime padded_len: usize,
    seed: u64,
) !void {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(seed);
    const sk = try gpa.create(SK);
    defer gpa.destroy(sk);
    var pk: PK = undefined;
    try gen(prng.random(), sk, &pk);
    const ek = try gpa.create(EK);
    defer gpa.destroy(ek);
    ek.fromSigningKey(sk);

    var msg_buf: [40]u8 = undefined;
    for (0..12) |i| {
        const msg = std.fmt.bufPrint(&msg_buf, "expanded key message {d}", .{i}) catch unreachable;
        // Same rng stream for both forms -> same nonce, same signature.
        var ra = std.Random.DefaultPrng.init(seed ^ (i + 1));
        var rb = std.Random.DefaultPrng.init(seed ^ (i + 1));
        var na: [falcon.nonce_length]u8 = undefined;
        var nb: [falcon.nonce_length]u8 = undefined;
        var sa: [field_len]u8 = undefined;
        var sb: [field_len]u8 = undefined;
        const la = try signR(sk, msg, ra.random(), &na, &sa);
        const lb = try ek.signRandomized(msg, rb.random(), &nb, &sb);
        try std.testing.expectEqualSlices(u8, &na, &nb);
        try std.testing.expectEqualSlices(u8, sa[0..la], sb[0..lb]);
        try pk.verify(msg, &nb, sb[0..lb]);

        var pa: [padded_len]u8 = undefined;
        var pb: [padded_len]u8 = undefined;
        try signP(sk, msg, ra.random(), &pa);
        try ek.signPadded(msg, rb.random(), &pb);
        try std.testing.expectEqualSlices(u8, &pa, &pb);
        try pk.verifyPadded(msg, &pb);
    }

    // A wiped expanded key signs nothing, and says so.
    ek.secureZero();
    for (std.mem.asBytes(ek)) |b| try std.testing.expectEqual(@as(u8, 0), b);
    var n: [falcon.nonce_length]u8 = undefined;
    var s: [field_len]u8 = undefined;
    try std.testing.expectError(error.TooManyRetries, ek.signRandomized("after wipe", prng.random(), &n, &s));
}

test "ExpandedSigningKey (Falcon-512): same nonce and bytes as the SigningKey for the same rng, compressed and padded; wiped key refused" {
    try expandedMatches(falcon.SigningKey, falcon.ExpandedSigningKey, falcon.PublicKey, falcon.generateKeyPair, falcon.signRandomized, falcon.signPadded, falcon.max_sig_field_length, falcon.padded_sig_length, 0xe4a9_0512);
}

test "ExpandedSigningKey (Falcon-1024): same nonce and bytes as the SigningKey for the same rng, compressed and padded; wiped key refused" {
    try expandedMatches(falcon.SigningKey1024, falcon.ExpandedSigningKey1024, falcon.PublicKey1024, falcon.generateKeyPair1024, falcon.signRandomized1024, falcon.signPadded1024, falcon.max_sig_field_length_1024, falcon.padded_sig_length_1024, 0xe4a9_1024);
}

fn signingKeyRoundTrip(comptime SK: type, comptime Signing: type, comptime PK: type, comptime generate: anytype, comptime sign: anytype, sk_len: comptime_int, cap: comptime_int) !void {
    var prng: falcon.sign.ShakePrng = undefined;
    prng.init("a signing key that went through its encoding");
    defer prng.deinit();
    var sk: Signing = undefined;
    var pk: PK = undefined;
    try generate(prng.random(), &sk, &pk);
    var bytes: [sk_len]u8 = undefined;
    sk.toSecretKeyBytes(&bytes);
    var dec: SK = undefined;
    try SK.fromBytes(&dec, &bytes);

    // The key is the one that was encoded: G, the tree and the signatures.
    var back: Signing = undefined;
    try dec.signingKey(&back);
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&sk), std.mem.asBytes(&back));
    var nonce: [falcon.nonce_length]u8 = undefined;
    var sig: [cap]u8 = undefined;
    const len = try sign(&back, "message", prng.random(), &nonce, &sig);
    try pk.verify("message", &nonce, sig[0..len]);

    // What key generation would not have made is refused, and wiped.
    for (0..5) |k| {
        var bad = dec;
        switch (k) {
            0 => bad.big_f[3] ^= 1,
            1 => bad.g[0] ^= 1,
            2 => bad.big_f = bad.f, // G comes out as g, small: only f*G - g*F = 0 tells
            3 => bad.f = @splat(0), // not invertible
            4 => for (&bad.f, &bad.g) |*x, *y| { // f = 1, g = 0: G = 0, equation and norms fail
                x.* = 0;
                y.* = 0;
            },
            else => unreachable,
        }
        if (k == 4) bad.f[0] = 1;
        @memset(std.mem.asBytes(&back), 0xa5);
        try std.testing.expectError(error.InvalidSecretKey, bad.signingKey(&back));
        try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&back), 0));
    }
}

test "SecretKey.signingKey (Falcon-512): the decoded key signs as the generated one; a basis keygen would not make is refused" {
    try signingKeyRoundTrip(falcon.SecretKey, falcon.SigningKey, falcon.PublicKey, falcon.generateKeyPair, falcon.signRandomized, 1281, falcon.max_sig_field_length);
}

test "SecretKey.signingKey (Falcon-1024): the decoded key signs as the generated one; a basis keygen would not make is refused" {
    try signingKeyRoundTrip(falcon.SecretKey1024, falcon.SigningKey1024, falcon.PublicKey1024, falcon.generateKeyPair1024, falcon.signRandomized1024, 2305, falcon.max_sig_field_length_1024);
}
