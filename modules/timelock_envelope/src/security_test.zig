// SPDX-License-Identifier: MIT

//! security_test — the acceptance harness for the two-lock AND contract.
//!
//! Round-trip, the three AND-composition negatives (each lock is
//! necessary), per-region tamper detection, malformed-input robustness
//! (a `std.testing.fuzz` harness over `parse`/`open`), and a permanent
//! positive control proving the suite actually detects a broken AND.
//!
//! The time gate is exercised deterministically WITHOUT a live drand by
//! reusing `tlock`'s own interop-verified quicknet vector: the genuine
//! League-of-Entropy quicknet master public key and its published
//! round-1000 threshold signature (the round's BF-IBE private key). Both
//! are the exact bytes `tlock`'s `kat_test.zig` pins with an ungated
//! pairing-sanity check `e(sig, G2gen) == e(h1(beaconId(1000)), P_pub)`,
//! so sealing to round 1000 and opening with the round-1000 signature is
//! a real, deterministic timelock round-trip — no beacon fetch, no DKG.

const std = @import("std");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): fuzz corpus framing.
const testkit = @import("testkit");
const tlock = @import("tlock");
const hqc = @import("hqc");
const chachapoly = @import("chachapoly");
const envelope = @import("envelope.zig");

const bls12_381 = tlock.bls12_381;
const g1 = bls12_381.g1;
const g2 = bls12_381.g2;
const testing = std.testing;

const Env = envelope.Envelope128;
const Kem = hqc.Hqc128;
const Aead = chachapoly.ChaCha20Poly1305;

const hexBytes = @import("testkit").hex.bytes;

// ── genuine drand quicknet production vector (via tlock/kat_test.zig) ──
//
// Source: `https://api.drand.sh/v2/beacons/quicknet/info` (P_pub) and
// `.../52db9ba7.../public/1000` (round-1000 signature), fetched
// For tlock's KAT harness. Copied verbatim here so this
// module's timelock round-trip uses real, pairing-verified beacon
// material rather than a live fetch.

const quicknet_pubkey_hex =
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183" ++
    "c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4b" ++
    "cb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece" ++
    "45a";

const round_1000_sig_hex =
    "b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb112" ++
    "5e342b73a8dd2bacbe47e4b6b63ed5e39";

// A valid G1 point that is NOT the private key for any quicknet round:
// quicknet-t (testnet) round 5423142's signature — a different beacon
// entirely (tlock's own interop vector). Used to model "the time gate
// is still closed" (no correct signature available).
const wrong_sig_hex =
    "96fce8e2f70e2784577c8f2d8bd36af7a4b0dfd73dd91469d8556b36d2973a4" ++
    "f84681a45b1af2ce0511e5a32dd72508f";

pub const seal_round: u64 = 1000;

pub fn quicknetPubkey() g2.Affine {
    return g2.fromBytesCompressed(hexBytes(96, quicknet_pubkey_hex)) catch unreachable;
}
pub fn round1000Signature() g1.Affine {
    return g1.fromBytesCompressed(hexBytes(48, round_1000_sig_hex)) catch unreachable;
}
pub fn wrongSignature() g1.Affine {
    return g1.fromBytesCompressed(hexBytes(48, wrong_sig_hex)) catch unreachable;
}

// Deterministic randomness for reproducible tests (the repo convention:
// randomness is an explicit input; see envelope.SealRandomness).
pub fn fixedRandomness() Env.SealRandomness {
    return .{
        .s_time = @as([envelope.time_secret_bytes]u8, @splat(0x11)),
        .tlock_sigma = @as([envelope.time_secret_bytes]u8, @splat(0x22)),
        .kem_coins = @as([Kem.coins_bytes]u8, @splat(0x33)),
    };
}

var once: Env.SealRandomness = undefined;
/// `fixedRandomness` in a fresh copy: a seal consumes what it is given.
pub fn onceRandomness() *Env.SealRandomness {
    once = fixedRandomness();
    return &once;
}

pub fn recipientKeypair(seed_byte: u8) Kem.KeyPair {
    var kp: Kem.KeyPair = undefined;
    Kem.keypair(&kp, &@as([32]u8, @splat(seed_byte)));
    return kp;
}

const plaintext = "the launch codes expire at dawn";

// ── round-trip ────────────────────────────────────────────────────────

test "round-trip: seal then open recovers the exact plaintext with both locks satisfied" {
    const kp = recipientKeypair(0x01);

    const env = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(env);

    try testing.expectEqual(Env.overhead + plaintext.len, env.len);

    const opened = try Env.open(testing.allocator, env, &kp.dk, round1000Signature());
    defer testing.allocator.free(opened);

    try testing.expectEqualSlices(u8, plaintext, opened);
}

test "round-trip works across all three HQC parameter sets" {
    inline for (.{
        .{ envelope.Envelope128, hqc.Hqc128 },
        .{ envelope.Envelope192, hqc.Hqc192 },
        .{ envelope.Envelope256, hqc.Hqc256 },
    }) |pair| {
        const E = pair[0];
        const K = pair[1];
        var kp: K.KeyPair = undefined;
        K.keypair(&kp, &@as([32]u8, @splat(0x07)));
        var rnd: E.SealRandomness = .{
            .s_time = @as([envelope.time_secret_bytes]u8, @splat(0x44)),
            .tlock_sigma = @as([envelope.time_secret_bytes]u8, @splat(0x55)),
            .kem_coins = @as([K.coins_bytes]u8, @splat(0x66)),
        };
        const env = try E.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, &rnd);
        defer testing.allocator.free(env);
        const opened = try E.open(testing.allocator, env, &kp.dk, round1000Signature());
        defer testing.allocator.free(opened);
        try testing.expectEqualSlices(u8, plaintext, opened);
    }
}

test "empty plaintext round-trips" {
    const kp = recipientKeypair(0x02);
    const env = try Env.seal(testing.allocator, "", &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(env);
    const opened = try Env.open(testing.allocator, env, &kp.dk, round1000Signature());
    defer testing.allocator.free(opened);
    try testing.expectEqual(@as(usize, 0), opened.len);
}

test "sweep: seal consumes its randomness, and a used value is refused before anything is allocated" {
    const kp = recipientKeypair(0x01);
    var rnd = fixedRandomness();
    // Refused for other reasons: untouched.
    try testing.expectError(error.OutOfMemory, Env.seal(testing.failing_allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, &rnd));
    try testing.expectEqual(fixedRandomness(), rnd);
    try testing.expectError(error.InvalidPublicKey, Env.seal(testing.failing_allocator, plaintext, &kp.ek, .identity, seal_round, &rnd));
    try testing.expectEqual(fixedRandomness(), rnd);
    testing.allocator.free(try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, &rnd));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&rnd), 0));
    try testing.expectError(error.UsedRandomness, Env.seal(testing.failing_allocator, "another", &kp.ek, quicknetPubkey(), seal_round, &rnd));
    // One missing secret of the three is enough.
    inline for (.{ "s_time", "tlock_sigma", "kem_coins" }) |field| {
        var part = fixedRandomness();
        @field(part, field) = @splat(0);
        try testing.expect(part.isUsed());
        try testing.expectError(error.UsedRandomness, Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, &part));
    }
    try testing.expect(!fixedRandomness().isUsed());
}

test "SealRandomness.wipe zeroes all three secrets" {
    var r = fixedRandomness();
    r.wipe();
    for (std.mem.asBytes(&r)) |b| try testing.expectEqual(@as(u8, 0), b);
}

test "wire layout: header, both lock regions, tag and content are what the documented construction gives" {
    // Recomputed from the primitives (tlock.encrypt, Kem.encaps, deriveKeys,
    // the AEAD), not read back from `seal`: pins what the round trip cannot
    // see (the reserved flags byte sealed as 0, the byte order of the two
    // length fields, which secret each primitive got, the AAD extent).
    const kp = recipientKeypair(0x10);
    const rnd = fixedRandomness();
    const wire = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(wire);

    try testing.expectEqualSlices(u8, "TLE1", wire[0..4]);
    try testing.expectEqual(@as(u8, 1), wire[4]);
    try testing.expectEqual(Env.suite_id, wire[5]);
    try testing.expectEqual(@as(u8, 0), wire[6]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xE8, 0x03, 0, 0, 0, 0, 0, 0 }, wire[7..15]); // round 1000, little-endian
    try testing.expectEqualSlices(u8, &[_]u8{ plaintext.len, 0, 0, 0 }, wire[15..19]);

    const tl = (try tlock.encrypt(quicknetPubkey(), seal_round, &rnd.s_time, &onceRandomness().tlock_sigma)).toBytes();
    try testing.expectEqualSlices(u8, &tl, wire[envelope.header_bytes..][0..Env.time_lock_bytes]);
    var ct: Kem.Ciphertext = undefined;
    var ss: Kem.SharedSecret = undefined;
    Kem.encaps(&ct, &ss, &kp.ek, &rnd.kem_coins);
    try testing.expectEqualSlices(u8, &ct, wire[envelope.header_bytes + Env.time_lock_bytes ..][0..Env.pq_lock_bytes]);

    var keys: envelope.DerivedKeys = undefined;
    envelope.deriveKeys(&keys, &rnd.s_time, &ss, Env.suite_id, seal_round);
    var want_ct: [plaintext.len]u8 = undefined;
    var want_tag: [envelope.tag_bytes]u8 = undefined;
    Aead.encrypt(&want_ct, &want_tag, plaintext, wire[0..Env.aad_bytes], keys.nonce, keys.key);
    try testing.expectEqualSlices(u8, &want_tag, wire[Env.aad_bytes..][0..envelope.tag_bytes]);
    try testing.expectEqualSlices(u8, &want_ct, wire[Env.overhead..]);

    // `parse` views the same extents, the AAD being header + both locks whole.
    const p = try Env.parse(wire);
    try testing.expectEqual(seal_round, p.round);
    try testing.expectEqual(@as(usize, plaintext.len), p.pt_len);
    try testing.expectEqual(Env.aad_bytes, p.aad.len);
    try testing.expectEqual(@intFromPtr(wire.ptr), @intFromPtr(p.aad.ptr));
    try testing.expectEqual(@intFromPtr(wire.ptr) + Env.aad_bytes, @intFromPtr(p.tag));
}

test "entropy seam: generate draws all three fields afresh, and two seals differ" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // WHAT THIS CATCHES: any one of `SealRandomness.generate`'s three draws
    // frozen to a constant, and a `generate` body that ignores its `io`
    // argument. Every other test in this file feeds `seal` the fixed
    // `fixedRandomness()` on purpose (deterministic envelopes), so before
    // this test nothing in the suite ever looked at a drawn value — which is
    // exactly the reuse `SealRandomness`'s own doc comment calls a full
    // ChaCha20-Poly1305 break.
    //
    // WHAT IT DOES NOT CATCH: a weak-but-varying source. Two draws from a
    // seeded `DefaultPrng` differ just as reliably as two from a CSPRNG, so
    // this is a LIVENESS check on the draws, not a quality check on the
    // source. Which vtable slot the bytes came from (`randomSecure`, or the
    // silently-degrading `random`) is pinned once and centrally by
    // `entropy`'s own `CountingIo` probe (test "fill draws from randomSecure
    // and never from random"); that probe type is private to `entropy` and
    // this module draws only through `entropy.fill`, so a local copy would
    // add no independent evidence.
    //
    // ALSO NOT COVERED: a PARTIAL draw into any one of the three fields —
    // `entropy.fill` writing real entropy into only part of `s_time`,
    // `tlock_sigma` or `kem_coins` and leaving the rest constant would still
    // make that field differ between `r1` and `r2`, so the per-field
    // assertions below cannot tell that apart from a fully-drawn field.
    // Measured directly in `megolm`'s 128-byte ratchet seed (`session.zig`):
    // zeroing 96 of the 128 drawn bytes right after `entropy.fill` left
    // `zig build test-megolm` green on an assertion of this same shape. Not
    // re-measured here, but all three fields here are plain byte arrays
    // filled the same way, each with room for a partial fill.
    var r1: Env.SealRandomness = undefined;
    r1.generate(io);
    var r2: Env.SealRandomness = undefined;
    r2.generate(io);

    // All THREE fields are asserted SEPARATELY, and that separation is the
    // point: a whole-envelope diff stays green with any one of them frozen,
    // because the other two still vary. Each is its own break —
    //   s_time      the timelocked secret, and half of `deriveKeys`' input,
    //               so freezing it repeats the AEAD (key, nonce) pair;
    //   tlock_sigma the inner tlock ciphertext's FO pad, whose predictability
    //               opens the time lock before its round;
    //   kem_coins   HQC `encaps` coins, so freezing them repeats `s_pq` (the
    //               other half of `deriveKeys`' input) for every recipient.
    try testing.expect(!std.mem.eql(u8, &r1.s_time, &r2.s_time));
    try testing.expect(!std.mem.eql(u8, &r1.tlock_sigma, &r2.tlock_sigma));
    try testing.expect(!std.mem.eql(u8, &r1.kem_coins, &r2.kem_coins));

    // And the production path is a WORKING path, not merely a varying one:
    // two seals of the SAME plaintext to the SAME recipient and round, under
    // independently generated randomness, differ on the wire and both still
    // open.
    const kp = recipientKeypair(0x09);
    const env1 = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, &r1);
    defer testing.allocator.free(env1);
    const env2 = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, &r2);
    defer testing.allocator.free(env2);
    try testing.expect(!std.mem.eql(u8, env1, env2));

    const opened1 = try Env.open(testing.allocator, env1, &kp.dk, round1000Signature());
    defer testing.allocator.free(opened1);
    const opened2 = try Env.open(testing.allocator, env2, &kp.dk, round1000Signature());
    defer testing.allocator.free(opened2);
    try testing.expectEqualSlices(u8, plaintext, opened1);
    try testing.expectEqualSlices(u8, plaintext, opened2);
}

// ── AND-composition negatives (each lock is individually necessary) ────

test "AND #1: correct PQ key but the time gate is still closed (wrong signature) → TimeGateClosed" {
    const kp = recipientKeypair(0x03);
    const env = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(env);

    // Right recipient key, but no valid round signature (models "before
    // round R"): the time lock must not open.
    try testing.expectError(error.TimeGateClosed, Env.open(testing.allocator, env, &kp.dk, wrongSignature()));
}

test "AND #2: time gate open but wrong HQC secret key → AuthFailed" {
    const kp = recipientKeypair(0x04);
    const other = recipientKeypair(0x05); // different keypair entirely
    const env = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(env);

    // Correct round signature, but the wrong PQ secret key: HQC's
    // implicit rejection yields a pseudo-random s_pq → wrong K → the
    // AEAD tag rejects. Never a garbage plaintext.
    try testing.expectError(error.AuthFailed, Env.open(testing.allocator, env, &other.dk, round1000Signature()));
}

test "AND #3: signature is for a DIFFERENT round than the envelope → TimeGateClosed" {
    const kp = recipientKeypair(0x06);
    // Seal to round 1001, but the only signature we hold is round 1000's.
    const env = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), 1001, onceRandomness());
    defer testing.allocator.free(env);

    try testing.expectError(error.TimeGateClosed, Env.open(testing.allocator, env, &kp.dk, round1000Signature()));
}

// ── tamper detection (per region) ─────────────────────────────────────

fn expectOpenIsError(env: []const u8, dk: Kem.DecapsKey, sig: g1.Affine) !void {
    if (Env.open(testing.allocator, env, &dk, sig)) |pt| {
        testing.allocator.free(pt);
        return error.TestUnexpectedlyOpened;
    } else |_| {}
}

test "tamper: flipping a byte in any region makes open fail with a typed error, never a wrong plaintext" {
    const kp = recipientKeypair(0x08);
    const base = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(base);

    // Representative offsets: round field, tlock ct, hqc ct, tag, aead ct.
    const offsets = [_]usize{
        7, // round field (header, in the AAD + feeds the KDF)
        envelope.header_bytes + 4, // inside the tlock ciphertext
        envelope.header_bytes + Env.time_lock_bytes + 10, // inside the hqc ciphertext
        Env.aad_bytes + 1, // inside the AEAD tag
        Env.aad_bytes + envelope.tag_bytes, // first content byte
    };
    for (offsets) |off| {
        const dup = try testing.allocator.dupe(u8, base);
        defer testing.allocator.free(dup);
        dup[off] ^= 0xFF;
        try expectOpenIsError(dup, kp.dk, round1000Signature());
    }
}

test "F1: tampering the flags byte (offset 6) is rejected — the only AAD-EXCLUSIVE byte" {
    // Every other tamper-test offset is shadowed by a second binding: the
    // round field also feeds the KDF info, the tlock/HQC ciphertexts are
    // checked by their own consistency checks, and tag/content are covered
    // by the AEAD itself. `flags` at offset 6 is deliberately left
    // unconstrained by `parse` (reserved for future use) and is authenticated
    // ONLY because it is inside the AAD region — so this is the one test
    // that actually exercises "the AAD binding matters", as opposed to being
    // shadowed by some other check that would catch the same offset anyway.
    const kp = recipientKeypair(0x0D);
    const base = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(base);

    const dup = try testing.allocator.dupe(u8, base);
    defer testing.allocator.free(dup);
    dup[6] ^= 0xFF; // the flags byte
    try expectOpenIsError(dup, kp.dk, round1000Signature());
}

test "tamper: corrupting the magic / version / suite bytes is rejected at parse" {
    const kp = recipientKeypair(0x09);
    const base = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(base);

    {
        const dup = try testing.allocator.dupe(u8, base);
        defer testing.allocator.free(dup);
        dup[0] ^= 0xFF;
        try testing.expectError(error.BadMagic, Env.open(testing.allocator, dup, &kp.dk, round1000Signature()));
    }
    {
        const dup = try testing.allocator.dupe(u8, base);
        defer testing.allocator.free(dup);
        dup[4] ^= 0xFF;
        try testing.expectError(error.UnsupportedVersion, Env.open(testing.allocator, dup, &kp.dk, round1000Signature()));
    }
    {
        const dup = try testing.allocator.dupe(u8, base);
        defer testing.allocator.free(dup);
        dup[5] = 32; // hqc-256's suite id
        try testing.expectError(error.SuiteMismatch, Env.open(testing.allocator, dup, &kp.dk, round1000Signature()));
    }
}

test "tamper: truncating the envelope is rejected, never a panic" {
    const kp = recipientKeypair(0x0A);
    const base = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(base);

    try testing.expectError(error.LengthMismatch, Env.open(testing.allocator, base[0 .. base.len - 1], &kp.dk, round1000Signature()));
    try testing.expectError(error.Truncated, Env.open(testing.allocator, base[0..3], &kp.dk, round1000Signature()));
}

test "tamper: an undecodable time-lock point is MalformedTimeLock, not TimeGateClosed" {
    // Mutation run: the generic tamper test above accepts any
    // error, so mapping this case to TimeGateClosed survived.
    const kp = recipientKeypair(0x0E);
    const base = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(base);
    const dup = try testing.allocator.dupe(u8, base);
    defer testing.allocator.free(dup);
    dup[envelope.header_bytes] &= 0x7f; // clear U's compression flag
    try testing.expectError(error.MalformedTimeLock, Env.open(testing.allocator, dup, &kp.dk, round1000Signature()));
}

test "a plaintext of exactly 2^32 - 1 bytes passes the length check (it reaches the allocation)" {
    const byte: [1]u8 = .{0};
    const edge = @as([*]const u8, &byte)[0..std.math.maxInt(u32)];
    const kp = recipientKeypair(0x0F);
    try testing.expectError(error.OutOfMemory, Env.seal(testing.failing_allocator, edge, &kp.ek, quicknetPubkey(), seal_round, onceRandomness()));
}

test "seal refuses a plaintext longer than the u32 length field before touching it" {
    // The slice is never read on the refusal path; a failing allocator
    // makes any path that gets past the check fail differently.
    const byte: [1]u8 = .{0};
    const huge = @as([*]const u8, &byte)[0 .. @as(usize, std.math.maxInt(u32)) + 1];
    const kp = recipientKeypair(0x0F);
    try testing.expectError(error.PlaintextTooLarge, Env.seal(testing.failing_allocator, huge, &kp.ek, quicknetPubkey(), seal_round, onceRandomness()));
}

// ── positive control (proves the negatives actually detect a broken AND) ──

test "positive control: a KDF that dropped s_pq would let the PQ-lock negative pass" {
    // Model the exact AND bug we guard against: derive the content key
    // from s_time ALONE (s_pq zeroed). Then an attacker who only passes
    // the TIME gate — recovering s_time via the round signature, holding
    // NO HQC secret key — can reconstruct the same key and open. That is
    // precisely what makes AND #2 (wrong-PQ-key → AuthFailed) a real
    // detector: on the real construction it rejects; under this broken
    // KDF it would not.
    const rnd = fixedRandomness();
    const zero_pq = @as([hqc.params.shared_secret_bytes]u8, @splat(0));

    // Broken seal: key ignores s_pq.
    const broken_keys = deriveKeysV(rnd.s_time, zero_pq, Env.suite_id, seal_round);
    var ct: [plaintext.len]u8 = undefined;
    var tag: [envelope.tag_bytes]u8 = undefined;
    Aead.encrypt(&ct, &tag, plaintext, "", broken_keys.nonce, broken_keys.key);

    // Attacker path: recover s_time from the time lock (post-R), derive
    // the broken key WITHOUT any PQ secret, and open.
    const tl = try tlock.encrypt(quicknetPubkey(), seal_round, &rnd.s_time, &onceRandomness().tlock_sigma);
    var s_time_recovered: [tlock.block_bytes]u8 = undefined;
    try tlock.decrypt(&s_time_recovered, round1000Signature(), tl);
    const attacker_keys = deriveKeysV(s_time_recovered, zero_pq, Env.suite_id, seal_round);

    var dec: [plaintext.len]u8 = undefined;
    try Aead.decrypt(&dec, &ct, tag, "", attacker_keys.nonce, attacker_keys.key);
    try testing.expectEqualSlices(u8, plaintext, &dec); // opened with NO PQ lock → AND void
}

test "positive control: the REAL construction binds s_pq (attacker without it cannot derive the key)" {
    // Same attacker as above, but against the REAL key which binds the
    // genuine s_pq: the s_pq-less derivation yields a different key, so
    // the AEAD would reject — the property AND #2 relies on.
    const kp = recipientKeypair(0x0B);
    const rnd = fixedRandomness();

    var enc: struct { ct: Kem.Ciphertext, ss: Kem.SharedSecret } = undefined;
    Kem.encaps(&enc.ct, &enc.ss, &kp.ek, &rnd.kem_coins);
    const real_keys = deriveKeysV(rnd.s_time, enc.ss, Env.suite_id, seal_round);

    const zero_pq = @as([hqc.params.shared_secret_bytes]u8, @splat(0));
    const attacker_keys = deriveKeysV(rnd.s_time, zero_pq, Env.suite_id, seal_round);

    try testing.expect(!std.mem.eql(u8, &real_keys.key, &attacker_keys.key));
}

// ── malformed-input robustness (fuzz over parse + open) ────────────────

const FuzzCtx = struct {
    dk: Kem.DecapsKey,
    sig: g1.Affine,
    base: []const u8, // a valid envelope, to mutate
};

fn fuzzOpen(ctx: *const FuzzCtx, smith: *std.testing.Smith) anyerror!void {
    // Two sources of input: purely random bytes, and mutations of a real
    // envelope. Both must never panic / OOB / hang; open must return a
    // typed error or (only for an unmutated copy) the exact plaintext.
    var buf: [Env.overhead + 64]u8 = undefined;

    // ⚠ The byte draw comes FIRST. It used to sit behind `smith.value(u8) & 1`
    // — a bounded draw, which returns its range minimum unless a whole
    // eight-octet word lands inside the range — so with no corpus `mode` was 0
    // on every input this target ever ran outside `--fuzz`, its own length
    // draw was 0 too, and the single input was `Env.open("")`. The mutation
    // arm, the only one that ever reaches a real envelope and therefore the
    // only one that can reach `open`'s body at all, had never executed.
    const drawn: usize = smith.slice(&buf);
    const mode = smith.value(u8) & 1;
    const input: []u8 = blk: {
        if (mode == 0) {
            // The drawn octets verbatim.
            break :blk buf[0..drawn];
        } else {
            // The flip script has to be copied out before the envelope is
            // written over `buf`.
            var script: [32]u8 = undefined;
            const script_len = @min(drawn, script.len);
            @memcpy(script[0..script_len], buf[0..script_len]);
            // Copy the valid envelope, then flip a bounded number of bytes.
            const n = @min(ctx.base.len, buf.len);
            @memcpy(buf[0..n], ctx.base[0..n]);
            var cur: testkit.fuzz.Cursor = .{ .bytes = script[0..script_len] };
            const flips = cur.ranged(0, 8);
            var i: u32 = 0;
            while (i < flips) : (i += 1) {
                const at: usize = cur.ranged(0, @intCast(n - 1));
                buf[at] ^= cur.byte();
            }
            break :blk buf[0..n];
        }
    };

    if (Env.open(testing.allocator, input, &ctx.dk, ctx.sig)) |pt| {
        defer testing.allocator.free(pt);
        // A successful open is only possible for a byte-identical copy of
        // the base envelope; assert it really is the original plaintext.
        try testing.expectEqualSlices(u8, plaintext, pt);
    } else |_| {
        // Any typed OpenError is acceptable — the requirement is only
        // that it never panics or returns a wrong plaintext.
    }
}

test "fuzz: open never panics / OOBs / hangs on arbitrary or mutated input" {
    const kp = recipientKeypair(0x0C);
    const base = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(base);

    const ctx = FuzzCtx{ .dk = kp.dk, .sig = round1000Signature(), .base = base };
    try std.testing.fuzz(&ctx, fuzzOpen, .{ .corpus = &open_seeds });
}

/// A seed is the flip script (or, in mode 0, the raw input) as a
/// `testkit.fuzz` slice seed, then the `u64` word `mode` reads: `1` selects
/// the mutation arm, `0` the raw arm. ⛔ Without that word the mode knob is
/// dead on a corpus replay and every seed takes the raw arm — which is
/// exactly the state this target was in.
const open_seeds = [_][]const u8{
    // The mutation arm with ZERO flips: a byte-identical copy of the real
    // envelope, so `open` runs to completion and the harness's own
    // "the plaintext must come back verbatim" oracle actually fires. That
    // assertion had never been evaluated.
    openSeed(&[_]u8{0}, 1),
    // One flip in the KEM ciphertext, one in the AEAD tag, one in the header.
    openSeed(&[_]u8{ 1, 40, 0x01 }, 1),
    openSeed(&[_]u8{ 1, 250, 0x80 }, 1),
    openSeed(&[_]u8{ 1, 0, 0xff }, 1),
    // The top of the flip range, spread across the envelope.
    openSeed(&[_]u8{ 8, 3, 0x11, 20, 0x22, 60, 0x33, 100, 0x44, 130, 0x55, 170, 0x66, 200, 0x77, 230, 0x88 }, 1),
    // The raw arm: bytes that are not an envelope at all, at a few lengths.
    openSeed("not an envelope", 0),
    openSeed(&@as([64]u8, @splat(0)), 0),
    openSeed("", 0), // and the input this target used to run for ever
};

fn openSeed(comptime script: []const u8, comptime mode: u64) []const u8 {
    return &struct {
        const bytes = std.mem.toBytes(@as(u32, script.len)) ++ script[0..script.len].* ++
            std.mem.toBytes(mode);
    }.bytes;
}

test "corpus: the open seeds drive both arms, and the counts are pinned" {
    const kp = recipientKeypair(0x0C);
    const base = try Env.seal(testing.allocator, plaintext, &kp.ek, quicknetPubkey(), seal_round, onceRandomness());
    defer testing.allocator.free(base);
    const ctx = FuzzCtx{ .dk = kp.dk, .sig = round1000Signature(), .base = base };

    var raw_arm: usize = 0;
    var mutate_arm: usize = 0;
    var flips_total: usize = 0;
    var opened: usize = 0;
    for (open_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [Env.overhead + 64]u8 = undefined;
        const drawn: usize = smith.slice(&buf);
        const mode = smith.value(u8) & 1;
        const input: []u8 = blk: {
            if (mode == 0) {
                raw_arm += 1;
                break :blk buf[0..drawn];
            }
            mutate_arm += 1;
            var script: [32]u8 = undefined;
            const script_len = @min(drawn, script.len);
            @memcpy(script[0..script_len], buf[0..script_len]);
            const n = @min(ctx.base.len, buf.len);
            @memcpy(buf[0..n], ctx.base[0..n]);
            var cur: testkit.fuzz.Cursor = .{ .bytes = script[0..script_len] };
            const flips = cur.ranged(0, 8);
            flips_total += flips;
            var i: u32 = 0;
            while (i < flips) : (i += 1) {
                const at: usize = cur.ranged(0, @intCast(n - 1));
                buf[at] ^= cur.byte();
            }
            break :blk buf[0..n];
        };
        if (Env.open(testing.allocator, input, &ctx.dk, ctx.sig)) |pt| {
            defer testing.allocator.free(pt);
            opened += 1;
            try testing.expectEqualSlices(u8, plaintext, pt);
        } else |_| {}
    }
    // ⛔ `mutate_arm`, `flips_total` and `opened` were all **0** for every
    // input this target had ever run: the one call it made was `open("")`.
    // `opened == 1` is the zero-flip seed, and it is what makes the harness's
    // "the plaintext must come back verbatim" oracle a live assertion.
    try testing.expectEqual(@as(usize, 3), raw_arm);
    try testing.expectEqual(@as(usize, 5), mutate_arm);
    try testing.expectEqual(@as(usize, 11), flips_total);
    try testing.expectEqual(@as(usize, 1), opened);
}

fn deriveKeysV(s_time: [envelope.time_secret_bytes]u8, s_pq: [hqc.params.shared_secret_bytes]u8, suite: u8, round: u64) envelope.DerivedKeys {
    var k: envelope.DerivedKeys = undefined;
    envelope.deriveKeys(&k, &s_time, &s_pq, suite, round);
    return k;
}
