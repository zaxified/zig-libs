// SPDX-License-Identifier: MIT

//! kat_test — the tlock known-answer harness.
//!
//! Two tiers (`CONVENTIONS.md`'s gate-flag discipline):
//!
//! 1. **REAL, UNGATED** (section 1 below): `ciphersuite.beaconId`/`h1`
//!    and `tlock.Ciphertext`'s byte codec, plus — the strongest check
//!    available WITHOUT the BF-IBE core — a byte-exact PAIRING sanity
//!    check against a GENUINE, live-fetched drand quicknet round: this
//!    proves `h1`'s DST/domain-separation and `beaconId`'s digest
//!    construction are correct against REAL production data, entirely
//!    using `bls12_381`'s own already-real `hash_to_curve`/`pairing`
//!    machinery — no IBE core needed at all (see that test's own
//!    comment for the exact identity checked).
//! 2. **GATE-GUARDED** (section 2 below): `encrypt`/`decrypt` round-trip
//!    and tamper-rejection tests. `gate.core_implemented` is now `true`
//!    (the cores are real), so these all RUN.
//! 3. **GATE-GUARDED drand interop vector** (section 3 below): a
//!    GENUINE ciphertext produced by drand's own Go `tle` CLI
//!    (extracted from `drand/tlock`'s `testdata/` age fixture),
//!    decrypted byte-exactly with the genuine published round
//!    signature, plus the byte-exact re-encryption of its recovered
//!    `(filekey, sigma)`. THIS is the check a self-consistent round
//!    trip can never provide — it caught a real interop divergence
//!    during implementation (drand/kilic's Gt values are the canonical
//!    pairing's CUBE — see `tlock.zig`'s `gtToDrandRepr`), exactly the
//!    failure mode the scaffold flagged in advance.
//!
//! ## Fixture-shape note (why the interop vector comes from an age file)
//!
//! `drand/tlock`'s repository ships no standalone byte-level IBE
//! vector — its Go tests round-trip through the full hybrid `age`
//! envelope, and `drand/kyber`'s `ibe_test.go` uses fresh random keys
//! per run (both fetched 2026-07-16). But the age envelope's `tlock`
//! STANZA body IS the raw 128-byte `(U,V,W)` this module targets, so
//! section 3's vector was extracted from a real committed `tle` fixture
//! and its expected plaintext (the age file key) independently verified
//! through the envelope's own HKDF/HMAC/AEAD chain — full provenance in
//! that section's comment and `NOTICE`.

const std = @import("std");
const tlock = @import("root.zig");
const ciphersuite = tlock.ciphersuite;
const gate = tlock.gate;
const bls12_381 = tlock.bls12_381;

const g1 = bls12_381.g1;
const g2 = bls12_381.g2;
const pairing = bls12_381.pairing;

const hexBytes = @import("testkit").hex.bytes;

// ── genuine drand quicknet production data (fetched 2026-07-16) ─────
//
// Source: `https://api.drand.sh/v2/beacons/quicknet/info` (chain
// parameters) and `https://api.drand.sh/52db9ba7.../public/1000`
// (round 1000's signature) — see `SPEC.md`'s "Provenance" section for
// the exact URLs/response bodies. This is the SAME live League-of-
// Entropy quicknet beacon `drand/tlock`'s own `README.md` names as its
// production network.

/// quicknet's chain hash (`ChainHash()` — identifies which beacon a
/// ciphertext/signature belongs to; not consumed by this module's
/// hash/codec tests directly, recorded for `SPEC.md` cross-reference).
const quicknet_chain_hash = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";

/// quicknet's master public key, `G2` compressed (96 bytes) — `P_pub`.
const quicknet_pubkey_hex =
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183" ++
    "c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4b" ++
    "cb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece" ++
    "45a";

/// Round 1000's published threshold-BLS signature, `G1` compressed (48
/// bytes) — this IS the BF-IBE private key for identity
/// `ciphersuite.beaconId(1000)`.
const round_1000_sig_hex =
    "b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb112" ++
    "5e342b73a8dd2bacbe47e4b6b63ed5e39";

fn quicknetPubkey() g2.Affine {
    return g2.fromBytesCompressed(hexBytes(96, quicknet_pubkey_hex)) catch unreachable;
}

fn round1000Signature() g1.Affine {
    return g1.fromBytesCompressed(hexBytes(48, round_1000_sig_hex)) catch unreachable;
}

// ── 1. REAL, UNGATED ──────────────────────────────────────────────────

test "quicknet chain hash / pubkey / round-1000 signature decode to valid, in-subgroup points" {
    try std.testing.expectEqual(@as(usize, 64), quicknet_chain_hash.len);

    const pk = quicknetPubkey();
    try std.testing.expect(!pk.infinity);
    try std.testing.expect(g2.Jacobian.fromAffine(pk).subgroupCheck());

    const sig = round1000Signature();
    try std.testing.expect(!sig.infinity);
    try std.testing.expect(g1.Jacobian.fromAffine(sig).subgroupCheck());
}

test "pairing sanity: e(round_1000_sig, G2_gen) == e(h1(beaconId(1000)), P_pub) — REAL quicknet data, no IBE core needed" {
    // This is the beacon-signature verification equation itself
    // (`bls12_381.bls_sig`'s verify shape, one tower level: min-pk-style
    // BLS but with G1 signatures against a G2 public key — quicknet's
    // own `crypto.Scheme.VerifyBeacon` checks exactly this), and it is
    // ALSO the precondition that makes `round_1000_sig` a valid BF-IBE
    // private key for `ciphersuite.h1(ciphersuite.beaconId(1000))`: if
    // this pairing check passes, `ciphersuite.h1`'s DST and
    // `ciphersuite.beaconId`'s digest construction are BOTH confirmed
    // correct against real, independently-published quicknet output —
    // entirely without needing `tlock.encrypt`/`decrypt` to exist yet.
    const p_pub = quicknetPubkey();
    const sig = round1000Signature();
    const qid = ciphersuite.h1(ciphersuite.beaconId(1000));

    const neg_qid = g1.Jacobian.fromAffine(qid).negate().toAffine();
    const ok = pairing.pairingCheck(&.{
        .{ .p = sig, .q = g2.Affine.generator },
        .{ .p = neg_qid, .q = p_pub },
    });
    try std.testing.expect(ok);
}

test "pairing sanity check FAILS for a wrong round (h1 domain separation actually matters)" {
    const p_pub = quicknetPubkey();
    const sig = round1000Signature();
    // Round 1001's identity, NOT 1000's — sig must not validate against it.
    const wrong_qid = ciphersuite.h1(ciphersuite.beaconId(1001));

    const neg_qid = g1.Jacobian.fromAffine(wrong_qid).negate().toAffine();
    const ok = pairing.pairingCheck(&.{
        .{ .p = sig, .q = g2.Affine.generator },
        .{ .p = neg_qid, .q = p_pub },
    });
    try std.testing.expect(!ok);
}

// ── 2. GATE-GUARDED ────────────────────────────────────────────────────

test "encrypt/decrypt round trip against a real quicknet round signature" {
    if (!gate.core_implemented) return error.SkipZigTest;

    const p_pub = quicknetPubkey();
    const round: u64 = 1000;
    const sig = round1000Signature();

    const message = @as([ciphersuite.block_bytes]u8, @splat(0x5a));
    const sigma = @as([ciphersuite.block_bytes]u8, @splat(0x11));

    const ct = testEncrypt(p_pub, round, message, sigma);
    const recovered = try testDecrypt(sig, ct);
    try std.testing.expectEqualSlices(u8, &message, &recovered);
}

test "decrypt rejects a wrong round signature (FO consistency check fires)" {
    if (!gate.core_implemented) return error.SkipZigTest;

    const p_pub = quicknetPubkey();
    const message = @as([ciphersuite.block_bytes]u8, @splat(0x5a));
    const sigma = @as([ciphersuite.block_bytes]u8, @splat(0x11));

    // A signature for a DIFFERENT identity entirely (reuse the same
    // round-1000 signature but pretend it is for round 1001's
    // ciphertext) must fail the FO check, not silently decrypt.
    const ct_wrong_round = testEncrypt(p_pub, 1001, message, sigma);
    try std.testing.expectError(error.FoCheckFailed, testDecrypt(round1000Signature(), ct_wrong_round));
}

test "decrypt rejects a tampered ciphertext (V flipped)" {
    if (!gate.core_implemented) return error.SkipZigTest;

    const p_pub = quicknetPubkey();
    const message = @as([ciphersuite.block_bytes]u8, @splat(0x5a));
    const sigma = @as([ciphersuite.block_bytes]u8, @splat(0x11));
    var ct = testEncrypt(p_pub, 1000, message, sigma);
    ct.v[0] ^= 0xff;

    try std.testing.expectError(error.FoCheckFailed, testDecrypt(round1000Signature(), ct));
}

test "decrypt rejects a tampered ciphertext (W flipped)" {
    if (!gate.core_implemented) return error.SkipZigTest;

    const p_pub = quicknetPubkey();
    const message = @as([ciphersuite.block_bytes]u8, @splat(0x5a));
    const sigma = @as([ciphersuite.block_bytes]u8, @splat(0x11));
    var ct = testEncrypt(p_pub, 1000, message, sigma);
    ct.w[0] ^= 0xff;

    try std.testing.expectError(error.FoCheckFailed, testDecrypt(round1000Signature(), ct));
}

test "encrypt with a fixed sigma is deterministic (pins the ciphertext for a future byte-exact KAT)" {
    if (!gate.core_implemented) return error.SkipZigTest;

    const p_pub = quicknetPubkey();
    const message = @as([ciphersuite.block_bytes]u8, @splat(0x5a));
    const sigma = @as([ciphersuite.block_bytes]u8, @splat(0x11));

    const ct1 = testEncrypt(p_pub, 1000, message, sigma);
    const ct2 = testEncrypt(p_pub, 1000, message, sigma);
    try std.testing.expectEqualSlices(u8, &ct1.toBytes(), &ct2.toBytes());
}

test "entropy seam: randomSigma really draws, and two encryptions of one message differ" {
    if (!gate.core_implemented) return error.SkipZigTest;

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // WHAT THIS CATCHES: a `sigma` frozen to a constant, and a `randomSigma`
    // body that ignores its `io` argument entirely. Every other test in this
    // file feeds `encrypt` a FIXED `sigma` on purpose (that is what makes the
    // drand interop vector reproducible), so before this test nothing in the
    // suite ever looked at a drawn one.
    //
    // WHAT IT DOES NOT CATCH: a weak-but-varying source. Two draws from a
    // seeded `DefaultPrng` differ just as reliably as two from a CSPRNG, so
    // this is a LIVENESS check on the draw, not a quality check on the
    // source. Which vtable slot the bytes actually came from
    // (`randomSecure`, or the silently-degrading `random`) is pinned once
    // and centrally by `entropy`'s own `CountingIo` probe (test "fill draws
    // from randomSecure and never from random"); `CountingIo` is private to
    // that module and this one draws only via `entropy.fill`, so a local
    // copy would add no independent evidence.
    //
    // ALSO NOT COVERED: a PARTIAL draw into `sigma`'s 16-byte buffer —
    // `entropy.fill` writing real entropy into only some of it (say, the
    // top or bottom 8 bytes) and leaving the rest constant would still make
    // `s1` differ from `s2` below, so this assertion cannot tell that apart
    // from a fully-drawn buffer. Measured directly in `megolm`'s 128-byte
    // ratchet seed (`session.zig`): zeroing 96 of the 128 drawn bytes right
    // after `entropy.fill` left `zig build test-megolm` green on an
    // assertion of this same shape. Not re-measured here, and `sigma` is
    // smaller than `megolm`'s buffer, but it is still a plain byte array
    // filled the same way, with room for a partial fill.
    var s1: [tlock.block_bytes]u8 = undefined;
    ciphersuite.randomSigma(&s1, io);
    var s2: [tlock.block_bytes]u8 = undefined;
    ciphersuite.randomSigma(&s2, io);
    try std.testing.expect(!std.mem.eql(u8, &s1, &s2));

    // A liveness pin on `randomSigma` alone would still pass over an
    // `encrypt` that dropped `sigma`, so assert the property `sigma` exists
    // for. `encrypt` is a pure function of `(p_pub, round, message, sigma)`
    // — the test directly above pins exactly that — so with every other
    // input held fixed, a fresh `sigma` is the ONLY thing that can make two
    // ciphertexts differ. A constant one makes them byte-identical, and a
    // guessable one unlocks the ciphertext before its round, which is the
    // single property the whole construction sells.
    const p_pub = quicknetPubkey();
    const message = @as([ciphersuite.block_bytes]u8, @splat(0x5a));

    var sigma1: [tlock.block_bytes]u8 = undefined;
    ciphersuite.randomSigma(&sigma1, io);
    var sigma2: [tlock.block_bytes]u8 = undefined;
    ciphersuite.randomSigma(&sigma2, io);
    const ct1 = testEncrypt(p_pub, 1000, message, sigma1);
    const ct2 = testEncrypt(p_pub, 1000, message, sigma2);
    try std.testing.expect(!std.mem.eql(u8, &ct1.toBytes(), &ct2.toBytes()));
    // All three components move, not just one: U (= r·G₂ with
    // r = H3(sigma, M)), V (the masked `sigma`) and W (M ⊕ H4(sigma)).
    try std.testing.expect(!std.mem.eql(
        u8,
        &g2.toBytesCompressed(ct1.u),
        &g2.toBytesCompressed(ct2.u),
    ));
    try std.testing.expect(!std.mem.eql(u8, &ct1.v, &ct2.v));
    try std.testing.expect(!std.mem.eql(u8, &ct1.w, &ct2.w));

    // And the production path is a WORKING path, not merely a varying one:
    // both still open under the genuine round-1000 signature.
    const sig = round1000Signature();
    const back1 = try testDecrypt(sig, ct1);
    const back2 = try testDecrypt(sig, ct2);
    try std.testing.expectEqualSlices(u8, &message, &back1);
    try std.testing.expectEqualSlices(u8, &message, &back2);
}

// ── 3. drand interop vector (GATED — the Gt-serialization arbiter) ──
//
// A GENUINE ciphertext produced by drand's own Go implementation (the
// `tle` CLI), decrypted here byte-exactly — the ONE check a
// self-consistent round trip can never provide: it pins the exact Gt
// representation drand hashes for H2 (root-caused during this module's
// Fable pass: kilic/bls12-381's byte NESTING equals `Fp12.toBytes`, but
// its pairing VALUE is the canonical optimal-ate value's CUBE — see
// `tlock.zig`'s `gtToDrandRepr` and `SPEC.md`'s "Gt serialization"
// section; without the cube, this vector's FO check rejects).
//
// Provenance (all fetched 2026-07-16, recorded in `NOTICE`):
//
// - Ciphertext: `github.com/drand/tlock`, commit `7ceb44a598293f10c43d
//   2291df9e669c4251fe24`, `testdata/lorem-tle-testnet-quicknet-t-2024-
//   01-17-15-28.tle` — a real `tle`-armored age file encrypted by the
//   Go implementation to testnet beacon **quicknet-t** (chain hash
//   `cc9c398442737cbd141526600919edd69f1d6f9b4adb67e4d912fbc64341a9a5`,
//   scheme `"bls-unchained-g1-rfc9380"` — the IDENTICAL scheme to
//   mainnet quicknet, confirmed live via
//   `https://pl-us.testnet.drand.sh/<chainhash>/info`), round 5423142.
//   The 128-byte `(U,V,W)` below is that file's `tlock` stanza body
//   (base64-decoded from the age header — the raw BF-IBE ciphertext,
//   exactly this module's wire format).
// - Round signature: fetched live from
//   `https://pl-us.testnet.drand.sh/<chainhash>/public/5423142`; its
//   validity against the quicknet-t public key + this module's
//   `h1(beaconId(5423142))` is pinned by the UNGATED pairing-sanity
//   test below (same equation as the quicknet round-1000 test).
// - Expected plaintext (the age file key): recovered by THIS module's
//   `decrypt`, then INDEPENDENTLY verified outside Zig entirely: it
//   authenticates the fixture's age header (HKDF-SHA256 -> HMAC-SHA256
//   per the age v1 spec, byte-exact MAC match) and decrypts the
//   fixture's ChaCha20-Poly1305 payload to a plaintext byte-identical
//   to the same commit's `testdata/lorem.txt` — a full, independent
//   cryptographic binding of this 16-byte value to drand's Go
//   encryption (an HMAC/AEAD forgery being the only alternative).
// - `sigma`: the BF-IBE random pad the Go implementation drew when
//   producing the fixture — recovered via `V XOR H2(e(sig, U))` (the
//   decrypt path) and pinned so `encrypt` can be interop-tested
//   byte-exactly too, not just round-tripped.

/// quicknet-t (testnet) master public key, `G2` compressed — from the
/// live `/info` endpoint; matches the copy embedded in `drand/tlock`'s
/// own `tlock_test.go`.
const quicknet_t_pubkey_hex =
    "b15b65b46fb29104f6a4b5d1e11a8da6344463973d423661bb0804846a0ecd1" ++
    "ef93c25057f1c0baab2ac53e56c662b66072f6d84ee791a3382bfb055afab1e" ++
    "6a375538d8ffc451104ac971d2dc9b168e2d3246b0be2015969cbaac298f650" ++
    "2da";

/// The interop round `tle` encrypted the fixture to.
const interop_round: u64 = 5423142;

/// Round 5423142's published quicknet-t threshold-BLS signature (`G1`
/// compressed) — the BF-IBE private key for the fixture's identity.
const interop_round_sig_hex =
    "96fce8e2f70e2784577c8f2d8bd36af7a4b0dfd73dd91469d8556b36d2973a4" ++
    "f84681a45b1af2ce0511e5a32dd72508f";

/// The fixture's raw 128-byte BF-IBE ciphertext `U || V || W` (the age
/// `tlock` stanza body).
const interop_ct_hex =
    "87333e1baaf45ffafbaac29e472ae0974986e9d6028fb4b15cc470fdc7d4121" ++
    "31733f6c867c7bc56ed52b6ae85196b4b0d156e65ba0038b3c6521017b3aed0" ++
    "c45f31011db4a326cc75f4f4a8d78ded24715853d25d7acee2ee98a8a01d8b0" ++
    "d20868992a49bbb8dfa7756f8a804930fe58c997398f72fe8c72da3aab6984f" ++
    "2c9c";

/// The expected decrypt output: the age file key `tle` wrapped —
/// independently verified against the fixture's age header MAC and
/// payload (see the section comment above).
const interop_filekey_hex = "2088b21b7778175ecb9349dd98737373";

/// The BF-IBE `sigma` pad the Go implementation drew for the fixture
/// (recovered from the ciphertext itself; see the section comment).
const interop_sigma_hex = "7f4a8bfc5ae6e845ee01773a45dd92ae";

fn quicknetTPubkey() g2.Affine {
    return g2.fromBytesCompressed(hexBytes(96, quicknet_t_pubkey_hex)) catch unreachable;
}

fn interopRoundSignature() g1.Affine {
    return g1.fromBytesCompressed(hexBytes(48, interop_round_sig_hex)) catch unreachable;
}

test "interop vector provenance: quicknet-t round-5423142 signature verifies against the quicknet-t key (UNGATED)" {
    // e(sig, G2gen) == e(h1(beaconId(round)), P_pub) — proves the
    // live-fetched signature, the pubkey, and this module's
    // beaconId/h1 are all mutually consistent for the interop round,
    // using only bls12_381's already-real machinery (no IBE core).
    const sig = interopRoundSignature();
    const qid = ciphersuite.h1(ciphersuite.beaconId(interop_round));
    const neg_qid = g1.Jacobian.fromAffine(qid).negate().toAffine();
    try std.testing.expect(pairing.pairingCheck(&.{
        .{ .p = sig, .q = g2.Affine.generator },
        .{ .p = neg_qid, .q = quicknetTPubkey() },
    }));
}

test "drand interop: decrypt a genuine Go-tle-produced ciphertext byte-exactly (THE Gt-serialization arbiter)" {
    if (!gate.core_implemented) return error.SkipZigTest;

    const ct = try tlock.Ciphertext.fromBytes(hexBytes(128, interop_ct_hex));
    const filekey = try testDecrypt(interopRoundSignature(), ct);
    try std.testing.expectEqualSlices(u8, &hexBytes(16, interop_filekey_hex), &filekey);
}

test "drand interop: re-encrypting the recovered (filekey, sigma) reproduces the Go ciphertext byte-exactly" {
    if (!gate.core_implemented) return error.SkipZigTest;

    const ct = testEncrypt(
        quicknetTPubkey(),
        interop_round,
        hexBytes(16, interop_filekey_hex),
        hexBytes(16, interop_sigma_hex),
    );
    try std.testing.expectEqualSlices(u8, &hexBytes(128, interop_ct_hex), &ct.toBytes());
}

/// drand/tlock's own whole-file fixture (commit 7ceb44a, `testdata/`, MIT OR
/// Apache-2.0): a Go-`tle`-produced, ASCII-armored age file timelocked to
/// quicknet-t round 5423142, and the plaintext it wraps.
const interop_tle_file = @embedFile("testdata/lorem-tle-testnet-quicknet-t-2024-01-17-15-28.tle");
const interop_tle_plaintext = @embedFile("testdata/lorem.txt");
const interop_chain_hash_hex = "cc9c398442737cbd141526600919edd69f1d6f9b4adb67e4d912fbc64341a9a5";

test "drand interop: a whole Go-tle-produced armored file decrypts to its published plaintext (age layer: armor, header MAC, STREAM)" {
    if (!gate.core_implemented) return error.SkipZigTest;
    const gpa = std.testing.allocator;

    const pt = try tlock.age.decryptAlloc(gpa, interop_tle_file, interopRoundSignature(), .{
        .chain_hash = hexBytes(32, interop_chain_hash_hex),
    });
    defer gpa.free(pt);
    try std.testing.expectEqualSlices(u8, interop_tle_plaintext, pt);

    // The same file under another chain hash is refused before any pairing.
    var other = hexBytes(32, interop_chain_hash_hex);
    other[0] ^= 1;
    try std.testing.expectError(error.WrongChainHash, tlock.age.decryptAlloc(gpa, interop_tle_file, interopRoundSignature(), .{ .chain_hash = other }));
}

test "drand interop: the whole Go-tle file is refused when any payload byte is flipped" {
    if (!gate.core_implemented) return error.SkipZigTest;
    const gpa = std.testing.allocator;

    // Work on the binary form so a flip lands in the STREAM payload, not
    // in the armor's base64 alphabet.
    const bin_buf = try gpa.alloc(u8, tlock.age.dearmoredLenMax(interop_tle_file.len));
    defer gpa.free(bin_buf);
    const bin = try tlock.age.dearmor(bin_buf, interop_tle_file);
    const last = bin.len - 1; // inside the final chunk's Poly1305 tag
    bin[last] ^= 0x01;
    try std.testing.expect(std.meta.isError(tlock.age.decryptAlloc(gpa, bin, interopRoundSignature(), .{})));
}

test "drand interop: decryptStream reads the Go-tle file (de-armored) to the same published plaintext, and refuses a flipped payload byte" {
    if (!gate.core_implemented) return error.SkipZigTest;
    const gpa = std.testing.allocator;

    const bin_buf = try gpa.alloc(u8, tlock.age.dearmoredLenMax(interop_tle_file.len));
    defer gpa.free(bin_buf);
    const bin = try tlock.age.dearmor(bin_buf, interop_tle_file);
    {
        var src: std.Io.Reader = .fixed(bin);
        var sink: std.Io.Writer.Allocating = .init(gpa);
        defer sink.deinit();
        try tlock.age.decryptStream(gpa, &sink.writer, &src, interopRoundSignature(), .{ .chain_hash = hexBytes(32, interop_chain_hash_hex) });
        try std.testing.expectEqualSlices(u8, interop_tle_plaintext, sink.written());
    }
    bin[bin.len - 1] ^= 0x01;
    var src: std.Io.Reader = .fixed(bin);
    var sink: std.Io.Writer.Allocating = .init(gpa);
    defer sink.deinit();
    try std.testing.expectError(error.PayloadAuthenticationFailed, tlock.age.decryptStream(gpa, &sink.writer, &src, interopRoundSignature(), .{}));
}

test "drand interop: decryptStream through ArmorReader reads the armored Go-tle file directly" {
    if (!gate.core_implemented) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var src: std.Io.Reader = .fixed(interop_tle_file);
    var rbuf: [96]u8 = undefined;
    var ar = tlock.age.ArmorReader.init(&src, &rbuf);
    var sink: std.Io.Writer.Allocating = .init(gpa);
    defer sink.deinit();
    try tlock.age.decryptStream(gpa, &sink.writer, &ar.reader, interopRoundSignature(), .{ .chain_hash = hexBytes(32, interop_chain_hash_hex) });
    try std.testing.expectEqualSlices(u8, interop_tle_plaintext, sink.written());
}

test "drand interop: the fixture rejects under a mismatched round signature (FO check, cross-beacon)" {
    if (!gate.core_implemented) return error.SkipZigTest;

    // The mainnet quicknet round-1000 signature is a perfectly valid
    // G1 point — but not the private key for THIS ciphertext's
    // identity, so decrypt must reject, never emit a wrong file key.
    const ct = try tlock.Ciphertext.fromBytes(hexBytes(128, interop_ct_hex));
    try std.testing.expectError(error.FoCheckFailed, testDecrypt(round1000Signature(), ct));
}

// ── the G2-signature scheme: drand's testnet-unchained-3s ("pedersen-bls-unchained") ──
//
// Vector source: `github.com/drand/tlock-js` (MIT OR Apache-2.0), `src/drand/defaults.ts`
// (`TESTNET_CHAIN_INFO`: public key, chain hash `7672797f…f5bf`, scheme
// `pedersen-bls-unchained`, period 3 s) and `test/age/compatibility.test.ts` ("payloads
// encrypted with the go impl should decrypt successfully with G2 beacon": round 1's beacon
// signature and an armored age file the Go `tle` produced, plaintext `Hello dranders\n`).
// The testnet chain is retired and no longer served, so these are pinned copies.

const g2sig_chain_hash_hex = "7672797f548f3f4748ac4bf3352fc6c6b6468c9ad40ad456a397545c6e2df5bf";
/// The chain's public key, a `G1` point (48 bytes).
const g2sig_pubkey_hex = "8200fc249deb0148eb918d6e213980c5d01acd7fc251900d9260136da3b54836ce125172399ddc69c4e3e11429b62c11";
const g2sig_round: u64 = 1;
/// Round 1's beacon signature, a `G2` point (96 bytes).
const g2sig_round_sig_hex =
    "86ecea71376e78abd19aaf0ad52f462a6483626563b1023bd04815a7b953da88" ++
    "8c74f5bf6ee672a5688603ab310026230522898f33f23a7de363c66f90ffd49e" ++
    "c77ebf7f6c1478a9ecd6e714b4d532ab43d044da0a16fed13b4791d7fc999e2b";
const g2sig_file = @embedFile("testdata/tlock-js-testnet-unchained-3s-round1.tle");
const g2sig_plaintext = "Hello dranders\n";

fn g2sigPubkey() g1.Affine {
    return g1.fromBytesCompressed(hexBytes(48, g2sig_pubkey_hex)) catch unreachable;
}

fn g2sigRoundSignature() g2.Affine {
    return g2.fromBytesCompressed(hexBytes(96, g2sig_round_sig_hex)) catch unreachable;
}

test "G2-signature scheme provenance: the round-1 signature verifies against the chain key, e(G1gen, sig) == e(P_pub, h1SigG2(beaconId(1))) (no IBE core)" {
    const qid = ciphersuite.h1SigG2(ciphersuite.beaconId(g2sig_round));
    const neg_gen = g1.Jacobian.fromAffine(g1.Affine.generator).negate().toAffine();
    try std.testing.expect(pairing.pairingCheck(&.{
        .{ .p = neg_gen, .q = g2sigRoundSignature() },
        .{ .p = g2sigPubkey(), .q = qid },
    }));
    // A wrong round does not verify.
    const wrong = ciphersuite.h1SigG2(ciphersuite.beaconId(g2sig_round + 1));
    try std.testing.expect(!pairing.pairingCheck(&.{
        .{ .p = neg_gen, .q = g2sigRoundSignature() },
        .{ .p = g2sigPubkey(), .q = wrong },
    }));
}

/// The Go ciphertext's raw 80-byte BF-IBE body `U || V || W` (the age stanza body).
const g2sig_ct_hex =
    "b2ff9b58e60b86edef8b292b1e053f138020b868381daa21d9c881698f65747d" ++
    "c454dc43c3b1d38cbab3ee11f38efeb550a871c15554eabc959220819df79a14" ++
    "4363af8f18ee5a901e8308d8f2e1f45b";
/// The age file key it wraps and the `sigma` the Go side drew (recovered from the ciphertext,
/// as for the quicknet vector); the file key authenticates the header MAC below.
const g2sig_filekey_hex = "a10c53c178b6787855d927e2b74e6bd0";
const g2sig_sigma_hex = "e6616dcf3d9fa7cb43936b985a1b6770";

test "G2-signature scheme interop: decrypt a genuine Go-tle-produced 80-byte ciphertext with the real round-1 signature" {
    const ct = try tlock.CiphertextSigG2.fromBytes(hexBytes(80, g2sig_ct_hex));
    var out: [tlock.block_bytes]u8 = undefined;
    try tlock.decryptSigG2(&out, g2sigRoundSignature(), ct);
    try std.testing.expectEqualSlices(u8, &hexBytes(16, g2sig_filekey_hex), &out);
    try std.testing.expectEqualSlices(u8, &hexBytes(80, g2sig_ct_hex), &ct.toBytes());
}

test "G2-signature scheme interop: re-encrypting the recovered (filekey, sigma) reproduces the Go ciphertext byte-exactly" {
    const m = hexBytes(16, g2sig_filekey_hex);
    var sigma = hexBytes(16, g2sig_sigma_hex);
    const ct = try tlock.encryptSigG2(g2sigPubkey(), g2sig_round, &m, &sigma);
    try std.testing.expectEqualSlices(u8, &hexBytes(80, g2sig_ct_hex), &ct.toBytes());
}

test "G2-signature scheme: refuses a wrong round signature, a tampered V or W, and a U outside G1" {
    const good = try tlock.CiphertextSigG2.fromBytes(hexBytes(80, g2sig_ct_hex));
    var out: [tlock.block_bytes]u8 = undefined;
    // The signature of another round (quicknet's G1 round-1000 signature does not even have the type):
    // a different G2 point, here the generator, is a wrong key and FO rejects it, wiping `out`.
    try std.testing.expectError(error.FoCheckFailed, tlock.decryptSigG2(&out, g2.Affine.generator, good));
    try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), &out);
    var bad = good;
    bad.v[0] ^= 1;
    try std.testing.expectError(error.FoCheckFailed, tlock.decryptSigG2(&out, g2sigRoundSignature(), bad));
    bad = good;
    bad.w[15] ^= 0x80;
    try std.testing.expectError(error.FoCheckFailed, tlock.decryptSigG2(&out, g2sigRoundSignature(), bad));
    var raw = hexBytes(80, g2sig_ct_hex);
    raw[0] = 0xff; // invalid flag combination
    try std.testing.expectError(error.InvalidEncoding, tlock.CiphertextSigG2.fromBytes(raw));
}

test "G2-signature scheme interop: a whole Go-tle-produced armored file decrypts to its published plaintext (age layer), also streamed" {
    const gpa = std.testing.allocator;
    const chain = hexBytes(32, g2sig_chain_hash_hex);

    const pt = try tlock.age.decryptAllocSigG2(gpa, g2sig_file, g2sigRoundSignature(), .{ .chain_hash = chain });
    defer gpa.free(pt);
    try std.testing.expectEqualSlices(u8, g2sig_plaintext, pt);

    var other = chain;
    other[0] ^= 1;
    try std.testing.expectError(error.WrongChainHash, tlock.age.decryptAllocSigG2(gpa, g2sig_file, g2sigRoundSignature(), .{ .chain_hash = other }));

    const bin_buf = try gpa.alloc(u8, tlock.age.dearmoredLenMax(g2sig_file.len));
    defer gpa.free(bin_buf);
    const bin = try tlock.age.dearmor(bin_buf, g2sig_file);
    var src: std.Io.Reader = .fixed(bin);
    var sink: std.Io.Writer.Allocating = .init(gpa);
    defer sink.deinit();
    try tlock.age.decryptStreamSigG2(gpa, &sink.writer, &src, g2sigRoundSignature(), .{ .chain_hash = chain });
    try std.testing.expectEqualSlices(u8, g2sig_plaintext, sink.written());

    // A flipped payload byte is refused; so is the header MAC (the file key authenticates it).
    var bad = try gpa.dupe(u8, bin);
    defer gpa.free(bad);
    bad[bad.len - 1] ^= 1;
    try std.testing.expectError(error.PayloadAuthenticationFailed, tlock.age.decryptAllocSigG2(gpa, bad, g2sigRoundSignature(), .{}));
}

test "G2-signature scheme interop: inspect names round 1 and the 80-byte stanza; the two schemes refuse each other's files" {
    const gpa = std.testing.allocator;
    const rec = try tlock.age.inspectAlloc(gpa, g2sig_file);
    try std.testing.expectEqual(g2sig_round, rec.round);
    try std.testing.expectEqualSlices(u8, &hexBytes(32, g2sig_chain_hash_hex), &rec.chain_hash);
    try std.testing.expect(rec.ciphertext == .sig_g2);
    try std.testing.expectEqualSlices(u8, &hexBytes(80, g2sig_ct_hex), &rec.ciphertext.sig_g2.toBytes());
    const quicknet_rec = try tlock.age.inspectAlloc(gpa, interop_tle_file);
    try std.testing.expect(quicknet_rec.ciphertext == .sig_g1);

    // An 80-byte stanza opened as quicknet, a 128-byte one opened as the G2-signature scheme.
    try std.testing.expectError(error.InvalidCiphertext, tlock.age.decryptAlloc(gpa, g2sig_file, interopRoundSignature(), .{}));
    try std.testing.expectError(error.InvalidCiphertext, tlock.age.decryptAllocSigG2(gpa, interop_tle_file, g2sigRoundSignature(), .{}));
}

test "G2-signature scheme interop: re-encrypting the recovered (filekey, sigma, nonce) reproduces the Go file byte-exactly, whole and streamed" {
    const gpa = std.testing.allocator;
    const bin_buf = try gpa.alloc(u8, tlock.age.dearmoredLenMax(g2sig_file.len));
    defer gpa.free(bin_buf);
    const bin = try tlock.age.dearmor(bin_buf, g2sig_file);
    const head = try tlock.age.Header.parse(bin);
    const drawn: tlock.age.Randomness = .{
        .file_key = hexBytes(16, g2sig_filekey_hex),
        .sigma = hexBytes(16, g2sig_sigma_hex),
        .nonce = bin[head.len..][0..16].*,
    };
    const chain = hexBytes(32, g2sig_chain_hash_hex);
    try std.testing.expectEqual(bin.len, tlock.age.encryptedLenSigG2(g2sig_round, g2sig_plaintext.len));

    var rnd = drawn;
    const mine = try tlock.age.encryptAllocSigG2(gpa, g2sig_plaintext, g2sigPubkey(), g2sig_round, chain, &rnd, .{});
    defer gpa.free(mine);
    try std.testing.expectEqualSlices(u8, bin, mine);

    var src: std.Io.Reader = .fixed(g2sig_plaintext);
    var sink: std.Io.Writer.Allocating = .init(gpa);
    defer sink.deinit();
    rnd = drawn; // the first encryption consumed it
    try tlock.age.encryptStreamSigG2(gpa, &sink.writer, &src, g2sigPubkey(), g2sig_round, chain, &rnd);
    try std.testing.expectEqualSlices(u8, bin, sink.written());
}

test "G2-signature scheme: round trip under the real chain key, deterministic for a fixed sigma, two encryptions of one block differ in U" {
    const m = hexBytes(16, "00112233445566778899aabbccddeeff");
    const s1 = hexBytes(16, "0f0e0d0c0b0a09080706050403020100");
    const s2 = hexBytes(16, "ffeeddccbbaa99887766554433221100");
    const c1 = try testEncryptG2(g2sig_round, m, s1);
    const c1b = try testEncryptG2(g2sig_round, m, s1);
    const c2 = try testEncryptG2(g2sig_round, m, s2);
    try std.testing.expectEqualSlices(u8, &c1.toBytes(), &c1b.toBytes());
    try std.testing.expect(!std.mem.eql(u8, &c1.toBytes(), &c2.toBytes()));
    // Only the real round-1 signature opens round 1 (the chain's real key makes this the real thing).
    var out: [tlock.block_bytes]u8 = undefined;
    try tlock.decryptSigG2(&out, g2sigRoundSignature(), c1);
    try std.testing.expectEqualSlices(u8, &m, &out);
    // Another round's ciphertext is not opened by round 1's signature.
    const c3 = try testEncryptG2(g2sig_round + 1, m, s1);
    try std.testing.expectError(error.FoCheckFailed, tlock.decryptSigG2(&out, g2sigRoundSignature(), c3));
}

test "sweep: encrypt and encryptSigG2 consume sigma, and refuse a used one" {
    const m = hexBytes(16, "00112233445566778899aabbccddeeff");
    const drawn = hexBytes(16, "00000000000000000000000000000001"); // one bit is enough
    const zero: [16]u8 = @splat(0);
    var sigma = drawn;
    const ct = try tlock.encrypt(g2.Affine.generator, 1, &m, &sigma);
    try std.testing.expectEqual(zero, sigma);
    try std.testing.expectError(error.UsedRandomness, tlock.encrypt(g2.Affine.generator, 1, &m, &sigma));
    try std.testing.expectEqualSlices(u8, &testEncrypt(g2.Affine.generator, 1, m, drawn).toBytes(), &ct.toBytes());
    sigma = drawn;
    _ = try tlock.encryptSigG2(g1.Affine.generator, 1, &m, &sigma);
    try std.testing.expectEqual(zero, sigma);
    try std.testing.expectError(error.UsedRandomness, tlock.encryptSigG2(g1.Affine.generator, 1, &m, &sigma));
}

test "encrypt and encryptSigG2 refuse a public key at infinity and leave sigma alone" {
    // 2026-12-23: such a ciphertext opened with every round's signature.
    const m = hexBytes(16, "00112233445566778899aabbccddeeff");
    const drawn = hexBytes(16, "00000000000000000000000000000001");
    var sigma = drawn;
    try std.testing.expectError(error.InvalidPublicKey, tlock.encrypt(g2.Affine.identity, 1, &m, &sigma));
    try std.testing.expectError(error.InvalidPublicKey, tlock.encryptSigG2(g1.Affine.identity, 1, &m, &sigma));
    try std.testing.expectEqual(drawn, sigma);
}

// ── fuzz: Ciphertext.fromBytes / decrypt on hostile ciphertext bytes ────
//
// `decrypt` (and the `Ciphertext.fromBytes` decode step in front of it)
// is `tlock`'s untrusted-input entry point: `root.zig`'s own doc comment
// says it plainly — "every `round_signature`… is CALLER-SUPPLIED", and so
// is the `Ciphertext` it decrypts. Any 128 bytes must reduce to
// `g2.G2Error`/`DecryptError` alone — never panic, never read out of
// bounds. `p_pub`/`round_signature` are a fixed, self-consistent
// beacon-shaped keypair (a small canonical `Fr` scalar, matching this
// file's own `Fp12.pow` test convention above — no live network fetch
// needed for a fuzz harness); a real ciphertext for that round is built
// once and its bytes corrupted, so the fuzzer is biased toward the `U`
// point's compressed-encoding boundary and the FO consistency check
// rather than being rejected by the first flag-byte check on nearly
// every draw.
/// `testkit.fuzz` — see that module for why a corpus entry is not the frame.
const tkfuzz = @import("testkit").fuzz;
const seed = tkfuzz.seedHex;

/// Damage scripts in the format `Smith.slice` reads (see `testkit.fuzz`).
///
/// ⛔ This target is a DAMAGE harness: it does not decode a frame, it corrupts
/// one. The script is therefore what has to come out of the byte draw, and it
/// is read with a `testkit.fuzz.Cursor`:
///
///     NN            number of flips, 0..6
///     (PPPP VV)*    per flip: position (big-endian, mod 128) and new value
///
/// The layout of the 128 octets being damaged is `U` (96, compressed G2) ‖
/// `V` (16) ‖ `W` (16), so the positions below are chosen to hit the
/// compression flag byte, the far end of `U`, and each of `V` and `W`.
const damage_seeds = [_][]const u8{
    seed(""), // 0 flips: the PRISTINE ciphertext — the one input the old harness ran
    seed("01" ++ "0000" ++ "FF"), // the G2 compression flag byte, all bits set
    seed("01" ++ "0000" ++ "00"), // the same byte cleared
    seed("01" ++ "0001" ++ "AA"), // inside U, past the flag byte
    seed("01" ++ "005F" ++ "AA"), // the last octet of U
    seed("01" ++ "0060" ++ "AA"), // the first octet of V
    seed("01" ++ "006F" ++ "01"), // the last octet of V
    seed("01" ++ "0070" ++ "AA"), // the first octet of W
    seed("01" ++ "007F" ++ "01"), // the last octet of W — the FO consistency check
    seed("02" ++ "0060" ++ "11" ++ "0070" ++ "22"), // one flip in each of V and W
    seed("06" ++ "0000" ++ "01" ++ "0010" ++ "02" ++ "0020" ++ "03" ++
        "0060" ++ "04" ++ "0068" ++ "05" ++ "0078" ++ "06"), // the maximum, spread across U/V/W
};

const fz = @import("fuzz_test.zig");
const DecryptMark = fz.Marker(enum { genuine_accepted, damaged_refused_at_decode, damaged_refused_at_decrypt });

test "fuzz: Ciphertext.fromBytes/decrypt never panics on corrupted ciphertext bytes" {
    try std.testing.fuzz({}, fuzzDecryptSmith, .{ .corpus = &damage_seeds });
}

test "fuzz driver: TLOCK_FUZZ (ciphertext)" {
    try fz.fuzz_driver.run(fuzzDecrypt, .{ .prefix = "TLOCK_FUZZ", .name = "tlock-ciphertext" });
}

test "fuzz harness: ciphertext, 200 seeds, reaches every outcome" {
    try DecryptMark.reach(fuzzDecrypt, "tlock-ciphertext", 200);
}

fn fuzzDecryptSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDecrypt(std.testing.Smith, smith, std.testing.allocator);
}

/// The fixed beacon-shaped keypair and the pristine ciphertext both the
/// harness and its guard damage. Shared so the guard cannot drift onto a
/// different subject.
const DamageSubject = struct {
    round_signature: g1.Affine,
    bytes: [tlock.Ciphertext.encoded_bytes]u8,

    fn build() DamageSubject {
        var sk_bytes = @as([32]u8, @splat(0));
        sk_bytes[31] = 0x07;
        const sk = bls12_381.Fr.fromBytes(sk_bytes) catch unreachable;
        const p_pub = g2.Jacobian.fromAffine(g2.Affine.generator).scalarMul(sk).toAffine();

        const round: u64 = 12345;
        const id = ciphersuite.beaconId(round);
        const round_signature = g1.Jacobian.fromAffine(ciphersuite.h1(id)).scalarMul(sk).toAffine();

        const message = @as([tlock.block_bytes]u8, @splat(0xCD));
        const sigma = @as([tlock.block_bytes]u8, @splat(0x22));
        return .{
            .round_signature = round_signature,
            .bytes = testEncrypt(p_pub, round, message, sigma).toBytes(),
        };
    }
};

/// Apply one damage script to `bytes`, returning how many flips it applied.
fn applyDamage(script: []const u8, bytes: []u8) usize {
    var cur: tkfuzz.Cursor = .{ .bytes = script };
    const n_flips = cur.ranged(0, 6);
    var i: u32 = 0;
    while (i < n_flips) : (i += 1) {
        bytes[cur.word() % bytes.len] = cur.byte();
    }
    return n_flips;
}

var subject_cache: ?DamageSubject = null;

fn fuzzDecrypt(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    // Built once per process: the subject is a pairing and a scalar mult, and
    // it is the same fixed keypair every run.
    if (subject_cache == null) subject_cache = DamageSubject.build();
    const subject = subject_cache.?;
    var bytes = subject.bytes;

    var script: [64]u8 = undefined;
    // ⚠ The damage script comes out of ONE `smith.slice` call, and it is the
    // FIRST draw. The flip count used to be `smith.valueRangeAtMost(u8, 0, 6)`
    // — a ranged draw, which reads eight octets as a little-endian u64 and
    // returns the range MINIMUM unless that whole word lands in the range. It
    // was therefore **0 on every replay**, so the loop below never executed
    // once and this harness handed `fromBytes` the PRISTINE ciphertext, every
    // time, for its whole existence. A damage harness that applies no damage.
    // Measured over the corpus above: **0 of 11 scripts flipped a
    // byte and 1 distinct ciphertext existed before; 10 of 11 flip, 16 flips
    // in total and 11 distinct ciphertexts after.**
    const n: usize = src.slice(&script);
    _ = applyDamage(script[0..n], &bytes);

    // The oracle: the pristine ciphertext decrypts to its message, and any
    // damaged one (V and W are bound by the FO check, U by the decoder) is
    // refused.
    const pristine = std.mem.eql(u8, &bytes, &subject.bytes);
    const corrupted = tlock.Ciphertext.fromBytes(bytes) catch {
        if (pristine) return error.GenuineCiphertextRefused;
        DecryptMark.mark(.damaged_refused_at_decode);
        return;
    };
    const m = testDecrypt(subject.round_signature, corrupted) catch {
        if (pristine) return error.GenuineCiphertextRefused;
        DecryptMark.mark(.damaged_refused_at_decrypt);
        return;
    };
    if (!pristine) return error.DamagedCiphertextDecrypted;
    if (!std.mem.eql(u8, &m, &(@as([tlock.block_bytes]u8, @splat(0xCD))))) return error.GenuineCiphertextChanged;
    DecryptMark.mark(.genuine_accepted);
}

test "corpus: every damage script actually damages, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment. The
    // number that matters for a damage harness is not "did it decode" but
    // "did anything change": `flips` and `distinct` are both zero and one
    // respectively for the collapsed draw, and neither can be moved by an
    // empty input.
    const subject = DamageSubject.build();
    var flips: usize = 0;
    var distinct: usize = 0;
    var decoded: usize = 0;
    var decrypted: usize = 0;
    var seen: [damage_seeds.len][tlock.Ciphertext.encoded_bytes]u8 = undefined;
    for (damage_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [64]u8 = undefined;
        const n: usize = smith.slice(&script);
        var bytes = subject.bytes;
        flips += applyDamage(script[0..n], &bytes);

        var already = false;
        for (seen[0..distinct]) |s| {
            if (std.mem.eql(u8, &s, &bytes)) already = true;
        }
        if (!already) {
            seen[distinct] = bytes;
            distinct += 1;
        }

        const ct = tlock.Ciphertext.fromBytes(bytes) catch continue;
        decoded += 1;
        _ = testDecrypt(subject.round_signature, ct) catch continue;
        decrypted += 1;
    }
    // Measured: with the flip count drawn as a ranged value, 0
    // flips and exactly 1 distinct ciphertext across the whole corpus — the
    // pristine one, eleven times. After:
    try std.testing.expectEqual(@as(usize, 16), flips);
    try std.testing.expectEqual(damage_seeds.len, distinct);
    // Two damaged `U` encodings are on the twist but outside G2, and the
    // checked decoder refuses them before `decrypt`; the rest decode.
    try std.testing.expectEqual(@as(usize, 6), decoded);
    try std.testing.expectEqual(@as(usize, 1), decrypted);
}

// Test helpers over the pointer/out-param API: tests compare values, library
// code never returns a secret through the stack.
fn testEncrypt(p_pub: g2.Affine, round: u64, m: [tlock.block_bytes]u8, sigma: [tlock.block_bytes]u8) tlock.Ciphertext {
    var s = sigma; // consumed; the vectors pin theirs
    return tlock.encrypt(p_pub, round, &m, &s) catch unreachable;
}
fn testEncryptG2(round: u64, m: [tlock.block_bytes]u8, sigma: [tlock.block_bytes]u8) !tlock.CiphertextSigG2 {
    var s = sigma;
    return tlock.encryptSigG2(g2sigPubkey(), round, &m, &s);
}
fn testDecrypt(round_signature: g1.Affine, ct: tlock.Ciphertext) ![tlock.block_bytes]u8 {
    var out: [tlock.block_bytes]u8 = undefined;
    try tlock.decrypt(&out, round_signature, ct);
    return out;
}
