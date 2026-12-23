// SPDX-License-Identifier: MIT
//! Tests against the official RFC 9591 Appendix E.5 secp256k1/SHA-256
//! test vector (`kat_vectors.zig`).
//!
//! **Current status: all ten threshold-specific cores are REAL and every
//! test below PASSES** (32/32, Debug and ReleaseFast) — the hash-layer
//! tests (`h1`/`h3`/`h4`/`h5`) cross-validate this module's
//! `expand_message_xmd`/`hash_to_field` implementation against the RFC's
//! own published intermediate values, and the tests below exercise the
//! ten cores (`trustedDealerKeygen`, `secretShareCombine`,
//! `round1Commit`, `computeBindingFactors`, `aggregate`, `verify`,
//! `verifySignatureShare`, …) against the same Appendix E.5 vector. No
//! `@panic`/TODO stub remains in `root.zig`. See `root.zig`'s module doc
//! comment for exactly which construction each function follows.
//!
//! Coverage, by category:
//!
//!   - `trustedDealerKeygen` reproduces the vector's 3 participant
//!     shares AND group public key from the vector's group secret key +
//!     its one Shamir coefficient, byte-exact.
//!   - `secretShareCombine` reconstructs the vector's group secret key
//!     from 2-of-3 subsets of the vector's own shares (the official
//!     `participant_list: 1,3` subset, plus `{1,2}`/`{2,3}` as
//!     self-consistency checks over the same official data).
//!   - `round1Commit` reproduces both P1's and P3's published nonce
//!     commitments from their published nonces, byte-exact.
//!   - `computeBindingFactors` reproduces both P1's and P3's published
//!     binding factors from the published `binding_factor_input`
//!     preimage (re-derived from the vector's own group public key,
//!     message, and commitment list — not read directly off the
//!     preimage field, to exercise the REAL composition, not just `h1`).
//!   - `aggregate` reproduces the vector's exact 65-byte final
//!     signature (which transitively pins down `round2Sign`'s
//!     signature-share equation, `computeGroupCommitment`, and
//!     `computeChallenge`/`h2` — see `root.zig`'s "what the vectors do
//!     NOT cover" note: this ciphersuite's vector does not publish a
//!     standalone `group_commitment`/`challenge` scalar).
//!   - `verify` accepts the vector's aggregate signature and rejects a
//!     tampered copy (flipped byte in `z`, and separately in `r`).
//!   - `verifySignatureShare` accepts both P1's and P3's published
//!     signature shares and rejects a corrupted one.
//!   - An end-to-end (2,3) round trip with FRESH random key material
//!     (not a published vector): `trustedDealerKeygen` →
//!     `generateNonces` → `round1Commit` → `round2Sign` (for 2 of 3
//!     participants) → `aggregate` → `verify` accepts.

const std = @import("std");
const frost = @import("root.zig");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): fuzz corpus framing
/// and the `Cursor` the perturbation harness reads its script from.
const v = @import("kat_vectors.zig");

fn hexN(comptime n: usize, hex_str: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex_str) catch unreachable;
    return out;
}

fn scalarFromHex(hex_str: []const u8) frost.Scalar {
    return frost.Scalar.fromBytes(hexN(32, hex_str), .big) catch unreachable;
}

fn identifierFromU16(i: u16) frost.Identifier {
    return frost.Identifier.fromU16(i) catch unreachable;
}

fn elementFromHex(hex_str: []const u8) frost.Element {
    return frost.Element.fromBytes(hexN(33, hex_str)) catch unreachable;
}

fn signingShareFromHex(hex_str: []const u8) frost.SigningShare {
    return frost.SigningShare.fromBytes(hexN(32, hex_str)) catch unreachable;
}

fn signatureShareFromHex(hex_str: []const u8) frost.SignatureShare {
    return frost.SignatureShare.fromBytes(hexN(32, hex_str)) catch unreachable;
}

// ── h1/h3/h4/h5 — REAL, PASS today ───────────────────────────────────────
//
// These four tests cross-validate `expandMessageXmd48`/`hashToScalar`
// (the shared inner step of h1/h2/h3) and the plain-tagged-SHA256 h4/h5
// against the RFC's own published intermediate values. h2 shares its
// entire construction with h1/h3 (same function, different DST label),
// so these four passing is strong evidence h2 is correct too, even
// though the vector never isolates a standalone h2 output to check
// directly (see the module doc comment's "what the vectors do NOT
// cover" note).

test "h1(P1 binding_factor_input) == P1 binding_factor (RFC 9591 Appendix E.5)" {
    const input = hexN(129, v.round1_p1.binding_factor_input);
    const got = frost.h1(&input);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p1.binding_factor), &got.toBytes(.big));
}

test "h1(P3 binding_factor_input) == P3 binding_factor (RFC 9591 Appendix E.5)" {
    const input = hexN(129, v.round1_p3.binding_factor_input);
    const got = frost.h1(&input);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p3.binding_factor), &got.toBytes(.big));
}

test "H3(P1 hiding_nonce_randomness || P1 participant_share) == P1 hiding_nonce" {
    const random_bytes = hexN(32, v.round1_p1.hiding_nonce_randomness);
    const secret = signingShareFromHex(v.participant_shares.p1).scalar();
    const got = frost.nonceGenerate(random_bytes, secret);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p1.hiding_nonce), &got.toBytes(.big));
}

test "H3(P1 binding_nonce_randomness || P1 participant_share) == P1 binding_nonce" {
    const random_bytes = hexN(32, v.round1_p1.binding_nonce_randomness);
    const secret = signingShareFromHex(v.participant_shares.p1).scalar();
    const got = frost.nonceGenerate(random_bytes, secret);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p1.binding_nonce), &got.toBytes(.big));
}

test "H3(P3 hiding_nonce_randomness || P3 participant_share) == P3 hiding_nonce" {
    const random_bytes = hexN(32, v.round1_p3.hiding_nonce_randomness);
    const secret = signingShareFromHex(v.participant_shares.p3).scalar();
    const got = frost.nonceGenerate(random_bytes, secret);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p3.hiding_nonce), &got.toBytes(.big));
}

test "H3(P3 binding_nonce_randomness || P3 participant_share) == P3 binding_nonce" {
    const random_bytes = hexN(32, v.round1_p3.binding_nonce_randomness);
    const secret = signingShareFromHex(v.participant_shares.p3).scalar();
    const got = frost.nonceGenerate(random_bytes, secret);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p3.binding_nonce), &got.toBytes(.big));
}

test "generateNonces composes nonceGenerate identically to the two direct H3 calls above" {
    const signing_share = signingShareFromHex(v.participant_shares.p1);
    var nonces: frost.SigningNonces = undefined;
    var hiding_random = hexN(32, v.round1_p1.hiding_nonce_randomness);
    var binding_random = hexN(32, v.round1_p1.binding_nonce_randomness);
    try frost.generateNonces(&nonces, &signing_share, &hiding_random, &binding_random);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p1.hiding_nonce), &nonces.hiding.toBytes(.big));
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p1.binding_nonce), &nonces.binding.toBytes(.big));
}

test "h4(message) matches the H4 output embedded in P1's binding_factor_input (bytes 33..65)" {
    const msg = hexN(4, v.group.message);
    const got = frost.h4(&msg);
    const expected = v.round1_p1.binding_factor_input[66..130]; // hex chars 33*2..65*2
    try std.testing.expectEqualSlices(u8, &hexN(32, expected), &got);
}

test "h5(encodeGroupCommitmentList) matches the H5 output embedded in P1's binding_factor_input (bytes 65..97)" {
    const gpa = std.testing.allocator;

    const commitment_list = [_]frost.SigningCommitments{
        .{ .identifier = identifierFromU16(1), .hiding = elementFromHex(v.round1_p1.hiding_nonce_commitment), .binding = elementFromHex(v.round1_p1.binding_nonce_commitment) },
        .{ .identifier = identifierFromU16(3), .hiding = elementFromHex(v.round1_p3.hiding_nonce_commitment), .binding = elementFromHex(v.round1_p3.binding_nonce_commitment) },
    };
    const encoded = try frost.encodeGroupCommitmentList(gpa, &commitment_list);
    defer gpa.free(encoded);
    try std.testing.expectEqual(@as(usize, 196), encoded.len); // 2 * (32 + 33 + 33)

    const got = frost.h5(encoded);
    const expected = v.round1_p1.binding_factor_input[130..194]; // hex chars 65*2..97*2
    try std.testing.expectEqualSlices(u8, &hexN(32, expected), &got);
}

// ── round1Commit ──────────────────────────────────────────────────────────

test "round1Commit(P1 nonces) reproduces P1's published commitments" {
    var nonces = frost.SigningNonces{
        .hiding = scalarFromHex(v.round1_p1.hiding_nonce),
        .binding = scalarFromHex(v.round1_p1.binding_nonce),
    };
    const comm = try frost.round1Commit(&nonces);
    try std.testing.expectEqualSlices(u8, &hexN(33, v.round1_p1.hiding_nonce_commitment), &comm.hiding.toBytes());
    try std.testing.expectEqualSlices(u8, &hexN(33, v.round1_p1.binding_nonce_commitment), &comm.binding.toBytes());
}

test "round1Commit(P3 nonces) reproduces P3's published commitments" {
    var nonces = frost.SigningNonces{
        .hiding = scalarFromHex(v.round1_p3.hiding_nonce),
        .binding = scalarFromHex(v.round1_p3.binding_nonce),
    };
    const comm = try frost.round1Commit(&nonces);
    try std.testing.expectEqualSlices(u8, &hexN(33, v.round1_p3.hiding_nonce_commitment), &comm.hiding.toBytes());
    try std.testing.expectEqualSlices(u8, &hexN(33, v.round1_p3.binding_nonce_commitment), &comm.binding.toBytes());
}

// ── shared vector-derived fixtures for the tests below ───────────────────

fn vectorCommitmentList() [2]frost.SigningCommitments {
    return .{
        .{ .identifier = identifierFromU16(1), .hiding = elementFromHex(v.round1_p1.hiding_nonce_commitment), .binding = elementFromHex(v.round1_p1.binding_nonce_commitment) },
        .{ .identifier = identifierFromU16(3), .hiding = elementFromHex(v.round1_p3.hiding_nonce_commitment), .binding = elementFromHex(v.round1_p3.binding_nonce_commitment) },
    };
}

// ── computeBindingFactors ─────────────────────────────────────────────────

test "computeBindingFactors reproduces both P1's and P3's published binding factors" {
    const gpa = std.testing.allocator;

    const group_public_key = elementFromHex(v.group.public_key);
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);

    const binding_factor_list = try frost.computeBindingFactors(gpa, group_public_key, &commitment_list, &msg);
    defer gpa.free(binding_factor_list);
    try std.testing.expectEqual(@as(usize, 2), binding_factor_list.len);

    const p1_factor = try frost.bindingFactorForParticipant(binding_factor_list, identifierFromU16(1));
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p1.binding_factor), &p1_factor.toBytes(.big));

    const p3_factor = try frost.bindingFactorForParticipant(binding_factor_list, identifierFromU16(3));
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p3.binding_factor), &p3_factor.toBytes(.big));
}

// ── trustedDealerKeygen / secretShareCombine ──────────────────────────────

test "trustedDealerKeygen(group secret, [coefficient_1], 3, 2) reproduces all 3 published shares + group public key" {
    const gpa = std.testing.allocator;

    const secret_key = scalarFromHex(v.group.secret_key);
    const coefficients = [_]frost.Scalar{scalarFromHex(v.group.coefficient_1)};

    const result = try frost.trustedDealerKeygen(gpa, secret_key, &coefficients, v.config.max_participants, v.config.min_participants);
    defer {
        for (result.shares) |*s| s.deinit();
        gpa.free(result.shares);
    }
    defer gpa.free(result.vss_commitment);

    try std.testing.expectEqualSlices(u8, &hexN(33, v.group.public_key), &result.group_public_key.toBytes());
    try std.testing.expectEqual(@as(usize, 3), result.shares.len);

    const expected = [_][]const u8{ v.participant_shares.p1, v.participant_shares.p2, v.participant_shares.p3 };
    for (result.shares, 0..) |share, i| {
        try std.testing.expectEqual(@as(u16, @intCast(i + 1)), std.mem.readInt(u16, share.identifier.bytes[30..32], .big));
        try std.testing.expectEqualSlices(u8, &hexN(32, expected[i]), &share.signing_share.toBytes());
    }
}

test "secretShareCombine reconstructs the group secret from the official {1,3} subset" {
    const shares = [_]frost.ParticipantShare{
        .{ .identifier = identifierFromU16(1), .signing_share = signingShareFromHex(v.participant_shares.p1) },
        .{ .identifier = identifierFromU16(3), .signing_share = signingShareFromHex(v.participant_shares.p3) },
    };
    const got = try frost.secretShareCombine(&shares);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.group.secret_key), &got.toBytes(.big));
}

test "secretShareCombine reconstructs the group secret from the {1,2} subset too" {
    const shares = [_]frost.ParticipantShare{
        .{ .identifier = identifierFromU16(1), .signing_share = signingShareFromHex(v.participant_shares.p1) },
        .{ .identifier = identifierFromU16(2), .signing_share = signingShareFromHex(v.participant_shares.p2) },
    };
    const got = try frost.secretShareCombine(&shares);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.group.secret_key), &got.toBytes(.big));
}

test "secretShareCombine reconstructs the group secret from the {2,3} subset too" {
    const shares = [_]frost.ParticipantShare{
        .{ .identifier = identifierFromU16(2), .signing_share = signingShareFromHex(v.participant_shares.p2) },
        .{ .identifier = identifierFromU16(3), .signing_share = signingShareFromHex(v.participant_shares.p3) },
    };
    const got = try frost.secretShareCombine(&shares);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.group.secret_key), &got.toBytes(.big));
}

// ── round2Sign / aggregate / verify ───────────────────────────────────────

test "aggregate reproduces the exact published final signature" {
    const gpa = std.testing.allocator;

    const group_public_key = elementFromHex(v.group.public_key);
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);
    const sig_shares = [_]frost.SignatureShare{
        signatureShareFromHex(v.round2.p1_sig_share),
        signatureShareFromHex(v.round2.p3_sig_share),
    };

    const sig = try frost.aggregate(gpa, &commitment_list, &msg, group_public_key, &sig_shares);
    try std.testing.expectEqualSlices(u8, &hexN(65, v.final_signature), &sig.toBytes());
}

test "round2Sign reproduces P1's published sig_share" {
    const gpa = std.testing.allocator;

    const group_public_key = elementFromHex(v.group.public_key);
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);
    var nonces = frost.SigningNonces{
        .hiding = scalarFromHex(v.round1_p1.hiding_nonce),
        .binding = scalarFromHex(v.round1_p1.binding_nonce),
    };

    const share = try frost.round2Sign(gpa, identifierFromU16(1), &signingShareFromHex(v.participant_shares.p1), group_public_key, &nonces, &msg, &commitment_list);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round2.p1_sig_share), &share.toBytes());
}

test "round2Sign reproduces P3's published sig_share" {
    const gpa = std.testing.allocator;

    const group_public_key = elementFromHex(v.group.public_key);
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);
    var nonces = frost.SigningNonces{
        .hiding = scalarFromHex(v.round1_p3.hiding_nonce),
        .binding = scalarFromHex(v.round1_p3.binding_nonce),
    };

    const share = try frost.round2Sign(gpa, identifierFromU16(3), &signingShareFromHex(v.participant_shares.p3), group_public_key, &nonces, &msg, &commitment_list);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round2.p3_sig_share), &share.toBytes());
}

test "round2Sign refuses a commitment list that does not carry its own round-1 commitments (RFC 9591 §5.2)" {
    // A Coordinator that swaps P1's listed commitments chooses P1's part of
    // R. RFC 9591 §5.2 makes the signer check (MUST), frost-core returns
    // IncorrectCommitment; until the 2026-10-08 audit this module signed.
    const gpa = std.testing.allocator;
    const group_public_key = elementFromHex(v.group.public_key);
    const msg = hexN(4, v.group.message);
    const nonces = frost.SigningNonces{
        .hiding = scalarFromHex(v.round1_p1.hiding_nonce),
        .binding = scalarFromHex(v.round1_p1.binding_nonce),
    };
    const sk = signingShareFromHex(v.participant_shares.p1);

    var swapped = vectorCommitmentList();
    swapped[0].hiding = swapped[1].hiding;
    // Each call consumes its pair, so each gets a copy of the published one.
    var n1 = nonces;
    try std.testing.expectError(error.IncorrectCommitment, frost.round2Sign(gpa, identifierFromU16(1), &sk, group_public_key, &n1, &msg, &swapped));
    var swapped_binding = vectorCommitmentList();
    swapped_binding[0].binding = swapped_binding[1].binding;
    n1 = nonces;
    try std.testing.expectError(error.IncorrectCommitment, frost.round2Sign(gpa, identifierFromU16(1), &sk, group_public_key, &n1, &msg, &swapped_binding));
    // Absent from the list altogether.
    const list = vectorCommitmentList();
    n1 = nonces;
    try std.testing.expectError(error.InvalidCommitmentList, frost.round2Sign(gpa, identifierFromU16(2), &sk, group_public_key, &n1, &msg, &list));
}

test "round2Sign: a zero nonce reports InvalidNonce, not a fault of the commitment list" {
    // The list is the published, well-formed one. A zero nonce is what a
    // consumed pair holds, so the signer has to hear "run round 1 again".
    const gpa = std.testing.allocator;
    const group_public_key = elementFromHex(v.group.public_key);
    const msg = hexN(4, v.group.message);
    const sk = signingShareFromHex(v.participant_shares.p1);
    const list = vectorCommitmentList();
    var zero_hiding = frost.SigningNonces{
        .hiding = frost.Scalar.zero,
        .binding = scalarFromHex(v.round1_p1.binding_nonce),
    };
    try std.testing.expectError(error.InvalidNonce, frost.round2Sign(gpa, identifierFromU16(1), &sk, group_public_key, &zero_hiding, &msg, &list));
    var zero_binding = frost.SigningNonces{
        .hiding = scalarFromHex(v.round1_p1.hiding_nonce),
        .binding = frost.Scalar.zero,
    };
    try std.testing.expectError(error.InvalidNonce, frost.round2Sign(gpa, identifierFromU16(1), &sk, group_public_key, &zero_binding, &msg, &list));
}

test "trustedDealerKeygen at t = 3: every share passes the Feldman check against vss_commitment" {
    // share_i·G == Σ_k vss_commitment[k]·i^k (RFC 9591 Appendix C.2's
    // vss_verify). The published vector has t = 2, a single coefficient, so
    // the coefficient ORDER in the Horner loop and which coefficient each
    // commitment is taken from were invisible to it: both survived the
    // 2026-10-08 mutation run, and combining t shares recovers `s` either
    // way. A t = 3 sharing with distinct coefficients sees both.
    const gpa = std.testing.allocator;
    const secret_key = scalarFromHex(v.group.secret_key);
    const coefficients = [_]frost.Scalar{
        frost.Scalar.fromBytes48(@as([48]u8, @splat(0x31)), .big),
        frost.Scalar.fromBytes48(@as([48]u8, @splat(0x47)), .big),
    };
    const dealt = try frost.trustedDealerKeygen(gpa, secret_key, &coefficients, 5, 3);
    defer gpa.free(dealt.shares);
    defer gpa.free(dealt.vss_commitment);
    try std.testing.expectEqual(@as(usize, 3), dealt.vss_commitment.len);

    for (dealt.shares) |share| {
        const x = try share.identifier.scalar();
        var want = frost.Secp256k1.identityElement;
        var x_pow = frost.Scalar.one;
        for (dealt.vss_commitment) |c| {
            const term = try (try c.point()).mulPublic(x_pow.toBytes(.big), .big);
            want = want.add(term);
            x_pow = x_pow.mul(x);
        }
        const got = try @import("k256").Secp256k1.combMulBase(share.signing_share.toBytes(), .big);
        try std.testing.expect(got.equivalent(want));
    }
    // And any 3 shares still reconstruct the secret.
    const got = try frost.secretShareCombine(dealt.shares[1..4]);
    try std.testing.expectEqualSlices(u8, &secret_key.toBytes(.big), &got.toBytes(.big));
}

test "vssVerify: dealt shares verify (RFC E.5 vector and t = 3), tampered share/commitment/identifier fail" {
    const gpa = std.testing.allocator;
    // RFC 9591 Appendix E.5: published shares against the commitment that
    // trustedDealerKeygen derives from the published secret + coefficient.
    const secret_key = scalarFromHex(v.group.secret_key);
    const coefficients = [_]frost.Scalar{scalarFromHex(v.group.coefficient_1)};
    const dealt = try frost.trustedDealerKeygen(gpa, secret_key, &coefficients, 3, 2);
    defer gpa.free(dealt.shares);
    defer gpa.free(dealt.vss_commitment);
    try std.testing.expectEqualSlices(u8, &hexN(33, v.group.public_key), &dealt.vss_commitment[0].toBytes());
    const published = [_][]const u8{ v.participant_shares.p1, v.participant_shares.p2, v.participant_shares.p3 };
    for (published, 1..) |hexs, i| {
        const sh: frost.ParticipantShare = .{ .identifier = identifierFromU16(@intCast(i)), .signing_share = signingShareFromHex(hexs) };
        try std.testing.expect(try frost.vssVerify(&sh, dealt.vss_commitment));
        // flipped share
        var bad = sh;
        bad.signing_share.bytes[31] ^= 1;
        try std.testing.expect(!(try frost.vssVerify(&bad, dealt.vss_commitment)));
        // wrong identifier (another participant's evaluation point)
        var wrong_id = sh;
        wrong_id.identifier = identifierFromU16(@intCast(i + 10));
        try std.testing.expect(!(try frost.vssVerify(&wrong_id, dealt.vss_commitment)));
    }
    // a flipped commitment element (replace C_1 by the generator-derived group key)
    var tampered = [_]frost.Element{ dealt.vss_commitment[0], dealt.vss_commitment[0] };
    const p1: frost.ParticipantShare = .{ .identifier = identifierFromU16(1), .signing_share = signingShareFromHex(v.participant_shares.p1) };
    try std.testing.expect(!(try frost.vssVerify(&p1, &tampered)));
    // zero share: never valid
    var zero = p1;
    zero.signing_share.bytes = @splat(0);
    try std.testing.expect(!(try frost.vssVerify(&zero, dealt.vss_commitment)));
    // empty commitment is an error
    try std.testing.expectError(error.InvalidParameters, frost.vssVerify(&p1, &.{}));

    // t = 3 with distinct coefficients (sees the Horner order)
    const c3 = [_]frost.Scalar{
        frost.Scalar.fromBytes48(@as([48]u8, @splat(0x31)), .big),
        frost.Scalar.fromBytes48(@as([48]u8, @splat(0x47)), .big),
    };
    const d3 = try frost.trustedDealerKeygen(gpa, secret_key, &c3, 5, 3);
    defer gpa.free(d3.shares);
    defer gpa.free(d3.vss_commitment);
    for (d3.shares) |*sh| try std.testing.expect(try frost.vssVerify(sh, d3.vss_commitment));
    // commitments in the wrong order fail (at x = 1 the order is invisible, so use x = 2)
    var rev = [_]frost.Element{ d3.vss_commitment[2], d3.vss_commitment[1], d3.vss_commitment[0] };
    try std.testing.expect(!(try frost.vssVerify(&d3.shares[1], &rev)));
    // a truncated commitment (degree too low) fails
    try std.testing.expect(!(try frost.vssVerify(&d3.shares[1], d3.vss_commitment[0..2])));
}

test "secretShareCombine refuses a single share and a repeated identifier" {
    // Appendix C.1's "invalid parameters". A repeated identifier makes a
    // Lagrange denominator zero (and invert(0) = 0): a garbage "secret", not
    // an error, without the check. Both checks had no test before the
    // 2026-10-08 mutation run.
    const p1: frost.ParticipantShare = .{ .identifier = identifierFromU16(1), .signing_share = signingShareFromHex(v.participant_shares.p1) };
    const p3: frost.ParticipantShare = .{ .identifier = identifierFromU16(3), .signing_share = signingShareFromHex(v.participant_shares.p3) };
    try std.testing.expectError(error.InvalidParameters, frost.secretShareCombine(&.{p1}));
    try std.testing.expectError(error.InvalidParameters, frost.secretShareCombine(&.{ p1, p3, p1 }));
}

test "Identifier.fromBytes refuses zero and Element.fromPoint refuses the identity" {
    // RFC 9591 §3.1: an identifier is a NonZeroScalar, and SerializeElement
    // is undefined on the identity. Neither refusal had a test.
    try std.testing.expectError(error.InvalidIdentifier, frost.Identifier.fromBytes(@as([32]u8, @splat(0))));
    try std.testing.expectError(error.InvalidElement, frost.Element.fromPoint(frost.Secp256k1.identityElement));
}

test "trustedDealerKeygen refuses a threshold below 2 (RFC 9591 Appendix C.1)" {
    // min_participants = 1 is a constant polynomial: every share IS the
    // group secret. RFC 9591 Appendix C.1 raises "invalid parameters" for
    // MIN_PARTICIPANTS < 2; until the 2026-10-08 audit only 0 was refused.
    const gpa = std.testing.allocator;
    const secret_key = scalarFromHex(v.group.secret_key);
    try std.testing.expectError(error.InvalidParameters, frost.trustedDealerKeygen(gpa, secret_key, &.{}, 3, 1));
    try std.testing.expectError(error.InvalidParameters, frost.trustedDealerKeygen(gpa, secret_key, &.{}, 3, 0));
    // 2 is the smallest legal threshold.
    const c = [_]frost.Scalar{scalarFromHex(v.group.secret_key)};
    const ok = try frost.trustedDealerKeygen(gpa, secret_key, &c, 2, 2);
    defer gpa.free(ok.shares);
    defer gpa.free(ok.vss_commitment);
}

test "verify accepts the published aggregate signature" {
    const group_public_key = elementFromHex(v.group.public_key);
    const msg = hexN(4, v.group.message);
    const sig = try frost.Signature.fromBytes(hexN(65, v.final_signature));
    try std.testing.expect(frost.verify(&msg, sig, group_public_key));
}

test "verify rejects a tampered z" {
    const group_public_key = elementFromHex(v.group.public_key);
    const msg = hexN(4, v.group.message);
    var bytes = hexN(65, v.final_signature);
    bytes[64] ^= 0x01; // flip a bit in z
    const sig = try frost.Signature.fromBytes(bytes);
    try std.testing.expect(!frost.verify(&msg, sig, group_public_key));
}

test "verify rejects a tampered R" {
    const group_public_key = elementFromHex(v.group.public_key);
    const msg = hexN(4, v.group.message);
    var bytes = hexN(65, v.final_signature);
    bytes[1] ^= 0x01; // flip a bit in R's x-coordinate
    // R may no longer parse as a valid element at all — either way,
    // Signature.fromBytes failing OR verify() returning false is a pass.
    const sig = frost.Signature.fromBytes(bytes) catch return;
    try std.testing.expect(!frost.verify(&msg, sig, group_public_key));
}

// ── verifySignatureShare ──────────────────────────────────────────────────

test "verifySignatureShare accepts P1's published share" {
    const gpa = std.testing.allocator;

    const group_public_key = elementFromHex(v.group.public_key);
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);

    // VerifyingShare_1 = ScalarBaseMult(participant_share_1) — derived
    // via the group's own curve group (std), not a stub.
    const p1_scalar = signingShareFromHex(v.participant_shares.p1).scalar();
    const p1_point = try frost.Secp256k1.basePoint.mul(p1_scalar.toBytes(.big), .big);
    const verifying_share_1 = try frost.Element.fromPoint(p1_point);

    const comm_1 = frost.NonceCommitmentPair{
        .hiding = elementFromHex(v.round1_p1.hiding_nonce_commitment),
        .binding = elementFromHex(v.round1_p1.binding_nonce_commitment),
    };

    const ok = try frost.verifySignatureShare(
        gpa,
        identifierFromU16(1),
        verifying_share_1,
        comm_1,
        signatureShareFromHex(v.round2.p1_sig_share),
        &commitment_list,
        group_public_key,
        &msg,
    );
    try std.testing.expect(ok);
}

test "verifySignatureShare rejects a corrupted P1 share" {
    const gpa = std.testing.allocator;

    const group_public_key = elementFromHex(v.group.public_key);
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);

    const p1_scalar = signingShareFromHex(v.participant_shares.p1).scalar();
    const p1_point = try frost.Secp256k1.basePoint.mul(p1_scalar.toBytes(.big), .big);
    const verifying_share_1 = try frost.Element.fromPoint(p1_point);

    const comm_1 = frost.NonceCommitmentPair{
        .hiding = elementFromHex(v.round1_p1.hiding_nonce_commitment),
        .binding = elementFromHex(v.round1_p1.binding_nonce_commitment),
    };

    var corrupted_bytes = hexN(32, v.round2.p1_sig_share);
    corrupted_bytes[31] ^= 0x01;
    const corrupted_share = try frost.SignatureShare.fromBytes(corrupted_bytes);

    const ok = try frost.verifySignatureShare(
        gpa,
        identifierFromU16(1),
        verifying_share_1,
        comm_1,
        corrupted_share,
        &commitment_list,
        group_public_key,
        &msg,
    );
    try std.testing.expect(!ok);
}

test "verifySignatureShare: a comm_i that is not identifier's entry in the list is InvalidCommitmentList" {
    const gpa = std.testing.allocator;
    const group_public_key = elementFromHex(v.group.public_key);
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);
    const p1_scalar = signingShareFromHex(v.participant_shares.p1).scalar();
    const verifying_share_1 = try frost.Element.fromPoint(try frost.Secp256k1.basePoint.mul(p1_scalar.toBytes(.big), .big));
    // P3's pair passed as P1's, and P1's pair with hiding and binding swapped.
    const wrong = [_]frost.NonceCommitmentPair{
        .{ .hiding = elementFromHex(v.round1_p3.hiding_nonce_commitment), .binding = elementFromHex(v.round1_p3.binding_nonce_commitment) },
        .{ .hiding = elementFromHex(v.round1_p1.binding_nonce_commitment), .binding = elementFromHex(v.round1_p1.hiding_nonce_commitment) },
    };
    for (wrong) |comm| {
        try std.testing.expectError(error.InvalidCommitmentList, frost.verifySignatureShare(
            gpa,
            identifierFromU16(1),
            verifying_share_1,
            comm,
            signatureShareFromHex(v.round2.p1_sig_share),
            &commitment_list,
            group_public_key,
            &msg,
        ));
    }
}

fn vectorVerifyingShares() ![2]frost.VerifyingShare {
    var out: [2]frost.VerifyingShare = undefined;
    for (&out, [_][]const u8{ v.participant_shares.p1, v.participant_shares.p3 }) |*o, hex| {
        const sk = signingShareFromHex(hex).scalar();
        o.* = try frost.Element.fromPoint(try frost.Secp256k1.basePoint.mul(sk.toBytes(.big), .big));
    }
    return out;
}

test "aggregateVerified: the published shares give the published signature" {
    const gpa = std.testing.allocator;
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);
    const shares = [_]frost.SignatureShare{ signatureShareFromHex(v.round2.p1_sig_share), signatureShareFromHex(v.round2.p3_sig_share) };
    const vs = try vectorVerifyingShares();
    var culprit: frost.Identifier = undefined;
    const sig = try frost.aggregateVerified(gpa, &commitment_list, &msg, elementFromHex(v.group.public_key), &shares, &vs, &culprit);
    try std.testing.expectEqualSlices(u8, &hexN(65, v.final_signature), &sig.toBytes());
}

test "aggregateVerified: a corrupted share is named; wrong verifying shares; length mismatch" {
    const gpa = std.testing.allocator;
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);
    const gpk = elementFromHex(v.group.public_key);
    const vs = try vectorVerifyingShares();
    for (0..2) |who| {
        var shares = [_]frost.SignatureShare{ signatureShareFromHex(v.round2.p1_sig_share), signatureShareFromHex(v.round2.p3_sig_share) };
        var b = shares[who].toBytes();
        b[31] ^= 0x01;
        shares[who] = try frost.SignatureShare.fromBytes(b);
        var culprit: frost.Identifier = undefined;
        try std.testing.expectError(error.InvalidSignatureShare, frost.aggregateVerified(gpa, &commitment_list, &msg, gpk, &shares, &vs, &culprit));
        try std.testing.expectEqualSlices(u8, &commitment_list[who].identifier.toBytes(), &culprit.toBytes());
        // A null culprit is allowed.
        try std.testing.expectError(error.InvalidSignatureShare, frost.aggregateVerified(gpa, &commitment_list, &msg, gpk, &shares, &vs, null));
    }
    const good = [_]frost.SignatureShare{ signatureShareFromHex(v.round2.p1_sig_share), signatureShareFromHex(v.round2.p3_sig_share) };
    // Signers handed another group key (here P1's verifying share): each share
    // is consistent with its own verifying share under that key, so every one
    // verifies, but the shares do not interpolate to it: InvalidSignature.
    const other_gpk = vs[0];
    var nonces = [_]frost.SigningNonces{
        .{ .hiding = scalarFromHex(v.round1_p1.hiding_nonce), .binding = scalarFromHex(v.round1_p1.binding_nonce) },
        .{ .hiding = scalarFromHex(v.round1_p3.hiding_nonce), .binding = scalarFromHex(v.round1_p3.binding_nonce) },
    };
    const forged = [_]frost.SignatureShare{
        try frost.round2Sign(gpa, identifierFromU16(1), &signingShareFromHex(v.participant_shares.p1), other_gpk, &nonces[0], &msg, &commitment_list),
        try frost.round2Sign(gpa, identifierFromU16(3), &signingShareFromHex(v.participant_shares.p3), other_gpk, &nonces[1], &msg, &commitment_list),
    };
    try std.testing.expectError(error.InvalidSignature, frost.aggregateVerified(gpa, &commitment_list, &msg, other_gpk, &forged, &vs, null));
    try std.testing.expectError(error.InvalidCommitmentList, frost.aggregateVerified(gpa, &commitment_list, &msg, gpk, good[0..1], &vs, null));
    try std.testing.expectError(error.InvalidCommitmentList, frost.aggregateVerified(gpa, &commitment_list, &msg, gpk, &good, vs[0..1], null));
}

// ── end-to-end (2,3) round trip, FRESH random key material ───────────────
//
// Not a published vector — exercises the full protocol shape
// (keygen → commit → sign → aggregate → verify) with independently
// generated randomness, the way a real deployment would use it.

test "end-to-end (2,3) round trip: keygen -> commit -> sign -> aggregate -> verify" {
    const gpa = std.testing.allocator;

    var prng = std.Random.DefaultPrng.init(0xF20575);
    const random = prng.random();

    var secret_bytes: [32]u8 = undefined;
    random.bytes(&secret_bytes);
    const secret_key = frost.Scalar.fromBytes48(blk: {
        var wide = @as([48]u8, @splat(0));
        wide[16..48].* = secret_bytes;
        break :blk wide;
    }, .big);

    var coeff_bytes: [32]u8 = undefined;
    random.bytes(&coeff_bytes);
    const coefficients = [_]frost.Scalar{frost.Scalar.fromBytes48(blk: {
        var wide = @as([48]u8, @splat(0));
        wide[16..48].* = coeff_bytes;
        break :blk wide;
    }, .big)};

    const keygen = try frost.trustedDealerKeygen(gpa, secret_key, &coefficients, 3, 2);
    defer {
        for (keygen.shares) |*s| s.deinit();
        gpa.free(keygen.shares);
    }
    defer gpa.free(keygen.vss_commitment);

    // Sign with participants 1 and 2 (any 2-of-3 subset works).
    const signer_indices = [_]usize{ 0, 1 };
    var nonces_list: [2]frost.SigningNonces = undefined;
    var commitment_list: [2]frost.SigningCommitments = undefined;
    for (signer_indices, 0..) |idx, slot| {
        var hiding_random: [32]u8 = undefined;
        var binding_random: [32]u8 = undefined;
        random.bytes(&hiding_random);
        random.bytes(&binding_random);
        const share = keygen.shares[idx];
        try frost.generateNonces(&nonces_list[slot], &share.signing_share, &hiding_random, &binding_random);
        const comm = try frost.round1Commit(&nonces_list[slot]);
        commitment_list[slot] = .{ .identifier = share.identifier, .hiding = comm.hiding, .binding = comm.binding };
    }
    frost.sortCommitmentsByIdentifier(&commitment_list);

    const msg = "end-to-end (2,3) test message";
    var sig_shares: [2]frost.SignatureShare = undefined;
    for (signer_indices, 0..) |idx, slot| {
        const share = keygen.shares[idx];
        // Find this signer's nonces (order may have changed under sort).
        var nonces: frost.SigningNonces = undefined;
        for (signer_indices, 0..) |idx2, slot2| {
            if (idx2 == idx) nonces = nonces_list[slot2];
        }
        sig_shares[slot] = try frost.round2Sign(gpa, share.identifier, &share.signing_share, keygen.group_public_key, &nonces, msg, &commitment_list);
    }

    const sig = try frost.aggregate(gpa, &commitment_list, msg, keygen.group_public_key, &sig_shares);
    try std.testing.expect(frost.verify(msg, sig, keygen.group_public_key));
}

// ── fuzz: verify on hostile signature bytes ─────────────────────────────
//
// `verify` is the module's untrusted-input entry point: a coordinator (or
// an attacker) hands out a `Signature` claiming to cover a fixed, known
// `(msg, group_public_key)`, and it must return `false` — never panic,
// never read out of bounds — for any 65 bytes. `group_public_key`/`msg`
// are pinned to the RFC 9591 Appendix E.5 vector; only the signature
// bytes are mutated, starting from the vector's own real published
// `final_signature` and flipping a handful of bytes, so the fuzzer lands
// near the `Element`/`Scalar` canonical-range boundary and the group
// equation rather than being rejected by the first parse check on nearly
// every draw.
/// ⛔ The measurement that made this rewrite necessary: the FIRST draw was
/// `smith.valueRangeAtMost(u8, 0, 6)` and there was no corpus, so `n_flips`
/// was the range MINIMUM — **0** — on every input this target ever ran outside
/// `--fuzz`. It verified the pristine RFC 9591 signature, unmodified, every
/// round. A harness named "never panics on corrupted signature bytes" had
/// never corrupted a byte.
///
/// The perturbation script now comes out of one `smith.slice`, so the byte
/// draw is first and a seed reads against the layout: `[0]` flip count
/// (`b % 41`), then per flip a position octet (`b % 65`) and a replacement
/// octet. `Signature` is `SerializeElement(R)` ‖ `SerializeScalar(z)`, so
/// octets 0..32 are the compressed point and 33..64 the scalar.
///
/// ⚠ The script buffer is 128: the sixteen-flip seed below is 33 octets, and
/// a seed longer than the buffer reads back EMPTY rather than truncated. The
/// same seed in `musig2` was written against a 16-octet buffer first and the
/// guard's `nonempty` count caught it.
const verify_seeds = [_][]const u8{
    // No flips: the pristine signature, which must verify. This is what the
    // target used to do on every single input.
    fuzzSeedLocal(&[_]u8{0}),
    // R's prefix octet replaced by the uncompressed marker: `Element.fromBytes`
    // refuses before `verify` is reached.
    fuzzSeedLocal(&[_]u8{ 1, 0, 0x04 }),
    // z >= n: the scalar's top sixteen octets forced to 0xFF, which is above
    // secp256k1's `n` because `n[15]` is 0xFE. `Scalar.fromBytes` refuses.
    // ⛔ This costs SIXTEEN flips, and the old draw's cap was six. `n` is
    // `FFFFFFFF...FFFFFFFE BAAEDCE6...` — fifteen leading 0xFF octets — so no
    // edit of six octets can raise a 32-octet scalar above it. The
    // canonical-range boundary the harness's own comment names was
    // unreachable at any flip count it could draw, even with a working draw.
    fuzzSeedLocal(&[_]u8{ 16, 33, 0xff, 34, 0xff, 35, 0xff, 36, 0xff, 37, 0xff, 38, 0xff, 39, 0xff, 40, 0xff, 41, 0xff, 42, 0xff, 43, 0xff, 44, 0xff, 45, 0xff, 46, 0xff, 47, 0xff, 48, 0xff }),
    // z's LAST octet flipped to 0x01: still canonical, so this parses and the
    // group equation is what has to reject it. The path the old harness could
    // never reach.
    fuzzSeedLocal(&[_]u8{ 1, 64, 0x01 }),
    // One octet inside R's x-coordinate: parses when the value lands on the
    // curve, and then fails the equation.
    fuzzSeedLocal(&[_]u8{ 1, 16, 0x5a }),
    // Six flips spread over both halves — the top of the OLD draw's range.
    fuzzSeedLocal(&[_]u8{ 6, 0, 0x02, 8, 0x11, 32, 0x22, 40, 0x33, 55, 0x44, 64, 0x55 }),
    // An all-zero z (a valid scalar encoding, an invalid signature).
    fuzzSeedLocal(&[_]u8{ 4, 33, 0, 44, 0, 55, 0, 64, 0 }),
    // The empty script: zero flips again, the collapsed harness exactly.
    fuzzSeedLocal(""),
};

const fz = @import("fuzz_test.zig");
const testkit = @import("testkit");
const VerifyMark = fz.Marker(enum { pristine_verified, refused_at_parse, parsed_rejected });
const WireMark = fz.Marker(enum { element_ok, element_refused, signature_ok, signature_refused, scalar_ok, scalar_refused, identifier_ok, identifier_refused });
const ProtoMark = fz.Marker(enum { genuine_accepted, flipped_sig_rejected, bad_share_detected, bad_share_aggregate_rejected, good_share_verified, other_message_rejected, other_quorum });

fn fuzzVerifySmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzVerify(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzVerify(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    // ⚠ The FIRST draw is a byte draw. See `verify_seeds`. Under the driver's
    // `Rng`, half the scripts are a seed with 0-3 octets damaged.
    var script: [128]u8 = undefined;
    const script_len: usize = fz.drawInput(S, src, &script, &verify_seeds);
    var cur: FuzzCursor = .{ .bytes = script[0..script_len] };

    const group_public_key = elementFromHex(v.group.public_key);
    const msg = hexN(4, v.group.message);

    const pristine = hexN(65, v.final_signature);
    var bytes = pristine;
    const n_flips = cur.ranged(0, 40);
    var i: u32 = 0;
    while (i < n_flips) : (i += 1) {
        const pos = cur.ranged(0, bytes.len - 1);
        bytes[pos] = cur.byte();
    }

    const sig = frost.Signature.fromBytes(bytes) catch {
        VerifyMark.mark(.refused_at_parse);
        return;
    };
    const ok = frost.verify(&msg, sig, group_public_key);
    // The oracle: the published signature verifies, and no other 65 octets do.
    if (std.mem.eql(u8, &bytes, &pristine)) {
        if (!ok) return error.PublishedSignatureRefused;
        VerifyMark.mark(.pristine_verified);
    } else {
        if (ok) return error.DamagedSignatureAccepted;
        VerifyMark.mark(.parsed_rejected);
    }
}

test "fuzz: verify never panics on corrupted signature bytes" {
    try std.testing.fuzz({}, fuzzVerifySmith, .{ .corpus = &verify_seeds });
}

test "fuzz driver: FROST_FUZZ (verify)" {
    try fz.fuzz_driver.run(fuzzVerify, .{ .prefix = "FROST_FUZZ", .name = "frost-verify" });
}

test "fuzz harness: verify, 400 seeds, reaches every outcome" {
    try VerifyMark.reach(fuzzVerify, "frost-verify", 400);
}

test "fuzz driver: FROST_FUZZ (wire)" {
    try fz.fuzz_driver.run(fuzzWire, .{ .prefix = "FROST_FUZZ", .name = "frost-wire" });
}

test "fuzz harness: wire, 300 seeds, reaches every outcome" {
    try WireMark.reach(fuzzWire, "frost-wire", 300);
}

test "fuzz: wire decoders reject what is not canonical and re-encode what they accept" {
    try std.testing.fuzz({}, fuzzWireSmith, .{});
}

fn fuzzWireSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzWire(testkit.fuzz.ScriptSource, &src, std.testing.allocator);
}

/// The byte-level decoders a participant's message passes through:
/// `Element.fromBytes`, `Signature.fromBytes`, the scalar wire types and
/// `Identifier.fromBytes`. Inputs are a published element/scalar with 0-3
/// octets damaged (uniform bytes are rarely on the curve), and plain random
/// bytes. What a decoder accepts re-encodes to the same octets.
fn fuzzWire(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    var e: [33]u8 = hexN(33, v.group.public_key);
    var sg: [65]u8 = hexN(65, v.final_signature);
    var sc: [32]u8 = hexN(32, v.group.secret_key);
    if (src.value(bool)) {
        var tmp: [65]u8 = undefined;
        const n1 = fz.damage(src, &tmp, &e);
        @memcpy(e[0..n1], tmp[0..n1]);
        const n2 = fz.damage(src, &tmp, &sg);
        @memcpy(sg[0..n2], tmp[0..n2]);
        const n3 = fz.damage(src, &tmp, &sc);
        @memcpy(sc[0..n3], tmp[0..n3]);
    } else {
        src.bytes(&e);
        src.bytes(&sg);
        src.bytes(&sc);
        // At or above the group order n (its top fifteen octets are 0xFF): not a scalar.
        if (src.value(bool)) @memset(sc[0..16], 0xff);
    }
    if (frost.Element.fromBytes(e)) |el| {
        if (!std.mem.eql(u8, &el.toBytes(), &e)) return error.NonCanonicalElementAccepted;
        WireMark.mark(.element_ok);
    } else |_| WireMark.mark(.element_refused);
    if (frost.Signature.fromBytes(sg)) |sig| {
        if (!std.mem.eql(u8, &sig.toBytes(), &sg)) return error.NonCanonicalSignatureAccepted;
        WireMark.mark(.signature_ok);
    } else |_| WireMark.mark(.signature_refused);
    if (frost.SigningShare.fromBytes(sc)) |sh| {
        var share = sh;
        defer share.deinit();
        if (!std.mem.eql(u8, &share.toBytes(), &sc)) return error.NonCanonicalScalarAccepted;
        WireMark.mark(.scalar_ok);
    } else |_| WireMark.mark(.scalar_refused);
    if (frost.Identifier.fromBytes(sc)) |id| {
        if (!std.mem.eql(u8, &id.toBytes(), &sc)) return error.NonCanonicalIdentifierAccepted;
        WireMark.mark(.identifier_ok);
    } else |_| WireMark.mark(.identifier_refused);
}

test "fuzz driver: FROST_FUZZ (protocol)" {
    // A run is key generation, two to four signers' two rounds, an aggregation
    // and up to nine verifications (scalar multiplications each).
    try fz.fuzz_driver.run(fuzzProtocol, .{ .prefix = "FROST_FUZZ", .name = "frost-protocol", .scale = 200 });
}

test "fuzz harness: protocol, 60 seeds, reaches every outcome" {
    try ProtoMark.reach(fuzzProtocol, "frost-protocol", 60);
}

test "fuzz: a (t,n) signing round trip is accepted; damaged signatures and shares are not" {
    try std.testing.fuzz({}, fuzzProtocolSmith, .{});
}

fn fuzzProtocolSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzProtocol(testkit.fuzz.ScriptSource, &src, std.testing.allocator);
}

fn drawScalar(comptime S: type, src: *S) frost.Scalar {
    var wide = @as([48]u8, @splat(0));
    src.bytes(wide[16..48]);
    return frost.Scalar.fromBytes48(wide, .big);
}

/// The genuine round trip over fresh key material and a drawn quorum, then the
/// damage a hostile participant or network can do: a signature with one flipped
/// bit, a signature share with one flipped bit (`verifySignatureShare` names the
/// cheater; an `aggregate` over it yields a signature `verify` refuses), a
/// different message.
fn fuzzProtocol(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const max: u16 = src.valueRangeAtMost(u8, 2, 5);
    const min: u16 = src.valueRangeAtMost(u8, 2, @intCast(max));
    const secret = drawScalar(S, src);
    var coeffs: [4]frost.Scalar = undefined;
    for (coeffs[0 .. min - 1]) |*c| c.* = drawScalar(S, src);
    const kg = frost.trustedDealerKeygen(gpa, secret, coeffs[0 .. min - 1], max, min) catch return;
    defer {
        for (kg.shares) |*s| s.deinit();
        gpa.free(kg.shares);
        gpa.free(kg.vss_commitment);
    }

    // A quorum of `min` distinct participants.
    var picked: [5]usize = undefined;
    var used = @as([5]bool, @splat(false));
    for (picked[0..min]) |*p| {
        var idx = src.index(max);
        while (used[idx]) idx = (idx + 1) % max;
        used[idx] = true;
        p.* = idx;
    }
    var nonces: [5]frost.SigningNonces = undefined;
    var comms: [5]frost.SigningCommitments = undefined;
    var pairs: [5]frost.NonceCommitmentPair = undefined;
    for (picked[0..min], 0..) |idx, k| {
        var hr: [32]u8 = undefined;
        var br: [32]u8 = undefined;
        src.bytes(&hr);
        src.bytes(&br);
        hr[0] |= 1; // all zero is refused, and is what an exhausted corpus input gives
        br[0] |= 1;
        try frost.generateNonces(&nonces[k], &kg.shares[idx].signing_share, &hr, &br);
        pairs[k] = try frost.round1Commit(&nonces[k]);
        comms[k] = .{ .identifier = kg.shares[idx].identifier, .hiding = pairs[k].hiding, .binding = pairs[k].binding };
    }
    // Sort the commitments, keeping each signer's nonces and pair beside them.
    var order: [5]usize = .{ 0, 1, 2, 3, 4 };
    std.mem.sort(usize, order[0..min], &comms, struct {
        fn lt(c: *[5]frost.SigningCommitments, a: usize, b: usize) bool {
            return std.mem.order(u8, &c[a].identifier.toBytes(), &c[b].identifier.toBytes()) == .lt;
        }
    }.lt);
    var sorted: [5]frost.SigningCommitments = undefined;
    for (order[0..min], 0..) |o, k| sorted[k] = comms[o];

    var msg_buf: [24]u8 = undefined;
    const msg_len = src.valueRangeAtMost(u8, 0, msg_buf.len);
    src.bytes(&msg_buf);
    const msg = msg_buf[0..msg_len];

    var shares: [5]frost.SignatureShare = undefined;
    for (order[0..min], 0..) |o, k| {
        const idx = picked[o];
        shares[k] = try frost.round2Sign(gpa, kg.shares[idx].identifier, &kg.shares[idx].signing_share, kg.group_public_key, &nonces[o], msg, sorted[0..min]);
    }
    const sig = try frost.aggregate(gpa, sorted[0..min], msg, kg.group_public_key, shares[0..min]);
    if (!frost.verify(msg, sig, kg.group_public_key)) return error.GenuineSignatureRefused;
    ProtoMark.mark(.genuine_accepted);
    if (min != max) ProtoMark.mark(.other_quorum);

    // One flipped bit of the signature.
    var sb = sig.toBytes();
    sb[src.index(sb.len)] ^= @as(u8, 1) << @intCast(src.valueRangeAtMost(u8, 0, 7));
    if (frost.Signature.fromBytes(sb)) |bent| {
        if (frost.verify(msg, bent, kg.group_public_key)) return error.FlippedSignatureAccepted;
    } else |_| {}
    ProtoMark.mark(.flipped_sig_rejected);

    // Another message.
    if (frost.verify("a different message", sig, kg.group_public_key)) return error.SignatureAcceptedForOtherMessage;
    ProtoMark.mark(.other_message_rejected);

    // A share with one flipped bit: named by verifySignatureShare, and an
    // aggregate over it is no valid signature. The honest share verifies.
    const who = src.index(min);
    const o = order[who];
    const vs = frost.VerifyingShare.fromPoint(try @import("k256").Secp256k1.combMulBase(kg.shares[picked[o]].signing_share.toBytes(), .big)) catch return;
    if (!(try frost.verifySignatureShare(gpa, kg.shares[picked[o]].identifier, vs, pairs[o], shares[who], sorted[0..min], kg.group_public_key, msg))) return error.HonestShareRefused;
    ProtoMark.mark(.good_share_verified);
    var shb = shares[who].toBytes();
    shb[src.index(32)] ^= @as(u8, 1) << @intCast(src.valueRangeAtMost(u8, 0, 7));
    if (frost.SignatureShare.fromBytes(shb)) |bad| {
        if (try frost.verifySignatureShare(gpa, kg.shares[picked[o]].identifier, vs, pairs[o], bad, sorted[0..min], kg.group_public_key, msg)) return error.BadShareAccepted;
        ProtoMark.mark(.bad_share_detected);
        var tampered = shares;
        tampered[who] = bad;
        if (frost.aggregate(gpa, sorted[0..min], msg, kg.group_public_key, tampered[0..min])) |agg| {
            if (frost.verify(msg, agg, kg.group_public_key)) return error.AggregateOverBadShareAccepted;
        } else |_| {}
        ProtoMark.mark(.bad_share_aggregate_rejected);
    } else |_| {}
}

test "corpus: the verify seeds actually corrupt the signature, and the counts are pinned" {
    var nonempty: usize = 0;
    var flips_total: usize = 0;
    var parsed: usize = 0;
    var verified: usize = 0;
    const group_public_key = elementFromHex(v.group.public_key);
    const msg = hexN(4, v.group.message);
    for (verify_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [128]u8 = undefined;
        const script_len: usize = smith.slice(&script);
        if (script_len != 0) nonempty += 1;
        var cur: FuzzCursor = .{ .bytes = script[0..script_len] };
        var bytes = hexN(65, v.final_signature);
        const n_flips = cur.ranged(0, 40);
        flips_total += n_flips;
        var i: u32 = 0;
        while (i < n_flips) : (i += 1) {
            const pos = cur.ranged(0, bytes.len - 1);
            bytes[pos] = cur.byte();
        }
        const sig = frost.Signature.fromBytes(bytes) catch continue;
        parsed += 1;
        if (frost.verify(&msg, sig, group_public_key)) verified += 1;
    }
    try std.testing.expectEqual(verify_seeds.len - 1, nonempty); // all but the empty script
    // ⛔ `flips_total` is the number the collapsed draw could not produce: it
    // was **0** for every input this target had ever run. `parsed > verified`
    // is the other half — a corrupted signature that gets past `fromBytes` and
    // is refused by the group equation, the path the harness exists for.
    try std.testing.expectEqual(@as(usize, 29), flips_total);
    try std.testing.expectEqual(@as(usize, 6), parsed);
    try std.testing.expectEqual(@as(usize, 2), verified);
    // The two no-flip scripts (the explicit one and the empty one) are the
    // only inputs that verify. Everything else that parsed — five corrupted
    // signatures — reached `verify` and was refused by the group equation,
    // which is the path this harness exists for and had never taken.
}

/// ⛔ A LOCAL COPY of `testkit.fuzz.seed`, and it has to be one. Enrolling this
/// module in `test_deps` puts it into `zig build check-testonly`, whose probe
/// imports the PUBLISHED module and references every declaration three levels
/// deep. That reaches `std.crypto.pcurves`'s secp256k1 scalar `sqrt`, which is a
/// `@compileError("unimplemented")` because the group order is 1 mod 4 — so the
/// probe cannot compile, through no fault of this module. Two of this
/// repository's own gates contradict each other for any module with a
/// declaration that refuses to be referenced outside a test build.
///
/// The anchor test below is what stops this copy drifting from
/// `modules/testkit/src/fuzz.zig`: it drives the real `std.testing.Smith` over
/// what this produces, exactly as testkit's own tests do.
fn fuzzSeedLocal(comptime frame: []const u8) []const u8 {
    return &struct {
        const bytes = std.mem.toBytes(@as(u32, @intCast(frame.len))) ++ frame[0..frame.len].*;
    }.bytes;
}

test "the local seed helper produces what Smith.slice reads back" {
    const s = fuzzSeedLocal("abcdef");
    var smith: std.testing.Smith = .{ .in = s };
    var buf: [32]u8 = undefined;
    const n = smith.slice(&buf);
    try std.testing.expectEqualStrings("abcdef", buf[0..n]);
}

/// ⛔ A LOCAL COPY of `testkit.fuzz.Cursor`, for the same reason as the seed
/// helper above: this module cannot join `test_deps` without putting itself into
/// `check-testonly`, whose probe reaches `std.crypto.pcurves`'s secp256k1 scalar
/// `sqrt` — a `@compileError` because the group order is 1 mod 4.
const FuzzCursor = struct {
    bytes: []const u8,
    at: usize = 0,

    fn byte(self: *FuzzCursor) u8 {
        if (self.bytes.len == 0) return 0;
        const b = self.bytes[self.at % self.bytes.len];
        self.at += 1;
        return b;
    }

    /// Two octets, big-endian, so a seed written as hex reads in the order it
    /// is spelled.
    fn word(self: *FuzzCursor) u16 {
        const hi: u16 = self.byte();
        const lo: u16 = self.byte();
        return (hi << 8) | lo;
    }

    /// `at_least`..`at_most` inclusive. `u32` arithmetic throughout, because
    /// `at_most - at_least + 1` overflows a `u8` at the full-width span.
    fn ranged(self: *FuzzCursor, at_least: u32, at_most: u32) u32 {
        std.debug.assert(at_least <= at_most);
        return at_least + @as(u32, self.byte()) % (at_most - at_least + 1);
    }
};

test "the local cursor matches testkit's: it cycles, and ranged stays in range" {
    var c: FuzzCursor = .{ .bytes = &[_]u8{ 0xAB, 0xCD } };
    try std.testing.expectEqual(@as(u16, 0xABCD), c.word());
    try std.testing.expectEqual(@as(u8, 0xAB), c.byte()); // wraps
    var empty: FuzzCursor = .{ .bytes = &[_]u8{} };
    try std.testing.expectEqual(@as(u8, 0), empty.byte());
    var r: FuzzCursor = .{ .bytes = &[_]u8{0xFF} };
    try std.testing.expectEqual(@as(u32, 3), r.ranged(3, 3));
}

// ── delta mutation run 2026-11-25 ───────────────────────────────────────────

test "mutation 2026-11-25: a comm_i that differs from identifier's entry in only the hiding or only the binding commitment is InvalidCommitmentList" {
    const gpa = std.testing.allocator;
    const group_public_key = elementFromHex(v.group.public_key);
    const commitment_list = vectorCommitmentList();
    const msg = hexN(4, v.group.message);
    const p1_scalar = signingShareFromHex(v.participant_shares.p1).scalar();
    const verifying_share_1 = try frost.Element.fromPoint(try frost.Secp256k1.basePoint.mul(p1_scalar.toBytes(.big), .big));
    const h1 = elementFromHex(v.round1_p1.hiding_nonce_commitment);
    const b1 = elementFromHex(v.round1_p1.binding_nonce_commitment);
    const h3 = elementFromHex(v.round1_p3.hiding_nonce_commitment);
    const b3 = elementFromHex(v.round1_p3.binding_nonce_commitment);
    const half_wrong = [_]frost.NonceCommitmentPair{
        .{ .hiding = h3, .binding = b1 },
        .{ .hiding = h1, .binding = b3 },
    };
    for (half_wrong) |comm| {
        try std.testing.expectError(error.InvalidCommitmentList, frost.verifySignatureShare(
            gpa,
            identifierFromU16(1),
            verifying_share_1,
            comm,
            signatureShareFromHex(v.round2.p1_sig_share),
            &commitment_list,
            group_public_key,
            &msg,
        ));
    }
}

test "mutation 2026-11-25: vssVerify is false for a malformed commitment element at any position and for a zero identifier" {
    const gpa = std.testing.allocator;
    const secret_key = scalarFromHex(v.group.secret_key);
    const coefficients = [_]frost.Scalar{scalarFromHex(v.group.coefficient_1)};
    const dealt = try frost.trustedDealerKeygen(gpa, secret_key, &coefficients, 3, 2);
    defer gpa.free(dealt.shares);
    defer gpa.free(dealt.vss_commitment);
    const sh: frost.ParticipantShare = .{ .identifier = identifierFromU16(2), .signing_share = signingShareFromHex(v.participant_shares.p2) };
    try std.testing.expect(try frost.vssVerify(&sh, dealt.vss_commitment));
    const junk: frost.Element = .{ .bytes = @splat(0) };
    const last_bad = [_]frost.Element{ dealt.vss_commitment[0], junk };
    const first_bad = [_]frost.Element{ junk, dealt.vss_commitment[1] };
    try std.testing.expect(!(try frost.vssVerify(&sh, &last_bad)));
    try std.testing.expect(!(try frost.vssVerify(&sh, &first_bad)));
    // identifier 0 is no evaluation point (a NonZeroScalar): never verifies.
    var zero_id = sh;
    zero_id.identifier = .{ .bytes = @splat(0) };
    try std.testing.expect(!(try frost.vssVerify(&zero_id, dealt.vss_commitment)));
}

/// n, the order of the secp256k1 group, big-endian.
const order_be = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

test "sweep: round2Sign consumes its nonces on success and on every error, and a second call is refused" {
    const gpa = std.testing.allocator;
    const gpk = elementFromHex(v.group.public_key);
    const msg = hexN(4, v.group.message);
    const sk = signingShareFromHex(v.participant_shares.p1);
    const list = vectorCommitmentList();
    const pair: frost.SigningNonces = .{
        .hiding = scalarFromHex(v.round1_p1.hiding_nonce),
        .binding = scalarFromHex(v.round1_p1.binding_nonce),
    };
    const id = identifierFromU16(1);

    var n = pair;
    const share = try frost.round2Sign(gpa, id, &sk, gpk, &n, &msg, &list);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round2.p1_sig_share), &share.toBytes());
    try std.testing.expect(n.hiding.isZero() and n.binding.isZero());
    // The same variable, another message: this share is the one that starts to
    // give the signing share away.
    try std.testing.expectError(error.InvalidNonce, frost.round2Sign(gpa, id, &sk, gpk, &n, "another message", &list));

    // Refused calls consume the pair as well.
    var swapped = list;
    swapped[0].hiding = swapped[1].hiding;
    n = pair;
    try std.testing.expectError(error.IncorrectCommitment, frost.round2Sign(gpa, id, &sk, gpk, &n, &msg, &swapped));
    try std.testing.expect(n.hiding.isZero() and n.binding.isZero());
    try std.testing.expectError(error.InvalidNonce, frost.round2Sign(gpa, id, &sk, gpk, &n, &msg, &list));
    n = pair;
    try std.testing.expectError(error.InvalidCommitmentList, frost.round2Sign(gpa, identifierFromU16(2), &sk, gpk, &n, &msg, &list));
    try std.testing.expect(n.hiding.isZero() and n.binding.isZero());
    n = pair;
    try std.testing.expectError(error.OutOfMemory, frost.round2Sign(std.testing.failing_allocator, id, &sk, gpk, &n, &msg, &list));
    try std.testing.expect(n.hiding.isZero() and n.binding.isZero());
}

test "sweep: three shares under one nonce pair give away the signing share (why the pair is consumed)" {
    // z_j = d + e*rho_j + S*c_j with S = lambda*sk_i: three equations in d, e
    // and S. The copies below are what the API cannot prevent.
    const gpa = std.testing.allocator;
    const S = frost.Scalar;
    const gpk = elementFromHex(v.group.public_key);
    const sk = signingShareFromHex(v.participant_shares.p1);
    const list = vectorCommitmentList();
    const id = identifierFromU16(1);
    var z: [3]S = undefined;
    var rho: [3]S = undefined;
    var c: [3]S = undefined;
    for ([_][]const u8{ "one", "two", "three" }, 0..) |m, j| {
        var copy: frost.SigningNonces = .{
            .hiding = scalarFromHex(v.round1_p1.hiding_nonce),
            .binding = scalarFromHex(v.round1_p1.binding_nonce),
        };
        z[j] = (try frost.round2Sign(gpa, id, &sk, gpk, &copy, m, &list)).scalar();
        // Everything below is public.
        const factors = try frost.computeBindingFactors(gpa, gpk, &list, m);
        defer gpa.free(factors);
        rho[j] = try frost.bindingFactorForParticipant(factors, id);
        c[j] = frost.computeChallenge(try frost.computeGroupCommitment(&list, factors), gpk, m);
    }
    const r1 = rho[0].sub(rho[1]);
    const r2 = rho[0].sub(rho[2]);
    const num = z[0].sub(z[1]).mul(r2).sub(z[0].sub(z[2]).mul(r1));
    const den = c[0].sub(c[1]).mul(r2).sub(c[0].sub(c[2]).mul(r1));
    const lambda = try frost.deriveInterpolatingValue(&.{ list[0].identifier, list[1].identifier }, id);
    const recovered = num.mul(den.invert()).mul(lambda.invert());
    try std.testing.expectEqualSlices(u8, &sk.bytes, &recovered.toBytes(.big));
}

test "sweep: trustedDealerKeygen deals to 65535 participants" {
    const gpa = std.testing.allocator;
    const secret = scalarFromHex(v.group.secret_key);
    const coeffs = [_]frost.Scalar{scalarFromHex(v.group.secret_key).add(frost.Scalar.one)};
    const dealt = try frost.trustedDealerKeygen(gpa, secret, &coeffs, 65535, 2);
    defer gpa.free(dealt.shares);
    defer gpa.free(dealt.vss_commitment);
    try std.testing.expectEqual(@as(usize, 65535), dealt.shares.len);
    const last = &dealt.shares[65534];
    try std.testing.expectEqual(identifierFromU16(65535), last.identifier);
    try std.testing.expect(try frost.vssVerify(last, dealt.vss_commitment));
    const s = try frost.secretShareCombine(&.{ dealt.shares[0], last.* });
    try std.testing.expectEqualSlices(u8, &secret.toBytes(.big), &s.toBytes(.big));
}

test "sweep: a hand-built identifier that is zero or not canonical is an error everywhere it is evaluated" {
    const one = identifierFromU16(1);
    for ([_][32]u8{ @splat(0), hexN(32, order_be), @splat(0xff) }) |bytes| {
        const bad: frost.Identifier = .{ .bytes = bytes };
        try std.testing.expectError(error.InvalidIdentifier, bad.scalar());
        try std.testing.expectError(error.InvalidIdentifier, frost.deriveInterpolatingValue(&.{ one, bad }, one));
        try std.testing.expectError(error.InvalidIdentifier, frost.deriveInterpolatingValue(&.{ one, bad }, bad));
        const y = signingShareFromHex(v.participant_shares.p1);
        const good: frost.ParticipantShare = .{ .identifier = one, .signing_share = y };
        const wrong: frost.ParticipantShare = .{ .identifier = bad, .signing_share = y };
        try std.testing.expectError(error.InvalidParameters, frost.secretShareCombine(&.{ good, wrong }));
        try std.testing.expectError(error.InvalidParameters, frost.secretShareCombine(&.{ wrong, good }));
        try std.testing.expect(!try frost.vssVerify(&wrong, &.{ elementFromHex(v.group.public_key), elementFromHex(v.group.public_key) }));
        // A constant polynomial has the same value at every x, so only the identifier check can say no here.
        const shares = try vectorVerifyingShares();
        try std.testing.expect(try frost.vssVerify(&good, &.{shares[0]}));
        try std.testing.expect(!try frost.vssVerify(&wrong, &.{shares[0]}));
    }
}

test "sweep: a hand-built share at or above the group order counts as its residue" {
    const gpa = std.testing.allocator;
    const n = std.mem.readInt(u256, &hexN(32, order_be), .big);
    const max = std.math.maxInt(u256);
    for ([_][2]u256{ .{ 0, 0 }, .{ n - 1, n - 1 }, .{ n, 0 }, .{ n + 5, 5 }, .{ max, max - n } }) |case| {
        var bytes: [32]u8 = undefined;
        std.mem.writeInt(u256, &bytes, case[0], .big);
        var want: [32]u8 = undefined;
        std.mem.writeInt(u256, &want, case[1], .big);
        try std.testing.expectEqualSlices(u8, &want, &(frost.SignatureShare{ .bytes = bytes }).scalar().toBytes(.big));
        try std.testing.expectEqualSlices(u8, &want, &(frost.SigningShare{ .bytes = bytes }).scalar().toBytes(.big));
    }
    // `aggregate` over such shares: a canonical z, whatever the inputs were.
    const list = vectorCommitmentList();
    const shares: [2]frost.SignatureShare = .{ .{ .bytes = @splat(0xff) }, .{ .bytes = @splat(0xff) } };
    const sig = try frost.aggregate(gpa, &list, "m", elementFromHex(v.group.public_key), &shares);
    _ = try sig.zScalar();
    try std.testing.expect(!frost.verify("m", sig, elementFromHex(v.group.public_key)));
}

test "sweep: Signature.zScalar refuses a hand-built z at or above the group order" {
    const r = elementFromHex(v.group.public_key);
    for ([_][32]u8{ hexN(32, order_be), @splat(0xff) }) |z| {
        try std.testing.expectError(error.InvalidSignature, (frost.Signature{ .r = r, .z = z }).zScalar());
    }
    try std.testing.expect((try (frost.Signature{ .r = r, .z = @splat(0) }).zScalar()).isZero());
}

test "sweep: generateNonces consumes its randomness, and a buffer that was not refilled is refused" {
    const sk = signingShareFromHex(v.participant_shares.p1);
    const hr0 = hexN(32, v.round1_p1.hiding_nonce_randomness);
    const br0 = hexN(32, v.round1_p1.binding_nonce_randomness);
    const zero: [32]u8 = @splat(0);
    var hr = hr0;
    var br = br0;
    var n: frost.SigningNonces = undefined;
    try frost.generateNonces(&n, &sk, &hr, &br);
    try std.testing.expectEqualSlices(u8, &hexN(32, v.round1_p1.hiding_nonce), &n.hiding.toBytes(.big));
    try std.testing.expectEqualSlices(u8, &zero, &hr);
    try std.testing.expectEqualSlices(u8, &zero, &br);
    try std.testing.expectError(error.InvalidNonce, frost.generateNonces(&n, &sk, &hr, &br));
    // The refused call leaves no pair behind, not even the previous one.
    try std.testing.expect(n.hiding.isZero() and n.binding.isZero());

    // One of the two is enough to refuse, and the other is consumed too.
    hr = hr0;
    try std.testing.expectError(error.InvalidNonce, frost.generateNonces(&n, &sk, &hr, &br));
    try std.testing.expectEqualSlices(u8, &zero, &hr);
    br = br0;
    try std.testing.expectError(error.InvalidNonce, frost.generateNonces(&n, &sk, &hr, &br));
    try std.testing.expectEqualSlices(u8, &zero, &br);

    // One set bit anywhere is a value, not "zero".
    for (0..32) |i| {
        hr = zero;
        br = zero;
        hr[i] = 0x80;
        br[31 - i] = 0x01;
        try frost.generateNonces(&n, &sk, &hr, &br);
        try std.testing.expect(!n.hiding.isZero() and !n.binding.isZero());
    }
}

test "a commitment list that is not strictly ascending, or with another number of shares, is refused" {
    // 2026-12-23. RFC 9591 section 4.3: "This list MUST be sorted in ascending order by identifier."
    const a = std.testing.allocator;
    const list = vectorCommitmentList();
    const shares = [_]frost.SignatureShare{ .{ .bytes = @splat(1) }, .{ .bytes = @splat(2) } };
    const key: frost.GroupPublicKey = list[0].hiding; // any point: refused before it matters
    _ = try frost.aggregate(a, &list, "m", key, &shares);
    try std.testing.expectError(error.InvalidCommitmentList, frost.aggregate(a, &list, "m", key, shares[0..1]));
    try std.testing.expectError(error.InvalidCommitmentList, frost.aggregate(a, list[0..1], "m", key, &shares));

    const swapped = [_]frost.SigningCommitments{ list[1], list[0] };
    const twice = [_]frost.SigningCommitments{ list[0], list[0] };
    for ([_][]const frost.SigningCommitments{ &swapped, &twice }) |bad| {
        try std.testing.expectError(error.InvalidCommitmentList, frost.aggregate(a, bad, "m", key, &shares));
        const pair: frost.NonceCommitmentPair = .{ .hiding = list[0].hiding, .binding = list[0].binding };
        try std.testing.expectError(error.InvalidCommitmentList, frost.verifySignatureShare(a, list[0].identifier, list[0].hiding, pair, shares[0], bad, key, "m"));
        var nonces: frost.SigningNonces = undefined;
        var h: [32]u8 = @splat(3);
        var b: [32]u8 = @splat(4);
        var share_bytes: [32]u8 = @splat(0);
        share_bytes[31] = 5;
        const share = frost.SigningShare.fromScalar(frost.Scalar.fromBytes(share_bytes, .big) catch unreachable);
        try frost.generateNonces(&nonces, &share, &h, &b);
        const mine = try frost.round1Commit(&nonces);
        var own = [_]frost.SigningCommitments{ bad[0], bad[1] };
        own[0].hiding = mine.hiding;
        own[0].binding = mine.binding;
        try std.testing.expectError(error.InvalidCommitmentList, frost.round2Sign(a, own[0].identifier, &share, key, &nonces, "m", &own));
    }
}
