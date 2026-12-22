// SPDX-License-Identifier: MIT
//! `Protocol(profile)`: the default profile agrees with the module's own
//! `initiate`/`respond` (same derivation code, so SK and AD are byte-identical);
//! the OMEMO 2 profile (Ed25519 identity on the wire, mandatory one-time prekey,
//! info "OMEMO X3DH") agrees with itself, refuses what XEP-0384 4.2 says to refuse,
//! and matches a hand-derived key schedule.

const std = @import("std");
const x3dh = @import("x3dh.zig");
const xeddsa = @import("xeddsa");
const shim = @import("test_shim.zig");
const X25519 = std.crypto.dh.X25519;
const Ed25519 = std.crypto.sign.Ed25519;

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(std.testing.allocator, .{});
}

test "default profile: Protocol(default_profile).respond lands on the SK/AD of initiate" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const P = x3dh.Protocol(x3dh.default_profile);
    try std.testing.expectEqualStrings(x3dh.x3dh_info, x3dh.default_profile.info);
    try std.testing.expect(!x3dh.default_profile.require_one_time_prekey);

    const alice_ik = X25519.KeyPair.generate(io);
    const bob_ik = X25519.KeyPair.generate(io);
    const bob_spk = shim.x3dh.generateSignedPreKey(bob_ik, 3, @splat(7), io);
    const bob_opk: x3dh.OneTimePreKey = .{ .key_pair = X25519.KeyPair.generate(io), .id = 9 };
    const bundle: x3dh.PreKeyBundle = .{
        .identity_key = bob_ik.public_key,
        .signed_prekey = bob_spk.key_pair.public_key,
        .signed_prekey_id = 3,
        .signed_prekey_signature = bob_spk.signature,
        .one_time_prekey = bob_opk.key_pair.public_key,
        .one_time_prekey_id = 9,
    };
    // The module's own initiator ...
    const out = try shim.x3dh.initiate(std.testing.allocator, alice_ik, bundle, "x", io);
    defer out.message.deinit(std.testing.allocator);
    // ... answered by the profile responder (no sealed message involved).
    const bob = P.Identity.fromX25519(bob_ik);
    var agreement: x3dh.Agreement = undefined;
    try P.respond(&bob, &bob_spk, &bob_opk, out.message.identity_key, out.message.ephemeral_key, &agreement);
    try std.testing.expectEqualSlices(u8, &out.agreement.shared_secret, &agreement.shared_secret);
    try std.testing.expectEqualSlices(u8, &out.agreement.associated_data, &agreement.associated_data);

    // And the profile initiator against the module's own responder.
    const alice = P.Identity.fromX25519(alice_ik);
    var raw: x3dh.RawAgreement = undefined;
    try P.initiate(&alice, bundle, io, &raw);
    var agreement2: x3dh.Agreement = undefined;
    try P.respond(&bob, &bob_spk, &bob_opk, alice_ik.public_key, raw.ephemeral_key, &agreement2);
    try std.testing.expectEqualSlices(u8, &raw.agreement.shared_secret, &agreement2.shared_secret);
}

test "OMEMO profile: Ed25519 identities agree, AD = Ed25519(IK_A) || Ed25519(IK_B)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const P = x3dh.Protocol(x3dh.omemo_profile);
    const alice = try P.Identity.fromSeed(@splat(0x11));
    const bob = try P.Identity.fromSeed(@splat(0x22));
    var spk: x3dh.SignedPreKey = undefined;
    try P.generateSignedPreKey(&bob, 5, @splat(0), io, &spk);
    const opk: x3dh.OneTimePreKey = .{ .key_pair = X25519.KeyPair.generate(io), .id = 77 };
    const bundle: x3dh.PreKeyBundle = .{
        .identity_key = bob.wire_public,
        .signed_prekey = spk.key_pair.public_key,
        .signed_prekey_id = 5,
        .signed_prekey_signature = spk.signature,
        .one_time_prekey = opk.key_pair.public_key,
        .one_time_prekey_id = 77,
    };
    // The signature is a plain RFC 8032 signature over the 32 raw prekey bytes.
    try Ed25519.Signature.fromBytes(spk.signature).verify(&spk.key_pair.public_key, try Ed25519.PublicKey.fromBytes(bob.wire_public));

    var raw: x3dh.RawAgreement = undefined;
    try P.initiate(&alice, bundle, io, &raw);
    var agreement: x3dh.Agreement = undefined;
    try P.respond(&bob, &spk, &opk, alice.wire_public, raw.ephemeral_key, &agreement);
    try std.testing.expectEqualSlices(u8, &raw.agreement.shared_secret, &agreement.shared_secret);
    try std.testing.expectEqualSlices(u8, &raw.agreement.associated_data, &agreement.associated_data);
    try std.testing.expectEqualSlices(u8, &alice.wire_public, agreement.associated_data[0..32]);
    try std.testing.expectEqualSlices(u8, &bob.wire_public, agreement.associated_data[32..]);

    // Hand-derived schedule: HKDF-SHA256(salt 0^32, 0xFF^32 || DH1..DH4, info "OMEMO X3DH").
    const ik_a_dh = alice.dh;
    const dh1 = try X25519.scalarmult(ik_a_dh.secret_key, spk.key_pair.public_key);
    _ = dh1; // (the initiator's ephemeral is not exposed; the responder side is checked below)
    const a_pub_mont = try P.identityToX25519(alice.wire_public);
    try std.testing.expectEqualSlices(u8, &ik_a_dh.public_key, &a_pub_mont);
    const r1 = try X25519.scalarmult(spk.key_pair.secret_key, a_pub_mont);
    const r2 = try X25519.scalarmult(bob.dh.secret_key, raw.ephemeral_key);
    const r3 = try X25519.scalarmult(spk.key_pair.secret_key, raw.ephemeral_key);
    const r4 = try X25519.scalarmult(opk.key_pair.secret_key, raw.ephemeral_key);
    var km: [32 * 5]u8 = undefined;
    @memset(km[0..32], 0xFF);
    km[32..64].* = r1;
    km[64..96].* = r2;
    km[96..128].* = r3;
    km[128..160].* = r4;
    const H = std.crypto.kdf.hkdf.HkdfSha256;
    const prk = H.extract(&@as([32]u8, @splat(0)), &km);
    var sk: [32]u8 = undefined;
    H.expand(&sk, "OMEMO X3DH", prk);
    try std.testing.expectEqualSlices(u8, &sk, &agreement.shared_secret);
}

test "OMEMO profile: no one-time prekey is refused on both sides; bad signature refused" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const P = x3dh.Protocol(x3dh.omemo_profile);
    const alice = try P.Identity.fromSeed(@splat(1));
    const bob = try P.Identity.fromSeed(@splat(2));
    var spk: x3dh.SignedPreKey = undefined;
    try P.generateSignedPreKey(&bob, 1, @splat(0), io, &spk);
    var bundle: x3dh.PreKeyBundle = .{
        .identity_key = bob.wire_public,
        .signed_prekey = spk.key_pair.public_key,
        .signed_prekey_id = 1,
        .signed_prekey_signature = spk.signature,
    };
    var raw: x3dh.RawAgreement = undefined;
    try std.testing.expectError(error.OneTimePreKeyRequired, P.initiate(&alice, bundle, io, &raw));
    var ag: x3dh.Agreement = undefined;
    try std.testing.expectError(error.OneTimePreKeyRequired, P.respond(&bob, &spk, null, alice.wire_public, spk.key_pair.public_key, &ag));

    bundle.one_time_prekey = X25519.KeyPair.generate(io).public_key;
    bundle.one_time_prekey_id = 1;
    bundle.signed_prekey_signature[5] ^= 1;
    try std.testing.expectError(error.SignedPreKeyVerificationFailed, P.initiate(&alice, bundle, io, &raw));
    // An XEdDSA (x25519-profile) signature is not an Ed25519 signature of the OMEMO profile.
    const x_ik = X25519.KeyPair.generate(io);
    bundle.signed_prekey_signature = xeddsa.sign(&x_ik.secret_key, &spk.key_pair.public_key, @splat(3));
    try std.testing.expectError(error.SignedPreKeyVerificationFailed, P.initiate(&alice, bundle, io, &raw));
}

test "OMEMO profile: verifyPreKey refuses a small-order-R signature that std's cofactored verify accepts" {
    // s = H(R, A, spk) * a with R of order 4 (y = 0): 8sB = 8hA holds, sB = R + hA does not.
    const Sha512 = std.crypto.hash.sha2.Sha512;
    const scalar = std.crypto.ecc.Edwards25519.scalar;
    const P = x3dh.Protocol(x3dh.omemo_profile);
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x24));
    const spk: [32]u8 = @splat(0x09);
    const honest = (try kp.sign(&spk, null)).toBytes();
    try std.testing.expect(P.verifyPreKey(kp.public_key.bytes, &spk, honest));
    const r: [32]u8 = @splat(0);
    var az: [64]u8 = undefined;
    Sha512.hash(kp.secret_key.bytes[0..32], &az, .{});
    var sk: [32]u8 = az[0..32].*;
    scalar.clamp(&sk);
    sk = scalar.reduce(sk);
    var h = Sha512.init(.{});
    h.update(&r);
    h.update(&kp.public_key.bytes);
    h.update(&spk);
    var hram: [64]u8 = undefined;
    h.final(&hram);
    var sig: [64]u8 = undefined;
    sig[0..32].* = r;
    sig[32..64].* = scalar.mul(scalar.reduce64(hram), sk);
    try Ed25519.Signature.fromBytes(sig).verify(&spk, kp.public_key); // precondition: the cofactored rule takes it
    try std.testing.expect(!P.verifyPreKey(kp.public_key.bytes, &spk, sig));
}
