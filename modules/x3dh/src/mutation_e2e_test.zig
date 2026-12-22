// SPDX-License-Identifier: MIT
//! Tests added by the 2026-12-06 whole-module mutation audit: each pins a
//! behaviour the earlier suite left unobserved (ids carried into the initial
//! message and the prekeys, the codec's zero-filled and refused fields,
//! `deinit` wiping, the profile's key conversion and the sealed message's
//! key schedule). Expected values come from the documented layouts and from
//! std (HKDF / ChaCha20-Poly1305 / Edwards25519), never from this module's
//! own output.

const std = @import("std");
const x3dh = @import("x3dh.zig");
const pqxdh = @import("pqxdh.zig");
const initial_message = @import("initial_message.zig");
const xeddsa = @import("xeddsa");
const shim = @import("test_shim.zig");
const X25519 = std.crypto.dh.X25519;
const Ed25519 = std.crypto.sign.Ed25519;
const Edwards25519 = std.crypto.ecc.Edwards25519;
const testing = std.testing;

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(testing.allocator, .{});
}

fn curveBundle(io: std.Io, with_opk: bool, opk_id: ?u32) struct { b: x3dh.PreKeyBundle, ik: X25519.KeyPair, spk: x3dh.SignedPreKey } {
    const ik = X25519.KeyPair.generate(io);
    const spk = shim.x3dh.generateSignedPreKey(ik, 0x0A0B0C0D, @splat(9), io);
    const opk = X25519.KeyPair.generate(io);
    return .{
        .ik = ik,
        .spk = spk,
        .b = .{
            .identity_key = ik.public_key,
            .signed_prekey = spk.key_pair.public_key,
            .signed_prekey_id = spk.id,
            .signed_prekey_signature = spk.signature,
            .one_time_prekey = if (with_opk) opk.public_key else null,
            .one_time_prekey_id = opk_id,
        },
    };
}

test "generateSignedPreKey carries the id it was given (default and profile paths)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const ik = X25519.KeyPair.generate(io);
    const spk = shim.x3dh.generateSignedPreKey(ik, 0xCAFE, @splat(1), io);
    try testing.expectEqual(@as(u32, 0xCAFE), spk.id);
    try testing.expect(xeddsa.verify(ik.public_key, &spk.key_pair.public_key, spk.signature));

    const P = x3dh.Protocol(x3dh.default_profile);
    const id = P.Identity.fromX25519(ik);
    var out: x3dh.SignedPreKey = undefined;
    try P.generateSignedPreKey(&id, 0xBEEF, @splat(2), io, &out);
    try testing.expectEqual(@as(u32, 0xBEEF), out.id);
    try testing.expect(P.verifyPreKey(ik.public_key, &out.key_pair.public_key, out.signature));
}

test "the initial message names the signed prekey and the one-time prekey Alice used, and only if she used one" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alice = X25519.KeyPair.generate(io);

    const with = curveBundle(io, true, 9);
    const m1 = try shim.x3dh.initiateUnverified(testing.allocator, alice, with.b, "x", io);
    defer m1.message.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 0x0A0B0C0D), m1.message.signed_prekey_id);
    try testing.expectEqual(@as(?u32, 9), m1.message.one_time_prekey_id);
    try testing.expectEqualSlices(u8, &alice.public_key, &m1.message.identity_key);

    // No one-time prekey in the bundle: the message names none, even if the
    // bundle carries a stale id.
    const without = curveBundle(io, false, 5);
    const m2 = try shim.x3dh.initiateUnverified(testing.allocator, alice, without.b, "x", io);
    defer m2.message.deinit(testing.allocator);
    try testing.expectEqual(@as(?u32, null), m2.message.one_time_prekey_id);
    try testing.expectEqual(@as(u32, 0x0A0B0C0D), m2.message.signed_prekey_id);
}

test "PreKeyBundle.toBytes zero-fills an absent one-time prekey (id and key), flag byte 0" {
    var b: x3dh.PreKeyBundle = .{
        .identity_key = @splat(1),
        .signed_prekey = @splat(2),
        .signed_prekey_id = 0x01020304,
        .signed_prekey_signature = @splat(3),
        .one_time_prekey = null,
        .one_time_prekey_id = null,
    };
    const bytes = b.toBytes();
    // layout: IK(32) SPK(32) id(4 LE) sig(64) has_opk(1) opk_id(4 LE) opk(32)
    try testing.expectEqual(@as(u8, 0), bytes[132]);
    try testing.expect(std.mem.allEqual(u8, bytes[133..169], 0));
    try testing.expectEqualSlices(u8, &.{ 4, 3, 2, 1 }, bytes[64..68]);
    b.one_time_prekey = @splat(7);
    b.one_time_prekey_id = 0x0A0B0C0D;
    const with = b.toBytes();
    try testing.expectEqual(@as(u8, 1), with[132]);
    try testing.expectEqualSlices(u8, &.{ 0x0D, 0x0C, 0x0B, 0x0A }, with[133..137]);
    try testing.expect(std.mem.allEqual(u8, with[137..169], 7));
}

test "InitialMessage.fromBytes refuses a has_opk byte other than 0 or 1 (x3dh and pqxdh)" {
    const m: x3dh.InitialMessage = .{
        .identity_key = @splat(1),
        .ephemeral_key = @splat(2),
        .signed_prekey_id = 3,
        .one_time_prekey_id = 4,
        .ciphertext = "0123456789abcdef",
    };
    const bytes = try m.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);
    // has_opk sits after IK(32) EK(32) spk_id(4).
    try testing.expectEqual(@as(u8, 1), bytes[68]);
    const ok = try x3dh.InitialMessage.fromBytes(testing.allocator, bytes);
    ok.deinit(testing.allocator);
    bytes[68] = 2;
    try testing.expectError(error.InvalidInitialMessage, x3dh.InitialMessage.fromBytes(testing.allocator, bytes));
    bytes[68] = 0xFF;
    try testing.expectError(error.InvalidInitialMessage, x3dh.InitialMessage.fromBytes(testing.allocator, bytes));

    const pm: pqxdh.InitialMessage = .{
        .identity_key = @splat(1),
        .ephemeral_key = @splat(2),
        .signed_prekey_id = 3,
        .one_time_prekey_id = 4,
        .kem_prekey_id = 5,
        .kem_ciphertext = @splat(6),
        .ciphertext = "0123456789abcdef",
    };
    const pb = try pm.toBytes(testing.allocator);
    defer testing.allocator.free(pb);
    const pok = try pqxdh.InitialMessage.fromBytes(testing.allocator, pb);
    pok.deinit(testing.allocator);
    pb[68] = 2;
    try testing.expectError(error.InvalidInitialMessage, pqxdh.InitialMessage.fromBytes(testing.allocator, pb));
}

test "pqxdh InitialMessage.fromBytes: a header with an empty ciphertext decodes; trailing bytes are refused" {
    const pm: pqxdh.InitialMessage = .{
        .identity_key = @splat(1),
        .ephemeral_key = @splat(2),
        .signed_prekey_id = 3,
        .one_time_prekey_id = null,
        .kem_prekey_id = 5,
        .kem_ciphertext = @splat(6),
        .ciphertext = "",
    };
    const pb = try pm.toBytes(testing.allocator);
    defer testing.allocator.free(pb);
    try testing.expectEqual(pqxdh.InitialMessage.header_length, pb.len);
    const back = try pqxdh.InitialMessage.fromBytes(testing.allocator, pb);
    defer back.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), back.ciphertext.len);
    try testing.expectEqual(@as(?u32, null), back.one_time_prekey_id);

    const longer = try testing.allocator.alloc(u8, pb.len + 1);
    defer testing.allocator.free(longer);
    @memcpy(longer[0..pb.len], pb);
    longer[pb.len] = 0;
    try testing.expectError(error.InvalidInitialMessage, pqxdh.InitialMessage.fromBytes(testing.allocator, longer));
}

test "initial_message key schedule: HKDF-Expand(SK, info) = key(32) || nonce(12), ChaCha20-Poly1305 with AD" {
    const sk: [32]u8 = @splat(0x5A);
    const ad = "associated data of the initial message";
    const pt = "hello, bob";
    var okm: [44]u8 = undefined;
    std.crypto.kdf.hkdf.HkdfSha256.expand(&okm, "zig-libs/signal/initial-message/v1", sk);
    var want: [pt.len + 16]u8 = undefined;
    var tag: [16]u8 = undefined;
    std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(want[0..pt.len], &tag, pt, ad, okm[32..44].*, okm[0..32].*);
    want[pt.len..][0..16].* = tag;

    const got = try initial_message.seal(testing.allocator, sk, ad, pt);
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &want, got);
    // and open() reads the same layout back from the independently sealed bytes
    const back = try initial_message.open(testing.allocator, sk, ad, &want);
    defer testing.allocator.free(back);
    try testing.expectEqualStrings(pt, back);
}

test "Identity.deinit wipes the Curve25519 secret (and the Ed25519 secret for an .ed25519 profile)" {
    const PX = x3dh.Protocol(x3dh.default_profile);
    var x = PX.Identity.fromX25519(.{ .public_key = @splat(1), .secret_key = @splat(0x33) });
    x.deinit();
    try testing.expect(std.mem.allEqual(u8, &x.dh.secret_key, 0));

    const PE = x3dh.Protocol(x3dh.omemo_profile);
    var e = try PE.Identity.fromSeed(@splat(0x44));
    try testing.expect(!std.mem.allEqual(u8, &e.dh.secret_key, 0));
    try testing.expect(!std.mem.allEqual(u8, &e.ed25519.secret_key.bytes, 0));
    e.deinit();
    try testing.expect(std.mem.allEqual(u8, &e.dh.secret_key, 0));
    try testing.expect(std.mem.allEqual(u8, &e.ed25519.secret_key.bytes, 0));
}

test "identityToX25519 (.ed25519): an undecodable point and an order-2 point are InvalidIdentityKey, not passed through" {
    const PE = x3dh.Protocol(x3dh.omemo_profile);
    // a y that is not the y of any curve point: scan small y for one std refuses
    var y: u8 = 2;
    while (y < 100) : (y += 1) {
        var wire: [32]u8 = @splat(0);
        wire[0] = y;
        if (Edwards25519.fromBytes(wire)) |_| continue else |_| {}
        try testing.expectError(error.InvalidIdentityKey, PE.identityToX25519(wire));
        break;
    } else return error.NoUndecodableYFound;
    // non-canonical y (>= p), as std's PublicKey.fromBytes refuses it
    var noncanon: [32]u8 = @splat(0xFF);
    try testing.expectError(error.InvalidIdentityKey, PE.identityToX25519(noncanon));
    noncanon[0] = 0xED; // y = p itself
    noncanon[31] = 0x7F;
    try testing.expectError(error.InvalidIdentityKey, PE.identityToX25519(noncanon));
    // (0, -1): decodes, order 2, so the Curve25519 image does not exist
    var order2: [32]u8 = @splat(0xFF);
    order2[0] = 0xEC;
    order2[31] = 0x7F;
    try testing.expectError(error.InvalidIdentityKey, PE.identityToX25519(order2));
    // control: a genuine key converts to the u the DH uses
    const id = try PE.Identity.fromSeed(@splat(0x44));
    const u = try PE.identityToX25519(id.wire_public);
    try testing.expectEqualSlices(u8, &id.dh.public_key, &u);
}

test "verifyPreKey refuses a bad signature under both identity encodings, and an unusable Ed25519 identity key" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const PX = x3dh.Protocol(x3dh.default_profile);
    const ik = X25519.KeyPair.generate(io);
    const id = PX.Identity.fromX25519(ik);
    var spk: x3dh.SignedPreKey = undefined;
    try PX.generateSignedPreKey(&id, 1, @splat(3), io, &spk);
    try testing.expect(PX.verifyPreKey(ik.public_key, &spk.key_pair.public_key, spk.signature));
    var bad = spk.signature;
    bad[40] ^= 1;
    try testing.expect(!PX.verifyPreKey(ik.public_key, &spk.key_pair.public_key, bad));
    var other = spk.key_pair.public_key;
    other[0] ^= 1;
    try testing.expect(!PX.verifyPreKey(ik.public_key, &other, spk.signature));

    const PE = x3dh.Protocol(x3dh.omemo_profile);
    const eid = try PE.Identity.fromSeed(@splat(0x55));
    var espk: x3dh.SignedPreKey = undefined;
    try PE.generateSignedPreKey(&eid, 1, @splat(0), io, &espk);
    try testing.expect(PE.verifyPreKey(eid.wire_public, &espk.key_pair.public_key, espk.signature));
    var ebad = espk.signature;
    ebad[0] ^= 1;
    try testing.expect(!PE.verifyPreKey(eid.wire_public, &espk.key_pair.public_key, ebad));
    // identity element and an undecodable key as the wire identity: false
    var ident: [32]u8 = @splat(0);
    ident[0] = 1;
    try testing.expect(!PE.verifyPreKey(ident, &espk.key_pair.public_key, espk.signature));
    try testing.expect(!PE.verifyPreKey(@splat(0xFF), &espk.key_pair.public_key, espk.signature));
    var yp: [32]u8 = @splat(0xFF);
    yp[0] = 0xED;
    yp[31] = 0x7F;
    try testing.expect(!PE.verifyPreKey(yp, &espk.key_pair.public_key, espk.signature));
    var undec: [32]u8 = @splat(0);
    undec[0] = 2;
    if (Edwards25519.fromBytes(undec)) |_| {} else |_| {
        try testing.expect(!PE.verifyPreKey(undec, &espk.key_pair.public_key, espk.signature));
    }
}

test "pqxdh: low-order identity key is KeyAgreementFailed; a malformed KEM prekey is InvalidKemPreKey; KemPreKey carries id and flag" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const bob_ik = shim.x3dh.generateKeyPair(io);
    const alice_ik = shim.x3dh.generateKeyPair(io);
    const spk = shim.x3dh.generateSignedPreKey(bob_ik, 7, @splat(1), io);

    var bundle: pqxdh.PreKeyBundle = .{
        .identity_key = @splat(0), // u = 0: the DH lands on the identity element
        .signed_prekey = spk.key_pair.public_key,
        .signed_prekey_id = 7,
        .signed_prekey_signature = spk.signature,
        .one_time_prekey = null,
        .one_time_prekey_id = 0,
        .kem_prekey = @splat(0xFF),
        .kem_prekey_id = 1,
        .kem_prekey_signature = @splat(0),
    };
    try testing.expectError(error.KeyAgreementFailed, shim.pqxdh.initiateUnverified(testing.allocator, alice_ik, bundle, "x", io));
    bundle.identity_key = bob_ik.public_key;
    try testing.expectError(error.InvalidKemPreKey, shim.pqxdh.initiateUnverified(testing.allocator, alice_ik, bundle, "x", io));

    const k1 = shim.pqxdh.generateKemPreKey(bob_ik, 0x11223344, true, @splat(2), io);
    try testing.expectEqual(@as(u32, 0x11223344), k1.id);
    try testing.expect(k1.last_resort);
    const k0 = shim.pqxdh.generateKemPreKey(bob_ik, 5, false, @splat(2), io);
    try testing.expectEqual(@as(u32, 5), k0.id);
    try testing.expect(!k0.last_resort);

    // the message names the prekeys used; an absent one-time prekey names none
    bundle.kem_prekey = k0.key_pair.public_key.toBytes();
    bundle.kem_prekey_id = k0.id;
    bundle.kem_prekey_signature = k0.signature;
    bundle.one_time_prekey_id = 5; // stale id, no key
    const out = try shim.pqxdh.initiateUnverified(testing.allocator, alice_ik, bundle, "x", io);
    defer out.message.deinit(testing.allocator);
    try testing.expectEqual(@as(?u32, null), out.message.one_time_prekey_id);
    try testing.expectEqual(@as(u32, 7), out.message.signed_prekey_id);
    try testing.expectEqual(@as(u32, 5), out.message.kem_prekey_id);
}
