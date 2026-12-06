// SPDX-License-Identifier: MIT
//! Tests for `x3dh.zig`:
//!
//!   1. **X3DH agreement + codec.** Exercises `x3dh.initiateUnverified`/
//!      `x3dh.respond` (the DH+HKDF composition, deliberately not routed
//!      through `xeddsa.verify` so the agreement math is tested in
//!      isolation) and the `PreKeyBundle`/`InitialMessage` byte codecs.
//!   2. **The fail-closed entry points, end-to-end.** `generateSignedPreKey`
//!      -> `initiate` (verifies the XEdDSA signature) -> `respond`.
//!
//! XEdDSA's own tests and known answer live in the `xeddsa` module.

const std = @import("std");
const x3dh = @import("x3dh.zig");
const xeddsa = @import("xeddsa");
const shim = @import("test_shim.zig");
const X25519 = std.crypto.dh.X25519;

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(std.testing.allocator, .{});
}

fn dummySignature() xeddsa.Signature {
    var sig: xeddsa.Signature = undefined;
    for (&sig, 0..) |*b, i| b.* = @intCast(i);
    return sig;
}

// ═══════════════════════════════════════════════════════════════════════
// 1. X3DH agreement + codec — REAL, must pass today.
// ═══════════════════════════════════════════════════════════════════════

test "X3DH: initiateUnverified <-> respond agree on SK/AD, WITH a one-time prekey" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();

    const alice_ik = X25519.KeyPair.generate(io);
    const bob_ik = X25519.KeyPair.generate(io);
    const bob_spk_kp = X25519.KeyPair.generate(io);
    const bob_opk_kp = X25519.KeyPair.generate(io);

    const bob_spk = x3dh.SignedPreKey{ .key_pair = bob_spk_kp, .signature = dummySignature(), .id = 7 };
    const bob_opk = x3dh.OneTimePreKey{ .key_pair = bob_opk_kp, .id = 42 };

    const bundle = x3dh.PreKeyBundle{
        .identity_key = bob_ik.public_key,
        .signed_prekey = bob_spk.key_pair.public_key,
        .signed_prekey_id = bob_spk.id,
        .signed_prekey_signature = bob_spk.signature,
        .one_time_prekey = bob_opk.key_pair.public_key,
        .one_time_prekey_id = bob_opk.id,
    };

    const alice_out = try shim.x3dh.initiateUnverified(std.testing.allocator, alice_ik, bundle, "hello bob", io);
    defer alice_out.message.deinit(std.testing.allocator);

    const bob_out = try shim.x3dh.respond(std.testing.allocator, bob_ik, bob_spk, bob_opk, alice_out.message);
    defer std.testing.allocator.free(bob_out.plaintext);

    try std.testing.expectEqualSlices(u8, &alice_out.agreement.shared_secret, &bob_out.agreement.shared_secret);
    try std.testing.expectEqualSlices(u8, &alice_out.agreement.associated_data, &bob_out.agreement.associated_data);
    try std.testing.expectEqualStrings("hello bob", bob_out.plaintext);
    // What travels is the sealed form, not the plaintext.
    try std.testing.expectEqual("hello bob".len + 16, alice_out.message.ciphertext.len);
    try std.testing.expect(!std.mem.eql(u8, "hello bob", alice_out.message.ciphertext[0.."hello bob".len]));
}

test "X3DH initial message: respond refuses a flipped, truncated or empty initial ciphertext" {
    // Spec § "Receiving the initial message": "If the initial ciphertext fails
    // to decrypt, then Bob aborts the protocol and deletes SK."
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = std.testing.allocator;

    const alice_ik = X25519.KeyPair.generate(io);
    const bob_ik = X25519.KeyPair.generate(io);
    const bob_spk = x3dh.SignedPreKey{ .key_pair = X25519.KeyPair.generate(io), .signature = dummySignature(), .id = 7 };
    const bob_opk = x3dh.OneTimePreKey{ .key_pair = X25519.KeyPair.generate(io), .id = 42 };
    const bundle = x3dh.PreKeyBundle{
        .identity_key = bob_ik.public_key,
        .signed_prekey = bob_spk.key_pair.public_key,
        .signed_prekey_id = bob_spk.id,
        .signed_prekey_signature = bob_spk.signature,
        .one_time_prekey = bob_opk.key_pair.public_key,
        .one_time_prekey_id = bob_opk.id,
    };

    const alice_out = try shim.x3dh.initiateUnverified(alloc, alice_ik, bundle, "hello bob", io);
    defer alice_out.message.deinit(alloc);
    const ct = alice_out.message.ciphertext;

    var buf: [64]u8 = undefined;
    var m = alice_out.message;

    // One flipped bit: in the body, on the first tag byte, on the last one.
    for ([_]usize{ 0, ct.len - 16, ct.len - 1 }) |i| {
        @memcpy(buf[0..ct.len], ct);
        buf[i] ^= 0x01;
        m.ciphertext = buf[0..ct.len];
        try std.testing.expectError(error.InitialMessageAuthenticationFailed, shim.x3dh.respond(alloc, bob_ik, bob_spk, bob_opk, m));
    }
    // Truncated by 1, 2, 4, 8 bytes, and down to nothing.
    for ([_]usize{ 1, 2, 4, 8, ct.len }) |n| {
        m.ciphertext = ct[0 .. ct.len - n];
        try std.testing.expectError(error.InitialMessageAuthenticationFailed, shim.x3dh.respond(alloc, bob_ik, bob_spk, bob_opk, m));
    }

    // Positive control: the untouched message opens.
    const ok = try shim.x3dh.respond(alloc, bob_ik, bob_spk, bob_opk, alice_out.message);
    defer alloc.free(ok.plaintext);
    try std.testing.expectEqualStrings("hello bob", ok.plaintext);
}

test "X3DH: initiateUnverified <-> respond agree on SK/AD, WITHOUT a one-time prekey (bundle exhausted)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();

    const alice_ik = X25519.KeyPair.generate(io);
    const bob_ik = X25519.KeyPair.generate(io);
    const bob_spk_kp = X25519.KeyPair.generate(io);

    const bob_spk = x3dh.SignedPreKey{ .key_pair = bob_spk_kp, .signature = dummySignature(), .id = 1 };

    const bundle = x3dh.PreKeyBundle{
        .identity_key = bob_ik.public_key,
        .signed_prekey = bob_spk.key_pair.public_key,
        .signed_prekey_id = bob_spk.id,
        .signed_prekey_signature = bob_spk.signature,
        .one_time_prekey = null,
        .one_time_prekey_id = null,
    };

    const alice_out = try shim.x3dh.initiateUnverified(std.testing.allocator, alice_ik, bundle, "no opk today", io);
    defer alice_out.message.deinit(std.testing.allocator);

    try std.testing.expect(alice_out.message.one_time_prekey_id == null);

    const bob_out = try shim.x3dh.respond(std.testing.allocator, bob_ik, bob_spk, null, alice_out.message);
    defer std.testing.allocator.free(bob_out.plaintext);

    try std.testing.expectEqualSlices(u8, &alice_out.agreement.shared_secret, &bob_out.agreement.shared_secret);
    try std.testing.expectEqualSlices(u8, &alice_out.agreement.associated_data, &bob_out.agreement.associated_data);
    try std.testing.expectEqualStrings("no opk today", bob_out.plaintext);
}

test "X3DH: a DIFFERENT bob_ik derives a different SK and cannot open the initial message" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();

    const alice_ik = X25519.KeyPair.generate(io);
    const bob_ik = X25519.KeyPair.generate(io);
    const wrong_ik = X25519.KeyPair.generate(io);
    const bob_spk_kp = X25519.KeyPair.generate(io);
    const bob_spk = x3dh.SignedPreKey{ .key_pair = bob_spk_kp, .signature = dummySignature(), .id = 1 };

    const bundle = x3dh.PreKeyBundle{
        .identity_key = bob_ik.public_key,
        .signed_prekey = bob_spk.key_pair.public_key,
        .signed_prekey_id = bob_spk.id,
        .signed_prekey_signature = bob_spk.signature,
    };

    const alice_out = try shim.x3dh.initiateUnverified(std.testing.allocator, alice_ik, bundle, "msg", io);
    defer alice_out.message.deinit(std.testing.allocator);

    // wrong_ik responds instead of the real bob_ik -> DH2 differs -> SK differs
    // (and AD's second term too) -> the initial message does not open.
    try std.testing.expectError(
        error.InitialMessageAuthenticationFailed,
        shim.x3dh.respond(std.testing.allocator, wrong_ik, bob_spk, null, alice_out.message),
    );
    // Positive control: the real bob_ik opens it.
    const right = try shim.x3dh.respond(std.testing.allocator, bob_ik, bob_spk, null, alice_out.message);
    defer std.testing.allocator.free(right.plaintext);
    try std.testing.expectEqualStrings("msg", right.plaintext);
}

test "X3DH: a low-order (identity-inducing) bob signed-prekey makes initiateUnverified fail closed" {
    // No test before this one ever fed a degenerate (low-order) X25519
    // public key into the x3dh layer end-to-end — `dh()`'s `catch
    // error.KeyAgreementFailed` (x3dh.zig) relies entirely on
    // `std.crypto.dh.X25519.scalarmult`'s own RFC 7748 §6.1 all-zero
    // -output rejection, untested at THIS integration point. Mutation
    // testing confirms the gap: swallowing that error (substituting an
    // all-zero DH output instead of propagating the failure) leaves every
    // existing test green. The all-zero public key is the canonical
    // low-order X25519 input — scalarmult on it always lands on the
    // identity, which must surface as error.KeyAgreementFailed here, not a
    // predictable all-zero contribution to the shared secret.
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();

    const alice_ik = X25519.KeyPair.generate(io);
    const bob_ik = X25519.KeyPair.generate(io);
    const low_order_pub = @as([32]u8, @splat(0));

    const bob_spk = x3dh.SignedPreKey{
        .key_pair = .{ .secret_key = X25519.KeyPair.generate(io).secret_key, .public_key = low_order_pub },
        .signature = dummySignature(),
        .id = 1,
    };
    const bundle = x3dh.PreKeyBundle{
        .identity_key = bob_ik.public_key,
        .signed_prekey = low_order_pub,
        .signed_prekey_id = bob_spk.id,
        .signed_prekey_signature = bob_spk.signature,
    };

    try std.testing.expectError(
        error.KeyAgreementFailed,
        shim.x3dh.initiateUnverified(std.testing.allocator, alice_ik, bundle, "msg", io),
    );
}

test "codec: PreKeyBundle round-trips through toBytes/fromBytes, WITH an OPK" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();

    const ik = X25519.KeyPair.generate(io);
    const spk = X25519.KeyPair.generate(io);
    const opk = X25519.KeyPair.generate(io);

    const bundle = x3dh.PreKeyBundle{
        .identity_key = ik.public_key,
        .signed_prekey = spk.public_key,
        .signed_prekey_id = 99,
        .signed_prekey_signature = dummySignature(),
        .one_time_prekey = opk.public_key,
        .one_time_prekey_id = 123,
    };

    const bytes = bundle.toBytes();
    const decoded = try x3dh.PreKeyBundle.fromBytes(bytes);
    try std.testing.expectEqualSlices(u8, &bundle.identity_key, &decoded.identity_key);
    try std.testing.expectEqualSlices(u8, &bundle.signed_prekey, &decoded.signed_prekey);
    try std.testing.expectEqual(bundle.signed_prekey_id, decoded.signed_prekey_id);
    try std.testing.expectEqualSlices(u8, &bundle.signed_prekey_signature, &decoded.signed_prekey_signature);
    try std.testing.expectEqualSlices(u8, &bundle.one_time_prekey.?, &decoded.one_time_prekey.?);
    try std.testing.expectEqual(bundle.one_time_prekey_id.?, decoded.one_time_prekey_id.?);
}

test "codec: PreKeyBundle round-trips through toBytes/fromBytes, WITHOUT an OPK" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();

    const ik = X25519.KeyPair.generate(io);
    const spk = X25519.KeyPair.generate(io);

    const bundle = x3dh.PreKeyBundle{
        .identity_key = ik.public_key,
        .signed_prekey = spk.public_key,
        .signed_prekey_id = 5,
        .signed_prekey_signature = dummySignature(),
    };

    const bytes = bundle.toBytes();
    const decoded = try x3dh.PreKeyBundle.fromBytes(bytes);
    try std.testing.expect(decoded.one_time_prekey == null);
    try std.testing.expect(decoded.one_time_prekey_id == null);
    try std.testing.expectEqual(bundle.signed_prekey_id, decoded.signed_prekey_id);
}

test "codec: PreKeyBundle.fromBytes rejects a has_opk flag byte other than 0/1" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const ik = X25519.KeyPair.generate(io);
    const spk = X25519.KeyPair.generate(io);
    const bundle = x3dh.PreKeyBundle{
        .identity_key = ik.public_key,
        .signed_prekey = spk.public_key,
        .signed_prekey_id = 1,
        .signed_prekey_signature = dummySignature(),
    };
    var bytes = bundle.toBytes();
    bytes[key_len_flag_offset()] = 2; // corrupt the has_opk byte
    try std.testing.expectError(error.InvalidPreKeyBundle, x3dh.PreKeyBundle.fromBytes(bytes));
}

fn key_len_flag_offset() usize {
    // identity_key(32) + signed_prekey(32) + signed_prekey_id(4) + signature(64)
    return 32 + 32 + 4 + 64;
}

test "codec: InitialMessage round-trips through toBytes/fromBytes, WITH a one-time prekey id" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const ik = X25519.KeyPair.generate(io);
    const ek = X25519.KeyPair.generate(io);

    const msg = x3dh.InitialMessage{
        .identity_key = ik.public_key,
        .ephemeral_key = ek.public_key,
        .signed_prekey_id = 3,
        .one_time_prekey_id = 77,
        .ciphertext = "the actual encrypted first message",
    };

    const bytes = try msg.toBytes(std.testing.allocator);
    defer std.testing.allocator.free(bytes);

    const decoded = try x3dh.InitialMessage.fromBytes(std.testing.allocator, bytes);
    defer decoded.deinit(std.testing.allocator);

    try std.testing.expectEqualSlices(u8, &msg.identity_key, &decoded.identity_key);
    try std.testing.expectEqualSlices(u8, &msg.ephemeral_key, &decoded.ephemeral_key);
    try std.testing.expectEqual(msg.signed_prekey_id, decoded.signed_prekey_id);
    try std.testing.expectEqual(msg.one_time_prekey_id.?, decoded.one_time_prekey_id.?);
    try std.testing.expectEqualStrings(msg.ciphertext, decoded.ciphertext);
}

test "codec: InitialMessage round-trips through toBytes/fromBytes, WITHOUT a one-time prekey id, empty ciphertext" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const ik = X25519.KeyPair.generate(io);
    const ek = X25519.KeyPair.generate(io);

    const msg = x3dh.InitialMessage{
        .identity_key = ik.public_key,
        .ephemeral_key = ek.public_key,
        .signed_prekey_id = 3,
        .one_time_prekey_id = null,
        .ciphertext = "",
    };

    const bytes = try msg.toBytes(std.testing.allocator);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqual(x3dh.InitialMessage.header_length, bytes.len);

    const decoded = try x3dh.InitialMessage.fromBytes(std.testing.allocator, bytes);
    defer decoded.deinit(std.testing.allocator);
    try std.testing.expect(decoded.one_time_prekey_id == null);
    try std.testing.expectEqualStrings("", decoded.ciphertext);
}

test "codec: InitialMessage.fromBytes rejects a truncated header" {
    const short = @as([10]u8, @splat(0));
    try std.testing.expectError(error.InvalidInitialMessage, x3dh.InitialMessage.fromBytes(std.testing.allocator, &short));
}

test "codec: InitialMessage.fromBytes rejects a ciphertext-length mismatch" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const ik = X25519.KeyPair.generate(io);
    const ek = X25519.KeyPair.generate(io);
    const msg = x3dh.InitialMessage{
        .identity_key = ik.public_key,
        .ephemeral_key = ek.public_key,
        .signed_prekey_id = 1,
        .one_time_prekey_id = null,
        .ciphertext = "abc",
    };
    const bytes = try msg.toBytes(std.testing.allocator);
    defer std.testing.allocator.free(bytes);
    // Truncate the trailing ciphertext byte -> declared length no longer matches.
    try std.testing.expectError(error.InvalidInitialMessage, x3dh.InitialMessage.fromBytes(std.testing.allocator, bytes[0 .. bytes.len - 1]));
    // ...and so does one trailing byte too many.
    const longer = try std.mem.concat(std.testing.allocator, u8, &.{ bytes, "!" });
    defer std.testing.allocator.free(longer);
    try std.testing.expectError(error.InvalidInitialMessage, x3dh.InitialMessage.fromBytes(std.testing.allocator, longer));
}

// ── the fail-closed X3DH entry points, end-to-end ───────────────────────

test "X3DH end-to-end: generateSignedPreKey -> initiate (verifies XEdDSA) -> respond agree on SK/AD" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();

    const alice_ik = X25519.KeyPair.generate(io);
    const bob_ik = X25519.KeyPair.generate(io);
    var z: xeddsa.RandomData = undefined;
    io.random(&z);
    const bob_spk = shim.x3dh.generateSignedPreKey(bob_ik, 7, z, io);
    const bob_opk = x3dh.OneTimePreKey{ .key_pair = X25519.KeyPair.generate(io), .id = 42 };

    const bundle = x3dh.PreKeyBundle{
        .identity_key = bob_ik.public_key,
        .signed_prekey = bob_spk.key_pair.public_key,
        .signed_prekey_id = bob_spk.id,
        .signed_prekey_signature = bob_spk.signature,
        .one_time_prekey = bob_opk.key_pair.public_key,
        .one_time_prekey_id = bob_opk.id,
    };

    const alice_out = try shim.x3dh.initiate(std.testing.allocator, alice_ik, bundle, "first ratchet msg", io);
    defer alice_out.message.deinit(std.testing.allocator);

    const bob_out = try shim.x3dh.respond(std.testing.allocator, bob_ik, bob_spk, bob_opk, alice_out.message);
    defer std.testing.allocator.free(bob_out.plaintext);
    try std.testing.expectEqualSlices(u8, &alice_out.agreement.shared_secret, &bob_out.agreement.shared_secret);
    try std.testing.expectEqualSlices(u8, &alice_out.agreement.associated_data, &bob_out.agreement.associated_data);
    try std.testing.expectEqualStrings("first ratchet msg", bob_out.plaintext);
}

test "X3DH.initiate fail-closes on a tampered signed-prekey signature AND on a substituted signed prekey" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();

    const alice_ik = X25519.KeyPair.generate(io);
    const bob_ik = X25519.KeyPair.generate(io);
    var z: xeddsa.RandomData = undefined;
    io.random(&z);
    const bob_spk = shim.x3dh.generateSignedPreKey(bob_ik, 1, z, io);

    var bundle = x3dh.PreKeyBundle{
        .identity_key = bob_ik.public_key,
        .signed_prekey = bob_spk.key_pair.public_key,
        .signed_prekey_id = bob_spk.id,
        .signed_prekey_signature = bob_spk.signature,
    };

    // Tampered signature bit.
    bundle.signed_prekey_signature[0] ^= 0x01;
    try std.testing.expectError(error.SignedPreKeyVerificationFailed, shim.x3dh.initiate(std.testing.allocator, alice_ik, bundle, "msg", io));
    bundle.signed_prekey_signature[0] ^= 0x01;

    // Substituted signed prekey (the MITM move initiate exists to stop).
    const mitm_spk = X25519.KeyPair.generate(io);
    bundle.signed_prekey = mitm_spk.public_key;
    try std.testing.expectError(error.SignedPreKeyVerificationFailed, shim.x3dh.initiate(std.testing.allocator, alice_ik, bundle, "msg", io));
}
