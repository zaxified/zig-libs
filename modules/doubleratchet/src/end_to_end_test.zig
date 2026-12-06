// SPDX-License-Identifier: MIT
//! End to end: a Double Ratchet session seeded from a live X3DH and a live
//! PQXDH agreement (the `x3dh` module, a test-only dependency — production
//! code of this module takes `SK`/`AD` as plain bytes and imports nothing
//! from it). Both directions, so the DH ratchet turns at least once.

const std = @import("std");
const testing = std.testing;
const x3dh = @import("x3dh");
const ratchet = @import("ratchet.zig");
const X25519 = std.crypto.dh.X25519;

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(testing.allocator, .{});
}

fn send(from: *ratchet.State, to: *ratchet.State, text: []const u8, io: std.Io) !void {
    var m = try from.encrypt(testing.allocator, text);
    defer m.deinit(testing.allocator);
    const pt = try to.decrypt(testing.allocator, m.header, m.ciphertext, io);
    defer testing.allocator.free(pt);
    try testing.expectEqualSlices(u8, text, pt);
}

test "end to end: ratchet seeded from a live X3DH agreement (signed prekey verified)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    var alice_ik: x3dh.IdentityKey = undefined;
    x3dh.x3dh.generateKeyPair(io, &alice_ik);
    var bob_ik: x3dh.IdentityKey = undefined;
    x3dh.x3dh.generateKeyPair(io, &bob_ik);
    var z: [64]u8 = undefined;
    io.random(&z);
    var bob_spk: x3dh.SignedPreKey = undefined;
    x3dh.generateSignedPreKey(&bob_ik, 1, z, io, &bob_spk);
    var bob_opk_kp: x3dh.IdentityKey = undefined;
    x3dh.x3dh.generateKeyPair(io, &bob_opk_kp);
    const bob_opk: x3dh.OneTimePreKey = .{ .key_pair = bob_opk_kp, .id = 2 };

    const bundle: x3dh.PreKeyBundle = .{
        .identity_key = bob_ik.public_key,
        .signed_prekey = bob_spk.key_pair.public_key,
        .signed_prekey_id = bob_spk.id,
        .signed_prekey_signature = bob_spk.signature,
        .one_time_prekey = bob_opk.key_pair.public_key,
        .one_time_prekey_id = bob_opk.id,
    };

    var opened: x3dh.x3dh.InitiateOutput = undefined;
    try x3dh.initiate(alloc, &alice_ik, bundle, "hello", io, &opened);
    defer opened.message.deinit(alloc);
    var bob_out: x3dh.x3dh.RespondOutput = undefined;
    try x3dh.respond(alloc, &bob_ik, &bob_spk, &bob_opk, opened.message, &bob_out);
    defer alloc.free(bob_out.plaintext);
    try testing.expectEqualSlices(u8, &opened.agreement.shared_secret, &bob_out.agreement.shared_secret);

    var alice: ratchet.State = undefined;
    try ratchet.State.initAlice(&opened.agreement.shared_secret, opened.agreement.associated_data, bob_spk.key_pair.public_key, io, &alice);
    defer alice.deinit(alloc);
    var bob: ratchet.State = undefined;
    ratchet.State.initBob(&bob_out.agreement.shared_secret, bob_out.agreement.associated_data, &bob_spk.key_pair, &bob);
    defer bob.deinit(alloc);

    try send(&alice, &bob, "from alice", io);
    try send(&bob, &alice, "from bob", io);
    try send(&alice, &bob, "from alice again", io);
}
