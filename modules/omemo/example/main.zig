// SPDX-License-Identifier: MIT

//! What an XMPP client does with `omemo`: Bob publishes a bundle, Alice builds a session from it and
//! sends a payload encrypted for Bob's device (a key exchange), Bob builds his session from it,
//! answers with an empty OMEMO message, and a session is saved and restored. The SCE envelope and the
//! XML around it (`<encrypted>`, `<keys>`, `<key kex=...>`) are the caller's: this example passes bytes.
//! Built against the PUBLISHED module (`@import("omemo")`) only.

const std = @import("std");
const omemo = @import("omemo");

pub fn main() !void {
    var gpa_state: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa_state.deinit();
    const gpa = gpa_state.allocator();
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Bob: a device with the XEP's recommended 100 one-time prekeys; its bundle is what he publishes.
    var bob: omemo.Device = undefined;
    omemo.Device.init(io, 1_700_000_000, &bob);
    defer bob.deinit(gpa);
    try bob.generatePreKeys(gpa, io, omemo.device.recommended_bundle_prekeys);
    var bob_bundle = try bob.bundle(gpa);
    defer bob_bundle.deinit(gpa);

    // Alice fetched it: check the signature, pick a random prekey, open the session.
    var alice: omemo.Device = undefined;
    omemo.Device.init(io, 1_700_000_000, &alice);
    defer alice.deinit(gpa);
    const peer = try bob_bundle.pick(io);
    var alice_session: omemo.Session = undefined;
    try omemo.Session.initActive(&alice, &peer, io, &alice_session);
    defer alice_session.deinit(gpa);

    // The content (an SCE envelope in a real client) is encrypted once; `key || tag` goes through the ratchet.
    const envelope = "<envelope xmlns='urn:xmpp:sce:1'><content><body xmlns='jabber:client'>hi</body></content></envelope>";
    // `encryptInto`: the result holds the payload key, so it is written through `out`, never returned by value.
    var sealed: omemo.payload.Encrypted = undefined;
    try omemo.payload.encryptInto(gpa, io, envelope, &sealed);
    defer gpa.free(sealed.ciphertext);
    defer sealed.key_material.deinit();
    const key_material = sealed.key_material.toBytes();
    const first = try alice_session.encrypt(gpa, &key_material);
    defer gpa.free(first.bytes);
    std.debug.print("key exchange: {} ({d} bytes), payload {d} bytes\n", .{ first.key_exchange, first.bytes.len, sealed.ciphertext.len });

    // Bob receives `<key kex='true'>`: builds the session, reads the key material, decrypts the payload.
    var bob_session: omemo.Session = undefined;
    const km_bytes = try omemo.Session.initPassive(&bob, gpa, first.bytes, io, &bob_session);
    defer gpa.free(km_bytes);
    defer bob_session.deinit(gpa);
    const km = (try omemo.payload.parseKeyMaterial(km_bytes)).key_material;
    const plain = try omemo.payload.decrypt(gpa, &km, sealed.ciphertext);
    defer gpa.free(plain);
    std.debug.print("bob read: {s}\n", .{plain});

    // Bob answers with an empty OMEMO message (32 zero bytes, no payload); Alice stops sending the key exchange.
    const answer = try bob_session.encrypt(gpa, &omemo.payload.empty_key_material);
    defer gpa.free(answer.bytes);
    const got = try alice_session.decrypt(gpa, answer.bytes, io);
    defer gpa.free(got);
    std.debug.print("alice confirmed: {}\n", .{alice_session.confirmed});

    // Save and restore (secret bytes: encrypt them at rest).
    const buf = try gpa.alloc(u8, alice_session.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    var restored: omemo.Session = undefined;
    try omemo.Session.fromBytes(gpa, try alice_session.toBytes(buf), &restored);
    defer restored.deinit(gpa);
    const next = try restored.encrypt(gpa, "restored session, normal message");
    defer gpa.free(next.bytes);
    const read = try bob_session.decrypt(gpa, next.bytes, io);
    defer gpa.free(read);
    std.debug.print("after restore (key exchange {}): {s}\n", .{ next.key_exchange, read });

    // A tampered message is refused.
    var bad = try gpa.dupe(u8, next.bytes);
    defer gpa.free(bad);
    bad[bad.len - 1] ^= 1;
    if (bob_session.decrypt(gpa, bad, io)) |p| {
        gpa.free(p);
        return error.TamperedMessageAccepted;
    } else |_| std.debug.print("tampered message refused\n", .{});
}
