// SPDX-License-Identifier: MIT

//! What a Matrix client does with `olm`: Bob publishes one-time keys, Alice
//! opens a session with one of them and sends a pre-key message, Bob creates
//! his session from it, they talk, and a session is saved and restored.
//! Built against the PUBLISHED module (`@import("olm")`) only.

const std = @import("std");
const olm = @import("olm");

pub fn main() !void {
    var gpa_state: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa_state.deinit();
    const gpa = gpa_state.allocator();
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Bob: an account, one one-time key, "uploaded".
    var bob: olm.Account = undefined;
    olm.Account.init(io, &bob);
    defer bob.deinit(gpa);
    const keys = try bob.generateOneTimeKeys(gpa, io, 1);
    defer keys.deinit(gpa);
    bob.markKeysAsPublished();

    // Alice: opens a session to Bob's identity key + his one-time key.
    var alice: olm.Account = undefined;
    olm.Account.init(io, &alice);
    defer alice.deinit(gpa);
    var alice_session: olm.Session = undefined;
    try olm.Session.initOutbound(&alice, &bob.curve25519Key(), &keys.created[0], io, &alice_session);
    defer alice_session.deinit(gpa);

    // First message: a pre-key message (Matrix `type` 0), unpadded base64 body.
    var first = try alice_session.encrypt(gpa, "Keep it between us, OK?");
    defer first.deinit(gpa);
    const body = try first.toBase64(gpa);
    defer gpa.free(body);
    std.debug.print("type {d}, {d} base64 chars\n", .{ first.messageType(), body.len });

    // Bob receives it: decode, create the session, read the plaintext.
    var received = try olm.OlmMessage.fromBase64(gpa, first.messageType(), body);
    defer received.deinit(gpa);
    var bob_session: olm.Session = undefined;
    const got = try olm.Session.createInbound(&bob, gpa, &alice.curve25519Key(), &received.prekey, io, &bob_session);
    defer gpa.free(got.plaintext);
    defer bob_session.deinit(gpa);
    std.debug.print("bob read: {s}\n", .{got.plaintext});

    // The one-time key is used up: the same pre-key message cannot open a second session.
    var again: olm.Session = undefined;
    if (olm.Session.createInbound(&bob, gpa, &alice.curve25519Key(), &received.prekey, io, &again)) |_| {
        return error.OneTimeKeyReused;
    } else |err| std.debug.print("second session refused: {s}\n", .{@errorName(err)});

    // Bob answers; once Alice has decrypted it her messages are normal (type 1).
    var reply = try bob_session.encrypt(gpa, "Yes. Take this, it's dangerous out there!");
    defer reply.deinit(gpa);
    const reply_plain = try alice_session.decrypt(gpa, &reply, io);
    defer gpa.free(reply_plain);
    std.debug.print("alice read: {s}\n", .{reply_plain});
    var next = try alice_session.encrypt(gpa, "thanks");
    defer next.deinit(gpa);
    std.debug.print("alice's next message has type {d}\n", .{next.messageType()});

    // Save Bob's session (secret bytes: a real client encrypts them at rest) and restore it.
    const buf = try gpa.alloc(u8, bob_session.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    const saved = try bob_session.toBytes(buf);
    var restored: olm.Session = undefined;
    try olm.Session.fromBytes(gpa, saved, &restored);
    defer restored.deinit(gpa);
    const thanks = try restored.decrypt(gpa, &next, io);
    defer gpa.free(thanks);
    std.debug.print("restored session read: {s}\n", .{thanks});

    // A message tampered with in transit is refused (and the session is unchanged).
    var m = try alice_session.encrypt(gpa, "tamper with me");
    defer m.deinit(gpa);
    m.normal.mac[0] ^= 1;
    if (restored.decrypt(gpa, &m, io)) |p| {
        gpa.free(p);
        return error.TamperedMessageAccepted;
    } else |err| std.debug.print("tampered message refused: {s}\n", .{@errorName(err)});
}
