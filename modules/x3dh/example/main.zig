// SPDX-License-Identifier: MIT

//! What a messaging client does with `x3dh`: fetch Bob's published prekey
//! bundle, open a session with PQXDH while Bob is offline, and let Bob, back
//! online, reconstruct the same secret from the initial message.
//!
//! The interesting part for a first-time consumer is the output. PQXDH's
//! associated data is 1632 bytes — it binds Bob's ML-KEM prekey, because
//! ML-KEM's ciphertext does not commit to the public key it was made under —
//! while a session protocol such as the `doubleratchet` module takes 64. The
//! 1632 bytes are used inside `pqInitiate`/`pqRespond`, which seal and open
//! the initial message under them; `ratchetAssociatedData` is the documented
//! bridge to a 64-byte consumer, and passing the full value there would not
//! compile, which is the point.

const std = @import("std");
const x3dh = @import("x3dh");

pub fn main() !void {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    const gpa = da.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // ── Bob, ahead of time: publish a bundle to the server ────────────────
    //
    // Bob is offline for everything below this line. That asynchrony is the
    // whole reason PQXDH exists rather than a live handshake.
    var bob_ik: x3dh.IdentityKey = undefined;
    x3dh.x3dh.generateKeyPair(io, &bob_ik);
    const signing_randomness: [64]u8 = @splat(0x5A); // from `io.random` in production
    var bob_spk: x3dh.x3dh.SignedPreKey = undefined;
    x3dh.generateSignedPreKey(&bob_ik, 1, signing_randomness, io, &bob_spk);
    var bob_opk_kp: x3dh.IdentityKey = undefined;
    x3dh.x3dh.generateKeyPair(io, &bob_opk_kp);
    // Every KEM prekey is signed, last-resort and one-time alike: a curve
    // prekey is authenticated by the DH against Bob's identity key, and a KEM
    // prekey has no such binding, so the signature is all there is.
    var bob_kem: x3dh.KemPreKey = undefined;
    x3dh.generateKemPreKey(&bob_ik, 100, true, signing_randomness, io, &bob_kem);

    const bundle: x3dh.PqPreKeyBundle = .{
        .identity_key = bob_ik.public_key,
        .signed_prekey = bob_spk.key_pair.public_key,
        .signed_prekey_id = bob_spk.id,
        .signed_prekey_signature = bob_spk.signature,
        .one_time_prekey = bob_opk_kp.public_key,
        .one_time_prekey_id = 7,
        .kem_prekey = bob_kem.key_pair.public_key.toBytes(),
        .kem_prekey_id = bob_kem.id,
        .kem_prekey_signature = bob_kem.signature,
    };

    // ── Alice: open the session ───────────────────────────────────────────
    var alice_ik: x3dh.IdentityKey = undefined;
    x3dh.x3dh.generateKeyPair(io, &alice_ik);

    // `pqInitiate` verifies BOTH of Bob's signatures before deriving
    // anything. Handling the two separately is worth the extra arm: they are
    // different keys on different rotation schedules, and "which one is
    // stale" is the first question when a bundle stops verifying.
    var opened: x3dh.pqxdh.InitiateOutput = undefined;
    x3dh.pqInitiate(gpa, &alice_ik, bundle, "", io, &opened) catch |err| switch (err) {
        error.KemPreKeyVerificationFailed => {
            std.debug.print("Bob's ML-KEM prekey signature is bad — refuse the bundle\n", .{});
            return;
        },
        error.SignedPreKeyVerificationFailed => {
            std.debug.print("Bob's curve prekey signature is bad — refuse the bundle\n", .{});
            return;
        },
        else => return err,
    };
    defer gpa.free(opened.message.ciphertext);

    std.debug.print("session opened: SK derived, KEM ciphertext {d} B, AD {d} B\n", .{
        opened.message.kem_ciphertext.len,
        opened.agreement.associated_data.len,
    });

    // ── Bob, back online: reconstruct the same secret and read it ─────────
    // `pqRespond` also opens the initial message under SK and the full AD, and
    // refuses the whole handshake (zeroing SK) if it does not authenticate.
    const bob_opk: x3dh.x3dh.OneTimePreKey = .{ .key_pair = bob_opk_kp, .id = 7 };
    var bob_opened: x3dh.pqxdh.RespondOutput = undefined;
    try x3dh.pqRespond(gpa, &bob_ik, &bob_spk, &bob_opk, &bob_kem, opened.message, &bob_opened);
    defer gpa.free(bob_opened.plaintext);
    const bob_agreement = bob_opened.agreement;
    // `timing_safe.eql`, not `std.mem.eql` — both operands are local here, so
    // there is no oracle to leak to, but this file is the reference wiring a
    // consumer copies, and comparing secret material in variable time is not
    // what it should be teaching.
    if (!std.crypto.timing_safe.eql([32]u8, bob_agreement.shared_secret, opened.agreement.shared_secret))
        @panic("PQXDH disagreed across the two sides");

    const ad = bob_agreement.ratchetAssociatedData();
    if (!std.mem.eql(u8, &ad, &opened.agreement.ratchetAssociatedData()))
        @panic("PQXDH associated data disagreed across the two sides");
    std.debug.print("Bob opened the initial message ({d} B plaintext; AD for the ratchet: {d} B)\n", .{ bob_opened.plaintext.len, ad.len });
}
