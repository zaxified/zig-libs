// SPDX-License-Identifier: MIT

//! What a messaging client does with `doubleratchet`: given the 32-byte shared
//! secret and 64 bytes of associated data a key agreement produced (here fixed
//! bytes standing in for X3DH/PQXDH output, see the `x3dh` module), seed both
//! sides, receive two messages out of order, refuse a tampered one and reply.
//!
//! The seam to notice: Bob's first ratchet key is the public key Alice
//! encrypts to (in X3DH it is Bob's signed prekey), and `initBob` takes the
//! matching key pair. After the first reply each side ratchets to fresh keys.

const std = @import("std");
const dr = @import("doubleratchet");
const X25519 = std.crypto.dh.X25519;

pub fn main() !void {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    const gpa = da.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // From the key agreement. Fixed here; a real session gets SK from X3DH/PQXDH.
    const sk: [32]u8 = @splat(0x42);
    const ad: [64]u8 = @splat(0x24);
    const bob_ratchet_key = X25519.KeyPair.generate(io);

    var alice: dr.State = undefined;
    try dr.State.initAlice(&sk, ad, bob_ratchet_key.public_key, io, &alice);
    defer alice.deinit(gpa);
    var bob: dr.State = undefined;
    dr.State.initBob(&sk, ad, &bob_ratchet_key, &bob);
    defer bob.deinit(gpa);

    // Alice sends two messages; Bob receives the second first.
    var m1 = try alice.encrypt(gpa, "first");
    defer m1.deinit(gpa);
    var m2 = try alice.encrypt(gpa, "second");
    defer m2.deinit(gpa);

    const p2 = try bob.decrypt(gpa, m2.header, m2.ciphertext, io);
    defer gpa.free(p2);
    const p1 = try bob.decrypt(gpa, m1.header, m1.ciphertext, io);
    defer gpa.free(p1);
    std.debug.print("Bob read (out of order): {s}, {s}\n", .{ p2, p1 });

    // A tampered message is refused and leaves the session usable.
    var reply = try bob.encrypt(gpa, "reply");
    defer reply.deinit(gpa);
    var damaged = try gpa.dupe(u8, reply.ciphertext);
    defer gpa.free(damaged);
    damaged[0] ^= 1;
    if (alice.decrypt(gpa, reply.header, damaged, io)) |p| {
        gpa.free(p);
        @panic("a tampered message was accepted");
    } else |err| switch (err) {
        error.MessageAuthenticationFailed => std.debug.print("tampered message refused\n", .{}),
        else => return err,
    }

    const pr = try alice.decrypt(gpa, reply.header, reply.ciphertext, io);
    defer gpa.free(pr);
    std.debug.print("Alice read: {s}\n", .{pr});
}
