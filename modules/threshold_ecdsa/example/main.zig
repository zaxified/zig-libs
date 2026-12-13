// SPDX-License-Identifier: MIT

//! What a custody service does with `threshold_ecdsa`: a 2-of-3 signing committee becomes
//! a 3-of-5 one (two nodes join, the policy tightens) — same public key, so every address
//! and every verifier stays as it was, and the secret key is never assembled anywhere.
//!
//! The key comes from the dealer-free keygen (run here in-process by the `sim` driver; a
//! deployment runs one `keygen.Party` per node). Two of the old nodes deal their shares
//! with `reshare.feldman.Dealer`; each of the five new nodes checks what it got with
//! `reshare.feldman.Receiver`. A real deployment would use `reshare.Party`, which also
//! gives the new committee fresh Paillier / ring-Pedersen aux info (needed to sign) and
//! makes it confirm the result before the old nodes erase their shares; that needs
//! pregenerated 1536-bit safe primes, which take minutes to make, so this example shows
//! the share layer only.
//!
//! Built against the PUBLISHED module (`@import("threshold_ecdsa")`, `deps` only): if a
//! type needed to call the API is not public, this file stops compiling.
//!
//! One thing a consumer must not copy from this file: the fixed PRNG seed below. Every
//! call takes a `std.Random`; a deployment passes a CSPRNG-backed one. The literal here
//! exists only so the run is reproducible.

const std = @import("std");
const tecdsa = @import("threshold_ecdsa");
const feldman = tecdsa.reshare.feldman;

/// FOR THIS EXAMPLE ONLY — see the module doc comment above.
const reproducible_seed: u64 = 0xC0FFEE_1234;

pub fn main() !void {
    var gpa_state: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa_state.deinit();
    const gpa = gpa_state.allocator();
    var prng: std.Random.DefaultPrng = .init(reproducible_seed);
    const random = prng.random();

    // ── the existing 2-of-3 key ────────────────────────────────────────────────────
    var old: [3]tecdsa.CoreKeyShare = undefined;
    var sim: tecdsa.sim.Sim = .{ .allocator = gpa, .random = random };
    try sim.keygen("custody: customer 42 keygen", 2, .{}, &old);
    defer for (&old) |*s| s.deinit();

    // ── the public plan every node agrees on ───────────────────────────────────────
    const dealers = [_]u16{ 0, 2 }; // any 2 old nodes suffice; node 1 is offline today
    const params: feldman.Params = .{
        .old_t = 2,
        .old_public_shares = old[0].public_shares,
        .shared_public_key = old[0].shared_public_key,
        .chain_code = old[0].chain_code,
        .dealers = &dealers,
        .new_t = 3,
        .new_n = 5,
    };

    const sid = "custody: customer 42 reshare 2026-12"; // unique per resharing, the same at every node

    // ── the old nodes deal (shares go over confidential channels) ──────────────────
    var shares: [3][5]feldman.DealtShare = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&shares));
    var dealings: [3]feldman.Dealing = @splat(.{ .session = @splat(0), .commitments = &.{} });
    var dealer_state: [dealers.len]feldman.Dealer = undefined;
    var made: usize = 0;
    defer for (dealer_state[0..made]) |*d| d.deinit();
    for (dealers, 0..) |i, k| {
        try feldman.Dealer.init(gpa, &old[i], &params, sid, random, &dealer_state[k]);
        made += 1;
        dealings[i] = try dealer_state[k].deal(&shares[i]);
    }

    // ── each new node checks its shares against the dealers' commitments ─────────
    var new: [5]tecdsa.CoreKeyShare = undefined;
    var done: usize = 0;
    defer for (new[0..done]) |*s| s.deinit();
    for (0..5) |j| {
        var rx: feldman.Receiver = undefined;
        try feldman.Receiver.init(gpa, &params, sid, @intCast(j), &rx);
        defer rx.deinit();
        var mine: [3]feldman.DealtShare = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&mine));
        for (&mine, 0..) |*m, i| m.* = shares[i][j];
        rx.finish(&dealings, &mine, &new[j]) catch |err| {
            // A bad share or commitment names the dealer: rerun without it.
            std.debug.print("node {d} refused the dealing ({t}); blamed dealers: 0x{x}\n", .{ j, err, rx.blame });
            return;
        };
        done += 1;
    }

    // ── what the service checks before the old nodes erase their shares ───────────
    for (&new) |*s| {
        if (!std.mem.eql(u8, &s.shared_public_key, &old[0].shared_public_key)) return error.KeyChanged;
        if (!std.mem.eql(u8, std.mem.sliceAsBytes(s.public_shares), std.mem.sliceAsBytes(new[0].public_shares))) return error.TablesDisagree;
    }
    std.debug.print("2-of-3 -> 3-of-5 under the same key {x}\n", .{old[0].shared_public_key});
    std.debug.print("old shares may now be erased; presignatures of the old shares are void (bind new ones to presignature_store.keyEpoch)\n", .{});
}
