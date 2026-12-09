// SPDX-License-Identifier: MIT

//! Dead-stack probe of the aux-info safe-prime generation (`aux_info.Primes.generate`):
//! the same body and burn, run at 256 bits per prime (`testing_generate_bits`), where
//! the production 1536 bits take minutes. `testkit.stackprobe`: the residue rule (no
//! frame below the burn) covers every intermediate (the candidates, montint's
//! Montgomery temporaries, the Miller-Rabin witnesses), the four kept primes are the
//! needles (their in-memory little-endian limb image and their big-endian bytes).
//!
//! This is also the evidence for montint's `prime.generateSafe` contract ("does not
//! burn the stack: the caller does"): the two `secureZero` wipes inside montint's
//! private `isProbablePrimeBe` run under this burn and are equivalent under it.
//! ReleaseFast/ReleaseSmall only (`skipUnlessOptimized`, a runtime skip).

const std = @import("std");
const sp = @import("testkit").stackprobe;
const aux_info = @import("aux_info.zig");

/// Deeper than `common.prove_stack_burn` (512 KiB), so the whole burn is in view.
const P = sp.Probe(.{ .window = 1024 * 1024 });

const bits = 256;
const n = bits / 8;

var primes: aux_info.Primes = undefined;
var csprng: std.Random.DefaultCsprng = undefined;
/// The four primes, little-endian limb image then big-endian, refreshed after each
/// call (the engine reads its needles after the call).
var images: [8][n]u8 = undefined;

fn generate(random: std.Random) void {
    aux_info.Primes.testing_generate_bits(bits, random, &primes);
    for ([_]*const @TypeOf(primes.p){ &primes.p, &primes.q, &primes.hat_p, &primes.hat_q }, 0..) |x, i| {
        const le = std.mem.asBytes(&x.v)[0..n];
        images[2 * i] = le.*;
        for (&images[2 * i + 1], 0..) |*b, j| b.* = le[n - 1 - j];
    }
}

test "STACKPROBE: Primes.generate (at 256 bits) leaves no prime and no frame below its burn" {
    try sp.skipUnlessOptimized();
    csprng = .init(@splat(0x5f));
    var secrets: [8][]const u8 = undefined;
    for (&secrets, &images) |*s, *im| s.* = im;
    _ = try P.run("Primes.generate(256)", generate, .{csprng.random()}, &secrets, .{});
    defer primes.wipe();
    // The call really produced primes (the probe did not measure an empty body).
    try std.testing.expect(primes.p.v[0] & 1 == 1 and primes.p.v[bits / 64 - 1] >> 63 == 1);
    try std.testing.expect(!primes.p.eql(&primes.q));
}
