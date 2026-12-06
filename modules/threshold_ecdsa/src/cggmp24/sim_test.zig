// SPDX-License-Identifier: MIT

//! The `sim` lockstep driver: aux info → keygen → presign + issue + combine, and full
//! signing, for (n, t) = (3, 2) and (2, 2) from the committed primes (primes.json, via
//! `testdata/spof.json`); signing with trusted-dealer keys (t = n = 3, chain code,
//! derivation path); the failure report.

const std = @import("std");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const signing = @import("signing.zig");
const sim = @import("sim.zig");
const spof = @import("spof.zig");
const spof_test = @import("spof_test.zig");
const testing = std.testing;
const Value = std.json.Value;

const spof_json = @embedFile("testdata/spof.json");

fn loadPrimes(out: []aux_info.Primes) !void {
    const parsed = try std.json.parseFromSlice(Value, testing.allocator, spof_json, .{});
    defer parsed.deinit();
    for (out, 0..) |*p, j| p.* = spof_test.primes(parsed.value, j);
}

/// aux info + keygen for `n` parties, then presigning by `presigners` (+ issue, combine)
/// and full signing by `signers`; both signatures verify under the shared key.
fn runShape(comptime n: usize, t: u16, presigners: []const u16, signers: []const u16, seed: u64) !void {
    const alloc = testing.allocator;
    var primes: [n]aux_info.Primes = undefined;
    try loadPrimes(&primes);
    var prng = std.Random.DefaultPrng.init(seed);
    var s: sim.Sim = .{ .allocator = alloc, .random = prng.random() };

    var aux: [n]protocol.AuxInfo = undefined;
    try s.auxInfo("zig-libs cggmp24 sim: aux", &primes, &aux);
    defer for (&aux) |*a| a.deinit();
    try testing.expect(s.failure == null);
    var shares: [n]protocol.CoreKeyShare = undefined;
    try s.keygen("zig-libs cggmp24 sim: keygen", t, .{}, &shares);
    defer for (&shares) |*k| k.deinit();
    for (&shares, &aux, 0..) |*k, *a, i| {
        try k.validate();
        try a.validate();
        try testing.expectEqual(@as(u16, @intCast(i)), k.i);
        try testing.expectEqualSlices(u8, &shares[0].shared_public_key, &k.shared_public_key);
        try testing.expect(a.n[i].eql(&a.p.mul(&a.q)));
    }
    const pk = &shares[0].shared_public_key;

    // presigning, then the non-interactive end with a DataToSign
    {
        const presigs = try alloc.alloc(signing.Presignature, presigners.len);
        defer alloc.free(presigs);
        var public: signing.PresignaturePublicData = undefined;
        try s.presign("zig-libs cggmp24 sim: presign", presigners, &shares, &aux, .{}, presigs, &public);
        defer public.deinit();
        const data = signing.DataToSign.digest("zig-libs cggmp24 sim: presigned message");
        const sig = try sim.signWithPresignatures(presigs, &public, data, null);
        try testing.expect(signing.verify(pk, .{ .data = data }, &sig));
        for (presigs) |*p| try testing.expect(p.used);
        // consumed: a second use is refused
        try testing.expectError(error.PresignatureUsed, sim.signWithPresignatures(presigs, &public, data, null));
    }
    // full signing with a prehashed message (allowed there, as in the crate)
    {
        const scalar = signing.DataToSign.digest("zig-libs cggmp24 sim: fully signed message").scalar;
        const pre = try signing.PrehashedDataToSign.fromScalar(&scalar);
        const sig = try s.sign("zig-libs cggmp24 sim: sign", signers, &shares, &aux, .{ .prehashed = pre }, .{});
        try testing.expect(signing.verify(pk, .{ .prehashed = pre }, &sig));
        try testing.expect(s.failure == null);
    }
}

test "cggmp24 sim: (n, t) = (3, 2): aux info, keygen, presign [2, 0] + issue + combine, full sign [1, 2]" {
    try runShape(3, 2, &.{ 2, 0 }, &.{ 1, 2 }, 0x51_3232);
}

test "cggmp24 sim: (n, t) = (2, 2): aux info, keygen, presign [0, 1] + issue + combine, full sign [1, 0]" {
    try runShape(2, 2, &.{ 0, 1 }, &.{ 1, 0 }, 0x51_2222);
}

test "cggmp24 sim: trusted-dealer keys (t = n = 3, chain code) sign under a derivation path" {
    const alloc = testing.allocator;
    var primes: [3]aux_info.Primes = undefined;
    try loadPrimes(&primes);
    var prng = std.Random.DefaultPrng.init(0x51_d0d0);
    var s: sim.Sim = .{ .allocator = alloc, .random = prng.random() };
    var shares: [3]protocol.CoreKeyShare = undefined;
    var aux: [3]protocol.AuxInfo = undefined;
    try (spof.TrustedDealer{ .n = 3, .t = 3, .hd_wallet = true }).generateKeyShares(alloc, &primes, s.random, &shares, &aux);
    defer for (&shares) |*k| k.deinit();
    defer for (&aux) |*a| a.deinit();
    const path = [_]u32{ 44, 0, 7 };
    const data = signing.DataToSign.digest("zig-libs cggmp24 sim: dealt key, child path");
    const sig = try s.sign("zig-libs cggmp24 sim: dealer sign", &.{ 2, 0, 1 }, &shares, &aux, .{ .data = data }, .{ .derivation_path = &path });
    const child = try shares[0].deriveChildPublicKey(&path);
    try testing.expect(signing.verify(&child.public_key, .{ .data = data }, &sig));
    try testing.expect(!signing.verify(&shares[0].shared_public_key, .{ .data = data }, &sig));
}

test "cggmp24 sim: a failing party is reported; nothing is left in the outputs" {
    const alloc = testing.allocator;
    var primes: [3]aux_info.Primes = undefined;
    try loadPrimes(&primes);
    primes[1].q = primes[1].p; // aux_info refuses p = q at party 1's init
    var prng = std.Random.DefaultPrng.init(1);
    var s: sim.Sim = .{ .allocator = alloc, .random = prng.random() };
    var aux: [3]protocol.AuxInfo = undefined;
    try testing.expectError(error.InvalidInput, s.auxInfo("sim fail", &primes, &aux));
    try testing.expectEqual(@as(u16, 1), s.failure.?.party);
    var shares: [3]protocol.CoreKeyShare = undefined;
    try testing.expectError(error.InvalidInput, s.keygen("sim fail", 4, .{}, &shares)); // t > n
    try testing.expectEqual(@as(u16, 0), s.failure.?.party);
    try testing.expectError(error.InvalidInput, s.sign("sim fail", &.{0}, &shares, &aux, .{ .data = signing.DataToSign.digest("m") }, .{}));
}
