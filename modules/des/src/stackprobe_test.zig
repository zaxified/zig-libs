// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) for the key schedule (2026-12-05):
//! `Des.initInto` / `TripleDes.initInto` must leave neither the key nor the
//! round keys on the dead stack. The by-value `init`s were probed first and
//! left round-key bytes at 135..503 B below the entry (72 needle windows: the
//! schedule's local array, plus the by-value key copies, which are the
//! caller's); they now wrap the `initInto`s. Needles only: nothing here burns, so there is no residue
//! rule. The EDE middle block (`TripleDes.encryptBlock`'s `t`, 8 bytes) is probed
//! by a second probe with an 8-byte needle window (`.w = 8`, 2026-12-05): the
//! two `secureZero(t)` wipes are observed there, `encryptBlock`/`decryptBlock`
//! for EDE3 and EDE2 keys. ReleaseFast only (`skipUnlessOptimized`).

const std = @import("std");
const root = @import("root.zig");
const sp = @import("testkit").stackprobe;

const P = sp.Probe(.{ .window = 64 * 1024 });
var key: [24]u8 = undefined;
var tdes: root.TripleDes = undefined;
var des_sink: root.Des = undefined;

fn initTdes(k: *const [24]u8) void {
    root.TripleDes.initInto(&tdes, k);
}

fn initDes(k: *const [8]u8) void {
    root.Des.initInto(&des_sink, k);
}

test "STACKPROBE: TripleDes.initInto and Des.initInto leave no key or round-key residue" {
    try sp.skipUnlessOptimized();
    // 24 bytes of key material, all distinct enough to be needles.
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("des probe key", &h, .{});
    @memcpy(&key, h[0..24]);
    // The round keys the call writes into `tdes` are secret too: their bytes
    // must not appear below the call's own frame either (the key schedule's
    // local array is copied into the result).
    _ = try P.run("TripleDes.initInto", initTdes, .{&key}, &.{ &key, std.mem.asBytes(&tdes) }, .{ .burn = false, .residue = false });
    _ = try P.run("Des.initInto", initDes, .{key[0..8]}, &.{std.mem.asBytes(&des_sink)}, .{ .burn = false, .residue = false });
    // `k`, the key after PC-1 (FIPS 46-3 table, 56 bits in a u64), is a local of `initInto` that is wiped.
    var k56 = pc1Key(key[0..8]);
    const r = try P8.run("Des.initInto PC-1 value", initDes, .{key[0..8]}, &.{std.mem.asBytes(&k56)}, .{ .burn = false, .residue = false });
    try std.testing.expectEqual(@as(usize, 0), r.unprobed_secrets);
}

const pc1 = [56]u8{
    57, 49, 41, 33, 25, 17, 9,  1,  58, 50, 42, 34, 26, 18,
    10, 2,  59, 51, 43, 35, 27, 19, 11, 3,  60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7,  62, 54, 46, 38, 30, 22,
    14, 6,  61, 53, 45, 37, 29, 21, 13, 5,  28, 20, 12, 4,
};

/// PC-1 of an 8-byte key, bit 1 = the MSB of the big-endian key.
fn pc1Key(k: *const [8]u8) u64 {
    const x = std.mem.readInt(u64, k, .big);
    var out: u64 = 0;
    for (pc1) |pos| {
        const sh: u6 = @intCast(64 - @as(u8, pos));
        out = (out << 1) | ((x >> sh) & 1);
    }
    return out;
}

// ── the EDE middle block ─────────────────────────────────────────────────────

/// 8-byte needle window; 6 distinct bytes are enough (a random block has them
/// with probability 99.9%, zero runs and counters do not).
const P8 = sp.Probe(.{ .window = 64 * 1024, .w = 8, .min_distinct = 6 });
var blk_in: [8]u8 = undefined;
var blk_out: [8]u8 = undefined;
var mid1: [8]u8 = undefined; // after the first DES step
var mid2: [8]u8 = undefined; // after the middle DES step: `t` at the third step

fn encBlock(d: *const root.TripleDes) void {
    d.encryptBlock(&blk_out, &blk_in);
}

fn decBlock(d: *const root.TripleDes) void {
    d.decryptBlock(&blk_out, &blk_in);
}

fn probeEde(comptime label: []const u8, d: *const root.TripleDes) !void {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("des probe block " ++ label, &h, .{});
    @memcpy(&blk_in, h[0..8]);
    // The intermediate blocks, recomputed from the single-DES steps (which
    // are not wiped and not under test): both values live in `t`.
    d.k1.encryptBlock(&mid1, &blk_in);
    d.k2.decryptBlock(&mid2, &mid1);
    const enc = try P8.run(label ++ " encryptBlock", encBlock, .{d}, &.{ &mid1, &mid2 }, .{ .burn = false, .residue = false });
    try std.testing.expectEqual(@as(usize, 0), enc.unprobed_secrets);
    // decrypt: t = D(k3, in), then E(k2, t)
    d.k3.decryptBlock(&mid1, &blk_in);
    d.k2.encryptBlock(&mid2, &mid1);
    const dec = try P8.run(label ++ " decryptBlock", decBlock, .{d}, &.{ &mid1, &mid2 }, .{ .burn = false, .residue = false });
    try std.testing.expectEqual(@as(usize, 0), dec.unprobed_secrets);
}

test "STACKPROBE: TripleDes.encryptBlock/decryptBlock leave no middle block on the dead stack" {
    try sp.skipUnlessOptimized();
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("des probe ede key", &h, .{});
    const ede3 = root.TripleDes.init(h[0..24].*);
    try probeEde("EDE3", &ede3);
    const ede2 = root.TripleDes.init2(h[0..16].*);
    try probeEde("EDE2", &ede2);
}
