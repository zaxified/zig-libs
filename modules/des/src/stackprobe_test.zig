// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) for the key schedule (2026-12-05):
//! `Des.initInto` / `TripleDes.initInto` must leave neither the key nor the
//! round keys on the dead stack. The by-value `init`s were probed first and
//! left round-key bytes at 135..503 B below the entry (72 needle windows: the
//! schedule's local array, plus the by-value key copies, which are the
//! caller's); they now wrap the `initInto`s. Needles only: nothing here burns, so there is no residue
//! rule. The EDE middle block (`TripleDes.encryptBlock`'s `t`, 8 bytes) is NOT
//! probed: `testkit.stackprobe`'s needle window is 16 bytes (`readInt(u128)`),
//! `Config.w` below 16 does not compile. ReleaseFast only (`skipUnlessOptimized`).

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
}
