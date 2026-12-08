// SPDX-License-Identifier: MIT

//! Dead-stack probe for the key-schedule entry points (`testkit.stackprobe`):
//! residue below each burn, and the key and the context written as needles in
//! any frame. ReleaseFast only (`skipUnlessOptimized`, a runtime skip, so the
//! body is type-checked in every mode).

const std = @import("std");
const root = @import("root.zig");
const sp = @import("testkit").stackprobe;

const P = sp.Probe(.{ .window = 32 * 1024 });

var key16: [16]u8 = undefined;
var key32: [32]u8 = undefined;
var enc128: root.Aes128.EncryptCtx = undefined;
var dec128: root.Aes128.DecryptCtx = undefined;
var enc256: root.Aes256.EncryptCtx = undefined;
var dec256: root.Aes256.DecryptCtx = undefined;
var words: [60]u32 = undefined;

fn enc128W(k: *const [16]u8) root.Aes128.EncryptCtx {
    return root.Aes128.initEnc(k.*);
}
fn expand8(out: *[60]u32, k: *const [32]u8) void {
    root.expandKey(8, out, k);
}
fn dec256W(k: *const [32]u8) root.Aes256.DecryptCtx {
    return root.Aes256.initDec(k.*);
}

test "STACKPROBE: no key or round-key residue after initEncInto / initDecInto / expandKey" {
    try sp.skipUnlessOptimized();
    var full: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("aesct probe key", &full, .{});
    key32 = full;
    key16 = full[0..16].*;
    // Reference images first, so every call below has a non-uniform needle
    // for the schedule it writes.
    root.Aes128.initEncInto(&enc128, &key16);
    root.Aes128.initDecInto(&dec128, &key16);
    root.Aes256.initEncInto(&enc256, &key32);
    root.Aes256.initDecInto(&dec256, &key32);
    root.expandKey(8, &words, &key32);
    const e128 = std.mem.toBytes(enc128);
    const d128 = std.mem.toBytes(dec128);
    const e256 = std.mem.toBytes(enc256);
    const d256 = std.mem.toBytes(dec256);
    const w = std.mem.toBytes(words);
    _ = try P.run("Aes128.initEncInto", root.Aes128.initEncInto, .{ &enc128, &key16 }, &.{ &key16, &e128 }, .{});
    _ = try P.run("Aes128.initDecInto", root.Aes128.initDecInto, .{ &dec128, &key16 }, &.{ &key16, &e128, &d128 }, .{});
    _ = try P.run("Aes256.initEncInto", root.Aes256.initEncInto, .{ &enc256, &key32 }, &.{ &key32, &e256 }, .{});
    _ = try P.run("Aes256.initDecInto", root.Aes256.initDecInto, .{ &dec256, &key32 }, &.{ &key32, &e256, &d256 }, .{});
    _ = try P.run("expandKey(8)", expand8, .{ &words, &key32 }, &.{ &key32, &w }, .{});
    // A by-value context lands in the probe's call frame by shape, so `init*`
    // is checked by the residue rule only.
    _ = try P.run("Aes128.initEnc", enc128W, .{&key16}, &.{}, .{});
    _ = try P.run("Aes256.initDec", dec256W, .{&key32}, &.{}, .{});
}
