// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) of the tree constructors the older
//! probes do not call: `Tree.initCached`, `Tree.initParallel` and
//! `Tree.initCachedParallel` (h5/w4, one task so every frame is on the
//! measured thread's stack). Residue below each burn, the SEED as a needle.
//! Each call builds and frees its tree (heap, not stack). ReleaseFast/
//! ReleaseSmall only. Coverage sweep 2026-11-26.

const std = @import("std");
const burn = @import("burn.zig");
const lms = @import("root.zig");
const sp = @import("testkit").stackprobe;

const Tree = lms.Tree;
const P = sp.Probe(.{ .window = 64 * 1024 });
const gpa = std.heap.page_allocator; // global-alloc-ok: the tree's heap nodes are off the measured stack; page_allocator keeps the leak checker's frames out of the measurement

var seed: [32]u8 = undefined;
var id: [16]u8 = undefined;
var tree: Tree = undefined;

fn initCachedW(s: *const [32]u8) !void {
    try Tree.initCached(&tree, gpa, .sha256_m32_h5, .sha256_n32_w4, id, s, 2);
    tree.deinit();
}
fn initParallelW(s: *const [32]u8) !void {
    try Tree.initParallel(&tree, gpa, .sha256_m32_h5, .sha256_n32_w4, id, s, .{ .io = std.testing.io, .threads = 1 });
    tree.deinit();
}
fn initCachedParallelW(s: *const [32]u8) !void {
    try Tree.initCachedParallel(&tree, gpa, .sha256_m32_h5, .sha256_n32_w4, id, s, 2, .{ .io = std.testing.io, .threads = 1 });
    tree.deinit();
}

test "STACKPROBE: Tree.initCached / initParallel / initCachedParallel leave no SEED on the dead stack" {
    try sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha256.hash("lms probe3 seed", &seed, .{});
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("lms probe3 id", &h, .{});
    id = h[0..16].*;
    const r_initCachedW = try P.run("Tree.initCached (c=2)", initCachedW, .{&seed}, &.{&seed}, .{});
    // The entry point burns burn.init_burn (F1 whole-module run, 2026-11-28): deriveX's 2 KiB burns do not.
    try std.testing.expect(r_initCachedW.burn_len >= burn.init_burn);
    const r_initParallelW = try P.run("Tree.initParallel (1 task)", initParallelW, .{&seed}, &.{&seed}, .{});
    // The entry point burns burn.init_burn (F1 whole-module run, 2026-11-28): deriveX's 2 KiB burns do not.
    try std.testing.expect(r_initParallelW.burn_len >= burn.init_burn);
    const r_initCachedParallelW = try P.run("Tree.initCachedParallel (c=2, 1 task)", initCachedParallelW, .{&seed}, &.{&seed}, .{});
    // The entry point burns burn.init_burn (F1 whole-module run, 2026-11-28): deriveX's 2 KiB burns do not.
    try std.testing.expect(r_initCachedParallelW.burn_len >= burn.init_burn);
}

// ── the worker's stack (`BuildJob.work` on an `Io.Threaded` task) ───────────
//
// With two tasks, `build` hands one `BuildJob.work` to `par.io` and runs the
// other itself. The probes above see only the calling thread; this one
// measures the worker's stack (`runWorker`: an `Io.Threaded` limited to one
// concurrent task, so it has exactly one worker thread). 16 subtrees of 2
// leaves (h5, c=1) so the worker always takes a share of the hashing.
// Backlog item of the 2026-11-28 whole-module mutation run.

var par_threaded: std.Io.Threaded = undefined;

fn initParallelWorkerW(s: *const [32]u8) !void {
    try Tree.initCachedParallel(&tree, gpa, .sha256_m32_h5, .sha256_n32_w4, id, s, 1, .{ .io = par_threaded.io(), .threads = 2 });
    tree.deinit();
}

test "STACKPROBE: Tree.initParallel's worker task leaves no SEED and no frame below its burn" {
    try sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha256.hash("lms probe3 worker seed", &seed, .{});
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("lms probe3 worker id", &h, .{});
    id = h[0..16].*;
    par_threaded = std.Io.Threaded.init(gpa, .{ .concurrent_limit = .limited(1) });
    defer par_threaded.deinit();
    const r = try P.runWorker("Tree.initCachedParallel worker (c=1, 2 tasks)", &par_threaded, initParallelWorkerW, .{&seed}, &.{&seed}, .{});
    // The worker's burn is BuildJob.work's burn.init_burn, not deriveX's 2 KiB.
    try std.testing.expect(r.burn_len >= burn.init_burn - 1024);
}
