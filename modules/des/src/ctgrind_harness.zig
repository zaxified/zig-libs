// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s Hardening
//! line. Run it through `../../../scripts/checks/ctgrind.sh des`, which builds
//! every mode/taint combination and prints the control table.
//!
//! Not wired into `zig build test-des`: memcheck's context count is valgrind's
//! own output. `zig build check-ctgrind` only compiles it.
//!
//!  * `des` — the 8-byte key and two blocks tainted: `Des.init` (PC-1, the
//!    key schedule), `encryptBlock`, `decryptBlock` and `decryptCbc` over the
//!    tainted ciphertext (the IV is public).
//!  * `tdes` — the same for `TripleDes` with a tainted 24-byte key.
//!
//! Every result is printed as `ctgrind_result={x}` over its bytes; the hex
//! formatter is not constant-time, so the total is non-zero while the in-file
//! count is zero.

const std = @import("std");
const builtin = @import("builtin");
const des = @import("root.zig");

const Target = enum { des, tdes };
const Taint = enum { yes, no };

fn secretBytes(comptime n: usize, label: []const u8) [n]u8 {
    var full: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(label, &full, .{});
    return full[0..n].*;
}

fn print(bytes: []const u8) void {
    std.debug.print("ctgrind_result={x}\n", .{bytes});
}

fn runDes(t: Taint) void {
    var key = secretBytes(8, "ctgrind-des-key-v1");
    var pt = secretBytes(16, "ctgrind-des-pt-v1");
    const iv = secretBytes(8, "ctgrind-des-iv-v1"); // public
    if (t == .yes) {
        std.valgrind.memcheck.makeMemUndefined(&key);
        std.valgrind.memcheck.makeMemUndefined(&pt);
    }
    const ctx = des.Des.init(key);
    var out: [16]u8 = undefined;
    ctx.encryptBlock(out[0..8], pt[0..8]);
    print(out[0..8]);
    ctx.decryptBlock(out[8..16], pt[8..16]);
    print(out[8..16]);
    var cbc = pt;
    des.decryptCbc(ctx, iv, &cbc) catch unreachable;
    print(&cbc);
}

fn runTdes(t: Taint) void {
    var key = secretBytes(24, "ctgrind-tdes-key-v1");
    var pt = secretBytes(16, "ctgrind-tdes-pt-v1");
    const iv = secretBytes(8, "ctgrind-tdes-iv-v1"); // public
    if (t == .yes) {
        std.valgrind.memcheck.makeMemUndefined(&key);
        std.valgrind.memcheck.makeMemUndefined(&pt);
    }
    const ctx = des.TripleDes.init(key);
    var out: [16]u8 = undefined;
    ctx.encryptBlock(out[0..8], pt[0..8]);
    print(out[0..8]);
    ctx.decryptBlock(out[8..16], pt[8..16]);
    print(out[8..16]);
    var cbc = pt;
    des.decryptCbc(&ctx, iv, &cbc) catch unreachable;
    print(&cbc);
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse
        return error.UnknownTarget;
    const taint = std.meta.stringToEnum(Taint, it.next() orelse return error.MissingTaint) orelse
        return error.UnknownTaint;

    std.debug.print("valgrind_support={} target={t}\n", .{ builtin.valgrind_support, target });
    switch (target) {
        .des => runDes(taint),
        .tdes => runTdes(taint),
    }
}
