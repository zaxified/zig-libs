// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s Hardening
//! line. Run it through `../../../scripts/checks/ctgrind.sh aesct`, which
//! builds every mode/taint combination and prints the control table.
//!
//! Not wired into `zig build test-aesct`: memcheck's context count is
//! valgrind's own output. `zig build check-ctgrind` only compiles it.
//!
//! ## What this measures
//!
//!  * `schedule` — the module's own code alone: `subWord`, `invMixColumn` and
//!    `expandKey` for 4, 6 and 8 key words, key tainted. The claim the module
//!    exists for, on any CPU.
//!  * `enc` — key and four plaintext blocks tainted: `Aes128`/`Aes256`
//!    `initEnc` and `initEncInto`, then std's `encrypt` and `encryptWide(4)`
//!    on the contexts.
//!  * `dec` — key and four ciphertext blocks tainted: `initDec`,
//!    `initDecInto`, then `decrypt` and `decryptWide(4)`.
//!
//! `enc`/`dec` measure the backend the build's CPU selects. `ctgrind.sh` pins
//! `-Dcpu=skylake` (AES-NI: std's own `init`); `CTGRIND_CPU=x86_64` measures
//! the software backend, where the contexts are built from this module's
//! schedule and the rounds are std's bitsliced core — the case std's own
//! `initEnc` does not cover (its `expandKey` loads `sbox_lookup` at
//! key-dependent addresses).
//!
//! ## The propagation witness
//!
//! Every result is printed as `ctgrind_result={x}` over its bytes; the hex
//! formatter is not constant-time, so the total is non-zero while the in-file
//! count is zero.

const std = @import("std");
const builtin = @import("builtin");
const aesct = @import("root.zig");

const Target = enum { schedule, enc, dec };
const Taint = enum { yes, no };

fn secretBytes(comptime n: usize, label: []const u8) [n]u8 {
    var full: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(label, &full, .{});
    return full[0..n].*;
}

fn print(bytes: []const u8) void {
    std.debug.print("ctgrind_result={x}\n", .{bytes});
}

fn runSchedule(t: Taint) void {
    var key = secretBytes(32, "ctgrind-aesct-key-v1");
    if (t == .yes) std.valgrind.memcheck.makeMemUndefined(&key);
    var w: [60]u32 = undefined;
    aesct.expandKey(4, w[0..44], key[0..16]);
    print(std.mem.sliceAsBytes(w[0..44]));
    aesct.expandKey(6, w[0..52], key[0..24]);
    print(std.mem.sliceAsBytes(w[0..52]));
    aesct.expandKey(8, &w, &key);
    print(std.mem.sliceAsBytes(&w));
    const k0 = std.mem.readInt(u32, key[0..4], .little);
    const out = [2]u32{ aesct.subWord(k0), aesct.invMixColumn(k0) };
    print(std.mem.sliceAsBytes(&out));
}

fn runEnc(t: Taint) void {
    var key = secretBytes(32, "ctgrind-aesct-key-v1");
    var pt = secretBytes(64, "ctgrind-aesct-pt-v1");
    if (t == .yes) {
        std.valgrind.memcheck.makeMemUndefined(&key);
        std.valgrind.memcheck.makeMemUndefined(&pt);
    }
    var out: [64]u8 = undefined;
    const c128 = aesct.Aes128.initEnc(key[0..16].*);
    c128.encrypt(out[0..16], pt[0..16]);
    print(out[0..16]);
    var c256: aesct.Aes256.EncryptCtx = undefined;
    aesct.Aes256.initEncInto(&c256, &key);
    c256.encryptWide(4, &out, &pt);
    print(&out);
    var c128b: aesct.Aes128.EncryptCtx = undefined;
    aesct.Aes128.initEncInto(&c128b, key[0..16]);
    c128b.encryptWide(4, &out, &pt);
    print(&out);
    const c256b = aesct.Aes256.initEnc(key);
    c256b.encrypt(out[0..16], pt[0..16]);
    print(out[0..16]);
}

fn runDec(t: Taint) void {
    var key = secretBytes(32, "ctgrind-aesct-key-v1");
    var ct = secretBytes(64, "ctgrind-aesct-ct-v1");
    if (t == .yes) {
        std.valgrind.memcheck.makeMemUndefined(&key);
        std.valgrind.memcheck.makeMemUndefined(&ct);
    }
    var out: [64]u8 = undefined;
    const d128 = aesct.Aes128.initDec(key[0..16].*);
    d128.decrypt(out[0..16], ct[0..16]);
    print(out[0..16]);
    var d256: aesct.Aes256.DecryptCtx = undefined;
    aesct.Aes256.initDecInto(&d256, &key);
    d256.decryptWide(4, &out, &ct);
    print(&out);
    var d128b: aesct.Aes128.DecryptCtx = undefined;
    aesct.Aes128.initDecInto(&d128b, key[0..16]);
    d128b.decryptWide(4, &out, &ct);
    print(&out);
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse
        return error.UnknownTarget;
    const taint = std.meta.stringToEnum(Taint, it.next() orelse return error.MissingTaint) orelse
        return error.UnknownTaint;

    std.debug.print("valgrind_support={} target={t} hw={}\n", .{ builtin.valgrind_support, target, aesct.has_hardware_support });
    switch (target) {
        .schedule => runSchedule(taint),
        .enc => runEnc(taint),
        .dec => runDec(taint),
    }
}
