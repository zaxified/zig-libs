// SPDX-License-Identifier: MIT

//! Dead-stack residue probe for the keyed entry points (review 2026-10-08;
//! found through `bolt8`'s transport), kept in the module per
//! `CONVENTIONS.md` §9. Method as `p256`'s
//! `stackprobe_test.zig` (direct region, 2026-10-08: the earlier "scan a local
//! buffer at the call's depth" form was blind to the top few hundred bytes of
//! the measured call): paint a stack region below the probe, run one call under
//! a `PAD`-deep shim, snapshot the region and count 32-byte needles in the
//! snapshot. ReleaseFast/ReleaseSmall only — Debug and ReleaseSafe fill
//! `undefined` with 0xaa, so the scan cannot see a dead frame there (the push
//! lane runs it in ReleaseFast: `test.sh`'s `run_rf_only`).
//!
//! The needles are the key (its bytes are also its eight little-endian state
//! words) and the AEAD's one-time Poly1305 key `r ‖ s` (the first 32 bytes of
//! keystream block 0), plus `r` clamped. Every length runs three times: as shipped
//! (short calls are std's code), with `force_wide` and with `force_std` (the
//! route of a target without vector registers), so every engine is
//! measured. Inputs and outputs are globals, so a hit is a copy left in a
//! dead frame.
//!
//! ⛔ A zero is only readable next to the two controls in the same binary: a
//! NEGATIVE control (a call that never sees a secret, must find 0) and a
//! POSITIVE control (a call that parks a secret in a local, must find it).

const std = @import("std");
const builtin = @import("builtin");
const cp = @import("root.zig");

const WINDOW = 256 * 1024;
const needle_count = 5;
const needle_names = [needle_count][]const u8{ "key", "poly key r||s", "poly key r clamped || s", "XChaCha subkey", "XChaCha poly key r||s" };

const PAD = 2048;

var region_lo: usize = 0;
var snap: [WINDOW]u8 = undefined;

/// An address inside a frame called from the probe, at the depth
/// `paint`/`shim`/`snapshot` start at.
noinline fn stackHere() usize {
    var x: u8 = 0;
    std.mem.doNotOptimizeAway(&x);
    return @intFromPtr(&x);
}

noinline fn paint() void {
    const p: [*]volatile u8 = @ptrFromInt(region_lo);
    for (0..WINDOW) |i| p[i] = 0xC7;
}

/// Run `call` `PAD` bytes deeper than the probe, so its frames lie inside the
/// region. `pad` is touched after the call too, so it cannot be a tail call.
noinline fn shim(call: *const fn () void) void {
    var pad: [PAD]u8 = undefined;
    std.mem.doNotOptimizeAway(&pad);
    call();
    std.mem.doNotOptimizeAway(&pad);
}

noinline fn snapshot() void {
    const p: [*]const volatile u8 = @ptrFromInt(region_lo);
    for (&snap, 0..) |*d, i| d.* = p[i];
}

/// How deep the last call's frames reached below the region's top.
fn dirtyDepth() usize {
    var i: usize = 0;
    while (i < WINDOW and snap[i] == 0xC7) : (i += 1) {}
    return WINDOW - i;
}

/// Zero the callee-saved registers before a measured call: they still hold
/// the TEST's values (needles it just computed) and the call's prologue
/// spills them into its frame, where the scan would credit them to the call.
inline fn scrubCalleeSaved() void {
    if (builtin.cpu.arch == .x86_64) asm volatile (
        \\xorl %%ebx, %%ebx
        \\xorl %%r12d, %%r12d
        \\xorl %%r13d, %%r13d
        \\xorl %%r14d, %%r14d
        \\xorl %%r15d, %%r15d
        ::: .{ .rbx = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true });
}

/// `inline`: as its own frame it would run the call deeper than the region top.
inline fn measure(call: *const fn () void) void {
    scrubCalleeSaved();
    paint();
    shim(call);
    snapshot();
    if (call != &callInnocent and call != &callLeaky) residueCheck("a call `measure` ran");
}

fn scan(needles: *const [needle_count][32]u8) [needle_count]usize {
    var hits: [needle_count]usize = @splat(0);
    var i: usize = 0;
    while (i + 32 <= WINDOW) : (i += 1) {
        for (needles, &hits) |*nd, *h| {
            if (std.mem.eql(u8, snap[i..][0..32], nd)) h.* += 1;
        }
    }
    return hits;
}

/// Negative control: public data only, same depth.
noinline fn callInnocent() void {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("public", &out, .{});
    std.mem.doNotOptimizeAway(&out);
}

/// Positive control: parks a secret in a stack local and returns.
noinline fn callLeaky() void {
    var local: [512]u8 = undefined;
    @memset(&local, 0);
    local[100..132].* = key;
    std.mem.doNotOptimizeAway(&local);
}

const key: [32]u8 = blk: {
    var k: [32]u8 = undefined;
    for (&k, 0..) |*b, i| b.* = @intCast(0x80 + i * 3);
    break :blk k;
};
const nonce: [12]u8 = @splat(0x24);
const xnonce: [24]u8 = @splat(0x35);
const ad = "probe associated data";

var msg_len: usize = 0;
var plain: [4096]u8 = @splat(0x61);
var cipher: [4096]u8 = undefined;
var back: [4096]u8 = undefined;
var tag: [16]u8 = undefined;

noinline fn callEncrypt() void {
    cp.ChaCha20Poly1305.encrypt(cipher[0..msg_len], &tag, plain[0..msg_len], ad, nonce, key);
}
noinline fn callDecrypt() void {
    cp.ChaCha20Poly1305.decrypt(back[0..msg_len], cipher[0..msg_len], tag, ad, nonce, key) catch unreachable;
}
noinline fn callXor() void {
    cp.ChaCha20.xor(cipher[0..msg_len], plain[0..msg_len], 1, key, nonce);
}
noinline fn callStream() void {
    cp.ChaCha20.stream(cipher[0..msg_len], 1, key, nonce);
}
noinline fn callXEncrypt() void {
    cp.XChaCha20Poly1305.encrypt(cipher[0..msg_len], &tag, plain[0..msg_len], ad, xnonce, key);
}
noinline fn callXDecrypt() void {
    cp.XChaCha20Poly1305.decrypt(back[0..msg_len], cipher[0..msg_len], tag, ad, xnonce, key) catch unreachable;
}
noinline fn callXXor() void {
    cp.XChaCha20.xor(cipher[0..msg_len], plain[0..msg_len], 1, key, xnonce);
}
noinline fn callXor64() void {
    cp.ChaCha20With64BitNonce.xor(cipher[0..msg_len], plain[0..msg_len], 1, key, nonce[0..8].*);
}

const calls = [_]struct { name: []const u8, call: *const fn () void }{
    .{ .name = "AEAD encrypt", .call = callEncrypt },
    .{ .name = "AEAD decrypt", .call = callDecrypt },
    .{ .name = "ChaCha20.xor", .call = callXor },
    .{ .name = "ChaCha20.stream", .call = callStream },
    .{ .name = "XAEAD encrypt", .call = callXEncrypt },
    .{ .name = "XAEAD decrypt", .call = callXDecrypt },
    .{ .name = "XChaCha20.xor", .call = callXXor },
    .{ .name = "ChaCha20/64.xor", .call = callXor64 },
};

const lengths = [_]usize{ 16, 100, 200, 1024, 4096 };

test "STACKPROBE (review 2026-10-08): no key residue on the dead stack after the AEAD and the stream cipher" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    defer {
        cp.force_wide = false;
        cp.force_std = false;
    }

    var poly: [32]u8 = @splat(0);
    std.crypto.stream.chacha.ChaCha20IETF.xor(&poly, &poly, 0, key, nonce);
    var clamped = poly;
    for (clamped[0..16], [16]u8{ 0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f }) |*b, m| b.* &= m;
    // XChaCha: the subkey is HChaCha20(key, xnonce[0..16]), cross-checked
    // against std (its XChaCha20 keystream must equal ChaCha20 under the
    // subkey and nonce 0000 ‖ xnonce[16..24]); its block 0 is the poly key.
    var xsub: [32]u8 = undefined;
    cp.hchacha20(&xsub, &key, xnonce[0..16]);
    {
        const z: [64]u8 = @splat(0);
        var want: [64]u8 = undefined;
        var got: [64]u8 = undefined;
        var sub_nonce: [12]u8 = @splat(0);
        sub_nonce[4..].* = xnonce[16..24].*;
        std.crypto.stream.chacha.XChaCha20IETF.xor(&want, &z, 0, key, xnonce);
        std.crypto.stream.chacha.ChaCha20IETF.xor(&got, &z, 0, xsub, sub_nonce);
        try std.testing.expectEqualSlices(u8, &want, &got);
    }
    var xpoly: [32]u8 = @splat(0);
    std.crypto.stream.chacha.XChaCha20IETF.xor(&xpoly, &xpoly, 0, key, xnonce);
    const needles = [needle_count][32]u8{ key, poly, clamped, xsub, xpoly };

    region_lo = stackHere() - PAD - WINDOW;

    measure(callInnocent);
    const neg = scan(&needles);
    measure(callLeaky);
    const pos = scan(&needles);

    var bad = false;
    var report: [3][lengths.len][calls.len][needle_count]usize = @splat(@splat(@splat(@splat(0))));
    var depth: [3][lengths.len][calls.len]usize = @splat(@splat(@splat(0)));
    for (0..3) |engine| {
        // No build of a target without vector registers holds the wide engine;
        // expanded to scalar code its frames are deeper than the burn.
        if (engine == 1 and !cp.vectors) continue;
        cp.force_wide = engine == 1;
        cp.force_std = engine == 2;
        for (lengths, 0..) |len, li| {
            msg_len = len;
            callEncrypt(); // decrypt needs a valid tag
            for (calls, 0..) |c, ci| {
                for (0..3) |_| {
                    measure(c.call);
                    for (&report[engine][li][ci], scan(&needles)) |*t, x| t.* += x;
                }
                measure(c.call);
                depth[engine][li][ci] = dirtyDepth();
                for (report[engine][li][ci]) |x| bad = bad or x != 0;
            }
        }
    }
    for (neg) |x| bad = bad or x != 0;
    bad = bad or pos[0] < 1;

    // Printed only on failure: the lane treats stderr from a passing test as
    // a FAIL (scripts/lib/test-lib.sh).
    if (bad) {
        std.debug.print("\n=== STACKPROBE chachapoly ({t}) NEG={any} POS={d} ===\n", .{ builtin.mode, neg, pos[0] });
        for (0..3) |engine| for (lengths, 0..) |len, li| for (calls, 0..) |c, ci| {
            const r = report[engine][li][ci];
            std.debug.print("  {s:<5} {d:>4} B {s:<16} dirty={d:>5} B", .{ ([_][]const u8{ "ship", "wide", "std" })[engine], len, c.name, depth[engine][li][ci] });
            for (needle_names, r) |n, x| {
                if (x != 0) std.debug.print("  {s}={d}", .{ n, x });
            }
            std.debug.print("\n", .{});
        };
        return error.TestUnexpectedResult;
    }
}

// ── residue rule (`testkit.stackprobe.residueOf`, 2026-11-23) ───────────────
//
// The needles above are a model of the secrets. The shared engine's residue
// rule needs none: in a snapshot with a burn (the longest zero run, at least
// 512 B), a byte deeper than the burn's top that is neither zero nor paint is
// a frame the burn did not reach, whatever it held. It runs over this probe's
// own snapshot after every measured call (`measure`, the two controls excepted), so no call is re-run
// (protocol rounds cannot be). Origin: falcon, 2026-11-23 — a keygen burn cut
// to 4 KiB passed the needle probe and failed this rule. A snapshot without
// such a run (a call that does not burn) is not judged. Failures print here
// and are asserted by the last test in this file.
var residue_failures: usize = 0;
fn residueCheck(label: []const u8) void {
    const r = @import("testkit").stackprobe.residueOf(&snap, 0xC7, 512);
    // Burn presence (2026-11-26): a snapshot with no zero run is "not judged" by the residue rule, so a
    // removed entry-point burn passed this probe unless a named needle survived (dtls 1.3, whole-module
    // mutation run). Every measured call must burn.
    if (r.burn_len == 0) {
        residue_failures += 1;
        std.debug.print("\n=== STACKPROBE burn missing ({t}): {s}: no zero run of the minimum burn length in the snapshot ===\n", .{ builtin.mode, label });
        return;
    }
    if (r.residue_bytes == 0) return;
    residue_failures += 1;
    std.debug.print("\n=== STACKPROBE residue rule ({t}): {s}: {d} B below the burn (burn {d} B from {d} B, deepest {d} B) ===\n", .{ builtin.mode, label, r.residue_bytes, r.burn_len, r.burn_top, r.residue_deepest });
}

test "STACKPROBE residue rule: no measured call left a frame below its burn" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    try std.testing.expectEqual(@as(usize, 0), residue_failures);
}
