// SPDX-License-Identifier: MIT

//! A1 audit L4, kept in the module per `CONVENTIONS.md` §9: the
//! property `wipe` exists for — that the optimiser cannot remove its zeroing —
//! is one no value test can see. `wipe: the encoded secret really is gone`
//! reads the buffer right after wiping it, which keeps even a plain `@memset`
//! alive; the audit's mutant that swapped `secureZero` for `@memset` passed
//! every test.
//!
//! This test sees it. A buffer is forced into memory by volatile writes, then
//! wiped and never read again — exactly the dead store an optimiser may
//! delete — and after the function returns a scan of the stack at that depth
//! looks for the secret. Measured at ReleaseFast: `secureZero` 0/5, plain
//! `@memset` (audit mutant M10) 5/5, a no-op (M11) 5/5. The same in ReleaseSmall and on
//! arm64 since 2026-12-25 (`fill`).
//!
//! Method as `p256`'s `stackprobe_test.zig`(the
//! earlier "scan a local buffer at the call's depth" form was blind to the top
//! few hundred bytes of the measured call): paint a stack region below the
//! probe, run one call under a `PAD`-deep shim, snapshot the region and count
//! the needle in the snapshot. ReleaseFast/ReleaseSmall only — Debug and
//! ReleaseSafe fill `undefined` with 0xaa, so the scan cannot see a dead frame
//! there.
//!
//! ⛔ A zero is only readable next to the two controls in the same binary: a
//! NEGATIVE control (a call that never sees the secret, must find 0) and a
//! POSITIVE control (the same buffer, not wiped, must be found).

const std = @import("std");
const builtin = @import("builtin");
const sb = @import("root.zig");

const WINDOW = 64 * 1024;

// Module-level, so the only stack copy of the secret is the one under test.
var secret: [sb.base64_sk_len]u8 = undefined;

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
    // The controls (`callInnocent`, the hold/park positives) are not judged.
    if (call != &callInnocent and call != &holdNoWipe and call != &holdThenWipe and call != &parkKey) residueCheck("a call `measure` ran");
}

/// Count `needle` in the last snapshot.
fn scan(needle: []const u8) usize {
    var hits: usize = 0;
    var i: usize = 0;
    while (i + needle.len <= WINDOW) : (i += 1) {
        if (std.mem.eql(u8, snap[i..][0..needle.len], needle)) hits += 1;
    }
    return hits;
}

/// Put the secret into `text`, one octet at a time. `&secret`, not `secret`: a
/// loop over the array by value is a loop over a copy of it, and in a build for
/// size that copy stays in the caller's frame, where `wipe` cannot know of it
/// (ReleaseSmall, x86_64 and arm64, 2026-12-25: this probe found its own copy, 5/5).
/// Volatile alone does not keep `text` in one piece either: arm64 ReleaseFast gave each
/// octet a stack slot of its own and the scan found nothing, wiped or not.
/// Its address handed to `doNotOptimizeAway` does. The store after that
/// is still a dead one, which the optimiser may delete.
inline fn fill(text: *[sb.base64_sk_len]u8) void {
    const p: [*]volatile u8 = text;
    for (&secret, 0..) |*b, i| p[i] = b.*;
    std.mem.doNotOptimizeAway(text);
}

/// After `wipe` nothing reads `text`, so a zeroing the optimiser may drop leaves
/// the secret behind.
noinline fn holdThenWipe() void {
    var text: [sb.base64_sk_len]u8 = undefined;
    fill(&text);
    sb.wipe(&text);
}

/// Positive control: the same buffer, not wiped.
noinline fn holdNoWipe() void {
    var text: [sb.base64_sk_len]u8 = undefined;
    fill(&text);
}

/// Negative control: public data only, same depth.
noinline fn callInnocent() void {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("public", &out, .{});
    std.mem.doNotOptimizeAway(&out);
}

test "STACKPROBE (A1 L4): wipe's zeroing survives the optimiser on a buffer nothing reads again" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    for (&secret, 0..) |*b, i| b.* = @truncate(0x41 + (i * 7) % 26);

    region_lo = stackHere() - PAD - WINDOW;

    measure(callInnocent);
    const neg = scan(&secret);
    measure(holdNoWipe);
    const pos = scan(&secret);

    var wiped: usize = 0;
    for (0..5) |_| {
        measure(holdThenWipe);
        wiped += scan(&secret);
    }
    // Printed only when an assertion below fails: the lane treats stderr from
    // a passing test as a FAIL (scripts/lib/test-lib.sh).
    errdefer std.debug.print("\n=== STACKPROBE sealedbox L4 ({t}): NEG={d} POS(not wiped)={d} wiped={d}/5 ===\n", .{ builtin.mode, neg, pos, wiped });

    try std.testing.expectEqual(@as(usize, 0), neg);
    try std.testing.expect(pos >= 1); // the scan can see an unwiped buffer
    try std.testing.expectEqual(@as(usize, 0), wiped);
}

// ── the secret-key codecs `wipe`'s doc comment tells callers to wipe after ──
//
// Wiping the caller's buffer only helps if the codec left no copy of its own
// (audit A1 L8). In value-in/value-out form, with the result wiped at once,
// `encodeSecretKeyBase64` left the raw key twice and the base64 text once per
// call (ReleaseFast), and the two parsers left the decoded key once (base64)
// and three times (hex) per call in this full test binary — though not in a
// stand-alone or a filtered one, because it depended on inlining. They now
// write into caller buffers from `noinline` codecs whose stack is zeroed.
// `encodeSecretKeyHex` and `keyPairFromSecretKey` measured clean. This checks
// all of them, each result wiped the moment it is available.

var codec_sk: [sb.secret_length]u8 = undefined;
var codec_b64: [sb.base64_sk_len]u8 = undefined;
var codec_hex: [sb.hex_sk_len]u8 = undefined;

noinline fn encodeB64AndWipe() void {
    var text: [sb.base64_sk_len]u8 = undefined;
    sb.encodeSecretKeyBase64(&text, &codec_sk);
    sb.wipe(&text);
}

noinline fn encodeHexAndWipe() void {
    var text: [sb.hex_sk_len]u8 = undefined;
    sb.encodeSecretKeyHex(&text, &codec_sk);
    sb.wipe(&text);
}

noinline fn parseB64AndWipe() void {
    var key: [sb.secret_length]u8 = undefined;
    sb.parseSecretKeyBase64(&key, &codec_b64) catch unreachable;
    sb.wipe(&key);
}

noinline fn parseHexAndWipe() void {
    var key: [sb.secret_length]u8 = undefined;
    sb.parseSecretKeyHex(&key, &codec_hex) catch unreachable;
    sb.wipe(&key);
}

noinline fn keyPairAndWipe() void {
    var kp: sb.KeyPair = undefined;
    sb.keyPairFromSecretKey(&kp, &codec_sk) catch unreachable;
    sb.wipe(&kp.secret_key);
}

/// Positive control for this test: parks the raw key in a local and returns.
noinline fn parkKey() void {
    var local: [512]u8 = undefined;
    @memset(&local, 0);
    local[100..132].* = codec_sk;
    std.mem.doNotOptimizeAway(&local);
}

test "STACKPROBE (A1 L4): the secret-key codecs leave neither the text nor the key on the dead stack" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    for (&codec_sk, 0..) |*b, i| b.* = @truncate(i * 13 + 5);
    sb.encodeSecretKeyBase64(&codec_b64, &codec_sk);
    sb.encodeSecretKeyHex(&codec_hex, &codec_sk);

    region_lo = stackHere() - PAD - WINDOW;

    measure(callInnocent);
    const neg = scan(&codec_sk) + scan(&codec_b64) + scan(&codec_hex);
    measure(parkKey);
    const pos = scan(&codec_sk);
    // Printed only when an assertion fails, as in the test above.
    errdefer std.debug.print("\n=== STACKPROBE sealedbox L4 codecs ({t}): NEG={d} POS(key parked)={d} ===\n", .{ builtin.mode, neg, pos });
    try std.testing.expectEqual(@as(usize, 0), neg);
    try std.testing.expect(pos >= 1);

    const calls = [_]struct { name: []const u8, f: *const fn () void }{
        .{ .name = "encodeSecretKeyBase64", .f = encodeB64AndWipe },
        .{ .name = "encodeSecretKeyHex", .f = encodeHexAndWipe },
        .{ .name = "parseSecretKeyBase64", .f = parseB64AndWipe },
        .{ .name = "parseSecretKeyHex", .f = parseHexAndWipe },
        .{ .name = "keyPairFromSecretKey", .f = keyPairAndWipe },
    };
    var total: usize = 0;
    var per_call: [calls.len][3]usize = undefined;
    for (calls, &per_call) |call, *row| {
        var key: usize = 0;
        var b64: usize = 0;
        var hex: usize = 0;
        for (0..5) |_| {
            measure(call.f);
            key += scan(&codec_sk);
            measure(call.f);
            b64 += scan(&codec_b64);
            measure(call.f);
            hex += scan(&codec_hex);
        }
        row.* = .{ key, b64, hex };
        total += key + b64 + hex;
    }
    errdefer {
        for (calls, per_call) |call, row| {
            std.debug.print("  {s:<24} key={d}/5 base64 text={d}/5 hex text={d}/5\n", .{ call.name, row[0], row[1], row[2] });
        }
    }
    try std.testing.expectEqual(@as(usize, 0), total);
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
