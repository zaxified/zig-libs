// SPDX-License-Identifier: MIT

//! Dead-stack burn for the key-schedule entry points (`initEnc`, `initDec`
//! and their `*Into` twins): the 24-byte key and the 52 expanded words pass
//! through the body's frame. Each public entry point runs its body one frame
//! down (`run`, a `never_inline` call), then zeroes the bytes that body
//! dirtied at that depth. The body is a separate frame on purpose: inlined
//! into the entry point, the burn would land above the body's locals.
//! `stackprobe_test.zig` goes red when a body outgrows its burn. Copied from
//! `aeskw/src/burn.zig` (`stack` and `run` identical in every module).

/// Zero `n` bytes of stack below the caller.
pub noinline fn stack(comptime n: usize) void {
    // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
    // ~3 B/ns without libc; this is ~50 B/ns, 2026-10-09). 16, not 32: with a
    // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
    // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
    // between the buffer top and the saved frame pointer unzeroed -- a callee's
    // 32-byte scalar survived there (voprf stack probe, 2026-10-09; `align(16)` on
    // the buffer alone did not stop it). At 16 the frame needs no realignment and
    // the buffer ends at the saved frame pointer.
    const V = @Vector(2, u64);
    var buf: [n / @sizeOf(V)]V align(16) = undefined;
    const p: [*]align(16) volatile V = &buf;
    for (0..buf.len) |i| p[i] = @splat(0);
}

/// `f(args)` in a frame of its own, then `stack(n)` at the same depth.
/// `inline`, so the argument tuple lives in the entry point's frame — it holds
/// only pointers and public values, never a secret by value.
pub inline fn run(comptime n: usize, comptime R: type, comptime f: anytype, args: anytype) R {
    const r: R = @call(.never_inline, f, args);
    stack(n);
    return r;
}

const std = @import("std");

/// Key expansion: once per key, a 208-byte word array plus the schedule, so a
/// tight burn. On the bitsliced backend (`root.zig`, `bitsliced_rounds`) the
/// body also packs the 13 round keys (3328 B on 64-bit, built by value in
/// `bitsliced.zig`'s `packKeys`): 7071 B dirtied, ReleaseFast `-Dcpu=x86_64`,
/// 2026-10-20. The by-value `Aes192EncryptCtx.init` goes deeper: 10496 B
/// dirtied below its entry frame (2026-12-08; 8 KiB left 3234 B of schedule
/// residue, red on `-Doptimize=ReleaseFast -Dcpu=x86_64` since the 11-26 probe
/// sweep added the case — no CI lane runs that combination), so 12 KiB.
/// `stackprobe_test.zig` measures both in ReleaseFast.
///
/// On AES hardware a build for size leaves more than the 512 B of the other
/// builds (Zig 0.17.1, 2026-12-24; deepest octet below the burn's top without any
/// burn): x86_64 Small 480, arm64 (Cortex-A72) Small 956, arm64 Fast 272, in
/// `Aes192DecryptCtx.init` and its `initInto`. So a build for size clears 1.5
/// KiB, 1.6 times the deepest.
pub const schedule_burn = if (@import("aesct").soft_backend and
    std.options.side_channels_mitigations != .none) 12 * 1024 else if (@import("builtin").mode == .small) 1536 else 512;
