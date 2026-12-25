// SPDX-License-Identifier: MIT

//! Dead-stack burn for `Ccm`'s entry points on std's SOFTWARE AES backend
//! only. On AES hardware the module keeps std's AEAD shape with no burn
//! (`stackprobe_test.zig` finds no round key or plaintext on the dead stack
//! there). On the software backend the context carries the bitsliced packed
//! keys and std's bitsliced rounds spill key-derived state into their frames:
//! measured 2026-12-08 (ReleaseFast, `-Dcpu=x86_64`) AES-128-CCM `seal` left
//! needles 3359..6895 B deep, dirtied to 7823 B. Each entry point there runs
//! its body one frame down (`run`) and zeroes `ccm_burn` bytes at that depth.
//! `stack` copied from `aescbc/src/burn.zig` (identical in every module).

/// Zero `n` bytes of stack below the caller.
pub noinline fn stack(comptime n: usize) void {
    // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
    // ~3 B/ns without libc; this is ~50 B/ns). 16, not 32: with a
    // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
    // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
    // between the buffer top and the saved frame pointer unzeroed -- a callee's
    // 32-byte scalar survived there (voprf stack probe,; `align(16)` on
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
/// `f(args)` in a frame of its own, then `stack(n)` at the same depth; with
/// `n == 0` (AES hardware) a plain call, so that path is unchanged.
/// `inline`, so the argument tuple lives in the entry point's frame — it holds
/// only pointers and public values, never a secret by value.
pub inline fn run(comptime n: usize, comptime R: type, comptime f: anytype, args: anytype) R {
    if (comptime n == 0) return @call(.auto, f, args);
    const r: R = @call(.never_inline, f, args);
    stack(n);
    return r;
}

/// std's software AES backend (the same test as `aesct.soft_backend`).
const soft = @hasField(@import("std").crypto.core.aes.AesEncryptCtx(@import("std").crypto.core.aes.Aes128), "packed_keys");

/// `init`, `seal`, `open`, `encrypt`, `decrypt`: 24 KiB on the software
/// backend (as `aescbc`/`aeskw`, whose bodies over the same contexts reach
/// ~20.9 KiB), none on AES hardware in ReleaseFast and ReleaseSafe. A build for
/// size spills round keys and plaintext even on hardware: measured 2026-12-24
/// (Zig 0.17.1, x86_64 and arm64 Cortex-A72 ReleaseSmall), the probes found them
/// down to 1.9 KiB below their region top in all of `seal`, `open`, `encrypt`
/// and `decrypt`, about 1.7 KiB below the entry, so 3 KiB there.
pub const ccm_burn = if (soft) 24 * 1024 else if (@import("builtin").mode == .small) 3 * 1024 else 0;
