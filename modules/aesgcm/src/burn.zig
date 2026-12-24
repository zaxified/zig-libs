// SPDX-License-Identifier: MIT

//! Dead-stack burn for every secret-touching entry point of the module (per-message, TIGHT). Each public entry
//! point runs its body one frame down (`run`, a `never_inline` call), then
//! zeroes the bytes that body dirtied at that depth. The body is a separate
//! frame on purpose: inlined into the entry point, the burn would land above
//! the body's locals. `stackprobe_test.zig` goes red when a body outgrows its
//! burn. Copied from `hpke/src/burn.zig` (`stack` and `run` identical in
//! every module).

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
pub inline fn run(comptime n: usize, comptime R: type, comptime f: anytype, args: anytype) R {
    const r: R = @call(.never_inline, f, args);
    stack(n);
    return r;
}

/// Per-message entry points on the data path (key schedule + one seal/open).
/// Measured (Zig 0.17.1, 2026-12-24, AES in hardware): the deepest octet below
/// the burn's top that a body leaves without any burn, on 1024 octets:
///
/// | | x86_64 Small | arm64 Small | arm64 Fast |
/// |---|--:|--:|--:|
/// | AES-128-GCM seal, open | 856 | 3264 | 1528 |
/// | AES-192-GCM seal, open | 936 | 1528 | 1816 |
/// | AES-256-GCM seal, open | 952 | 4240 | 1608 |
/// | AES-256-GCM key expansion | 1328 | 1344 | 768 |
///
/// (arm64 is Cortex-A72.)
/// Arm64 built for size clears 6 KiB, 1.45 times the deepest: at 4 KiB
/// `Aes256Gcm.encryptInto` left 432 octets of residue. The others keep 4 KiB.
pub const msg_burn = if (soft) 24 * 1024 else if (arm_small) 6 * 1024 else 4 * 1024;

/// std's software AES backend (the same test as `aesct.soft_backend`): the
/// contexts carry the bitsliced packed keys (15 x 256 B for AES-256) and the
/// generic backend's bodies run std's bitsliced batches, so the bodies are
/// deep there: `Aes256Gcm.initInto` measured 12 863 B dirtied (ReleaseFast
/// `-Dcpu=x86_64`, 2026-12-08; the probe was red at 4 KiB). 24 KiB, as
/// `aescbc`/`aeskw`/`aesccm` on that backend; AES hardware keeps 4 KiB.
const soft = @hasField(@import("std").crypto.core.aes.AesEncryptCtx(@import("std").crypto.core.aes.Aes128), "packed_keys");
const arm_small = @import("builtin").cpu.arch == .aarch64 and @import("builtin").mode == .small;
