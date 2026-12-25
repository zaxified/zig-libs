// SPDX-License-Identifier: MIT

//! Dead-stack burn for the BOLT#4 key-derivation primitives (`generateKey`, `generateCipherStream`; `construct`/`process` keep their own `burnStack` in `core.zig`). Each public entry point runs its body one
//! frame down (`run`, a `never_inline` call), then zeroes the bytes that body
//! dirtied at that depth. The body is a separate frame on purpose: inlined into
//! the entry point, the burn would land above the body's locals.
//! `stackprobe2_test.zig` goes red when a body outgrows its burn. Copied from
//! `hpke/src/burn.zig` (`stack` and `run` identical in every module).

const builtin = @import("builtin");

/// Zero `n` bytes of stack below the caller.
pub noinline fn stack(comptime n: usize) void {
    // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
    // ~3 B/ns without libc; this is ~50 B/ns). 16, not 32: with a
    // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
    // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
    // between the buffer top and the saved frame pointer unzeroed -- a callee's
    // 32-byte scalar survived there (voprf stack probe; `align(16)` on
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

/// One HMAC-SHA256 / one ChaCha20 stream state; per hop, so a tight 2 KiB.
/// arm64 built for size reaches 2.1 KiB below the burn's top in
/// `generateCipherStream` (Zig 0.17.1, 2026-12-24, Cortex-A72 ReleaseSmall) and
/// left key octets under 2 KiB, so 3 KiB there.
pub const kdf_burn = if (builtin.cpu.arch == .aarch64 and builtin.mode == .small) 3 * 1024 else 2 * 1024;
