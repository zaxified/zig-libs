// SPDX-License-Identifier: MIT

//! Dead-stack burn for the one secret path of `createResponse` that no other
//! module burns: the Ed25519 signature, which is std's. (`rsa`, `p256` and
//! `p384` burn their own frames.) The signing body runs one frame down (`run`,
//! a `never_inline` call), then the bytes it dirtied at that depth are zeroed.
//! `responder_test.zig`'s stack probe goes red when the body outgrows the burn.
//! `stack` and `run` are copied from `p384/src/burn.zig` (identical in every
//! module).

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

/// An Ed25519 signature: SHA-512 states, the expanded key, the nonce and the
/// fixed-base multiply. Without the burn the probe found the expanded key and
/// the nonce down to 7.2 KiB below `createResponse` (2026-12-14).
pub const ed25519_burn = 16 * 1024;
