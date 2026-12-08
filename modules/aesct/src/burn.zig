// SPDX-License-Identifier: MIT

//! Dead-stack burn for the key-schedule entry points (`initEnc`, `initDec`
//! and their `*Into` twins of `Aes128`/`Aes256`, and `expandKey`): the key and
//! the expanded words pass through the body's frame. Each public entry point
//! runs its body one frame down (`run`, a `never_inline` call), then zeroes
//! the bytes that body dirtied at that depth. The body is a separate frame on
//! purpose: inlined into the entry point, the burn would land above the body's
//! locals. `stackprobe_test.zig` goes red when a body outgrows its burn.
//! Copied from `aes192/src/burn.zig` (`stack` and `run` identical in every
//! module).

const std = @import("std");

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

/// The context entry points. On the software backend the body also packs the
/// round keys for std's bitsliced rounds (15 x 256 B on 64-bit for AES-256,
/// built by value in `bitsliced.zig`'s `packKeys`), so the burn is wide there;
/// on AES hardware it holds the 60-word expansion and std's own `init`.
/// Measured 2026-12-08 (ReleaseFast, `stackprobe_test.zig`): on the software
/// backend (`-Dcpu=x86_64`) the deepest body is `Aes256.initDec` by value,
/// 12576 B dirtied below the entry frame (the forward schedule, its packed
/// form and the returned context); 16 KiB covers it. On AES-NI 1 KiB.
pub const schedule_burn = if (soft and std.options.side_channels_mitigations != .none) 16 * 1024 else 1024;

/// std's software backend (the same test as `root.zig`'s `soft_backend`; not
/// `!has_hardware_support`, which is true on Darwin arm64's C backend whose
/// impl is still software).
const soft = @hasField(std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes128), "packed_keys");

/// `expandKey` alone (the 60-word schedule and the key words).
pub const expand_burn = 1024;
