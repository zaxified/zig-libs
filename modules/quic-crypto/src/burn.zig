// SPDX-License-Identifier: MIT

//! Dead-stack burn for every secret-touching entry point: the Initial / packet
//! key derivations and key update (`initial.zig`, `keyschedule.zig`), the
//! per-packet header-protection masks (`headerprot.zig`) and the per-packet
//! AEAD seal/open (`protection.zig`). Each public entry point runs its body
//! one frame down (`run`, a `never_inline` call), then zeroes the bytes that
//! body dirtied at that depth. The body is a separate frame on purpose:
//! inlined into the entry point, the burn would land above the body's locals.
//! `stackprobe_test.zig` goes red when a body outgrows its burn. `run` is that
//! of `hpke/src/burn.zig`; `stack` stores 32 octets at a time, here and in
//! `quic`.

const std = @import("std");
const builtin = @import("builtin");

/// Zero `n` bytes of stack below the caller; `n` is a multiple of 32.
pub noinline fn stack(comptime n: usize) void {
    comptime std.debug.assert(n != 0 and n % 32 == 0);
    // Not for speed: a safe build fills `buf` with 0xAA, by a call of `memset` that stays because of the
    // `asm` below. A register is then saved above `buf`, which begins 16 octets lower for it, and what the
    // body left there is not cleared (8 octets of a key in ReleaseSafe, 1 KiB and more, 2026-12-28). There
    // is nothing here to check: the only input is `n`. `burn_test.zig` looks at the place in every mode.
    @setRuntimeSafety(false);
    // Volatile vector stores (`secureZero` is a volatile byte memset, ~3 B/ns without libc). The buffer
    // is of 16-octet vectors: with 32 LLVM raised its alignment to 32 for small burns (n <= 2 KiB) and
    // realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes between the buffer top and the saved
    // frame pointer unzeroed -- a callee's 32-byte scalar survived there (voprf stack probe, 2026-10-09;
    // `align(16)` on the buffer alone did not stop it). At 16 the frame needs no realignment and the
    // buffer ends at the saved frame pointer, in each of the three optimized modes.
    const V = @Vector(2, u64);
    var buf: [n / @sizeOf(V)]V align(16) = undefined;
    // The stores are of 32 octets all the same: twice the speed, and this runs for each packet. LLVM
    // must not see that they go to `buf`, or it would raise the alignment for them as well.
    const start = asm volatile (""
        : [out] "=r" (-> usize),
        : [in] "0" (&buf),
        : .{ .memory = true });
    // The first and the last 16 octets, and between them what is aligned to 32. Not `std.mem.alignForward`: it has
    // its own check for overflow in a safe build, a call again, and on arm64 a register saved for it.
    @as(*align(16) volatile V, @ptrFromInt(start)).* = @splat(0);
    @as(*align(16) volatile V, @ptrFromInt(start + n - 16)).* = @splat(0);
    var at = (start + 31) & ~@as(usize, 31);
    const end = (start + n) & ~@as(usize, 31);
    while (at != end) : (at += 32) @as(*volatile @Vector(4, u64), @ptrFromInt(at)).* = @splat(0);
}

/// `f(args)` in a frame of its own, then `stack(n)` at the same depth.
/// `inline`, so the argument tuple lives in the entry point's frame — it holds
/// only pointers and public values, never a secret by value.
pub inline fn run(comptime n: usize, comptime R: type, comptime f: anytype, args: anytype) R {
    const r: R = @call(.never_inline, f, args);
    stack(n);
    return r;
}

/// One HKDF-Extract + a few Expand-Label steps (`deriveInitialSecrets*`,
/// `derivePacketKeys*`, `advanceKeys*`): once per key epoch, so generous.
/// Margin, not a measured depth.
pub const kdf_burn = 8 * 1024;

/// Per-packet work (`Protection.seal` / `open`, the header-protection masks):
/// on the data path, so tight (one AES-GCM / ChaCha20-Poly1305 pass, one AES
/// block or ChaCha20 block). Margin, not a measured depth. On std's software
/// AES backend the AES-256 header-protection mask (context built by `aesct`,
/// packed keys, its own schedule burn inside) dirties 24 991 B and left the
/// key 4.5 KiB deep under 4 KiB (ReleaseFast `-Dcpu=x86_64`, 2026-12-08), so
/// 28 KiB there.
pub const packet_burn = if (soft_aes) 28 * 1024 else 4 * 1024;

/// `Protection.Keyed.seal` / `open` with this collection's AEADs, whose key is expanded already.
/// Measured (Zig 0.17.1, 2026-12-23): the deepest octet left by a seal, an open and a refused open,
/// payloads of 0 to 65519 octets, headers of 1 to 64, by the test at the end of `protection.zig`:
///
/// | AES in hardware | ReleaseFast | ReleaseSafe | ReleaseSmall |
/// |---|--:|--:|--:|
/// | x86_64, with AVX2 and with AVX alone | 1247 | 1199 | 815 |
/// | arm64, Cortex-A72 and Apple M1 | 1788 | 1572 | 4484 |
///
/// The burn is 1.6 times the deepest on x86_64, 1.7 times on arm64 and 1.8 times where arm64 is built
/// for size; that test fails below 1.4 times. Everything else keeps `packet_burn`: AVX-512, for which `chachapoly` has code of
/// its own and which was not measured, other architectures, and software AES, which left 9.1 KiB on
/// x86_64 and 19.5 KiB on arm64. A Debug build is not measured: its frames cannot be read
/// (`testkit.stackprobe`), and no burn here is claimed to cover them.
pub const keyed_burn = if (soft_aes) packet_burn else switch (builtin.cpu.arch) {
    .x86_64 => if (builtin.cpu.has(.x86, .avx512f)) packet_burn else 2 * 1024,
    .aarch64 => if (builtin.mode == .small) 8 * 1024 else 3 * 1024,
    else => packet_burn,
};

/// One mask from an already expanded AES key (`headerprot.HeaderKey.mask`):
/// on AES hardware the round keys only pass through registers and the body
/// dirties 16 B, the block; on std's software backend the bitsliced rounds
/// dirty 4.7 KiB (AES-256). ReleaseFast, 2026-12-23.
pub const mask_burn = if (soft_aes) 8 * 1024 else if (builtin.mode == .small) 1024 else 256;

/// One mask from `HeaderKey`'s ChaCha20 key. The body dirties under 512 B
/// (std's vector block function, ReleaseFast, native and `-Dcpu=x86_64`,
/// 2026-12-23), whatever the CPU has.
///
/// Built for size the body reaches further: 912 octets on x86_64 and 1328 on
/// arm64 (ReleaseSmall, 2026-12-24), so both masks clear more there.
///
/// With AVX-512 std's block function keeps four copies of its state, the key
/// among them, in 64-octet registers it spills: the frames reach 728 octets
/// and the deepest copy of the key ends below 520 (ReleaseFast
/// `-Dcpu=znver4`, 2026-12-25). Computed from the frames in the
/// disassembly, not measured: no machine here runs that code. 1.4 times.
pub const mask_chacha_burn = if (builtin.mode == .small)
    2 * 1024
else if (avx512)
    1024
else
    512;

const avx512 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx512f);

/// std compiled its software AES backend (bitsliced rounds, packed keys in the
/// context; the same test as `aesct.soft_backend`).
const soft_aes = @hasField(std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes128), "packed_keys");
