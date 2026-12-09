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

/// Raw CBC `encrypt`/`decrypt` (key schedule + block loop) on the data path.
/// Measured in ReleaseFast (`stackprobe_test.zig`): the one-shot
/// AES-256 decrypt dirties 959 B (512 left residue to 959 B); was 4 KiB, a
/// first guess that cost ~80 ns per call.
pub const cbc_burn = if (soft) soft_burn else 1024;

/// `Encryptor`/`Decryptor` `initInto`: the key schedule alone (measured clean
/// at 512 B).
pub const schedule_burn = if (soft) soft_burn else 512;

/// `Encryptor`/`Decryptor` `update`: the block loop over round keys held in
/// the caller's struct (no key bytes in this frame, only plaintext blocks;
/// measured clean at 512 B,, on the native CPU; at CI's
/// `-Dcpu=x86_64_v3+aes+pclmul+adx` `Decryptor(Aes256).update` reaches 719 B
/// from a burn top of 175 B, -- hence 1 KiB).
pub const update_burn = if (soft) soft_burn else 1024;

/// `encryptCts`/`decryptCts`: the one-shot body plus the stolen tail's two
/// blocks (decryptCts measured 1359 B deep at a 1024 B burn).
pub const cts_burn = if (soft) soft_burn else 1536;

/// `CtsEncryptor`/`CtsDecryptor` `encrypt`/`decrypt`: `cts_burn` minus the key
/// schedule (the schedule lives in the caller's struct): the body plus the
/// stolen tail's two blocks; sized by `stackprobe_test.zig`.
pub const cts_keyed_burn = if (soft) soft_burn else 1024;

/// std's software AES backend (bitsliced rounds, packed keys in the context:
/// 15 x 256 B for AES-256), the same test as `aesct.soft_backend`. There the
/// contexts and std's bitsliced batches make every body ~20 KiB deep
/// (measured 2026-12-08, ReleaseFast `-Dcpu=x86_64`, `stackprobe_test.zig`:
/// dirtied to 20 895 B at most), so each burn below is 24 KiB on it. AES
/// hardware keeps the tight sizes.
const soft = @hasField(@import("std").crypto.core.aes.AesEncryptCtx(@import("std").crypto.core.aes.Aes128), "packed_keys");
const soft_burn = 24 * 1024;
