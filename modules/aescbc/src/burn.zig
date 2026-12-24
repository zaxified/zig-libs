// SPDX-License-Identifier: MIT

//! Dead-stack burn for every secret-touching entry point of the module (per-message, TIGHT). Each public entry
//! point runs its body one frame down (`run`, a `never_inline` call), then
//! zeroes the bytes that body dirtied at that depth. The body is a separate
//! frame on purpose: inlined into the entry point, the burn would land above
//! the body's locals. `stackprobe_test.zig` goes red when a body outgrows its
//! burn. Copied from `hpke/src/burn.zig` (`stack` and `run` identical in
//! every module).

const builtin = @import("builtin");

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
///
/// A build for size leaves much more behind where AES-256 is decrypted: std's
/// `AesDecryptCtx.decryptWide` (eight blocks at a time, unrolled by std) is
/// inlined into the body and its block arrays are not reduced to registers there.
/// On x86_64 ReleaseSmall the frame of `decrypt`'s body alone is 2.4 KiB.
/// Measured (Zig 0.17.1,
/// 2026-12-24, AES in hardware): the deepest octet below the burn's top that the
/// body leaves without any burn, on 1000 or 1024 octets:
///
/// | AES-256 | x86_64 Small | arm64 Small | arm64 Fast |
/// |---|--:|--:|--:|
/// | `decrypt` | 3392 | 4208 | 928 |
/// | `decryptCts` | 4064 | 4864 | 1120 |
/// | `CtsDecryptor.decrypt` | 3697 | 4512 | 784 |
/// | `Decryptor.update` | 3040 | 3856 | 593 |
///
/// (arm64 is Cortex-A72.) So a build for size clears 6 or 7 KiB, at least 1.4
/// times the deepest, and arm64 ReleaseFast clears 1.5 KiB in `decrypt`, where
/// 1 KiB was only 1.1 times the deepest. The other builds keep the sizes below,
/// which are not this table's.
pub const cbc_burn = if (soft) soft_burn else if (small) 6 * 1024 else if (arm_fast) 1536 else 1024;

/// `Encryptor`/`Decryptor` `initInto`: the key schedule alone (measured clean
/// at 512 B). A build for size runs `aesct`'s frames below this one and left
/// round-key octets past 512 B in the `initInto` probes (needles 719 to 735 B
/// below the region top, x86_64 ReleaseSmall, 2026-12-24), so 1.5 KiB there.
pub const schedule_burn = if (soft) soft_burn else if (small) 1536 else 512;

/// `Encryptor`/`Decryptor` `update`: the block loop over round keys held in
/// the caller's struct (no key bytes in this frame, only plaintext blocks;
/// measured clean at 512 B,, on the native CPU; at CI's
/// `-Dcpu=x86_64_v3+aes+pclmul+adx` `Decryptor(Aes256).update` reaches 719 B
/// from a burn top of 175 B, -- hence 1 KiB).
pub const update_burn = if (soft) soft_burn else if (small) 6 * 1024 else 1024;

/// `encryptCts`/`decryptCts`: the one-shot body plus the stolen tail's two
/// blocks (decryptCts measured 1359 B deep at a 1024 B burn).
pub const cts_burn = if (soft) soft_burn else if (small) 7 * 1024 else 1536;

/// `CtsEncryptor`/`CtsDecryptor` `encrypt`/`decrypt`: `cts_burn` minus the key
/// schedule (the schedule lives in the caller's struct): the body plus the
/// stolen tail's two blocks; sized by `stackprobe_test.zig`.
pub const cts_keyed_burn = if (soft) soft_burn else if (small) 7 * 1024 else 1024;

/// std's software AES backend (bitsliced rounds, packed keys in the context:
/// 15 x 256 B for AES-256), the same test as `aesct.soft_backend`. There the
/// contexts and std's bitsliced batches make every body ~20 KiB deep
/// (measured 2026-12-08, ReleaseFast `-Dcpu=x86_64`, `stackprobe_test.zig`:
/// dirtied to 20 895 B at most), so each burn below is 24 KiB on it. AES
/// hardware keeps the tight sizes.
const soft = @hasField(@import("std").crypto.core.aes.AesEncryptCtx(@import("std").crypto.core.aes.Aes128), "packed_keys");
const soft_burn = 24 * 1024;
const small = builtin.mode == .small;
const arm_fast = builtin.cpu.arch == .aarch64 and builtin.mode == .fast;
