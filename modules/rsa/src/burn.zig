// SPDX-License-Identifier: MIT

//! Dead-stack burn for the secret-scalar entry points — every public
//! function that takes a `SecretKey` (signing, decryption, the raw RSADP/RSASP1
//! primitives) or produces one (`fromPrimes`/`fromDer`/`fromPem`/`fromPkcs8`/
//! `fromOpenSSH`, `generate`). Before the burn, every signature and decryption
//! left `p`, `q`, `d`, `dP`, `dQ`, `qInv` and the CRT halves on the dead stack,
//! dozens of copies each: `std.crypto.ff` passes its 4096-bit-capacity
//! `Modulus` by value into every operation (2026-10-08). Each runs its body one
//! frame down (`noinline`), then calls `stack` to zero the bytes that body
//! dirtied at that depth. `noinline` on both is load-bearing: inlined, the body
//! and the burn would share a frame and the burn would land above the body's
//! locals. `stackprobe_test.zig` goes red when a body outgrows its burn.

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

/// Signing, decryption and the raw RSADP/RSASP1 primitives. They dirtied
/// 121.7 KiB (OAEP decrypt, PKCS#1 v1.5 sign, at every key size from 2048 to
/// 8192 bits) to 124.9 KiB (non-CRT `rsadp` + `signPss`, 8192 bits) in
/// ReleaseFast at the 8192-bit cap (2026-10-18): the operands are carried at
/// the capacity, so the depth does not follow the key. 160 KiB leaves ~28 %
/// headroom; `stackprobe_test.zig` goes red when a body outgrows it. Until
/// 2026-10-18 these shared the key-loading burn (384 KiB), and the nested
/// public calls (`decryptOaepBlinded` → `decryptOaepHBlinded`, `rsasp1` →
/// `rsadpCrt` → `rsadpCrtBlinded`) burned at each level: 2-3 × 384 KiB,
/// ~2 % of a 2048-bit blinded decryption, more than the 256 KiB L2 of the
/// machine it was measured on. Now a public call runs the inner BODY
/// (`…Unburned`) and burns once.
pub const private_op_burn = 160 * 1024;

/// The public operation over a secret message: `encryptOaep`, `encryptOaepH`,
/// `rsaep`. The message, the OAEP block and the seed went through the operands
/// of the modular power and stayed there (2026-12-25); only the block buffer
/// was wiped. Verification runs the same power without it: all public there.
/// OAEP encryption reaches 54 KiB in every optimized build (x86_64 ReleaseFast
/// and ReleaseSmall, 2026-12-25), 37 of them the one frame of montint's
/// `powPublic`, which holds the locals of every key size; 80 KiB is 1.5 times
/// that and costs 1.3 µs, 7 % of a 2048-bit encryption. This shrinks when
/// `powPublic` gets a function per key size (montint SPEC, Backlog).
pub const public_op_burn = 80 * 1024;

/// Key loading and generation (`fromPrimes` and everything routed through it,
/// `generate`, the encrypted exports). `fromPrimes` alone dirtied 325 KiB at
/// the 8192-bit cap (2026-10-14: STACKPROBE residue 232–277 KiB deep under
/// the old 200 KiB burn). The deepest path is `fromPkcs8Encrypted`; octets
/// reached (2026-12-25, 384 KiB cleared until then):
///
///     x86_64  ReleaseFast   364 479
///     x86_64  ReleaseSmall  403 775   key octets 5 KiB below the clearing
///     arm64   ReleaseSmall  402 212   the same
///
/// ~11 µs of zeroing, once per key.
pub const key_burn = if (small) 560 * 1024 else 512 * 1024;

/// The encrypted-PEM loaders (`fromPemEncrypted`, `fromPemEncryptedLimited`):
/// the key-loading body plus the decoded `PemBlock` (its `max_pem_der_len`
/// buffer) and the by-value `SecretKey` result on the way up. Octets reached,
/// x86_64 (2026-12-25): ReleaseFast 429 343 (as on 2026-11-26), ReleaseSmall
/// 468 703.
pub const pem_key_burn = if (small) 656 * 1024 else 512 * 1024;

/// The secret-key serializers (`toPkcs1Der`, `toPkcs8Der`, `toPem`): the
/// limbs of `d`, `dP`, `dQ`, `qInv` pass through `elemFromFf` results and
/// the DER integer writer. They dirtied 4.5-5.7 KiB with no burn at all
/// (2026-11-26 coverage sweep: 1269 B of residue). 8 KiB.
pub const marshal_burn = 8 * 1024;

/// `bcryptPbkdf` and `Blowfish.init` (4 KiB Blowfish state per frame, one
/// SHA-512 of the passphrase): one-shot slow KDF, generous size, not yet
/// measured (`stackprobe2_test.zig`, 2026-10-09).
pub const kdf_burn = 32 * 1024;

/// `opensshDecryptSection` (public; the `ssh` module calls it outside
/// `fromOpenSSH`): the AES-256 key schedule, the CTR keystream and the derived
/// key || IV sat 655..1167 B deep with no burn (2026-11-27 coverage sweep,
/// `stackprobe4_test.zig`: 63 needle hits); bcrypt below burns its own frames.
/// 4 KiB leaves 3.5× headroom. On std's software AES backend the AES-256
/// contexts (packed keys) and the bitsliced CTR/CBC batches left needles
/// 13.2..25.7 KiB deep (ReleaseFast `-Dcpu=x86_64`, 2026-12-08, after the
/// schedule moved to `aesct`), so 32 KiB there. A build for size keeps the
/// derived key and the contexts apart: `opensshDecryptSection` left octets of
/// the key schedule below 4 KiB in arm64 ReleaseSmall (2026-12-25), 8 KiB there.
pub const section_burn = if (soft_aes) 32 * 1024 else if (small) 8 * 1024 else 4 * 1024;

/// std compiled its software AES backend (bitsliced rounds, packed keys in the
/// context; the same test as `aesct.soft_backend`).
const soft_aes = @hasField(@import("std").crypto.core.aes.AesEncryptCtx(@import("std").crypto.core.aes.Aes128), "packed_keys");
const builtin = @import("builtin");
const small = builtin.mode == .small;
