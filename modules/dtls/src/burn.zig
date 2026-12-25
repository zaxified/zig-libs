// SPDX-License-Identifier: MIT

//! Dead-stack burn for every
//! secret-touching public entry point of `Connection.zig` (`startHandshake`,
//! `handleFlight`, `installApplicationKeys`, `send`, `recv`: the ECDHE scalars
//! and ML-KEM seeds, the shared secrets, the key schedule, the record keys).
//! Each body runs one frame down (`run`, a `never_inline` call), then the bytes
//! that body dirtied at that depth are zeroed. The body is a separate frame on
//! purpose: inlined into the entry point, the burn would land above the body's
//! locals. `stackprobe_test.zig` goes red when a body outgrows its burn.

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
/// `inline`, so the argument tuple lives in the caller's frame — it holds
/// only pointers and public values, never a secret by value.
pub inline fn run(comptime n: usize, comptime R: type, comptime f: anytype, args: anytype) R {
    const r: R = @call(.never_inline, f, args);
    stack(n);
    return r;
}

// `Connection` entry points. Depths are the dirty stack of the unburned body in
// ReleaseFast, from the full-handshake probe; each burn is ~2x
// that, rounded.

/// `startHandshake`: ClientHello build, the ECDHE / ML-KEM keygen. Deepest case
/// the hybrid group (70.2 KiB; PSK 7.2, X25519 26.9, P-256 33.4).
pub const start_burn = 128 * 1024;

/// `handleFlight`: both roles, the whole key exchange, key schedule, record
/// protection and certificate verification/signing. Deepest case the hybrid
/// client reading the server flight (107.0 KiB); the hybrid server 81.6 KiB,
/// the P-256 server 85.3 KiB.
pub const flight_burn = 224 * 1024;

/// `send` / `recv`: AEAD, the sequence-number mask and the 1500-byte inner
/// plaintext buffer (4.3 KiB at most, ChaCha20-Poly1305). On std's software
/// AES backend the AES suites go deeper (bitsliced batches; 12831 B at most,
/// AES-128-CCM_8 send, ReleaseFast `-Dcpu=x86_64`, 2026-12-08 — 8 KiB had left
/// up to 2.8 KiB of residue there, a combination no CI lane runs), so 16 KiB.
pub const record_burn = if (soft_aes) 16 * 1024 else 8 * 1024;

/// `installApplicationKeys`: two HKDF expansions per direction (2.1 KiB), and
/// on the software AES backend the GCM context set-up (up to 512 B of residue
/// below 8 KiB, AES-256-GCM, same measurement). Re-measured 2026-12-08 after
/// aesgcm/aesccm moved their key schedules to `aesct`: the client's
/// `installApplicationSecrets` reaches 25 215 B (10 B of residue below a
/// 12 KiB burn, every suite), so 28 KiB there.
pub const install_burn = if (soft_aes) 28 * 1024 else 8 * 1024;

/// std compiled its software AES backend (bitsliced rounds, packed keys).
const soft_aes = @import("aesct").soft_backend;

// Public `keyschedule` building blocks: one HKDF-Expand / Extract / HMAC with
// a handful of 32..48-byte locals, one-shot per handshake step. Generous
// margin, not a measured depth.

/// `keyschedule.expandLabel` / `earlySecret` / `pskBinder` /
/// `deriveHandshakeSecret` / `deriveMasterSecret` / `computeFinishedVerifyData`.
pub const ks_burn = 8 * 1024;

/// Per-record `aead.Protection.protect` / `unprotect` and the sequence-number
/// masks: on the data path, so tight (AES-GCM / ChaCha20-Poly1305 plus a
/// 16-byte block). Margin, not a measured depth, except on arm64 built for size
/// (Zig 0.17.1, 2026-12-24, Cortex-A72 ReleaseSmall): AES-256-GCM
/// `protectCtx`/`unprotectCtx` reach 4.9 KiB below the burn's top and the
/// DTLS 1.2 record paths 5.4 KiB, and left key octets under 4 KiB, so 8 KiB
/// there (1.5 times the deepest).
pub const aead_burn = if (builtin.cpu.arch == .aarch64 and builtin.mode == .small) 8 * 1024 else 4 * 1024;

/// `aead.encryptSequenceNumberAes` (the stateless form holds one AES context:
/// 240 B on AES hardware, ~4 KiB with the bitsliced packed keys on the
/// software backend) and `encryptSequenceNumberAesCtx` (std's bitsliced batch
/// buffers on the software backend). Sized by `stackprobe2_test.zig`: on the
/// software backend the stateless AES-256 form (the context now built by
/// `aesct`, whose own schedule burn runs inside) dirties 24 991 B and left
/// the key 8.4 KiB deep under an 8 KiB burn (ReleaseFast `-Dcpu=x86_64`,
/// 2026-12-08), so 28 KiB there.
pub const sn_burn = if (!@import("std").crypto.core.aes.has_hardware_support and
    @import("std").options.side_channels_mitigations != .none) 28 * 1024 else 1024;
