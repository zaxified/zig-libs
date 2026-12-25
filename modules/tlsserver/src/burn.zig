// SPDX-License-Identifier: MIT

//! Dead-stack burn for the secret-touching public entry points of the TLS 1.3
//! server (`record.Protection.init` / `seal` / `open` so far). Each body runs
//! one frame down (`run`, a `never_inline` call), then the bytes that body
//! dirtied at that depth are zeroed. Copied from `tls13/src/burn.zig`
//! (`stack` and `run` identical in every module). `stackprobe_test.zig` goes
//! red when a body outgrows its burn.

const builtin = @import("builtin");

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
/// `inline`, so the argument tuple lives in the caller's frame — it holds
/// only pointers and public values, never a secret by value.
pub inline fn run(comptime n: usize, comptime R: type, comptime f: anytype, args: anytype) R {
    const r: R = @call(.never_inline, f, args);
    stack(n);
    return r;
}

// Depths are the dirty stack of the unburned bodies in ReleaseFast, from
// `stackprobe_test.zig` (2026-10-20).

/// `Protection.init` / `initKeyIv`: the body's own frame is 0.2 KiB; the
/// HKDF-Expand-Label (`tls13`, 8 KiB burn) and the AES key expansion
/// (`aesgcm`, 8 KiB burn) below it clean up after themselves.
pub const init_burn = 1024;

/// `Protection.seal` / `open` under AES-GCM, once per record: the record body
/// and the in-place GCM below it. How deep they reach depends on what the
/// compiler inlines, which differs between programs linked from this same
/// source, and most of all between targets. Measured (Zig 0.17.1, AES in
/// hardware): the deepest octet below the burn's top, records of 0 B to 16 KiB.
///
/// | | x86_64 | arm64 Cortex-A72 |
/// |---|--:|--:|
/// | ReleaseFast and ReleaseSafe (2026-12-12, six builds) | 0.6 to 1.75 KiB | |
/// | ReleaseSmall (2026-12-24) | 856 | 4736 |
/// | ReleaseFast (2026-12-24) | | 2264 |
///
/// So 2.5 KiB, ~1.45x the deepest, except on arm64: 7 KiB in a build for size
/// (1.5x) and 3 KiB in ReleaseFast (1.35x), where 2.5 KiB left a ninth.
/// With AVX-512 the frames of a record add up to 2168 bytes (computed from the
/// x86_64_v4 build's frames, 2026-12-25; not measured: no machine with it here),
/// so 3 KiB there (1.4x).
/// `stackprobe_test.zig` fails above 4/5 of the burn.
pub const record_aes_burn = if (builtin.cpu.arch == .aarch64 and builtin.mode == .small)
    7 * 1024
else if (builtin.cpu.arch == .aarch64 and builtin.mode == .fast)
    3 * 1024
else if (builtin.cpu.has(.x86, .avx512f))
    3 * 1024
else
    2560;

/// The same under ChaCha20-Poly1305, which burns its own 1-4 KiB: only the
/// record body's frame above that burn is left (the nonce, the copied tag,
/// spilled registers), 752 bytes at most over the same builds. ~1.35x.
pub const record_chacha_burn = 1024;

/// `Server` handshake steps (ClientHello → first flight, client Finished):
/// their own frames hold hashes, the kex output and finished keys, and,
/// without client authentication, a ticket plaintext (0.6 KiB; with it the
/// plaintext lies in the caller's peer buffer, wiped in place); kex, signing
/// and HKDF below them burn their own. The steps reach 10.2 KiB below the
/// burn's top in ReleaseFast (`interop_replay_test.zig`'s handshake probe
/// with this burn off: full, hybrid, HRR, resumed, RSA, P-384, Ed25519;
/// 2026-10-21); ~1.6x. The ClientHello's two 8 KiB duplicate bitsets stay
/// out of `onClientHello`'s frame (out of line) to keep it so.
pub const handshake_burn = 16 * 1024;

/// `keys.CertKeyPair.fromPem`: the PEM and DER walk, the Ed25519 seed
/// expansion and the key-to-certificate check (a scalar multiplication for
/// EC). Unburned depth 16.3 / 17.0 / 17.7 KiB (P-256 / P-384 / P-521, above the
/// frames their modules burn) and 16.1 KiB (Ed25519), SEC1 and PKCS#8 alike
/// (ReleaseFast, 2026-12-13); an RSA key's parse burns its own below 57 KiB.
pub const key_burn = 64 * 1024;
/// `keys` on an ML-DSA key, per parameter set: std builds the expanded key
/// and the public key with its matrix A by value, and copies them. Two
/// bodies run under it at the same depth, the expansion (`mlDsaExpand`) and
/// the key-to-leaf check (`mlDsaMatches`), each with its own burn; measured
/// apart in ReleaseFast (`keys.zig`'s ML-DSA stack probe, 2026-11-21, the
/// `both` form): expansion 256.6 / 370.6 / 609.6 KiB, leaf check 195.1 /
/// 318.2 / 539.4 KiB (ML-DSA-44 / 65 / 87); ~1.3x the deeper. (The figures
/// of 2026-10-21, 350.5 / 553.6 / 998.6 KiB, were `fromPem` as a whole.)
pub const mldsa_key_burn = .{ .mldsa44 = 336 * 1024, .mldsa65 = 480 * 1024, .mldsa87 = 784 * 1024 };
