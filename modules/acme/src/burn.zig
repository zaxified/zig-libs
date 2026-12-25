// SPDX-License-Identifier: MIT

//! Dead-stack burn for the key-handling entry points (`generateKeyPair`,
//! `ecPrivateKeyToPem`, `ecPrivateKeyFromPem`). Each runs its body one frame
//! down (`noinline`), then calls `stack` to zero the bytes that body dirtied at
//! that depth. Copied from `p256`'s `burn.zig`. `noinline` on both is load-bearing: inlined, the body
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

/// `f(args)` in a frame of its own, then `stack(n)` at the same depth.
/// `inline`, so the argument tuple lives in the entry point's frame — it holds
/// only pointers and public values, never a secret by value.
pub inline fn run(comptime n: usize, comptime R: type, comptime f: anytype, args: anytype) R {
    const r: R = @call(.never_inline, f, args);
    stack(n);
    return r;
}

/// A key mint (`jws.generateKeyPair`: entropy draw + seed handling) and the
/// RFC 5915 key codec (`ecPrivateKeyToPem`: DER of the key in a stack buffer;
/// `ecPrivateKeyFromPem`: the decoded scalar) — the stack probe in
/// `stackprobe_test.zig` reads clean with this (2026-10-08). The ECDSA signer
/// itself is `p256`'s and burns its own frames.
pub const key_burn = 8 * 1024;

/// `jws.verifyEab`'s MAC comparison. In a build for size the call leaves up to
/// 14 KiB below the burn's top (Zig 0.17.1, 2026-12-24, x86_64 and arm64
/// Cortex-A72 ReleaseSmall), where 8 KiB left the probe red on its residue
/// rule; no key or MAC octet was among what was found, so it may be the JSON
/// parsing before the comparison. 20 KiB there, 1.4 times the depth.
pub const eab_burn = if (@import("builtin").mode == .small) 20 * 1024 else key_burn;

/// The private-key PEM writers (`ecPrivateKeyToPem`, `pkcs8PrivateKeyToPem`,
/// `rsaPrivateKeyToPem`): an RSA key goes through `rsa`'s encoder, whose
/// frames reach 10775 B for a 2048-bit key (ReleaseFast probe, mutation run
/// wave 2, finding W2-F2), past `key_burn`.
pub const pem_write_burn = 16 * 1024;

/// `mlDsaPrivateKeyFromPem`: the entry point's own frame holds the 16 KiB DER
/// buffer (`keycodec.max_private_der_len`, wiped by its `defer`), and `keycodec`'s
/// PEM and PKCS#8 readers run below it. Longer than that buffer, as `keycodec`'s
/// own `pem_write_burn`: the stack probe takes the longest zeroed run for the burn,
/// and with both at 16 KiB it took the buffer, and the saved registers between the
/// two for residue (ReleaseFast, 2026-12-13).
pub const pem_read_burn = 16 * 1024 + 4 * 1024;

/// The three signing entry points that build and sign a document on the heap
/// (`jws.sign`, `x509.csrDer`, `x509.tlsAlpnCertDer`): JSON/DER assembly, then
/// `p256`'s own (burned) ECDSA. One order step each, not per byte; sized
/// generously until the ReleaseFast probe (`stackprobe2_test.zig`) reports
/// the real depth.
pub const sign_burn = 32 * 1024;

/// ML-DSA (RFC 9881 certificate keys): expanding a seed into the key pair
/// (`x509.MlDsaKeyPair.publicKey`, `mlDsaPrivateKeyFromPem`) leaves the matrix
/// and the secret vectors in the body's frame. Sizes copied from `jwt`'s
/// `mldsa_key_burn` (itself measured by `tlsserver`'s stack probe for the same
/// std calls, 2026-10-21). Per parameter set, because a burn deeper than the
/// body is stack the caller may not have. Probed in this module since 2026-12-05
/// (`stackprobe4_test.zig`): no residue below them. See SPEC § ML-DSA certificate keys.
pub const mldsa_key_burn = .{ .ml_dsa_44 = 448 * 1024, .ml_dsa_65 = 704 * 1024, .ml_dsa_87 = 1280 * 1024 };

/// ML-DSA signing from a seed (`x509.csrDer`): the key expansion above and then
/// the streaming signer, which `jwt` measured at 96.6 / 166.2 / 262.9 KiB
/// (ReleaseFast). The key pair lives in the body's frame while the signer's
/// frames sit below it, so the burn is the SUM (rounded), the safe side of an
/// unmeasured combination.
pub const mldsa_sign_burn = .{ .ml_dsa_44 = 576 * 1024, .ml_dsa_65 = 912 * 1024, .ml_dsa_87 = 1600 * 1024 };
