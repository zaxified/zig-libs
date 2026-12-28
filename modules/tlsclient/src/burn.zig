// SPDX-License-Identifier: MIT

//! Dead-stack burn for the client-certificate signature
//! (`Client.signCertificateVerify`) and for the handshake (`Client.init`:
//! the ECDHE key shares and the key schedule). It runs its body one frame down (`run`, a `never_inline` call), then zeroes the bytes that body
//! dirtied at that depth. The body is a separate frame on purpose: inlined
//! into the entry point, the burn would land above the body's locals.
//! `stackprobe_test.zig` goes red when a body outgrows its burn.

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

/// `signCertificateVerify`: std's Ed25519 dirtied 9.8 KiB in ReleaseFast
/// (2026-12-13, probe frames included); `p256`, `p384` and `rsa` burn their own
/// frames, this one covers ours above them.
pub const sign_burn = 16 * 1024;

/// `Client.init` / `initInto`: the body's own frame is 181 KiB (`sub
/// $0x2d580,%rsp`: two 16 KiB cleartext buffers, the certificate chain state,
/// the cipher unions). A ServerHello alone (the ECDHE + key-schedule callees,
/// ML-KEM decaps + X25519 the deepest) reaches 237 KiB below the body's entry;
/// a full server flight (certificate parse, ECDSA P-256 CertificateVerify,
/// Finished, application keys) 296 KiB, the same for every group and suite
/// (ReleaseFast stack probe, 2026-10-09). 384 KiB leaves ~30 % over that for
/// the paths the probe does not take (an RSA server key, bundle verification);
/// a TLS 1.2 resumed handshake (`resume12_test.zig`'s probe, 2026-11-21)
/// leaves no residue below it either;
/// ~4 µs of vector stores next to a handshake.
pub const init_burn = 384 * 1024;

/// `QuicClient.initInto` and its `feed` of a ServerHello (`quic.zig`): the key
/// shares, the key exchange and the key schedule. `mlkem`, `p256` and the rest
/// burn their own frames; the ones above them reach 34.8 KiB (`initInto`) and
/// 43.7 KiB (`feed`, what `p256` leaves below its burn included; without that
/// 35.2) in x86_64 ReleaseFast, 35.0 and 35.5 in ReleaseSmall (every group,
/// `stackprobe_test.zig` with this burn at 1 KiB, 2026-12-28); 1.5x. Not
/// measured on another CPU, which keeps the former size.
pub const quic_hello_burn = if (@import("builtin").cpu.arch == .x86_64) 64 * 1024 else 160 * 1024;

/// `QuicClient`'s `feed` of the server's Finished: the key schedule and the
/// client's CertificateVerify (which burns its own signers' frames too).
pub const quic_finished_burn = 32 * 1024;
