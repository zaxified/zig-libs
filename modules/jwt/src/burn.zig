// SPDX-License-Identifier: MIT

//! Dead-stack burn for the secret-touching steps of `encode.zig` (signing with
//! every algorithm) and of HS* verification in `root.zig` (the keyed HMAC
//! state). Each such step runs one frame down (`run`, a `never_inline` call),
//! then zeroes the bytes that body dirtied at that depth. The body is a
//! separate frame on purpose: inlined into the entry point, the burn would
//! land above the body's locals. `stackprobe_test.zig` goes red when a body
//! outgrows its burn.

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

/// HS256/384/512 signing and verification: the keyed HMAC body (key ⊕ ipad /
/// opad, the two hash states, the MAC) dirtied 2.4 KiB at most in ReleaseFast
/// (2026-10-09; SHA-512 the deepest). Over the `sha2` module's CRYPTOGAMS
/// AVX2 assembly, which spills `W + K` of the ipad/opad blocks, the stack
/// probe passes with a 2 KiB burn and fails with 512 B (delta audit
/// 2026-10-26, HS512 sign and verify): 4 KiB keeps a 2x margin.
pub const hmac_burn = 4 * 1024;

/// ES256 / ES384 / Ed25519 signing: the body dirtied 9.6 KiB (ES256, through
/// p256's own burned wrapper), 5.5 KiB (ES384 on std's P-384; since
/// 2026-10-13 through p384, which burns its own signer) and 4.2 KiB
/// (Ed25519) in ReleaseFast (2026-10-09). One size for the three; the
/// stack probe still passes with it after the p384 move (2026-10-13).
pub const ec_burn = 16 * 1024;

/// ML-DSA signing, per parameter set: the signer's matrices and polynomial
/// vectors live in the body's frame. Dirtied 96.6 KiB (44), 166.2 KiB (65)
/// and 262.9 KiB (87) in ReleaseFast (2026-10-09).
/// Sized per set because a burn deeper than the body is stack the caller may
/// not have (a worker thread with a small stack that runs ML-DSA-44 fits;
/// 288 KiB of burn on top of it need not).
///
/// One size for every build mode, the largest any of them needs (2026-12-29): the depth is not
/// the same in each, and a size that holds in one mode left std's polynomials below the cleared
/// part in another; whether secret ones was not shown. Measured with the clearings off
/// (`zig build stackprobe-jwt -Doptimize=<mode> -Dburn=off`, x86_64), octets below where the
/// clearing begins, ReleaseSmall / ReleaseFast / ReleaseSafe:
///
///   ML-DSA-44   124,512 /  96,416 / 132,256   cleared 176 KiB, 1.36 times the deepest
///   ML-DSA-65   176,736 / 165,920 / 206,912   cleared 224 KiB, 1.11 times
///   ML-DSA-87   248,016 / 262,672 / 257,568   cleared 288 KiB, 1.12 times
///
/// Before, ML-DSA-44 cleared 112 KiB (short in ReleaseSmall and ReleaseSafe) and ML-DSA-65
/// 192 KiB (short in ReleaseSafe). The needle probes judge ReleaseSmall and ReleaseFast; in
/// ReleaseSafe a test of `stackprobe_test.zig` asks the residue rule for these three sizes.
pub const mldsa44_burn = 176 * 1024;
pub const mldsa65_burn = 224 * 1024;
pub const mldsa87_burn = 288 * 1024;

/// `PrivateKey.fromPem` (`pem.zig`): the 16 KiB DER buffer (wiped by its
/// own `defer`), the codec's frames, Ed25519's deterministic key pair and
/// an EC scalar's copies. The curve modules and `rsa` burn their own frames.
pub const pem_key_burn = 48 * 1024;

/// ML-DSA key expansion from a seed (std's `newKeyFromSeed`, plus the copy
/// into the union and the `both` comparison), as measured by `tlsserver`'s
/// stack probe for the same calls (`tlsserver/src/burn.zig`
/// `mldsa_key_burn`, 2026-10-21).
pub const mldsa_key_burn = .{ .ml_dsa_44 = 448 * 1024, .ml_dsa_65 = 704 * 1024, .ml_dsa_87 = 1280 * 1024 };

/// `parseJwks` (a local set, which may hold `kty:"oct"` secrets): std.json's
/// scanner and b64ct's decoder see `k`. The body dirtied 28.9 KiB in
/// ReleaseFast (2026-11-28), rounded up by ~11 %. It was 681 KiB while `Key`
/// held ML-DSA keys by value (68 KB, about ten in `jwkFromValue`'s frame) and
/// 91 KiB with them borrowed but the AKP branch inlined (`akpKey`); a 16 KiB
/// burn leaves ~525 B unburned (residue rule). In 2026-12 `jwkFromValue`'s own
/// frame, 25 KiB with the RSA and EC keys built in it, went past the burn on
/// x86-64-v3; with those in frames of their own it is 15.5 KiB (2026-12-26).
pub const jwks_burn = 32 * 1024;
