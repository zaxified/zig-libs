// SPDX-License-Identifier: MIT

//! Dead-stack burn for the host/user-key entry points (`HostKey.sign`,
//! `HostKey.fromOpenSSH` and the two container parsers). Each runs its body one
//! frame down (`run`, a `never_inline` call), then zeroes the bytes that body
//! dirtied at that depth. The body is a separate frame on purpose: inlined
//! into the entry point, the burn would land above the body's locals.
//! `stackprobe_test.zig` goes red when a body outgrows its burn.

/// Zero `n` bytes of stack below the caller.
pub noinline fn stack(comptime n: usize) void {
    // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
    // ~3 B/ns without libc; this is ~50 B/ns). 16, not 32: with a
    // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
    // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
    // between the buffer top and the saved frame pointer unzeroed -- a callee's
    // 32-byte scalar survived there (voprf stack probe; `align(16)` on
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

/// `HostKey.sign`: the std Ed25519 body dirtied 9.0 KiB in ReleaseFast
/// (2026-12-13, probe frames included). `p256`, `p384`, `p521` and `rsa` burn
/// their own frames; for them this one only has to cover ours above.
/// `ecdsaPairFromScalar`: 3.6 KiB above them.
pub const sign_burn = 16 * 1024;

/// `HostKey.sign` for `ssh-mldsa44-ed25519`: std's ML-DSA-44 expands the
/// secret key from its seed (s1, s2, t0, the 4x4 matrix A and their NTT
/// forms, ~60 KiB with the public half) and signs with its masking vectors
/// on the stack. Measured by `stackprobe_test.zig` (ReleaseFast, burn cut to
/// `sign_burn` so the dirty depth is the call's own): 233 551 B on
/// 2026-12-04, then 305 103 B in the full CI's ReleaseFast lane (2026-12-05):
/// std's signing sat inlined in the frame that holds the expanded key (a
/// 146 KiB frame, `newKeyFromSeed`'s 127 KiB below it).
/// Key expansion and signing now run in sibling frames
/// (`mldsa_ed25519.KeyPair.signWithContext`): 223 551 B (218 KiB, probe
/// frames included), so 256 KiB leaves 17 % of margin. The probe skips in
/// Debug and ReleaseSafe (`undefined` is filled there), so those modes are
/// not measured.
pub const sign_mldsa_burn = 256 * 1024;

/// `HostKey.sign` for `ssh-mldsa87-p384`: ML-DSA-87's matrix is 8x7 where
/// ML-DSA-44's is 4x4. Dirtied 591 599 B (578 KiB) in ReleaseFast with a
/// 16 KiB burn, probe frames included (`stackprobe_test.zig`, 2026-12-26), so
/// 768 KiB leaves 33 % of margin.
pub const sign_mldsa87_burn = 768 * 1024;

/// `HostKey.fromOpenSSH` and the container parsers: the 16 KiB container and
/// 24 KiB base64 buffers plus the key derivation dirtied 48.8 KiB (ed25519)
/// and 52.6 KiB (ecdsa-p256) in ReleaseFast; ecdsa-p521 (the
/// `p521` module's key derivation) 90 KiB (found by the probe at
/// 64 KiB). The 24 KiB base64 copy is gone (b64ct decodes from the text).
/// Measured again on 2026-12-13, probe frames and the curve modules' own burn
/// included: ed25519 46 KiB, ecdsa-p256 60 KiB, p384 and p521 68 KiB.
/// `rsa.fromOpenSSH` burns its own frames.
pub const load_burn = 128 * 1024;

/// `HostKey.fromOpenSSH` / `parseMldsa44Ed25519OpenSSH` for
/// `ssh-mldsa44-ed25519`: re-deriving the pair from its seeds (std's
/// ML-DSA-44 `newKeyFromSeed` returns the expanded key and public key by
/// value) dirtied 259 503 B (253.4 KiB) in ReleaseFast, probe frames included
/// (`stackprobe_test.zig`, 2026-12-04; found at `load_burn`), so 320 KiB
/// leaves 26 % of margin.
pub const load_mldsa_burn = 320 * 1024;

/// `load_mldsa_burn` for `ssh-mldsa87-p384`: dirtied 626 543 B (612 KiB),
/// measured as above, so 768 KiB leaves 25 % of margin.
pub const load_mldsa87_burn = 768 * 1024;

/// The six per-method KEX entry points (`transport.curve25519Kex`, …,
/// `server.dhGroupKexServer`), one size per method: one size for all would
/// make every curve25519 exchange zero ML-KEM's depth. Dirtied in ReleaseFast
/// (client / server, 64 B burns, `stackprobe_test.zig`'s key-exchange test; the probe's own frames included): curve25519 30 / 38 KiB,
/// DH group14 43 / 46 KiB, group16 53 / 56 KiB, mlkem768x25519 87 / 98 KiB
/// (std's ML-KEM keeps its matrices on the stack).
pub const kex_x25519_burn = 64 * 1024;
/// `ecdhNistKex` / `ecdhNistKexServer`: dirtied 48 / 46 KiB on all three curves
/// in ReleaseFast (2026-12-13, 64 B burn, probe frames included; the curve
/// modules burn their own frames).
pub const kex_ecdh_burn = 96 * 1024;
/// `dhGexKex` / `dhGexKexServer`: the client's 8192-bit run-time modulus
/// (`DynModint`, 1 KiB elements) dirtied 203 KiB in ReleaseFast on a
/// group14 exchange (`stackprobe_test.zig`: at 192 KiB, `K` was
/// found 198 KiB down).
pub const kex_gex_burn = 256 * 1024;
pub const kex_dh_burn = 128 * 1024;
/// The three ML-KEM hybrids. The two RFC 10042 ones (`mlkemNistKex` /
/// `mlkemNistKexServer`) dirtied, in ReleaseFast with a 64 B burn (2026-12-25,
/// probe frames included): client 96 KiB, server 62 / 66 KiB; 99 and 65 / 70 KiB
/// for `-Dcpu=x86_64`.
pub const kex_mlkem_burn = 192 * 1024;

/// `clientKexRound` / `serverKexRound`: the round's own frame, key derivation
/// and cipher install — the KEX below them burns its own, deeper.
pub const round_burn = 32 * 1024;

/// `Transport.installCipher` (the state is built by value) and `deriveKeys`.
pub const install_burn = 8 * 1024;

/// `writePacket` / `readPacket`: the plaintext buffer and the per-packet key
/// material.
pub const record_burn = 16 * 1024;
/// `writePacket` with a payload over `transport.max_write_payload`: the
/// 20 KiB frame (`transport.large_frame_len`) instead of the 8 KiB one.
pub const record_large_burn = record_burn + 12 * 1024;

/// `PasswordCheck.check`: the server's password hook runs one frame down, so
/// its own frames (a hash, a constant-time compare, a lookup) are zeroed too.
/// Once per password attempt; 16 KiB until measured in ReleaseFast.
pub const password_burn = 16 * 1024;
