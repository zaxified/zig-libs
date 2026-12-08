// SPDX-License-Identifier: MIT

//! Dead-stack burn for every secret-touching entry point (key generation,
//! the sessions' `init*` / `encrypt` / `decrypt`, the payload layer). Each public entry
//! point runs its body one frame down (`run`, a `never_inline` call), then
//! zeroes the bytes that body dirtied at that depth. The body is a separate
//! frame on purpose: inlined into the entry point, the burn would land above
//! the body's locals. (Sized by `stackprobe_test.zig`; see SPEC.)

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

// Sizes measured by `stackprobe_test.zig` (ReleaseFast, burns shrunk to 1 KiB
// so the body's own depth shows as residue or needles; 2026-12-08) and rounded
// up with margin (never below measured + 2 KiB). Body depth per entry point:
// Device.signLabel 5.0 KiB, the key draws below it (x3dh / ratchet burns) are
// covered by those (key_burn); Device.fromBytes secrets down to 4.3 KiB,
// payload.encrypt 1.4 KiB, Session.initActive / initPassive and the codecs
// about 1.4 KiB (session_burn); payload.decrypt 2.1 KiB, Session.initPassive
// 1.4 KiB (decrypt_burn). The ratchet's own burns sit below these.

/// Key draws and the Ed25519 key schedule (5.0 KiB measured).
pub const key_burn = 8 * 1024;

/// 3DH + HKDF + the ratchet seeding, the codecs, the payload seal (4.3 KiB measured).
pub const session_burn = 12 * 1024;

/// The passive session creation (3DH + a decrypt) and the payload open (2.1 KiB measured).
pub const decrypt_burn = 12 * 1024;
