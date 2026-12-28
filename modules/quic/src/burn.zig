// SPDX-License-Identifier: MIT

//! Dead-stack burn for what this module does itself with a traffic secret or a header-protection
//! mask: taking a secret over from TLS, a key update, putting a mask on and off (`keys.zig`). The
//! derivations and the AEAD burn inside `quic-crypto`, the handshake inside `tlsserver` and
//! `tlsclient`. `run` is that of
//! `hpke/src/burn.zig`; `stack` stores 32 octets at a time, here and in `quic-crypto`.

const std = @import("std");
const builtin = @import("builtin");

/// Zero `n` bytes of stack below the caller; `n` is a multiple of 32.
pub noinline fn stack(comptime n: usize) void {
    comptime std.debug.assert(n != 0 and n % 32 == 0);
    // Not for speed: a safe build fills `buf` with 0xAA, by a call of `memset` that stays because of the
    // `asm` below. A register is then saved above `buf`, which begins 16 octets lower for it, and what the
    // body left there is not cleared (8 octets of a key in ReleaseSafe, 1 KiB and more, 2026-12-28). There
    // is nothing here to check: the only input is `n`. `burn_test.zig` looks at the place in every mode.
    @setRuntimeSafety(false);
    // Volatile vector stores (`secureZero` is a volatile byte memset, ~3 B/ns without libc). The buffer
    // is of 16-octet vectors: with 32 LLVM raised its alignment to 32 for small burns (n <= 2 KiB) and
    // realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes between the buffer top and the saved
    // frame pointer unzeroed -- a callee's 32-byte scalar survived there (voprf stack probe, 2026-10-09;
    // `align(16)` on the buffer alone did not stop it). At 16 the frame needs no realignment and the
    // buffer ends at the saved frame pointer, in each of the three optimized modes.
    const V = @Vector(2, u64);
    var buf: [n / @sizeOf(V)]V align(16) = undefined;
    // The stores are of 32 octets all the same: twice the speed, and this runs for each packet. LLVM
    // must not see that they go to `buf`, or it would raise the alignment for them as well.
    const start = asm volatile (""
        : [out] "=r" (-> usize),
        : [in] "0" (&buf),
        : .{ .memory = true });
    // The first and the last 16 octets, and between them what is aligned to 32. Not `std.mem.alignForward`: it has
    // its own check for overflow in a safe build, a call again, and on arm64 a register saved for it.
    @as(*align(16) volatile V, @ptrFromInt(start)).* = @splat(0);
    @as(*align(16) volatile V, @ptrFromInt(start + n - 16)).* = @splat(0);
    var at = (start + 31) & ~@as(usize, 31);
    const end = (start + n) & ~@as(usize, 31);
    while (at != end) : (at += 32) @as(*volatile @Vector(4, u64), @ptrFromInt(at)).* = @splat(0);
}

/// `f(args)` in a frame of its own, then `stack(n)` at the same depth.
/// `inline`, so the argument tuple lives in the entry point's frame — it holds
/// only pointers and public values, never a secret by value.
pub inline fn run(comptime n: usize, comptime R: type, comptime f: anytype, args: anytype) R {
    const r: R = @call(.never_inline, f, args);
    stack(n);
    return r;
}

/// Copying a secret and calling into `quic-crypto`, which burns its own depth: once per level and
/// per key update. Margin, not a measured depth: in x86_64 ReleaseFast the stack probe stays green
/// without this one and without `mask_burn` (2026-12-25), since the frames here hold pointers only
/// and `quic-crypto` clears what is below. Without its clearings the probe is red.
pub const secret_burn = 1024;

/// One header-protection mask, computed and applied: per packet, so tight.
/// `connection_stackprobe_test.zig` goes red when the body outgrows it.
pub const mask_burn = 256;

/// HMAC-SHA256 of one connection ID: once per connection ID issued and per stateless reset. Measured
/// in `endpoint_stackprobe_test.zig`.
pub const reset_burn = 1024;

/// SipHash of one challenge, or of the seed for its key: once per question, answer and connection. Measured in
/// `endpoint_stackprobe_test.zig`.
pub const challenge_burn = 512;

/// A draw from the generator of an endpoint, whose state gives every later connection ID, and its start from
/// the caller's seed. Built for size the frames reach 1504 octets (x86_64, 2026-12-28), and 1024 left the seed there;
/// in ReleaseFast it is less than 831.
pub const draw_burn = if (builtin.mode == .small) 3 * 1024 else 1024;

/// The fields of a new connection: the first half of its seed goes to `recovery` by value. The frame of
/// `Connection.begin` is 6.3 KiB in x86_64_v3 ReleaseFast (2026-12-26); once per connection.
pub const init_burn = 12 * 1024;
