// SPDX-License-Identifier: MIT

//! Dead-stack burn for the password paths that compute here: the MD5 stored
//! secret (`startup.md5Secret`, `Conn.encryptPassword(.md5)`) and the startup
//! machine's step (`Startup.handle`: the MD5 response, the cleartext password
//! write, the SCRAM password preparation). Each public entry point runs its
//! body one frame down (`run`, a `never_inline` call), then zeroes the bytes
//! that body dirtied at that depth. The body is a separate frame on purpose:
//! inlined into the entry point, the burn would land above the body's locals.
//! The SCRAM math itself burns inside module `sasl`. `stackprobe_test.zig`
//! goes red when a body outgrows its burn.

/// Zero `n` bytes of stack below the caller.
pub noinline fn stack(comptime n: usize) void {
    // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
    // ~3 B/ns without libc; this is ~50 B/ns). 16, not 32: with a 32-byte
    // vector LLVM raised the buffer's alignment to 32 for small burns and
    // realigned the frame, leaving bytes between the buffer top and the saved
    // frame pointer unzeroed (x3dh stack probe).
    const V = @Vector(2, u64);
    var buf: [n / @sizeOf(V)]V align(16) = undefined;
    const p: [*]align(16) volatile V = &buf;
    for (0..buf.len) |i| p[i] = @splat(0);
}

/// `f(args)` in a frame of its own, then `stack(n)` at the same depth.
/// `inline`, so the argument tuple lives in the entry point's frame; it holds
/// only pointers and public values, never a secret by value.
pub inline fn run(comptime n: usize, comptime R: type, comptime f: anytype, args: anytype) R {
    const r: R = @call(.never_inline, f, args);
    stack(n);
    return r;
}

/// `startup.md5Secret`: MD5 state, the password ++ user block, the inner digest (0.4 KiB measured, ReleaseFast).
pub const md5_burn = 2 * 1024;

/// `Startup.handle` (`step`): the MD5 response and the cleartext write, 4.3 KiB measured, ReleaseFast.
/// The SCRAM arm (password preparation; the PBKDF2 burns inside `sasl`) is not probed, hence the headroom.
pub const step_burn = 16 * 1024;
