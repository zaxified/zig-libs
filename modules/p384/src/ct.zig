// SPDX-License-Identifier: MIT

//! Constant-time helpers shared by the module.

const std = @import("std");

/// Mark `v` as defined for memcheck: a no-op unless the build has
/// `-fvalgrind`. Used ONLY on a value the API reveals anyway — an error
/// verdict on a secret's range, `r`/`s` of a published signature, the
/// RFC 6979 retry bit (probability < 2^-190 per signature) — so ctgrind keeps
/// measuring the secret instead of flagging the one branch every such API
/// must take. Each call site names which of these it is.
pub inline fn declassify(v: anytype) void {
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(v));
}

/// An optimization barrier on a mask or a 0/1 bit: LLVM loses what it knows
/// about the value, so it cannot turn a masked select back into a branch on
/// the bit the mask was made from. It did at ReleaseFast for p521's
/// `Fe.cMov`, and for `Mont.condSub` here in a ReleaseSafe build with
/// Valgrind requests. The `@inComptime()` guard keeps the asm out of the
/// comptime interpreter.
pub inline fn blackBox(x: u64) u64 {
    if (@inComptime()) return x;
    return asm volatile (""
        : [ret] "=r" (-> u64),
        : [x] "0" (x),
    );
}
