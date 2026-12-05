// SPDX-License-Identifier: MIT

//! Fixed-width little-endian integer loads/stores for the hot paths (same helper as `fss`, kept private to each module).
//!
//! Zig 0.17 lowers `std.mem.readInt` / `writeInt` of a type wider than 64 bits
//! to a per-byte loop (codeberg ziglang/zig #36256; measured here: `u128`
//! write 7.9 ns vs 0.6 ns, `u256` write 15.6 ns vs 1.2 ns, ReleaseFast).
//! A plain `*align(1)` load/store of the native-endian integer plus
//! `littleToNative` is identical in bytes and a few instructions. Only widths
//! that fill their storage exactly (`u8..u256` powers of two) take the fast
//! path; odd widths (`u72`, `u200`) fall back to `std.mem`.

const std = @import("std");

fn exact(comptime T: type) bool {
    const bits = @typeInfo(T).int.bits;
    return bits >= 8 and bits % 8 == 0 and @sizeOf(T) * 8 == bits;
}

pub fn readLe(comptime T: type, bytes: *const [@divExact(@typeInfo(T).int.bits, 8)]u8) T {
    if (comptime !exact(T)) return std.mem.readInt(T, bytes, .little);
    return std.mem.littleToNative(T, @as(*align(1) const T, @ptrCast(bytes)).*);
}

pub fn writeLe(comptime T: type, bytes: *[@divExact(@typeInfo(T).int.bits, 8)]u8, v: T) void {
    if (comptime !exact(T)) return std.mem.writeInt(T, bytes, v, .little);
    @as(*align(1) T, @ptrCast(bytes)).* = std.mem.nativeToLittle(T, v);
}

test "readLe/writeLe agree with std.mem for every width in use" {
    inline for (.{ u8, u16, u32, u64, u72, u128, u200, u256 }) |T| {
        var rng = std.Random.DefaultPrng.init(0x5eed);
        for (0..64) |_| {
            var b: [@sizeOf(T)]u8 = undefined;
            rng.random().bytes(&b);
            const n = @typeInfo(T).int.bits / 8;
            const v = std.mem.readInt(T, b[0..n], .little);
            try std.testing.expectEqual(v, readLe(T, b[0..n]));
            var o1: [n]u8 = undefined;
            var o2: [n]u8 = undefined;
            std.mem.writeInt(T, &o1, v, .little);
            writeLe(T, &o2, v);
            try std.testing.expectEqualSlices(u8, &o1, &o2);
        }
    }
}
