// SPDX-License-Identifier: MIT

//! Zeroing of octets of users before their memory goes back to the allocator or to another request.

const std = @import("std");

/// `std.crypto.secureZero` with volatile stores of 16 and 64 bytes over the
/// aligned middle (std stores one octet at a time).
pub fn zero(buf: []u8) void {
    var i: usize = 0;
    while (i < buf.len and @intFromPtr(buf.ptr + i) % 16 != 0) : (i += 1) @as(*volatile u8, &buf[i]).* = 0;
    while (buf.len - i >= 16) {
        const n: usize = if (buf.len - i >= 64 and @intFromPtr(buf.ptr + i) % 64 == 0) 64 else 16;
        if (n == 64) store(64, buf.ptr + i) else store(16, buf.ptr + i);
        i += n;
    }
    while (i < buf.len) : (i += 1) @as(*volatile u8, &buf[i]).* = 0;
}

inline fn store(comptime n: usize, at: [*]u8) void {
    const p: *volatile @Vector(n, u8) = @ptrCast(@alignCast(at));
    p.* = @splat(0);
}

/// `list.ensureUnusedCapacity(gpa, n)` that never hands a block holding data
/// back to the allocator unzeroed (a moving `realloc` would).
pub fn ensureUnused(gpa: std.mem.Allocator, list: *std.ArrayList(u8), n: usize) std.mem.Allocator.Error!void {
    if (list.unusedCapacitySlice().len >= n) return;
    const need = std.math.add(usize, list.items.len, n) catch return error.OutOfMemory;
    try growTo(gpa, list, @max(need, list.capacity *| 2));
}

/// The same for a capacity of `cap` octets, no less than what is there.
pub fn growTo(gpa: std.mem.Allocator, list: *std.ArrayList(u8), cap: usize) std.mem.Allocator.Error!void {
    const new = try gpa.alloc(u8, cap);
    const len = list.items.len;
    @memcpy(new[0..len], list.items);
    const old = list.allocatedSlice();
    zero(old);
    gpa.free(old);
    list.items = new[0..len];
    list.capacity = cap;
}

/// Zero a list's whole block and free it.
pub fn release(gpa: std.mem.Allocator, list: *std.ArrayList(u8)) void {
    zero(list.allocatedSlice());
    list.deinit(gpa);
    list.* = .empty;
}

test "zero clears every offset and length" {
    var buf: [250]u8 = undefined;
    for (0..70) |off| for (0..180) |len| {
        @memset(&buf, 0xaa);
        zero(buf[off..][0..len]);
        for (buf, 0..) |b, i| {
            const inside = i >= off and i < off + len;
            try std.testing.expectEqual(@as(u8, if (inside) 0 else 0xaa), b);
        }
    };
}
