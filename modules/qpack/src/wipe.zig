// SPDX-License-Identifier: MIT

//! Zeroing of header bytes before their memory goes back to the allocator:
//! field values carry credentials (cookies, authorization).

const std = @import("std");

/// `std.crypto.secureZero` with 16-byte volatile stores over the aligned
/// middle (std stores one octet at a time).
pub fn zero(buf: []u8) void {
    var i: usize = 0;
    while (i < buf.len and @intFromPtr(buf.ptr + i) % 16 != 0) : (i += 1) @as(*volatile u8, &buf[i]).* = 0;
    while (buf.len - i >= 16) : (i += 16) {
        const p: *volatile @Vector(16, u8) = @ptrCast(@alignCast(buf.ptr + i));
        p.* = @splat(0);
    }
    while (i < buf.len) : (i += 1) @as(*volatile u8, &buf[i]).* = 0;
}

/// `list.ensureUnusedCapacity(gpa, n)` that never hands a block holding data
/// back to the allocator unzeroed (a moving `realloc` would).
pub fn ensureUnused(gpa: std.mem.Allocator, list: *std.ArrayList(u8), n: usize) std.mem.Allocator.Error!void {
    return ensureUnusedKeeping(gpa, list, n, std.math.maxInt(usize));
}

/// `ensureUnused` for a list whose owner keeps blocks of up to `keep` octets
/// and frees larger ones: growth does not step over `keep` while `keep` is
/// enough, so content that fits there never ends in a block that is freed.
pub fn ensureUnusedKeeping(gpa: std.mem.Allocator, list: *std.ArrayList(u8), n: usize, keep: usize) std.mem.Allocator.Error!void {
    if (list.unusedCapacitySlice().len >= n) return;
    const need = std.math.add(usize, list.items.len, n) catch return error.OutOfMemory;
    const step = @max(need, list.capacity *| 2, 64);
    const cap = if (need <= keep) @min(step, keep) else step;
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

pub fn free(gpa: std.mem.Allocator, buf: []u8) void {
    zero(buf);
    gpa.free(buf);
}

test "zero clears every offset and length" {
    var buf: [100]u8 = undefined;
    for (0..20) |off| for (0..60) |len| {
        @memset(&buf, 0xaa);
        zero(buf[off..][0..len]);
        for (buf, 0..) |b, i| {
            const inside = i >= off and i < off + len;
            try std.testing.expectEqual(@as(u8, if (inside) 0 else 0xaa), b);
        }
    };
}

test "ensureUnusedKeeping: growth ends at keep when keep is exactly enough, and steps over it when it is not" {
    const gpa = std.testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer release(gpa, &list);
    try ensureUnusedKeeping(gpa, &list, 10, 100);
    try std.testing.expectEqual(@as(usize, 64), list.capacity);
    list.appendSliceAssumeCapacity("0123456789");
    // 10 held and 90 more are the 100 kept: the doubling to 128 is cut there.
    try ensureUnusedKeeping(gpa, &list, 90, 100);
    try std.testing.expectEqual(@as(usize, 100), list.capacity);
    try std.testing.expectEqualStrings("0123456789", list.items);
    // One more than is kept: the step is taken whole.
    try ensureUnusedKeeping(gpa, &list, 91, 100);
    try std.testing.expectEqual(@as(usize, 200), list.capacity);
    try std.testing.expectEqualStrings("0123456789", list.items);
}
