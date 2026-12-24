// SPDX-License-Identifier: MIT

//! An allocator whose blocks of one size lie directly behind one another, as those of
//! `std.heap.smp_allocator` do and those of the testing allocator never. Code that takes two pointers
//! that touch for one allocation works over the testing allocator and fails over this one.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Neighbours = struct {
    child: Allocator,
    slabs: std.ArrayList(Slab) = .empty,

    const per_slab = 16;
    const alignment: std.mem.Alignment = .@"64";
    const Slab = struct { mem: []align(64) u8, taken: u16 = 0 };

    pub fn init(child: Allocator) Neighbours {
        return .{ .child = child };
    }

    /// Every block has to be back.
    pub fn deinit(n: *Neighbours) void {
        for (n.slabs.items) |s| {
            if (s.taken != 0) @panic("a block was not given back");
            n.child.free(s.mem);
        }
        n.slabs.deinit(n.child);
    }

    pub fn allocator(n: *Neighbours) Allocator {
        return .{ .ptr = n, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    /// The sizes of a pool's chunks; all else goes to the child.
    fn ours(len: usize, a: std.mem.Alignment) bool {
        return (len == 1024 or len == 2048) and a.compare(.lte, alignment);
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const n: *Neighbours = @ptrCast(@alignCast(ctx));
        if (!ours(len, a)) return n.child.rawAlloc(len, a, ra);
        const s = for (n.slabs.items) |*s| {
            if (s.mem.len == len * per_slab and s.taken != std.math.maxInt(u16)) break s;
        } else blk: {
            n.slabs.ensureUnusedCapacity(n.child, 1) catch return null;
            const mem = n.child.alignedAlloc(u8, alignment, len * per_slab) catch return null;
            n.slabs.appendAssumeCapacity(.{ .mem = mem });
            break :blk &n.slabs.items[n.slabs.items.len - 1];
        };
        const i = @ctz(~s.taken);
        s.taken |= @as(u16, 1) << @intCast(i);
        return s.mem.ptr + i * len;
    }

    fn resize(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const n: *Neighbours = @ptrCast(@alignCast(ctx));
        if (ours(mem.len, a) or ours(new_len, a)) return false;
        return n.child.rawResize(mem, a, new_len, ra);
    }

    fn remap(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const n: *Neighbours = @ptrCast(@alignCast(ctx));
        if (ours(mem.len, a) or ours(new_len, a)) return null;
        return n.child.rawRemap(mem, a, new_len, ra);
    }

    fn free(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
        const n: *Neighbours = @ptrCast(@alignCast(ctx));
        if (!ours(mem.len, a)) return n.child.rawFree(mem, a, ra);
        for (n.slabs.items) |*s| {
            const at = @intFromPtr(mem.ptr) -% @intFromPtr(s.mem.ptr);
            if (at >= s.mem.len) continue;
            const bit = @as(u16, 1) << @intCast(at / mem.len);
            if (at % mem.len != 0 or s.taken & bit == 0) @panic("not a block that is out");
            s.taken &= ~bit;
            return;
        }
        @panic("not a block of this allocator");
    }
};
