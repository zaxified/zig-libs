// SPDX-License-Identifier: MIT

//! An allocator that refuses past a byte budget, for the parse of an answer
//! the server wrote: `std.json` holds about 30 to 90 times the text (measured:
//! `[0,0,…]` 93x, small objects 56x, empty arrays 27x), so a limit on the
//! text alone does not bound the memory.

const std = @import("std");

const Allocator = std.mem.Allocator;
const Alignment = std.mem.Alignment;

pub const Budget = struct {
    child: Allocator,
    limit: usize,
    /// Bytes handed out and not given back. An arena gives nothing back, so
    /// this is what the parse really holds.
    used: usize = 0,
    /// Set when a request was refused for the limit, not because `child`
    /// had no more: the difference between "too big" and "out of memory".
    exceeded: bool = false,

    pub fn init(child: Allocator, limit: usize) Budget {
        return .{ .child = child, .limit = limit };
    }

    pub fn allocator(b: *Budget) Allocator {
        return .{ .ptr = b, .vtable = &vtable };
    }

    const vtable: Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn alloc(ctx: *anyopaque, len: usize, alignment: Alignment, ret_addr: usize) ?[*]u8 {
        const b: *Budget = @ptrCast(@alignCast(ctx));
        if (len > b.limit - b.used) {
            b.exceeded = true;
            return null;
        }
        const p = b.child.rawAlloc(len, alignment, ret_addr) orelse return null;
        b.used += len;
        return p;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret_addr: usize) bool {
        const b: *Budget = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len and new_len - memory.len > b.limit - b.used) return false;
        if (!b.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        b.used = b.used - memory.len + new_len;
        return true;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const b: *Budget = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len and new_len - memory.len > b.limit - b.used) return null;
        const p = b.child.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        b.used = b.used - memory.len + new_len;
        return p;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: Alignment, ret_addr: usize) void {
        const b: *Budget = @ptrCast(@alignCast(ctx));
        b.used -|= memory.len;
        b.child.rawFree(memory, alignment, ret_addr);
    }
};
