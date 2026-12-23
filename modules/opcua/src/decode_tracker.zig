// SPDX-License-Identifier: MIT

//! An allocator that remembers what a decode allocated, so that a decode
//! failing half way can be undone. Internal to the module.

const std = @import("std");

/// The allocator `Channel.recvService` decodes through: a pass-through to
/// `backing` that remembers every block still live, so a refused response
/// can be freed whole — including the fields of a struct a truncated body
/// cut short, which no `free*` function could reach — and an accepted one
/// is handed to the caller as ordinary `backing` memory (the caller frees it
/// with `backing`, as before).
pub const DecodeTracker = struct {
    backing: std.mem.Allocator,
    live: std.AutoHashMapUnmanaged(usize, Block) = .empty,

    const Block = struct { len: usize, alignment: std.mem.Alignment };

    const vtable: std.mem.Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    pub fn allocator(t: *DecodeTracker) std.mem.Allocator {
        return .{ .ptr = t, .vtable = &vtable };
    }

    /// Forget the bookkeeping; the blocks stay with whoever owns them now.
    pub fn deinit(t: *DecodeTracker) void {
        t.live.deinit(t.backing);
    }

    /// Free every block still live — the refusal path.
    pub fn freeAll(t: *DecodeTracker) void {
        var it = t.live.iterator();
        while (it.next()) |entry| {
            const ptr: [*]u8 = @ptrFromInt(entry.key_ptr.*);
            t.backing.rawFree(ptr[0..entry.value_ptr.len], entry.value_ptr.alignment, @returnAddress());
        }
        t.live.clearRetainingCapacity();
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const t: *DecodeTracker = @ptrCast(@alignCast(ctx));
        t.live.ensureUnusedCapacity(t.backing, 1) catch return null;
        const ptr = t.backing.rawAlloc(len, alignment, ret_addr) orelse return null;
        t.live.putAssumeCapacity(@intFromPtr(ptr), .{ .len = len, .alignment = alignment });
        return ptr;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const t: *DecodeTracker = @ptrCast(@alignCast(ctx));
        if (!t.backing.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (t.live.getPtr(@intFromPtr(memory.ptr))) |block| block.len = new_len;
        return true;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const t: *DecodeTracker = @ptrCast(@alignCast(ctx));
        t.live.ensureUnusedCapacity(t.backing, 1) catch return null;
        const ptr = t.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        _ = t.live.remove(@intFromPtr(memory.ptr));
        t.live.putAssumeCapacity(@intFromPtr(ptr), .{ .len = new_len, .alignment = alignment });
        return ptr;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const t: *DecodeTracker = @ptrCast(@alignCast(ctx));
        _ = t.live.remove(@intFromPtr(memory.ptr));
        t.backing.rawFree(memory, alignment, ret_addr);
    }
};
