// SPDX-License-Identifier: MIT
//! `WipeSpy`: an allocator that looks at a block at the moment it is freed.
//!
//! The question a wipe test asks is "was the secret zeroed BEFORE the memory
//! went back?", and only the allocator sees that moment. Six modules (tlsclient,
//! tlsserver, acme, sasl, pg, http) each wrote the same pass-through allocator
//! with a `free` that checks the block; this is the one copy.
//!
//! A free is *watched* when the block is `watch_len` octets long (any length
//! when `watch_len` is null). A watched free is **dirty** when the block
//! contains `needle` (when `needle` is set) or is not all zero (when it is
//! not), otherwise **zero**. Counters: `zero_frees`, `dirty_frees`.
//!
//! Meaningful only where `Allocator.free` does not itself poison the block
//! first: ReleaseFast/ReleaseSmall, or `rawFree` (arenas give their blocks
//! back that way). Debug and ReleaseSafe write `0xaa` before the backend runs,
//! which hides a missing wipe -- a test that relies on it must skip there
//! (`optimizedOnly`).

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;

pub const WipeSpy = struct {
    /// The allocator every request is forwarded to.
    child: std.mem.Allocator,
    /// Only blocks of exactly this length are looked at; null = every block.
    watch_len: ?usize = null,
    /// Dirty = the block still holds these octets. Null = dirty means "not all zero".
    needle: ?[]const u8 = null,
    /// The 0-based `alloc` call that fails (returns null); the default never.
    fail_at: usize = std.math.maxInt(usize),
    /// Whether an in-place `resize` is forwarded. False refuses it. `remap` is
    /// always refused, so a growth or shrink that cannot happen in place is
    /// alloc + copy + free and the old block is seen.
    can_resize: bool = false,

    /// `alloc` calls so far (failed ones included).
    allocs: usize = 0,
    /// Watched frees whose block was clean.
    zero_frees: usize = 0,
    /// Watched frees whose block still held the secret.
    dirty_frees: usize = 0,

    pub fn allocator(s: *WipeSpy) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    /// Watched frees of either kind.
    pub fn frees(s: *const WipeSpy) usize {
        return s.zero_frees + s.dirty_frees;
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *WipeSpy = @ptrCast(@alignCast(ctx));
        const k = s.allocs;
        s.allocs += 1;
        if (k == s.fail_at) return null;
        return s.child.rawAlloc(len, alignment, ra);
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const s: *WipeSpy = @ptrCast(@alignCast(ctx));
        if (!s.can_resize) return false;
        return s.child.rawResize(memory, alignment, new_len, ra);
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        _ = .{ ctx, memory, alignment, new_len, ra };
        return null;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const s: *WipeSpy = @ptrCast(@alignCast(ctx));
        if (s.watch_len == null or memory.len == s.watch_len.?) {
            const dirty = if (s.needle) |n| std.mem.find(u8, memory, n) != null else !std.mem.allEqual(u8, memory, 0);
            if (dirty) s.dirty_frees += 1 else s.zero_frees += 1;
        }
        s.child.rawFree(memory, alignment, ra);
    }
};

/// Skip in Debug and ReleaseSafe, where `Allocator.free` poisons a block
/// before `WipeSpy` sees it (see the file doc). Same spelling every consumer used.
pub fn optimizedOnly() error{SkipZigTest}!void {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
}

// `rawFree` bypasses the poisoning `Allocator.free` does, so these run in every mode.

fn rawAllocBlock(a: std.mem.Allocator, len: usize) ![]u8 {
    const p = a.rawAlloc(len, .of(u8), @returnAddress()) orelse return error.OutOfMemory;
    return p[0..len];
}

test "watch_len: a wiped block is zero, an unwiped one dirty, other lengths are not watched" {
    var spy: WipeSpy = .{ .child = testing.allocator, .watch_len = 8 };
    const a = spy.allocator();
    const clean = try rawAllocBlock(a, 8);
    @memset(clean, 0);
    a.rawFree(clean, .of(u8), @returnAddress());
    try testing.expectEqual(@as(usize, 1), spy.zero_frees);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);

    const dirty = try rawAllocBlock(a, 8);
    @memset(dirty, 7);
    a.rawFree(dirty, .of(u8), @returnAddress());
    try testing.expectEqual(@as(usize, 1), spy.zero_frees);
    try testing.expectEqual(@as(usize, 1), spy.dirty_frees);

    const other = try rawAllocBlock(a, 9);
    @memset(other, 7);
    a.rawFree(other, .of(u8), @returnAddress());
    try testing.expectEqual(@as(usize, 2), spy.frees());
    try testing.expectEqual(@as(usize, 3), spy.allocs);
}

test "needle: dirty only while the needle is inside; any length when watch_len is null" {
    var spy: WipeSpy = .{ .child = testing.allocator, .needle = "SECRET" };
    const a = spy.allocator();
    const hit = try rawAllocBlock(a, 16);
    @memset(hit, 'x');
    @memcpy(hit[5..11], "SECRET");
    a.rawFree(hit, .of(u8), @returnAddress());
    try testing.expectEqual(@as(usize, 1), spy.dirty_frees);

    const miss = try rawAllocBlock(a, 16); // not zero, but no needle: clean
    @memset(miss, 'x');
    a.rawFree(miss, .of(u8), @returnAddress());
    try testing.expectEqual(@as(usize, 1), spy.dirty_frees);
    try testing.expectEqual(@as(usize, 1), spy.zero_frees);
}

test "fail_at fails exactly that alloc (0-based); resize is refused unless can_resize" {
    var spy: WipeSpy = .{ .child = testing.allocator, .fail_at = 1 };
    const a = spy.allocator();
    const first = try a.alloc(u8, 4);
    try testing.expectError(error.OutOfMemory, a.alloc(u8, 4));
    try testing.expectEqual(@as(usize, 2), spy.allocs);
    try testing.expect(!a.rawResize(first, .of(u8), 2, @returnAddress()));
    try testing.expect(a.rawRemap(first, .of(u8), 2, @returnAddress()) == null);
    a.free(first);

    // A fixed buffer shrinks its last block in place: the forward is visible.
    var buf: [128]u8 align(16) = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&buf);
    var fwd: WipeSpy = .{ .child = fba.allocator(), .can_resize = true };
    const big = try fwd.allocator().alloc(u8, 64);
    try testing.expect(fwd.allocator().rawResize(big, .of(u8), 32, @returnAddress()));
    var refuse: WipeSpy = .{ .child = fba.allocator() };
    try testing.expect(!refuse.allocator().rawResize(big[0..32], .of(u8), 16, @returnAddress()));
}

test "optimizedOnly skips exactly in Debug and ReleaseSafe" {
    if (builtin.mode == .debug or builtin.mode == .safe) {
        try testing.expectError(error.SkipZigTest, optimizedOnly());
    } else {
        try optimizedOnly();
    }
}
