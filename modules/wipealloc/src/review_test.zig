// SPDX-License-Identifier: MIT

//! Review 2026-12-22: the containers the README names, run over the adapter
//! with a child whose bytes can be scanned afterwards (`ArenaAllocator` in each
//! reset mode, `ArrayList.toOwnedSlice`/`shrinkAndFree`, `dupe`, a sentinel
//! slice), and the contract between the adapter and a child that can refuse.

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");
const WipingAllocator = root.WipingAllocator;

const secret = "correct horse battery staple";

fn hasSecret(bytes: []const u8) bool {
    return std.mem.find(u8, bytes, secret) != null;
}

test "an ArenaAllocator over the adapter leaves nothing behind after deinit, and after reset in every mode that frees" {
    var backing: [16384]u8 = @splat(0);
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var wa = WipingAllocator.init(fba.allocator());
    {
        var arena = std.heap.ArenaAllocator.init(wa.allocator());
        defer arena.deinit();
        // several chunks: each block is bigger than the arena's first chunk
        for (0..40) |_| {
            const block = try arena.allocator().alloc(u8, 200);
            for (0..block.len / secret.len) |i| @memcpy(block[i * secret.len ..][0..secret.len], secret);
        }
        try testing.expect(hasSecret(&backing)); // the scan can see a secret at all
        _ = arena.reset(.free_all);
        try testing.expect(!hasSecret(&backing));
        const again = try arena.allocator().alloc(u8, 300);
        @memcpy(again[0..secret.len], secret);
        // a limit of 0 retains no bytes: every chunk goes back through `free`
        _ = arena.reset(.{ .retain_with_limit = 0 });
        try testing.expect(!hasSecret(&backing));
        const third = try arena.allocator().alloc(u8, 300);
        @memcpy(third[0..secret.len], secret);
    }
    try testing.expect(!hasSecret(&backing));
}

test "ArrayList toOwnedSlice and shrinkAndFree copy and wipe: no second copy of the secret stays in the child" {
    var backing: [8192]u8 = @splat(0);
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var wa = WipingAllocator.init(fba.allocator());
    const a = wa.allocator();
    var list: std.ArrayList(u8) = .empty;
    try list.ensureTotalCapacityPrecise(a, 512);
    list.appendSliceAssumeCapacity(secret);
    list.shrinkAndFree(a, secret.len);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, &backing, secret));
    const owned = try list.toOwnedSlice(a);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, &backing, secret));
    try testing.expectEqualStrings(secret, owned);
    a.free(owned);
    try testing.expect(!hasSecret(&backing));
}

test "dupe, a sentinel slice and a single item are wiped whole" {
    var backing: [4096]u8 = @splat(0);
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var wa = WipingAllocator.init(fba.allocator());
    const a = wa.allocator();
    const copy = try a.dupe(u8, secret);
    const z = try a.dupeSentinel(u8, secret, 0);
    const Key = struct { bytes: [32]u8 };
    const one = try a.create(Key);
    one.* = .{ .bytes = @splat(0xcc) };
    a.free(copy);
    a.free(z);
    a.destroy(one);
    try testing.expect(std.mem.allEqual(u8, &backing, 0));
}

test "the child sees the block's own length and alignment on free, however the block was made" {
    const Probe = struct {
        child: std.mem.Allocator,
        alloc_len: usize = 0,
        alloc_align: std.mem.Alignment = .@"1",
        free_len: usize = 0,
        free_align: std.mem.Alignment = .@"1",

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = pAlloc, .resize = pResize, .remap = pRemap, .free = pFree } };
        }
        fn pAlloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.alloc_len = len;
            self.alloc_align = a;
            return self.child.rawAlloc(len, a, ra);
        }
        fn pResize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
            return false;
        }
        fn pRemap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
            return null;
        }
        fn pFree(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.free_len = m.len;
            self.free_align = a;
            self.child.rawFree(m, a, ra);
        }
    };
    var probe: Probe = .{ .child = testing.allocator };
    var wa = WipingAllocator.init(probe.allocator());
    const a = wa.allocator();
    const buf = try a.alignedAlloc(u8, .@"32", 1000);
    try testing.expectEqual(@as(usize, 1000), probe.alloc_len);
    try testing.expectEqual(std.mem.Alignment.@"32", probe.alloc_align);
    // a shrink by realloc: the old block goes back whole, with its own alignment
    const smaller = try a.realloc(buf, 10);
    try testing.expectEqual(@as(usize, 1000), probe.free_len);
    try testing.expectEqual(std.mem.Alignment.@"32", probe.free_align);
    a.free(smaller);
    try testing.expectEqual(@as(usize, 10), probe.free_len);
}
