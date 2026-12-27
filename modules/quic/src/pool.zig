// SPDX-License-Identifier: MIT

//! What the streams allocate from: chunks of one size and a few sizes of small blocks (stream state,
//! short lists), each with a capped free list so that a warm connection does not call the allocator
//! per packet, and a small ring deque. A chunk that held user data is wiped before it is reused or
//! freed.

const std = @import("std");

pub const Pool = struct {
    gpa: std.mem.Allocator,
    chunk_size: u32,
    /// Chunks kept for reuse at most.
    max_free: u32,
    wipe: bool,
    free: ?*Node = null,
    free_count: u32 = 0,
    /// Chunks handed out and not yet given back.
    used: usize = 0,
    /// Small blocks kept for reuse, one list per size; a list takes the size of the first block
    /// given to it.
    small: [small_classes]Small = @splat(.{}),
    /// How much each connection that allocates from it may hold now (`endpoint.Ceiling`): the streams keep to it. Without a
    /// bound for all together it is one of no meaning.
    allowance: u64 = std.math.maxInt(u64),
    /// More than half of the bound is used: a connection holds no octets to send either that cannot go soon
    /// (`streams.Streams.reach`).
    pressed: bool = false,

    /// Blocks up to this size are kept.
    pub const small_max = 256;
    const small_classes = 6;
    const Small = struct { size: usize = 0, count: u32 = 0, free: ?*Node = null };

    const Node = struct { next: ?*Node };
    const alignment: std.mem.Alignment = .of(Node);

    pub const Options = struct {
        /// At least 1024.
        chunk_size: u32 = 2048,
        max_free: u32 = 64,
        wipe: bool = true,
    };

    pub fn init(gpa: std.mem.Allocator, o: Options) Pool {
        return .{ .gpa = gpa, .chunk_size = @max(o.chunk_size, 1024), .max_free = o.max_free, .wipe = o.wipe };
    }

    /// Every chunk has to be back.
    pub fn deinit(p: *Pool) void {
        std.debug.assert(p.used == 0);
        while (p.free) |n| {
            p.free = n.next;
            const raw: [*]align(alignment.toByteUnits()) u8 = @ptrCast(n);
            p.gpa.free(raw[0..p.chunk_size]);
        }
        p.free_count = 0;
        for (&p.small) |*l| {
            while (l.free) |n| {
                l.free = n.next;
                const raw: [*]align(alignment.toByteUnits()) u8 = @ptrCast(n);
                p.gpa.free(raw[0..l.size]);
            }
            l.count = 0;
        }
    }

    /// `n` items of `T`, from the free list of that size if it has one.
    pub fn alloc(p: *Pool, comptime T: type, n: usize) error{OutOfMemory}![]T {
        comptime std.debug.assert(@alignOf(T) <= alignment.toByteUnits() and @sizeOf(T) >= @sizeOf(Node));
        const size = n * @sizeOf(T);
        for (&p.small) |*l| if (l.size == size) if (l.free) |node| {
            l.free = node.next;
            l.count -= 1;
            const items: [*]T = @ptrCast(@alignCast(node));
            return items[0..n];
        };
        const raw = try p.gpa.alignedAlloc(u8, alignment, size);
        const items: [*]T = @ptrCast(@alignCast(raw.ptr));
        return items[0..n];
    }

    /// What `alloc` gave. It held no user data: only pointers, offsets and lengths.
    pub fn release(p: *Pool, comptime T: type, items: []T) void {
        const size = items.len * @sizeOf(T);
        const raw: [*]align(alignment.toByteUnits()) u8 = @ptrCast(@alignCast(items.ptr));
        if (size <= small_max) for (&p.small) |*l| {
            if (l.size == 0) l.size = size;
            if (l.size != size) continue;
            if (l.count == p.max_free) break;
            const node: *Node = @ptrCast(raw);
            node.next = l.free;
            l.free = node;
            l.count += 1;
            return;
        };
        p.gpa.free(raw[0..size]);
    }

    pub fn get(p: *Pool) error{OutOfMemory}![*]u8 {
        if (p.free) |n| {
            p.free = n.next;
            p.free_count -= 1;
            p.used += 1;
            return @ptrCast(n);
        }
        const c = try p.gpa.alignedAlloc(u8, alignment, p.chunk_size);
        p.used += 1;
        return c.ptr;
    }

    /// `dirty` is how much of the chunk, from its start, may hold data.
    pub fn put(p: *Pool, chunk: [*]u8, dirty: u64) void {
        if (p.wipe) std.crypto.secureZero(u8, chunk[0..@intCast(@min(dirty, p.chunk_size))]);
        p.used -= 1;
        const aligned: [*]align(alignment.toByteUnits()) u8 = @alignCast(chunk);
        if (p.free_count < p.max_free) {
            const n: *Node = @ptrCast(aligned);
            n.next = p.free;
            p.free = n;
            p.free_count += 1;
            return;
        }
        p.gpa.free(aligned[0..p.chunk_size]);
    }
};

/// A ring of `T`. Its storage goes back to the pool when it runs empty, so an idle stream holds none.
pub fn Deque(comptime T: type) type {
    return struct {
        ptr: [*]T = undefined,
        cap: u32 = 0,
        head: u32 = 0,
        len: u32 = 0,

        const Self = @This();
        pub const empty: Self = .{};

        /// The caller has taken care of what the items own.
        pub fn deinit(d: *Self, pool: *Pool) void {
            if (d.cap != 0) pool.release(T, d.ptr[0..d.cap]);
            d.* = .empty;
        }

        pub fn at(d: *const Self, i: u32) *T {
            std.debug.assert(i < d.len);
            return &d.ptr[(d.head + i) & (d.cap - 1)];
        }

        fn reserve(d: *Self, pool: *Pool) error{OutOfMemory}!void {
            if (d.len < d.cap) return;
            const cap: u32 = if (d.cap == 0) 2 else d.cap * 2;
            const new = try pool.alloc(T, cap);
            for (0..d.len) |i| new[i] = d.at(@intCast(i)).*;
            if (d.cap != 0) pool.release(T, d.ptr[0..d.cap]);
            d.ptr = new.ptr;
            d.cap = cap;
            d.head = 0;
        }

        /// Puts `v` before the item at `i`; `i == len` appends.
        pub fn insert(d: *Self, pool: *Pool, i: u32, v: T) error{OutOfMemory}!void {
            try d.reserve(pool);
            d.len += 1;
            var j = d.len - 1;
            while (j > i) : (j -= 1) d.at(j).* = d.at(j - 1).*;
            d.at(i).* = v;
        }

        pub fn popFront(d: *Self, pool: *Pool) void {
            std.debug.assert(d.len != 0);
            d.head = (d.head + 1) & (d.cap - 1);
            d.len -= 1;
            if (d.len == 0) d.deinit(pool);
        }
    };
}

const testing = std.testing;

test "pool: chunks come back wiped, the free list is capped" {
    var p = Pool.init(testing.allocator, .{ .chunk_size = 10, .max_free = 1 });
    defer p.deinit();
    try testing.expectEqual(@as(u32, 1024), p.chunk_size);
    const a = try p.get();
    const b = try p.get();
    try testing.expectEqual(@as(usize, 2), p.used);
    @memset(a[0..1024], 0xaa);
    p.put(a, 1000);
    p.put(b, 0);
    try testing.expectEqual(@as(u32, 1), p.free_count);
    try testing.expectEqual(@as(usize, 0), p.used);
    const c = try p.get();
    try testing.expectEqual(a, c);
    // The first octets carry the free-list link; what was not named dirty is left alone.
    for (c[@sizeOf(usize)..1000]) |x| try testing.expectEqual(@as(u8, 0), x);
    try testing.expectEqual(@as(u8, 0xaa), c[1000]);
    p.put(c, 1 << 40);
    var keep = Pool.init(testing.allocator, .{ .chunk_size = 1024, .wipe = false });
    defer keep.deinit();
    const d = try keep.get();
    @memset(d[0..1024], 0xbb);
    keep.put(d, 1024);
    const e = try keep.get();
    try testing.expectEqual(@as(u8, 0xbb), e[1023]);
    keep.put(e, 0);
}

test "deque: insert anywhere, pop the front, give the storage back" {
    var p = Pool.init(testing.allocator, .{});
    defer p.deinit();
    var d: Deque(u64) = .empty;
    defer d.deinit(&p);
    for (0..9) |i| try d.insert(&p, d.len, i);
    d.popFront(&p);
    d.popFront(&p);
    try d.insert(&p, d.len, 9);
    try d.insert(&p, 0, 100);
    try d.insert(&p, 3, 101);
    const want = [_]u64{ 100, 2, 3, 101, 4, 5, 6, 7, 8, 9 };
    try testing.expectEqual(@as(u32, want.len), d.len);
    for (want, 0..) |w, i| try testing.expectEqual(w, d.at(@intCast(i)).*);
    while (d.len != 0) d.popFront(&p);
    try testing.expectEqual(@as(u32, 0), d.cap);
}

test "pool: small blocks are reused by size, up to the cap" {
    var p = Pool.init(testing.allocator, .{ .max_free = 2 });
    defer p.deinit();
    const a = try p.alloc(u64, 4);
    const b = try p.alloc(u64, 4);
    const c = try p.alloc(u64, 4);
    const other = try p.alloc(u64, 8);
    const big = try p.alloc(u64, 33);
    p.release(u64, a);
    p.release(u64, b);
    p.release(u64, c);
    p.release(u64, big);
    p.release(u64, other);
    try testing.expectEqual(@as(u32, 2), p.small[0].count);
    try testing.expectEqual(@as(usize, 64), p.small[1].size);
    try testing.expectEqual(@as(u32, 1), p.small[1].count);
    try testing.expectEqual(b.ptr, (try p.alloc(u64, 4)).ptr);
    try testing.expectEqual(a.ptr, (try p.alloc(u64, 4)).ptr);
    try testing.expectEqual(@as(u32, 0), p.small[0].count);
    p.release(u64, a);
    p.release(u64, b);
}

test "pool: small blocks are kept by size, up to the cap, again and again" {
    var count = std.testing.FailingAllocator.init(testing.allocator, .{});
    var p = Pool.init(count.allocator(), .{ .max_free = 2 });
    defer p.deinit();
    for (0..3) |round| {
        const a = try p.alloc(u64, 4);
        const b = try p.alloc(u64, 4);
        const c = try p.alloc(u64, 4);
        // Two of the three come back from the pool.
        try testing.expectEqual(3 + round, count.allocations);
        p.release(u64, a);
        p.release(u64, b);
        p.release(u64, c);
    }
    const small = try p.alloc(u64, 4);
    const other = try p.alloc(u64, 8);
    p.release(u64, other);
    p.release(u64, small);
    const wide = try p.alloc(u64, 8);
    @memset(wide, 1);
    p.release(u64, wide);
}
