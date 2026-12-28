// SPDX-License-Identifier: MIT

//! Octets of a response between its handler and the owner of the connection: a queue of blocks, none of which is
//! ever moved or grown. Before a block goes back to the allocator what was written into it is zeroed.

const std = @import("std");
const wipe = @import("wipe.zig");
const Allocator = std.mem.Allocator;

pub const Blocks = struct {
    first: ?*Block = null,
    last: ?*Block = null,
    /// Octets that were appended and not dropped.
    len: usize = 0,

    /// Of a block with its header. `std.heap.smp_allocator` keeps freed blocks up to 32 KiB for the next one; a larger
    /// one is mapped and unmapped each time, and every page of it faults.
    pub const largest = 16 * 1024;

    const Block = struct {
        next: ?*Block = null,
        /// Octets written, those of them that were dropped, and how many there is room for.
        len: usize = 0,
        dropped: usize = 0,
        capacity: usize,

        fn octets(b: *Block) []u8 {
            return (@as([*]u8, @ptrCast(b)) + @sizeOf(Block))[0..b.capacity];
        }

        fn create(gpa: Allocator, size: usize) Allocator.Error!*Block {
            const memory = try gpa.alignedAlloc(u8, .of(Block), size);
            const b: *Block = @ptrCast(memory.ptr);
            b.* = .{ .capacity = size - @sizeOf(Block) };
            return b;
        }

        fn destroy(b: *Block, gpa: Allocator) void {
            const size = @sizeOf(Block) + b.capacity;
            wipe.zero(b.octets()[0..b.len]);
            gpa.free(@as([*]align(@alignOf(Block)) u8, @ptrCast(b))[0..size]);
        }
    };

    /// The size of the next block when `n` octets need one. Each is twice the one before, so that small pieces do not
    /// make many blocks.
    fn sizeFor(before: ?*const Block, n: usize, least: usize) usize {
        const twice = if (before) |b| 2 * (@sizeOf(Block) + b.capacity) else 0;
        const enough = std.math.ceilPowerOfTwo(usize, @min(n, largest) + @sizeOf(Block)) catch unreachable;
        return @min(largest, @max(enough, twice, least));
    }

    /// Puts a copy of `bytes` behind what is there. All of it or, without memory, nothing. The first block has `least`
    /// octets or more.
    pub fn append(q: *Blocks, gpa: Allocator, bytes: []const u8, least: usize) Allocator.Error!void {
        const room = if (q.last) |b| b.capacity - b.len else 0;
        // What may fail comes first.
        var more: Blocks = .{};
        errdefer more.release(gpa);
        var missing = bytes.len -| room;
        while (missing != 0) {
            const b: *Block = try .create(gpa, sizeFor(more.last orelse q.last, missing, least));
            more.link(b);
            missing -|= b.capacity;
        }
        var rest = bytes;
        if (room != 0) rest = fill(q.last.?, rest);
        if (more.first) |b| {
            if (q.last) |l| l.next = b else q.first = b;
            q.last = more.last;
        }
        var next = more.first;
        while (next) |b| : (next = b.next) rest = fill(b, rest);
        q.len += bytes.len;
    }

    /// `n` octets in one piece behind what is there, for the caller to write. A block of its own size if it has to be.
    pub fn addOne(q: *Blocks, gpa: Allocator, n: usize, least: usize) Allocator.Error![]u8 {
        if (n == 0) return &.{};
        const fits = if (q.last) |b| b.capacity - b.len >= n else false;
        if (!fits) q.link(try .create(gpa, @max(sizeFor(q.last, n, least), n + @sizeOf(Block))));
        const b = q.last.?;
        defer b.len += n;
        q.len += n;
        return b.octets()[b.len..][0..n];
    }

    fn link(q: *Blocks, b: *Block) void {
        if (q.last) |l| l.next = b else q.first = b;
        q.last = b;
    }

    fn fill(b: *Block, bytes: []const u8) []const u8 {
        const n = @min(bytes.len, b.capacity - b.len);
        @memcpy(b.octets()[b.len..][0..n], bytes[0..n]);
        b.len += n;
        return bytes[n..];
    }

    /// The first octets, as many as lie in one piece. Empty only when there are none.
    pub fn front(q: *const Blocks) []const u8 {
        const b = q.first orelse return "";
        return b.octets()[b.dropped..b.len];
    }

    /// `n` octets of `front` are done with.
    pub fn drop(q: *Blocks, gpa: Allocator, n: usize) void {
        if (n == 0) return;
        const b = q.first.?;
        b.dropped += n;
        q.len -= n;
        std.debug.assert(b.dropped <= b.len);
        if (b.dropped < b.len) return;
        q.first = b.next;
        if (q.first == null) q.last = null;
        b.destroy(gpa);
    }

    pub fn release(q: *Blocks, gpa: Allocator) void {
        var next = q.first;
        while (next) |b| {
            next = b.next;
            b.destroy(gpa);
        }
        q.* = .{};
    }
};

const testing = std.testing;

fn octet(i: usize) u8 {
    return @intCast(1 + i % 251);
}

test "octets come out as they went in, from blocks of a bounded size" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(20261227);
    const r = prng.random();
    var bytes: [70_000]u8 = undefined;
    for (0..200) |round| {
        var q: Blocks = .{};
        defer q.release(gpa);
        const least: usize = if (round % 2 == 0) 256 else 2048;
        var in: usize = 0;
        var out: usize = 0;
        for (0..60) |_| {
            if (r.boolean()) {
                const n = r.uintLessThan(usize, if (r.uintLessThan(u8, 8) == 0) bytes.len else 900);
                for (bytes[0..n], in..) |*b, i| b.* = octet(i);
                if (r.boolean()) try q.append(gpa, bytes[0..n], least) else {
                    const place = try q.addOne(gpa, n, least);
                    try testing.expectEqual(n, place.len);
                    @memcpy(place, bytes[0..n]);
                }
                in += n;
            } else {
                const some = q.front();
                try testing.expectEqual(q.len == 0, some.len == 0);
                const n = r.uintAtMost(usize, some.len);
                for (some[0..n], out..) |b, i| try testing.expectEqual(octet(i), b);
                q.drop(gpa, n);
                out += n;
            }
            try testing.expectEqual(in - out, q.len);
        }
        while (q.len != 0) {
            for (q.front(), out..) |b, i| try testing.expectEqual(octet(i), b);
            out += q.front().len;
            q.drop(gpa, q.front().len);
        }
        try testing.expectEqual(in, out);
        try testing.expect(q.first == null and q.last == null);
    }
}

test "blocks: none above the bound for what is appended, and few of them" {
    const gpa = testing.allocator;
    const bytes: [100_000]u8 = @splat('b');
    var q: Blocks = .{};
    defer q.release(gpa);
    try q.append(gpa, bytes[0..10], 256);
    try testing.expectEqual(256, q.first.?.capacity + @sizeOf(Blocks.Block));
    for (0..300) |_| try q.append(gpa, bytes[0..100], 256);
    try q.append(gpa, &bytes, 256);
    var n: usize = 0;
    var next = q.first;
    while (next) |b| : (next = b.next) {
        n += 1;
        try testing.expect(b.capacity + @sizeOf(Blocks.Block) <= Blocks.largest);
    }
    try testing.expect(n <= 7 + q.len / (Blocks.largest - 512));
    // One piece is one piece.
    try testing.expectEqual(20_000, (try q.addOne(gpa, 20_000, 256)).len);
}

test "without memory all of it is refused" {
    const bytes: [50_000]u8 = @splat('b');
    for (0..6) |allowed| {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 1 + allowed });
        const gpa = failing.allocator();
        var q: Blocks = .{};
        defer q.release(gpa);
        try q.append(gpa, "first", 2048);
        const result = q.append(gpa, &bytes, 2048);
        if (allowed >= 3) {
            try result;
            continue;
        }
        try testing.expectError(error.OutOfMemory, result);
        try testing.expectEqual(5, q.len);
        try testing.expectEqualStrings("first", q.front());
        try testing.expectEqual(q.first, q.last);
        // It is of use as before.
        try q.append(gpa, "second", 2048);
        try testing.expectEqualStrings("firstsecond", q.front());
    }
}

test "what was written is zero before a block goes back, and no more than that is touched" {
    // `Allocator.free` writes 0xaa over the block in the safe modes, before the allocator sees it.
    if (@import("builtin").mode != .fast) return error.SkipZigTest;
    const Watch = struct {
        const untouched = 0x5c;
        var blocks: usize = 0;
        var left: usize = 0;
        var cleared: usize = 0;

        fn alloc(_: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
            const m = testing.allocator.rawAlloc(n, a, ra) orelse return null;
            @memset(m[0..n], untouched);
            return m;
        }
        fn free(_: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
            blocks += 1;
            for (m[@sizeOf(Blocks.Block)..]) |b| {
                left += @intFromBool(b == 'x');
                cleared += @intFromBool(b == 0);
            }
            testing.allocator.rawFree(m, a, ra);
        }
        const vtable: Allocator.VTable = .{ .alloc = alloc, .resize = Allocator.noResize, .remap = Allocator.noRemap, .free = free };
    };
    const gpa: Allocator = .{ .ptr = undefined, .vtable = &Watch.vtable };
    const bytes: [40_000]u8 = @splat('x');
    var q: Blocks = .{};
    try q.append(gpa, bytes[0..700], 2048);
    q.drop(gpa, 300);
    try testing.expectEqual(0, Watch.blocks);
    q.drop(gpa, 400);
    try testing.expectEqual(1, Watch.blocks);
    try testing.expectEqual(700, Watch.cleared);
    try q.append(gpa, &bytes, 2048);
    q.drop(gpa, 5);
    q.release(gpa);
    try testing.expectEqual(0, Watch.left);
    try testing.expectEqual(700 + bytes.len, Watch.cleared);
}
