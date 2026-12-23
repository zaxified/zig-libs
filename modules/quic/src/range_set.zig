// SPDX-License-Identifier: MIT

//! A set of octet offsets kept as sorted, disjoint, non-touching ranges `[start, end)`. The receive
//! buffer keeps what arrived beyond its read point in one, the send buffer what was acknowledged and
//! what was lost. Sixteen octets when empty; the caller bounds the length where it must.

const std = @import("std");

pub const Range = struct { start: u64, end: u64 };

pub const RangeSet = struct {
    ptr: [*]Range = undefined,
    len: u32 = 0,
    cap: u32 = 0,

    pub const empty: RangeSet = .{};

    pub fn deinit(s: *RangeSet, gpa: std.mem.Allocator) void {
        if (s.cap != 0) gpa.free(s.ptr[0..s.cap]);
        s.* = .empty;
    }

    pub fn items(s: *const RangeSet) []Range {
        return if (s.cap == 0) &.{} else s.ptr[0..s.len];
    }

    /// Makes room for one more range, so that the next `add` or `remove` cannot fail.
    pub fn reserve(s: *RangeSet, gpa: std.mem.Allocator) error{OutOfMemory}!void {
        if (s.len < s.cap) return;
        const cap: u32 = if (s.cap == 0) 4 else s.cap * 2;
        const new = try gpa.alloc(Range, cap);
        @memcpy(new[0..s.len], s.items());
        if (s.cap != 0) gpa.free(s.ptr[0..s.cap]);
        s.ptr = new.ptr;
        s.cap = cap;
    }

    /// Index of the first range whose end is at or after `x`.
    pub fn lowerBound(s: *const RangeSet, x: u64) u32 {
        var lo: u32 = 0;
        var hi: u32 = s.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (s.ptr[mid].end < x) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// Would `add(start, end)` make a new range instead of growing one?
    pub fn isSeparate(s: *const RangeSet, start: u64, end: u64) bool {
        const i = s.lowerBound(start);
        return i == s.len or s.ptr[i].start > end;
    }

    pub fn add(s: *RangeSet, gpa: std.mem.Allocator, start: u64, end: u64) error{OutOfMemory}!void {
        if (start >= end) return;
        const i = s.lowerBound(start);
        if (i == s.len or s.ptr[i].start > end) {
            try s.reserve(gpa);
            const all = s.ptr[0 .. s.len + 1];
            @memmove(all[i + 1 ..], all[i..s.len]);
            all[i] = .{ .start = start, .end = end };
            s.len += 1;
            return;
        }
        var j = i;
        var new_end = end;
        while (j < s.len and s.ptr[j].start <= end) : (j += 1) new_end = @max(new_end, s.ptr[j].end);
        s.ptr[i] = .{ .start = @min(start, s.ptr[i].start), .end = new_end };
        s.cut(i + 1, j);
    }

    /// Removes the ranges `from..to` by index.
    fn cut(s: *RangeSet, from: u32, to: u32) void {
        if (to <= from) return;
        const n = to - from;
        @memmove(s.ptr[from .. s.len - n], s.ptr[to..s.len]);
        s.len -= n;
    }

    /// Takes `[start, end)` out. Fails only when a range has to be split.
    pub fn remove(s: *RangeSet, gpa: std.mem.Allocator, start: u64, end: u64) error{OutOfMemory}!void {
        if (start >= end) return;
        var i = s.lowerBound(start);
        if (i < s.len and s.ptr[i].end == start) i += 1;
        if (i == s.len) return;
        const first = s.ptr[i];
        if (first.start < start and first.end > end) {
            try s.reserve(gpa);
            const all = s.ptr[0 .. s.len + 1];
            @memmove(all[i + 2 ..], all[i + 1 .. s.len]);
            all[i] = .{ .start = first.start, .end = start };
            all[i + 1] = .{ .start = end, .end = first.end };
            s.len += 1;
            return;
        }
        if (first.start < start) {
            s.ptr[i].end = start;
            i += 1;
        }
        var j = i;
        while (j < s.len and s.ptr[j].end <= end) j += 1;
        if (j < s.len and s.ptr[j].start < end) s.ptr[j].start = end;
        s.cut(i, j);
    }

    /// Drops the first range.
    pub fn popFront(s: *RangeSet) void {
        if (s.len != 0) s.cut(0, 1);
    }
};

/// Ranges to a block of `BlockSet`.
pub const block_len = 64;
/// Two neighbouring blocks together keep more than this, or they are joined.
const joined_len = 48;

const Block = struct {
    len: u32 = 0,
    r: [block_len]Range = undefined,
};

/// The same set for many ranges: they are kept in blocks, so that adding one in front of thousands
/// moves a block's worth and not all of them. The receive buffer's set, whose ranges a peer decides.
/// At most one kilobyte of blocks for every 24 ranges held, plus one block.
pub const BlockSet = struct {
    /// Made by the first `reserve`: eight octets in a stream that never sees a gap.
    body: ?*Body = null,

    const Body = struct {
        blocks: std.ArrayList(*Block) = .empty,
        /// Ranges held.
        len: u32 = 0,
        /// Taken by `reserve` for the split `add` may need.
        spare: ?*Block = null,
    };

    pub const empty: BlockSet = .{};

    pub fn deinit(s: *BlockSet, gpa: std.mem.Allocator) void {
        const body = s.body orelse return;
        for (body.blocks.items) |b| gpa.destroy(b);
        body.blocks.deinit(gpa);
        if (body.spare) |b| gpa.destroy(b);
        gpa.destroy(body);
        s.* = .empty;
    }

    /// Ranges held.
    pub fn count(s: *const BlockSet) u32 {
        return if (s.body) |b| b.len else 0;
    }

    fn list(s: *const BlockSet) []const *Block {
        return if (s.body) |b| b.blocks.items else &.{};
    }

    /// A place in the set, as `locate` gives it; good until the set changes.
    pub const At = struct { block: usize, index: u32 };

    /// The first range whose end is at or after `x`; `block == blocks.items.len` when there is none.
    pub fn locate(s: *const BlockSet, x: u64) At {
        const blocks = s.list();
        var lo: usize = 0;
        var hi: usize = blocks.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const b = blocks[mid];
            if (b.r[b.len - 1].end < x) lo = mid + 1 else hi = mid;
        }
        if (lo == blocks.len) return .{ .block = lo, .index = 0 };
        const b = blocks[lo];
        var from: u32 = 0;
        var to: u32 = b.len;
        while (from < to) {
            const mid = from + (to - from) / 2;
            if (b.r[mid].end < x) from = mid + 1 else to = mid;
        }
        return .{ .block = lo, .index = from };
    }

    pub const Iterator = struct {
        blocks: []const *Block,
        at: At,

        pub fn next(it: *Iterator) ?Range {
            if (it.at.block == it.blocks.len) return null;
            const b = it.blocks[it.at.block];
            const r = b.r[it.at.index];
            it.at.index += 1;
            if (it.at.index == b.len) it.at = .{ .block = it.at.block + 1, .index = 0 };
            return r;
        }
    };

    /// The ranges from `at` on, in order.
    pub fn iterate(s: *const BlockSet, at: At) Iterator {
        return .{ .blocks = s.list(), .at = at };
    }

    pub fn first(s: *const BlockSet) ?Range {
        return if (s.count() == 0) null else s.list()[0].r[0];
    }

    pub fn last(s: *const BlockSet) ?Range {
        if (s.count() == 0) return null;
        const b = s.list()[s.list().len - 1];
        return b.r[b.len - 1];
    }

    /// Would `add(start, end)` make a new range instead of growing one? `at` is `locate(start)`.
    pub fn isSeparate(s: *const BlockSet, at: At, end: u64) bool {
        var it = s.iterate(at);
        const r = it.next() orelse return true;
        return r.start > end;
    }

    /// Takes the memory the next `add` at `at` may need: then it cannot fail.
    pub fn reserve(s: *BlockSet, gpa: std.mem.Allocator, at: At) error{OutOfMemory}!void {
        const body = s.body orelse blk: {
            const b = try gpa.create(Body);
            b.* = .{};
            s.body = b;
            break :blk b;
        };
        const blocks = body.blocks.items;
        if (blocks.len != 0 and blocks[@min(at.block, blocks.len - 1)].len < block_len) return;
        try body.blocks.ensureUnusedCapacity(gpa, 1);
        if (body.spare == null) body.spare = try gpa.create(Block);
    }

    fn takeSpare(body: *Body) *Block {
        const b = body.spare.?;
        body.spare = null;
        b.len = 0;
        return b;
    }

    /// Adds `[start, end)`; `found` is `locate(start)`, and `reserve` has been called with it.
    pub fn add(s: *BlockSet, gpa: std.mem.Allocator, found: At, start: u64, end: u64) void {
        if (start >= end) return;
        const body = s.body.?;
        const blocks = &body.blocks;
        var at = found;
        if (at.block == blocks.items.len) {
            // Past everything: behind the last range.
            const before = at.block -| 1;
            if (at.block != 0 and blocks.items[before].len < block_len) {
                at = .{ .block = before, .index = blocks.items[before].len };
            } else {
                blocks.insertAssumeCapacity(at.block, takeSpare(body));
            }
        } else if (blocks.items[at.block].r[at.index].start <= end) {
            s.grow(gpa, at, start, end);
            return;
        }
        var b = blocks.items[at.block];
        const k = at.block;
        const split = b.len == block_len;
        if (split) {
            const half = block_len / 2;
            const upper = takeSpare(body);
            @memcpy(upper.r[0..half], b.r[half..]);
            upper.len = half;
            b.len = half;
            blocks.insertAssumeCapacity(at.block + 1, upper);
            if (at.index > half) {
                const index = at.index - half;
                at = .{ .block = at.block + 1, .index = index };
                b = upper;
            }
        }
        @memmove(b.r[at.index + 1 .. b.len + 1], b.r[at.index..b.len]);
        b.r[at.index] = .{ .start = start, .end = end };
        b.len += 1;
        body.len += 1;
        // A half may now fit into the neighbour on its side.
        if (split) {
            s.join(gpa, k + 1);
            if (k != 0) s.join(gpa, k - 1);
        }
    }

    /// Grows the range at `at` over `[start, end)` and takes in the ranges it now reaches.
    fn grow(s: *BlockSet, gpa: std.mem.Allocator, at: At, start: u64, end: u64) void {
        const blocks = &s.body.?.blocks;
        const b = blocks.items[at.block];
        const r = &b.r[at.index];
        r.* = .{ .start = @min(r.start, start), .end = @max(r.end, end) };
        while (true) {
            const next: At = if (at.index + 1 < b.len)
                .{ .block = at.block, .index = at.index + 1 }
            else
                .{ .block = at.block + 1, .index = 0 };
            if (next.block == blocks.items.len) break;
            const n = blocks.items[next.block].r[next.index];
            if (n.start > r.end) break;
            r.end = @max(r.end, n.end);
            s.removeAt(gpa, next);
        }
        // What was taken out may have left the block itself, or the one behind it, sparse.
        s.join(gpa, at.block + 1);
        s.join(gpa, at.block);
        if (at.block != 0) s.join(gpa, at.block - 1);
    }

    fn removeAt(s: *BlockSet, gpa: std.mem.Allocator, at: At) void {
        const body = s.body.?;
        const b = body.blocks.items[at.block];
        @memmove(b.r[at.index .. b.len - 1], b.r[at.index + 1 .. b.len]);
        b.len -= 1;
        body.len -= 1;
        if (b.len == 0) gpa.destroy(body.blocks.orderedRemove(at.block));
    }

    /// Joins block `i` with the one behind it when both fit comfortably into one.
    fn join(s: *BlockSet, gpa: std.mem.Allocator, i: usize) void {
        const blocks = &s.body.?.blocks;
        if (i + 1 >= blocks.items.len) return;
        const a = blocks.items[i];
        const b = blocks.items[i + 1];
        if (a.len + b.len > joined_len) return;
        @memcpy(a.r[a.len..][0..b.len], b.r[0..b.len]);
        a.len += b.len;
        gpa.destroy(blocks.orderedRemove(i + 1));
    }

    /// Drops the first range.
    pub fn popFront(s: *BlockSet, gpa: std.mem.Allocator) void {
        if (s.count() == 0) return;
        s.removeAt(gpa, .{ .block = 0, .index = 0 });
        s.join(gpa, 0);
    }
};

const testing = std.testing;

test "range set against a bit set" {
    var prng = std.Random.DefaultPrng.init(7);
    const r = prng.random();
    for (0..300) |_| {
        var s: RangeSet = .empty;
        defer s.deinit(testing.allocator);
        var naive: [64]bool = @splat(false);
        for (0..60) |_| {
            const a: usize = r.uintLessThan(usize, 64);
            const b: usize = @min(64, a + r.uintLessThan(usize, 12));
            const adding = r.boolean();
            if (adding) {
                var touches = false;
                for (naive, 0..) |set, i| {
                    if (set and i + 1 >= a and i <= b) touches = true;
                }
                if (a < b) try testing.expectEqual(!touches, s.isSeparate(a, b));
                try s.add(testing.allocator, a, b);
            } else try s.remove(testing.allocator, a, b);
            for (a..b) |i| naive[i] = adding;
            var got: [64]bool = @splat(false);
            var below: u64 = 0;
            for (s.items(), 0..) |x, n| {
                try testing.expect(x.start < x.end);
                try testing.expect(n == 0 or x.start > below);
                below = x.end;
                for (@as(usize, @intCast(x.start))..@intCast(x.end)) |i| got[i] = true;
            }
            try testing.expectEqualSlices(bool, &naive, &got);
        }
    }
}

/// Adds in any order and drops from the front, against an array of bits; the blocks have to hold.
fn blockSetAgainstBits(seed: u64, space: u64, longest: u64) !void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const gpa = testing.allocator;
    var s: BlockSet = .empty;
    defer s.deinit(gpa);
    var bits: [8192]bool = @splat(false);
    const naive = bits[0..@intCast(space)];
    for (0..3000) |step| {
        if (r.uintLessThan(u32, 8) == 0 and s.count() != 0) {
            const f = s.first().?;
            @memset(naive[@intCast(f.start)..@intCast(f.end)], false);
            s.popFront(gpa);
        } else {
            const a = r.uintLessThan(u64, space);
            const b = @min(space, a + 1 + r.uintLessThan(u64, longest));
            var touches = false;
            for (naive[@intCast(a -| 1)..@intCast(@min(b + 1, space))]) |set| touches = touches or set;
            try testing.expectEqual(!touches, s.isSeparate(s.locate(a), b));
            const at = s.locate(a);
            try s.reserve(gpa, at);
            s.add(gpa, at, a, b);
            @memset(naive[@intCast(a)..@intCast(b)], true);
        }
        if (step % 16 != 0 and s.count() > 8) continue;
        var it = s.iterate(s.locate(0));
        var n: u32 = 0;
        var at: usize = 0;
        var end: u64 = 0;
        while (it.next()) |x| : (n += 1) {
            try testing.expect(x.start < x.end and (n == 0 or x.start > end));
            for (at..@intCast(x.start)) |i| try testing.expect(!naive[i]);
            for (@as(usize, @intCast(x.start))..@intCast(x.end)) |i| try testing.expect(naive[i]);
            at = @intCast(x.end);
            end = x.end;
        }
        for (at..naive.len) |i| try testing.expect(!naive[i]);
        try testing.expectEqual(s.count(), n);
        if (n != 0) try testing.expectEqual(end, s.last().?.end);
        // Starting in the middle gives the first range that ends at or after the point.
        const x = r.uintLessThan(u64, space);
        var from = s.iterate(s.locate(x));
        var all = s.iterate(s.locate(0));
        const want = while (all.next()) |q| {
            if (q.end >= x) break q;
        } else null;
        try testing.expectEqual(want, from.next());
        const blocks = s.list();
        for (blocks, 0..) |block, i| {
            try testing.expect(block.len != 0 and block.len <= block_len);
            if (i != 0) try testing.expect(blocks[i - 1].len + block.len > joined_len);
        }
    }
}

/// Thousands of ranges, then merges of up to hundreds of them, drops from the front and new ones in
/// the holes, so that blocks grow sparse in every place; checked after every step.
fn blockSetSparse(seed: u64) !void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const gpa = testing.allocator;
    var s: BlockSet = .empty;
    defer s.deinit(gpa);
    var x: u64 = 0;
    while (x < 4096) : (x += 2) {
        const at = s.locate(x);
        try s.reserve(gpa, at);
        s.add(gpa, at, x, x + 1);
    }
    for (0..3000) |_| {
        switch (r.uintLessThan(u32, 4)) {
            0 => for (0..1 + r.uintLessThan(u32, 12)) |_| s.popFront(gpa),
            1 => {
                // Merges the ranges from somewhere in a block on.
                const a = r.uintLessThan(u64, 4096);
                const b = a + 1 + r.uintLessThan(u64, if (r.boolean()) 16 else 200);
                const at = s.locate(a);
                try s.reserve(gpa, at);
                s.add(gpa, at, a, b);
            },
            else => {
                const a = r.uintLessThan(u64, 4096);
                const at = s.locate(a);
                try s.reserve(gpa, at);
                s.add(gpa, at, a, a + 1);
            },
        }
        var n: u32 = 0;
        const blocks = s.list();
        for (blocks, 0..) |block, i| {
            n += block.len;
            try testing.expect(block.len != 0 and block.len <= block_len);
            if (i != 0) try testing.expect(blocks[i - 1].len + block.len > joined_len);
        }
        try testing.expectEqual(s.count(), n);
        var it = s.iterate(s.locate(0));
        var end: u64 = 0;
        var first = true;
        while (it.next()) |q| {
            try testing.expect(q.start < q.end and (first or q.start > end));
            end = q.end;
            first = false;
        }
    }
}

test "block set: a split joins its lower half to a sparse block in front" {
    const gpa = testing.allocator;
    var s: BlockSet = .empty;
    defer s.deinit(gpa);
    // Two full blocks, then the first drained to 14 ranges.
    for (0..128) |i| {
        const at = s.locate(10 * i);
        try s.reserve(gpa, at);
        s.add(gpa, at, 10 * i, 10 * i + 1);
    }
    for (0..50) |_| s.popFront(gpa);
    try testing.expectEqual(@as(usize, 2), s.list().len);
    // One more in the second: 32 go to each half, and the lower one belongs with the first.
    const at = s.locate(645);
    try s.reserve(gpa, at);
    s.add(gpa, at, 645, 646);
    const blocks = s.list();
    try testing.expectEqual(@as(usize, 2), blocks.len);
    try testing.expectEqual(@as(u32, 14 + 33), blocks[0].len);
    try testing.expectEqual(@as(u32, 32), blocks[1].len);
}

test "block set: blocks left sparse by merges and drops are joined" {
    for (0..8) |seed| try blockSetSparse(seed);
}

test "block set against an array of bits: many ranges, long merges, the blocks stay filled" {
    var seed: u64 = 0;
    while (seed < 6) : (seed += 1) {
        try blockSetAgainstBits(seed, 8192, 2);
        try blockSetAgainstBits(seed + 100, 8192, 40);
        try blockSetAgainstBits(seed + 200, 512, 8);
    }
    try blockSetAgainstBits(300, 8192, 600);
}
