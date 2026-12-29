// SPDX-License-Identifier: MIT

//! The cache's key index: a hash table of node pointers probed a bucket at a
//! time. A bucket is one cache line: seven one-byte tags (seven bits of the
//! key's hash, 0 = free), a count of the entries that had to pass it by, and
//! the seven node pointers the tags stand for. A lookup loads the home
//! bucket, compares its seven tags in one word operation and follows the
//! pointer of a matching tag; it goes on to the next bucket only while the
//! pass-by count says some entry did.
//!
//! Against `std.HashMapUnmanaged`, which keeps the tag bytes and the slots in
//! two arrays: a hit reads one line of the table instead of two, and a removal
//! leaves no tombstone (the pass-by counts are taken back), so the table is
//! never rebuilt to shed them.
//!
//! The method names are those of the std map the cache used before.

const std = @import("std");

/// `N` is the node type; it has a field `hash: u64`, the hash the table
/// files it under.
pub fn BucketMap(comptime N: type) type {
    return struct {
        const Self = @This();

        pub const slots_per_bucket = 7;

        const Bucket = extern struct {
            /// 0 = free, else `tagOf(hash)` of the node in the slot.
            tags: [slots_per_bucket]u8 = @splat(0),
            /// How many entries whose probe started at or before this bucket
            /// lie in a later one. Sticks at 255.
            passed: u8 = 0,
            slots: [slots_per_bucket]*N = undefined,

            comptime {
                if (@sizeOf(usize) == 8) std.debug.assert(@sizeOf(Bucket) == 64);
            }

            inline fn word(b: *const Bucket) u64 {
                return std.mem.readInt(u64, @ptrCast(b), .little);
            }
        };

        const tag_bits: u64 = 0x0080_8080_8080_8080;
        const low7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
        const ones: u64 = 0x0101_0101_0101_0101;

        /// One free bucket: what an empty table's lookups read.
        const nothing: Bucket align(64) = .{};

        ptr: [*]align(64) Bucket = @ptrCast(@constCast(&nothing)),
        /// Buckets minus one; 0 for the empty table too (`buckets` tells).
        mask: u32 = 0,
        buckets: u32 = 0,
        len: u32 = 0,

        pub const empty: Self = .{};

        inline fn tagOf(hash: u64) u8 {
            return @as(u8, @truncate(hash >> 57)) | 0x80;
        }

        /// A bit per slot (bit 7 of its byte) whose tag equals `tag`. Exact:
        /// a full slot's tag has its top bit set, as `tag` has.
        inline fn matches(w: u64, tag: u8) u64 {
            const x = w ^ (ones * tag);
            return ~(((x & low7) + low7) | x) & tag_bits;
        }

        pub fn deinit(self: *Self, alloc: std.mem.Allocator) void {
            if (self.buckets != 0) alloc.free(self.ptr[0..self.buckets]);
            self.* = .empty;
        }

        pub fn count(self: *const Self) u32 {
            return self.len;
        }

        /// Slots, full or free.
        pub fn capacity(self: *const Self) u32 {
            return self.buckets * slots_per_bucket;
        }

        /// Entries the table holds before it grows: half its slots.
        fn limit(buckets: u32) u32 {
            return @intCast(@as(u64, buckets) * slots_per_bucket / 2);
        }

        pub fn ensureUnusedCapacity(self: *Self, alloc: std.mem.Allocator, more: u32) std.mem.Allocator.Error!void {
            const want = std.math.add(u32, self.len, more) catch return error.OutOfMemory;
            if (want <= limit(self.buckets)) return;
            var n: u32 = @max(self.buckets, 2);
            while (limit(n) < want) n = std.math.mul(u32, n, 2) catch return error.OutOfMemory;
            const fresh = try alloc.alignedAlloc(Bucket, .@"64", n);
            @memset(fresh, .{});
            const old = self.ptr[0..self.buckets];
            self.ptr = fresh.ptr;
            self.buckets = n;
            self.mask = n - 1;
            self.len = 0;
            for (old) |*b| {
                var full = b.word() & tag_bits;
                while (full != 0) : (full &= full - 1) self.putAssumeCapacityNoClobber(b.slots[@ctz(full) >> 3], {});
            }
            if (old.len != 0) alloc.free(old);
        }

        pub fn clearRetainingCapacity(self: *Self) void {
            if (self.buckets != 0) @memset(self.ptr[0..self.buckets], .{});
            self.len = 0;
        }

        /// The sum of the buckets' pass-by counts: 0 when every entry lies
        /// in its home bucket. Walks the table; for tests and diagnosis.
        pub fn passedBy(self: *const Self) usize {
            var sum: usize = 0;
            for (self.ptr[0..self.buckets]) |*b| sum += b.passed;
            return sum;
        }

        /// The slot of the node whose key is `k`. `k` has `.hash`;
        /// `adapter.eql(k, node)` compares the keys.
        ///
        /// The walk ends at the first bucket nothing passed by. It also ends
        /// after one round: removals and inserts in the right order can
        /// leave every bucket with an entry that passed it (four buckets,
        /// four such entries), and a walk that trusted the counts alone
        /// would then never end for an absent key.
        pub inline fn getKeyPtrAdapted(self: *const Self, k: anytype, adapter: anytype) ?**N {
            const tag = tagOf(k.hash);
            const home: usize = @as(usize, @truncate(k.hash)) & self.mask;
            var i = home;
            while (true) {
                const b = &self.ptr[i];
                var m = matches(b.word(), tag);
                while (m != 0) : (m &= m - 1) {
                    const slot = &b.slots[@ctz(m) >> 3];
                    if (adapter.eql(k, slot.*)) return slot;
                }
                if (b.passed == 0) return null;
                i = (i + 1) & self.mask;
                if (i == home) return null;
            }
        }

        pub inline fn getKeyAdapted(self: *const Self, k: anytype, adapter: anytype) ?*N {
            return (self.getKeyPtrAdapted(k, adapter) orelse return null).*;
        }

        /// Files `node` under `node.hash`. Room was reserved
        /// (`ensureUnusedCapacity`) and no equal key is in the table.
        pub fn putAssumeCapacityNoClobber(self: *Self, node: *N, _: void) void {
            std.debug.assert(self.len < limit(self.buckets));
            var i: usize = @as(usize, @truncate(node.hash)) & self.mask;
            while (true) : (i = (i + 1) & self.mask) {
                const b = &self.ptr[i];
                const free = ~b.word() & tag_bits;
                if (free != 0) {
                    const j = @ctz(free) >> 3;
                    b.tags[j] = tagOf(node.hash);
                    b.slots[j] = node;
                    self.len += 1;
                    return;
                }
                if (b.passed != 255) b.passed += 1;
            }
        }

        /// Frees the slot a lookup returned. The node is still readable.
        pub fn removeByPtr(self: *Self, slot: **N) void {
            const off = @intFromPtr(slot) - @intFromPtr(self.ptr);
            const at = off / @sizeOf(Bucket);
            // From the slots' own offset: "pointer index minus one" holds only
            // where a pointer is as wide as the eight tag and count octets.
            const j = (off % @sizeOf(Bucket) - @offsetOf(Bucket, "slots")) / @sizeOf(*N);
            var i: usize = @as(usize, @truncate(slot.*.hash)) & self.mask;
            while (i != at) : (i = (i + 1) & self.mask) {
                const b = &self.ptr[i];
                if (b.passed != 255) b.passed -= 1;
            }
            self.ptr[at].tags[j] = 0;
            self.ptr[at].slots[j] = undefined;
            self.len -= 1;
        }

        pub fn removeAdapted(self: *Self, k: anytype, adapter: anytype) bool {
            const slot = self.getKeyPtrAdapted(k, adapter) orelse return false;
            self.removeByPtr(slot);
            return true;
        }

        pub const Removed = struct { key: *N };

        pub fn fetchRemoveAdapted(self: *Self, k: anytype, adapter: anytype) ?Removed {
            const slot = self.getKeyPtrAdapted(k, adapter) orelse return null;
            const n = slot.*;
            self.removeByPtr(slot);
            return .{ .key = n };
        }

        /// Walks the full slots in slot order; `index` is the next slot to
        /// look at and may be set by the caller.
        pub const KeyIterator = struct {
            map: *const Self,
            index: u32 = 0,

            pub fn next(it: *KeyIterator) ?**N {
                const cap = it.map.capacity();
                while (it.index < cap) {
                    const b = &it.map.ptr[it.index / slots_per_bucket];
                    const j = it.index % slots_per_bucket;
                    it.index += 1;
                    if (b.tags[j] != 0) return &b.slots[j];
                }
                return null;
            }
        };

        pub fn keyIterator(self: *const Self) KeyIterator {
            return .{ .map = self };
        }

        pub const Entry = struct { key_ptr: **N };

        pub const Iterator = struct {
            keys: KeyIterator,
            index: u32 = 0,

            pub fn next(it: *Iterator) ?Entry {
                it.keys.index = it.index;
                const slot = it.keys.next();
                it.index = it.keys.index;
                return .{ .key_ptr = slot orelse return null };
            }
        };

        pub fn iterator(self: *const Self) Iterator {
            return .{ .keys = .{ .map = self } };
        }
    };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

const TestNode = struct {
    hash: u64,
    id: u32,
};

const TestKey = struct { hash: u64, id: u32 };

const ById = struct {
    compares: *usize,
    pub fn eql(a: ById, k: TestKey, n: *TestNode) bool {
        a.compares.* += 1;
        return k.id == n.id;
    }
};

const TestMap = BucketMap(TestNode);

/// A hash whose home bucket is `home` (in a table of up to 2^16 buckets) and
/// whose tag is `tag` (7 bits).
fn hashAt(home: u16, tag: u7) u64 {
    return @as(u64, tag) << 57 | home;
}

fn find(m: *const TestMap, n: *const TestNode) ?*TestNode {
    var compares: usize = 0;
    return m.getKeyAdapted(TestKey{ .hash = n.hash, .id = n.id }, ById{ .compares = &compares });
}

fn drop(m: *TestMap, n: *const TestNode) bool {
    var compares: usize = 0;
    return m.removeAdapted(TestKey{ .hash = n.hash, .id = n.id }, ById{ .compares = &compares });
}

test "bucket map: a bucket is one cache line and the empty table answers without an allocation" {
    // 8 octets of tags and count, then seven pointers: one line where a pointer has 8 octets.
    try testing.expectEqual(@as(usize, 8 + 7 * @sizeOf(usize)), @sizeOf(TestMap.Bucket));
    if (@sizeOf(usize) == 8) try testing.expectEqual(@as(usize, 64), @sizeOf(TestMap.Bucket));
    var m: TestMap = .empty;
    const n: TestNode = .{ .hash = hashAt(3, 9), .id = 1 };
    try testing.expect(find(&m, &n) == null);
    try testing.expect(!drop(&m, &n));
    try testing.expectEqual(@as(u32, 0), m.count());
    try testing.expectEqual(@as(u32, 0), m.capacity());
    var it = m.keyIterator();
    try testing.expect(it.next() == null);
    m.clearRetainingCapacity();
    m.deinit(testing.allocator);
}

test "bucket map: grows before it is more than half full, and every entry is found after each growth" {
    var m: TestMap = .empty;
    defer m.deinit(testing.allocator);
    var nodes: [1000]TestNode = undefined;
    var prng = std.Random.DefaultPrng.init(7);
    var grows: usize = 0;
    for (&nodes, 0..) |*n, i| {
        n.* = .{ .hash = prng.random().int(u64), .id = @intCast(i) };
        const cap = m.capacity();
        try m.ensureUnusedCapacity(testing.allocator, 1);
        if (m.capacity() != cap) {
            grows += 1;
            try testing.expect(m.capacity() >= 2 * cap);
            for (nodes[0..i]) |*o| try testing.expectEqual(o, find(&m, o).?);
        }
        m.putAssumeCapacityNoClobber(n, {});
        try testing.expectEqual(@as(u32, @intCast(i + 1)), m.count());
        try testing.expect(m.count() * 2 <= m.capacity());
    }
    try testing.expect(grows >= 8);
    // The smallest table that holds them: 512 buckets take 1792, 256 only 896.
    try testing.expectEqual(@as(u32, 512 * 7), m.capacity());
    for (&nodes) |*n| try testing.expectEqual(n, find(&m, n).?);
    var seen: usize = 0;
    var it = m.keyIterator();
    while (it.next()) |slot| {
        try testing.expectEqual(slot.*, &nodes[slot.*.id]);
        seen += 1;
    }
    try testing.expectEqual(@as(usize, 1000), seen);
}

test "bucket map: a refused growth changes nothing" {
    var failing = testing.FailingAllocator.init(testing.allocator, .{});
    var m: TestMap = .empty;
    defer m.deinit(failing.allocator());
    var nodes: [8]TestNode = undefined;
    for (&nodes, 0..) |*n, i| n.* = .{ .hash = hashAt(@intCast(i), 1), .id = @intCast(i) };
    for (nodes[0..7]) |*n| {
        try m.ensureUnusedCapacity(failing.allocator(), 1);
        m.putAssumeCapacityNoClobber(n, {});
    }
    const cap = m.capacity();
    failing.fail_index = failing.alloc_index;
    try testing.expectError(error.OutOfMemory, m.ensureUnusedCapacity(failing.allocator(), 1));
    failing.fail_index = std.math.maxInt(usize);
    try testing.expectEqual(cap, m.capacity());
    try testing.expectEqual(@as(u32, 7), m.count());
    for (nodes[0..7]) |*n| try testing.expectEqual(n, find(&m, n).?);
    try testing.expectError(error.OutOfMemory, m.ensureUnusedCapacity(failing.allocator(), std.math.maxInt(u32)));
}

test "bucket map: the tag decides which slots are compared, and an equal tag is not an equal key" {
    var m: TestMap = .empty;
    defer m.deinit(testing.allocator);
    try m.ensureUnusedCapacity(testing.allocator, 7);
    var nodes: [7]TestNode = undefined;
    // One bucket: four entries under tag 5, three under other tags.
    const tags = [7]u7{ 5, 1, 5, 127, 5, 0, 5 };
    for (&nodes, tags, 0..) |*n, t, i| {
        n.* = .{ .hash = hashAt(1, t), .id = @intCast(i) };
        m.putAssumeCapacityNoClobber(n, {});
    }
    var compares: usize = 0;
    const a: ById = .{ .compares = &compares };
    // The last one under tag 5: the three before it are compared and refused.
    try testing.expectEqual(&nodes[6], m.getKeyAdapted(TestKey{ .hash = nodes[6].hash, .id = 6 }, a).?);
    try testing.expectEqual(@as(usize, 4), compares);
    // A tag of its own: one compare. Tag 0 is a full slot too (the stored byte is never 0).
    compares = 0;
    try testing.expectEqual(&nodes[3], m.getKeyAdapted(TestKey{ .hash = nodes[3].hash, .id = 3 }, a).?);
    try testing.expectEqual(&nodes[5], m.getKeyAdapted(TestKey{ .hash = nodes[5].hash, .id = 5 }, a).?);
    try testing.expectEqual(@as(usize, 2), compares);
    // An absent key under a tag nothing has: no compare at all.
    compares = 0;
    try testing.expect(m.getKeyAdapted(TestKey{ .hash = hashAt(1, 77), .id = 99 }, a) == null);
    try testing.expectEqual(@as(usize, 0), compares);
    // An absent key under tag 5: all four are compared.
    try testing.expect(m.getKeyAdapted(TestKey{ .hash = hashAt(1, 5), .id = 99 }, a) == null);
    try testing.expectEqual(@as(usize, 4), compares);
    // Another bucket is not looked at: nothing passed bucket 1 by.
    compares = 0;
    try testing.expect(m.getKeyAdapted(TestKey{ .hash = hashAt(0, 5), .id = 99 }, a) == null);
    try testing.expectEqual(@as(usize, 0), compares);
}

test "bucket map: an entry that finds its bucket full lies in the next one, and its removal takes the pass-by count back" {
    var m: TestMap = .empty;
    defer m.deinit(testing.allocator);
    try m.ensureUnusedCapacity(testing.allocator, 20); // 8 buckets
    try testing.expectEqual(@as(u32, 8 * 7), m.capacity());
    var nodes: [17]TestNode = undefined;
    // 17 entries whose home is the last bucket: 7 there, 7 in bucket 0 (the
    // walk wraps), 3 in bucket 1.
    for (&nodes, 0..) |*n, i| {
        n.* = .{ .hash = hashAt(7, 3), .id = @intCast(i) };
        m.putAssumeCapacityNoClobber(n, {});
    }
    try testing.expectEqual(@as(usize, 10 + 3), m.passedBy());
    try testing.expectEqual(@as(u8, 10), m.ptr[7].passed);
    try testing.expectEqual(@as(u8, 3), m.ptr[0].passed);
    try testing.expectEqual(@as(u8, 0), m.ptr[1].passed);
    for (&nodes) |*n| try testing.expectEqual(n, find(&m, n).?);
    // An absent key of that home walks three buckets and stops.
    var compares: usize = 0;
    try testing.expect(m.getKeyAdapted(TestKey{ .hash = hashAt(7, 3), .id = 99 }, ById{ .compares = &compares }) == null);
    try testing.expectEqual(@as(usize, 17), compares);
    // An entry at home in bucket 0 finds it full and passes it as well.
    var guest: TestNode = .{ .hash = hashAt(0, 3), .id = 50 };
    m.putAssumeCapacityNoClobber(&guest, {});
    try testing.expectEqual(@as(u8, 4), m.ptr[0].passed);
    try testing.expectEqual(@as(u8, 10), m.ptr[7].passed);
    try testing.expect(drop(&m, &guest));
    try testing.expectEqual(@as(u8, 4 - 1), m.ptr[0].passed);
    // Removing one from the home bucket frees a slot there and takes no count back;
    // the others are still found behind the free slot.
    try testing.expect(drop(&m, &nodes[2]));
    try testing.expectEqual(@as(usize, 13), m.passedBy());
    for (nodes[3..]) |*n| try testing.expectEqual(n, find(&m, n).?);
    // The next entry of that home takes the freed slot: it passes nothing.
    var late: TestNode = .{ .hash = hashAt(7, 3), .id = 60 };
    m.putAssumeCapacityNoClobber(&late, {});
    try testing.expectEqual(@as(usize, 13), m.passedBy());
    // Removing the ones that passed takes their counts back, one bucket or two.
    try testing.expect(drop(&m, &nodes[16])); // lay in bucket 1: passed 7 and 0
    try testing.expectEqual(@as(u8, 9), m.ptr[7].passed);
    try testing.expectEqual(@as(u8, 2), m.ptr[0].passed);
    try testing.expect(drop(&m, &nodes[7])); // lay in bucket 0: passed 7 only
    try testing.expectEqual(@as(u8, 8), m.ptr[7].passed);
    try testing.expectEqual(@as(u8, 2), m.ptr[0].passed);
    for (&nodes, 0..) |*n, i| {
        if (i == 2 or i == 16 or i == 7) continue;
        try testing.expect(drop(&m, n));
    }
    try testing.expect(drop(&m, &late));
    try testing.expectEqual(@as(usize, 0), m.passedBy());
    try testing.expectEqual(@as(u32, 0), m.count());
    try testing.expect(m.fetchRemoveAdapted(TestKey{ .hash = late.hash, .id = 60 }, ById{ .compares = &compares }) == null);
}

test "bucket map: when every bucket was passed by, a lookup of an absent key ends after one round" {
    var m: TestMap = .empty;
    defer m.deinit(testing.allocator);
    try m.ensureUnusedCapacity(testing.allocator, 14); // 4 buckets
    try testing.expectEqual(@as(u32, 4 * 7), m.capacity());
    // Bucket by bucket: fill it, push one more into the next bucket, then
    // remove the six fillers. Each bucket keeps one entry that passed it.
    var fill: [4][7]TestNode = undefined;
    var passer: [4]TestNode = undefined;
    for (0..4) |b| {
        const have: usize = if (b == 0) 0 else 1; // the last bucket's passer lies here already
        for (fill[b][0 .. 7 - have], 0..) |*n, i| {
            n.* = .{ .hash = hashAt(@intCast(b), 1), .id = @intCast(b * 10 + i) };
            m.putAssumeCapacityNoClobber(n, {});
        }
        passer[b] = .{ .hash = hashAt(@intCast(b), 2), .id = @intCast(100 + b) };
        m.putAssumeCapacityNoClobber(&passer[b], {});
        for (fill[b][1 .. 7 - have]) |*n| try testing.expect(drop(&m, n));
    }
    for (0..4) |b| try testing.expectEqual(@as(u8, 1), m.ptr[b].passed);
    try testing.expectEqual(@as(u32, 8), m.count());
    for (&passer) |*n| try testing.expectEqual(n, find(&m, n).?);
    var compares: usize = 0;
    try testing.expect(m.getKeyAdapted(TestKey{ .hash = hashAt(2, 9), .id = 999 }, ById{ .compares = &compares }) == null);
    try testing.expectEqual(@as(usize, 0), compares);
}

test "bucket map: a pass-by count that reached 255 stays, and lookups stay right" {
    var m: TestMap = .empty;
    defer m.deinit(testing.allocator);
    // Seven fill the home bucket, 260 pass it by (five more than it can
    // count) and 253 of those pass the next one, which counts them exactly.
    const n_nodes = 7 + 260;
    try m.ensureUnusedCapacity(testing.allocator, n_nodes);
    const nodes = try testing.allocator.alloc(TestNode, n_nodes);
    defer testing.allocator.free(nodes);
    for (nodes, 0..) |*n, i| {
        n.* = .{ .hash = hashAt(5, 1), .id = @intCast(i) };
        m.putAssumeCapacityNoClobber(n, {});
    }
    try testing.expectEqual(@as(u8, 255), m.ptr[5].passed);
    for (nodes) |*n| try testing.expectEqual(n, find(&m, n).?);
    for (nodes) |*n| try testing.expect(drop(&m, n));
    try testing.expectEqual(@as(u32, 0), m.count());
    // The count lost track at 255 and is left there; the buckets behind it counted exactly.
    try testing.expectEqual(@as(usize, 255), m.passedBy());
    try testing.expect(find(&m, &nodes[0]) == null);
    m.putAssumeCapacityNoClobber(&nodes[0], {});
    try testing.expectEqual(&nodes[0], find(&m, &nodes[0]).?);
    // Emptying the table forgets it.
    m.clearRetainingCapacity();
    try testing.expectEqual(@as(usize, 0), m.passedBy());
    try testing.expectEqual(@as(u32, 0), m.count());
    try testing.expect(find(&m, &nodes[0]) == null);
}

test "bucket map: the iterators show every full slot once, in slot order, and take a start index" {
    var m: TestMap = .empty;
    defer m.deinit(testing.allocator);
    try m.ensureUnusedCapacity(testing.allocator, 6); // 2 buckets
    var nodes: [6]TestNode = undefined;
    for (&nodes, 0..) |*n, i| {
        n.* = .{ .hash = hashAt(@intCast(i % 2), 1), .id = @intCast(i) };
        m.putAssumeCapacityNoClobber(n, {});
    }
    try testing.expect(drop(&m, &nodes[2])); // bucket 0, slot 1
    // Bucket 0 holds ids 0, 4 in slots 0, 2; bucket 1 holds 1, 3, 5 in slots 7, 8, 9.
    var it = m.iterator();
    const want = [_]struct { id: u32, next: u32 }{ .{ .id = 0, .next = 1 }, .{ .id = 4, .next = 3 }, .{ .id = 1, .next = 8 }, .{ .id = 3, .next = 9 }, .{ .id = 5, .next = 10 } };
    for (want) |w| {
        const e = it.next().?;
        try testing.expectEqual(w.id, e.key_ptr.*.id);
        try testing.expectEqual(w.next, it.index);
    }
    try testing.expect(it.next() == null);
    try testing.expectEqual(m.capacity(), it.index);
    it.index = 8;
    try testing.expectEqual(@as(u32, 3), it.next().?.key_ptr.*.id);
    it.index = m.capacity();
    try testing.expect(it.next() == null);
    // A slot handed out can be freed through its pointer.
    var keys = m.keyIterator();
    const first = keys.next().?;
    try testing.expectEqual(@as(u32, 0), first.*.id);
    m.removeByPtr(first);
    try testing.expectEqual(@as(u32, 4), m.count());
    try testing.expect(find(&m, &nodes[0]) == null);
}

test "bucket map: a reservation that fits moves nothing, and a table given back reads empty" {
    var m: TestMap = .empty;
    var nodes: [7]TestNode = undefined;
    for (&nodes, 0..) |*n, i| n.* = .{ .hash = hashAt(@intCast(i), 1), .id = @intCast(i) };
    try m.ensureUnusedCapacity(testing.allocator, 1);
    // The first table is two buckets: seven entries before it grows.
    try testing.expectEqual(@as(u32, 14), m.capacity());
    const table = m.ptr;
    for (&nodes) |*n| {
        // Up to the limit itself no new table is made. One of the same size would not show in `capacity`, and
        // it would put the entries in other slots behind the back of whoever walks them by slot number.
        try m.ensureUnusedCapacity(testing.allocator, 1);
        try testing.expectEqual(table, m.ptr);
        m.putAssumeCapacityNoClobber(n, {});
    }
    try m.ensureUnusedCapacity(testing.allocator, 0);
    try testing.expectEqual(table, m.ptr);
    m.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 0), m.capacity());
    try testing.expectEqual(@as(u32, 0), m.count());
    try testing.expect(find(&m, &nodes[0]) == null);
    // Again is allowed: nothing is left to free.
    m.deinit(testing.allocator);
}

test "bucket map: a pass-by count under its ceiling is taken back by a removal" {
    var m: TestMap = .empty;
    defer m.deinit(testing.allocator);
    // Seven at home and 254 that had to pass it: the count of bucket 0 stands one under where it sticks.
    var nodes: [7 + 254]TestNode = undefined;
    try m.ensureUnusedCapacity(testing.allocator, nodes.len);
    for (&nodes, 0..) |*n, i| {
        n.* = .{ .hash = hashAt(0, @intCast(i % 128)), .id = @intCast(i) };
        m.putAssumeCapacityNoClobber(n, {});
    }
    try testing.expectEqual(@as(u8, 254), m.ptr[0].passed);
    const last = &nodes[nodes.len - 1];
    try testing.expect(drop(&m, last));
    // Left at 254 it would be one too many from here on, and stick at the ceiling one entry early.
    try testing.expectEqual(@as(u8, 253), m.ptr[0].passed);
    try testing.expect(find(&m, last) == null);
    for (nodes[0 .. nodes.len - 1]) |*n| try testing.expectEqual(n, find(&m, n).?);
}
