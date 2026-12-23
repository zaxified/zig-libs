// SPDX-License-Identifier: MIT

//! The dynamic table (RFC 9204 3.2), used by both sides. Entries are named by
//! absolute index (3.2.4): the first ever inserted is 0.

const std = @import("std");
const wipe = @import("wipe.zig");
const Allocator = std.mem.Allocator;

/// RFC 9204 3.2.1: an entry counts its name, its value and 32 octets.
pub const entry_overhead: usize = 32;

/// Hard ceiling of any table capacity, whatever a setting says.
pub const max_capacity_limit: usize = 1 << 20;

/// A name or a value of the table. Its octets are shared by every entry made
/// from it (Duplicate, insert with a name reference), so that such an
/// instruction costs what arrived and not what it refers to.
pub const Str = struct {
    bytes: []const u8 = "",
    /// Null: static data or empty, nothing to free.
    block: ?*Block = null,

    /// The head of an allocation; the octets follow it.
    const Block = struct { refs: usize, len: usize };
    const block_align: std.mem.Alignment = .of(Block);

    pub fn copy(gpa: Allocator, data: []const u8) Allocator.Error!Str {
        if (data.len == 0) return .{};
        const mem = try gpa.alignedAlloc(u8, block_align, @sizeOf(Block) + data.len);
        const block: *Block = @ptrCast(mem.ptr);
        block.* = .{ .refs = 1, .len = data.len };
        @memcpy(mem[@sizeOf(Block)..], data);
        return .{ .bytes = mem[@sizeOf(Block)..], .block = block };
    }

    pub fn retain(s: Str) Str {
        if (s.block) |b| b.refs += 1;
        return s;
    }

    /// The last user wipes and frees.
    pub fn release(s: Str, gpa: Allocator) void {
        const b = s.block orelse return;
        b.refs -= 1;
        if (b.refs != 0) return;
        const mem: [*]align(block_align.toByteUnits()) u8 = @ptrCast(b);
        const all = mem[0 .. @sizeOf(Block) + b.len];
        wipe.zero(all);
        gpa.free(all);
    }
};

/// Where a new entry takes a name or a value from.
pub const Source = union(enum) {
    /// Copy these octets.
    copy: []const u8,
    /// Take one more reference (an entry of this table, or static data).
    share: Str,

    pub fn bytes(s: Source) []const u8 {
        return switch (s) {
            .copy => |b| b,
            .share => |v| v.bytes,
        };
    }

    fn take(s: Source, gpa: Allocator) Allocator.Error!Str {
        return switch (s) {
            .copy => |b| Str.copy(gpa, b),
            .share => |v| v.retain(),
        };
    }
};

pub const Entry = struct {
    name_str: Str,
    value_str: Str,
    /// Cumulative entry sizes up to and including this one, since the start.
    end: u64,

    pub fn name(e: Entry) []const u8 {
        return e.name_str.bytes;
    }
    pub fn value(e: Entry) []const u8 {
        return e.value_str.bytes;
    }
    pub fn size(e: Entry) usize {
        return e.name_str.bytes.len + e.value_str.bytes.len + entry_overhead;
    }

    fn release(e: Entry, gpa: Allocator) void {
        e.name_str.release(gpa);
        e.value_str.release(gpa);
    }
};

pub const Table = struct {
    entries: std.Deque(Entry) = .empty,
    /// Entries evicted so far: the absolute index of the oldest one.
    dropped: u64 = 0,
    /// Cumulative size of the evicted entries.
    dropped_bytes: u64 = 0,
    /// Size of the entries present (3.2.1).
    size: usize = 0,
    capacity: usize = 0,

    pub fn deinit(t: *Table, gpa: Allocator) void {
        while (t.entries.popFront()) |e| e.release(gpa);
        t.entries.deinit(gpa);
        t.* = undefined;
    }

    /// Entries ever inserted, evicted ones included.
    pub fn insertCount(t: *const Table) u64 {
        return t.dropped + t.entries.len;
    }

    pub fn get(t: *const Table, abs: u64) ?Entry {
        if (abs < t.dropped or abs >= t.insertCount()) return null;
        return t.entries.at(@intCast(abs - t.dropped));
    }

    /// Octets that evicting every entry below absolute index `limit` frees.
    pub fn bytesBelow(t: *const Table, limit: u64) usize {
        if (limit <= t.dropped) return 0;
        const e = t.get(limit - 1) orelse return t.size;
        return @intCast(e.end - t.dropped_bytes);
    }

    pub fn evictOldest(t: *Table, gpa: Allocator) void {
        const e = t.entries.popFront() orelse return;
        t.dropped += 1;
        t.dropped_bytes += e.size();
        t.size -= e.size();
        e.release(gpa);
    }

    /// Lower or raise the capacity, evicting until the table fits (3.2.2).
    pub fn setCapacity(t: *Table, gpa: Allocator, capacity: usize) void {
        t.capacity = capacity;
        while (t.size > capacity) t.evictOldest(gpa);
    }

    /// An entry built and not yet in the table.
    pub const Pending = struct {
        name: Str,
        value: Str,

        pub fn release(p: Pending, gpa: Allocator) void {
            p.name.release(gpa);
            p.value.release(gpa);
        }
    };

    /// Everything that can fail, before anything is evicted: the name and the
    /// value may belong to an entry `commit` will evict.
    pub fn prepare(t: *Table, gpa: Allocator, name: Source, value: Source) Allocator.Error!Pending {
        try t.entries.ensureUnusedCapacity(gpa, 1);
        const n = try name.take(gpa);
        errdefer n.release(gpa);
        return .{ .name = n, .value = try value.take(gpa) };
    }

    /// Evict until the entry fits, then add it. The caller has checked that it
    /// fits an empty table.
    pub fn commit(t: *Table, gpa: Allocator, p: Pending) void {
        const size = p.name.bytes.len + p.value.bytes.len + entry_overhead;
        while (t.size + size > t.capacity) t.evictOldest(gpa);
        const end = t.dropped_bytes + t.size + size;
        t.entries.pushBackAssumeCapacity(.{ .name_str = p.name, .value_str = p.value, .end = end });
        t.size += size;
    }
};

test "lookups outside the table, and eviction down to any capacity" {
    const gpa = std.testing.allocator;
    var t: Table = .{};
    defer t.deinit(gpa);
    t.setCapacity(gpa, 100);
    t.commit(gpa, try t.prepare(gpa, .{ .copy = "name" }, .{ .copy = "value" }));
    t.commit(gpa, try t.prepare(gpa, .{ .copy = "name" }, .{ .copy = "other" }));
    try std.testing.expectEqual(@as(usize, 41), t.bytesBelow(1));
    try std.testing.expectEqual(@as(usize, 82), t.bytesBelow(std.math.maxInt(u64)));
    try std.testing.expect(t.get(2) == null);
    t.setCapacity(gpa, 81);
    try std.testing.expectEqual(@as(usize, 41), t.size);
    try std.testing.expect(t.get(0) == null);
    try std.testing.expectEqual(@as(usize, 0), t.bytesBelow(1));
    t.setCapacity(gpa, 40);
    try std.testing.expectEqual(@as(usize, 0), t.size);
}
