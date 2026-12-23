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

pub const Entry = struct {
    /// Name followed by value, one allocation.
    buf: []u8,
    name_len: usize,
    /// Cumulative size of every entry up to and including this one.
    end: u64,

    pub fn name(e: Entry) []const u8 {
        return e.buf[0..e.name_len];
    }
    pub fn value(e: Entry) []const u8 {
        return e.buf[e.name_len..];
    }
    pub fn size(e: Entry) usize {
        return e.buf.len + entry_overhead;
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
        while (t.entries.popFront()) |e| wipe.free(gpa, e.buf);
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
        wipe.free(gpa, e.buf);
    }

    /// Lower or raise the capacity, evicting until the table fits (3.2.2).
    pub fn setCapacity(t: *Table, gpa: Allocator, capacity: usize) void {
        t.capacity = capacity;
        while (t.size > capacity) t.evictOldest(gpa);
    }

    /// An entry built but not yet inserted, so that a caller can do the
    /// fallible work before it changes anything.
    pub const Pending = struct { buf: []u8, name_len: usize };

    /// Copy `name` and `value` (which may point into this table) and reserve
    /// the slot.
    pub fn prepare(t: *Table, gpa: Allocator, name: []const u8, value: []const u8) Allocator.Error!Pending {
        try t.entries.ensureUnusedCapacity(gpa, 1);
        const buf = try gpa.alloc(u8, name.len + value.len);
        @memcpy(buf[0..name.len], name);
        @memcpy(buf[name.len..], value);
        return .{ .buf = buf, .name_len = name.len };
    }

    /// Insert a prepared entry, evicting from the old end. The caller has
    /// checked that it fits the capacity.
    pub fn commit(t: *Table, gpa: Allocator, p: Pending) void {
        const size = p.buf.len + entry_overhead;
        while (t.size + size > t.capacity) t.evictOldest(gpa);
        const end = t.dropped_bytes + t.size + size;
        t.entries.pushBackAssumeCapacity(.{ .buf = p.buf, .name_len = p.name_len, .end = end });
        t.size += size;
    }
};

test "lookups outside the table, and eviction down to any capacity" {
    const gpa = std.testing.allocator;
    var t: Table = .{};
    defer t.deinit(gpa);
    t.setCapacity(gpa, 100);
    t.commit(gpa, try t.prepare(gpa, "name", "value"));
    t.commit(gpa, try t.prepare(gpa, "name", "other"));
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
