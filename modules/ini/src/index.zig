// SPDX-License-Identifier: MIT

//! The lookup index of a parsed document: two open-addressing tables that are
//! filled once by `parse` and only read after it (no removal, no growth), so a
//! slot holds what a lookup needs and the table has no metadata beside it. The
//! tables are at most two thirds full, probed linearly, and hashed under a
//! secret key: no file can be written to make their chains long.

const std = @import("std");
const Allocator = std.mem.Allocator;
const keyedhash = @import("keyedhash");
const names = @import("names.zig");
const root = @import("root.zig");

/// Marks a free slot: no section has this index.
const free: u32 = std.math.maxInt(u32);

/// Slots for `n` items, a power of two: `n` is at most two thirds of them.
fn slotCount(n: usize) Allocator.Error!usize {
    const min = std.math.add(usize, n, n / 2 + 1) catch return error.OutOfMemory;
    return std.math.ceilPowerOfTwo(usize, min) catch error.OutOfMemory;
}

/// Section names to the index of the first section of that name.
pub const Sections = struct {
    slots: []Slot,
    fold: bool,

    const Slot = struct { hash: u32, section: u32 };

    pub fn init(a: Allocator, n: usize, fold: bool) Allocator.Error!Sections {
        const slots = try a.alloc(Slot, try slotCount(n));
        @memset(slots, .{ .hash = 0, .section = free });
        return .{ .slots = slots, .fold = fold };
    }

    /// The slot of `name`, or the free one where it belongs.
    inline fn find(self: *const Sections, sections: []const root.Section, name: []const u8, h: u32) *Slot {
        const mask = self.slots.len - 1;
        var i: usize = h & mask;
        while (true) : (i = (i + 1) & mask) {
            const slot = &self.slots[i];
            if (slot.section == free) return slot;
            keyedhash.countCompare();
            if (slot.hash == h and names.eql(self.fold, sections[slot.section].name, name)) return slot;
        }
    }

    pub fn get(self: *const Sections, key: *const keyedhash.Key, sections: []const root.Section, name: []const u8) ?u32 {
        const slot = self.find(sections, name, @truncate(names.hash(key, null, self.fold, name)));
        return if (slot.section == free) null else slot.section;
    }

    /// The first section named as section `i`: `i` itself when it is new.
    pub fn put(self: *Sections, key: *const keyedhash.Key, sections: []const root.Section, i: u32) u32 {
        const name = sections[i].name;
        const h: u32 = @truncate(names.hash(key, null, self.fold, name));
        const slot = self.find(sections, name, h);
        if (slot.section == free) slot.* = .{ .hash = h, .section = i };
        return slot.section;
    }
};

/// Keys within a group (all sections of one name) to their entries.
pub const Keys = struct {
    slots: []Slot,
    fold: bool,

    /// `entry` is the last entry of the key in its group, `first` the first
    /// (`merged` and `firstDuplicate` need it). `text` is `entry.key.ptr`: a
    /// lookup then reads the entry and the key's octets side by side instead
    /// of one after the other, two cache misses in the time of one.
    pub const Slot = struct { hash: u32, group: u32, text: [*]const u8, entry: *const root.Entry, first: *const root.Entry };

    pub fn init(a: Allocator, n: usize, fold: bool) Allocator.Error!Keys {
        const slots = try a.alloc(Slot, try slotCount(n));
        for (slots) |*s| s.group = free;
        return .{ .slots = slots, .fold = fold };
    }

    inline fn find(self: *const Keys, group: u32, name: []const u8, h: u32) *Slot {
        const mask = self.slots.len - 1;
        var i: usize = h & mask;
        while (true) : (i = (i + 1) & mask) {
            const slot = &self.slots[i];
            if (slot.group == free) return slot;
            keyedhash.countCompare();
            if (slot.hash == h and slot.group == group and names.eql(self.fold, slot.text[0..slot.entry.key.len], name)) return slot;
        }
    }

    pub fn get(self: *const Keys, key: *const keyedhash.Key, group: u32, name: []const u8) ?*const Slot {
        const slot = self.find(group, name, @truncate(names.hash(key, group, self.fold, name)));
        return if (slot.group == free) null else slot;
    }

    /// A later entry of the same key wins; the first stays known.
    pub fn put(self: *Keys, key: *const keyedhash.Key, group: u32, e: *const root.Entry) void {
        const h: u32 = @truncate(names.hash(key, group, self.fold, e.key));
        const slot = self.find(group, e.key, h);
        const first = if (slot.group == free) e else slot.first;
        slot.* = .{ .hash = h, .group = group, .text = e.key.ptr, .entry = e, .first = first };
    }
};

test "slotCount: a power of two that n fills to two thirds at most" {
    for (0..5000) |n| {
        const c = try slotCount(n);
        try std.testing.expect(std.math.isPowerOfTwo(c));
        try std.testing.expect(c > n and 2 * c >= 3 * n);
        try std.testing.expect(c <= 2 or c < 3 * n + 3);
    }
    try std.testing.expectError(error.OutOfMemory, slotCount(std.math.maxInt(usize)));
    try std.testing.expectError(error.OutOfMemory, slotCount(std.math.maxInt(usize) / 2));
}

test "find: an equal hash is not enough, the group and the name decide" {
    // The key is secret, so a colliding pair cannot be written into a file:
    // `find` is asked directly, with a hash another name or group was stored under.
    var slots: [4]Sections.Slot = @splat(.{ .hash = 0, .section = free });
    const sections = [_]root.Section{.{ .name = "a", .line = 1, .entries = &.{} }};
    slots[1] = .{ .hash = 1, .section = 0 };
    const s: Sections = .{ .slots = &slots, .fold = false };
    try std.testing.expectEqual(0, s.find(&sections, "a", 1).section);
    try std.testing.expectEqual(free, s.find(&sections, "b", 1).section);

    const entry: root.Entry = .{ .key = "k", .value = "v", .line = 1 };
    var key_slots: [4]Keys.Slot = undefined;
    for (&key_slots) |*slot| slot.group = free;
    key_slots[1] = .{ .hash = 1, .group = 0, .text = entry.key.ptr, .entry = &entry, .first = &entry };
    const k: Keys = .{ .slots = &key_slots, .fold = false };
    try std.testing.expectEqual(0, k.find(0, "k", 1).group);
    try std.testing.expectEqual(free, k.find(0, "x", 1).group);
    try std.testing.expectEqual(free, k.find(7, "k", 1).group);
}
