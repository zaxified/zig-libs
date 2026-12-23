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
    fn lowerBound(s: *const RangeSet, x: u64) u32 {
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
