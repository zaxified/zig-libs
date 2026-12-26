// SPDX-License-Identifier: MIT

//! The two queues of DATAGRAM payloads (RFC 9221) of a connection: what waits to be sent, and what
//! waits to be taken. Each is bounded in octets and in number; what the bound means is the caller's
//! business (`push` refuses, `Queue.dropOldest` makes room). The octets are copies, wiped before
//! they are freed.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Limits = struct {
    /// Payload octets held at once.
    octets: u32,
    /// Datagrams held at once.
    count: u16,
};

pub const Item = struct {
    bytes: []u8,
    /// It came in a 0-RTT packet.
    early: bool = false,
};

pub const Queue = struct {
    items: std.Deque(Item) = .empty,
    octets: usize = 0,

    pub const PushError = error{ Full, OutOfMemory };

    pub fn len(q: *const Queue) usize {
        return q.items.len;
    }

    /// Is there room for a payload of `n` octets?
    pub fn fits(q: *const Queue, limits: Limits, n: usize) bool {
        return q.items.len < limits.count and n <= limits.octets and q.octets <= limits.octets - n;
    }

    /// Copies `bytes` to the end.
    pub fn push(q: *Queue, gpa: Allocator, limits: Limits, bytes: []const u8, early: bool) PushError!void {
        if (!q.fits(limits, bytes.len)) return error.Full;
        const copy = try gpa.dupe(u8, bytes);
        errdefer gpa.free(copy);
        try q.items.pushBack(gpa, .{ .bytes = copy, .early = early });
        q.octets += copy.len;
    }

    /// The oldest, valid until it is dropped.
    pub fn front(q: *const Queue) ?Item {
        return q.items.front();
    }

    /// Takes the oldest away; false when there was none.
    pub fn dropOldest(q: *Queue, gpa: Allocator) bool {
        const item = q.items.popFront() orelse return false;
        q.octets -= item.bytes.len;
        std.crypto.secureZero(u8, item.bytes);
        gpa.free(item.bytes);
        return true;
    }

    pub fn clear(q: *Queue, gpa: Allocator) void {
        while (q.dropOldest(gpa)) {}
    }

    pub fn deinit(q: *Queue, gpa: Allocator) void {
        q.clear(gpa);
        q.items.deinit(gpa);
        q.* = .{};
    }
};

const testing = std.testing;

test "a queue holds what its bounds allow, in order" {
    var q: Queue = .{};
    defer q.deinit(testing.allocator);
    const limits: Limits = .{ .octets = 10, .count = 3 };
    try q.push(testing.allocator, limits, "abcd", false);
    try q.push(testing.allocator, limits, "", false);
    try testing.expectError(error.Full, q.push(testing.allocator, limits, "1234567", false));
    try q.push(testing.allocator, limits, "123456", false);
    // Both bounds: the count first.
    try testing.expectError(error.Full, q.push(testing.allocator, limits, "", false));
    try testing.expectEqual(@as(usize, 10), q.octets);
    try testing.expectEqualStrings("abcd", q.front().?.bytes);
    try testing.expect(q.dropOldest(testing.allocator));
    try testing.expectEqualStrings("", q.front().?.bytes);
    try testing.expectError(error.Full, q.push(testing.allocator, limits, "12345", false));
    try q.push(testing.allocator, limits, "1234", false);
    q.clear(testing.allocator);
    try testing.expectEqual(@as(usize, 0), q.octets);
    try testing.expectEqual(@as(?Item, null), q.front());
    try testing.expect(!q.dropOldest(testing.allocator));
    // A payload over the octet bound never fits.
    try testing.expectError(error.Full, q.push(testing.allocator, limits, "01234567890", false));
}

test "a failed allocation leaves the queue as it was" {
    for (0..2) |fail_at| {
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_at });
        var q: Queue = .{};
        defer q.deinit(failing.allocator());
        try testing.expectError(error.OutOfMemory, q.push(failing.allocator(), .{ .octets = 10, .count = 2 }, "ab", false));
        try testing.expectEqual(@as(usize, 0), q.len());
        try testing.expectEqual(@as(usize, 0), q.octets);
    }
}
