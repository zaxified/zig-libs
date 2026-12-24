// SPDX-License-Identifier: MIT

//! Datagrams that arrived at the wrong worker, on their way to the right one: many threads put them in,
//! one takes them out. Each is copied once. What does not fit is dropped, as in a full socket buffer:
//! nobody waits here.

const std = @import("std");
const lockfree = @import("lockfree");
const quic = @import("quic");
const Allocator = std.mem.Allocator;
const Batch = quic.endpoint.Batch;

pub const Handover = struct {
    /// Slabs with a datagram, in the order they came.
    full: Full,
    /// Slabs without.
    free: Free,
    bytes: []u8,
    each: u32,

    const Item = struct { local: quic.Address, remote: quic.Address, ecn: quic.Ecn, len: u32, slab: u32 };
    const Full = lockfree.ArrayQueue(Item, .{ .consumers = .single });
    const Free = lockfree.ArrayQueue(u32, .{});

    /// `n` datagrams of at most `each` octets.
    pub fn init(gpa: Allocator, n: u32, each: u32) error{OutOfMemory}!Handover {
        const bytes = try gpa.alloc(u8, @as(usize, n) * each);
        errdefer gpa.free(bytes);
        var full = Full.init(gpa, n) catch return error.OutOfMemory;
        errdefer full.deinit(gpa);
        var free = Free.init(gpa, n) catch return error.OutOfMemory;
        for (0..n) |i| std.debug.assert(free.push(@intCast(i)));
        return .{ .full = full, .free = free, .bytes = bytes, .each = each };
    }

    /// No thread uses it any more. What was in it is plaintext of users: wiped.
    pub fn deinit(h: *Handover, gpa: Allocator) void {
        std.crypto.secureZero(u8, h.bytes);
        gpa.free(h.bytes);
        h.full.deinit(gpa);
        h.free.deinit(gpa);
    }

    /// Any thread: copies the one datagram of `b`. False: no room, or it is too large.
    pub fn push(h: *Handover, b: *const Batch) bool {
        if (b.bytes.len > h.each) return false;
        const slab = h.free.pop() orelse return false;
        @memcpy(h.slot(slab)[0..b.bytes.len], b.bytes);
        if (h.full.push(.{ .local = b.local, .remote = b.remote, .ecn = b.ecn, .len = @intCast(b.bytes.len), .slab = slab })) return true;
        _ = h.free.push(slab);
        return false;
    }

    /// The worker: the oldest, to be read in place until `done`.
    pub fn front(h: *Handover) ?Batch {
        const x = h.full.front() orelse return null;
        return .{ .local = x.local, .remote = x.remote, .ecn = x.ecn, .bytes = h.slot(x.slab)[0..x.len], .handed = true };
    }

    /// The worker has done with what `front` gave.
    pub fn done(h: *Handover) void {
        const slab = h.full.front().?.slab;
        h.full.advance();
        _ = h.free.push(slab);
    }

    fn slot(h: *Handover, i: u32) []u8 {
        return h.bytes[@as(usize, i) * h.each ..][0..h.each];
    }
};

test {
    _ = @import("handover_test.zig");
}
