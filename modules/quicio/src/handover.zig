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
    free: Slabs,
    bytes: []u8,
    each: u32,

    const Item = struct { local: quic.Address, remote: quic.Address, ecn: quic.Ecn, len: u32, slab: u32, placed: bool = false };
    const Full = lockfree.ArrayQueue(Item, .{ .consumers = .single });

    /// `n` datagrams of at most `each` octets.
    pub fn init(gpa: Allocator, n: u32, each: u32) error{OutOfMemory}!Handover {
        const bytes = try gpa.alloc(u8, @as(usize, n) * each);
        errdefer gpa.free(bytes);
        var full = Full.init(gpa, n) catch return error.OutOfMemory;
        errdefer full.deinit(gpa);
        return .{ .full = full, .free = try .init(gpa, n), .bytes = bytes, .each = each };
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
        return h.put(b, false);
    }

    /// As `push`, for a datagram that the one reader of a socket all workers share has placed here before any
    /// endpoint saw it: the worker takes it as its socket's, so a new client may begin with it.
    pub fn pushPlaced(h: *Handover, b: *const Batch) bool {
        return h.put(b, true);
    }

    fn put(h: *Handover, b: *const Batch, placed: bool) bool {
        if (b.bytes.len > h.each) return false;
        const slab = h.free.pop() orelse return false;
        @memcpy(h.slot(slab)[0..b.bytes.len], b.bytes);
        // There is a place for every slab: `done` empties the place before it gives the slab back.
        if (h.full.push(.{ .local = b.local, .remote = b.remote, .ecn = b.ecn, .len = @intCast(b.bytes.len), .slab = slab, .placed = placed })) return true;
        h.free.push(slab);
        return false;
    }

    /// The worker: the oldest, to be read in place until `done`. What an endpoint handed over says so (`handed`):
    /// it is for a connection that is here, or for nobody.
    pub fn front(h: *Handover) ?Batch {
        const x = h.full.front() orelse return null;
        return .{ .local = x.local, .remote = x.remote, .ecn = x.ecn, .bytes = h.slot(x.slab)[0..x.len], .handed = !x.placed };
    }

    /// The worker has done with what `front` gave.
    pub fn done(h: *Handover) void {
        const slab = h.full.front().?.slab;
        h.full.advance();
        h.free.push(slab);
    }

    fn slot(h: *Handover, i: u32) []u8 {
        return h.bytes[@as(usize, i) * h.each ..][0..h.each];
    }
};

/// A stack of the numbers of free slabs, for any thread. A push cannot fail, whoever stands still in the
/// middle of a `pop`: a bounded queue refuses it then, and the slab would be lost for good.
pub const Slabs = struct {
    /// The slab below each; `none` below the last.
    below: []std.atomic.Value(u32),
    head: std.atomic.Value(u64),

    const none = std.math.maxInt(u32);
    /// The one on top, and how often the head was changed: a `pop` that slept while the same slab went and
    /// came back must not succeed, for what is below it may be another one now.
    const Head = packed struct(u64) { top: u32, changes: u32 };

    /// All of 0 to `n` - 1 are free.
    pub fn init(gpa: Allocator, n: u32) error{OutOfMemory}!Slabs {
        const below = try gpa.alloc(std.atomic.Value(u32), n);
        for (below, 0..) |*b, i| b.* = .init(if (i == 0) none else @intCast(i - 1));
        return .{ .below = below, .head = .init(@bitCast(Head{ .top = if (n == 0) none else n - 1, .changes = 0 })) };
    }

    pub fn deinit(s: *Slabs, gpa: Allocator) void {
        gpa.free(s.below);
    }

    pub fn pop(s: *Slabs) ?u32 {
        var old: Head = @bitCast(s.head.load(.acquire));
        while (old.top != none) {
            // Maybe another thread's by now, and this number of no use: then the exchange fails.
            const next = s.below[old.top].load(.monotonic);
            const new: Head = .{ .top = next, .changes = old.changes +% 1 };
            old = @bitCast(s.head.cmpxchgWeak(@bitCast(old), @bitCast(new), .acquire, .acquire) orelse return old.top);
        }
        return null;
    }

    pub fn push(s: *Slabs, slab: u32) void {
        var old: Head = @bitCast(s.head.load(.monotonic));
        while (true) {
            s.below[slab].store(old.top, .monotonic);
            const new: Head = .{ .top = slab, .changes = old.changes +% 1 };
            old = @bitCast(s.head.cmpxchgWeak(@bitCast(old), @bitCast(new), .release, .monotonic) orelse return);
        }
    }
};

test {
    _ = @import("handover_test.zig");
}
