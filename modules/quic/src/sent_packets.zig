// SPDX-License-Identifier: MIT

//! The packets of one packet number space that were sent and neither acknowledged nor lost yet
//! (RFC 9002 appendix A.1), 32 octets each, and 72 for a controller that samples the delivery rate
//! (`sampled`): the snapshot of such a packet lies behind the entries, in the same piece of memory.
//!
//! A ring in ascending order of packet number that holds only what counts: a number that was
//! skipped, or a packet with nothing but an ACK, takes no place. So the memory follows the packets
//! in flight, whatever a peer acknowledges or withholds. An entry is settled (acknowledged or lost)
//! in place and leaves when everything before it is settled as well.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Instant = @import("types.zig").Instant;
const delivery_rate = @import("delivery_rate.zig");

pub const Flags = packed struct(u16) {
    /// Acknowledged, lost or dropped: only its place is left.
    settled: bool = false,
    /// Settled by an ACK.
    acked: bool = false,
    ack_eliciting: bool,
    in_flight: bool,
    /// Sent marked as capable, with the codepoint of the recovery.
    ect: bool = false,
    zero_rtt: bool = false,
    /// The packet carried an ACK frame; `ack_low` is set.
    has_ack: bool = false,
    /// Which of the two paths of `recovery`.
    path: u1 = 0,
    /// A path MTU probe: its loss says nothing about congestion.
    mtu_probe: bool = false,
    _: u7 = 0,
};

/// `Record` is what the layer above wants back with the packet, at most 8 octets.
pub fn SentPackets(comptime Record: type) type {
    if (@sizeOf(Record) > 8) @compileError("a record has at most 8 octets");
    return struct {
        /// Capacity is a power of two, or zero.
        ring: []Entry = &.{},
        len: usize = 0,
        head: u32 = 0,
        /// Every entry has a `Snapshot` beside it, in the same block of memory behind the entries:
        /// 72 octets a packet. For a controller that measures the delivery rate; set before the
        /// first `reserve` and never changed.
        sampled: bool = false,

        const Self = @This();
        const Snapshot = delivery_rate.Snapshot;
        /// What `head` can count.
        const max_capacity = 1 << 31;

        pub const Entry = struct {
            pn: u62,
            time_sent: Instant,
            record: Record,
            /// The low half of the largest packet number acknowledged by this packet.
            ack_low: u32 = 0,
            size: u16,
            flags: Flags,
        };

        comptime {
            if (@sizeOf(Entry) > 32) @compileError("the entry has outgrown 32 octets");
            if (@alignOf(Snapshot) > @alignOf(Entry)) @compileError("a snapshot does not fit behind the entries");
        }

        pub const empty: Self = .{};
        /// The smallest ring, 256 octets. A shrinking ring stops here: an idle connection keeps it.
        pub const min_capacity = 8;

        /// `sampled` stays.
        pub fn deinit(s: *Self, gpa: Allocator) void {
            gpa.free(s.block());
            s.* = .{ .sampled = s.sampled };
        }

        fn each(s: *const Self) usize {
            return if (s.sampled) @sizeOf(Entry) + @sizeOf(Snapshot) else @sizeOf(Entry);
        }

        /// The one allocation: the entries, and behind them the snapshots if there are any.
        fn block(s: *const Self) []align(@alignOf(Entry)) u8 {
            return @as([*]align(@alignOf(Entry)) u8, @ptrCast(s.ring.ptr))[0 .. s.ring.len * s.each()];
        }

        /// Entry `i` counted from the oldest; `i < len`.
        pub fn at(s: *const Self, i: usize) *Entry {
            std.debug.assert(i < s.len);
            return &s.ring[(s.head +% i) & (s.ring.len - 1)];
        }

        /// The snapshot of entry `i`; only with `sampled`.
        pub fn snapshot(s: *const Self, i: usize) *Snapshot {
            std.debug.assert(s.sampled and i < s.len);
            const all: [*]Snapshot = @ptrCast(@alignCast(s.ring.ptr + s.ring.len));
            return &all[(s.head +% i) & (s.ring.len - 1)];
        }

        /// Makes room for `count` more.
        pub fn reserve(s: *Self, gpa: Allocator, count: usize) error{OutOfMemory}!void {
            const want = s.len +| count;
            if (want <= s.ring.len) return;
            if (want > max_capacity) return error.OutOfMemory;
            try s.resize(gpa, std.math.ceilPowerOfTwo(usize, @max(min_capacity, want)) catch return error.OutOfMemory);
        }

        /// Appends an entry whose number is higher than all others. `reserve` came first. With
        /// `sampled`, its snapshot is the caller's to fill.
        pub fn push(s: *Self, e: Entry) void {
            std.debug.assert(s.len < s.ring.len);
            std.debug.assert(s.len == 0 or s.at(s.len - 1).pn < e.pn);
            s.len += 1;
            s.at(s.len - 1).* = e;
        }

        /// Takes settled entries off the front.
        pub fn popSettled(s: *Self) void {
            while (s.len > 0 and s.at(0).flags.settled) {
                s.head = @intCast((s.head +% @as(usize, 1)) & (s.ring.len - 1));
                s.len -= 1;
            }
        }

        /// Gives memory back when at most an eighth of the ring is used. A failed allocation
        /// leaves the ring as it is.
        pub fn trim(s: *Self, gpa: Allocator) void {
            if (s.ring.len <= min_capacity or s.len > s.ring.len / 8) return;
            const want = std.math.ceilPowerOfTwoAssert(usize, @max(min_capacity, s.len * 2));
            s.resize(gpa, want) catch {};
        }

        fn resize(s: *Self, gpa: Allocator, capacity: usize) error{OutOfMemory}!void {
            const memory = try gpa.alignedAlloc(u8, .of(Entry), capacity * s.each());
            const ring: []Entry = @as([*]Entry, @ptrCast(memory.ptr))[0..capacity];
            for (0..s.len) |i| ring[i] = s.at(i).*;
            if (s.sampled) {
                const snapshots: [*]Snapshot = @ptrCast(@alignCast(ring.ptr + capacity));
                for (0..s.len) |i| snapshots[i] = s.snapshot(i).*;
            }
            gpa.free(s.block());
            s.ring = ring;
            s.head = 0;
        }

        /// The index of the first entry with a number of at least `pn`, `len` if there is none.
        ///
        /// Numbers ascend, so entry `i` is at least `first + i` and at most `last - (len - 1 - i)`:
        /// without gaps the two bounds meet, with gaps a binary search over as many places as
        /// numbers are missing decides.
        pub fn lowerBound(s: *const Self, pn: u64) usize {
            if (s.len == 0) return 0;
            const first: u64 = s.at(0).pn;
            const last: u64 = s.at(s.len - 1).pn;
            if (pn <= first) return 0;
            if (pn > last) return s.len;
            var hi: usize = @intCast(@min(pn - first, s.len - 1));
            var lo: usize = (s.len - 1) -| (std.math.cast(usize, last - pn) orelse s.len);
            while (lo < hi) {
                const mid = lo + (hi - lo) / 2;
                if (s.at(mid).pn < pn) lo = mid + 1 else hi = mid;
            }
            return lo;
        }
    };
}
