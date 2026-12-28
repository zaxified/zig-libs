// SPDX-License-Identifier: MIT

//! The packets of one packet number space that were received: duplicates, the ranges and ECN counts
//! of the next ACK frame, and when it is due (RFC 9000 §13.2, §13.4.1).
//!
//! Fixed size: a bit for each of the last numbers. A packet below them is `too_old`, because it can no
//! longer be told from a duplicate. The ranges of an ACK frame are read off the bits: the highest, and
//! what a straggler has just joined.

const std = @import("std");
const types = @import("types.zig");
const frame = @import("frame.zig");
const Instant = types.Instant;
const Range = frame.Range;

/// Ranges in one ACK frame, as ngtcp2 (`NGTCP2_MAX_ACK_RANGES`).
pub const max_reported = 32;
/// Numbers remembered of 1-RTT and 0-RTT packets, 8128 to 8192 of them: more than a window of 6 MiB
/// has packets, so that an honest peer with up to about 8000 packets in flight loses nothing to it even
/// if a packet is a whole round trip late. With more in flight a packet later than that is `too_old`:
/// discarded unacknowledged, and the peer sends its data again.
pub const window = 8192;
/// The same for Initial and Handshake packets, of which there are few.
pub const early_window = 256;
/// Every second ack-eliciting packet is acknowledged at once (RFC 9000 §13.2.2).
pub const eliciting_threshold = 2;

pub const Reception = enum {
    new,
    /// Discard the packet (RFC 9000 §12.3).
    duplicate,
    /// Below the numbers that are remembered: discard it too, nobody knows whether it is new.
    too_old,
    /// The space is gone with its keys (`recovery` says this, never the tracker): discard it.
    discarded,
};

pub const Written = struct { len: usize, largest: u62 };

/// The last `span` numbers are remembered (up to 63 fewer, the bits go by whole words); at most
/// `reported` ranges are in a frame.
pub fn AckTrackerOf(comptime span: usize, comptime reported: usize) type {
    return struct {
        const Self = @This();
        const words: u62 = @divExact(span, 64);

        /// Bit `n % span` of the whole stands for number `n`, from `bottom` to the end of the word of
        /// `largest`.
        seen: [words]u64 = @splat(0),
        largest: ?u62 = null,
        /// The peer has received an ACK of everything up to here; not reported again.
        known: ?u62 = null,
        /// When the largest number arrived.
        largest_time: Instant = 0,
        largest_eliciting: ?u62 = null,
        /// The lowest packet that was not the newest and that no frame that left has reported:
        /// reported even if many ranges lie above it, and `known` stays below it.
        straggler: ?u62 = null,
        ect0: u62 = 0,
        ect1: u62 = 0,
        ce: u62 = 0,
        /// How long an ACK may wait. 0: at once, as in Initial and Handshake packets.
        max_delay: u64 = 0,
        /// Ack-eliciting packets since the last ACK was written.
        eliciting: u16 = 0,
        /// The last so many numbers up to `largest` were all received, maybe more: `gap` steps over them instead
        /// of reading their bits. At least 1 once there is a `largest`. Small, so that it fits into padding.
        solid: u16 = 0,
        at_once: bool = false,
        /// Something arrived that no ACK frame has reported.
        pending: bool = false,
        /// Something arrived since the last frame was written.
        unwritten: bool = false,
        due: ?Instant = null,

        pub fn init(max_delay: u64) Self {
            return .{ .max_delay = max_delay };
        }

        /// Where the bits of the 64 numbers from `64 * word` are.
        fn place(word: u64) usize {
            return @intCast(word % words);
        }

        /// Every number below has been forgotten.
        pub fn bottom(t: *const Self) u62 {
            return ((t.largest orelse 0) / 64 -| (words - 1)) * 64;
        }

        /// Would `received` take this number? For asking before the packet is processed.
        pub fn check(t: *const Self, pn: u62) Reception {
            const l = t.largest orelse return .new;
            if (pn > l) return .new;
            if (pn < t.bottom()) return .too_old;
            return if (t.seen[place(pn / 64)] >> @truncate(pn) & 1 == 1) .duplicate else .new;
        }

        fn mark(t: *Self, pn: u62) void {
            if (t.largest) |l| {
                // The words between have not been used for these numbers yet.
                const ahead = pn / 64 -| l / 64;
                for (0..@min(ahead, words)) |i| t.seen[place(l / 64 + 1 + i)] = 0;
                if (pn > l) t.solid = if (pn - l == 1) t.solid +| 1 else 1;
            } else t.solid = 1;
            t.seen[place(pn / 64)] |= @as(u64, 1) << @truncate(pn);
            t.largest = @max(pn, t.largest orelse 0);
        }

        /// The highest number from `from` down to `to` that was received, or that was not. Neither is
        /// below `bottom`.
        fn down(t: *const Self, from: u62, to: u62, was_received: bool) ?u62 {
            var word = from / 64;
            var mask = @as(u64, std.math.maxInt(u64)) >> @truncate(63 - from % 64);
            while (true) {
                const bits = t.seen[place(word)];
                const hits = (if (was_received) bits else ~bits) & mask;
                if (hits != 0) {
                    const pn = word * 64 + (63 - @clz(hits));
                    return if (pn < to) null else pn;
                }
                if (word <= to / 64) return null;
                word -= 1;
                mask = std.math.maxInt(u64);
            }
        }

        /// The highest number from `from` down to `bottom` that was not received. `from` is neither below that
        /// nor above `largest`.
        fn gap(t: *const Self, from: u62) ?u62 {
            const low = t.bottom();
            const solid = t.largest.? - (t.solid - 1);
            if (from < solid) return t.down(from, low, false);
            return if (solid <= low) null else t.down(solid - 1, low, false);
        }

        pub const Ranges = struct {
            t: *const Self,
            from: ?u62,

            pub fn next(it: *Ranges) ?Range {
                const largest = it.from orelse return null;
                const low = it.t.bottom();
                const missing = it.t.gap(largest);
                it.from = if (missing) |pn| it.t.down(pn, low, true) else null;
                return .{ .smallest = if (missing) |pn| pn + 1 else low, .largest = largest };
            }
        };

        /// The ranges remembered, highest first.
        pub fn ranges(t: *const Self) Ranges {
            return .{ .t = t, .from = t.largest };
        }

        /// A packet was received and its protection removed. Anything but `.new` changed nothing.
        pub fn received(t: *Self, now: Instant, pn: u62, ack_eliciting: bool, ecn: types.Ecn) Reception {
            const verdict = t.check(pn);
            if (verdict != .new) return verdict;
            if (t.largest == null or pn > t.largest.?) {
                t.largest_time = now;
            } else if (t.straggler == null or t.straggler.? < t.bottom() or pn < t.straggler.?) {
                t.straggler = pn;
            }
            t.mark(pn);
            switch (ecn) {
                .not_ect => {},
                .ect0 => t.ect0 +|= 1,
                .ect1 => t.ect1 +|= 1,
                .ce => t.ce +|= 1,
            }
            // A packet from before the acknowledged ACK has to be reported after all.
            if (t.known) |k| {
                if (pn <= k) t.known = if (pn == 0) null else pn - 1;
            }
            t.pending = true;
            t.unwritten = true;
            if (!ack_eliciting) return .new;

            t.eliciting +|= 1;
            if (t.eliciting >= eliciting_threshold or t.max_delay == 0 or ecn == .ce) t.at_once = true;
            // §13.2.1: reordered, or numbers are missing since the last ack-eliciting packet.
            const l = t.largest_eliciting orelse 0;
            if (pn < l or t.down(pn, @max(l, t.bottom()), false) != null) t.at_once = true;
            t.largest_eliciting = @max(pn, l);
            // The delay runs from the first packet: a second one does not wait.
            t.due = if (t.at_once) null else now +| t.max_delay;
            return .new;
        }

        /// An ACK has to go out now, in a packet of its own if need be.
        pub fn isDue(t: *const Self) bool {
            return t.at_once;
        }

        /// When a delayed ACK becomes due.
        pub fn timeout(t: *const Self) ?Instant {
            return t.due;
        }

        /// Returns whether the delay is over: from now on `isDue`.
        pub fn expire(t: *Self, now: Instant) bool {
            const d = t.due orelse return false;
            if (d > now) return false;
            t.due = null;
            t.at_once = true;
            return true;
        }

        /// The last frame written has left. What arrived after it was written is still owed.
        pub fn sent(t: *Self) void {
            if (t.unwritten) return;
            t.straggler = null;
            t.eliciting = 0;
            t.at_once = false;
            t.pending = false;
            t.due = null;
        }

        /// The frames since some time went where nobody read them: what was received is reported again, at once.
        pub fn owe(t: *Self) void {
            if (t.largest == null) return;
            t.pending = true;
            t.at_once = true;
            t.due = null;
        }

        /// Writes the ACK frame; null when nothing was received or not even one range fits into `buf`.
        /// Ranges the peer knows to be acknowledged are left out, and the oldest if there is no room.
        /// The ACK stays owed until `sent`.
        pub fn write(t: *Self, now: Instant, exponent: u6, buf: []u8) ?Written {
            const largest = t.largest orelse return null;
            const micros = (now -| t.largest_time) / 1000;
            const delay: u62 = @intCast(@min(micros >> exponent, std.math.maxInt(u62)));
            const ecn: ?frame.EcnCounts = if (t.ect0 | t.ect1 | t.ce == 0) null else .{ .ect0 = t.ect0, .ect1 = t.ect1, .ce = t.ce };
            var list: [reported]Range = undefined;
            var n: usize = 0;
            var it = t.ranges();
            while (it.next()) |range| {
                if (n == reported or (n > 0 and t.known != null and range.largest <= t.known.?)) break;
                list[n] = range;
                n += 1;
            }
            // More than before when a straggler has joined two ranges. There is a first one: `largest` was received.
            t.solid = @intCast(@min(std.math.maxInt(u16), largest - list[0].smallest + 1));
            // Of the range it joined the part below is enough, the rest has had its report.
            if (t.straggler) |pn| if (pn < list[n - 1].smallest and pn >= t.bottom()) {
                if (n == reported) n -= 1;
                list[n] = .{ .smallest = if (t.gap(pn)) |missing| missing + 1 else t.bottom(), .largest = pn };
                n += 1;
            };
            const len = while (n > 0) : (n -= 1) {
                // The list is valid by construction; what can fail is the room.
                break frame.writeAck(buf, delay, list[0..n], ecn) catch continue;
            } else return null;
            t.unwritten = false;
            return .{ .len = len, .largest = largest };
        }

        /// The number whose low half is `low`: the nearest one not above the largest received.
        pub fn wholeNumber(t: *const Self, low: u32) u62 {
            const largest = t.largest orelse return 0;
            const candidate = (largest >> 32 << 32) | low;
            return if (candidate > largest) candidate -| (1 << 32) else candidate;
        }

        /// The peer has acknowledged a packet with an ACK of ours, the low half of whose largest number
        /// was `low`: the numbers up to there need no further report (§13.2.4). They stay known as
        /// received.
        pub fn onAckAcked(t: *Self, low: u32) void {
            if (t.largest == null) return;
            t.known = @max(t.wholeNumber(low), t.known orelse 0);
            // That ACK may be older than a straggler that has no report yet.
            if (t.straggler) |pn| if (pn >= t.bottom() and pn <= t.known.?) {
                t.known = if (pn == 0) null else pn - 1;
            };
        }
    };
}
