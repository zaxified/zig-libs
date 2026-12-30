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
/// Ack-eliciting packets taken without an acknowledgement until the peer asks for another number: the
/// second one is acknowledged at once (RFC 9000 §13.2.2).
pub const eliciting_threshold = 1;
/// How far behind a missing packet is before the gap is acknowledged at once, until the peer asks for
/// another distance: any gap is (RFC 9000 §13.2.1).
pub const reordering_threshold = 1;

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
        /// A range that was not whole when a frame left is whole in the next two. The second of them is
        /// twice this many ranges on, and one place of a frame can go to a straggler.
        const fresh_most = (reported - 2) / 2;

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
        /// What the peer asked for with ACK_FREQUENCY (draft-ietf-quic-ack-frequency-14 §4), beside `max_delay`:
        /// one ack-eliciting packet more than `eliciting_most` is acknowledged at once, and a gap once a missing
        /// number is `reordering` behind (0: never for a gap).
        eliciting_most: u16 = eliciting_threshold,
        reordering: u16 = reordering_threshold,
        /// One above the largest number a frame of ours has named, 0 before the first frame. Set when the frame
        /// is written: one that never leaves makes a gap wait for the delay, no longer.
        reported_end: u62 = 0,
        /// Packets since the last frame left that did not follow directly on the largest number: each may have
        /// begun a range of its own. A frame names `reported` ranges, so where gaps do not hurry an ACK,
        /// `fresh_most` of them do: every range is then whole in two frames before newer ones push it out.
        fresh: u16 = 0,
        /// The CE marks that come in a row have had their ACK at once: an ack-eliciting packet with a mark has
        /// come since the last packet without one.
        ce_told: bool = false,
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

        /// The lowest number from `from` up to `to` that was not received. `from` is not below `bottom`, `to` not
        /// above `largest`.
        fn up(t: *const Self, from: u62, to: u62) ?u62 {
            // From here to `largest` nothing is missing.
            const solid = t.largest.? - (t.solid - 1);
            if (solid == 0) return null;
            const last = @min(to, solid - 1);
            if (from > last) return null;
            var word = from / 64;
            var mask = @as(u64, std.math.maxInt(u64)) << @truncate(from);
            while (true) {
                const hits = ~t.seen[place(word)] & mask;
                if (hits != 0) {
                    const pn = word * 64 + @ctz(hits);
                    return if (pn > last) null else pn;
                }
                if (word >= last / 64) return null;
                word += 1;
                mask = std.math.maxInt(u64);
            }
        }

        /// draft-ietf-quic-ack-frequency-14 §6.2, for a peer that asked for a distance above 1: is the
        /// ack-eliciting packet `pn`, just marked, one the peer has given up, or is a number missing that it can
        /// give up once it hears of what came since?
        fn gapDue(t: *const Self, pn: u62) bool {
            const n = t.reordering;
            // Below this the peer has been told what is missing, and has given it up.
            const told = t.reported_end -| n;
            if (pn < told) return true;
            const top = @max(pn, t.largest_eliciting orelse 0);
            const missing = t.up(@max(told, t.bottom()), top) orelse return false;
            return top - missing >= n;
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
            // The first packet of all begins a range too.
            if (t.largest == null or pn != t.largest.? +| 1) t.fresh +|= 1;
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
            if (ecn != .ce) t.ce_told = false;
            if (!ack_eliciting) return .new;

            t.eliciting +|= 1;
            // RFC 9000 §13.2.1: a CE mark is reported at once. Where the peer asked for fewer acknowledgements than
            // RFC 9000 sends, only the first mark of a row is (draft-ietf-quic-ack-frequency-14 §6.3): the first
            // on a packet that can have an ACK at once, so a mark on an ACK of the peer does not use the row up.
            const marked = ecn == .ce and (t.eliciting_most <= eliciting_threshold or !t.ce_told);
            if (ecn == .ce) t.ce_told = true;
            if (t.eliciting > t.eliciting_most or t.max_delay == 0 or marked) t.at_once = true;
            const l = t.largest_eliciting orelse 0;
            switch (t.reordering) {
                0 => {},
                // §13.2.1: reordered, or numbers are missing since the last ack-eliciting packet.
                1 => if (pn < l or t.down(pn, @max(l, t.bottom()), false) != null) {
                    t.at_once = true;
                },
                else => if (t.gapDue(pn)) {
                    t.at_once = true;
                },
            }
            // RFC 9000 §13.2.1: every packet is acknowledged once. Where the peer asked that gaps wait, they
            // must not wait until a frame has no room for them.
            if (t.reordering != reordering_threshold and t.fresh >= fresh_most) t.at_once = true;
            t.largest_eliciting = @max(pn, l);
            // The delay runs from the first packet that waits.
            if (t.at_once) t.due = null else if (t.due == null) t.due = now +| t.max_delay;
            return .new;
        }

        /// ACK_FREQUENCY: how the peer wants its packets acknowledged from now on. What waits for its delay waits
        /// the new one, counted from the same packet.
        pub fn ask(t: *Self, eliciting_most: u16, max_delay: u64, reordering: u16) void {
            if (t.due) |d| t.due = (d -| t.max_delay) +| max_delay;
            t.eliciting_most = eliciting_most;
            t.max_delay = max_delay;
            t.reordering = reordering;
            if (t.due != null and (t.eliciting > eliciting_most or max_delay == 0)) {
                t.at_once = true;
                t.due = null;
            }
        }

        /// IMMEDIATE_ACK: the packet it came in is acknowledged at once.
        pub fn immediate(t: *Self) void {
            t.at_once = true;
            t.due = null;
        }

        /// What waits for its delay does not wait any longer. Nothing waits: nothing changes, and no ACK is made
        /// due that says nothing new.
        pub fn hurry(t: *Self) void {
            if (t.due == null) return;
            t.at_once = true;
            t.due = null;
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
            t.fresh = 0;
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
            t.reported_end = largest +| 1;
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
