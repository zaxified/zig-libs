// SPDX-License-Identifier: MIT

//! The numbers of the packets last given up as lost, kept so that an acknowledgement which comes after all is
//! seen: that loss was spurious (RFC 9002 §6.1.1, RFC 9438 §4.9).
//!
//! Two memories. The numbers near the highest one given up have a bit each (`window` of them, of one path), so
//! that single packets far apart are all remembered, and for every 64 of them the time the newest was sent, so
//! that a late acknowledgement says how late. What the window leaves behind as the numbers go on, and what does
//! not fit it (the other path, a number below it), is kept as runs of consecutive numbers, a fixed few of them:
//! packets overtaken together are one run however many they are; when a run more is needed than there is room
//! for, the oldest one is forgotten, and its late acknowledgement then goes unnoticed as it did before this
//! memory existed.

const std = @import("std");
const Instant = @import("types.zig").Instant;

/// What `take` gives: consecutive numbers that were given up.
pub const Run = struct {
    first: u64,
    count: u32,
    /// Which of the two paths of `recovery` the packets left on.
    path: u1,
    /// Not before this the newest of them was sent. Null: not known any more.
    sent: ?Instant = null,
};

/// A run as it is kept, without a time.
pub const Kept = struct {
    first: u64,
    count: u32,
    path: u1,
};

pub const LostRuns = LostRunsOf(512);

/// `window`: how many numbers have a bit, a multiple of 64. The window goes by whole words and ends with the word
/// of the highest number given up, so below that number it reaches `window - 63` to `window` numbers.
pub fn LostRunsOf(comptime window: u16) type {
    return struct {
        runs: [capacity]Kept = undefined,
        len: u8 = 0,
        /// The path of the numbers in `near`.
        near_path: u1 = 0,
        /// How many numbers `near` holds.
        near_count: u16 = 0,
        /// The number of the lowest bit of `near`, a multiple of 64.
        base: u64 = 0,
        near: [words]u64 = @splat(0),
        /// When the newest packet was sent that a word of `near` has held since it came into the window.
        sent: [words]Instant = @splat(0),

        const Self = @This();
        pub const capacity = 4;
        const words = @divExact(window, 64);

        pub fn slice(m: *const Self) []const Kept {
            return m.runs[0..m.len];
        }

        pub fn isEmpty(m: *const Self) bool {
            return m.len == 0 and m.near_count == 0;
        }

        /// The highest number remembered, 0 with none: an acknowledgement of higher numbers only finds nothing here.
        pub fn top(m: *const Self) u64 {
            var highest: u64 = 0;
            for (m.slice()) |run| highest = @max(highest, run.first + (run.count - 1));
            if (m.near_count != 0) {
                var w: usize = words;
                while (w > 0) {
                    w -= 1;
                    if (m.near[w] == 0) continue;
                    highest = @max(highest, m.base + w * 64 + (63 - @as(u64, @clz(m.near[w]))));
                    break;
                }
            }
            return highest;
        }

        /// A packet was given up that was sent at `sent`.
        pub fn add(m: *Self, pn: u64, path: u1, sent: Instant) void {
            if (m.near_count == 0) {
                m.near_path = path;
                m.base = pn & ~@as(u64, 63);
                m.sent = @splat(0);
            }
            if (path != m.near_path or pn < m.base) return m.addRun(pn, 1, path);
            if (pn - m.base >= window) m.slide(pn);
            const w: usize = @intCast((pn - m.base) / 64);
            const bit = @as(u64, 1) << @intCast(pn % 64);
            // A number is given up once.
            std.debug.assert(m.near[w] & bit == 0);
            m.near[w] |= bit;
            m.near_count += 1;
            m.sent[w] = @max(m.sent[w], sent);
        }

        /// Moves the window up so that `pn` is in its last word. What falls out below goes to the runs.
        fn slide(m: *Self, pn: u64) void {
            const base = (pn & ~@as(u64, 63)) - (window - 64);
            const by = (base - m.base) / 64;
            const out: usize = @intCast(@min(by, words));
            for (m.near[0..out], 0..) |word, w| {
                if (word == 0) continue;
                m.near_count -= @popCount(word);
                var rest = word;
                while (rest != 0) {
                    const low: u7 = @ctz(rest);
                    const ones: u7 = @ctz(~(rest >> @intCast(low)));
                    m.addRun(m.base + w * 64 + low, ones, m.near_path);
                    if (low + ones >= 64) break;
                    rest &= ~((@as(u64, 1) << @intCast(low + ones)) - 1);
                }
            }
            std.mem.copyForwards(u64, m.near[0 .. words - out], m.near[out..]);
            std.mem.copyForwards(Instant, m.sent[0 .. words - out], m.sent[out..]);
            @memset(m.near[words - out ..], 0);
            @memset(m.sent[words - out ..], 0);
            m.base = base;
        }

        /// `count` numbers from `first` on join the newest run if they follow it on the same path.
        fn addRun(m: *Self, first: u64, count: u32, path: u1) void {
            if (m.len > 0) {
                const last = &m.runs[m.len - 1];
                if (last.path == path and last.first + last.count == first and last.count <= std.math.maxInt(u32) - count) {
                    last.count += count;
                    return;
                }
            }
            if (m.len == capacity) m.drop(0);
            m.runs[m.len] = .{ .first = first, .count = count, .path = path };
            m.len += 1;
        }

        /// Takes out what is held of `smallest..largest` (both included), one run of consecutive numbers at a
        /// time, and returns it; null when nothing of it is held. Call until null.
        pub fn take(m: *Self, smallest: u64, largest: u64) ?Run {
            if (m.takeRun(smallest, largest)) |run| return run;
            if (m.near_count == 0 or largest < m.base or smallest -| m.base >= window) return null;
            const to: usize = @intCast(@min(largest - m.base, window - 1));
            var i: usize = @intCast(smallest -| m.base);
            while (i <= to) {
                const word = m.near[i / 64] >> @intCast(i % 64);
                if (word == 0) {
                    i = (i / 64 + 1) * 64;
                    continue;
                }
                i += @ctz(word);
                if (i > to) break;
                const first = i;
                while (i <= to and m.near[i / 64] & @as(u64, 1) << @intCast(i % 64) != 0) : (i += 1) {
                    m.near[i / 64] &= ~(@as(u64, 1) << @intCast(i % 64));
                }
                const count: u16 = @intCast(i - first);
                m.near_count -= count;
                const sent = m.sent[(i - 1) / 64];
                return .{ .first = m.base + first, .count = count, .path = m.near_path, .sent = if (sent == 0) null else sent };
            }
            return null;
        }

        fn takeRun(m: *Self, smallest: u64, largest: u64) ?Run {
            for (m.runs[0..m.len], 0..) |*run, i| {
                const last = run.first + (run.count - 1);
                if (run.first > largest or last < smallest) continue;
                const from = @max(run.first, smallest);
                const to = @min(last, largest);
                const taken: Run = .{ .first = from, .count = @intCast(to - from + 1), .path = run.path };
                if (from == run.first and to == last) {
                    m.drop(i);
                } else if (from == run.first) {
                    run.first = to + 1;
                    run.count -= taken.count;
                } else if (to == last) {
                    run.count -= taken.count;
                } else {
                    // Out of the middle: two runs are left of one.
                    const tail: Kept = .{ .first = to + 1, .count = @intCast(last - to), .path = run.path };
                    run.count = @intCast(from - run.first);
                    if (m.len < capacity) {
                        std.mem.copyBackwards(Kept, m.runs[i + 2 .. m.len + 1], m.runs[i + 1 .. m.len]);
                        m.runs[i + 1] = tail;
                        m.len += 1;
                    } else {
                        // The oldest goes; of the oldest itself that is its lower part.
                        std.mem.copyForwards(Kept, m.runs[0..i], m.runs[1 .. i + 1]);
                        m.runs[i] = tail;
                    }
                }
                return taken;
            }
            return null;
        }

        /// The packets of a path given up say nothing about the one in its place.
        pub fn forgetPath(m: *Self, path: u1) void {
            var kept: u8 = 0;
            for (m.runs[0..m.len]) |run| {
                if (run.path == path) continue;
                m.runs[kept] = run;
                kept += 1;
            }
            m.len = kept;
            if (m.near_path == path) {
                m.near = @splat(0);
                m.near_count = 0;
            }
        }

        fn drop(m: *Self, i: usize) void {
            std.mem.copyForwards(Kept, m.runs[i .. m.len - 1], m.runs[i + 1 .. m.len]);
            m.len -= 1;
        }
    };
}

const testing = std.testing;

test "lost runs: packets given up in a row are one run, and a late acknowledgement takes them out once" {
    var m: LostRuns = .{};
    try testing.expect(m.isEmpty());
    try testing.expectEqual(@as(u64, 0), m.top());
    for (10..15) |pn| m.add(pn, 0, 100 + pn);
    try testing.expect(!m.isEmpty());
    try testing.expectEqual(@as(u64, 14), m.top());
    // The other path may give up a lower number later: the highest is not always the newest.
    m.add(20, 1, 200);
    m.add(15, 1, 201);
    try testing.expectEqual(@as(u64, 20), m.top());
    m = .{};
    for (10..15) |pn| m.add(pn, 0, 100 + pn);
    m.add(15, 1, 200);
    m.add(20, 1, 201);
    // The first path's have a bit each, the other's are runs.
    try testing.expectEqual(@as(u16, 5), m.near_count);
    try testing.expectEqualSlices(Kept, &.{ .{ .first = 15, .count = 1, .path = 1 }, .{ .first = 20, .count = 1, .path = 1 } }, m.slice());

    // Nothing of it.
    try testing.expectEqual(@as(?Run, null), m.take(0, 9));
    try testing.expectEqual(@as(?Run, null), m.take(16, 19));
    // The front, the back, then the middle of what is left. The time is that of the newest among their 64.
    try testing.expectEqual(@as(?Run, .{ .first = 10, .count = 1, .path = 0, .sent = 114 }), m.take(3, 10));
    try testing.expectEqual(@as(?Run, .{ .first = 14, .count = 1, .path = 0, .sent = 114 }), m.take(14, 14));
    try testing.expectEqual(@as(?Run, .{ .first = 12, .count = 1, .path = 0, .sent = 114 }), m.take(12, 12));
    try testing.expectEqual(@as(?Run, null), m.take(12, 12));
    try testing.expectEqual(@as(u16, 2), m.near_count);

    // One range over several runs gives them one by one, and each only once.
    try testing.expectEqual(@as(?Run, .{ .first = 15, .count = 1, .path = 1 }), m.take(0, 15));
    try testing.expectEqual(@as(?Run, .{ .first = 11, .count = 1, .path = 0, .sent = 114 }), m.take(0, 15));
    try testing.expectEqual(@as(?Run, .{ .first = 13, .count = 1, .path = 0, .sent = 114 }), m.take(0, 15));
    try testing.expectEqual(@as(?Run, null), m.take(0, 15));
    try testing.expectEqualSlices(Kept, &.{.{ .first = 20, .count = 1, .path = 1 }}, m.slice());
    try testing.expectEqual(@as(u64, 20), m.top());
    // A run alone is something to look for.
    try testing.expectEqual(@as(u16, 0), m.near_count);
    try testing.expect(!m.isEmpty());
    try testing.expectEqual(@as(?Run, .{ .first = 20, .count = 1, .path = 1 }), m.take(20, 20));
    try testing.expect(m.isEmpty());

    // The time of a word is that of the newest packet it has held, in whatever order they were given up.
    m.add(200, 0, 900);
    m.add(195, 0, 800);
    try testing.expectEqual(@as(?Run, .{ .first = 195, .count = 1, .path = 0, .sent = 900 }), m.take(195, 195));
}

test "lost runs: the window moves by whole words, and each word keeps its bits and its time" {
    const Small = LostRunsOf(128);
    var m: Small = .{};
    m.add(1030, 0, 30);
    m.add(1100, 0, 100);
    // The last number the window holds as it stands, and an acknowledgement of that number alone.
    m.add(1151, 0, 151);
    try testing.expectEqual(@as(u64, 1024), m.base);
    try testing.expectEqual(@as(?Run, .{ .first = 1151, .count = 1, .path = 0, .sent = 151 }), m.take(1151, 1151));
    // One word further: the lower word leaves as a run, the upper one is the lower one now, with its time, and
    // the word that came in has none yet, whatever stood there.
    m.add(1160, 0, 5);
    try testing.expectEqual(@as(u64, 1088), m.base);
    try testing.expectEqualSlices(Kept, &.{.{ .first = 1030, .count = 1, .path = 0 }}, m.slice());
    try testing.expectEqual(@as(u16, 2), m.near_count);
    try testing.expectEqual(@as(?Run, .{ .first = 1160, .count = 1, .path = 0, .sent = 5 }), m.take(1160, 1160));
    // 151: packet 1151 was of the same word, and that it was taken since does not make the word younger.
    try testing.expectEqual(@as(?Run, .{ .first = 1100, .count = 1, .path = 0, .sent = 151 }), m.take(1090, 1200));
    try testing.expectEqual(@as(?Run, null), m.take(1090, 1200));

    // A range that begins in a word without bits finds the first number of the next word.
    m = .{};
    m.add(1030, 0, 30);
    m.add(1088, 0, 88);
    try testing.expectEqual(@as(?Run, .{ .first = 1030, .count = 1, .path = 0, .sent = 30 }), m.take(1030, 1030));
    try testing.expectEqual(@as(?Run, .{ .first = 1088, .count = 1, .path = 0, .sent = 88 }), m.take(1024, 1100));

    // Numbers in a row across two words are one piece, with the time of the word the last of them is in.
    m = .{};
    for (1086..1090) |pn| m.add(pn, 0, pn - 1000);
    try testing.expectEqual(@as(?Run, .{ .first = 1086, .count = 4, .path = 0, .sent = 89 }), m.take(1080, 1095));
    try testing.expect(m.isEmpty());
}

test "lost runs: single packets far apart all have a bit, and what the window leaves behind becomes runs" {
    const Small = LostRunsOf(128);
    var m: Small = .{};
    // Every third number of 120, from the start of a word: forty single packets, ten times what the runs hold.
    var pn: u64 = 1024;
    while (pn < 1144) : (pn += 3) m.add(pn, 0, pn);
    try testing.expectEqual(@as(u16, 40), m.near_count);
    try testing.expectEqual(@as(u8, 0), m.len);
    try testing.expectEqual(@as(u64, 1141), m.top());
    // An acknowledgement of a range takes what is in it, number by number, with the time of the newest among
    // the 64 the last one is of.
    try testing.expectEqual(@as(?Run, .{ .first = 1054, .count = 1, .path = 0, .sent = 1087 }), m.take(1052, 1058));
    try testing.expectEqual(@as(?Run, .{ .first = 1057, .count = 1, .path = 0, .sent = 1087 }), m.take(1052, 1058));
    try testing.expectEqual(@as(?Run, null), m.take(1052, 1058));
    try testing.expectEqual(@as(?Run, .{ .first = 1141, .count = 1, .path = 0, .sent = 1141 }), m.take(1141, 5000));
    try testing.expectEqual(@as(u64, 1138), m.top());

    // The numbers go on and the window follows: 1216..1343 now. What it held leaves as runs, 37 single packets,
    // of which the last four are kept.
    for (1300..1303) |n| m.add(n, 0, n);
    try testing.expectEqual(@as(u64, 1216), m.base);
    try testing.expectEqual(@as(u16, 3), m.near_count);
    try testing.expectEqualSlices(Kept, &.{
        .{ .first = 1129, .count = 1, .path = 0 },
        .{ .first = 1132, .count = 1, .path = 0 },
        .{ .first = 1135, .count = 1, .path = 0 },
        .{ .first = 1138, .count = 1, .path = 0 },
    }, m.slice());
    // A run has no time any more.
    try testing.expectEqual(@as(?Run, .{ .first = 1138, .count = 1, .path = 0 }), m.take(1138, 1140));
    // Numbers in a row are one piece, in the window and as a run.
    try testing.expectEqual(@as(?Run, .{ .first = 1300, .count = 2, .path = 0, .sent = 1302 }), m.take(1290, 1301));
    m.add(3000, 0, 3000);
    try testing.expectEqual(@as(u16, 1), m.near_count);
    try testing.expectEqual(@as(Kept, .{ .first = 1302, .count = 1, .path = 0 }), m.slice()[m.len - 1]);

    // A number below the window, and one of the other path, are runs at once, the second a run of its own though
    // its number follows; a path that is forgotten takes its bits along.
    m.add(2000, 0, 1);
    m.add(2001, 1, 2);
    m.add(3001, 1, 2);
    m.add(2900, 0, 2900);
    try testing.expectEqual(@as(u16, 2), m.near_count);
    try testing.expectEqualSlices(Kept, &.{
        .{ .first = 1302, .count = 1, .path = 0 },
        .{ .first = 2000, .count = 1, .path = 0 },
        .{ .first = 2001, .count = 1, .path = 1 },
        .{ .first = 3001, .count = 1, .path = 1 },
    }, m.slice());
    try testing.expectEqual(@as(u64, 3001), m.top());
    m.forgetPath(0);
    try testing.expectEqual(@as(u16, 0), m.near_count);
    try testing.expectEqualSlices(Kept, &.{ .{ .first = 2001, .count = 1, .path = 1 }, .{ .first = 3001, .count = 1, .path = 1 } }, m.slice());
    // An empty window begins where the next number is, on its path, and with no bit or time of the one before.
    m.add(5, 1, 7);
    try testing.expectEqual(@as(u16, 1), m.near_count);
    try testing.expectEqual(@as(?Run, .{ .first = 5, .count = 1, .path = 1, .sent = 7 }), m.take(0, 127));
    try testing.expectEqual(@as(?Run, null), m.take(0, 1000));
    try testing.expectEqual(@as(u16, 0), m.near_count);
}

test "lost runs: with no room the oldest run goes, also when a run is cut in two" {
    // The window is far above, so every number here is a run at once.
    const high = 100_000;
    var m: LostRuns = .{};
    m.add(high, 0, 1);
    for ([_]u64{ 1, 3, 5, 7 }) |pn| m.add(pn, 0, 1);
    m.add(9, 0, 1);
    try testing.expectEqual(@as(u64, 3), m.slice()[0].first);
    try testing.expectEqual(@as(?Run, null), m.take(1, 1));

    // The front of a run, its back, and a piece out of the middle while there is room: what is left stays.
    m = .{};
    m.add(high, 0, 1);
    for (10..20) |pn| m.add(pn, 0, 1);
    try testing.expectEqual(@as(?Run, .{ .first = 10, .count = 2, .path = 0 }), m.take(5, 11));
    try testing.expectEqualSlices(Kept, &.{.{ .first = 12, .count = 8, .path = 0 }}, m.slice());
    try testing.expectEqual(@as(?Run, .{ .first = 18, .count = 2, .path = 0 }), m.take(18, 25));
    try testing.expectEqualSlices(Kept, &.{.{ .first = 12, .count = 6, .path = 0 }}, m.slice());
    try testing.expectEqual(@as(?Run, .{ .first = 14, .count = 2, .path = 0 }), m.take(14, 15));
    try testing.expectEqualSlices(Kept, &.{ .{ .first = 12, .count = 2, .path = 0 }, .{ .first = 16, .count = 2, .path = 0 } }, m.slice());

    // Full, and the oldest run is cut: its lower part is the one forgotten.
    m = .{};
    m.add(high, 0, 1);
    for (10..20) |pn| m.add(pn, 0, 1);
    for ([_]u64{ 30, 40, 50 }) |pn| m.add(pn, 0, 1);
    try testing.expectEqual(@as(?Run, .{ .first = 14, .count = 2, .path = 0 }), m.take(14, 15));
    try testing.expectEqualSlices(Kept, &.{
        .{ .first = 16, .count = 4, .path = 0 },
        .{ .first = 30, .count = 1, .path = 0 },
        .{ .first = 40, .count = 1, .path = 0 },
        .{ .first = 50, .count = 1, .path = 0 },
    }, m.slice());

    // Full, and a later run is cut: the oldest goes, the order stays.
    m = .{};
    m.add(high, 0, 1);
    for ([_]u64{ 1, 3 }) |pn| m.add(pn, 0, 1);
    for (10..20) |pn| m.add(pn, 1, 1);
    m.add(30, 0, 1);
    try testing.expectEqual(@as(?Run, .{ .first = 12, .count = 1, .path = 1 }), m.take(12, 12));
    try testing.expectEqualSlices(Kept, &.{
        .{ .first = 3, .count = 1, .path = 0 },
        .{ .first = 10, .count = 2, .path = 1 },
        .{ .first = 13, .count = 7, .path = 1 },
        .{ .first = 30, .count = 1, .path = 0 },
    }, m.slice());

    m.forgetPath(1);
    try testing.expectEqualSlices(Kept, &.{ .{ .first = 3, .count = 1, .path = 0 }, .{ .first = 30, .count = 1, .path = 0 } }, m.slice());
    // The window was the other path's and is still there.
    try testing.expectEqual(@as(?Run, .{ .first = high, .count = 1, .path = 0, .sent = 1 }), m.take(high, high));
}

test "lost runs: against a set of numbers, nothing comes out that did not go in or came out before" {
    // One word, which every move empties, and two, of which a move by one keeps the upper.
    try againstModel(64);
    try againstModel(128);
}

fn againstModel(comptime window: u16) !void {
    var prng: std.Random.DefaultPrng = .init(0x10575);
    const random = prng.random();
    var exact: usize = 0;
    var forgetful: usize = 0;
    for (0..400) |round| {
        // The model: which numbers are remembered, and on which path they left. Null: not remembered.
        var model: [512]?u1 = @splat(null);
        // A small window, so that the numbers leave it in every longer round.
        var m: LostRunsOf(window) = .{};
        var next: usize = 0;
        // Whether the fixed room of the runs ever fell short; until then the two agree number for number.
        var forgot = false;
        // Which numbers had a bit after the step before.
        var had_bit: [model.len]bool = @splat(false);
        // Short ones mostly stay within the room, long ones never do.
        for (0..if (round % 2 == 0) 8 else 60) |_| {
            if (random.boolean() and next < model.len - 16) {
                next += if (random.boolean()) random.intRangeAtMost(usize, 1, 5) else 0;
                const path: u1 = @intFromBool(random.uintLessThan(u8, 8) == 0);
                for (0..random.intRangeAtMost(usize, 1, 6)) |_| {
                    model[next] = path;
                    // The time of a number is the number and one: the newest of a piece is known by it.
                    m.add(next, path, next + 1);
                    next += 1;
                }
            } else {
                const smallest = random.uintLessThan(usize, model.len);
                const largest: usize = @min(model.len - 1, smallest + random.uintLessThan(usize, 12));
                while (m.take(smallest, largest)) |run| {
                    try testing.expect(run.count > 0);
                    try testing.expect(run.first >= smallest and run.first + run.count - 1 <= largest);
                    for (@intCast(run.first)..@intCast(run.first + run.count)) |pn| {
                        try testing.expectEqual(@as(?u1, run.path), model[pn]);
                        model[pn] = null;
                    }
                    // Never earlier than the newest of them was sent, and no later than the newest of its 64.
                    if (run.sent) |t| try testing.expect(t >= run.first + run.count and t <= (run.first + run.count - 1) / 64 * 64 + 64);
                }
                // What was in the range and did not come out: forgotten for want of room. The model forgets it too.
                for (smallest..largest + 1) |pn| {
                    if (model[pn] == null) continue;
                    try testing.expect(!had_bit[pn]);
                    forgot = true;
                    model[pn] = null;
                }
            }
            // What is held is in the model, on its path, and once: the runs, then the bits.
            var held: [model.len]bool = @splat(false);
            for (m.slice()) |run| {
                try testing.expect(run.count > 0);
                for (@intCast(run.first)..@intCast(run.first + run.count)) |pn| {
                    try testing.expectEqual(@as(?u1, run.path), model[pn]);
                    try testing.expect(!held[pn]);
                    held[pn] = true;
                }
            }
            var bits: usize = 0;
            var has_bit: [model.len]bool = @splat(false);
            for (m.near, 0..) |word, w| for (0..64) |b| {
                if (word >> @intCast(b) & 1 == 0) continue;
                const pn: usize = @intCast(m.base + w * 64 + b);
                try testing.expectEqual(@as(?u1, m.near_path), model[pn]);
                try testing.expect(!held[pn]);
                held[pn] = true;
                has_bit[pn] = true;
                bits += 1;
            };
            try testing.expectEqual(@as(usize, m.near_count), bits);
            try testing.expect(m.len <= LostRunsOf(window).capacity);
            for (model, 0..) |p, pn| {
                // A bit stays until its number is taken or the window has moved on, and then it is a run or
                // forgotten.
                if (had_bit[pn] and p != null and pn >= m.base and m.near_count != 0) try testing.expect(has_bit[pn]);
                if (p == null or held[pn]) continue;
                try testing.expect(!has_bit[pn]);
                forgot = true;
                model[pn] = null;
            }
            had_bit = has_bit;
        }
        if (forgot) forgetful += 1 else exact += 1;
    }
    // Both kinds of round were seen.
    try testing.expect(exact >= 20 and forgetful >= 20);
}

test "lost runs: the memory of a connection is 208 octets" {
    try testing.expectEqual(@as(usize, 208), @sizeOf(LostRuns));
}
