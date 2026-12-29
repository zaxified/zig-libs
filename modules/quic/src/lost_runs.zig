// SPDX-License-Identifier: MIT

//! The numbers of the packets last given up as lost, kept so that an acknowledgement which comes after all is
//! seen: that loss was spurious (RFC 9002 §6.1.1, RFC 9438 §4.9).
//!
//! Runs of consecutive numbers, a fixed few of them, 72 octets in all. Packets overtaken together are one run
//! however many they are; when a run more is needed than there is room for, the oldest one is forgotten, and
//! its late acknowledgement then goes unnoticed as it did before this memory existed.

const std = @import("std");

pub const Run = struct {
    first: u64,
    count: u32,
    /// Which of the two paths of `recovery` the packets left on.
    path: u1,
};

pub const LostRuns = struct {
    runs: [capacity]Run = undefined,
    len: u8 = 0,

    pub const capacity = 4;

    pub fn slice(m: *const LostRuns) []const Run {
        return m.runs[0..m.len];
    }

    /// The highest number remembered, 0 with none: an acknowledgement of higher numbers only finds nothing here.
    pub fn top(m: *const LostRuns) u64 {
        var highest: u64 = 0;
        for (m.slice()) |run| highest = @max(highest, run.first + (run.count - 1));
        return highest;
    }

    /// A packet was given up. It joins the newest run if it is the next number on the same path.
    pub fn add(m: *LostRuns, pn: u64, path: u1) void {
        if (m.len > 0) {
            const last = &m.runs[m.len - 1];
            if (last.path == path and last.first + last.count == pn and last.count != std.math.maxInt(u32)) {
                last.count += 1;
                return;
            }
        }
        if (m.len == capacity) m.drop(0);
        m.runs[m.len] = .{ .first = pn, .count = 1, .path = path };
        m.len += 1;
    }

    /// Takes out what one run holds of `smallest..largest` (both included) and returns it; null when no run
    /// holds any of it. Call until null: a range may meet several runs.
    pub fn take(m: *LostRuns, smallest: u64, largest: u64) ?Run {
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
                const tail: Run = .{ .first = to + 1, .count = @intCast(last - to), .path = run.path };
                run.count = @intCast(from - run.first);
                if (m.len < capacity) {
                    std.mem.copyBackwards(Run, m.runs[i + 2 .. m.len + 1], m.runs[i + 1 .. m.len]);
                    m.runs[i + 1] = tail;
                    m.len += 1;
                } else if (i == 0) {
                    // The oldest goes, and that is the lower part of this one.
                    run.* = tail;
                } else {
                    std.mem.copyForwards(Run, m.runs[0..i], m.runs[1 .. i + 1]);
                    m.runs[i] = tail;
                }
            }
            return taken;
        }
        return null;
    }

    /// The packets of a path given up say nothing about the one in its place.
    pub fn forgetPath(m: *LostRuns, path: u1) void {
        var kept: u8 = 0;
        for (m.runs[0..m.len]) |run| {
            if (run.path == path) continue;
            m.runs[kept] = run;
            kept += 1;
        }
        m.len = kept;
    }

    fn drop(m: *LostRuns, i: usize) void {
        std.mem.copyForwards(Run, m.runs[i .. m.len - 1], m.runs[i + 1 .. m.len]);
        m.len -= 1;
    }
};

const testing = std.testing;

test "lost runs: packets given up in a row are one run, and a late acknowledgement takes them out once" {
    var m: LostRuns = .{};
    try testing.expectEqual(@as(u64, 0), m.top());
    for (10..15) |pn| m.add(pn, 0);
    try testing.expectEqual(@as(u64, 14), m.top());
    // The other path may give up a lower number later: the highest is not always the newest.
    m.add(20, 1);
    m.add(15, 1);
    try testing.expectEqual(@as(u64, 20), m.top());
    m = .{};
    for (10..15) |pn| m.add(pn, 0);
    m.add(15, 1);
    m.add(20, 1);
    try testing.expectEqualSlices(Run, &.{
        .{ .first = 10, .count = 5, .path = 0 },
        .{ .first = 15, .count = 1, .path = 1 },
        .{ .first = 20, .count = 1, .path = 1 },
    }, m.slice());

    // Nothing of it.
    try testing.expectEqual(@as(?Run, null), m.take(0, 9));
    try testing.expectEqual(@as(?Run, null), m.take(16, 19));
    // The front, the back, then the middle of what is left.
    try testing.expectEqual(@as(?Run, .{ .first = 10, .count = 1, .path = 0 }), m.take(3, 10));
    try testing.expectEqual(@as(?Run, .{ .first = 14, .count = 1, .path = 0 }), m.take(14, 14));
    try testing.expectEqual(@as(?Run, .{ .first = 12, .count = 1, .path = 0 }), m.take(12, 12));
    try testing.expectEqual(@as(?Run, null), m.take(12, 12));
    try testing.expectEqualSlices(Run, &.{
        .{ .first = 11, .count = 1, .path = 0 },
        .{ .first = 13, .count = 1, .path = 0 },
        .{ .first = 15, .count = 1, .path = 1 },
        .{ .first = 20, .count = 1, .path = 1 },
    }, m.slice());

    // One range over several runs gives them one by one, and each only once.
    try testing.expectEqual(@as(?Run, .{ .first = 11, .count = 1, .path = 0 }), m.take(0, 15));
    try testing.expectEqual(@as(?Run, .{ .first = 13, .count = 1, .path = 0 }), m.take(0, 15));
    try testing.expectEqual(@as(?Run, .{ .first = 15, .count = 1, .path = 1 }), m.take(0, 15));
    try testing.expectEqual(@as(?Run, null), m.take(0, 15));
    try testing.expectEqualSlices(Run, &.{.{ .first = 20, .count = 1, .path = 1 }}, m.slice());
}

test "lost runs: with no room the oldest run goes, also when a run is cut in two" {
    var m: LostRuns = .{};
    for ([_]u64{ 1, 3, 5, 7 }) |pn| m.add(pn, 0);
    m.add(9, 0);
    try testing.expectEqual(@as(u64, 3), m.slice()[0].first);
    try testing.expectEqual(@as(?Run, null), m.take(1, 1));

    // Full, and the oldest run is cut: its lower part is the one forgotten.
    m = .{};
    for (10..20) |pn| m.add(pn, 0);
    for ([_]u64{ 30, 40, 50 }) |pn| m.add(pn, 0);
    try testing.expectEqual(@as(?Run, .{ .first = 14, .count = 2, .path = 0 }), m.take(14, 15));
    try testing.expectEqualSlices(Run, &.{
        .{ .first = 16, .count = 4, .path = 0 },
        .{ .first = 30, .count = 1, .path = 0 },
        .{ .first = 40, .count = 1, .path = 0 },
        .{ .first = 50, .count = 1, .path = 0 },
    }, m.slice());

    // Full, and a later run is cut: the oldest goes, the order stays.
    m = .{};
    for ([_]u64{ 1, 3 }) |pn| m.add(pn, 0);
    for (10..20) |pn| m.add(pn, 1);
    m.add(30, 0);
    try testing.expectEqual(@as(?Run, .{ .first = 12, .count = 1, .path = 1 }), m.take(12, 12));
    try testing.expectEqualSlices(Run, &.{
        .{ .first = 3, .count = 1, .path = 0 },
        .{ .first = 10, .count = 2, .path = 1 },
        .{ .first = 13, .count = 7, .path = 1 },
        .{ .first = 30, .count = 1, .path = 0 },
    }, m.slice());

    m.forgetPath(1);
    try testing.expectEqualSlices(Run, &.{ .{ .first = 3, .count = 1, .path = 0 }, .{ .first = 30, .count = 1, .path = 0 } }, m.slice());
}

test "lost runs: against a set of numbers, nothing comes out that did not go in or came out before" {
    var prng: std.Random.DefaultPrng = .init(0x10575);
    const random = prng.random();
    var exact: usize = 0;
    var forgetful: usize = 0;
    for (0..400) |round| {
        // The model: which numbers are remembered, and on which path they left. Null: not remembered.
        var model: [256]?u1 = @splat(null);
        var m: LostRuns = .{};
        var next: usize = 0;
        // Whether the fixed room ever fell short; until then the two agree number for number.
        var forgot = false;
        // Short ones mostly stay within the room, long ones never do.
        for (0..if (round % 2 == 0) 8 else 60) |_| {
            if (random.boolean() and next < model.len - 16) {
                next += if (random.uintLessThan(u8, 4) == 0) random.intRangeAtMost(usize, 1, 5) else 0;
                const path: u1 = @intFromBool(random.uintLessThan(u8, 8) == 0);
                for (0..random.intRangeAtMost(usize, 1, 6)) |_| {
                    model[next] = path;
                    m.add(next, path);
                    next += 1;
                }
            } else {
                const smallest = random.uintLessThan(usize, model.len);
                const largest: usize = @min(model.len - 1, smallest + random.uintLessThan(usize, 12));
                var came: usize = 0;
                while (m.take(smallest, largest)) |run| {
                    try testing.expect(run.first >= smallest and run.first + run.count - 1 <= largest);
                    for (@intCast(run.first)..@intCast(run.first + run.count)) |pn| {
                        try testing.expectEqual(@as(?u1, run.path), model[pn]);
                        model[pn] = null;
                        came += 1;
                    }
                }
                var owed: usize = 0;
                for (smallest..largest + 1) |pn| {
                    if (model[pn] == null) continue;
                    owed += 1;
                    // Forgotten for want of room: the model forgets it too.
                    model[pn] = null;
                }
                if (owed != 0) forgot = true;
            }
            // Runs are apart, in ascending order, and hold only what the model holds.
            var groups: usize = 0;
            var held: usize = 0;
            for (m.slice(), 0..) |run, i| {
                try testing.expect(run.count > 0);
                if (i > 0) try testing.expect(m.slice()[i - 1].first + m.slice()[i - 1].count <= run.first);
                for (@intCast(run.first)..@intCast(run.first + run.count)) |pn| try testing.expectEqual(@as(?u1, run.path), model[pn]);
                held += run.count;
            }
            var remembered: usize = 0;
            for (model, 0..) |p, pn| {
                if (p == null) continue;
                remembered += 1;
                if (pn == 0 or model[pn - 1] == null or model[pn - 1].? != p.?) groups += 1;
            }
            if (groups > LostRuns.capacity) forgot = true;
            if (!forgot) try testing.expectEqual(remembered, held);
            try testing.expect(m.len <= LostRuns.capacity);
        }
        if (forgot) forgetful += 1 else exact += 1;
    }
    // Both kinds of run were seen.
    try testing.expect(exact >= 20 and forgetful >= 20);
}
