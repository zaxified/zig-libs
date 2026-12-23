// SPDX-License-Identifier: MIT

//! Cases marked "d3" are ported from the D3 test files named in the NOTICE
//! (ISC), titles kept; the rest are this module's own.

const std = @import("std");
const testing = std.testing;
const Decimal = @import("decimal").Decimal;
const cs = @import("root.zig");

fn dec(s: []const u8) Decimal {
    return Decimal.parse(s) catch unreachable;
}

/// The ticks as one text, space separated.
fn expectTicks(expected: []const u8, s: cs.Step) !void {
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    for (0..s.count) |i| {
        if (i != 0) try w.writeByte(' ');
        try w.print("{f}", .{s.at(@intCast(i))});
    }
    try testing.expectEqualStrings(expected, w.buffered());
}

fn t(lo: []const u8, hi: []const u8, want: u32) cs.Step {
    return cs.ticks(dec(lo), dec(hi), want, .{});
}

// d3 ticks-test.js
test "ticks(start, stop, count) returns the single value if start === stop and count is positive" {
    try expectTicks("1", t("1", "1", 1));
    try expectTicks("1", t("1", "1", 10));
    try expectTicks("-1500.000000000001", t("-1500.000000000001", "-1500.000000000001", 3));
    try expectTicks("0", t("0", "0", 3));
    try testing.expectEqual(@as(u32, 0), t("1", "1", 0).count);
}

test "ticks(start, stop, count) returns the empty array if count is not positive" {
    try testing.expectEqual(@as(u32, 0), t("0", "1", 0).count);
}

test "ticks(start, stop, count) remains within the domain; no negative zero" {
    try expectTicks("0 1 2", t("0", "2.2", 3));
    try expectTicks("-1 -0.8 -0.6 -0.4 -0.2 0", t("-1", "0", 5));
}

test "ticks(start, stop, count) returns approximately count + 1 ticks when start < stop" {
    const tenths = "0 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 0.9 1";
    const fifths = "0 0.2 0.4 0.6 0.8 1";
    const unit = [_][]const u8{ "0 1", "0 0.5 1", "0 0.5 1", fifths, fifths, fifths, fifths, tenths, tenths, tenths };
    const ten = [_][]const u8{ "0 10", "0 5 10", "0 5 10", "0 2 4 6 8 10", "0 2 4 6 8 10", "0 2 4 6 8 10", "0 2 4 6 8 10", "0 1 2 3 4 5 6 7 8 9 10", "0 1 2 3 4 5 6 7 8 9 10", "0 1 2 3 4 5 6 7 8 9 10" };
    const fives = "-10 -5 0 5 10";
    const twos = "-10 -8 -6 -4 -2 0 2 4 6 8 10";
    const both = [_][]const u8{ "0", "-10 0 10", fives, fives, fives, fives, twos, twos, twos, twos };
    for (unit, ten, both, 1..) |a, b, c, want| {
        try expectTicks(a, t("0", "1", @intCast(want)));
        try expectTicks(b, t("0", "10", @intCast(want)));
        try expectTicks(c, t("-10", "10", @intCast(want)));
    }
}

test "ticks(start, stop, count) returns the reverse of ticks(stop, start, count)" {
    for ([_][2][]const u8{ .{ "0", "1" }, .{ "0", "10" }, .{ "-10", "10" } }) |d| {
        for (1..11) |want| {
            const up = t(d[0], d[1], @intCast(want));
            const down = t(d[1], d[0], @intCast(want));
            try testing.expectEqual(up.count, down.count);
            for (0..up.count) |i| try testing.expectEqual(up.at(@intCast(i)).raw, down.at(@intCast(up.count - 1 - i)).raw);
        }
    }
}

test "ticks(start, stop, count) handles precision problems" {
    try expectTicks("0.98 1 1.02 1.04 1.06 1.08 1.1 1.12 1.14", t("0.98", "1.14", 10));
}

test "ticks(start, stop, count) tries to return at least one tick if count >= 1" {
    try expectTicks("200", t("1", "364", 1));
    try expectTicks("200 400", t("1", "499", 1));
    try expectTicks("-200", t("-364", "-1", 1));
    try expectTicks("-200", t("-1", "-364", 1));
    try expectTicks("0.2", t("0.001", "0.364", 1));
    try expectTicks("0.2", t("0.364", "0.001", 1));
    try expectTicks("-0.2", t("-0.364", "-0.001", 1));
}

test "whole numbers: the step is never below 1" {
    try expectTicks("0 1 2 3", cs.ticks(dec("0"), dec("3"), 10, .{ .whole = true }));
    try expectTicks("0 0.2 0.4 0.6 0.8 1", t("0", "1", 5));
    try expectTicks("0 1", cs.ticks(dec("0"), dec("1"), 5, .{ .whole = true }));
    try testing.expectEqual(@as(u32, 0), cs.ticks(dec("0.2"), dec("0.8"), 5, .{ .whole = true }).count);
}

test "places: what is needed to write the ticks" {
    try testing.expectEqual(@as(u8, 2), t("0.98", "1.14", 10).places());
    try testing.expectEqual(@as(u8, 0), t("0", "1000", 10).places());
}

test "ticks at the limits of a Decimal" {
    const top: Decimal = .{ .raw = std.math.maxInt(i128) };
    const bottom: Decimal = .{ .raw = std.math.minInt(i128) };
    const all = cs.ticks(bottom, top, 10, .{});
    try testing.expect(all.count >= 3 and all.count <= 15);
    for (0..all.count) |i| _ = all.at(@intCast(i));
    // The smallest range: one step is one unit of the last place.
    try expectTicks("0 0.000000000001", t("0", "0.000000000001", 10));
    // A tiny range far from zero: the index does not fit 64 bits.
    const near: Decimal = .{ .raw = top.raw - 5 };
    const s = cs.ticks(near, top, 5, .{});
    try testing.expectEqual(@as(u32, 6), s.count);
    try testing.expectEqual(top.raw, s.at(5).raw);
    const many = cs.ticks(bottom, top, std.math.maxInt(u32), .{});
    try testing.expect(many.count > 500 and many.count <= 1500);
    try testing.expectEqual(many.at(many.count - 1).raw, many.at(std.math.maxInt(u32)).raw);
}

test "the widest ranges with few ticks: a step beyond a Decimal is no panic" {
    const max = std.math.maxInt(i128);
    const min = std.math.minInt(i128);
    for ([_][2]i128{ .{ min, max }, .{ 0, max }, .{ min, 0 }, .{ max / 2, max } }) |r| {
        const lo: Decimal = .{ .raw = r[0] };
        const hi: Decimal = .{ .raw = r[1] };
        for ([_]u32{ 1, 2, 3 }) |want| {
            const s = cs.ticks(lo, hi, want, .{});
            try testing.expect(s.count >= 1 and s.count <= 2 * want + 1);
            for (0..s.count) |i| {
                const v = s.at(@intCast(i)).raw;
                try testing.expect(v >= r[0] and v <= r[1]);
            }
            const n = cs.nice(lo, hi, want, .{}) catch |err| {
                try testing.expectEqual(error.Overflow, err);
                continue;
            };
            try testing.expect(n.lo.raw <= r[0] and n.hi.raw >= r[1]);
        }
    }
    // The step is 5 * 10^38 raw units: only zero is a tick, and no end is round.
    const all = cs.ticks(.{ .raw = min }, .{ .raw = max }, 1, .{});
    try testing.expectEqual(@as(u32, 1), all.count);
    try testing.expectEqual(@as(i128, 0), all.at(0).raw);
    try testing.expectError(error.Overflow, cs.nice(.{ .raw = min }, .{ .raw = max }, 1, .{}));
    try testing.expectError(error.Overflow, cs.nice(.zero, .{ .raw = max }, 1, .{}));
}

fn expectNice(lo: []const u8, hi: []const u8, want: u32, a: []const u8, b: []const u8) !void {
    const n = try cs.nice(dec(lo), dec(hi), want, .{});
    try testing.expectEqual(dec(a).raw, n.lo.raw);
    try testing.expectEqual(dec(b).raw, n.hi.raw);
}

// d3 linear-test.js
test "linear.nice(count) extends the domain to match the desired ticks" {
    try expectNice("0", "0.96", 10, "0", "1");
    try expectNice("0", "96", 10, "0", "100");
    try expectNice("0.96", "0", 10, "1", "0");
    try expectNice("96", "0", 10, "100", "0");
    try expectNice("0", "-0.96", 10, "0", "-1");
    try expectNice("0", "-96", 10, "0", "-100");
    try expectNice("-0.96", "0", 10, "-1", "0");
    try expectNice("-96", "0", 10, "-100", "0");
    try expectNice("-0.1", "51.1", 8, "-10", "60");
}

test "linear.nice(count) nices the domain, extending it to round numbers" {
    try expectNice("1.1", "10.9", 10, "1", "11");
    try expectNice("10.9", "1.1", 10, "11", "1");
    try expectNice("0.7", "11.001", 10, "0", "12");
    try expectNice("123.1", "6.7", 10, "130", "0");
    try expectNice("0", "0.49", 10, "0", "0.5");
    try expectNice("0", "14.1", 5, "0", "20");
    try expectNice("0", "15", 5, "0", "20");
}

test "linear.nice(count) has no effect on degenerate domains; accepts a tick count" {
    try expectNice("0", "0", 10, "0", "0");
    try expectNice("0.5", "0.5", 10, "0.5", "0.5");
    try expectNice("0.3", "0.7", 0, "0.3", "0.7");
    try expectNice("12", "87", 5, "0", "100");
    try expectNice("12", "87", 10, "10", "90");
    try expectNice("12", "87", 100, "12", "87");
}

test "linear.ticks(X) spans linear.nice(X).domain()" {
    for ([_]u32{ 1, 2, 3, 4, 7 }) |want| {
        for (1..12) |lo| {
            const n = try cs.nice(try Decimal.fromInt(@intCast(lo)), dec("21"), want, .{});
            try testing.expectEqual(n.lo.raw, n.step.at(0).raw);
            try testing.expectEqual(n.hi.raw, n.step.at(n.step.count - 1).raw);
        }
    }
}

test "nice: where the step never stays, the ends of the first widening" {
    // Each widening of -1..1 asks for a longer step: 2, 5, 10, 20, ... Ten turns
    // of that must not come out as an axis a thousand times too wide.
    for ([_]struct { []const u8, []const u8, []const u8, []const u8, []const u8 }{
        .{ "-1", "1", "-2", "2", "-2 0 2" },
        .{ "1", "-1", "2", "-2", "2 0 -2" },
        .{ "-10", "10", "-20", "20", "-20 0 20" },
        .{ "-0.3", "0.4", "-0.5", "0.5", "-0.5 0 0.5" },
    }) |c| {
        const n = try cs.nice(dec(c[0]), dec(c[1]), 1, .{});
        try testing.expectEqual(dec(c[2]).raw, n.lo.raw);
        try testing.expectEqual(dec(c[3]).raw, n.hi.raw);
        try expectTicks(c[4], n.step);
    }
}

test "nice: a round end outside a Decimal is an error" {
    const top: Decimal = .{ .raw = std.math.maxInt(i128) };
    try testing.expectError(error.Overflow, cs.nice(.zero, top, 5, .{}));
    try testing.expectError(error.Overflow, cs.nice(.{ .raw = std.math.minInt(i128) }, .zero, 5, .{}));
}

test "property: ticks are inside the ends, evenly spaced, 1/2/5, about as many as wanted, and read back" {
    var prng = std.Random.DefaultPrng.init(17);
    const r = prng.random();
    for (0..20_000) |_| {
        const a = r.int(i64);
        const scale: i128 = std.math.pow(i128, 10, r.uintAtMost(u8, 18));
        const lo: i128 = @as(i128, a >> r.int(u6)) * scale;
        const hi: i128 = lo + 1 + @as(i128, r.int(u64) >> r.int(u6)) * scale;
        const want = r.intRangeAtMost(u32, 2, 12);
        const s = cs.ticks(.{ .raw = lo }, .{ .raw = hi }, want, .{});
        // Fewer only where the last place of a Decimal stops the step.
        if (hi - lo >= want) try testing.expect(s.count >= want / 2);
        try testing.expect(s.count <= want * 2 + 1);
        try testing.expect(s.factor == 1 or s.factor == 2 or s.factor == 5);
        for (0..s.count) |i| {
            const v = s.at(@intCast(i));
            try testing.expect(v.raw >= lo and v.raw <= hi);
            var buf: [Decimal.str_buf_len]u8 = undefined;
            try testing.expectEqual(v.raw, (try Decimal.parse(v.toString(&buf))).raw);
            if (i != 0) try testing.expectEqual(s.at(1).raw - s.at(0).raw, v.raw - s.at(@intCast(i - 1)).raw);
        }
    }
}

test "Linear: exact ends, downwards length, equal ends" {
    const l: cs.Linear = .{ .lo = dec("-10"), .hi = dec("30"), .from = 200, .to = 0 };
    try testing.expectEqual(@as(f64, 200), l.pos(dec("-10")));
    try testing.expectEqual(@as(f64, 150), l.pos(dec("0")));
    try testing.expectEqual(@as(f64, 0), l.pos(dec("30")));
    const flat: cs.Linear = .{ .lo = .one, .hi = .one, .from = 0, .to = 10 };
    try testing.expectEqual(@as(f64, 5), flat.pos(.one));
    const all: cs.Linear = .{ .lo = .{ .raw = std.math.minInt(i128) }, .hi = .{ .raw = std.math.maxInt(i128) }, .from = 0, .to = 10 };
    try testing.expectApproxEqAbs(@as(f64, 5), all.pos(.zero), 1e-9);
}

// d3 band-test.js, the cases without rounding
test "band(value) computes discrete bands in a continuous range" {
    var b = cs.Band.init(3, 0, 960, 0, 0);
    try testing.expectEqual(@as(f64, 320), b.width);
    try testing.expectEqual(@as(f64, 640), b.pos(2));
    b = cs.Band.init(3, 120, 0, 0, 0);
    try testing.expectEqual(@as(f64, 80), b.pos(0));
    try testing.expectEqual(@as(f64, 0), b.pos(2));
}

test "band.domain([value]) computes a reasonable singleton band, even with padding" {
    const b = cs.Band.init(1, 0, 960, 0, 0);
    try testing.expectEqual(@as(f64, 960), b.width);
    const p = cs.Band.init(1, 0, 960, 0.5, 0.5);
    try testing.expectApproxEqAbs(@as(f64, 320), p.pos(0), 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 320), p.width, 1e-9);
}

test "band padding: inner and outer" {
    const b = cs.Band.init(3, 0, 320, 0.2, 0.1);
    try testing.expectApproxEqAbs(@as(f64, 106.66666666666667), b.step, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 85.33333333333334), b.width, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 10.666666666666666), b.pos(0), 1e-9);
    const clamped = cs.Band.init(3, 0, 300, 5, -1);
    try testing.expectEqual(@as(f64, 0), clamped.width);
}

test "band hit: the whole place, and nothing beyond the ends or for no categories" {
    const b = cs.Band.init(3, 0, 320, 0.2, 0.1);
    for (0..3) |i| {
        try testing.expectEqual(@as(?usize, i), b.hit(b.pos(i) + 1));
        try testing.expectEqual(@as(?usize, i), b.hit(b.pos(i) - 1));
    }
    try testing.expectEqual(@as(?usize, null), b.hit(-100));
    try testing.expectEqual(@as(?usize, null), b.hit(1000));
    try testing.expectEqual(@as(?usize, null), b.hit(std.math.nan(f64)));
    try testing.expectEqual(@as(?usize, 2), cs.Band.init(3, 300, 0, 0, 0).hit(10));
    const empty = cs.Band.init(0, 0, 100, 0.2, 0.1);
    try testing.expectEqual(@as(?usize, null), empty.hit(50));
    _ = empty.pos(0);
    try testing.expectEqual(@as(?usize, null), cs.Band.init(3, 5, 5, 0, 0).hit(5));
}

test "a Step filled in by hand is cut to a Decimal, not a panic" {
    const max = std.math.maxInt(i128);
    const min = std.math.minInt(i128);
    const big: cs.Step = .{ .first = max, .count = 3, .factor = 5, .power = 26 };
    try testing.expectEqual(@as(i128, max), big.at(2).raw);
    const low: cs.Step = .{ .first = min, .count = 3, .factor = 1, .power = -12 };
    try testing.expectEqual(@as(i128, min), low.at(0).raw);
    try testing.expectEqual(@as(i128, min) + 2, low.at(2).raw);
    // Past the last value of a Decimal by one unit, and below the first.
    const over: cs.Step = .{ .first = max, .count = 2, .factor = 1, .power = -12 };
    try testing.expectEqual(@as(i128, max), over.at(1).raw);
    try testing.expectEqual(@as(i128, min), (cs.Step{ .first = min, .count = 1, .factor = 2, .power = -12 }).at(0).raw);
    // A power outside -12..26 is read as the nearer end.
    try testing.expectEqual(@as(i128, 7), (cs.Step{ .first = 7, .count = 1, .factor = 1, .power = -128 }).at(0).raw);
    try testing.expectEqual(@as(i128, max), (cs.Step{ .first = 7, .count = 1, .factor = 1, .power = 127 }).at(0).raw);
    try testing.expectEqual(@as(i128, -100_000_000_000_000_000_000_000_000_000_000_000_000), (cs.Step{ .first = -1, .count = 1, .factor = 1, .power = 127 }).at(0).raw);
    try testing.expectEqual(@as(i128, 0), (cs.Step{ .first = 7, .count = 1, .factor = 0, .power = 0 }).at(0).raw);
    try testing.expectEqual(@as(u8, 128), (cs.Step{ .first = 0, .count = 0, .factor = 1, .power = -128 }).places());
}

test "a Dates filled in by hand runs to its end, not a panic" {
    for ([_]cs.Span{ .day, .week, .month, .quarter, .year }) |span| {
        for ([_]i64{ std.math.minInt(i64), std.math.maxInt(i64), 0 }) |day| {
            for ([_]bool{ false, true }) |down| {
                var it: cs.Dates = .{ .day = day, .left = 3, .span = span, .down = down };
                var n: u32 = 0;
                while (it.next()) |_| n += 1;
                try testing.expectEqual(@as(u32, 3), n);
            }
        }
    }
}

// ── dates ──

fn date(y: i32, m: u32, d: u32) cs.Date {
    return .{ .year = y, .month = m, .day = d };
}

/// The labelled days of the axis, as d3's `timeTicks` would give them.
fn expectDateTicks(from: cs.Date, to: cs.Date, want: u32, expected: []const cs.Date) !void {
    const step = try cs.dateStep(from, to, want, .day);
    var it = try cs.dates(from, to, .day);
    var n: usize = 0;
    while (it.next()) |d| {
        if (!try cs.labelled(d, .day, step)) continue;
        try testing.expect(n < expected.len);
        try testing.expectEqual(expected[n], d);
        n += 1;
    }
    try testing.expectEqual(expected.len, n);
}

// After d3-time's test/ticks-test.js, from a day up. As there: 2 days, months,
// quarters, years. Adapted: single days from a midnight (there from 16:28), weeks
// on Mondays (there Sundays). The steps of 5 and 2000 years are our own cases.
test "timeTicks(start, stop, count) can generate 1-day and 2-day ticks" {
    try expectDateTicks(date(2011, 1, 1), date(2011, 1, 5), 4, &.{ date(2011, 1, 1), date(2011, 1, 2), date(2011, 1, 3), date(2011, 1, 4), date(2011, 1, 5) });
    try expectDateTicks(date(2011, 1, 2), date(2011, 1, 9), 4, &.{ date(2011, 1, 3), date(2011, 1, 5), date(2011, 1, 7), date(2011, 1, 9) });
}

test "timeTicks(start, stop, count) can generate 1-week ticks" {
    try expectDateTicks(date(2011, 1, 3), date(2011, 1, 25), 4, &.{ date(2011, 1, 3), date(2011, 1, 10), date(2011, 1, 17), date(2011, 1, 24) });
}

test "timeTicks(start, stop, count) can generate 1-month and 3-month ticks" {
    try expectDateTicks(date(2011, 1, 18), date(2011, 5, 2), 4, &.{ date(2011, 2, 1), date(2011, 3, 1), date(2011, 4, 1), date(2011, 5, 1) });
    try expectDateTicks(date(2010, 12, 18), date(2011, 11, 2), 4, &.{ date(2011, 1, 1), date(2011, 4, 1), date(2011, 7, 1), date(2011, 10, 1) });
}

test "timeTicks(start, stop, count) can generate 1-year and multi-year ticks" {
    try expectDateTicks(date(2010, 12, 18), date(2014, 3, 2), 4, &.{ date(2011, 1, 1), date(2012, 1, 1), date(2013, 1, 1), date(2014, 1, 1) });
    try testing.expectEqual(cs.DateStep{ .span = .year, .every = 5 }, try cs.dateStep(date(1990, 1, 1), date(2014, 3, 2), 6, .day));
    try testing.expectEqual(cs.DateStep{ .span = .year, .every = 2000 }, try cs.dateStep(date(1, 1, 1), date(9999, 12, 31), 6, .year));
}

test "date step: empty range, data period, month data, upside down, want 0" {
    try testing.expectEqual(cs.DateStep{ .span = .day, .every = 1 }, try cs.dateStep(date(2026, 1, 1), date(2026, 1, 1), 5, .day));
    try testing.expectEqual(cs.DateStep{ .span = .quarter, .every = 1 }, try cs.dateStep(date(2026, 1, 1), date(2026, 3, 1), 5, .quarter));
    try testing.expectEqual(cs.DateStep{ .span = .year, .every = 1 }, try cs.dateStep(date(2026, 1, 1), date(2027, 1, 1), 5, .year));
    try testing.expectEqual(cs.DateStep{ .span = .month, .every = 2 }, try cs.dateStep(date(2026, 1, 1), date(2026, 12, 31), 6, .month));
    try testing.expectEqual(cs.DateStep{ .span = .quarter, .every = 2 }, try cs.dateStep(date(2026, 1, 1), date(2027, 12, 31), 4, .month));
    try testing.expectEqual(try cs.dateStep(date(2026, 1, 1), date(2026, 12, 31), 6, .month), try cs.dateStep(date(2026, 12, 31), date(2026, 1, 1), 6, .month));
    try testing.expectEqual(try cs.dateStep(date(2026, 1, 1), date(2026, 3, 31), 1, .day), try cs.dateStep(date(2026, 1, 1), date(2026, 3, 31), 0, .day));
}

test "labelled: a week is labelled when the 1st of a month falls into it" {
    const monthly: cs.DateStep = .{ .span = .month, .every = 1 };
    try testing.expect(try cs.labelled(date(2025, 12, 29), .week, monthly)); // holds 1 January
    try testing.expect(!try cs.labelled(date(2026, 1, 5), .week, monthly));
    try testing.expect(try cs.labelled(date(2026, 7, 1), .quarter, .{ .span = .quarter, .every = 2 }));
    try testing.expect(!try cs.labelled(date(2026, 4, 1), .quarter, .{ .span = .quarter, .every = 2 }));
    try testing.expect(try cs.labelled(date(2025, 1, 1), .year, .{ .span = .year, .every = 5 }));
}

fn expectPeriods(from: cs.Date, to: cs.Date, span: cs.Span, expected: []const cs.Date) !void {
    var it = try cs.dates(from, to, span);
    try testing.expectEqual(expected.len, it.count());
    for (expected) |e| try testing.expectEqual(e, it.next().?);
    try testing.expectEqual(@as(?cs.Date, null), it.next());
}

test "dates: no gaps, over a leap February and a New Year, downwards" {
    try expectPeriods(date(2024, 1, 31), date(2024, 4, 1), .month, &.{ date(2024, 1, 1), date(2024, 2, 1), date(2024, 3, 1), date(2024, 4, 1) });
    try expectPeriods(date(2024, 2, 28), date(2024, 3, 1), .day, &.{ date(2024, 2, 28), date(2024, 2, 29), date(2024, 3, 1) });
    try expectPeriods(date(2025, 12, 31), date(2026, 1, 5), .week, &.{ date(2025, 12, 29), date(2026, 1, 5) });
    try expectPeriods(date(2026, 2, 3), date(2025, 11, 1), .quarter, &.{ date(2026, 1, 1), date(2025, 10, 1) });
    try expectPeriods(date(2026, 3, 1), date(2026, 3, 31), .month, &.{date(2026, 3, 1)});
    try expectPeriods(date(2027, 5, 5), date(2025, 5, 5), .year, &.{ date(2027, 1, 1), date(2026, 1, 1), date(2025, 1, 1) });
    try expectPeriods(date(1, 1, 1), date(1, 1, 1), .week, &.{date(1, 1, 1)});
}

test "dates: invalid days and too long ranges are errors" {
    try testing.expectError(error.InvalidDate, cs.dates(date(2025, 2, 29), date(2026, 1, 1), .day));
    try testing.expectError(error.InvalidDate, cs.dates(date(2026, 1, 1), date(10000, 1, 1), .day));
    try testing.expectError(error.InvalidDate, cs.dateStep(date(0, 1, 1), date(2026, 1, 1), 5, .day));
    try testing.expectError(error.InvalidDate, cs.labelled(date(2026, 13, 1), .day, .{ .span = .day, .every = 1 }));
    try testing.expectError(error.TooMany, cs.dates(date(1990, 1, 1), date(2026, 1, 1), .day));
    try testing.expectError(error.TooMany, cs.dates(date(9999, 1, 1), date(1, 1, 1), .month));
    var it = try cs.dates(date(1, 1, 1), date(9999, 12, 31), .year);
    var n: u32 = 0;
    while (it.next()) |_| n += 1;
    try testing.expectEqual(@as(u32, 9999), n);
    // A step of 0 counts as 1.
    try testing.expect(try cs.labelled(date(2026, 1, 1), .day, .{ .span = .day, .every = 0 }));
}

// ── stacks and shares ──

fn expectStack(values: []const ?[]const u8, expected: []const [2][]const u8) !void {
    var v: [8]?Decimal = undefined;
    var out: [8][2]Decimal = undefined;
    for (values, 0..) |s, i| v[i] = if (s) |x| dec(x) else null;
    try cs.stack(v[0..values.len], out[0..values.len]);
    for (expected, out[0..values.len]) |e, o| {
        try testing.expectEqual(dec(e[0]).raw, o[0].raw);
        try testing.expectEqual(dec(e[1]).raw, o[1].raw);
    }
}

// d3 diverging-test.js, one category (column) at a time
test "stackOffsetDiverging(series, order) applies a zero baseline, puts negative values below zero, in order" {
    try expectStack(&.{ "1", "3", "5" }, &.{ .{ "0", "1" }, .{ "1", "4" }, .{ "4", "9" } });
    try expectStack(&.{ "1", "-3", "-5" }, &.{ .{ "0", "1" }, .{ "-3", "0" }, .{ "-8", "-3" } });
    try expectStack(&.{ "-2", "-4", "-2" }, &.{ .{ "-2", "0" }, .{ "-6", "-2" }, .{ "-8", "-6" } });
    try expectStack(&.{ "-1", "-2", "4" }, &.{ .{ "-1", "0" }, .{ "-3", "-1" }, .{ "0", "4" } });
    try expectStack(&.{"4"}, &.{.{ "0", "4" }});
}

test "stackOffsetDiverging(series, order) treats a missing value as zero and puts zero values at zero" {
    try expectStack(&.{ "2", null, "2" }, &.{ .{ "0", "2" }, .{ "0", "0" }, .{ "2", "4" } });
    try expectStack(&.{ "-1", "0", "4" }, &.{ .{ "-1", "0" }, .{ "0", "0" }, .{ "0", "4" } });
}

test "stack: errors" {
    const top: Decimal = .{ .raw = std.math.maxInt(i128) };
    var out: [2][2]Decimal = undefined;
    try testing.expectError(error.Overflow, cs.stack(&.{ top, top }, &out));
    try testing.expectError(error.LengthMismatch, cs.stack(&.{top}, &out));
}

fn expectShares(values: []const ?[]const u8, places: u8, expected: []const []const u8) !void {
    var v: [8]?Decimal = undefined;
    var out: [8]Decimal = undefined;
    for (values, 0..) |s, i| v[i] = if (s) |x| dec(x) else null;
    try cs.shares(v[0..values.len], out[0..values.len], places);
    for (expected, out[0..values.len]) |e, o| try testing.expectEqual(dec(e).raw, o.raw);
}

test "shares add up to 100: largest remainders, ties to the earlier" {
    try expectShares(&.{ "1", "1", "1" }, 0, &.{ "34", "33", "33" });
    try expectShares(&.{ "1", "1", "1" }, 2, &.{ "33.34", "33.33", "33.33" });
    try expectShares(&.{ "1", "2" }, 0, &.{ "33", "67" });
    try expectShares(&.{ "14", "86" }, 1, &.{ "14", "86" });
    try expectShares(&.{ "5", null, "0" }, 1, &.{ "100", "0", "0" });
    try expectShares(&.{ "0", null }, 1, &.{ "0", "0" });
    try expectShares(&.{}, 1, &.{});
}

test "shares: errors and large values" {
    var out: [3]Decimal = undefined;
    try testing.expectError(error.Negative, cs.shares(&.{ .one, try Decimal.one.neg(), .one }, &out, 1));
    try testing.expectError(error.LengthMismatch, cs.shares(&.{.one}, &out, 1));
    const top: Decimal = .{ .raw = std.math.maxInt(i128) };
    try cs.shares(&.{ top, top, top }, &out, 255);
    var sum: i128 = 0;
    for (out) |s| sum += s.raw;
    try testing.expectEqual(100 * Decimal.scale_factor, sum);
}

test "property: shares always add up to 100 and each is within one unit of exact" {
    var prng = std.Random.DefaultPrng.init(18);
    const r = prng.random();
    var v: [40]?Decimal = undefined;
    var out: [40]Decimal = undefined;
    for (0..3000) |_| {
        const n = r.intRangeAtMost(usize, 1, v.len);
        var total: i128 = 0;
        for (v[0..n]) |*x| {
            const raw: i128 = r.uintLessThan(u64, 1000) * @as(i128, r.intRangeAtMost(u8, 1, 3));
            x.* = .{ .raw = raw };
            total += raw;
        }
        const places = r.uintAtMost(u8, 3);
        try cs.shares(v[0..n], out[0..n], places);
        if (total == 0) continue;
        const unit = std.math.pow(i128, 10, Decimal.scale - places);
        var sum: i128 = 0;
        for (v[0..n], out[0..n]) |x, s| {
            sum += s.raw;
            const diff: i256 = @as(i256, s.raw) * total - @as(i256, x.?.raw) * 100 * Decimal.scale_factor;
            try testing.expect(@abs(diff) < @as(i256, unit) * total);
        }
        try testing.expectEqual(100 * Decimal.scale_factor, sum);
    }
}

// ── D3 itself ──

fn number(d: Decimal) !f64 {
    var buf: [Decimal.str_buf_len]u8 = undefined;
    return std.fmt.parseFloat(f64, d.toString(&buf));
}

/// A number of the vector file (JavaScript may write an exponent).
fn vectorValue(text: []const u8) !Decimal {
    const f = try std.fmt.parseFloat(f64, text);
    var buf: [400]u8 = undefined;
    return Decimal.parse(try std.mem.print(&buf, "{d}", .{f}));
}

test "ticks and nice ends are those of D3 itself (frozen vectors, tools/d3_vectors.mjs)" {
    var lines = std.mem.tokenizeScalar(u8, @embedFile("d3_vectors.txt"), '\n');
    var cases: usize = 0;
    var unstable: usize = 0;
    var rounded: usize = 0;
    while (lines.next()) |line| {
        errdefer std.debug.print("case: {s}\n", .{line});
        var parts = std.mem.splitScalar(u8, line, ';');
        var head = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
        const lo = try vectorValue(head.next().?);
        const hi = try vectorValue(head.next().?);
        const want = try std.fmt.parseInt(u32, head.next().?, 10);

        const s = cs.ticks(lo, hi, want, .{});
        var expected = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
        var i: u32 = 0;
        while (expected.next()) |e| : (i += 1) {
            try testing.expect(i < s.count);
            try testing.expectEqual(try std.fmt.parseFloat(f64, e), try number(s.at(i)));
        }
        try testing.expectEqual(s.count, i);

        var ends = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
        const a = try std.fmt.parseFloat(f64, ends.next().?);
        const b = try std.fmt.parseFloat(f64, ends.next().?);
        const n = try cs.nice(lo, hi, want, .{});
        const ours = [2]f64{ try number(n.lo), try number(n.hi) };
        const given = [2]f64{ try number(lo), try number(hi) };
        const d3 = [2]f64{ a, b };
        if (ours[0] != d3[0] or ours[1] != d3[1]) {
            if (d3[0] == given[0] and d3[1] == given[1]) {
                // D3 gave up and left the ends as they were.
                try testing.expect(want <= 2);
                unstable += 1;
            } else {
                // D3 rounds in floating point: -1.1 * -50 is 55.000000000000007,
                // so an end that already is on the step 0.02 moves a step out.
                const step = @abs(try number(n.step.at(1)) - try number(n.step.at(0)));
                for (ours, given, d3) |o, g, e| {
                    if (o == e) continue;
                    try testing.expectEqual(g, o);
                    try testing.expectApproxEqRel(step, @abs(e - o), 1e-6);
                }
                rounded += 1;
            }
        }
        cases += 1;
    }
    try testing.expectEqual(@as(usize, 600), cases);
    // 15 where D3 gave up (ours takes the first widening), 2 where D3 rounds.
    try testing.expectEqual(@as(usize, 15), unstable);
    try testing.expectEqual(@as(usize, 2), rounded);
}

// ── edges that decide an answer ──

test "a Step without ticks gives zero; a single zero needs no decimals" {
    try testing.expectEqual(@as(i128, 0), t("0", "1", 0).at(0).raw);
    try testing.expectEqual(@as(u8, 0), t("0", "0", 3).places());
}

test "band: a negative outer padding counts as none, no padding leaves no infinite step" {
    try testing.expectEqual(@as(f64, 100), cs.Band.init(3, 0, 300, 0, -1).step);
    const b = cs.Band.init(1, 0, 100, 1, 0);
    try testing.expectEqual(@as(f64, 100), b.step);
    try testing.expectEqual(@as(f64, 50), b.pos(0));
}

test "band hit: nothing at the far end, nothing for a step made by hand that goes back" {
    try testing.expectEqual(@as(?usize, null), cs.Band.init(3, 0, 300, 0, 0).hit(300));
    const back: cs.Band = .{ .step = -10, .width = 5, .start = 100, .n = 3, .reversed = false };
    try testing.expectEqual(@as(?usize, null), back.hit(95));
}

test "dates: day 0 is no day, 10,000 periods are the most" {
    try testing.expectError(error.InvalidDate, cs.dates(date(2026, 1, 0), date(2026, 1, 2), .day));
    var it = try cs.dates(date(2000, 1, 1), date(2027, 5, 18), .day);
    try testing.expectEqual(cs.max_periods, it.count());
    _ = it.next();
    try testing.expectError(error.TooMany, cs.dates(date(2000, 1, 1), date(2027, 5, 19), .day));
}

test "labelled: months in steps of two" {
    const two: cs.DateStep = .{ .span = .month, .every = 2 };
    try testing.expect(try cs.labelled(date(2026, 3, 1), .month, two));
    try testing.expect(!try cs.labelled(date(2026, 2, 1), .month, two));
}

test "date step: half steps are for month and quarter data only, want is capped" {
    try testing.expectEqual(cs.DateStep{ .span = .quarter, .every = 1 }, try cs.dateStep(date(2026, 1, 1), date(2026, 12, 31), 6, .day));
    try testing.expectEqual(cs.DateStep{ .span = .quarter, .every = 1 }, try cs.dateStep(date(2026, 1, 1), date(2027, 3, 1), 3, .day));
    try testing.expectEqual(cs.DateStep{ .span = .quarter, .every = 2 }, try cs.dateStep(date(2026, 1, 1), date(2027, 12, 31), 4, .quarter));
    try testing.expectEqual(cs.DateStep{ .span = .year, .every = 10 }, try cs.dateStep(date(1, 1, 1), date(9999, 12, 31), std.math.maxInt(u32), .day));
}
