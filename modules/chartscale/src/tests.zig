// SPDX-License-Identifier: MIT

//! Cases marked "d3" are ported from the D3 test files named in the NOTICE
//! (ISC), titles kept; the rest are this module's own.

const std = @import("std");
const testing = std.testing;
const Decimal = @import("decimal").Decimal;
const datefmt = @import("datefmt");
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

fn invertible(lo: []const u8, hi: []const u8, from: f64, to: f64) cs.Linear {
    return .{ .lo = dec(lo), .hi = dec(hi), .from = from, .to = to };
}

fn expectDecimal(expected: []const u8, got: Decimal) !void {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings(expected, try std.mem.print(&buf, "{f}", .{got}));
}

test "invert: the places of the ticks, or those asked for" {
    const l = invertible("0", "100", 0, 300);
    // Ticks of 0..100 are tens, so whole numbers.
    try expectDecimal("33", try l.invert(100, .{}));
    try expectDecimal("33.333", try l.invert(100, .{ .places = 3 }));
    try expectDecimal("33.333333333333", try l.invert(100, .{ .places = 200 }));
    try expectDecimal("-33", try l.invert(-100, .{}));
    // Half away from zero, on both sides.
    try expectDecimal("1", try invertible("0", "2", 0, 4).invert(1, .{ .places = 0 }));
    try expectDecimal("-1", try invertible("0", "-2", 0, 4).invert(1, .{ .places = 0 }));
    try expectDecimal("2", try invertible("0", "2", 0, 4).invert(3, .{ .places = 0 }));
    // Ticks of 0..1 are tenths.
    try expectDecimal("0.3", try invertible("0", "1", 0, 1000).invert(333, .{}));
    // A range written downwards.
    try expectDecimal("75", try invertible("0", "100", 300, 0).invert(75, .{}));
    try expectDecimal("25", try invertible("100", "0", 0, 300).invert(225, .{}));
}

test "invert: clamped or not, degenerate scales, refusals" {
    const l = invertible("10", "20", 0, 100);
    try expectDecimal("25", try l.invert(150, .{}));
    try expectDecimal("20", try l.invert(150, .{ .clamp = true }));
    try expectDecimal("10", try l.invert(-1, .{ .clamp = true }));
    try expectDecimal("10", try l.invert(-std.math.inf(f64), .{ .clamp = true }));
    try testing.expectError(error.NotFinite, l.invert(std.math.inf(f64), .{}));
    try testing.expectError(error.NotFinite, l.invert(std.math.nan(f64), .{ .clamp = true }));
    try testing.expectError(error.NotFinite, invertible("10", "20", 0, std.math.nan(f64)).invert(1, .{}));
    // Equal ends: that value everywhere. No length: the middle.
    try expectDecimal("7", try invertible("7", "7", 0, 100).invert(31, .{}));
    try expectDecimal("15", try invertible("10", "20", 50, 50).invert(3, .{}));
    try testing.expectError(error.NotFinite, invertible("10", "20", 50, 50).invert(std.math.nan(f64), .{}));
    try testing.expectError(error.Overflow, l.invert(1e300, .{}));
    const wide: cs.Linear = .{ .lo = .{ .raw = std.math.minInt(i128) }, .hi = .{ .raw = std.math.maxInt(i128) }, .from = 0, .to = 1 };
    try testing.expectEqual(wide.hi.raw, (try wide.invert(1, .{ .places = 12 })).raw);
    try testing.expectEqual(wide.lo.raw, (try wide.invert(0, .{ .places = 12 })).raw);
    try testing.expectError(error.Overflow, wide.invert(2, .{ .places = 12 }));
}

test "invert: a tiny position, the sign still decides a tie" {
    // lo + t * range with t = 2^-1074 is a hair above lo, which is a tie.
    const l = invertible("0.5", "1.5", 0, 1);
    try expectDecimal("1", try l.invert(std.math.floatTrueMin(f64), .{ .places = 0 }));
    const down = invertible("-0.5", "-1.5", 0, 1);
    try expectDecimal("-1", try down.invert(std.math.floatTrueMin(f64), .{ .places = 0 }));
}

test "invert: a tick's position gives the tick back" {
    const axis = try cs.nice(dec("-13.7"), dec("91.2"), 8, .{});
    const l: cs.Linear = .{ .lo = axis.lo, .hi = axis.hi, .from = 480, .to = 20 };
    for (0..axis.step.count) |i| {
        const v = axis.step.at(@intCast(i));
        try testing.expectEqual(v.raw, (try l.invert(l.pos(v), .{ .places = axis.step.places() })).raw);
    }
}

test "band rounded: whole step, the rest outside by the alignment" {
    const b = cs.Band.initRound(3, 0, 100, 0.2, 0.2, 0.5);
    // step floor(100 / 3.2) = 31, width round(24.8) = 25, start round((100 - 31 * 2.8) / 2) = 7
    try testing.expectEqual(@as(f64, 31), b.step);
    try testing.expectEqual(@as(f64, 25), b.width);
    try testing.expectEqual(@as(f64, 7), b.start);
    try testing.expectEqual(@as(f64, 0), cs.Band.initRound(3, 0, 100, 0, 0, 0).start);
    try testing.expectEqual(@as(f64, 1), cs.Band.initRound(3, 0, 100, 0, 0, 1).start);
    try testing.expectEqual(cs.Band.initRound(3, 0, 100, 0, 0, 0.5).start, cs.Band.initRound(3, 0, 100, 0, 0, std.math.nan(f64)).start);
    try testing.expectEqual(@as(f64, 0), cs.Band.initRound(3, 0, 100, 0, 0, -3).start);
    try testing.expectEqual(@as(f64, 1), cs.Band.initRound(3, 0, 100, 0, 0, 7).start);
    // Downwards: category 0 at the top.
    const down = cs.Band.initRound(3, 100, 0, 0, 0, 0.5);
    try testing.expectEqual(@as(f64, 67), down.pos(0));
    try testing.expectEqual(@as(f64, 1), down.pos(2));
}

fn dt(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) cs.Date {
    return .{ .year = year, .month = month, .day = day, .hour = hour, .minute = minute, .second = second };
}

fn expectClock(expected: []const u8, it_in: cs.ClockTicks) !void {
    var it = it_in;
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var first = true;
    while (it.next()) |d| {
        if (!first) try w.writeByte(' ');
        first = false;
        try w.print("{d}T{d:0>2}:{d:0>2}:{d:0>2}", .{ d.day, d.hour, d.minute, d.second });
    }
    try testing.expectEqualStrings(expected, w.buffered());
}

test "clock step: the step nearest to span / want, a day or more is the date axis" {
    const a = dt(2026, 3, 1, 0, 0, 0);
    const cases = [_]struct { to: cs.Date, want: u32, step: ?cs.ClockStep }{
        .{ .to = dt(2026, 3, 1, 0, 0, 4), .want = 10, .step = .{ .unit = .second, .every = 1 } },
        .{ .to = dt(2026, 3, 1, 0, 1, 0), .want = 10, .step = .{ .unit = .second, .every = 5 } },
        .{ .to = dt(2026, 3, 1, 0, 10, 0), .want = 10, .step = .{ .unit = .minute, .every = 1 } },
        .{ .to = dt(2026, 3, 1, 1, 0, 0), .want = 4, .step = .{ .unit = .minute, .every = 15 } },
        .{ .to = dt(2026, 3, 1, 12, 0, 0), .want = 4, .step = .{ .unit = .hour, .every = 3 } },
        .{ .to = dt(2026, 3, 3, 0, 0, 0), .want = 4, .step = .{ .unit = .hour, .every = 12 } },
        .{ .to = dt(2026, 3, 7, 0, 0, 0), .want = 4, .step = null },
        // 12 h and a day: 17 h is nearer 12, 18 h nearer a day.
        .{ .to = dt(2026, 3, 1, 16, 0, 0), .want = 1, .step = .{ .unit = .hour, .every = 12 } },
        .{ .to = dt(2026, 3, 1, 18, 0, 0), .want = 1, .step = null },
    };
    for (cases) |c| {
        try testing.expectEqual(c.step, try cs.clockStep(a, c.to, c.want, .second));
        try testing.expectEqual(c.step, try cs.clockStep(c.to, a, c.want, .second));
    }
    try testing.expectEqual(@as(?cs.ClockStep, .{ .unit = .minute, .every = 1 }), try cs.clockStep(a, dt(2026, 3, 1, 0, 0, 10), 10, .minute));
    try testing.expectEqual(@as(?cs.ClockStep, .{ .unit = .hour, .every = 1 }), try cs.clockStep(a, a, 0, .hour));
    try testing.expectError(error.InvalidDate, cs.clockStep(dt(2026, 3, 1, 24, 0, 0), a, 4, .second));
    try testing.expectError(error.InvalidDate, cs.clockStep(a, dt(2026, 3, 1, 0, 60, 0), 4, .second));
    try testing.expectError(error.InvalidDate, cs.clockStep(a, dt(2026, 3, 1, 0, 0, 60), 4, .second));
    try testing.expectError(error.InvalidDate, cs.clockStep(a, dt(2026, 2, 29, 0, 0, 0), 4, .second));
}

test "clock ticks: from midnight, both ends included, downwards too" {
    const from = dt(2026, 3, 1, 22, 7, 0);
    const to = dt(2026, 3, 2, 1, 0, 0);
    const half: cs.ClockStep = .{ .unit = .minute, .every = 30 };
    try expectClock("1T22:30:00 1T23:00:00 1T23:30:00 2T00:00:00 2T00:30:00 2T01:00:00", try cs.clockTicks(from, to, half));
    try expectClock("2T01:00:00 2T00:30:00 2T00:00:00 1T23:30:00 1T23:00:00 1T22:30:00", try cs.clockTicks(to, from, half));
    // A step that does not divide a day restarts at each midnight.
    try expectClock("1T14:00:00 1T21:00:00 2T00:00:00 2T07:00:00 2T14:00:00", try cs.clockTicks(dt(2026, 3, 1, 8, 0, 0), dt(2026, 3, 2, 14, 0, 0), .{ .unit = .hour, .every = 7 }));
    // A fraction past a tick leaves it out at the start and keeps it at the end.
    var late = dt(2026, 3, 1, 10, 0, 0);
    late.nanosecond = 1;
    try expectClock("1T11:00:00", try cs.clockTicks(late, dt(2026, 3, 1, 11, 0, 0), .{ .unit = .hour, .every = 1 }));
    try expectClock("1T10:00:00", try cs.clockTicks(dt(2026, 3, 1, 10, 0, 0), late, .{ .unit = .hour, .every = 0 }));
    // None between two ticks.
    try expectClock("", try cs.clockTicks(dt(2026, 3, 1, 10, 1, 0), dt(2026, 3, 1, 10, 2, 0), .{ .unit = .hour, .every = 1 }));
    // Before 1970.
    try expectClock("31T23:59:55 1T00:00:00", try cs.clockTicks(dt(1969, 12, 31, 23, 59, 55), dt(1970, 1, 1, 0, 0, 0), .{ .unit = .second, .every = 5 }));
    const one: cs.ClockStep = .{ .unit = .second, .every = 1 };
    try testing.expectEqual(cs.max_periods, (try cs.clockTicks(dt(2026, 1, 1, 0, 0, 0), dt(2026, 1, 1, 2, 46, 39), one)).count());
    try testing.expectError(error.TooMany, cs.clockTicks(dt(2026, 1, 1, 0, 0, 0), dt(2026, 1, 1, 2, 46, 40), one));
    try testing.expectError(error.InvalidDate, cs.clockTicks(dt(2026, 1, 1, 0, 0, 0), dt(2026, 13, 1, 0, 0, 0), one));
}

test "seconds: exact, with nanoseconds" {
    var d = dt(1970, 1, 2, 0, 0, 1);
    d.nanosecond = 500_000_000;
    try expectDecimal("86401.5", try cs.seconds(d));
    try expectDecimal("-1", try cs.seconds(dt(1969, 12, 31, 23, 59, 59)));
    try testing.expectError(error.InvalidDate, cs.seconds(dt(1970, 1, 1, 0, 0, 61)));
}

fn expectLog(expected: []const u8, lo: []const u8, hi: []const u8, want: u32) !void {
    const t2 = try cs.logTicks(dec(lo), dec(hi), want);
    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    for (0..t2.count()) |i| {
        if (i != 0) try w.writeByte(' ');
        try w.print("{f}", .{t2.at(@intCast(i))});
    }
    try testing.expectEqualStrings(expected, w.buffered());
}

test "log ticks: 1 to 9 of each decade, powers alone, or plain ticks" {
    try expectLog("1 2 3 4 5 6 7 8 9 10", "1", "10", 10);
    try expectLog("10 9 8 7 6 5 4 3 2 1", "10", "1", 10);
    try expectLog("0.3 0.4 0.5 0.6 0.7 0.8 0.9 1 2 3 4 5 6 7 8 9 10 20 30", "0.25", "33", 10);
    try expectLog("1 10 100 1000 10000 100000", "1", "100000", 5);
    try expectLog("0.000001 0.0001 0.01 1 100 10000 1000000", "0.000001", "1000000", 6);
    // Too narrow: plain ticks.
    try expectLog("100 101 102 103 104 105 106 107 108 109 110", "100", "110", 10);
    try expectLog("", "1", "10", 0);
    try expectLog("5", "5", "5", 10);
    try testing.expectError(error.NotPositive, cs.logTicks(.zero, dec("1"), 10));
    try testing.expectError(error.NotPositive, cs.logTicks(dec("1"), dec("-1"), 10));
    // The limits of a Decimal.
    const all = try cs.logTicks(.{ .raw = 1 }, .{ .raw = std.math.maxInt(i128) }, 100);
    try testing.expectEqual(@as(i128, 1), all.at(0).raw);
    try testing.expectEqual(@as(u8, 12), all.places(0));
    try testing.expectEqual(std.math.pow(i128, 10, 38), all.at(all.count() - 1).raw);
    const few = try cs.logTicks(.{ .raw = 1 }, .{ .raw = std.math.maxInt(i128) }, 4);
    try testing.expectEqual(@as(u8, 0), few.places(few.count() - 1));
    try testing.expectEqual(all.at(all.count() - 1).raw, all.at(all.count() + 5).raw);
}

test "log ticks: places of each tick" {
    const t2 = try cs.logTicks(dec("0.02"), dec("500"), 10);
    try testing.expectEqual(@as(u8, 2), t2.places(0));
    try testing.expectEqual(@as(u8, 0), t2.places(t2.count() - 1));
}

test "log scale: decades at equal distances, only above zero" {
    const l: cs.Log = .{ .lo = dec("1"), .hi = dec("1000"), .from = 300, .to = 0 };
    try testing.expectApproxEqAbs(@as(f64, 300), l.pos(dec("1")).?, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 200), l.pos(dec("10")).?, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 0), l.pos(dec("1000")).?, 1e-9);
    try testing.expectEqual(@as(?f64, null), l.pos(.zero));
    try testing.expectEqual(@as(?f64, null), l.pos(dec("-1")));
    try testing.expectEqual(@as(?f64, null), (cs.Log{ .lo = .zero, .hi = dec("1"), .from = 0, .to = 1 }).pos(dec("1")));
    try testing.expectEqual(@as(f64, 0.5), (cs.Log{ .lo = dec("5"), .hi = dec("5"), .from = 0, .to = 1 }).pos(dec("5")).?);
}

test "log invert: ends exact, places, clamp and refusals" {
    const l: cs.Log = .{ .lo = dec("1"), .hi = dec("1000"), .from = 300, .to = 0 };
    try expectDecimal("1", try l.invert(300, .{}));
    try expectDecimal("10", try l.invert(200, .{}));
    try expectDecimal("1000", try l.invert(0, .{}));
    try expectDecimal("31.6227766017", try l.invert(150, .{}));
    try expectDecimal("31.62", try l.invert(150, .{ .places = 2 }));
    try expectDecimal("0.1", try l.invert(400, .{}));
    try expectDecimal("1", try l.invert(400, .{ .clamp = true }));
    try expectDecimal("1000", try l.invert(-std.math.inf(f64), .{ .clamp = true }));
    // Places round the exact ends too.
    const e: cs.Log = .{ .lo = dec("1.25"), .hi = dec("7.5"), .from = 0, .to = 1 };
    try expectDecimal("1.25", try e.invert(0, .{}));
    try expectDecimal("1.3", try e.invert(0, .{ .places = 1 }));
    try expectDecimal("7.5", try e.invert(1, .{ .places = 200 }));
    // Equal ends; a scale of no length is the geometric middle.
    try expectDecimal("5", try (cs.Log{ .lo = dec("5"), .hi = dec("5"), .from = 0, .to = 1 }).invert(9, .{}));
    try expectDecimal("10", try (cs.Log{ .lo = dec("1"), .hi = dec("100"), .from = 7, .to = 7 }).invert(9, .{}));
    try testing.expectError(error.NotFinite, l.invert(std.math.nan(f64), .{}));
    try testing.expectError(error.NotFinite, l.invert(std.math.inf(f64), .{}));
    try testing.expectError(error.Overflow, l.invert(-1e6, .{}));
    // Far enough the other way the value is below the last place.
    try expectDecimal("0", try l.invert(1e6, .{}));
    try testing.expectError(error.NotPositive, (cs.Log{ .lo = .zero, .hi = dec("1"), .from = 0, .to = 1 }).invert(0, .{}));
    try testing.expectError(error.NotPositive, (cs.Log{ .lo = dec("1"), .hi = dec("-1"), .from = 0, .to = 1 }).invert(0, .{}));
}

test "log invert: a clamped value never leaves the ends" {
    // Twelve significant digits of a position just inside round past an end of more.
    const big: cs.Log = .{ .lo = dec("1000000000000.5"), .hi = dec("1999999999999.6"), .from = 0, .to = 1 };
    try expectDecimal("1000000000000.5", try big.invert(1e-15, .{ .clamp = true }));
    try expectDecimal("1999999999999.6", try big.invert(1 - 1e-15, .{ .clamp = true }));
    try expectDecimal("1000000000000", try big.invert(1e-15, .{}));
    try expectDecimal("2000000000000", try big.invert(1 - 1e-15, .{}));
    const down: cs.Log = .{ .lo = big.hi, .hi = big.lo, .from = 0, .to = 1 };
    try expectDecimal("1000000000000.5", try down.invert(1 - 1e-15, .{ .clamp = true }));
    // And so do places asked for.
    const fine: cs.Log = .{ .lo = dec("0.001"), .hi = dec("0.994"), .from = 0, .to = 1 };
    try expectDecimal("0.001", try fine.invert(-3, .{ .clamp = true, .places = 2 }));
    try expectDecimal("0.994", try fine.invert(1, .{ .clamp = true, .places = 1 }));
    try expectDecimal("0", try fine.invert(0, .{ .places = 2 }));
}

test "log nice: whole powers of ten, exact at the ends of a Decimal" {
    var n = try cs.logNice(dec("0.0032"), dec("815"));
    try expectDecimal("0.001", n.lo);
    try expectDecimal("1000", n.hi);
    n = try cs.logNice(dec("815"), dec("0.0032"));
    try expectDecimal("1000", n.lo);
    try expectDecimal("0.001", n.hi);
    // A float logarithm of the first is that of a power of ten; it is not one.
    n = try cs.logNice(dec("999999.999999999999"), dec("1000000.000000000001"));
    try expectDecimal("100000", n.lo);
    try expectDecimal("10000000", n.hi);
    n = try cs.logNice(dec("100"), dec("100"));
    try expectDecimal("100", n.lo);
    try expectDecimal("100", n.hi);
    n = try cs.logNice(dec("5"), dec("5"));
    try expectDecimal("1", n.lo);
    try expectDecimal("10", n.hi);
    const top = std.math.pow(i128, 10, 38);
    n = try cs.logNice(.{ .raw = 1 }, .{ .raw = top });
    try testing.expectEqual(@as(i128, 1), n.lo.raw);
    try testing.expectEqual(top, n.hi.raw);
    try testing.expectError(error.Overflow, cs.logNice(.{ .raw = 1 }, .{ .raw = top + 1 }));
    try testing.expectError(error.NotPositive, cs.logNice(.zero, dec("1")));
    try testing.expectError(error.NotPositive, cs.logNice(dec("1"), dec("-2")));
}

fn vectorNumber(s: []const u8) !f64 {
    return std.fmt.parseFloat(f64, s);
}

test "invert, rounded bands, time and log ticks are those of D3 (frozen vectors)" {
    var lines = std.mem.tokenizeScalar(u8, @embedFile("d3_more_vectors.txt"), '\n');
    var kinds: [6]usize = @splat(0);
    while (lines.next()) |line| {
        errdefer std.debug.print("case: {s}\n", .{line});
        var parts = std.mem.splitScalar(u8, line[2..], ';');
        var head = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
        switch (line[0]) {
            'I' => {
                const lo = try vectorValue(head.next().?);
                const hi = try vectorValue(head.next().?);
                const from = try vectorNumber(head.next().?);
                const to = try vectorNumber(head.next().?);
                const clamp = head.next().?[0] == '1';
                const x = try vectorNumber(head.next().?);
                const d3 = try vectorNumber(parts.next().?);
                const l: cs.Linear = .{ .lo = lo, .hi = hi, .from = from, .to = to };
                const places: u8 = 4;
                const got = try l.invert(x, .{ .places = places, .clamp = clamp });
                // D3 does not round: ours is the nearest of four places.
                try testing.expectApproxEqAbs(d3, got.toFloat(), 0.5e-4 + @abs(d3) * 1e-12);
                try testing.expectEqual(@as(i128, 0), @rem(got.raw, 100_000_000));
                kinds[0] += 1;
            },
            'B' => {
                const n = try std.fmt.parseInt(usize, head.next().?, 10);
                const from = try vectorNumber(head.next().?);
                const to = try vectorNumber(head.next().?);
                const inner = try vectorNumber(head.next().?);
                const outer = try vectorNumber(head.next().?);
                const b = cs.Band.initRound(n, from, to, inner, outer, try vectorNumber(head.next().?));
                var size = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
                try testing.expectEqual(try vectorNumber(size.next().?), b.step);
                try testing.expectEqual(try vectorNumber(size.next().?), b.width);
                var starts = std.mem.tokenizeScalar(u8, parts.next() orelse "", ' ');
                var i: usize = 0;
                while (starts.next()) |v| : (i += 1) try testing.expectEqual(try vectorNumber(v), b.pos(i));
                try testing.expectEqual(n, i);
                kinds[1] += 1;
            },
            'T' => {
                const a = try std.fmt.parseInt(i64, head.next().?, 10);
                const b = try std.fmt.parseInt(i64, head.next().?, 10);
                const want = try std.fmt.parseInt(u32, head.next().?, 10);
                var expected = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
                const from = clockOf(a);
                const to = clockOf(b);
                if (try cs.clockStep(from, to, want, .second)) |step| {
                    var it = try cs.clockTicks(from, to, step);
                    while (expected.next()) |v| {
                        const d = it.next() orelse return error.TestUnexpectedResult;
                        try testing.expectEqual(try std.fmt.parseInt(i64, v, 10), (try cs.seconds(d)).trunc());
                    }
                    try testing.expectEqual(@as(?cs.Date, null), it.next());
                    kinds[2] += 1;
                } else {
                    var before: ?i64 = null;
                    while (expected.next()) |v| {
                        const s = try std.fmt.parseInt(i64, v, 10);
                        if (before) |p| try testing.expect(@abs(s - p) >= 86400);
                        before = s;
                    }
                }
            },
            'L' => {
                const lo = try vectorValue(head.next().?);
                const hi = try vectorValue(head.next().?);
                const t2 = try cs.logTicks(lo, hi, try std.fmt.parseInt(u32, head.next().?, 10));
                var expected = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
                var i: u32 = 0;
                while (expected.next()) |e| : (i += 1) {
                    try testing.expect(i < t2.count());
                    const d3 = try vectorNumber(e);
                    try testing.expectApproxEqRel(d3, try number(t2.at(i)), 1e-12);
                }
                try testing.expectEqual(t2.count(), i);
                kinds[3] += 1;
            },
            'V' => {
                const lo = try vectorValue(head.next().?);
                const hi = try vectorValue(head.next().?);
                const from = try vectorNumber(head.next().?);
                const to = try vectorNumber(head.next().?);
                const clamp = head.next().?[0] == '1';
                const x = try vectorNumber(head.next().?);
                const d3 = try vectorNumber(parts.next().?);
                const l: cs.Log = .{ .lo = lo, .hi = hi, .from = from, .to = to };
                // D3 extrapolates past what a `Decimal` holds.
                if (d3 > 1.8e26) {
                    try testing.expectError(error.Overflow, l.invert(x, .{ .clamp = clamp }));
                    kinds[4] += 1;
                    continue;
                }
                const got = try l.invert(x, .{ .clamp = clamp });
                // Twelve significant digits or twelve places.
                try testing.expectApproxEqAbs(d3, try number(got), 0.5e-12 + d3 * 1e-11);
                kinds[4] += 1;
            },
            'N' => {
                const lo = try vectorValue(head.next().?);
                const hi = try vectorValue(head.next().?);
                const n = try cs.logNice(lo, hi);
                var want = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
                try testing.expectApproxEqRel(try vectorNumber(want.next().?), try number(n.lo), 1e-12);
                try testing.expectApproxEqRel(try vectorNumber(want.next().?), try number(n.hi), 1e-12);
                kinds[5] += 1;
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try testing.expectEqual(@as(usize, 200), kinds[0]);
    try testing.expectEqual(@as(usize, 300), kinds[1]);
    try testing.expect(kinds[2] > 200);
    try testing.expectEqual(@as(usize, 400), kinds[3]);
    try testing.expectEqual(@as(usize, 200), kinds[4]);
    try testing.expectEqual(@as(usize, 200), kinds[5]);
}

fn clockOf(s: i64) cs.Date {
    var d = datefmt.epochDayToYmd(@divFloor(s, 86400));
    const rest: u32 = @intCast(@mod(s, 86400));
    d.hour = rest / 3600;
    d.minute = rest / 60 % 60;
    d.second = rest % 60;
    return d;
}

test "logTicks: ends exactly n decades apart are never left without a tick" {
    const mantissas = [_]i128{ 1, 101, 149, 223, 387, 421, 473, 486, 730, 821, 841, 999 };
    for (1..13) |n| for (mantissas) |mantissa| for (0..13) |shift| {
        var scale: i128 = 1;
        for (0..shift) |_| scale *= 10;
        var span: i128 = 1;
        for (0..n) |_| span *= 10;
        const lo: Decimal = .{ .raw = mantissa * scale * 1_000_000_000 };
        const hi: Decimal = .{ .raw = lo.raw * span };
        for (1..11) |want| {
            const got = try cs.logTicks(lo, hi, @intCast(want));
            errdefer std.debug.print("lo {d} decades {d} want {d}: {d} ticks\n", .{ lo.raw, n, want, got.count() });
            try std.testing.expect(got.count() > 0);
            // under `want` decades each power has its 2..9; else at most
            // one power of ten a decade
            try std.testing.expect(got.count() <= if (n < want) 9 * n + 1 else n + 1);
            var i: u32 = 0;
            while (i < got.count()) : (i += 1) {
                const v = got.at(i).raw;
                try std.testing.expect(v >= lo.raw and v <= hi.raw);
            }
        }
    };
}
