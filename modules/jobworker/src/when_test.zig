// SPDX-License-Identifier: MIT

//! Due times over changes of the clocks, against tables written by hand from
//! the zones' rules and against a walk over every minute; and `@every`.

const std = @import("std");
const jobqueue = @import("jobqueue");
const tz = @import("tz");
const when = @import("when.zig");
const testing = std.testing;
const Rule = when.Rule;
const TimeZone = when.TimeZone;

const s_ns: i64 = std.time.ns_per_s;

/// Seconds since the epoch of a UTC date and time.
fn utc(y: i64, mo: u8, d: u8, h: u8, mi: u8) i64 {
    const yy = if (mo <= 2) y - 1 else y;
    const era = @divFloor(yy, 400);
    const yoe = yy - era * 400;
    const mp: i64 = if (mo > 2) mo - 3 else mo + 9;
    const doy = @divFloor(153 * mp + 2, 5) + d - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return ((era * 146097 + doe - 719468) * 24 + h) * 3600 + @as(i64, mi) * 60;
}

fn named(comptime name: []const u8) TimeZone {
    return .{ .named = comptime tz.find(name).? };
}

/// The due times after `from` one after another are exactly `want` (UTC s).
fn expectDues(zone: TimeZone, expr: []const u8, from: i64, want: []const i64) !void {
    const rule = try Rule.parse(expr);
    var t = from * s_ns;
    for (want) |w| {
        t = rule.next(zone, 0, t).?;
        testing.expectEqual(w * s_ns, t) catch |err| {
            std.debug.print("expression '{s}', expected {d}, found {d}\n", .{ expr, w, @divFloor(t, s_ns) });
            return err;
        };
    }
}

test "spring and autumn in Prague: a time of day once, a repeating entry in every real hour" {
    const z = named("Europe/Prague");
    // 2026-03-29 02:00 CET becomes 03:00 CEST at 01:00 UTC.
    try expectDues(z, "30 2 * * *", utc(2026, 3, 27, 12, 0), &.{
        utc(2026, 3, 28, 1, 30), utc(2026, 3, 29, 1, 0), utc(2026, 3, 30, 0, 30),
    });
    // A time that is skipped and one the jump lands on are one due time.
    try expectDues(z, "0 2,3 * * *", utc(2026, 3, 28, 12, 0), &.{ utc(2026, 3, 29, 1, 0), utc(2026, 3, 30, 0, 0) });
    try expectDues(z, "0,30 2 * * *", utc(2026, 3, 28, 12, 0), &.{ utc(2026, 3, 29, 1, 0), utc(2026, 3, 30, 0, 0) });
    try expectDues(z, "0 * * * *", utc(2026, 3, 28, 23, 0), &.{
        utc(2026, 3, 29, 0, 0), utc(2026, 3, 29, 1, 0), utc(2026, 3, 29, 2, 0),
    });
    try expectDues(z, "30 2 * * *", utc(2026, 3, 29, 1, 0), &.{utc(2026, 3, 30, 0, 30)});
    // 2026-10-25 03:00 CEST becomes 02:00 CET at 01:00 UTC.
    try expectDues(z, "30 2 * * *", utc(2026, 10, 24, 12, 0), &.{ utc(2026, 10, 25, 0, 30), utc(2026, 10, 26, 1, 30) });
    // Also when asked from between the two passes, or from inside the second.
    try expectDues(z, "30 2 * * *", utc(2026, 10, 25, 0, 30), &.{utc(2026, 10, 26, 1, 30)});
    try expectDues(z, "30 2 * * *", utc(2026, 10, 25, 1, 10), &.{utc(2026, 10, 26, 1, 30)});
    try expectDues(z, "0 * * * *", utc(2026, 10, 24, 22, 0), &.{
        utc(2026, 10, 24, 23, 0), utc(2026, 10, 25, 0, 0), utc(2026, 10, 25, 1, 0), utc(2026, 10, 25, 2, 0),
    });
    try expectDues(z, "*/30 * * * *", utc(2026, 10, 25, 0, 0), &.{
        utc(2026, 10, 25, 0, 30), utc(2026, 10, 25, 1, 0), utc(2026, 10, 25, 1, 30), utc(2026, 10, 25, 2, 0),
    });
    // Past the zone table: the footer rule. 2050-03-27 01:00 UTC.
    try expectDues(z, "30 2 * * *", utc(2050, 3, 26, 12, 0), &.{ utc(2050, 3, 27, 1, 0), utc(2050, 3, 28, 0, 30) });
}

test "New York and Lord Howe with its half hour" {
    const ny = named("America/New_York");
    // 2026-03-08 07:00 UTC forward, 2026-11-01 06:00 UTC back.
    try expectDues(ny, "30 2 * * *", utc(2026, 3, 7, 12, 0), &.{ utc(2026, 3, 8, 7, 0), utc(2026, 3, 9, 6, 30) });
    try expectDues(ny, "30 1 * * *", utc(2026, 10, 31, 12, 0), &.{ utc(2026, 11, 1, 5, 30), utc(2026, 11, 2, 6, 30) });
    const lh = named("Australia/Lord_Howe");
    // 2026-04-04 15:00 UTC: 02:00 (+11) back to 01:30 (+10:30).
    try expectDues(lh, "45 1 * * *", utc(2026, 4, 4, 0, 0), &.{ utc(2026, 4, 4, 14, 45), utc(2026, 4, 5, 15, 15) });
    try expectDues(lh, "45 * * * *", utc(2026, 4, 4, 14, 0), &.{
        utc(2026, 4, 4, 14, 45), utc(2026, 4, 4, 15, 15), utc(2026, 4, 4, 16, 15),
    });
    // 2026-10-03 15:30 UTC: 02:00 (+10:30) forward to 02:30 (+11).
    try expectDues(lh, "15 2 * * *", utc(2026, 10, 3, 0, 0), &.{ utc(2026, 10, 3, 15, 30), utc(2026, 10, 4, 15, 15) });
}

test "a day that does not exist: Apia has no 2011-12-30" {
    const z = named("Pacific/Apia");
    // 2011-12-29 24:00 (-10) becomes 2011-12-31 00:00 (+14) at 2011-12-30 10:00 UTC.
    try expectDues(z, "30 2 * * *", utc(2011, 12, 29, 0, 0), &.{
        utc(2011, 12, 29, 12, 30), utc(2011, 12, 30, 10, 0), utc(2011, 12, 30, 12, 30), utc(2011, 12, 31, 12, 30),
    });
    // The yearly job of that day runs, and once.
    try expectDues(z, "0 12 30 12 *", utc(2011, 1, 1, 0, 0), &.{ utc(2011, 12, 30, 10, 0), utc(2012, 12, 29, 22, 0) });
    // A repeating entry has nothing to make up.
    try expectDues(z, "0 * * * *", utc(2011, 12, 30, 9, 0), &.{ utc(2011, 12, 30, 10, 0), utc(2011, 12, 30, 11, 0) });
}

test "which expressions repeat through the day" {
    const yes = [_][]const u8{ "* * * * *", "*/15 2 * * *", "0 * * * *", "0 */2 * * *", "? 3 * * *", "@hourly", "@HOURLY" };
    const no = [_][]const u8{ "30 2 * * *", "0-59 0-23 * * *", "0,30 1 * * *", "0 0-23 * * *", "@daily", "@weekly", "@yearly", "@monthly" };
    for (yes) |e| try testing.expect((try Rule.parse(e)).cron.repeating);
    for (no) |e| try testing.expect(!(try Rule.parse(e)).cron.repeating);
}

/// The calendar test of a wall-clock minute, written apart from `Cron.next`.
fn matches(c: jobqueue.Cron, wall: i64) bool {
    const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(wall) };
    const day = es.getEpochDay();
    const md = day.calculateYearDay().calculateMonthDay();
    const dom = c.dom & (@as(u32, 1) << (md.day_index + 1)) != 0;
    const dow = c.dow & (@as(u8, 1) << @as(u3, @intCast((day.day + 4) % 7))) != 0;
    const secs = es.getDaySeconds();
    return c.months & (@as(u16, 1) << md.month.numeric()) != 0 and
        (if (c.dom_star or c.dow_star) dom and dow else dom or dow) and
        c.hours & (@as(u32, 1) << secs.getHoursIntoDay()) != 0 and
        c.minutes & (@as(u64, 1) << secs.getMinutesIntoHour()) != 0;
}

test "model: next and latest against a walk over every minute around changes of the clocks" {
    const Window = struct { zone: TimeZone, from: i64, days: i64 };
    const windows = [_]Window{
        .{ .zone = named("Europe/Prague"), .from = utc(2026, 3, 27, 0, 0), .days = 5 },
        .{ .zone = named("Europe/Prague"), .from = utc(2026, 10, 23, 0, 0), .days = 5 },
        .{ .zone = named("Europe/Prague"), .from = utc(2045, 10, 27, 0, 0), .days = 5 },
        .{ .zone = named("America/New_York"), .from = utc(2026, 3, 6, 0, 0), .days = 5 },
        .{ .zone = named("America/New_York"), .from = utc(2026, 10, 30, 0, 0), .days = 5 },
        .{ .zone = named("Australia/Lord_Howe"), .from = utc(2026, 4, 2, 0, 0), .days = 5 },
        .{ .zone = named("Australia/Lord_Howe"), .from = utc(2026, 10, 1, 0, 0), .days = 5 },
        // Changes at midnight.
        .{ .zone = named("America/Santiago"), .from = utc(2026, 4, 2, 0, 0), .days = 6 },
        .{ .zone = named("America/Santiago"), .from = utc(2026, 9, 3, 0, 0), .days = 6 },
        .{ .zone = named("Pacific/Apia"), .from = utc(2011, 12, 27, 0, 0), .days = 7 },
    };
    const exprs = [_][]const u8{
        "* * * * *",    "*/15 * * * *", "0 * * * *",    "30 2 * * *",  "0 2 * * *",
        "30 1 * * *",   "45 1 * * *",   "0 3 * * *",    "0 0 * * *",   "30 0 * * *",
        "59 23 * * *",  "0,30 2 * * *", "*/15 2 * * *", "* 1 * * *",   "0 */2 * * *",
        "15 2,3 * * *", "0 0-23 * * *", "0 12 30 12 *", "0 0 * * SUN", "@daily",
    };
    var prng: std.Random.DefaultPrng = .init(11);
    const r = prng.random();
    var total: usize = 0;
    var jumps: usize = 0;
    var repeats: usize = 0;
    for (windows) |w| for (exprs) |x| {
        const rule = try Rule.parse(x);
        const c = rule.cron;
        const z = w.zone.named;
        var want: std.ArrayList(i64) = .empty;
        defer want.deinit(testing.allocator);
        const end = w.from + w.days * 86400;
        // Three days before the window only to learn which walls were shown.
        var u = w.from - 3 * 86400;
        var prev: i64 = tz.offsetAt(z, u - 60).off;
        var shown: i64 = u - 60 + prev;
        while (u <= end) : (u += 60) {
            const off: i64 = tz.offsetAt(z, u).off;
            const wall = u + off;
            var due = matches(c.cron, wall) and (c.repeating or wall > shown);
            if (!c.repeating and matches(c.cron, wall) and wall <= shown and u > w.from) repeats += 1;
            if (!c.repeating and off > prev) {
                var m = u + prev;
                while (m < wall) : (m += 60) if (matches(c.cron, m)) {
                    due = true;
                    jumps += 1;
                    break;
                };
            }
            if (due and u > w.from) try want.append(testing.allocator, u * s_ns);
            shown = @max(shown, wall);
            prev = off;
        }
        var t = w.from * s_ns;
        for (want.items) |d| {
            t = rule.next(w.zone, 0, t).?;
            testing.expectEqual(d, t) catch |err| {
                std.debug.print("'{s}' in {s}: walk {d}, next {d}\n", .{ x, z.name, @divFloor(d, s_ns), @divFloor(t, s_ns) });
                return err;
            };
        }
        const after_last = rule.next(w.zone, 0, t);
        try testing.expect(after_last == null or after_last.? > end * s_ns);
        total += want.items.len;
        // From any instant, and the latest one in any gap.
        for (0..40) |_| {
            const a = r.intRangeLessThan(i64, w.from * s_ns, end * s_ns);
            const b = r.intRangeAtMost(i64, a, end * s_ns);
            var first: ?i64 = null;
            var last: ?i64 = null;
            for (want.items) |d| {
                if (d <= a) continue;
                if (first == null) first = d;
                if (d <= b) last = d;
            }
            const got = rule.next(w.zone, 0, a);
            if (first) |f| try testing.expectEqual(f, got.?) else try testing.expect(got == null or got.? > end * s_ns);
            try testing.expectEqual(last, rule.latest(w.zone, 0, a, b));
        }
    };
    // The walk met what it is there for.
    try testing.expect(total > 20_000);
    try testing.expect(jumps > 20);
    try testing.expect(repeats > 10);
}

test "latest by bisection is what a walk of next finds, also over years" {
    const exprs = [_][]const u8{ "0 3 * * *", "15 14 1 * *", "0 0 * 1 *", "5 4 * * MON", "0 0 29 2 *", "30 2 * * *", "0 12 13 * FRI" };
    const zones = [_]TimeZone{ .utc, .{ .offset = -45 * 60 }, named("Europe/Prague"), named("Australia/Lord_Howe") };
    var prng: std.Random.DefaultPrng = .init(7);
    const r = prng.random();
    var found: usize = 0;
    for (exprs) |x| for (zones) |z| for (0..12) |i| {
        const rule = try Rule.parse(x);
        const span: i64 = r.intRangeAtMost(i64, 0, if (i % 2 == 0) 3 * 86400 else 900 * 86400) * s_ns;
        const from = 1_700_000_000 * s_ns + r.intRangeAtMost(i64, 0, 400 * 86400 * s_ns);
        var want: ?i64 = null;
        var t = from;
        while (rule.next(z, 0, t)) |n| {
            if (n > from + span) break;
            try testing.expect(n > t);
            t = n;
            want = n;
        }
        try testing.expectEqual(want, rule.latest(z, 0, from, from + span));
        found += @intFromBool(want != null);
    };
    try testing.expect(found > 150);
}

test "@every: the text, and a grid from its anchor" {
    const ok = [_]struct { []const u8, i64 }{
        .{ "@every 1s", 1 },          .{ "@every 90m", 5400 },
        .{ "@every 1h30m10s", 5410 }, .{ " @EVERY\t2h ", 7200 },
        .{ "@every 0h1s", 1 },        .{ "@every 1000000h", when.max_every_s },
    };
    for (ok) |c| try testing.expectEqual(c[1] * s_ns, (try Rule.parse(c[0])).every);
    const bad = [_][]const u8{
        "@every",             "@every ",     "@every 0s",       "@every 1",     "@every s",
        "@every 1m1h",        "@every 1h1h", "@every 1.5h",     "@every 1d",    "@every -1s",
        "@every 1ms",         "@every1s",    "@every 1000001h", "@every 1h 1m", "@every 99999999999999999999s",
        "@every 3600000001s",
    };
    for (bad) |e| try testing.expectError(error.InvalidCron, Rule.parse(e));

    const rule = try Rule.parse("@every 10s");
    const a = 1_000 * s_ns + 7;
    try testing.expectEqual(a + 10 * s_ns, rule.next(.utc, a, a).?);
    try testing.expectEqual(a + 10 * s_ns, rule.next(.utc, a, a + 10 * s_ns - 1).?);
    try testing.expectEqual(a + 20 * s_ns, rule.next(.utc, a, a + 10 * s_ns).?);
    // Behind the anchor (a clock set back) the grid goes on backwards.
    try testing.expectEqual(a - 10 * s_ns, rule.next(.utc, a, a - 15 * s_ns).?);
    try testing.expectEqual(@as(?i64, a + 30 * s_ns), rule.latest(.utc, a, a, a + 39 * s_ns));
    try testing.expectEqual(@as(?i64, a + 30 * s_ns), rule.latest(.utc, a, a + 30 * s_ns - 1, a + 30 * s_ns));
    try testing.expectEqual(@as(?i64, null), rule.latest(.utc, a, a + 30 * s_ns, a + 39 * s_ns));
    try testing.expectEqual(@as(?i64, null), rule.next(.utc, a, std.math.maxInt(i64) - 1));
}

/// UTC seconds of the next `n` due times of a six-field expression.
fn expectSecondDues(zone: TimeZone, expr: []const u8, from: i64, want: []const i64) !void {
    const rule = try Rule.parseSeconds(expr);
    var t = from * s_ns;
    for (want) |w| {
        t = rule.next(zone, 0, t).?;
        testing.expectEqual(w * s_ns, t) catch |err| {
            std.debug.print("expression '{s}', expected {d}, found {d}\n", .{ expr, w, @divFloor(t, s_ns) });
            return err;
        };
    }
}

test "seconds: six fields, the syntax of the minute field, aliases at second 0" {
    const noon = utc(2026, 5, 1, 12, 0);
    try expectSecondDues(.utc, "*/20 * * * * *", noon, &.{ noon + 20, noon + 40, noon + 60, noon + 80 });
    try expectSecondDues(.utc, "5,30-31 2 * * * *", noon, &.{ noon + 125, noon + 150, noon + 151, noon + 3600 + 125 });
    try expectSecondDues(.utc, "59 59 23 31 12 *", noon, &.{ utc(2027, 1, 1, 0, 0) - 1, utc(2028, 1, 1, 0, 0) - 1 });
    try expectSecondDues(.utc, " ?\t* * * * * ", noon, &.{ noon + 1, noon + 2 });
    try expectSecondDues(.utc, "@hourly", noon, &.{noon + 3600});
    // From inside a second, from the last second of a minute, and before 1970.
    const rule = try Rule.parseSeconds("10 * * * * *");
    try testing.expectEqual(@as(?i64, (noon + 10) * s_ns), rule.next(.utc, 0, (noon + 9) * s_ns + 999_999_999));
    try testing.expectEqual(@as(?i64, (noon + 70) * s_ns), rule.next(.utc, 0, (noon + 10) * s_ns));
    try testing.expectEqual(@as(?i64, (noon + 70) * s_ns), rule.next(.utc, 0, (noon + 59) * s_ns));
    try testing.expectEqual(@as(?i64, 10 * s_ns), rule.next(.utc, 0, -1));
    try testing.expectEqual(@as(?i64, null), rule.next(.utc, 0, std.math.maxInt(i64) - 1));
    // An offset moves the wall clock.
    try expectSecondDues(.{ .offset = -90 }, "0 0 12 * * *", noon, &.{noon + 90});
    try testing.expectEqual(@as(?i64, (noon + 70) * s_ns), rule.latest(.utc, 0, noon * s_ns, (noon + 100) * s_ns));
    try testing.expectEqual((try Rule.parse("@every 90s")).every, (try Rule.parseSeconds("@every 90s")).every);
    // The star test reads the hour and minute fields, not the seconds.
    try testing.expect(!(try Rule.parseSeconds("* 30 2 * * *")).cron.repeating);
    try testing.expect((try Rule.parseSeconds("0 * 2 * * *")).cron.repeating);
    var long: [600]u8 = undefined;
    for (&long, 0..) |*c, i| c.* = if (i % 2 == 0) '1' else ',';
    var w: std.Io.Writer = .fixed(&long);
    w.end = 591;
    try w.writeAll(" * * * *");
    for ([_][]const u8{ "", "0", "* * * * *", "* * * * * * *", "60 * * * * *", "x * * * * *", "0 @daily", "0 0 0 31 2 *", &long }) |e|
        try testing.expectError(error.InvalidCron, Rule.parseSeconds(e));
    try testing.expectError(error.InvalidCron, Rule.parse("0 * * * * *"));
}

test "seconds: the rules of a change of the clocks hold" {
    const z = named("Europe/Prague");
    // 02:00 CET becomes 03:00 CEST at 01:00 UTC: a skipped time runs once, at
    // the jump, however many of its seconds match.
    try expectSecondDues(z, "15,45 30 2 * * *", utc(2026, 3, 28, 12, 0), &.{ utc(2026, 3, 29, 1, 0), utc(2026, 3, 30, 0, 30) + 15 });
    // 03:00 CEST becomes 02:00 CET at 01:00 UTC: a time of day once, at its
    // first pass; a repeating entry in both.
    try expectSecondDues(z, "15,45 30 2 * * *", utc(2026, 10, 24, 12, 0), &.{
        utc(2026, 10, 25, 0, 30) + 15, utc(2026, 10, 25, 0, 30) + 45, utc(2026, 10, 26, 1, 30) + 15,
    });
    try expectSecondDues(z, "59 59 * * * *", utc(2026, 10, 25, 0, 0), &.{
        utc(2026, 10, 25, 1, 0) - 1, utc(2026, 10, 25, 2, 0) - 1, utc(2026, 10, 25, 3, 0) - 1,
    });
}

test "seconds: next agrees with a walk over every second around a change" {
    const z = named("Europe/Prague");
    for ([_]i64{ utc(2026, 3, 29, 0, 0), utc(2026, 10, 25, 0, 0) }) |mid| {
        for ([_][]const u8{ "*/7 * * * * *", "30 59 1,2 * * *", "0,59 0,59 2,3 * * *", "13 */17 * * * *" }) |x| {
            const rule = try Rule.parseSeconds(x);
            const c = rule.cron;
            var t = (mid - 3600) * s_ns;
            var shown: i64 = mid - 7200 + tz.offsetAt(z.named, mid - 7200).off;
            var prev: i64 = tz.offsetAt(z.named, mid - 7200).off;
            var u = mid - 7199;
            while (u <= mid + 3 * 3600) : (u += 1) {
                const off: i64 = tz.offsetAt(z.named, u).off;
                const wall = u + off;
                const hit = struct {
                    fn of(cr: jobqueue.Cron, secs: u64, at: i64) bool {
                        return matches(cr, at) and secs & (@as(u64, 1) << @intCast(@mod(at, 60))) != 0;
                    }
                }.of;
                var due = hit(c.cron, c.seconds, wall) and (c.repeating or wall > shown);
                if (!c.repeating and off > prev) {
                    var m = u + prev;
                    while (m < wall) : (m += 1) due = due or hit(c.cron, c.seconds, m);
                }
                if (due and u > mid - 3600) {
                    t = rule.next(z, 0, t).?;
                    try testing.expectEqual(u * s_ns, t);
                }
                shown = @max(shown, wall);
                prev = off;
            }
            try testing.expect(rule.next(z, 0, t).? > (mid + 3 * 3600) * s_ns);
        }
    }
}
