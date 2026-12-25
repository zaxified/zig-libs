// SPDX-License-Identifier: MIT
//! Tests for the week-of-year, time-of-day and date-time code of `locale.zig`
//! that a delta mutation run (2026-12-18) found unobserved. Expected values:
//! CLDR / Babel 2.17 patterns (cs `H:mm`, en `h:mm a`, fr_CA `HH 'h' mm`,
//! zh_Hant_TW `Bh:mm` with `midnight` at 0 and `night1` 0..5 h), RFC 3339 for
//! the ISO forms, and the contracts the doc comments state.

const std = @import("std");
const dt = @import("root.zig");
const testing = std.testing;

fn loc(name: []const u8) dt.LocaleDates {
    return dt.localeDates(name).?;
}

fn isErr(r: anytype) bool {
    return if (r) |_| false else |_| true;
}

fn expectTime(p: dt.DateParts, h: u32, m: u32, s: u32, ns: u32) !void {
    try testing.expectEqual(h, p.hour);
    try testing.expectEqual(m, p.minute);
    try testing.expectEqual(s, p.second);
    try testing.expectEqual(ns, p.nanosecond);
}

test "weekOfYear: min_days above 7 means 7, so a Jan 1 on the first weekday is week 1" {
    // 2024-01-01 is a Monday: its Monday week holds 7 days of 2024
    const p: dt.DateParts = .{ .year = 2024, .month = 1, .day = 1 };
    const want: dt.IsoWeek = .{ .year = 2024, .week = 1 };
    try testing.expectEqual(want, dt.weekOfYear(p, .mon, 7));
    try testing.expectEqual(want, dt.weekOfYear(p, .mon, 8));
    try testing.expectEqual(want, dt.weekOfYear(p, .mon, 99));
}

fn chk(l: dt.LocaleDates, what: u32, ok: bool) !void {
    if (!ok) {
        std.debug.print("{s}: check {d}\n", .{ l.name(), what });
        return error.TestUnexpectedResult;
    }
}

test "week and time tables: the bounds the partial-text code relies on" {
    var i: usize = 0;
    while (i < dt.localeCount()) : (i += 1) {
        const l = loc(dt.localeNameAt(i));
        // hourCycle reads the short pattern; the medium one agrees everywhere
        const hs = hasField(l.timePattern(.short), 'h');
        try chk(l, 90, hs == (hasField(l.timePattern(.medium), 'h')));
        try chk(l, 90, hs == (l.hourCycle() == .h12));
        for ([_]dt.TimeStyle{ .short, .medium }) |st| {
            for (l.timePattern(st)) |c| try chk(l, 1, !std.ascii.isDigit(c));
        }
        // the glue's order of time and date is one per locale
        try chk(l, 91, timeFirst(l.dateTimeGlue(.short)) == timeFirst(l.dateTimeGlue(.medium)));
        if (timeFirst(l.dateTimeGlue(.short))) {
            for (l.dateTimeGlue(.short)) |c| try chk(l, 2, std.mem.findScalar(u8, "{01} '", c) != null);
        }
        // nothing but ASCII follows the glue's last placeholder (a trailing glue word would need
        // multi-byte trimming)
        for ([_]dt.TimeStyle{ .short, .medium }) |st| {
            const g = l.dateTimeGlue(st);
            const end = (std.mem.findLast(u8, g, "}") orelse 0) + 1;
            for (g[@min(end, g.len)..]) |c| try chk(l, 92, c < 0x80);
        }
        // names stay below the lengths the partial-text search copes with
        try chk(l, 3, l.dayPeriodName(false).len <= 31 and l.dayPeriodName(true).len <= 31);
        for ([_]dt.NameContext{ .format, .standalone }) |ctx| {
            for ([_]dt.NameWidth{ .wide, .abbreviated }) |w| {
                var k: u32 = 1;
                while (k <= 12) : (k += 1) {
                    const nm = l.monthName(k, w, ctx).?;
                    // a name longer than 64 bytes (osa), typed 64 bytes deep, is still being typed
                    if (nm.len > 64 and nm[64] & 0xC0 != 0x80) {
                        try chk(l, 4, dt.isPartialLocale(nm[0..64], l, .{}));
                    }
                }
            }
        }
        // no day period name starts another one (but see ak below), so the first that fits is the longest
        var periods: [26][]const u8 = undefined;
        periods[0] = l.dayPeriodName(false);
        periods[1] = l.dayPeriodName(true);
        for (periods[2..], 0..) |*p, h| p.* = l.flexDayPeriodName(@intCast(h), 1, 0) orelse periods[0];
        for (periods) |a| {
            // ak's `AN` / `ANW` (CLDR 49) is the one pair; `periodAt` takes the longest
            for (periods) |b| try chk(l, 5, a.len == b.len or !std.ascii.startsWithIgnoreCase(a, b) or
                (std.mem.eql(u8, a, "ANW") and std.mem.eql(u8, b, "AN")));
        }
        // a quoted h, m, s or H stands between no `:` or `.` and the outermost number field
        for ([_]dt.TimeStyle{ .short, .medium }) |st| {
            const pat = l.timePattern(st);
            const real = fieldSpan(pat, false);
            const any = fieldSpan(pat, true);
            try chk(l, 6, dots(pat[0..real[0]]) == dots(pat[0..any[0]]) and dots(pat[real[1]..]) == dots(pat[any[1]..]));
        }
        // a flexible day period never holds a time and the time 12 hours later
        var minute: u32 = 0;
        while (minute < 1440) : (minute += 1) {
            const a = l.flexDayPeriodName(minute / 60, minute % 60, 0) orelse continue;
            try chk(l, 7, a.len <= 31);
            const b = l.flexDayPeriodName((minute / 60 + 12) % 24, minute % 60, 0) orelse continue;
            try chk(l, 8, !std.mem.eql(u8, a, b));
        }
    }
}

fn hasField(pat: []const u8, c: u8) bool {
    var quoted = false;
    for (pat) |x| {
        if (x == '\'') quoted = !quoted else if (!quoted and x == c) return true;
    }
    return false;
}

/// Where the first and past where the last h, m, s or H of `pat` is, quoted ones counted or not.
fn fieldSpan(pat: []const u8, with_quoted: bool) [2]usize {
    var quoted = false;
    var first: ?usize = null;
    var end: usize = 0;
    for (pat, 0..) |c, i| {
        if (c == '\'') quoted = !quoted;
        if ((quoted and !with_quoted) or std.mem.findScalar(u8, "Hhms", c) == null) continue;
        if (first == null) first = i;
        end = i + 1;
    }
    return .{ first orelse 0, end };
}

fn dots(t: []const u8) usize {
    return std.mem.countScalar(u8, t, ':') + std.mem.countScalar(u8, t, '.');
}

fn timeFirst(g: []const u8) bool {
    const a = std.mem.find(u8, g, "{0}") orelse return false;
    const b = std.mem.find(u8, g, "{1}") orelse return false;
    return a < b;
}

test "hourCycle: a quoted h is text (fr_CA HH 'h' mm counts 24 hours)" {
    try testing.expectEqual(dt.HourCycle.h23, loc("fr_CA").hourCycle());
    try testing.expectEqual(dt.HourCycle.h12, loc("en").hourCycle());
}

test "parseTimeLocale: more digits than a field has is a shape error, not a range error" {
    const cs = loc("cs");
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale("123", cs));
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale("14:123", cs));
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale("14:30:123", cs));
}

test "parseTimeLocale: fractions of a second" {
    const cs = loc("cs");
    // ISO 8601 allows a comma as the decimal sign
    try expectTime(try dt.parseTimeLocale("14:30:05,25", cs), 14, 30, 5, 250_000_000);
    try expectTime(try dt.parseTimeLocale("14:30:05.123456789", cs), 14, 30, 5, 123_456_789);
    // nanoseconds are the finest resolution: a tenth digit is refused
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale("14:30:05.1234567890", cs));
    // a point with no digit after it is not a fraction, and the AM/PM name does not follow it
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale("2:30:05.PM", loc("en")));
}

test "parseTimeLocale: day periods" {
    const en = loc("en");
    try expectTime(try dt.parseTimeLocale("2:30 PM", en), 14, 30, 0, 0);
    try expectTime(try dt.parseTimeLocale("PM 2:30", en), 14, 30, 0, 0);
    // one day period only
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale("AM 2:30 PM", en));
    // spaces and no-break spaces after the name are separators
    try expectTime(try dt.parseTimeLocale("2:30 PM\u{A0}", en), 14, 30, 0, 0);
    try expectTime(try dt.parseTimeLocale("2:30 PM\u{202F}", en), 14, 30, 0, 0);
}

test "parseTimeLocale: a flexible day period names the whole time, seconds included (zh_Hant_TW)" {
    const tw = loc("zh_Hant_TW");
    try expectTime(try dt.parseTimeLocale("午夜12:00:00", tw), 0, 0, 0, 0);
    // midnight is the instant 00:00:00 alone
    try testing.expectError(error.InvalidTime, dt.parseTimeLocale("午夜12:00:01", tw));
    try testing.expectError(error.InvalidTime, dt.parseTimeLocale("午夜12:00:30", tw));
    // night1 ends before 05:00 (CLDR `before`)
    try testing.expectError(error.InvalidTime, dt.parseTimeLocale("凌晨5:00", tw));
    try expectTime(try dt.parseTimeLocale("凌晨4:59", tw), 4, 59, 0, 0);
}

test "parseTimeLocale: ':' separates in every locale, spaces and marks pass" {
    // fr_CA's own pattern has no ':' (HH 'h' mm), `14:30` still reads
    try expectTime(try dt.parseTimeLocale("14:30", loc("fr_CA")), 14, 30, 0, 0);
    const cs = loc("cs");
    for ([_][]const u8{ " ", "\t", "\u{A0}", "\u{202F}", "\u{2009}", "\u{200E}", "\u{200F}", "\u{61C}" }) |sp| {
        var buf: [32]u8 = undefined;
        const text = try std.fmt.bufPrint(&buf, "14:{s}30", .{sp});
        try expectTime(try dt.parseTimeLocale(text, cs), 14, 30, 0, 0);
    }
    // two points are not one separator
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale("14..30", cs));
}

test "parseTimeLocale: ':' or '.' outside the patterns' own text is refused" {
    const cs = loc("cs");
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale(":14:30", cs));
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale("14:30:", cs));
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale("14:30:05:", cs));
    try testing.expectError(error.InvalidFormat, dt.parseTimeLocale(":2:30 PM", loc("en")));
}

test "parseDateTimeLocale: length limit, error kinds, split characters" {
    const cs = loc("cs");
    var buf: [300]u8 = undefined;
    @memset(&buf, ' ');
    @memcpy(buf[0..11], "5. 12. 2026");
    @memcpy(buf[251..256], "14:30");
    const d = try dt.parseDateTimeLocale(buf[0..256], cs, .{});
    try testing.expectEqual(@as(u32, 12), d.month);
    try expectTime(d, 14, 30, 0, 0);
    @memcpy(buf[252..257], "14:30");
    buf[251] = ' ';
    try testing.expectError(error.InvalidFormat, dt.parseDateTimeLocale(buf[0..257], cs, .{}));

    // a date and a time out of range, no date at all
    try testing.expectError(error.InvalidTime, dt.parseDateTimeLocale("5. 12. 2026 25:00", cs, .{}));
    try testing.expectError(error.InvalidFormat, dt.parseDateTimeLocale("foo 14:30", cs, .{}));
    // braces and quotes are not glue text
    try testing.expect(isErr(dt.parseDateTimeLocale("5. 12. 2026 {14:30}", cs, .{})));
    try testing.expect(isErr(dt.parseDateTimeLocale("17/12/2026 '14:30", loc("co"), .{})));

    // the time starts after a tab, a comma, a no-break space, a narrow one, an Arabic comma
    for ([_][]const u8{ "\t", "\u{A0}", "\u{202F}" }) |sep| {
        var b2: [64]u8 = undefined;
        const text = try std.fmt.bufPrint(&b2, "5. 12. 2026{s}14:30", .{sep});
        const p = try dt.parseDateTimeLocale(text, cs, .{});
        try testing.expectEqual(@as(u32, 5), p.day);
        try expectTime(p, 14, 30, 0, 0);
    }
    const en = try dt.parseDateTimeLocale("Dec 5, 2026,1:45 PM", loc("en"), .{});
    try testing.expectEqual(@as(u32, 12), en.month);
    try expectTime(en, 13, 45, 0, 0);
    const ar = try dt.parseDateTimeLocale("17/12/2026\u{60C}14:30", loc("ar"), .{});
    try testing.expectEqual(@as(u32, 17), ar.day);
    try expectTime(ar, 14, 30, 0, 0);
}

test "parseDateTimeLocale: ISO date-time, zone designators and offsets (RFC 3339)" {
    const cs = loc("cs");
    const z = try dt.parseDateTimeLocale("2026-12-17T14:30:00z", cs, .{});
    try testing.expectEqual(@as(?i32, 0), z.off_min);
    try testing.expectEqual(@as(?i32, 630), (try dt.parseDateTimeLocale("2026-12-17T14:30:00+1030", cs, .{})).off_min);
    try testing.expectEqual(@as(?i32, 630), (try dt.parseDateTimeLocale("2026-12-17T14:30:00+10:30", cs, .{})).off_min);
    try testing.expectEqual(@as(?i32, -630), (try dt.parseDateTimeLocale("2026-12-17 14:30:00-1030", cs, .{})).off_min);
    try testing.expectEqual(@as(?i32, 60), (try dt.parseDateTimeLocale("2026-12-17 14:30:00+01", cs, .{})).off_min);
    for ([_][]const u8{ "+ab", "+abcd", "+12345", "+ab:30", "+12:ab", "+24:00", "+01:60", "+2400" }) |off| {
        var buf: [48]u8 = undefined;
        const text = try std.fmt.bufPrint(&buf, "2026-12-17T14:30:00{s}", .{off});
        try testing.expect(isErr(dt.parseDateTimeLocale(text, cs, .{})));
    }
}

test "parseLocale: ISO shape is exact, a date that is not one is not read as ISO" {
    const cs = loc("cs");
    for ([_][]const u8{ "2026/12-17", "2026-13-01", "2026-00-17", "2026-02-29" }) |bad| {
        try testing.expect(isErr(dt.parseLocale(bad, cs, .{})));
    }
}

test "isPartial*: the limit, typed names and ISO prefixes" {
    const cs = loc("cs");
    var buf: [200]u8 = undefined;
    // max_partial bytes are searched, one more is partial only when it parses
    @memset(&buf, ' ');
    @memcpy(buf[0..3], "14:");
    try testing.expect(dt.isPartialTimeLocale(buf[0..dt.max_partial_locale], cs));
    try testing.expect(!dt.isPartialTimeLocale(buf[0 .. dt.max_partial_locale + 1], cs));
    @memset(&buf, ' ');
    @memcpy(buf[0..6], "5. 12.");
    try testing.expect(dt.isPartialLocale(buf[0..dt.max_partial_locale], cs, .{}));
    try testing.expect(!dt.isPartialLocale(buf[0 .. dt.max_partial_locale + 1], cs, .{}));
    @memset(&buf, ' ');
    @memcpy(buf[0..11], "5. 12. 2026");
    @memcpy(buf[dt.max_partial_locale - 3 .. dt.max_partial_locale], "14:");
    try testing.expect(dt.isPartialDateTimeLocale(buf[0..dt.max_partial_locale], cs, .{}));
    try testing.expect(!dt.isPartialDateTimeLocale(buf[0 .. dt.max_partial_locale + 1], cs, .{}));

    // the era name being typed
    try testing.expect(dt.isPartialLocale("Dec 5, 2026 B", loc("en"), .{}));
    // text that begins no name is not partial
    try testing.expect(!dt.isPartialLocale("5. xyz", cs, .{}));
    // only a space, comma or `T` ends an ISO date; the time after it must be partial too
    try testing.expect(!dt.isPartialDateTimeLocale("2026-12-17X1", cs, .{}));
    try testing.expect(!dt.isPartialDateTimeLocale("2026-12-17Tz", cs, .{}));
    try testing.expect(!dt.isPartialDateTimeLocale("5. 12. 202T1", cs, .{}));
    try testing.expect(dt.isPartialDateTimeLocale("2026-12-17T1", cs, .{}));
    // a time-first locale (ee `{0} {1}`)
    try testing.expect(dt.isPartialDateTimeLocale("1:4", loc("ee"), .{}));
}

test "case of literal text: pattern and glue literals match in any case" {
    // hsb `H:mm 'hodź'.`
    try expectTime(try dt.parseTimeLocale("14:30 HODŹ.", loc("hsb")), 14, 30, 0, 0);
    // co's medium glue `{1} 'à' {0}`
    const p = try dt.parseDateTimeLocale("17/12/2026 À 14:30", loc("co"), .{});
    try testing.expectEqual(@as(u32, 17), p.day);
    try expectTime(p, 14, 30, 0, 0);
}

test "isPartialDateTimeLocale: a glue word typed, text glued to a date without a separator" {
    try testing.expect(dt.isPartialDateTimeLocale("17/12/2026 à", loc("co"), .{}));
    // `o` after the year would be cs `odp.` begun, but only after a separator
    try testing.expect(!dt.isPartialDateTimeLocale("5. 12. 2026o", loc("cs"), .{}));
    try testing.expect(dt.isPartialDateTimeLocale("5. 12. 2026 o", loc("cs"), .{}));
}

test "parseTimeLocale: a flexible period named like AM or PM reads as AM or PM" {
    // zh_Hant: am `上午` is also the name of CLDR's morning2 (08:00-12:00), pm `下午` of afternoon2
    const hant = loc("zh_Hant");
    try expectTime(try dt.parseTimeLocale("上午1:00", hant), 1, 0, 0, 0);
    try expectTime(try dt.parseTimeLocale("下午1:00", hant), 13, 0, 0, 0);
}

test "isPartialLocale: each ending tried finishes a text no other one does" {
    const T = struct { loc: []const u8, text: []const u8 };
    for ([_]T{
        .{ .loc = "en", .text = "1 1 J" }, // January, nothing more
        .{ .loc = "en", .text = "2/29/2" }, // 04: the year 204 is a leap one
        .{ .loc = "en", .text = "Feb 29" }, // 4: so is the year 4
        .{ .loc = "cs", .text = "30 2" }, // a month name: 30 January of the year 2, no 30 February
        .{ .loc = "en", .text = "20." }, // a month name and a year: no month 20
        .{ .loc = "en", .text = "J" }, // January, a day and a year
        .{ .loc = "cs", .text = "sob" }, // sobota, then a whole date
        .{ .loc = "cs", .text = "1900-0" }, // 1900-01-01
        .{ .loc = "cs", .text = "1900-09-3" }, // 1900-09-30, September has no 31st
        .{ .loc = "cs", .text = "19000" }, // 19000101
        .{ .loc = "cs", .text = "1900093" }, // 19000930
    }) |t| {
        if (!dt.isPartialLocale(t.text, loc(t.loc), .{})) {
            std.debug.print("expected partial: {s} '{s}'\n", .{ t.loc, t.text });
            return error.TestUnexpectedResult;
        }
    }
    // 1900-02-29 was no day, no other day or year starts so
    try testing.expect(!dt.isPartialLocale("1900-02-3", loc("cs"), .{}));
    try testing.expect(!dt.isPartialLocale("1900023", loc("cs"), .{}));
}

test "isPartialTimeLocale: each ending tried finishes a text no other one does" {
    const hant = loc("zh_Hant");
    try testing.expect(dt.isPartialTimeLocale("1:00 A", loc("en"))); // AM, nothing more
    // CLDR zh_Hant: evening 19:00-24:00, midnight 00:00, early morning 05:00-08:00
    for ([_][]const u8{
        "晚上1", // 晚上10
        "午夜1", // only 午夜12
        "午", // 午夜12
        "清", // 清晨5
        "晚", // 晚上8
    }) |t| {
        if (!dt.isPartialTimeLocale(t, hant)) {
            std.debug.print("expected partial: '{s}'\n", .{t});
            return error.TestUnexpectedResult;
        }
    }
}

test "isPartialDateTimeLocale: a time-first text splits only after a space or comma (ee)" {
    // `1:45` and `12` are a time and a date begun, but nothing separates them
    try testing.expect(dt.isPartialDateTimeLocale("1:45 12", loc("ee"), .{}));
    try testing.expect(!dt.isPartialDateTimeLocale("1:4512", loc("ee"), .{}));
}
