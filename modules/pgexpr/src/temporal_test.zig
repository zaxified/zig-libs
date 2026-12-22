// SPDX-License-Identifier: MIT
//! The rest of the temporal types (2026-12-22): the other fields of `extract`,
//! `date_trunc` of an interval and with a zone, `AT TIME ZONE`, zone names inside
//! literals, intervals written with `@`, `ago` or ISO 8601, `age` of one timestamp.
//! Every expected text is the answer of a PostgreSQL 17.12 server (session time zone
//! Europe/Prague, `CURRENT_DATE` 2026-12-22 as `age(x)` counts from it); the
//! committed vectors hold many more, these pin the ones the unit tests name.

const std = @import("std");
const testing = std.testing;
const pgexpr = @import("root.zig");
const tz = @import("tz");

const Case = struct { []const u8, []const u8 };

fn textOf(a: std.mem.Allocator, expr: []const u8) ![]const u8 {
    var e = try pgexpr.compile(testing.allocator, expr, &.{}, null);
    defer e.deinit(testing.allocator);
    return (try e.text(a, .{ .values = &.{}, .time_zone = tz.full.find("Europe/Prague").?, .today = 20809 })).?;
}

fn expectCases(cases: []const Case) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for (cases) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        try testing.expectEqualStrings(c[1], try textOf(arena.allocator(), c[0]));
    }
}

/// Computing the expression is refused with `want`, once compiled.
fn expectEvalError(want: anyerror, expr: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    errdefer std.debug.print("{s}\n", .{expr});
    try testing.expectError(want, textOf(arena.allocator(), expr));
}

test "age of one timestamp counts from CURRENT_DATE (PostgreSQL 17.12)" {
    try expectCases(&.{
        .{ "age(timestamp '2026-01-15 10:30')", "11 mons 6 days 13:30:00" },
        .{ "age(timestamp '2027-03-31 10:00:00.5')", "-3 mons -9 days -10:00:00.5" },
        .{ "age(timestamptz '2026-03-29 12:00')", "8 mons 23 days 12:00:00" },
        .{ "age(date '2026-12-22')", "00:00:00" },
        .{ "age(date '2000-02-29')", "26 years 9 mons 22 days" },
        .{ "age(timestamptz '2026-12-22 00:00:00.000001')", "-00:00:00.000001" },
    });
}

test "extract: century, decade, millennium, julian, the zone's offset (PostgreSQL 17.12)" {
    try expectCases(&.{
        .{ "extract(timezone from timestamptz '2026-01-15 12:00')", "3600" },
        .{ "extract(timezone from timestamptz '2026-07-15 12:00')", "7200" },
        .{ "extract(timezone_hour from timestamptz '2026-07-15 12:00')", "2" },
        .{ "extract(timezone_minute from timestamptz '2026-07-15 12:00')", "0" },
        .{ "extract(timezone from timestamptz '1890-01-01 12:00')", "3464" },
        .{ "extract(timezone_hour from timestamptz '1890-01-01 12:00')", "0" },
        .{ "extract(timezone_minute from timestamptz '1890-01-01 12:00')", "57" },
        .{ "extract(timezone from timestamptz '1900-01-01 12:00 America/St_Johns')", "3600" },
        .{ "extract(timezone_hour from timestamptz '1900-01-01 12:00 America/St_Johns')", "1" },
        .{ "extract(timezone_minute from timestamptz '1900-01-01 12:00 America/St_Johns')", "0" },
        .{ "extract(timezone_minute from timestamptz '2026-07-15 12:00 America/St_Johns')", "0" },
        .{ "extract(timezone_hour from timestamptz '2026-07-15 12:00 America/St_Johns')", "2" },
        .{ "extract(century from date '2026-07-15')", "21" },
        .{ "extract(century from date '0001-07-15 BC')", "-1" },
        .{ "extract(century from date '0100-07-15 BC')", "-1" },
        .{ "extract(century from date '0101-07-15 BC')", "-2" },
        .{ "extract(century from date '2000-12-31')", "20" },
        .{ "extract(century from date '2001-01-01')", "21" },
        .{ "extract(millennium from date '2000-07-15')", "2" },
        .{ "extract(millennium from date '2001-07-15')", "3" },
        .{ "extract(millennium from date '1000-01-01 BC')", "-1" },
        .{ "extract(millennium from date '1001-01-01 BC')", "-2" },
        .{ "extract(decade from date '2026-07-15')", "202" },
        .{ "extract(decade from date '0001-07-15 BC')", "0" },
        .{ "extract(decade from date '0011-07-15 BC')", "-1" },
        .{ "extract(decade from date '0010-12-31 BC')", "-1" },
        .{ "extract(julian from date '2026-07-15')", "2461237" },
        .{ "extract(julian from date '4714-11-24 BC')", "0" },
        .{ "extract(julian from timestamp '2026-07-15 12:00')", "2461237.50000000000000000000" },
        .{ "extract(julian from timestamp '2026-07-15 07:13:11.123456')", "2461237.30082318814814814815" },
        .{ "extract(julian from timestamp '2026-07-15 00:00:00.000001')", "2461237.0000000000115740740740740741" },
        .{ "extract(julian from timestamp '2026-07-15 00:00:00')", "2461237.0000000000000000000000000000" },
        .{ "extract(julian from timestamptz '2026-07-15 07:13:11.123456')", "2461237.30082318814814814815" },
        .{ "extract(century from interval '250 years')", "2" },
        .{ "extract(century from interval '-250 years')", "-2" },
        .{ "extract(millennium from interval '2500 years')", "2" },
        .{ "extract(decade from interval '-25 years')", "-2" },
        .{ "extract(century from timestamptz '2026-07-15 12:00')", "21" },
        .{ "extract(decade from timestamp '0044-03-15 BC')", "-5" },
    });
}

test "date_trunc: the long units, an interval, a zone (PostgreSQL 17.12)" {
    try expectCases(&.{
        .{ "date_trunc('millennium', timestamp '2026-07-15 12:34:56')", "2001-01-01 00:00:00" },
        .{ "date_trunc('millennium', timestamp '2001-07-15 12:34:56')", "2001-01-01 00:00:00" },
        .{ "date_trunc('millennium', timestamp '2000-07-15 12:34:56')", "1001-01-01 00:00:00" },
        .{ "date_trunc('century', timestamp '2026-07-15 12:34:56')", "2001-01-01 00:00:00" },
        .{ "date_trunc('century', timestamp '2000-07-15 12:34:56')", "1901-01-01 00:00:00" },
        .{ "date_trunc('century', timestamp '0001-07-15 12:34:56 BC')", "0100-01-01 00:00:00 BC" },
        .{ "date_trunc('century', timestamp '0100-07-15 12:34:56 BC')", "0100-01-01 00:00:00 BC" },
        .{ "date_trunc('century', timestamp '0101-07-15 12:34:56 BC')", "0200-01-01 00:00:00 BC" },
        .{ "date_trunc('millennium', timestamp '0001-07-15 12:34:56 BC')", "1000-01-01 00:00:00 BC" },
        .{ "date_trunc('millennium', timestamp '1001-07-15 12:34:56 BC')", "2000-01-01 00:00:00 BC" },
        .{ "date_trunc('decade', timestamp '2026-07-15 12:34:56')", "2020-01-01 00:00:00" },
        .{ "date_trunc('decade', timestamp '0001-07-15 BC')", "0001-01-01 00:00:00 BC" },
        .{ "date_trunc('decade', timestamp '0011-07-15 BC')", "0011-01-01 00:00:00 BC" },
        .{ "date_trunc('century', timestamptz '2026-07-15 12:34:56')", "2001-01-01 00:00:00+01" },
        .{ "date_trunc('hour', interval '1 year 2 mons 3 days 04:05:06.789')", "1 year 2 mons 3 days 04:00:00" },
        .{ "date_trunc('day', interval '1 year 2 mons 3 days 04:05:06.789')", "1 year 2 mons 3 days" },
        .{ "date_trunc('month', interval '1 year 2 mons 3 days 04:05:06.789')", "1 year 2 mons" },
        .{ "date_trunc('quarter', interval '1 year 5 mons 3 days 04:05:06.789')", "1 year 3 mons" },
        .{ "date_trunc('quarter', interval '-1 year -5 mons 3 days 04:05:06.789')", "-1 years -3 mons" },
        .{ "date_trunc('year', interval '-1 year -5 mons 3 days 04:05:06.789')", "-1 years" },
        .{ "date_trunc('decade', interval '25 years 5 mons 10 days')", "20 years" },
        .{ "date_trunc('century', interval '125 years 5 mons 10 days')", "100 years" },
        .{ "date_trunc('millennium', interval '2125 years 5 mons 10 days')", "2000 years" },
        .{ "date_trunc('milliseconds', interval '1 day -00:00:00.123456')", "1 day -00:00:00.123" },
        .{ "date_trunc('second', interval '-1 day -00:00:01.123456')", "-1 days -00:00:01" },
        .{ "date_trunc('minute', interval '-1 day -00:01:01.123456')", "-1 days -00:01:00" },
        .{ "date_trunc('hour', interval '-100:01:01.123456')", "-100:00:00" },
        .{ "date_trunc('day', interval '-100:01:01.123456')", "00:00:00" },
        .{ "date_trunc('hour', interval '1 mon 5 days')", "1 mon 5 days" },
        .{ "date_trunc('day', interval '2147483647 mons')", "178956970 years 7 mons" },
        .{ "date_trunc('day', time '10:30')", "00:00:00" },
        .{ "date_trunc('hour', timestamptz '2026-07-15 12:34:56', 'Europe/Prague')", "2026-07-15 12:00:00+02" },
        .{ "date_trunc('day', timestamptz '2026-07-15 12:34:56', 'America/New_York')", "2026-07-15 06:00:00+02" },
        .{ "date_trunc('day', timestamptz '2026-07-15 02:34:56', 'America/New_York')", "2026-07-14 06:00:00+02" },
        .{ "date_trunc('day', timestamptz '2026-03-29 12:34:56', 'Pacific/Auckland')", "2026-03-28 12:00:00+01" },
        .{ "date_trunc('hour', timestamptz '2026-10-25 02:30:00+01', 'Europe/Prague')", "2026-10-25 02:00:00+01" },
        .{ "date_trunc('hour', timestamptz '2026-10-25 02:30:00+02', 'Europe/Prague')", "2026-10-25 02:00:00+02" },
        .{ "date_trunc('hour', timestamptz '2026-10-25 02:30:00+02', 'America/St_Johns')", "2026-10-25 02:30:00+02" },
        .{ "date_trunc('minute', timestamptz '2026-10-25 02:30:00+02', 'Asia/Kolkata')", "2026-10-25 02:30:00+02" },
        .{ "date_trunc('day', timestamptz '2026-10-25 02:30:00+02', 'UTC')", "2026-10-25 02:00:00+02" },
        .{ "date_trunc('day', timestamptz '2026-10-25 02:30:00+02', 'utc')", "2026-10-25 02:00:00+02" },
        .{ "date_trunc('day', timestamp '2026-10-25 02:30:00', 'UTC')", "2026-10-25 02:00:00+02" },
        .{ "date_trunc('day', timestamptz '2026-10-25 02:30:00+02', 'Etc/GMT+5')", "2026-10-24 07:00:00+02" },
        .{ "date_trunc('week', timestamptz '2026-03-29 12:34:56', 'Europe/Prague')", "2026-03-23 00:00:00+01" },
        .{ "date_trunc('month', timestamptz '2026-03-31 23:34:56+00', 'Europe/Prague')", "2026-04-01 00:00:00+02" },
        .{ "date_trunc('day', timestamptz '1890-03-29 12:00', 'Europe/Prague')", "1890-03-29 00:00:00+00:57:44" },
        .{ "date_trunc('day', date '2026-03-29', 'UTC')", "2026-03-28 01:00:00+01" },
        .{ "date_trunc('day', '2026-03-29 12:00+00', 'UTC')", "2026-03-29 01:00:00+01" },
        .{ "date_trunc('day', timestamptz '2026-03-29 12:00', 'Asia/Tehran')", "2026-03-28 21:30:00+01" },
        .{ "date_trunc('day', timestamptz '294276-12-31 23:59:59', 'Asia/Tokyo')", "294276-12-31 16:00:00+01" },
    });
}

test "a timestamptz at the end of the range read in a zone east of UTC is no timestamp (PostgreSQL 17.12)" {
    try expectEvalError(error.OutOfRange, "timestamptz '294276-12-31 23:59:59+00'::timestamp");
    try expectEvalError(error.OutOfRange, "(timezone(interval '00:00:00.5', timestamp '294276-12-31 23:59:59'))::timestamp");
    try expectCases(&.{
        .{ "(timestamptz '294276-12-31 23:59:59+00')::date", "294277-01-01" },
        .{ "(timestamptz '294276-12-31 23:59:59+00')::time", "00:59:59" },
    });
}

test "the offset of a zone west of UTC, with a half hour (PostgreSQL 17.12, session zone America/St_Johns)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for ([_][2][]const u8{
        .{ "extract(timezone_hour from timestamptz '2026-01-15 12:00+00')", "-3" },
        .{ "extract(timezone_minute from timestamptz '2026-01-15 12:00+00')", "-30" },
        .{ "extract(timezone_hour from timestamptz '2026-07-15 12:00+00')", "-2" },
        .{ "extract(timezone_minute from timestamptz '2026-07-15 12:00+00')", "-30" },
        .{ "extract(timezone from timestamptz '2026-01-15 12:00+00')", "-12600" },
    }) |c| {
        var e = try pgexpr.compile(testing.allocator, c[0], &.{}, null);
        defer e.deinit(testing.allocator);
        const got = (try e.text(arena.allocator(), .{ .values = &.{}, .time_zone = tz.full.find("America/St_Johns").? })).?;
        errdefer std.debug.print("{s}\n", .{c[0]});
        try testing.expectEqualStrings(c[1], got);
    }
}

test "a zone name after BC, a sign on the year of the alternative ISO form (PostgreSQL 17.12)" {
    try expectCases(&.{
        .{ "timestamptz '0044-03-15 12:00:00 BC Europe/Prague'", "0044-03-15 12:00:00+00:57:44 BC" },
        .{ "timestamptz '0044-03-15 12:00:00 BC  Europe/Prague'", "0044-03-15 12:00:00+00:57:44 BC" },
        .{ "interval 'P-0001-02-03T04:05:06'", "-10 mons +3 days 04:05:06" },
        .{ "extract(decade from timestamp '0002-06-01 BC')", "-1" },
        .{ "extract(decade from timestamp '0012-06-01 BC')", "-2" },
        .{ "date_trunc('decade', timestamp '0002-06-01 BC')", "0011-01-01 00:00:00 BC" },
        .{ "date_trunc('decade', timestamp '0012-06-01 BC')", "0021-01-01 00:00:00 BC" },
        .{ "date_trunc('decade', timestamp '0001-06-01 BC')", "0001-01-01 00:00:00 BC" },
    });
}

test "a zone of date_trunc is a text" {
    try testing.expectError(error.TypeMismatch, pgexpr.compile(testing.allocator, "date_trunc('day', timestamptz '2026-07-15 12:00+00', 1)", &.{}, null));
}

test "AT TIME ZONE and timezone() (PostgreSQL 17.12)" {
    try expectCases(&.{
        .{ "timestamp '2026-07-15 12:00' at time zone 'UTC'", "2026-07-15 14:00:00+02" },
        .{ "timestamp '2026-07-15 12:00' at time zone 'Europe/Prague'", "2026-07-15 12:00:00+02" },
        .{ "timestamp '2026-03-29 02:30' at time zone 'Europe/Prague'", "2026-03-29 03:30:00+02" },
        .{ "timestamp '2026-10-25 02:30' at time zone 'Europe/Prague'", "2026-10-25 02:30:00+01" },
        .{ "timestamp '2026-03-08 02:30' at time zone 'America/New_York'", "2026-03-08 08:30:00+01" },
        .{ "timestamp '2026-11-01 01:30' at time zone 'America/New_York'", "2026-11-01 07:30:00+01" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone 'America/New_York'", "2026-07-15 08:00:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone 'Asia/Kolkata'", "2026-07-15 17:30:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone 'utc'", "2026-07-15 12:00:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone 'Z'", "2026-07-15 12:00:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone 'GMT'", "2026-07-15 12:00:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone 'Etc/GMT-3'", "2026-07-15 15:00:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone interval '3 hours'", "2026-07-15 15:00:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone interval '-3 hours 30 min'", "2026-07-15 09:30:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone interval '24:00:00'", "2026-07-16 12:00:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone interval '15:59:59'", "2026-07-16 03:59:59" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone interval '00:00:00.5'", "2026-07-15 12:00:00" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone interval '-00:00:00.5'", "2026-07-15 12:00:00" },
        .{ "timestamp '2026-07-15 12:00' at time zone interval '3 hours'", "2026-07-15 11:00:00+02" },
        .{ "timestamp '2026-07-15 12:00' at time zone interval '-3 hours'", "2026-07-15 17:00:00+02" },
        .{ "timestamp '2026-07-15 12:00' at time zone interval '00:00:00.5'", "2026-07-15 14:00:00+02" },
        .{ "date '2026-07-15' at time zone 'UTC'", "2026-07-14 22:00:00" },
        .{ "date '2026-03-29' at time zone 'America/New_York'", "2026-03-28 19:00:00" },
        .{ "'2026-07-15 12:00' at time zone 'UTC'", "2026-07-15 10:00:00" },
        .{ "timestamp '2026-07-15 12:00' at time zone 'UTC' at time zone 'Asia/Tokyo'", "2026-07-15 21:00:00" },
        .{ "timezone('UTC', timestamp '2026-07-15 12:00')", "2026-07-15 14:00:00+02" },
        .{ "timezone('UTC', timestamptz '2026-07-15 12:00')", "2026-07-15 10:00:00" },
        .{ "timezone(interval '2 hours', timestamptz '2026-07-15 12:00')", "2026-07-15 12:00:00" },
        .{ "timezone('Asia/Tokyo', '2026-07-15 12:00')", "2026-07-15 19:00:00" },
        .{ "timestamp '4713-11-24 00:00 BC' at time zone 'Asia/Tokyo'", "4713-11-23 15:38:45+00:57:44 BC" },
        .{ "timestamp '4713-11-24 00:00 BC' at time zone 'America/New_York'", "4713-11-24 05:53:46+00:57:44 BC" },
        .{ "timestamp '1890-01-01 12:00' at time zone 'Europe/Prague'", "1890-01-01 12:00:00+00:57:44" },
        .{ "timestamptz '1890-01-01 12:00+00' at time zone 'Europe/Prague'", "1890-01-01 12:57:44" },
        .{ "timestamp '2026-07-15 12:00:00.123456' at time zone 'Europe/Prague'", "2026-07-15 12:00:00.123456+02" },
        .{ "timestamptz '2026-07-15 12:00+00' at time zone 'America/Argentina/Buenos_Aires'", "2026-07-15 09:00:00" },
        .{ "timestamp '2026-07-15 12:00' at time zone 'UTC' + interval '1 hour'", "2026-07-15 15:00:00+02" },
        .{ "timestamp '2026-07-15 12:00' at time zone 'UTC' - timestamp '2026-07-15 12:00' at time zone 'Asia/Tokyo'", "09:00:00" },
    });
}

test "a zone named inside a literal (PostgreSQL 17.12)" {
    try expectCases(&.{
        .{ "timestamptz '2026-07-15 12:00 Europe/Prague'", "2026-07-15 12:00:00+02" },
        .{ "timestamptz '2026-07-15 12:00 America/New_York'", "2026-07-15 18:00:00+02" },
        .{ "timestamptz '2026-03-29 02:30 Europe/Prague'", "2026-03-29 03:30:00+02" },
        .{ "timestamptz '2026-10-25 02:30 Europe/Prague'", "2026-10-25 02:30:00+01" },
        .{ "timestamptz '2026-07-15 12:00:00.5 Asia/Kolkata'", "2026-07-15 08:30:00.5+02" },
        .{ "timestamptz '2026-07-15 12:00 Europe/Prague BC'", "2026-07-15 12:00:00+00:57:44 BC" },
        .{ "timestamptz '0044-03-15 12:00 Europe/Prague BC'", "0044-03-15 12:00:00+00:57:44 BC" },
        .{ "timestamptz '2026-07-15 12:00 UTC'", "2026-07-15 14:00:00+02" },
        .{ "timestamptz '2026-07-15 12:00 utc'", "2026-07-15 14:00:00+02" },
        .{ "timestamptz '2026-07-15 12:00 Z'", "2026-07-15 14:00:00+02" },
        .{ "timestamptz '2026-07-15 12:00 GMT'", "2026-07-15 14:00:00+02" },
        .{ "timestamptz '2026-07-15 12:00 Etc/GMT+5'", "2026-07-15 19:00:00+02" },
        .{ "timestamptz '2026-07-15 Europe/Prague'", "2026-07-15 00:00:00+02" },
        .{ "timestamptz '2026-07-15T12:00 Europe/Prague'", "2026-07-15 12:00:00+02" },
        .{ "timestamptz '1890-01-01 12:00 Asia/Tokyo'", "1890-01-01 03:57:44+00:57:44" },
        .{ "timestamptz '294276-12-31 23:59:59 Asia/Tokyo'", "294276-12-31 15:59:59+01" },
        .{ "timestamptz '4713-11-24 00:00 BC Asia/Tokyo'", "4713-11-23 15:38:45+00:57:44 BC" },
        .{ "timestamp '2026-07-15 12:00 Europe/Prague'", "2026-07-15 12:00:00" },
        .{ "timestamp '2026-07-15 12:00 America/New_York'", "2026-07-15 12:00:00" },
        .{ "timestamptz '2026-04-05 01:45:00 Australia/Lord_Howe'", "2026-04-04 17:15:00+02" },
    });
}

test "intervals written with @, ago and ISO 8601 (PostgreSQL 17.12)" {
    try expectCases(&.{
        .{ "interval '1 day ago'", "-1 days" },
        .{ "interval '1 day 2 hours ago'", "-1 days -02:00:00" },
        .{ "interval '1 day -2 hours ago'", "-1 days +02:00:00" },
        .{ "interval '@ 1 day'", "1 day" },
        .{ "interval '@ 1 day 2 hours ago'", "-1 days -02:00:00" },
        .{ "interval '@1 day'", "1 day" },
        .{ "interval '@ 1 day @ 2 hours'", "1 day 02:00:00" },
        .{ "interval '1 day 02:00:00 ago'", "-1 days -02:00:00" },
        .{ "interval '-02:00:00 ago'", "02:00:00" },
        .{ "interval '1.5 days ago'", "-1 days -12:00:00" },
        .{ "interval '1 year 2 mons ago'", "-1 years -2 mons" },
        .{ "interval 'P1Y2M3DT4H5M6S'", "1 year 2 mons 3 days 04:05:06" },
        .{ "interval 'P1Y'", "1 year" },
        .{ "interval 'P1M'", "1 mon" },
        .{ "interval 'P1W'", "7 days" },
        .{ "interval 'P1W2D'", "9 days" },
        .{ "interval 'P2D1W'", "9 days" },
        .{ "interval 'PT1M'", "00:01:00" },
        .{ "interval 'PT1H30M'", "01:30:00" },
        .{ "interval 'PT0.5S'", "00:00:00.5" },
        .{ "interval 'PT1.234567S'", "00:00:01.234567" },
        .{ "interval 'P-1Y-2M'", "-1 years -2 mons" },
        .{ "interval 'P1Y-2M'", "10 mons" },
        .{ "interval 'PT-1H'", "-01:00:00" },
        .{ "interval 'P1.5M'", "1 mon 15 days" },
        .{ "interval 'P1.5D'", "1 day 12:00:00" },
        .{ "interval 'PT1.5H'", "01:30:00" },
        .{ "interval 'PT1.5M'", "00:01:30" },
        .{ "interval 'P1D1D'", "2 days" },
        .{ "interval 'PT'", "00:00:00" },
        .{ "interval 'P0001-02-03T04:05:06'", "1 year 2 mons 3 days 04:05:06" },
        .{ "interval 'P0001-02-03'", "1 year 2 mons 3 days" },
        .{ "interval 'P0001-02-03T04:05:06.5'", "1 year 2 mons 3 days 04:05:06.5" },
        .{ "interval 'P0001-02-03T04:05'", "1 year 2 mons 3 days 04:05:00" },
        .{ "interval 'P1-2-3T4:5:6'", "1 year 2 mons 3 days 04:05:06" },
        .{ "interval 'P0001-14-03T04:05:06'", "2 years 2 mons 3 days 04:05:06" },
        .{ "interval 'P0001-02-31T04:05:06'", "1 year 2 mons 31 days 04:05:06" },
        .{ "interval 'P0001-02-03T25:05:06'", "1 year 2 mons 3 days 25:05:06" },
        .{ "interval 'P0001-02-03T04:60:06'", "1 year 2 mons 3 days 05:00:06" },
        .{ "interval 'P-0001-02-03T04:05:06'", "-10 mons +3 days 04:05:06" },
        .{ "interval 'P1Y2M3DT4H5M6.789S'", "1 year 2 mons 3 days 04:05:06.789" },
        .{ "interval 'P1YT1H'", "1 year 01:00:00" },
        .{ "interval 'PT1H1H'", "02:00:00" },
        .{ "interval 'P1DT'", "1 day" },
        .{ "interval 'P1Y2W3D'", "1 year 17 days" },
        .{ "interval 'PT36H'", "36:00:00" },
        .{ "interval 'P1.5W'", "10 days 12:00:00" },
        .{ "interval 'PTT1M'", "00:01:00" },
        .{ "interval 'P1DT02:00:00'", "1 day 02:00:00" },
        .{ "interval 'PT100:30:15.5'", "100:30:15.5" },
    });
}

test "what the module leaves to the server stays refused, never a wrong answer" {
    // a zone only the server can read: abbreviations are a fixed offset there, a link or another
    // spelling may not exist, an interval with days is no zone (22023)
    for ([_][]const u8{
        "timestamptz '2026-07-15 12:00+00' at time zone 'CET'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'EST'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'EST5EDT'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'PST8PDT'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'WET'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'EET'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'MET'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'Cuba'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'Japan'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'US/Eastern'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'Asia/Calcutta'",
        "timestamptz '2026-07-15 12:00+00' at time zone 'europe/prague'",
        "timestamptz '2026-07-15 12:00+00' at time zone ' Europe/Prague'",
        "timestamptz '2026-07-15 12:00+00' at time zone '+01'",
        "timestamptz '2026-07-15 12:00+00' at time zone ''",
        "timestamptz '2026-07-15 12:00+00' at time zone 'Nowhere/City'",
        "timestamptz '2026-07-15 12:00+00' at time zone interval '1 day'",
        "timestamptz '2026-07-15 12:00+00' at time zone interval '1 mon'",
        "date_trunc('day', timestamptz '2026-07-15 12:00+00', 'CET')",
        "date_trunc('day', timestamptz '2026-07-15 12:00+00', 'Nowhere/City')",
    }) |src| try expectEvalError(error.Unsupported, src);
    // compiled: a literal or a type the module has no value for
    for ([_][]const u8{
        "time '12:00' at time zone 'UTC'",
        "timestamptz '2026-07-15 12:00+00' at local",
        "'2026-07-15 12:00 CET'::timestamptz",
        "'2026-07-15 12:00 Nowhere/City'::timestamp",
        "'2026-07-15 12:00+02 Europe/Prague'::timestamptz",
        "'2026-07-15 12:00 europe/prague'::timestamptz",
        "interval 'P1'",
        "interval 'P0001-02-03-04'",
        "interval 'P1:00:00'",
        "interval 'PT1.5:30:00'",
        "interval 'P1DT-02:00:00'",
        "interval 'P1.5Y'",
        "interval 'P0.5Y'",
        "interval 'PT0.0000001S'",
        "interval ' P1Y'",
        "interval 'P1Y '",
        "interval 'P1.5Y1M'",
        "interval 'P0001-02'",
        "interval 'P0001-02-03T04'",
        "interval 'P0001-02-03T04:05:06:07'",
        "date_trunc('week', interval '1 day')",
        "extract(julian from interval '1 day')",
        "extract(timezone from timestamp '2026-07-15 12:00')",
        "extract(century from time '10:00')",
        "age('2026-01-01')",
    }) |src| {
        errdefer std.debug.print("{s}\n", .{src});
        try testing.expectError(error.Unsupported, pgexpr.compile(testing.allocator, src, &.{}, null));
    }
    // a text the server refuses too
    for ([_][]const u8{
        "interval 'ago'",
        "interval '@'",
        "interval '@ ago'",
        "interval '1 day ago ago'",
        "interval '1 hour ago 2 minutes'",
        "interval 'P'",
        "interval 'P1X'",
        "interval 'PT1D'",
        "interval 'PT1Y'",
        "interval 'PT1W'",
        "interval 'P1S'",
        "interval 'P1H'",
        "interval 'P2147483647Y'",
        "interval '-2147483648 days ago'",
    }) |src| {
        errdefer std.debug.print("{s}\n", .{src});
        try testing.expectError(error.InvalidLiteral, pgexpr.compile(testing.allocator, src, &.{}, null));
    }
}

test "age of one timestamp needs the day: given, or from the clock and the zone" {
    const cols = [_]pgexpr.Column{.{ .name = "w", .type = .of("timestamp without time zone") }};
    var e = try pgexpr.compile(testing.allocator, "age(w)", &cols, null);
    defer e.deinit(testing.allocator);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const values = [_]?[]const u8{"2026-01-15 10:30:00"};
    // 2026-12-22, given
    try testing.expectEqualStrings("11 mons 6 days 13:30:00", (try e.text(arena.allocator(), .{ .values = &values, .today = 20809 })).?);
    // from `now`: 2026-12-21 23:30 UTC is 2026-12-22 00:30 in Prague, the day of the answer above
    const now: i64 = 20808 * 86_400 * 1_000_000 + 23 * 3_600_000_000 + 30 * 60_000_000;
    try testing.expectEqualStrings("11 mons 6 days 13:30:00", (try e.text(arena.allocator(), .{ .values = &values, .now = now, .time_zone = tz.full.find("Europe/Prague").? })).?);
    // no day at all, or none the zone could name
    try testing.expectError(error.Unsupported, e.text(arena.allocator(), .{ .values = &values }));
    try testing.expectError(error.Unsupported, e.text(arena.allocator(), .{ .values = &values, .now = now }));
}
