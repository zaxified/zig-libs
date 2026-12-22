// SPDX-License-Identifier: MIT

//! The constructors and parts of 2026-12-22 (`make_date` … `make_interval`,
//! `date_bin`, `isfinite`, `date_add`, `date_subtract`): the edges the vectors
//! carry as text, the named arguments, the refusals and the values the module
//! has no form for (`infinity`). Expected values are PostgreSQL 17.12's, the
//! session's time zone Europe/Prague.

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");
const tz = @import("tz");

const cols = [_]root.Column{
    .{ .name = "i", .type = .int4 },
    .{ .name = "l", .type = .int8 },
    .{ .name = "p", .type = .numeric },
    .{ .name = "d", .type = .date },
    .{ .name = "w", .type = .timestamp },
    .{ .name = "o", .type = .timestamptz },
    .{ .name = "k", .type = .interval },
    .{ .name = "x", .type = .other },
};

const Row = [cols.len]?[]const u8;
const empty: Row = @splat(null);

fn run(src: []const u8, row: Row) !?[]const u8 {
    const zone = tz.full.find("Europe/Prague").?;
    var d: root.Diagnostic = .{};
    var e = root.compile(testing.allocator, src, &cols, &d) catch |err| {
        std.debug.print("{s}: {t} ({s})\n", .{ src, err, d.reason });
        return err;
    };
    defer e.deinit(testing.allocator);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try e.text(arena.allocator(), .{ .values = &row, .time_zone = zone });
    return if (got) |s| try testing.allocator.dupe(u8, s) else null;
}

fn expect(want: ?[]const u8, src: []const u8) !void {
    const got = try run(src, empty);
    defer if (got) |s| testing.allocator.free(s);
    errdefer std.debug.print("{s}: {?s}\n", .{ src, got });
    if (want) |w| try testing.expectEqualStrings(w, got orelse "NULL") else try testing.expectEqual(@as(?[]const u8, null), got);
}

fn expectError(want: anyerror, src: []const u8) !void {
    try testing.expectError(want, run(src, empty));
}

fn expectRefused(want: anyerror, src: []const u8) !void {
    var d: root.Diagnostic = .{};
    try testing.expectError(want, root.compile(testing.allocator, src, &cols, &d));
    try testing.expect(d.offset <= src.len);
}

test "make_date: a negative year is BC, year 0 and the calendar's gaps are 22008" {
    try expect("2024-02-29", "make_date(2024, 2, 29)");
    try expect("0001-01-01 BC", "make_date(-1, 1, 1)");
    try expect("4713-11-24 BC", "make_date(-4713, 11, 24)");
    try expect("4713-11-23 BC", "make_date(-4713, 11, 23)");
    try expect("5874897-12-31", "make_date(5874897, 12, 31)");
    try expect("0001-01-01", "make_date(1::smallint, 1, 1)");
    try expect("2024-01-01", "make_date('2024', 1, 1)");
    try expect("0005-02-29 BC", "make_date(-5, 2, 29)");
    try expect("0001-02-29 BC", "make_date(-1, 2, 29)");
    for ([_][]const u8{
        "make_date(0, 1, 1)",       "make_date(2023, 2, 29)",      "make_date(5874898, 1, 1)",     "make_date(-4714, 1, 1)",
        "make_date(-4714, 11, 23)", "make_date(2024, 0, 1)",       "make_date(2024, 13, 1)",       "make_date(2024, 1, 0)",
        "make_date(2024, 1, 32)",   "make_date(2147483647, 1, 1)", "make_date(-2147483648, 1, 1)", "make_date(-3, 2, 29)",
    }) |src| try expectError(error.OutOfRange, src);
    // strict: a null anywhere is a null, also past an impossible month
    try expect(null, "make_date(NULL, 1, 1)");
    try expect(null, "make_date(2024, 13, NULL)");
    try expect("2024-01-02", "make_date(day => 2, month => 1, year => 2024)");
    try expect("2024-01-02", "make_date(2024, day => 2, month => 1)");
}

test "make_date: the argument lists the server refuses" {
    try expectRefused(error.TypeMismatch, "make_date(2024, 1)");
    try expectRefused(error.TypeMismatch, "make_date(2024, 1, 1, 1)");
    try expectRefused(error.TypeMismatch, "make_date(l, 1, 1)");
    try expectRefused(error.TypeMismatch, "make_date(1.0, 1, 1)");
    try expectRefused(error.TypeMismatch, "make_date(2147483648, 1, 1)");
    try expectRefused(error.Syntax, "make_date(2024, 1, year => 1)");
    try expectRefused(error.TypeMismatch, "make_date(foo => 2024, month => 1, day => 2)");
    try expectRefused(error.TypeMismatch, "make_date(year => 2024, month => 1)");
    try expectRefused(error.Syntax, "make_date(2024, day => 2, day => 3)");
    try expectRefused(error.Syntax, "make_date(year => 2024, 1, 2)");
    try expect("2024-01-02", "make_date(year := 2024, month := 1, day := 2)");
    try expectRefused(error.Unsupported, "make_date(x, 1, 1)");
    try expectRefused(error.InvalidLiteral, "make_date('abc', 1, 1)");
    // a name is an identifier followed by the operator, not by a literal that holds its text
    try expectRefused(error.Unsupported, "make_date(date '=>', 1, 1)");
    try expectRefused(error.Unsupported, "make_date(date ':=', 1, 1)");
}

test "make_time: seconds are a double, rounded to a microsecond, 60 and 24:00 are allowed" {
    try expect("10:20:30.5", "make_time(10, 20, 30.5)");
    try expect("24:00:00", "make_time(24, 0, 0)");
    try expect("24:00:00", "make_time(23, 59, 60)");
    try expect("24:00:00", "make_time(23, 59, 59.9999995)");
    try expect("23:59:59.999999", "make_time(23, 59, 59.9999994)");
    try expect("00:01:00", "make_time(0, 0, 60.0)");
    try expect("00:01:00", "make_time(0, 0, 59.9999996)");
    try expect("00:00:00", "make_time(0, 0, 0.0000005)");
    try expect("00:00:00.000002", "make_time(0, 0, 0.0000015)");
    try expect("00:00:00.000002", "make_time(0, 0, 0.0000025)");
    try expect("01:02:04.35", "make_time(1, 2, 4.35)");
    try expect("01:02:01.000002", "make_time(1, 2, 1.0000015)");
    try expect("00:00:10", "make_time(0, 0, '1e1')");
    try expect("01:02:03.5", "make_time(hour => 1, min => 2, sec => 3.5)");
    try expect("02:03:01", "make_time(sec => 1, hour => 2, min => 3)");
    try expect("01:02:03.5", "make_time(1, 2, 3.5::double precision)");
    try expect("10:20:30", "make_time(10, 20, 30)");
    try expect(null, "make_time(NULL, 0, 0)");
    try expect(null, "make_time(0, 0, NULL)");
    try expect("00:01:00", "make_time(0, 0, 60.0000001)");
    try expect("24:00:00", "make_time(24, 0, 0.0000004)");
    for ([_][]const u8{
        "make_time(24, 0, 0.1)", "make_time(0, 0, -0.1)", "make_time(-1, 0, 0)",         "make_time(25, 0, 0)",
        "make_time(0, 60, 0)",   "make_time(24, 1, 0)",   "make_time(24, 0, 0.0000006)", "make_time(0, 0, 60.0000006)",
    }) |src| try expectError(error.OutOfRange, src);
    // a double the server cannot read
    try expectError(error.OutOfRange, "make_time(0, 0, 1e400)");
    try expectError(error.OutOfRange, "make_time(0, 0, 1e-400)");
    // the conversion is the first thing that is computed, before a null is seen
    try expectError(error.OutOfRange, "make_time(NULL, 0, 1e400)");
    try expectRefused(error.TypeMismatch, "make_time(10::bigint, 20, 30)");
    try expectRefused(error.TypeMismatch, "make_time(10, 20.5, 30)");
    try expectRefused(error.TypeMismatch, "make_time('10', 20, 3, 1)");
    try expectRefused(error.TypeMismatch, "make_time(10, 20, '10:00'::time)");
}

test "make_timestamp: the date first, the time of day, the range of a timestamp" {
    try expect("2024-02-29 10:20:30.123456", "make_timestamp(2024, 2, 29, 10, 20, 30.123456)");
    try expect("0001-01-01 00:00:00 BC", "make_timestamp(-1, 1, 1, 0, 0, 0)");
    try expect("294276-12-31 23:59:59.999999", "make_timestamp(294276, 12, 31, 23, 59, 59.999999)");
    try expect("4714-11-24 00:00:00 BC", "make_timestamp(-4714, 11, 24, 0, 0, 0)");
    try expect("4713-11-23 23:59:59 BC", "make_timestamp(-4713, 11, 23, 23, 59, 59)");
    try expect("4713-11-24 00:00:00.000001 BC", "make_timestamp(-4713, 11, 24, 0, 0, 0.000001)");
    try expect("2024-01-02 00:00:00", "make_timestamp(2024, 1, 1, 24, 0, 0)");
    try expect("2024-01-02 00:00:00", "make_timestamp(2024, 1, 1, 23, 59, 60)");
    try expect("2024-02-29 00:00:00", "make_timestamp(2024, 2, 29, 0, 0, -0.0000005)");
    try expect("2024-02-29 00:00:00", "make_timestamp(2024, 2, 29, 0, 0, 0.0000005)");
    try expect("2024-01-01 00:00:01.5", "make_timestamp(2024, 1, 1, 0, 0, '1.5')");
    try expect("2024-02-29 01:02:03", "make_timestamp(year => 2024, month => 2, mday => 29, hour => 1, min => 2, sec => 3)");
    try expect("2024-01-01 01:01:01", "make_timestamp(2024, 1, 1, 1, 1, sec => 1)");
    try expect(null, "make_timestamp(NULL, 2, 29, 0, 0, 0)");
    try expect(null, "make_timestamp(2024, 2, 29, 0, 0, NULL)");
    for ([_][]const u8{
        "make_timestamp(0, 1, 1, 0, 0, 0)",             "make_timestamp(294277, 1, 1, 0, 0, 0)",   "make_timestamp(5874897, 12, 31, 0, 0, 0)",
        "make_timestamp(2024, 1, 1, 24, 0, 0.5)",       "make_timestamp(2024, 1, 1, 0, 0, 60.5)",  "make_timestamp(2024, 13, 1, 0, 0, 0)",
        "make_timestamp(2024, 2, 30, 0, 0, 0)",         "make_timestamp(2024, 2, 29, 25, 0, 0)",   "make_timestamp(2024, 2, 29, 0, 60, 0)",
        "make_timestamp(2024, 2, 29, 0, 0, -0.000001)", "make_timestamp(-4714, 11, 23, 0, 0, 0)",  "make_timestamp(294276, 12, 31, 24, 0, 0)",
        "make_timestamp(2147483647, 12, 31, 24, 0, 0)", "make_timestamp(-4713, 11, 24, 0, 0, -1)", "make_timestamp(5874898, 1, 1, 0, 0, 0)",
    }) |src| try expectError(error.OutOfRange, src);
    try expectRefused(error.TypeMismatch, "make_timestamp(2024, 2, 29, 0, 0)");
    try expectRefused(error.TypeMismatch, "make_timestamp(2024, 2, 29, 0, 0, 0, 0)");
    try expectRefused(error.TypeMismatch, "make_timestamp(2024, 2, 29, 0, 0, 0, timezone => 'UTC')");
}

test "make_timestamptz: the session's zone, a zone given, the range after the offset" {
    try expect("2024-07-01 12:00:00+02", "make_timestamptz(2024, 7, 1, 12, 0, 0)");
    try expect("2024-07-01 14:00:00+02", "make_timestamptz(2024, 7, 1, 12, 0, 0, 'UTC')");
    try expect("2024-07-01 18:00:00+02", "make_timestamptz(2024, 7, 1, 12, 0, 0, 'America/New_York')");
    try expect("2024-01-01 06:00:00+01", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Etc/GMT+5')");
    try expect("2024-01-01 01:00:00+01", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'utc')");
    try expect("2024-01-01 01:00:00+01", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Z')");
    try expect("2023-12-31 19:30:00+01", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Asia/Kolkata')");
    try expect("2023-12-31 14:00:00+01", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Australia/Lord_Howe')");
    // a time the clocks skipped, a time they showed twice
    try expect("2024-03-31 03:30:00+02", "make_timestamptz(2024, 3, 31, 2, 30, 0)");
    try expect("2024-10-27 02:30:00+01", "make_timestamptz(2024, 10, 27, 2, 30, 0)");
    try expect("2024-03-10 08:30:00+01", "make_timestamptz(2024, 3, 10, 2, 30, 0, 'America/New_York')");
    try expect("2024-11-03 07:30:00+01", "make_timestamptz(2024, 11, 3, 1, 30, 0, 'America/New_York')");
    try expect("1890-01-01 12:00:00+00:57:44", "make_timestamptz(1890, 1, 1, 12, 0, 0)");
    try expect("0044-03-15 12:00:00+00:57:44 BC", "make_timestamptz(-44, 3, 15, 12, 0, 0)");
    try expect("4714-11-24 00:57:44+00:57:44 BC", "make_timestamptz(-4714, 11, 24, 0, 0, 0, 'UTC')");
    try expect("2024-01-02 01:00:00+01", "make_timestamptz(2024, 1, 1, 24, 0, 0, 'UTC')");
    try expect("2024-01-01 02:01:01+01", "make_timestamptz(2024, 1, 1, 1, 1, 1, timezone => 'UTC')");
    try expect("2024-01-01 01:01:01+01", "make_timestamptz(2024, 1, 1, 1, 1, sec => 1)");
    try expect("2024-01-01 01:00:00+01", "make_timestamptz(timezone => 'UTC', year => 2024, month => 1, mday => 1, hour => 0, min => 0, sec => 0)");
    try expect(null, "make_timestamptz(2024, 1, 1, 0, 0, 0, NULL)");
    try expect(null, "make_timestamptz(2024, 13, 1, 0, 0, 0, NULL)");
    // out of range once the zone's offset is taken
    try expectError(error.OutOfRange, "make_timestamptz(294276, 12, 31, 23, 59, 59.999999, 'America/New_York')");
    try expectError(error.OutOfRange, "make_timestamptz(-4714, 11, 24, 0, 0, 0, 'Asia/Tokyo')");
    try expectError(error.OutOfRange, "make_timestamptz(-4714, 11, 24, 0, 0, 0, 'Europe/Prague')");
    try expectError(error.OutOfRange, "make_timestamptz(2024, 13, 1, 0, 0, 0, 'UTC')");
    // a zone the module cannot name: the date is read first, as the server does
    try expectError(error.OutOfRange, "make_timestamptz(2024, 13, 1, 0, 0, 0, 'nowhere')");
    try expectError(error.Unsupported, "make_timestamptz(2024, 1, 1, 0, 0, 0, 'nowhere')");
    try expectError(error.Unsupported, "make_timestamptz(2024, 1, 1, 0, 0, 0, 'EST')");
    try expectError(error.Unsupported, "make_timestamptz(2024, 1, 1, 0, 0, 0, '')");
    try expectRefused(error.TypeMismatch, "make_timestamptz(2024, 1, 1, 0, 0, 0, 'UTC', 1)");
    try expectRefused(error.TypeMismatch, "make_timestamptz(2024, 1, 1, 0, 0, 0, 3)");
}

test "make_interval: positional and named, the defaults, the ranges" {
    try expect("00:00:00", "make_interval()");
    try expect("1 year", "make_interval(1)");
    try expect("1 year 2 mons 25 days 05:06:07.5", "make_interval(1, 2, 3, 4, 5, 6, 7.5)");
    try expect("1 day 02:00:00", "make_interval(days => 1, hours => 2)");
    try expect("00:00:01.5", "make_interval(secs => 1.5)");
    try expect("01:30:00", "make_interval(mins => 90, secs => 0.0000005)");
    try expect("00:00:00.000002", "make_interval(secs => 0.0000015)");
    try expect("-00:00:00.000002", "make_interval(secs => -0.0000015)");
    try expect("17 days", "make_interval(weeks => 2, days => 3)");
    try expect("2147483646 days", "make_interval(weeks => 306783378)");
    try expect("178956970 years 7 mons", "make_interval(years => 178956970, months => 7)");
    try expect("-178956970 years -8 mons", "make_interval(years => -178956970, months => -8)");
    try expect("178956970 years 7 mons", "make_interval(months => 2147483647)");
    try expect("2147483647:00:00", "make_interval(hours => 2147483647)");
    try expect("2183275041:07:00", "make_interval(hours => 2147483647, mins => 2147483647)");
    try expect("2562047788:00:53.999616", "make_interval(secs => 9223372036854)");
    try expect("-2562047788:00:54.775808", "make_interval(secs => -9.223372036854775e12)");
    try expect("414544130:46:40", "make_interval(secs => 9.2233e12, hours => -2147483647)");
    try expect("-1 days -00:00:01", "make_interval(days => -1, secs => -1)");
    try expect("00:00:01", "make_interval(secs => 1::bigint)");
    try expect("1 year 2 mons", "make_interval(1::smallint, 2::smallint)");
    try expect("2 years", "make_interval(years => 1 + 1)");
    try expect("1 year", "make_interval(years := 1)");
    try expect("2024-01-02", "make_date(year := 2024, month := 1, day => 2)");
    try expect(null, "make_interval(NULL)");
    try expect(null, "make_interval(secs => NULL)");
    try expect(null, "make_interval(days => NULL, hours => 1)");
    for ([_][]const u8{
        "make_interval(weeks => 306783379)",              "make_interval(weeks => 1, days => 2147483647)",         "make_interval(years => 178956971)",
        "make_interval(years => 178956970, months => 8)", "make_interval(years => -178956970, months => -9)",      "make_interval(months => 2147483647, years => 1)",
        "make_interval(secs => 1e15)",                    "make_interval(secs => 9.3e12)",                         "make_interval(secs => 9223372036855)",
        "make_interval(secs => 9.223372036854775e12)",    "make_interval(hours => 2147483647, secs => 9.2159e12)", "make_interval(secs => -9.2233720368547e12, mins => -1)",
        "make_interval(weeks => 1, secs => 1e300)",
    }) |src| try expectError(error.OutOfRange, src);
    try expectRefused(error.TypeMismatch, "make_interval(1::bigint)");
    try expectRefused(error.TypeMismatch, "make_interval(1.5)");
    try expectRefused(error.TypeMismatch, "make_interval(1, 2, 3, 4, 5, 6, 7, 8)");
    try expectRefused(error.TypeMismatch, "make_interval(foo => 1)");
    try expectRefused(error.Syntax, "make_interval(1, years => 1)");
    try expectRefused(error.Syntax, "make_interval(days => 1, days => 2)");
    try expectRefused(error.Syntax, "make_interval(years => 1, 2)");
    try expectRefused(error.TypeMismatch, "make_interval(hours => 2562047788)");
}

test "date_bin: bins laid out from the origin, the strides the server refuses" {
    try expect("2024-01-15 00:00:00", "date_bin('1 day', '2024-01-15 10:00'::timestamp, '2024-01-01'::timestamp)");
    try expect("2024-01-15 10:15:00", "date_bin('15 minutes', '2024-01-15 10:20:30'::timestamp, '2024-01-01'::timestamp)");
    try expect("2024-01-15 10:07:00", "date_bin('15 minutes', '2024-01-15 10:20:30'::timestamp, '2024-01-01 00:07'::timestamp)");
    // an origin after the source: the bin is rounded down
    try expect("2024-01-01 00:00:00", "date_bin('15 minutes', '2024-01-01 00:03'::timestamp, '2024-01-15 10:00'::timestamp)");
    try expect("2023-12-31 23:45:00", "date_bin('15 minutes', '2023-12-31 23:55'::timestamp, '2024-01-01'::timestamp)");
    try expect("2024-01-15 00:00:00", "date_bin('1 week', '2024-01-15 10:00'::timestamp, '2024-01-01'::timestamp)");
    try expect("2024-01-14 12:00:00", "date_bin('1 day 12:00', '2024-01-15 10:00'::timestamp, '2024-01-01'::timestamp)");
    try expect("2024-01-15 10:00:00.123456", "date_bin('1 microsecond', '2024-01-15 10:00:00.123456'::timestamp, '2024-01-01'::timestamp)");
    try expect("2024-01-14 00:00:00.000013", "date_bin('1 day 00:00:00.000001', '2024-01-15'::timestamp, '2024-01-01'::timestamp)");
    // a timestamptz is cut on UTC instants, a day is 24 hours
    try expect("2024-01-15 01:00:00+01", "date_bin('1 day', '2024-01-15 10:00+00'::timestamptz, '2024-01-01 00:00+00'::timestamptz)");
    try expect("2024-03-31 00:00:00+01", "date_bin('1 day', '2024-03-31 10:00'::timestamptz, '2024-03-01 00:00'::timestamptz)");
    try expect("2024-03-31 09:30:00+02", "date_bin('1 hour', '2024-03-31 10:00'::timestamptz, '2024-03-01 00:30'::timestamptz)");
    // the types: two literals or two dates are timestamptz, a date beside a timestamp a timestamp
    try expect("2024-01-15 00:00:00+01", "date_bin('1 day', '2024-01-15', '2024-01-01')");
    try expect("2024-01-15 00:00:00+01", "date_bin('1 day', '2024-01-15'::date, '2024-01-01'::date)");
    try expect("2024-01-15 00:00:00", "date_bin('1 day', '2024-01-15'::date, '2024-01-01'::timestamp)");
    try expect("2024-01-15 00:00:00", "date_bin('1 day', '2024-01-15'::timestamp, '2024-01-01'::date)");
    try expect("2024-01-15 00:00:00+01", "date_bin('1 day', '2024-01-15'::timestamp, '2024-01-01'::timestamptz)");
    try expect("2024-01-15 00:00:00+01", "date_bin('1 day', '2024-01-15'::timestamptz, '2024-01-01'::timestamp)");
    try expect(null, "date_bin('1 day', NULL, '2024-01-01'::timestamp)");
    try expect(null, "date_bin(NULL, '2024-01-15'::timestamp, '2024-01-01'::timestamp)");
    try expect(null, "date_bin('1 day', '2024-01-15'::timestamp, NULL)");
    // a bin before the year 1 AD, printed in the zone's local mean time
    try expect("0001-12-31 23:57:44+00:57:44 BC", "date_bin('1 day', '0001-01-01'::date, '2024-01-01'::date)");
    // a stride of 0 or less is 22008 (a stride of 0 months too), months are 0A000
    for ([_][]const u8{
        "date_bin('0 minutes', '2024-01-15'::timestamp, '2024-01-01'::timestamp)", "date_bin('-1 hour', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",
        "date_bin('-0 days', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",   "date_bin('0 months', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",
    }) |src| try expectError(error.OutOfRange, src);
    for ([_][]const u8{
        "date_bin('1 month', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",       "date_bin('1 year', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",
        "date_bin('1 day 1 month', '2024-01-15'::timestamp, '2024-01-01'::timestamp)", "date_bin('-1 month', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",
    }) |src| try expectError(error.Unsupported, src);
    for ([_][]const u8{
        "date_bin('90 seconds', '294276-12-31 23:59:59'::timestamp, '4713-11-24 BC'::timestamp)",
        "date_bin('1 microsecond', '294276-12-31 23:59:59.999999'::timestamp, '4714-11-24 BC'::timestamp)",
        "date_bin('2562047788 hours', '2000-01-01'::timestamp, '2024-01-01'::timestamp)",
        "date_bin('2147483647 days', '2000-01-01'::timestamp, '2024-01-01'::timestamp)",
    }) |src| try expectError(error.OutOfRange, src);
    try expectRefused(error.TypeMismatch, "date_bin('1 day', '2024-01-15'::timestamp)");
    try expectRefused(error.TypeMismatch, "date_bin('1 day', time '10:00', time '00:00')");
    try expectRefused(error.TypeMismatch, "date_bin(1, '2024-01-15'::timestamp, '2024-01-01'::timestamp)");
    try expectRefused(error.UnknownColumn, "date_bin(stride => '1 day', '2024-01-15'::timestamp, '2024-01-01'::timestamp)");
}

test "isfinite: every value the module holds is finite, infinity is not a value it reads" {
    try expect("t", "isfinite(date '2024-01-01')");
    try expect("t", "isfinite(timestamp '2024-01-01')");
    try expect("t", "isfinite('2024-01-01'::timestamptz)");
    try expect("t", "isfinite(interval '1 day')");
    try expect("t", "isfinite(time '10:00')");
    try expect(null, "isfinite(NULL::date)");
    try expect(null, "isfinite(NULL::interval)");
    try expectRefused(error.TypeMismatch, "isfinite('2024-01-01')");
    try expectRefused(error.TypeMismatch, "isfinite(NULL)");
    try expectRefused(error.TypeMismatch, "isfinite(1)");
    try expectRefused(error.TypeMismatch, "isfinite(i, i)");
    for ([_][]const u8{ "isfinite('infinity'::date)", "isfinite('-infinity'::timestamp)", "isfinite('infinity'::timestamptz)", "isfinite('infinity'::interval)" }) |src|
        try expectRefused(error.Unsupported, src);
    for ([_][]const u8{ "date_bin('1 day', 'infinity'::timestamp, '2024-01-01'::timestamp)", "date_bin('1 day', '2024-01-01'::timestamp, '-infinity'::timestamp)" }) |src|
        try expectRefused(error.Unsupported, src);
}

test "date_add and date_subtract: the calendar part counted in the zone" {
    try expect("2024-03-31 13:00:00+02", "date_add('2024-03-30 12:00+00'::timestamptz, '1 day')");
    try expect("2024-03-31 14:00:00+02", "date_add('2024-03-30 12:00+00'::timestamptz, '1 day', 'UTC')");
    try expect("2024-03-31 13:00:00+02", "date_add('2024-03-30 12:00+00'::timestamptz, '1 day', 'Europe/Prague')");
    try expect("2024-03-31 14:00:00+02", "date_add('2024-03-30 12:00+00'::timestamptz, '1 day', 'America/New_York')");
    try expect("2024-03-30 14:00:00+01", "date_subtract('2024-03-31 12:00+00'::timestamptz, '1 day', 'Europe/Prague')");
    try expect("2024-03-30 14:00:00+01", "date_subtract('2024-03-31 12:00+00'::timestamptz, '1 day')");
    try expect("2024-02-29 00:00:00+01", "date_add('2024-01-31'::timestamp, '1 month')");
    try expect("2024-02-29 00:00:00+01", "date_add('2024-01-31'::date, '1 month')");
    try expect("2024-02-29 00:00:00+01", "date_add('2024-01-31', '1 month')");
    try expect("2024-02-29 01:00:00+01", "date_add('2024-01-31 00:00+00', '1 month', 'UTC')");
    try expect("2024-02-28 02:00:00+01", "date_add('2024-01-31 00:00+00'::timestamptz, interval '1 mon -1 day 1 hour', 'Pacific/Auckland')");
    try expect("2026-10-26 02:30:00+01", "date_add('2026-10-25 00:30:00+00'::timestamptz, '1 day', 'Europe/Prague')");
    try expect("2026-03-29 03:30:00+02", "date_add('2026-03-28 01:30:00+00'::timestamptz, '1 day', 'Europe/Prague')");
    try expect("2026-03-29 01:30:00+01", "date_subtract('2026-03-30 00:30:00+00'::timestamptz, '1 day 1 hour', 'Europe/Prague')");
    try expect("2026-03-07 14:00:00+01", "date_subtract('2026-03-08 12:00:00+00'::timestamptz, '1 day', 'America/New_York')");
    try expect("2026-03-08 07:00:00+01", "date_subtract('2026-03-09 05:00:00+00'::timestamptz, '1 day', 'America/New_York')");
    try expect("2026-02-09 09:00:00+01", "date_subtract('2026-03-09 07:00:00+00'::timestamptz, '1 mon', 'America/New_York')");
    try expect("2023-12-31 00:00:00+01", "date_subtract(date '2024-01-01', '1 day')");
    try expect("2024-02-01 00:00:00+01", "date_add(date '2024-01-31', interval '1 day', 'UTC')");
    try expect("2024-03-31 13:00:00+02", "date_add(timestamp '2024-03-30 12:00', '1 day', 'UTC')");
    try expect(null, "date_add(NULL, '1 day')");
    try expect(null, "date_add('2024-01-31 00:00+00'::timestamptz, NULL)");
    try expect(null, "date_add('2024-01-31 00:00+00'::timestamptz, '1 day', NULL)");
    for ([_][]const u8{
        "date_add('294276-12-31 23:59:59'::timestamptz, '1 day')",
        "date_add('294276-12-31 23:59:59+00'::timestamptz, '1 day', 'UTC')",
        "date_add('294276-12-31 00:00:00+00'::timestamptz, '1 day', 'Asia/Tokyo')",
        "date_add('4714-11-24 00:00:00+00 BC'::timestamptz, '-1 microsecond', 'UTC')",
        "date_subtract('2026-03-09 07:00:00+00'::timestamptz, '-2147483648 days', 'UTC')",
        "date_subtract('2026-03-09 07:00:00+00'::timestamptz, '-2147483648 mons')",
        "date_subtract(timestamptz '2026-03-09 07:00:00+00', interval '-178956970 years -8 mons')",
    }) |src| try expectError(error.OutOfRange, src);
    // a zone the module cannot name
    try expectError(error.Unsupported, "date_add('2024-01-31 00:00+00'::timestamptz, '1 day', 'Nowhere/City')");
    try expectError(error.Unsupported, "date_add('2024-01-31 00:00+00'::timestamptz, '1 day', 'EST')");
    try expectError(error.Unsupported, "date_add('2024-01-31 00:00+00'::timestamptz, '1 day', '')");
    try expectRefused(error.TypeMismatch, "date_add('2024-01-31 00:00+00'::timestamptz, 1)");
    try expectRefused(error.TypeMismatch, "date_add('2024-01-31 00:00+00'::timestamptz, interval '1 day', interval '3 hours')");
    try expectRefused(error.TypeMismatch, "date_add(1, '1 day')");
    try expectRefused(error.TypeMismatch, "date_subtract(time '10:00', '1 day')");
}

test "columns carry the same values: a null column nulls the call" {
    var row = empty;
    row[0] = "5";
    row[3] = "2024-01-31";
    row[4] = "2024-01-15 10:20:30";
    row[6] = "1 day";
    const got = try run("make_date(i, 1, 1)", row);
    defer if (got) |s| testing.allocator.free(s);
    try testing.expectEqualStrings("0005-01-01", got.?);
    const bin = try run("date_bin(k, w, '2024-01-01'::timestamp)", row);
    defer if (bin) |s| testing.allocator.free(s);
    try testing.expectEqualStrings("2024-01-15 00:00:00", bin.?);
    const nul = try run("make_date(i, 1, 1)", empty);
    try testing.expect(nul == null);
}
