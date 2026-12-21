// SPDX-License-Identifier: MIT
//! Tests that pin what the mutation audit of 2026-12-21 found unpinned in
//! `datetime.zig`; expected values are a PostgreSQL 17.12 server's.

const std = @import("std");
const testing = std.testing;
const pgexpr = @import("root.zig");
const datetime = @import("datetime.zig");
const tz = @import("tz");

const Case = struct { []const u8, []const u8 };

/// `expr` over one row of the columns below; the text the server returns.
fn textOf(a: std.mem.Allocator, expr: []const u8, row: pgexpr.Row) ![]const u8 {
    const cols = [_]pgexpr.Column{
        .{ .name = "changed_at", .type = .of("timestamp with time zone") },
        .{ .name = "started_at", .type = .of("timestamp without time zone") },
        .{ .name = "due", .type = .date },
    };
    var e = try pgexpr.compile(testing.allocator, expr, &cols, null);
    defer e.deinit(testing.allocator);
    return (try e.text(a, row)).?;
}

fn expectCases(a: std.mem.Allocator, cases: []const Case, row: pgexpr.Row) !void {
    for (cases) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        try testing.expectEqualStrings(c[1], try textOf(a, c[0], row));
    }
}

test "literals: offsets, BC, the ends of the range (PostgreSQL 17.12, Europe/Prague)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const row: pgexpr.Row = .{ .values = &.{ null, null, null }, .time_zone = tz.full.find("Europe/Prague").? };
    try expectCases(arena.allocator(), &.{
        .{ "'2026-01-01 10:00:00 GMT'::timestamptz", "2026-01-01 11:00:00+01" },
        .{ "'2026-01-01 10:00:00+15'::timestamptz", "2025-12-31 20:00:00+01" },
        .{ "'2026-01-01 10:00:00+15:59'::timestamptz", "2025-12-31 19:01:00+01" },
        .{ "'2026-01-01 10:00:00+15:59:59'::timestamptz", "2025-12-31 19:00:01+01" },
        .{ "'2026-01-01 10:00:00+01:59'::timestamptz", "2026-01-01 09:01:00+01" },
        .{ "'2026-01-01 10:00:00+01:00:59'::timestamptz", "2026-01-01 09:59:01+01" },
        .{ "'0001-01-01 BC'::timestamp", "0001-01-01 00:00:00 BC" },
        .{ "'0001-01-01 10:00:00 BC'::timestamp", "0001-01-01 10:00:00 BC" },
        // the first timestamp
        .{ "'4714-11-24 00:00:00 BC'::timestamp", "4714-11-24 00:00:00 BC" },
        // a month added across the first year
        .{ "'4714-11-30 00:00:00 BC'::timestamp + '1 month'::interval", "4714-12-30 00:00:00 BC" },
    }, row);
}

test "literals the module refuses, where the server answers an error or rounds" {
    // the server: out of range
    try testing.expectError(error.OutOfRange, datetime.timestamp("4714-11-23 23:59:59.999999 BC"));
    try testing.expectError(error.OutOfRange, datetime.date("2026-02-30", false));
    // the server: time zone displacement out of range, or a form we do not read
    try testing.expectError(error.Unsupported, datetime.timestamptz("2026-01-01 10:00:00+16", null));
    try testing.expectError(error.Unsupported, datetime.timestamptz("2026-01-01 10:00:00 x12", null));
    // times: malformed forms (the server: invalid input syntax)
    const bad_times = [_][]const u8{ "10:3", "+1:30", "10x30", "10:30:", "10:30x00", "10:30:1", "10:30:00.", "10:30:00x5", "10:30:00.1234567" };
    for (bad_times) |s| {
        errdefer std.debug.print("{s}\n", .{s});
        try testing.expectError(error.Unsupported, datetime.time(s));
    }
    try testing.expectEqual(@as(i64, 37_800_123_456), try datetime.time("10:30:00.123456"));
}

test "intervals: ranges and forms" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const row: pgexpr.Row = .{ .values = &.{ null, null, null }, .time_zone = tz.full.find("Europe/Prague").? };
    try expectCases(arena.allocator(), &.{
        .{ "'123456789:00:00'::interval", "123456789:00:00" },
        .{ "'1.5 days 01:00:00'::interval", "1 day 13:00:00" },
        .{ "'1.5 days 1 second'::interval", "1 day 12:00:01" },
        .{ "'1.123456 seconds'::interval", "00:00:01.123456" },
        .{ "'1.5 ms'::interval", "00:00:00.0015" },
        .{ "'5 us'::interval", "00:00:00.000005" },
        // a month is 30 days to a comparison
        .{ "'1 month'::interval = '30 days'::interval", "t" },
    }, row);
    // the server: interval field value out of range
    try testing.expectError(error.OutOfRange, datetime.interval("2562047788 hours 1000000 minutes"));
    try testing.expectError(error.OutOfRange, datetime.interval("4294967295 hours"));
    // the server rounds or reads these (ten digits of hours: 1234567890:00:00); the module does not
    const unread = [_][]const u8{ "1.5 us", "1.5 years", "1.0005 ms", "1.1234567 seconds", ":30:00.12345678", "1:30:00.12345678", "1234567890:00:00" };
    for (unread) |s| {
        errdefer std.debug.print("{s}\n", .{s});
        try testing.expectError(error.Unsupported, datetime.interval(s));
    }
}

test "timestamps and comparisons at the ends, before 2000, in zones" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const row: pgexpr.Row = .{
        .values = &.{ "1999-03-28 00:59:59.5+00", "4714-11-24 00:00:00 BC", "5874897-12-31" },
        .time_zone = tz.full.find("Europe/Prague").?,
    };
    try expectCases(a, &.{
        // half a second before the change to summer time: still +01
        .{ "changed_at", "1999-03-28 01:59:59.5+01" },
        // a date past every timestamp is later, the first timestamp is before the first instant in Prague
        .{ "due > started_at", "t" },
        .{ "due > changed_at", "t" },
        .{ "'4714-11-24 00:00:00 BC'::timestamp < '4714-11-24 00:00:00+00 BC'::timestamptz", "t" },
        // typmod: half away from the server's epoch, 2000-01-01
        .{ "'2026-01-01 00:00:00.123456'::timestamp(5)", "2026-01-01 00:00:00.12346" },
        .{ "'1999-12-31 23:59:59.5'::timestamp(0)", "1999-12-31 23:59:59" },
        .{ "'1999-12-31 23:59:59.4'::timestamp(0)", "1999-12-31 23:59:59" },
        .{ "'1999-12-31 23:59:59.65'::timestamp(1)", "1999-12-31 23:59:59.6" },
        .{ "'1999-12-31 23:59:59.55'::timestamp(1)", "1999-12-31 23:59:59.5" },
    }, row);
    // started_at (the first timestamp) against a timestamptz column
    const row2: pgexpr.Row = .{
        .values = &.{ "4714-11-24 00:00:00+00 BC", "4714-11-24 00:00:00 BC", null },
        .time_zone = tz.full.find("Europe/Prague").?,
    };
    try expectCases(a, &.{.{ "started_at < changed_at", "t" }}, row2);
}

test "printing offsets" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const us = usec: {
        const t = try datetime.timestamp("2026-01-01 10:00:00");
        break :usec t;
    };
    const s = datetime.usecs_per_sec;
    // server: UTC prints +00, Asia/Kolkata +05:30, America/St_Johns -03:30
    try testing.expectEqualStrings("2026-01-01 10:00:00+00", try datetime.printTimestamp(a, us, 0));
    try testing.expectEqualStrings("2026-01-01 15:30:00+05:30", try datetime.printTimestamp(a, us + 5 * 3600 * s + 1800 * s, 19800 * s));
    try testing.expectEqualStrings("2026-01-01 06:30:00-03:30", try datetime.printTimestamp(a, us - 3 * 3600 * s - 1800 * s, -12600 * s));
}

test "where the server's own answer is broken at the edge of 64 bits, the module refuses" {
    // PostgreSQL 17.12: '294276-12-31 23:59:59.5'::timestamp(0) is 294277-01-01 00:00:00, a value beyond its
    // range that it then cannot read back or add to; time '18:00' + interval '2562047788 hours' is
    // 13:58:10.448384, a 64-bit sum wrapped round. Subtracting does not overflow there: 14:00:00.
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const row: pgexpr.Row = .{ .values = &.{ null, null, null } };
    for ([_][]const u8{
        "'294276-12-31 23:59:59.5'::timestamp(0)",
        "time '18:00:00' + interval '2562047788 hours'",
    }) |src| try testing.expectError(error.Unsupported, textOf(arena.allocator(), src, row));
    try expectCases(arena.allocator(), &.{
        .{ "time '18:00:00' - interval '2562047788 hours'", "14:00:00" },
        .{ "'294276-12-31 23:59:59.4'::timestamp(0)", "294276-12-31 23:59:59" },
    }, row);
}

test "age borrows each field from the next; the ISO year before the era (mutation 2026-12-21, PostgreSQL 17.12)" {
    const cols = [_]pgexpr.Column{};
    const cases = [_][2][]const u8{
        .{ "00:00:00.5", "age('2026-01-01 10:00:00'::timestamp, '2026-01-01 09:59:59.5'::timestamp)" },
        .{ "23:59:30", "age('2026-01-01 10:00:00'::timestamp, '2025-12-31 10:00:30'::timestamp)" },
        .{ "23:30:00", "age('2026-01-01 10:00:00'::timestamp, '2025-12-31 10:30:00'::timestamp)" },
        .{ "9 mons 26 days", "age('2026-01-15'::timestamp, '2025-03-20'::timestamp)" },
        // a fraction borrowed all the way to the day
        .{ "23:59:59.5", "age('2026-01-02 10:00:00'::timestamp, '2026-01-01 10:00:00.5'::timestamp)" },
        .{ "-9 mons -26 days -00:00:00.25", "age('2025-03-20'::timestamp, '2026-01-15 00:00:00.25'::timestamp)" },
        .{ "-2", "extract(isoyear from '0001-01-01 BC'::date)" },
        .{ "-3", "extract(isoyear from '0002-01-01 BC'::date)" },
        .{ "53", "extract(week from '0002-01-01 BC'::date)" },
    };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for (cases) |c| {
        var e = try pgexpr.compile(testing.allocator, c[1], &cols, null);
        defer e.deinit(testing.allocator);
        try testing.expectEqualStrings(c[0], (try e.text(arena.allocator(), .{ .values = &.{} })).?);
    }
}
