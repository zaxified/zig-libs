// SPDX-License-Identifier: MIT
//! Replay of `testdata/icu_names_golden.txt`: month and weekday names in the
//! format (genitive) and stand-alone (nominative) forms, wide and abbreviated,
//! in the case ICU wrote them and in upper and lower case, each with the date
//! ICU's `SimpleDateFormat.parse` reads from it. The table is made by
//! `tools/icu_names_oracle.sh`; no ICU runs here. `parseLocale` must give ICU's
//! date for every row (ICU 79.1, CLDR 49: 7420 rows; the four disagreements of 2026-12-21 are fixed: stand-alone
//! abbreviated weekdays, punctuation after the weekday, Turkic `I`, decomposed Greek capitals).

const std = @import("std");
const dt = @import("root.zig");
const testing = std.testing;

test "parseLocale reads month and weekday names the way ICU does (frozen oracle table)" {
    const golden = @embedFile("testdata/icu_names_golden.txt");
    var lines = std.mem.splitScalar(u8, golden, '\n');
    var rows: usize = 0;
    var bad: usize = 0;
    var locales: usize = 0;
    var last: []const u8 = "";
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var cols = std.mem.splitScalar(u8, line, '\t');
        const name = cols.next().?;
        const form = cols.next().?;
        const text = cols.next().?;
        const want = cols.next().?;
        if (!std.mem.eql(u8, name, last)) {
            locales += 1;
            last = name;
        }
        const loc = dt.localeDates(name) orelse return error.UnknownLocaleInGolden;
        const y = try std.fmt.parseInt(i32, want[0..4], 10);
        const m = try std.fmt.parseInt(u32, want[5..7], 10);
        const d = try std.fmt.parseInt(u32, want[8..10], 10);
        rows += 1;
        const got = dt.parseLocale(text, loc, .{ .style = .long }) catch |err| {
            std.debug.print("{s} [{s}] '{s}': {t}, ICU {s}\n", .{ name, form, text, err, want });
            bad += 1;
            continue;
        };
        if (got.year != y or got.month != m or got.day != d) {
            std.debug.print("{s} [{s}] '{s}': {d}-{d}-{d}, ICU {s}\n", .{ name, form, text, got.year, got.month, got.day, want });
            bad += 1;
        }
    }
    try testing.expect(locales >= 60);
    try testing.expect(rows >= 7_420);
    try testing.expectEqual(@as(usize, 0), bad);
}

test "month and weekday names are ICU's, every context and width (frozen oracle table)" {
    const golden = @embedFile("testdata/icu_name_sets_golden.txt");
    var lines = std.mem.splitScalar(u8, golden, '\n');
    var rows: usize = 0;
    var bad: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var cols = std.mem.splitScalar(u8, line, '\t');
        const loc = dt.localeDates(cols.next().?) orelse return error.UnknownLocaleInGolden;
        const month = std.mem.eql(u8, cols.next().?, "month");
        const context = std.meta.stringToEnum(dt.NameContext, cols.next().?).?;
        const width = std.meta.stringToEnum(dt.NameWidth, cols.next().?).?;
        var names = std.mem.splitScalar(u8, cols.next().?, '|');
        var n: u32 = 0;
        while (names.next()) |want| {
            n += 1;
            const got = (if (month) loc.monthName(n, width, context) else loc.dayName(n, width, context)).?;
            if (!std.mem.eql(u8, got, want)) {
                std.debug.print("{s} {t} {t} {d}: '{s}', ICU '{s}'\n", .{ loc.name(), context, width, n, got, want });
                bad += 1;
            }
        }
        try testing.expectEqual(@as(u32, if (month) 12 else 7), n);
        rows += 1;
    }
    try testing.expectEqual(@as(usize, 656), rows);
    try testing.expectEqual(@as(usize, 0), bad);
}
