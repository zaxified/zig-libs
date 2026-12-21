// SPDX-License-Identifier: MIT
//! Replay of `testdata/icu_names_golden.txt`: month and weekday names in the
//! format (genitive) and stand-alone (nominative) forms, wide and abbreviated,
//! in the case ICU wrote them and in upper and lower case, each with the date
//! ICU's `SimpleDateFormat.parse` reads from it. The table is made by
//! `tools/icu_names_oracle.sh`; no ICU runs here. `parseLocale` must give ICU's
//! date for every row, except the rows of the four documented gaps below.

const std = @import("std");
const dt = @import("root.zig");
const testing = std.testing;

/// A disagreement with ICU that is known and not fixed (findings of 2026-12-21).
/// The test fails when a gap's count changes in either direction, so a fix
/// has to remove the gap here and a new disagreement cannot hide in one.
const Gap = enum {
    /// de `Di`, cy `Gwe`: the stand-alone abbreviated weekday differs from the
    /// format one (`Di.`, `Gwen`) and the table holds the format one only.
    standalone_abbreviated_weekday,
    /// am `ማክሰ፣ ጃን 6 2026`: the pattern's separator U+1363 after the weekday.
    ethiopic_comma_after_weekday,
    /// az, tr: the capital of `ı` is `I` (`SALI`, `AXŞAMI`, `IYUN` for `iyun`);
    /// our fold takes `I` to `i` only.
    turkic_capital_i,
    /// el: Python's upper case of `ΐ` is the decomposed `Ϊ́` (U+0399 U+0308 U+0301),
    /// which is not the composed letter of the name.
    greek_decomposed_capital,
};

const gap_counts = [_]struct { Gap, usize }{
    .{ .standalone_abbreviated_weekday, 42 },
    .{ .ethiopic_comma_after_weekday, 12 },
    .{ .turkic_capital_i, 5 },
    .{ .greek_decomposed_capital, 4 },
};

fn gapOf(name: []const u8, form: []const u8, text: []const u8) ?Gap {
    const eql = std.mem.eql;
    if ((eql(u8, name, "de") or eql(u8, name, "cy")) and std.mem.startsWith(u8, form, "yMMMEd-standalone")) return .standalone_abbreviated_weekday;
    if (eql(u8, name, "am") and std.mem.startsWith(u8, form, "yMMMEd")) return .ethiopic_comma_after_weekday;
    if ((eql(u8, name, "az") or eql(u8, name, "tr")) and std.mem.endsWith(u8, form, "-upper")) return .turkic_capital_i;
    if (eql(u8, name, "el") and std.mem.endsWith(u8, form, "-upper") and std.mem.indexOf(u8, text, "\u{0308}\u{0301}") != null) return .greek_decomposed_capital;
    return null;
}

test "parseLocale reads month and weekday names the way ICU does (frozen oracle table)" {
    const golden = @embedFile("testdata/icu_names_golden.txt");
    var lines = std.mem.splitScalar(u8, golden, '\n');
    var rows: usize = 0;
    var bad: usize = 0;
    var gaps: [gap_counts.len]usize = @splat(0);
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
            if (gapOf(name, form, text)) |g| {
                gaps[@backingInt(g)] += 1;
                continue;
            }
            std.debug.print("{s} [{s}] '{s}': {t}, ICU {s}\n", .{ name, form, text, err, want });
            bad += 1;
            continue;
        };
        if (got.year != y or got.month != m or got.day != d) {
            if (gapOf(name, form, text) != null) return error.GapRowReadWrongly;
            std.debug.print("{s} [{s}] '{s}': {d}-{d}-{d}, ICU {s}\n", .{ name, form, text, got.year, got.month, got.day, want });
            bad += 1;
        }
    }
    try testing.expect(locales >= 60);
    try testing.expect(rows >= 7_000);
    try testing.expectEqual(@as(usize, 0), bad);
    for (gap_counts) |gc| try testing.expectEqual(gc[1], gaps[@backingInt(gc[0])]);
}
