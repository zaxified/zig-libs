// SPDX-License-Identifier: MIT

//! Boundary tests of numseries' pure part: the edges of every range check
//! (calendar, token limits, the digit and month/day fields `match` reads).
//! Expected values are the Gregorian calendar and the SPEC's limits
//! (16 tokens, 40 bytes, 18 counter digits), not what the code returns.

const std = @import("std");
const testing = std.testing;
const ns = @import("root.zig");

fn d(year: u16, month: u8, day: u8) ns.Date {
    return .{ .year = year, .month = month, .day = day };
}

test "Date.valid: the calendar's edges" {
    // years 0..9999
    try testing.expect(d(9999, 12, 31).valid());
    try testing.expect(!d(10000, 1, 1).valid());
    // leap years: every 4th, not every 100th, but every 400th
    try testing.expect(d(2024, 2, 29).valid());
    try testing.expect(d(2000, 2, 29).valid());
    try testing.expect(!d(1900, 2, 29).valid());
    try testing.expect(!d(2100, 2, 29).valid());
    try testing.expect(!d(2026, 2, 29).valid());
    try testing.expect(d(1900, 2, 28).valid());
    try testing.expect(!d(2022, 2, 30).valid());
    // 30-day months
    for ([_]u8{ 4, 6, 9, 11 }) |m| {
        try testing.expect(d(2026, m, 30).valid());
        try testing.expect(!d(2026, m, 31).valid());
    }
    // 31-day months
    for ([_]u8{ 1, 3, 5, 7, 8, 10, 12 }) |m| {
        try testing.expect(d(2026, m, 31).valid());
        try testing.expect(!d(2026, m, 32).valid());
    }
    // month and day 0, month 13
    try testing.expect(!d(2026, 0, 1).valid());
    try testing.expect(!d(2026, 1, 0).valid());
    try testing.expect(!d(2026, 13, 1).valid());
    try testing.expect(d(2026, 1, 1).valid());
    try testing.expect(d(2026, 12, 1).valid());
}

test "parse: the limits of 16 tokens and 40 bytes, tokens as written" {
    // 7 x {YY}, 7 literal dashes, the counter and a trailing dash: 16 tokens
    const sixteen = "{YY}-{YY}-{YY}-{YY}-{YY}-{YY}-{YY}-{#}-";
    const p = try ns.Pattern.parse(sixteen);
    try testing.expectEqual(@as(usize, 16), p.tokens().len);
    try testing.expectEqual(@as(u8, 7 * 2 + 7 + 1 + 1), p.len);
    // a 17th piece is refused
    try testing.expectError(error.TooLong, ns.Pattern.parse(sixteen ++ "{YY}"));
    // exactly 40 bytes fit, 41 do not
    const forty = comptime &@as([38]u8, @splat('x'));
    const q = try ns.Pattern.parse(forty ++ "{##}");
    try testing.expectEqual(@as(u8, 40), q.len);
    try testing.expectError(error.TooLong, ns.Pattern.parse(forty ++ "x{##}"));
    // the tokens are exactly the pieces: no empty literal at either end
    const r = try ns.Pattern.parse("{YY}{MM}{DD}{####}");
    try testing.expectEqual(@as(usize, 4), r.tokens().len);
    try testing.expectEqual(@as(ns.Token, .year2), r.tokens()[0]);
    try testing.expectEqual(@as(ns.Token, .{ .counter = 4 }), r.tokens()[3]);
    // a literal after the last token is kept
    const t = try ns.Pattern.parse("{##}-X");
    try testing.expectEqual(@as(usize, 2), t.tokens().len);
    try testing.expectEqual(@as(u8, 4), t.len);
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("07-X", try t.format(&buf, d(2026, 12, 16), 7));
    // an empty token after a complete one is unknown, not unclosed
    try testing.expectError(error.UnknownToken, ns.Pattern.parse("{##}{}"));
    try testing.expectError(error.UnknownToken, ns.Pattern.parse("{}"));
}

test "match: month, day and counter fields are read strictly" {
    const p = try ns.Pattern.parse("{YYYY}{MM}{DD}-{###}");
    try testing.expect(p.match("20261216-007") != null);
    try testing.expect(p.match("20260101-001") != null);
    try testing.expect(p.match("20261231-999") != null);
    try testing.expect(p.match("20260001-007") == null); // month 0
    try testing.expect(p.match("20261301-007") == null); // month 13
    try testing.expect(p.match("20261200-007") == null); // day 0
    try testing.expect(p.match("20261232-007") == null); // day 32
    try testing.expect(p.match("20261216-000") == null); // counter 0
    // a sign or any non-digit is not a digit
    try testing.expect(p.match("20261216-+07") == null);
    try testing.expect(p.match("2026+216-007") == null);
    try testing.expect(p.match("2026121a-007") == null);
    try testing.expect(p.match("20261216-0 7") == null);
    // too short or too long
    try testing.expect(p.match("20261216-07") == null);
    try testing.expect(p.match("20261216-0070") == null);
    const m = p.match("20261216-042").?;
    try testing.expectEqual(@as(u64, 42), m.counter);
    try testing.expectEqual(@as(?u16, 2026), m.year);
    try testing.expectEqual(@as(?u8, 12), m.month);
    try testing.expectEqual(@as(?u8, 16), m.day);
    // base 10: "10" is ten, not sixteen
    try testing.expectEqual(@as(u64, 10), p.match("20261216-010").?.counter);
    const y2 = try ns.Pattern.parse("{YY}-{#}");
    try testing.expectEqual(@as(?u16, 10), y2.match("10-5").?.year);
    try testing.expect(y2.match("1a-5") == null);
}

test "periodKey: the year is always four digits, month and day in order" {
    var key: [10]u8 = undefined;
    const yy = try ns.Pattern.parse("{YY}{MM}{DD}{#}");
    try testing.expectEqualStrings("2026-12-16", try yy.periodKey(d(2026, 12, 16), &key));
    try testing.expectEqualStrings("0099-01-02", try yy.periodKey(d(99, 1, 2), &key));
    const ym = try ns.Pattern.parse("{YY}{MM}{#}");
    try testing.expectEqualStrings("2026-05", try ym.periodKey(d(2026, 5, 31), &key));
    const y = try ns.Pattern.parse("{YY}{#}");
    try testing.expectEqualStrings("2007", try y.periodKey(d(2007, 5, 31), &key));
}

test "periodKey refuses an invalid date: a five-digit year, February 30, month 0, for every reset" {
    var key: [10]u8 = undefined;
    for ([_][]const u8{ "{YY}{MM}{DD}{#}", "{YY}{MM}{#}", "{YYYY}{#}", "{#}" }) |text| {
        const p = try ns.Pattern.parse(text);
        // 65535 printed as "65535-12-31" would not fit `key`
        try testing.expectError(error.InvalidDate, p.periodKey(d(65535, 12, 31), &key));
        try testing.expectError(error.InvalidDate, p.periodKey(d(10000, 1, 1), &key));
        try testing.expectError(error.InvalidDate, p.periodKey(d(2026, 2, 30), &key));
        try testing.expectError(error.InvalidDate, p.periodKey(d(2026, 0, 1), &key));
        try testing.expectEqual(@as(usize, switch (p.reset) {
            .never => 0,
            .year => 4,
            .month => 7,
            .day => 10,
        }), (try p.periodKey(d(9999, 12, 31), &key)).len);
    }
}

test "format: every token shows its own date part, padded" {
    var buf: [32]u8 = undefined;
    const p = try ns.Pattern.parse("{YYYY}|{YY}|{MM}|{DD}|{####}");
    try testing.expectEqualStrings("2007|07|03|09|0042", try p.format(&buf, d(2007, 3, 9), 42));
    try testing.expectEqualStrings("0099|99|11|30|0042", try p.format(&buf, d(99, 11, 30), 42));
    try testing.expectEqualStrings("2026|26|12|31|9999", try p.format(&buf, d(2026, 12, 31), 9999));
    // the counter is a number, not a string of 9s: 9998 is still fine
    try testing.expectEqualStrings("2026|26|12|31|9998", try p.format(&buf, d(2026, 12, 31), 9998));
    // maxCounter of 1 digit and 18 digits
    try testing.expectEqual(@as(u64, 9), (try ns.Pattern.parse("{#}")).maxCounter());
    try testing.expectEqual(@as(u64, 999_999_999_999_999_999), (try ns.Pattern.parse("{##################}")).maxCounter());
    // a counter wider than its field is refused, never truncated
    const one = try ns.Pattern.parse("{#}");
    try testing.expectEqualStrings("9", try one.format(&buf, d(2026, 1, 1), 9));
    try testing.expectError(error.CounterExhausted, one.format(&buf, d(2026, 1, 1), 10));
}

test "digitsOnly and gaps: buffer edges" {
    var b: [4]u8 = undefined;
    try testing.expectEqualStrings("1234", ns.digitsOnly("A-12/34", &b).?);
    try testing.expect(ns.digitsOnly("A-12/345", &b) == null);
    try testing.expectEqualStrings("", ns.digitsOnly("ABC", &b).?);
    try testing.expectEqualStrings("9", ns.digitsOnly("x9x", b[0..1]).?);
    try testing.expect(ns.digitsOnly("x98x", b[0..1]) == null);
    var out: [3]u64 = undefined;
    // room for exactly the gaps there are, and one more gap than room
    try testing.expectEqualSlices(u64, &.{ 2, 4 }, ns.gaps(&.{ 1, 3, 5 }, 5, &out));
    try testing.expectEqualSlices(u64, &.{ 2, 4, 6 }, ns.gaps(&.{ 1, 3, 5 }, 6, &out));
    try testing.expectEqualSlices(u64, &.{ 2, 4, 6 }, ns.gaps(&.{ 1, 3, 5 }, 8, &out));
    // `last` itself is counted, and a series that stops short has no gap
    try testing.expectEqualSlices(u64, &.{3}, ns.gaps(&.{ 1, 2 }, 3, &out));
    try testing.expectEqualSlices(u64, &.{}, ns.gaps(&.{ 1, 2 }, 2, &out));
    try testing.expectEqualSlices(u64, &.{}, ns.gaps(&.{ 1, 2 }, 0, &out));
    try testing.expectEqualSlices(u64, &.{1}, ns.gaps(&.{2}, 2, &out));
}
