// SPDX-License-Identifier: MIT
// The serial numbers of dates and the sheet name rules follow XlsxWriter
// (BSD-2-Clause, commit 6cb4444f8b38c2fe0a8b7668bb7e94d8f57113b3) and
// rust_xlsxwriter; see ../NOTICE.

//! What a cell holds, and the names of cells and sheets. The types carry no
//! writer state, so that a reader can give the same ones back.

const std = @import("std");
const datefmt = @import("datefmt");
const text = @import("text.zig");

pub const max_rows = 1_048_576;
pub const max_columns = 16_384;
/// UTF-16 units of a sheet name.
pub const max_sheet_name = 31;
/// Bytes of a link's address that Excel takes.
pub const max_url = 2079;
/// Links one sheet can hold.
pub const max_links = 65_530;
/// UTF-16 units of a formula that Excel takes.
pub const max_formula = 8192;
/// Significant digits a number keeps in Excel.
pub const max_digits = 15;

/// A day of the Gregorian calendar, without a time zone.
pub const Date = struct { year: i32, month: u8, day: u8 };

/// A time of day. `24:00:00` is allowed, as databases have it.
pub const Time = struct { hour: u8, minute: u8 = 0, second: u8 = 0, microsecond: u32 = 0 };

pub const DateTime = struct { date: Date, time: Time };

pub const Link = struct {
    /// Written as it is but for characters a URL cannot hold, which are
    /// percent-encoded, a `%` that starts no escape included. Whether it is safe
    /// to open is the caller's question (`safelink`).
    url: []const u8,
    text: []const u8,
};

pub const Value = union(enum) {
    /// No cell is written, unless the style needs one.
    empty,
    /// UTF-8. Never evaluated: `=1+1` stays text.
    text: []const u8,
    /// Decimal digits with `.`, an optional sign and exponent, as a database
    /// prints them; also `NaN`, `Infinity`, `-Infinity`. A number with more
    /// than `max_digits` significant digits, or one a workbook cannot hold,
    /// is written as text so that nothing is lost, and counted.
    number: []const u8,
    /// Must be finite. One a workbook cannot hold is written as text, and counted.
    float: f64,
    boolean: bool,
    /// 1900-01-01 to 9999-12-31, else `error.DateOutOfRange`.
    date: Date,
    time: Time,
    /// `24:00` is midnight of the next day.
    datetime: DateTime,
    link: Link,
};

pub const DateError = error{ InvalidDate, DateOutOfRange };

/// 9999-12-31.
const last_serial = 2_958_465;

/// The day number a workbook stores (the 1900 system). Day 60 is Excel's
/// 29 February 1900, which never was: it is never produced.
pub fn serialFromDate(d: Date) DateError!u32 {
    if (d.month < 1 or d.month > 12 or d.day < 1) return error.InvalidDate;
    if (d.year < 1900 or d.year > 9999) return error.DateOutOfRange;
    if (d.day > datefmt.daysInMonth(d.year, d.month)) return error.InvalidDate;
    const day = datefmt.ymdToEpochDay(d.year, d.month, d.day);
    const before_march = d.year == 1900 and d.month <= 2;
    return @intCast(day + @as(i64, if (before_march) 25568 else 25569));
}

/// The day of a stored number. 0 and 60 name no day.
pub fn dateFromSerial(serial: u32) DateError!Date {
    if (serial == 0 or serial == 60) return error.InvalidDate;
    if (serial > last_serial) return error.DateOutOfRange;
    const offset: i64 = if (serial < 60) 25568 else 25569;
    const p = datefmt.epochDayToYmd(@as(i64, serial) - offset);
    return .{ .year = p.year, .month = @intCast(p.month), .day = @intCast(p.day) };
}

/// The fraction of a day.
pub fn fractionFromTime(t: Time) DateError!f64 {
    if (t.minute > 59 or t.second > 59 or t.microsecond > 999_999) return error.InvalidDate;
    if (t.hour > 24 or (t.hour == 24 and (t.minute != 0 or t.second != 0 or t.microsecond != 0)))
        return error.InvalidDate;
    const seconds = @as(u32, t.hour) * 3600 + @as(u32, t.minute) * 60 + t.second;
    const us = @as(u64, seconds) * 1_000_000 + t.microsecond;
    return @as(f64, @floatFromInt(us)) / 86_400_000_000.0;
}

/// The day and the fraction together, always on the day of `d` but for `24:00`.
pub fn serialFromDateTime(d: DateTime) DateError!f64 {
    const day = try serialFromDate(d.date);
    const fraction = try fractionFromTime(d.time);
    // Day 60 is skipped.
    const after: u32 = if (day == 59) 61 else day + 1;
    if (fraction == 1) {
        if (after > last_serial) return error.DateOutOfRange;
        return @floatFromInt(after);
    }
    const midnight: f64 = @floatFromInt(day + 1);
    const sum = @as(f64, @floatFromInt(day)) + fraction;
    // A double far from zero has no room for the last microseconds of a day.
    return if (sum < midnight) sum else std.math.nextAfter(f64, midnight, 0);
}

/// Whether a workbook can hold the finite `v` as a number: Excel's largest and
/// smallest magnitudes.
pub fn holds(v: f64) bool {
    return v == 0 or (@abs(v) <= 9.99999999999999e307 and @abs(v) >= 2.2250738585072014e-308);
}

pub const Number = enum {
    /// Goes into the file as a number.
    number,
    /// Written as text: too many digits, too large, too small, or not finite.
    text,
};

/// How a digit string is written; `error.InvalidNumber` if it is none.
pub fn classifyNumber(s: []const u8) error{InvalidNumber}!Number {
    for ([_][]const u8{ "NaN", "Infinity", "-Infinity" }) |special| {
        if (std.mem.eql(u8, s, special)) return .text;
    }
    var i: usize = 0;
    if (i < s.len and s[i] == '-') i += 1;
    const int_from = i;
    while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
    if (i == int_from) return error.InvalidNumber;
    const int = s[int_from..i];
    var frac: []const u8 = "";
    if (i < s.len and s[i] == '.') {
        i += 1;
        const from = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == from) return error.InvalidNumber;
        frac = s[from..i];
    }
    if (i < s.len and (s[i] == 'e' or s[i] == 'E')) {
        i += 1;
        if (i < s.len and (s[i] == '+' or s[i] == '-')) i += 1;
        const from = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == from) return error.InvalidNumber;
    }
    if (i != s.len) return error.InvalidNumber;

    while (frac.len > 0 and frac[frac.len - 1] == '0') frac = frac[0 .. frac.len - 1];
    var lead: usize = 0;
    while (lead < int.len and int[lead] == '0') lead += 1;
    // Zeros that end an integer say only how large it is.
    var end = int.len;
    if (frac.len == 0) {
        while (end > lead and int[end - 1] == '0') end -= 1;
    }
    var digits = end - lead + frac.len;
    var zero = false;
    if (lead == int.len) {
        var z: usize = 0;
        while (z < frac.len and frac[z] == '0') z += 1;
        digits = frac.len - z;
        zero = digits == 0;
    }
    if (digits > max_digits) return .text;
    const v = std.fmt.parseFloat(f64, s) catch return error.InvalidNumber;
    // Digits that are not all zeros but give 0 are too small.
    return if (holds(v) and (zero or v != 0)) .number else .text;
}

/// Bytes `cellName` needs at most ("XFD1048576").
pub const cell_name_len = 10;

/// "A1" for row 0, column 0. `row < max_rows`, `col < max_columns`.
pub fn cellName(buf: *[cell_name_len]u8, row: u32, col: u32) []const u8 {
    var letters: [3]u8 = undefined;
    const col_name = columnName(&letters, col);
    return std.mem.print(buf, "{s}{d}", .{ col_name, row + 1 }) catch unreachable;
}

/// "A" for column 0, "XFD" for the last one.
pub fn columnName(buf: *[3]u8, col: u32) []const u8 {
    var n = col + 1;
    var i: usize = buf.len;
    while (n != 0) {
        n -= 1;
        i -= 1;
        buf[i] = 'A' + @as(u8, @intCast(n % 26));
        n /= 26;
    }
    return buf[i..];
}

/// A rectangle of cells, both ends included, counted from 0.
pub const Range = struct { first_row: u32, last_row: u32, first_col: u32, last_col: u32 };

fn forbiddenInName(c: u8) bool {
    return switch (c) {
        '*', '?', ':', '[', ']', '\\', '/' => true,
        else => c < 0x20,
    };
}

/// Whether Excel takes `name` for a sheet. "History" it keeps to itself. A
/// name with a `_xHHHH_` in it is refused too: it might be read as another.
pub fn validSheetName(name: []const u8) bool {
    if (name.len == 0 or !text.isPlain(name) or text.hasEscape(name)) return false;
    if (text.utf16Units(name) > max_sheet_name) return false;
    if (name[0] == '\'' or name[name.len - 1] == '\'') return false;
    for (name) |c| if (forbiddenInName(c)) return false;
    return !std.ascii.eqlIgnoreCase(name, "History");
}

/// Bytes `sheetName` needs at most.
pub const sheet_name_len = max_sheet_name * 3;

/// A valid sheet name made from any title: forbidden characters and the `_` that
/// starts a `_xHHHH_` become spaces, the rest is cut. "Sheet1" when nothing is left.
pub fn sheetName(buf: *[sheet_name_len]u8, raw: []const u8) []const u8 {
    const fallback = "Sheet1";
    if (!std.unicode.utf8ValidateSlice(raw)) return fallback;
    var n: usize = 0;
    var units: usize = 0;
    var i: usize = 0;
    while (i < raw.len) {
        const len = std.unicode.utf8ByteSequenceLength(raw[i]) catch unreachable;
        var ch = raw[i..][0..len];
        i += len;
        if (len == 1 and forbiddenInName(ch[0])) ch = " ";
        if (ch[0] == '_' and text.startsEscape(raw[i - 1 ..])) ch = " ";
        if (len == 3 and ch[0] == 0xEF and ch[1] == 0xBF and ch[2] >= 0xBE) ch = " ";
        // Nothing may start the name that would have to be trimmed.
        if (n == 0 and (ch[0] == ' ' or ch[0] == '\'')) continue;
        units += if (len == 4) 2 else 1;
        if (units > max_sheet_name) break;
        @memcpy(buf[n..][0..ch.len], ch);
        n += ch.len;
    }
    while (n > 0 and (buf[n - 1] == ' ' or buf[n - 1] == '\'')) n -= 1;
    if (n == 0 or !validSheetName(buf[0..n])) return fallback;
    return buf[0..n];
}

test "serial numbers of dates" {
    const expect = std.testing.expectEqual;
    try std.testing.expectError(error.DateOutOfRange, serialFromDate(.{ .year = 1899, .month = 12, .day = 31 }));
    try expect(1, try serialFromDate(.{ .year = 1900, .month = 1, .day = 1 }));
    try expect(59, try serialFromDate(.{ .year = 1900, .month = 2, .day = 28 }));
    try std.testing.expectError(error.InvalidDate, serialFromDate(.{ .year = 1900, .month = 2, .day = 29 }));
    try expect(61, try serialFromDate(.{ .year = 1900, .month = 3, .day = 1 }));
    try expect(46023, try serialFromDate(.{ .year = 2026, .month = 1, .day = 1 }));
    try expect(2958465, try serialFromDate(.{ .year = 9999, .month = 12, .day = 31 }));
    try std.testing.expectError(error.DateOutOfRange, serialFromDate(.{ .year = 10000, .month = 1, .day = 1 }));
    try std.testing.expectError(error.InvalidDate, serialFromDate(.{ .year = 2025, .month = 2, .day = 29 }));
    for ([_]u32{ 1, 59, 61, 46023, 2958465 }) |n| try expect(n, try serialFromDate(try dateFromSerial(n)));
    try std.testing.expectError(error.InvalidDate, dateFromSerial(60));
    try std.testing.expectError(error.InvalidDate, dateFromSerial(0));
}

test "fraction of a day" {
    try std.testing.expectEqual(@as(f64, 0.5), try fractionFromTime(.{ .hour = 12 }));
    try std.testing.expectEqual(@as(f64, 1.0), try fractionFromTime(.{ .hour = 24 }));
    try std.testing.expectError(error.InvalidDate, fractionFromTime(.{ .hour = 24, .second = 1 }));
    try std.testing.expectError(error.InvalidDate, fractionFromTime(.{ .hour = 0, .minute = 60 }));
}

test "numbers that would lose digits become text" {
    const expect = std.testing.expectEqual;
    try expect(Number.number, try classifyNumber("123456789012345"));
    try expect(Number.text, try classifyNumber("1234567890123456"));
    try expect(Number.number, try classifyNumber("-0.000"));
    try expect(Number.number, try classifyNumber("000123456789012345.0000"));
    try expect(Number.number, try classifyNumber("0.000000123456789012345"));
    try expect(Number.text, try classifyNumber("0.0000001234567890123456"));
    try expect(Number.text, try classifyNumber("12345678901234.56"));
    try expect(Number.text, try classifyNumber("NaN"));
    try expect(Number.text, try classifyNumber("-Infinity"));
    try expect(Number.text, try classifyNumber("1e308"));
    try expect(Number.text, try classifyNumber("1e-400"));
    try expect(Number.number, try classifyNumber("1.5E+10"));
    for ([_][]const u8{ "", "-", "+1", "1.", ".5", "1,5", "1e", "0x10", "1_000", "inf", " 1" }) |bad|
        try std.testing.expectError(error.InvalidNumber, classifyNumber(bad));
}

test "zeros that end an integer are not digits to lose" {
    const expect = std.testing.expectEqual;
    try expect(Number.number, try classifyNumber("1000000000000000"));
    try expect(Number.number, try classifyNumber("-120000000000000000000"));
    try expect(Number.number, try classifyNumber("25000000000000000000.000"));
    try expect(Number.text, try classifyNumber("1000000000000001"));
    try expect(Number.text, try classifyNumber("1000000000000000.5"));
}

test "a date with a time: whole days, day 60, the end of the calendar" {
    const expect = std.testing.expectEqual;
    const midnight: Time = .{ .hour = 24 };
    const late: Time = .{ .hour = 23, .minute = 59, .second = 59, .microsecond = 999_999 };
    try expect(46023.5, try serialFromDateTime(.{ .date = .{ .year = 2026, .month = 1, .day = 1 }, .time = .{ .hour = 12 } }));
    try expect(46024, try serialFromDateTime(.{ .date = .{ .year = 2026, .month = 1, .day = 1 }, .time = midnight }));
    try expect(61, try serialFromDateTime(.{ .date = .{ .year = 1900, .month = 2, .day = 28 }, .time = midnight }));
    try expect(59.5, try serialFromDateTime(.{ .date = .{ .year = 1900, .month = 2, .day = 28 }, .time = .{ .hour = 12 } }));
    try expect(2958465, try serialFromDateTime(.{ .date = .{ .year = 9999, .month = 12, .day = 30 }, .time = midnight }));
    try std.testing.expectError(error.DateOutOfRange, serialFromDateTime(.{ .date = .{ .year = 9999, .month = 12, .day = 31 }, .time = midnight }));
    const v = try serialFromDateTime(.{ .date = .{ .year = 9999, .month = 12, .day = 31 }, .time = late });
    try std.testing.expect(v < 2958466 and v > 2958465.99999999);
}

test "names of cells" {
    var buf: [cell_name_len]u8 = undefined;
    try std.testing.expectEqualStrings("A1", cellName(&buf, 0, 0));
    try std.testing.expectEqualStrings("Z1", cellName(&buf, 0, 25));
    try std.testing.expectEqualStrings("AA2", cellName(&buf, 1, 26));
    try std.testing.expectEqualStrings("XFD1048576", cellName(&buf, max_rows - 1, max_columns - 1));
}

test "sheet names are checked and made" {
    var buf: [sheet_name_len]u8 = undefined;
    try std.testing.expectEqualStrings("Faktury 2026 12", sheetName(&buf, "  'Faktury 2026/12'  "));
    try std.testing.expectEqualStrings("Sheet1", sheetName(&buf, "///"));
    try std.testing.expectEqualStrings("Sheet1", sheetName(&buf, "history"));
    try std.testing.expectEqualStrings("Sheet1", sheetName(&buf, "\xff"));
    // 31 units, and no half of a surrogate pair.
    const long = "abcdefghijklmnopqrstuvwxyz1234\u{1F600}x";
    try std.testing.expectEqualStrings("abcdefghijklmnopqrstuvwxyz1234", sheetName(&buf, long));
    const wide: [40][3]u8 = @splat("€".*);
    try std.testing.expectEqual(@as(usize, 93), sheetName(&buf, @ptrCast(&wide)).len);
    try std.testing.expectEqualStrings("a x0041 x0042_", sheetName(&buf, "a_x0041_x0042_"));
    for ([_][]const u8{ "", "a:b", "'a", "a'", "History", "a\nb", "a_x0041_", "abcdefghijklmnopqrstuvwxyz123456" }) |bad|
        try std.testing.expect(!validSheetName(bad));
    try std.testing.expect(validSheetName("It's"));
}
