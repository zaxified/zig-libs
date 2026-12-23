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
    /// An error as the file names it: `#N/A`, `#DIV/0!`, `#REF!`.
    err: []const u8,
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

/// Where the days of a workbook start.
pub const DateSystem = enum {
    /// Day 1 is 1900-01-01; day 60 is a 29 February 1900 that never was.
    excel_1900,
    /// Day 0 is 1904-01-01: workbooks from old Macs, and by choice.
    excel_1904,

    /// Days between a number of the 1904 system and that of the 1900 one.
    pub const shift = 1462;
};

/// What a time read from a number is rounded to.
pub const TimeUnit = enum {
    second,
    millisecond,
    /// More than the double of a day of this century holds without an error
    /// in the last place.
    microsecond,

    fn microseconds(u: TimeUnit) u64 {
        return switch (u) {
            .second => 1_000_000,
            .millisecond => 1000,
            .microsecond => 1,
        };
    }
};

const day_us = 86_400_000_000;

/// A fraction of a day, 0 to 1, rounded; 1 is `24:00`.
fn roundFraction(f: f64, unit: TimeUnit) u64 {
    const step = unit.microseconds();
    const n: f64 = @floatFromInt(day_us / step);
    return @as(u64, @intFromFloat(@round(f * n))) * step;
}

fn timeFromMicroseconds(us: u64) Time {
    const s = us / 1_000_000;
    return .{
        .hour = @intCast(s / 3600),
        .minute = @intCast(s / 60 % 60),
        .second = @intCast(s % 60),
        .microsecond = @intCast(us % 1_000_000),
    };
}

/// The time of day of a stored number: its fraction, rounded. A number from 0
/// to 1 can give `24:00`; after that a time that rounds up to midnight is `00:00`.
pub fn timeFromSerial(serial: f64, unit: TimeUnit) DateError!Time {
    if (!(serial >= 0 and serial < last_serial + 1)) return error.DateOutOfRange;
    if (serial <= 1) return timeFromMicroseconds(roundFraction(serial, unit));
    return timeFromMicroseconds(roundFraction(serial - @floor(serial), unit) % day_us);
}

/// The day and the time of a stored number. The time is rounded and carried
/// into the day, but for the last moment of 9999. Days 0 and 60 of the 1900
/// system name no day (`error.InvalidDate`).
pub fn dateTimeFromSerial(serial: f64, system: DateSystem, unit: TimeUnit) DateError!DateTime {
    const shift: u32 = if (system == .excel_1904) DateSystem.shift else 0;
    if (!(serial >= 0 and serial < last_serial + 1 - @as(f64, @floatFromInt(shift)))) return error.DateOutOfRange;
    const whole = @floor(serial);
    var day = @as(u32, @intFromFloat(whole)) + shift;
    var us = roundFraction(serial - whole, unit);
    if (us == day_us) {
        if (day == last_serial) {
            us -= unit.microseconds();
        } else {
            day += 1;
            us = 0;
        }
    }
    return .{ .date = try dateFromSerial(day), .time = timeFromMicroseconds(us) };
}

/// The day of a stored number under a format that shows no time: whatever the
/// time is, it stays on its day. Only the noise of a double is taken for the
/// midnight it stands for: 1e-14 of the number, a unit in the last of the 15
/// digits Excel keeps, some 40 microseconds in this century.
pub fn dayOfSerial(serial: f64, system: DateSystem) DateError!Date {
    const shift: u32 = if (system == .excel_1904) DateSystem.shift else 0;
    const last: f64 = @floatFromInt(last_serial - shift);
    if (!(serial >= 0 and serial < last + 1)) return error.DateOutOfRange;
    const day = @min(@floor(serial * (1 + 1e-14)), last);
    return dateFromSerial(@as(u32, @intFromFloat(day)) + shift);
}

/// The day after, null after 9999-12-31.
fn nextDay(d: Date) ?Date {
    if (d.day < datefmt.daysInMonth(d.year, d.month)) return .{ .year = d.year, .month = d.month, .day = d.day + 1 };
    if (d.month < 12) return .{ .year = d.year, .month = d.month + 1, .day = 1 };
    return if (d.year < 9999) .{ .year = d.year + 1, .month = 1, .day = 1 } else null;
}

pub const Iso = union(enum) {
    date: Date,
    time: Time,
    both: struct {
        /// The day it is in.
        day: Date,
        /// The same with the time rounded and carried into the day.
        moment: DateTime,
    },
};

/// A day, a time or both, as ISO 8601 writes them (`t="d"` cells): `2026-01-31`,
/// `08:30:00.25`, `2026-01-31T08:30`, a `Z` at the end or not. Null for anything else.
pub fn parseIso(s: []const u8, unit: TimeUnit) ?Iso {
    const has_day = s.len >= 5 and s[4] == '-';
    var date: ?Date = null;
    var rest = s;
    if (has_day) {
        if (s.len < 10 or s[7] != '-') return null;
        const d: Date = .{
            .year = smallInt(s[0..4]) orelse return null,
            .month = @intCast(smallInt(s[5..7]) orelse return null),
            .day = @intCast(smallInt(s[8..10]) orelse return null),
        };
        if (d.day < 1 or d.day > datefmt.daysInMonth(d.year, d.month)) return null;
        date = d;
        if (s.len == 10) return .{ .date = d };
        if (s[10] != 'T' and s[10] != ' ') return null;
        rest = s[11..];
    }
    if (std.mem.cutSuffix(u8, rest, "Z")) |r| rest = r;
    if (rest.len < 5 or rest[2] != ':') return null;
    const hour = smallInt(rest[0..2]) orelse return null;
    const minute = smallInt(rest[3..5]) orelse return null;
    var second: u16 = 0;
    var us: u64 = 0;
    if (rest.len > 5) {
        if (rest.len < 8 or rest[5] != ':') return null;
        second = smallInt(rest[6..8]) orelse return null;
        if (rest.len > 8) {
            if (rest[8] != '.' or rest.len == 9) return null;
            for (rest[9..]) |c| if (!std.ascii.isDigit(c)) return null;
            const f = std.fmt.parseFloat(f64, rest[8..]) catch return null;
            us = @intFromFloat(@round(f * 1_000_000));
        }
    }
    if (minute > 59 or second > 59) return null;
    const total = @as(u64, hour) * 3_600_000_000 + @as(u64, minute) * 60_000_000 + @as(u64, second) * 1_000_000 + us;
    if (total > day_us) return null;
    const step = unit.microseconds();
    const rounded = (total + step / 2) / step * step;
    const day = date orelse return .{ .time = timeFromMicroseconds(rounded) };
    if (rounded < day_us) return .{ .both = .{ .day = day, .moment = .{ .date = day, .time = timeFromMicroseconds(rounded) } } };
    if (nextDay(day)) |after| return .{
        .both = .{
            // `24:00` is the first moment of the next day.
            .day = if (hour == 24) after else day,
            .moment = .{ .date = after, .time = .{ .hour = 0 } },
        },
    };
    // The last moment there is; what follows it is no day.
    if (hour == 24) return null;
    return .{ .both = .{ .day = day, .moment = .{ .date = day, .time = timeFromMicroseconds(day_us - step) } } };
}

/// Up to four digits and nothing else.
fn smallInt(s: []const u8) ?u16 {
    var n: u16 = 0;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return null;
        n = n * 10 + (c - '0');
    }
    return n;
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

/// "A1" for row 0, column 0. Panics unless `row < max_rows` and `col < max_columns`.
pub fn cellName(buf: *[cell_name_len]u8, row: u32, col: u32) []const u8 {
    if (row >= max_rows) @panic("xlsx.cellName: no such row");
    var letters: [3]u8 = undefined;
    const col_name = columnName(&letters, col);
    return std.mem.print(buf, "{s}{d}", .{ col_name, row + 1 }) catch unreachable;
}

/// "A" for column 0, "XFD" for the last one. Panics unless `col < max_columns`.
pub fn columnName(buf: *[3]u8, col: u32) []const u8 {
    if (col >= max_columns) @panic("xlsx.columnName: no such column");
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

/// Where a reference points, counted from 0. A part that is not there is null.
pub const Ref = struct { row: ?u32, col: ?u32 };

/// `B7`, `$B$7`, `B` or `7`, in either case. Null when it is none of them; a row
/// or a column too large for its type is `maxInt - 1`, past every limit.
pub fn parseRef(s: []const u8) ?Ref {
    var i: usize = 0;
    if (i < s.len and s[i] == '$') i += 1;
    var col: u32 = 0;
    while (i < s.len and std.ascii.isAlphabetic(s[i])) : (i += 1)
        col = col *| 26 +| (std.ascii.toUpper(s[i]) - 'A' + 1);
    if (col != 0 and i < s.len and s[i] == '$') i += 1;
    var row: u32 = 0;
    const row_from = i;
    while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) row = row *| 10 +| (s[i] - '0');
    if (i != s.len or (col == 0 and row == 0) or (i > row_from and row == 0)) return null;
    if (s[i - 1] == '$') return null;
    return .{ .row = if (row == 0) null else row - 1, .col = if (col == 0) null else col - 1 };
}

/// `A1:C5`, corners in any order, or one cell. Null unless both corners are
/// cells of a sheet.
pub fn parseRange(s: []const u8) ?Range {
    const a, const b = std.mem.cutScalar(u8, s, ':') orelse .{ s, s };
    const p = parseRef(a) orelse return null;
    const q = parseRef(b) orelse return null;
    const r: Range = .{
        .first_row = @min(p.row orelse return null, q.row orelse return null),
        .last_row = @max(p.row.?, q.row.?),
        .first_col = @min(p.col orelse return null, q.col orelse return null),
        .last_col = @max(p.col.?, q.col.?),
    };
    return if (r.last_row < max_rows and r.last_col < max_columns) r else null;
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
    try std.testing.expectError(error.DateOutOfRange, dateFromSerial(2958466));
    // Not a date in any year.
    for ([_]Date{ .{ .year = 1899, .month = 13, .day = 1 }, .{ .year = 1899, .month = 0, .day = 1 }, .{ .year = 1899, .month = 1, .day = 0 } }) |d|
        try std.testing.expectError(error.InvalidDate, serialFromDate(d));
}

test "fraction of a day" {
    try std.testing.expectEqual(@as(f64, 0.5), try fractionFromTime(.{ .hour = 12 }));
    try std.testing.expectEqual(@as(f64, 1.0), try fractionFromTime(.{ .hour = 24 }));
    try std.testing.expectError(error.InvalidDate, fractionFromTime(.{ .hour = 24, .second = 1 }));
    for ([_]Time{
        .{ .hour = 0, .minute = 60 },             .{ .hour = 0, .second = 60 },
        .{ .hour = 0, .microsecond = 1_000_000 }, .{ .hour = 24, .microsecond = 1 },
        .{ .hour = 24, .minute = 1 },             .{ .hour = 25 },
    }) |t| try std.testing.expectError(error.InvalidDate, fractionFromTime(t));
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
    for ([_][]const u8{ "", "a:b", "'a", "a'", "History", "a\nb", "a_x0041_", "abcdefghijklmnopqrstuvwxyz123456", "a\xff", "a\u{FFFF}" }) |bad|
        try std.testing.expect(!validSheetName(bad));
    try std.testing.expect(validSheetName("It's"));
}

test "a stored number as a time: rounded, never cut" {
    const expect = std.testing.expectEqual;
    // Cut instead of rounded, half of these seconds come out one too early.
    for (0..86_400) |n| {
        const serial = 46_014 + @as(f64, @floatFromInt(n)) / 86_400;
        const got = (try dateTimeFromSerial(serial, .excel_1900, .second)).time;
        try expect(n, @as(usize, got.hour) * 3600 + @as(usize, got.minute) * 60 + got.second);
        try expect(got, (try dateTimeFromSerial(serial, .excel_1900, .microsecond)).time);
        try expect(got, try timeFromSerial(serial, .millisecond));
    }
    // Rounded up to midnight, the day follows.
    const eve = 46_014.999_999;
    try expect(DateTime{ .date = .{ .year = 2025, .month = 12, .day = 24 }, .time = .{ .hour = 0 } }, try dateTimeFromSerial(eve, .excel_1900, .second));
    try expect(Time{ .hour = 0 }, try timeFromSerial(eve, .second));
    try expect(Time{ .hour = 23, .minute = 59, .second = 59, .microsecond = 914_000 }, try timeFromSerial(eve, .millisecond));
    try expect(Time{ .hour = 24 }, try timeFromSerial(0.999_999, .second));
    try expect(Time{ .hour = 24 }, try timeFromSerial(1, .millisecond));
    try expect(Time{ .hour = 12 }, try timeFromSerial(1.5, .millisecond));
}

test "a stored number as a day: both systems and the days that are none" {
    const expect = std.testing.expectEqual;
    const midnight: Time = .{ .hour = 0 };
    const at = struct {
        fn at(serial: f64, system: DateSystem) DateError!Date {
            return (try dateTimeFromSerial(serial, system, .millisecond)).date;
        }
    }.at;
    try expect(Date{ .year = 1900, .month = 1, .day = 1 }, try at(1, .excel_1900));
    try expect(Date{ .year = 1900, .month = 2, .day = 28 }, try at(59.5, .excel_1900));
    try expect(Date{ .year = 1900, .month = 3, .day = 1 }, try at(61, .excel_1900));
    try expect(Date{ .year = 1904, .month = 1, .day = 1 }, try at(0, .excel_1904));
    try expect(Date{ .year = 1904, .month = 2, .day = 29 }, try at(59, .excel_1904));
    try expect(Date{ .year = 2026, .month = 1, .day = 1 }, try at(46023 - 1462, .excel_1904));
    try expect(Date{ .year = 9999, .month = 12, .day = 31 }, try at(2_958_465, .excel_1900));
    try expect(Date{ .year = 9999, .month = 12, .day = 31 }, try at(2_957_003, .excel_1904));
    for ([_]f64{ 0, 0.5, 60, 60.5 }) |n| try std.testing.expectError(error.InvalidDate, at(n, .excel_1900));
    for ([_]f64{ -1, 2_958_466, 1e300, std.math.nan(f64), std.math.inf(f64), -std.math.inf(f64) }) |n| {
        try std.testing.expectError(error.DateOutOfRange, at(n, .excel_1900));
        try std.testing.expectError(error.DateOutOfRange, timeFromSerial(n, .second));
    }
    try std.testing.expectError(error.DateOutOfRange, at(2_957_004, .excel_1904));
    // Carried over day 59 there is no day 60 to land on.
    try std.testing.expectError(error.InvalidDate, at(59.999_999_999_99, .excel_1900));
    // The last moment there is does not become the year 10000.
    const last = try dateTimeFromSerial(std.math.nextAfter(f64, 2_958_466, 0), .excel_1900, .second);
    try expect(DateTime{ .date = .{ .year = 9999, .month = 12, .day = 31 }, .time = .{ .hour = 23, .minute = 59, .second = 59 } }, last);
    try expect(midnight, (try dateTimeFromSerial(46023, .excel_1900, .second)).time);
}

test "a day without its time: the last seconds of it do not make it the next" {
    const expect = std.testing.expectEqual;
    const eve: Date = .{ .year = 2025, .month = 12, .day = 23 };
    const next: Date = .{ .year = 2025, .month = 12, .day = 24 };
    // 23:59:59.6, and a tenth of a millisecond before midnight.
    for ([_]f64{ 46_014, 46_014.5, 46_014 + 86_399.6 / 86_400.0, 46_014 + 86_399.9999 / 86_400.0 }) |n| {
        try expect(eve, try dayOfSerial(n, .excel_1900));
        try expect(eve, try dayOfSerial(n - 1462, .excel_1904));
    }
    // What is left of midnight after sums of doubles, or 15 digits of it.
    const midnight: f64 = 46_015;
    for ([_]f64{ midnight, std.math.nextAfter(f64, midnight, 0), midnight - 1e-10, midnight - 4e-10 }) |n| try expect(next, try dayOfSerial(n, .excel_1900));
    try expect(eve, try dayOfSerial(midnight - 5e-10, .excel_1900));
    for ([_]f64{ 0, 0.5, 60, 60.5 }) |n| try std.testing.expectError(error.InvalidDate, dayOfSerial(n, .excel_1900));
    try expect(Date{ .year = 1900, .month = 1, .day = 1 }, try dayOfSerial(1, .excel_1900));
    try expect(Date{ .year = 1904, .month = 1, .day = 1 }, try dayOfSerial(0, .excel_1904));
    const last: Date = .{ .year = 9999, .month = 12, .day = 31 };
    try expect(last, try dayOfSerial(std.math.nextAfter(f64, 2_958_466, 0), .excel_1900));
    try expect(last, try dayOfSerial(std.math.nextAfter(f64, 2_957_004, 0), .excel_1904));
    try std.testing.expectError(error.DateOutOfRange, dayOfSerial(2_957_004, .excel_1904));
    for ([_]f64{ -1e-9, 2_958_466, std.math.nan(f64), std.math.inf(f64) }) |n| try std.testing.expectError(error.DateOutOfRange, dayOfSerial(n, .excel_1900));
}

test "days and times as ISO 8601 has them" {
    const expect = std.testing.expectEqual;
    const day: Date = .{ .year = 2026, .month = 1, .day = 31 };
    try expect(Iso{ .date = day }, parseIso("2026-01-31", .second).?);
    for ([_][]const u8{ "2026-01-31T08:30:00", "2026-01-31 08:30", "2026-01-31T08:30:00.0004Z" }) |s|
        try expect(Iso{ .both = .{ .day = day, .moment = .{ .date = day, .time = .{ .hour = 8, .minute = 30 } } } }, parseIso(s, .millisecond).?);
    try expect(Iso{ .time = .{ .hour = 8, .minute = 30, .second = 1, .microsecond = 250_000 } }, parseIso("08:30:01.25", .microsecond).?);
    try expect(Iso{ .time = .{ .hour = 24 } }, parseIso("23:59:59.9999999", .microsecond).?);
    try expect(Iso{ .time = .{ .hour = 24 } }, parseIso("24:00:00", .second).?);
    try expect(Iso{ .time = .{ .hour = 1, .minute = 0, .second = 1 } }, parseIso("01:00:00.5", .second).?);
    // Rounded up to midnight the moment is on the next day; a day alone is not.
    const cases = [_]struct { []const u8, Date, Date }{
        .{ "2026-01-31T23:59:59.9999999", day, .{ .year = 2026, .month = 2, .day = 1 } },
        .{ "2026-12-31T23:59:59.6", .{ .year = 2026, .month = 12, .day = 31 }, .{ .year = 2027, .month = 1, .day = 1 } },
        .{ "2026-01-30T24:00", day, day },
        .{ "2024-02-28T24:00:00", .{ .year = 2024, .month = 2, .day = 29 }, .{ .year = 2024, .month = 2, .day = 29 } },
    };
    for (cases) |c| try expect(Iso{ .both = .{ .day = c[1], .moment = .{ .date = c[2], .time = .{ .hour = 0 } } } }, parseIso(c[0], .second).?);
    const last: Date = .{ .year = 9999, .month = 12, .day = 31 };
    try expect(Iso{ .both = .{ .day = last, .moment = .{ .date = last, .time = .{ .hour = 23, .minute = 59, .second = 59 } } } }, parseIso("9999-12-31T23:59:59.9999999", .second).?);
    try expect(@as(?Iso, null), parseIso("9999-12-31T24:00:00", .second));
    for ([_][]const u8{
        "",             "2026",         "2026-1-31",  "2026-02-30",  "2026-13-01", "2026-01-31T",    "2026-01-31X08:30",
        "20x6-01-31",   "2026-01-3",    "8:30",       "08:30:",      "08:30:0",    "08:30:00.",      "08:30:00.x",
        "24:00:01",     "25:00",        "08:60",      "08:30:60",    "08-30",      "08:30:00+01:00", "2026-01-31T08:30:00+01:00",
        "2026-01-00",   "2026/01/31",   "Z",          "2026-01-31Z", "2026-01/31", "08:30-00",       "08:30:00,5",
        "08:30:00.1e1", "08:30:00.1_1", "08:30:0015",
    }) |bad| {
        errdefer std.debug.print("{s}\n", .{bad});
        try std.testing.expect(parseIso(bad, .second) == null);
    }
}

test "references" {
    const expect = std.testing.expectEqual;
    try expect(Ref{ .row = 6, .col = 1 }, parseRef("B7").?);
    try expect(Ref{ .row = 6, .col = 1 }, parseRef("$b$7").?);
    try expect(Ref{ .row = null, .col = 26 }, parseRef("AA").?);
    try expect(Ref{ .row = 11, .col = null }, parseRef("12").?);
    try expect(Ref{ .row = max_rows - 1, .col = max_columns - 1 }, parseRef("XFD1048576").?);
    // Too large, but told from too small: it cannot wrap around to a valid one.
    const huge = parseRef("ZZZZZZZZZZZZZZ99999999999999").?;
    try expect(@as(u32, std.math.maxInt(u32) - 1), huge.row.?);
    try expect(@as(u32, std.math.maxInt(u32) - 1), huge.col.?);
    for ([_][]const u8{ "", "$", "B0", "0", "7B", "B7 ", "B-7", "B$", "$$7", "é1", "A1:B2" }) |bad| {
        errdefer std.debug.print("{s}\n", .{bad});
        try std.testing.expect(parseRef(bad) == null);
    }
    var buf: [cell_name_len]u8 = undefined;
    for ([_]u32{ 0, 25, 26, 701, 702, max_columns - 1 }) |col|
        try expect(Ref{ .row = 41, .col = col }, parseRef(cellName(&buf, 41, col)).?);

    const r: Range = .{ .first_row = 0, .last_row = 4, .first_col = 0, .last_col = 2 };
    for ([_][]const u8{ "A1:C5", "C5:A1", "A5:C1", "$A$1:$C$5" }) |s| try expect(r, parseRange(s).?);
    try expect(Range{ .first_row = 1, .last_row = 1, .first_col = 1, .last_col = 1 }, parseRange("B2").?);
    for ([_][]const u8{ "", ":", "A1:", ":A1", "A:C", "1:5", "A1:B", "A1:B2:C3", "A1:XFE1", "A1:A1048577", "#REF!" }) |bad| {
        errdefer std.debug.print("{s}\n", .{bad});
        try std.testing.expect(parseRange(bad) == null);
    }
}
