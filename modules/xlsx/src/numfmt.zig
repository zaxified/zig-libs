// SPDX-License-Identifier: MIT
// Which tokens make a format a date follows calamine (MIT, commit
// b42945c9723513867e1242ab371db36a312ea0cf, src/formats.rs), and so do most
// codes of the test; see ../NOTICE.

//! What a number format shows: a number, or a day, a time of day, both, or an
//! elapsed time. A workbook stores dates as plain numbers; only the format tells.

const std = @import("std");
const ascii = std.ascii;

pub const Shows = enum {
    /// Digits, or text: nothing of a calendar or a clock.
    number,
    date,
    time,
    datetime,
    /// Hours, minutes or seconds that do not stop at a day's end: `[h]:mm`.
    elapsed,
};

/// What the first section of a format code shows. The later ones are for
/// negative numbers, zero and text.
pub fn classify(code: []const u8) Shows {
    var date = false;
    var time = false;
    var elapsed = false;
    // `m` is a minute after hours or before seconds, else a month.
    var after_hour = false;
    var open_m = false;

    var i: usize = 0;
    while (i < code.len) {
        const c = ascii.toLower(code[i]);
        const run = runLength(code[i..]);
        switch (c) {
            ';' => break,
            '"' => {
                i = (std.mem.findScalarPos(u8, code, i + 1, '"') orelse break) + 1;
                continue;
            },
            // A literal, the width of a character, a character that fills the cell.
            '\\', '_', '*' => {
                i += 2;
                continue;
            },
            '[' => {
                const end = std.mem.findScalarPos(u8, code, i + 1, ']') orelse break;
                if (elapsedUnit(code[i + 1 .. end])) |unit| {
                    elapsed = true;
                    after_hour = unit == 'h';
                    if (unit == 's') open_m = false;
                }
                i = end + 1;
                continue;
            },
            'h' => {
                date = date or open_m;
                open_m = false;
                time = true;
                after_hour = true;
            },
            's' => {
                open_m = false;
                time = true;
                after_hour = false;
            },
            'm' => {
                if (run >= 3) {
                    date = true;
                } else if (after_hour) {
                    time = true;
                } else {
                    date = date or open_m;
                    open_m = true;
                }
                after_hour = false;
            },
            'd', 'y' => {
                date = true;
                after_hour = false;
            },
            // The year of an era, but `E+00` is an exponent.
            'e' => if (i + run < code.len and (code[i + run] == '+' or code[i + run] == '-')) {
                i += run + 1;
                continue;
            } else {
                date = true;
            },
            // The name of an era.
            'g' => if (ascii.startsWithIgnoreCase(code[i..], "general")) {
                i += "general".len;
                continue;
            } else {
                date = true;
            },
            // The Buddhist year. A single `b` chooses a calendar (`B2yyyy`).
            'b' => date = date or run >= 2,
            'a' => {
                for ([_][]const u8{ "am/pm", "a/p" }) |half| {
                    if (ascii.startsWithIgnoreCase(code[i..], half)) {
                        time = true;
                        i += half.len;
                        break;
                    }
                } else {
                    // The name of a weekday.
                    date = date or run >= 3;
                    i += run;
                }
                continue;
            },
            else => {},
        }
        i += run;
    }
    date = date or open_m;
    if (date) return if (time or elapsed) .datetime else .date;
    if (elapsed) return .elapsed;
    return if (time) .time else .number;
}

/// How many times the first letter repeats, in either case.
fn runLength(s: []const u8) usize {
    var n: usize = 1;
    while (n < s.len and ascii.toLower(s[n]) == ascii.toLower(s[0])) n += 1;
    return n;
}

fn elapsedUnit(inner: []const u8) ?u8 {
    if (inner.len == 0 or runLength(inner) != inner.len) return null;
    const c = ascii.toLower(inner[0]);
    return switch (c) {
        'h', 'm', 's' => c,
        else => null,
    };
}

/// What a format known by number shows. The numbers 27 to 36 and 50 to 58 are
/// East Asian; some of them are a date in one language and a time in another,
/// and count as both.
pub fn classifyBuiltin(id: u32) Shows {
    return switch (id) {
        14...17, 27...31, 36, 50, 51, 54, 57, 58 => .date,
        18...21, 32, 33, 45, 47 => .time,
        22, 34, 35, 52, 53, 55, 56 => .datetime,
        46 => .elapsed,
        else => .number,
    };
}

/// The code of a format known by number, as ECMA-376 part 1, 18.8.30 lists them.
pub fn builtinCode(id: u32) ?[]const u8 {
    return switch (id) {
        0 => "General",
        1 => "0",
        2 => "0.00",
        3 => "#,##0",
        4 => "#,##0.00",
        9 => "0%",
        10 => "0.00%",
        11 => "0.00E+00",
        12 => "# ?/?",
        13 => "# ??/??",
        14 => "mm-dd-yy",
        15 => "d-mmm-yy",
        16 => "d-mmm",
        17 => "mmm-yy",
        18 => "h:mm AM/PM",
        19 => "h:mm:ss AM/PM",
        20 => "h:mm",
        21 => "h:mm:ss",
        22 => "m/d/yy h:mm",
        37 => "#,##0 ;(#,##0)",
        38 => "#,##0 ;[Red](#,##0)",
        39 => "#,##0.00;(#,##0.00)",
        40 => "#,##0.00;[Red](#,##0.00)",
        45 => "mm:ss",
        46 => "[h]:mm:ss",
        47 => "mmss.0",
        48 => "##0.0E+0",
        49 => "@",
        else => null,
    };
}

test "what a format code shows" {
    const cases = [_]struct { Shows, []const []const u8 }{
        .{ .date, &.{
            "DD/MM/YY",                "m\"M\"d\"D\";@",         "[$-404]e\"\\xfc\"m\"\\xfc\"d\"\\xfc\"", "*-yyyy-mm-dd",
            "\"*\"yyyy\\-mm\\-dd",     "\"C:\\\"yyyy\\-mm\\-dd", "aaa",                                   "AAAA",
            "\\(aaa\\)",               "bb",                     "BBBB",                                  "\"Year \"bbbb",
            "e",                       "E",                      "g",                                     "ggg",
            "e\\+",                    "[$-411]ggge",            "m",                                     "mmm",
            "d. m. yyyy",              "mmmm\\ yy",              "B2yyyy",                                "[$-F800]dddd\\,\\ mmmm\\ dd\\,\\ yyyy",
            "yyyy\\-mm\\-dd;[Red]h:m", "mm/mm",                  "yyyy\"year\"",
        } },
        .{ .time, &.{
            "H:MM:SS;@",       "ha/p\\\\m", "mm:ss", "mmss.0", "h", "s", "ss.000", "h\\hmm", "[$-F400]h:mm:ss\\ AM/PM", "AM/PM",
            "[$-409]h:mm A/P",
        } },
        .{ .datetime, &.{
            "m/d/yy h:mm", "yyyy\\-mm\\-dd\\Thh:mm:ss.000", "aaaa\\ h:mm", "h:mm d.m.", "h:mm:ss m", "m h", "[h]:mm d",
            "mm hh:mm",    "h mmm",                         "[h] d",
        } },
        .{ .elapsed, &.{
            "[h]",     "[m]",  "[ss]", "[mm]", "[s].000", "[h]:mm:ss", "[h]:mm;[=0]\\-", "[>=100][Magenta][s].00", "[Blue]\\+[h]:mm;[Red]\\-[h]:mm;[Green][h]:mm",
            "mm:[ss]", "[HH]", "[hH]",
        } },
        .{
            .number,
            &.{
                "",                                                   "\\Y000000",                                      "0_ ;[Red]\\-0\\ ",        "#,##0.0####\" YMD\"",
                "[>=100][Magenta].00",                                "#,##0\\ [$\\u20bd-46D]",                         "[>=100][Magenta]General", "\"$\"#,##0_);[Red](\"$\"#,##0)",
                "\"Y: \"0.00\"m\";\"Y: \"-0.00\"m\";\"Y: <num>m\";@", "#,##0.00\\ _M\"H\"_);[Red]#,##0.00\\ _M\"S\"_)", "0\"x\"*d",                "#,##0*y",
                "0 aa",                                               "0.0\"*\"\" ms\"",                                "\"SKU_\"000\" pcs\"",     "\\a\\a",
                "\"aaa\"0",                                           "[$-411]0",                                       "0\\B",                    "[Blue]0",
                "0\\e",                                               "General",                                        "GENERAL",                 "0.0e+00",
                "##0.0E-0",                                           "\"$\"General",                                   "@",                       "b",
                "a",                                                  "[]0",                                            "[hm]0",                   "0;yyyy",
                // Not closed: nothing behind it counts.
                "0\"yyyy",                                            "[h",                                             "0\\",
            },
        },
    };
    for (cases) |c| for (c[1]) |code| {
        errdefer std.debug.print("format: {s}\n", .{code});
        try std.testing.expectEqual(c[0], classify(code));
    };
}

test "formats known by number show what their codes show" {
    for (0..200) |id| {
        const code = builtinCode(@intCast(id)) orelse continue;
        try std.testing.expectEqual(classify(code), classifyBuiltin(@intCast(id)));
    }
    try std.testing.expectEqual(Shows.date, classifyBuiltin(27));
    try std.testing.expectEqual(Shows.datetime, classifyBuiltin(55));
    try std.testing.expectEqual(Shows.number, classifyBuiltin(164));
}
