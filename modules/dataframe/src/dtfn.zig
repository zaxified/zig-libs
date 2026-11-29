// SPDX-License-Identifier: MIT
//! The `dt` accessor and the temporal parse and format of `Expr` (survey rows 95, 98,
//! 99): calendar components, `strptime`/`strftime` with pandas' and polars' `%`
//! directives, `offset_by` and `truncate` with polars' duration strings, business days.
//! The calendar is the sibling module `datefmt`'s (proleptic Gregorian, UTC).
//!
//! A temporal cell is one of three shapes, and a temporal result keeps the shape:
//! - `.int`: a timestamp, microseconds since 1970-01-01T00:00:00Z (the module's
//!   `.timestamp` cell, whatever the column's declared type);
//! - `.text` of exactly `YYYY-MM-DD`: a date (the module's `.date` cell);
//! - other `.text`: an ISO timestamp, as `parseIsoTimestamp` reads it; a result is
//!   written back by `formatIsoTimestamp`.
//! Anything else, or text that does not parse, is null. Original work of the zig-libs
//! authors (MIT); pandas' and polars' documentation read, no source.

const std = @import("std");
const datefmt = @import("datefmt");
const tz = @import("tz");
const vm = @import("value.zig");
const Value = vm.Value;

const us_per_s: i64 = vm.timestamp_units_per_second;
const us_per_day: i64 = 86_400 * us_per_s;

pub const DtPart = enum {
    year,
    month,
    day,
    hour,
    minute,
    second,
    /// The fraction of the second in milliseconds, 0..999 (polars `millisecond`).
    millisecond,
    /// The fraction of the second in microseconds, 0..999_999 (pandas and polars).
    microsecond,
    /// The fraction in nanoseconds (a microsecond cell: a multiple of 1000).
    nanosecond,
    /// ISO weekday, Monday 1 … Sunday 7 (polars `weekday`; pandas' `dayofweek` is
    /// Monday 0 … Sunday 6: subtract 1).
    weekday,
    /// 1..366 (pandas `dayofyear`, polars `ordinal_day`).
    day_of_year,
    /// ISO 8601 week number, 1..53 (pandas `isocalendar().week`, polars `week`).
    iso_week,
    /// The ISO week-year (polars `iso_year`).
    iso_year,
    quarter,
    days_in_month,
    is_leap_year,
    is_month_start,
    is_month_end,
    is_quarter_start,
    is_quarter_end,
    is_year_start,
    is_year_end,
    /// Monday to Friday (polars `is_business_day` with its default week mask, no
    /// holidays).
    is_business_day,
    /// English names (pandas `month_name()`, `day_name()`).
    month_name,
    day_name,
    /// Days, seconds, milliseconds, microseconds since the epoch, floored (polars
    /// `epoch(time_unit)`, pandas' `timestamp()` for seconds).
    epoch_days,
    epoch_seconds,
    epoch_ms,
    epoch_us,
    /// The date as `YYYY-MM-DD` text (pandas and polars `date`).
    date,
    /// The time of day as a `.time` cell: microseconds since midnight (pandas and
    /// polars `time`).
    time,
    /// The first / last day of the month, time of day kept, the input's shape (polars
    /// `month_start`/`month_end`, pandas `+ MonthBegin(-1)`/`MonthEnd(0)` style).
    month_start,
    month_end,
    /// A `.duration` cell (an `.int` of microseconds) in whole units, truncated toward
    /// zero (polars `dt.total_days()` … `total_microseconds()`; pandas
    /// `dt.total_seconds()` gives a float, take `x / 1e6` for that). Not a calendar
    /// part: a text cell is null.
    total_days,
    total_hours,
    total_minutes,
    total_seconds,
    total_milliseconds,
    total_microseconds,
    // ── added in dataframe S2 wave W4 (pandas `Timedelta` fields) ──
    /// pandas `dt.total_seconds()`: the duration in seconds as a FLOAT (the `total_*`
    /// above are polars' whole-unit ints, truncated toward zero).
    total_seconds_f64,
    /// pandas `dt.days`: whole days, floored (-1 microsecond is -1 day, 86399.999999 s).
    td_days,
    /// pandas `dt.seconds`: the seconds left after the floored days, 0..86399 (NOT the
    /// total; `total_seconds` is that).
    td_seconds,
    /// pandas `dt.microseconds`: the fraction of the second, 0..999999.
    td_microseconds,
    /// pandas `dt.nanoseconds`: the sub-microsecond part, 0..999; always 0 here (a duration
    /// is whole microseconds).
    td_nanoseconds,
};

const Shape = enum { int, date, text_ts };

const Inst = struct {
    us: i64,
    shape: Shape,
};

fn read(v: Value) ?Inst {
    switch (v) {
        .int => |i| return .{ .us = i, .shape = .int },
        .text => |t| {
            if (t.len == 10) {
                const d = vm.parseIsoDate(t) orelse return null;
                return .{ .us = d.ordinal() * us_per_day, .shape = .date };
            }
            return .{ .us = vm.parseIsoTimestamp(t) orelse return null, .shape = .text_ts };
        },
        else => return null,
    }
}

/// A temporal cell as microseconds since the epoch, null when it is not one.
pub fn instantOf(v: Value) ?i64 {
    return if (read(v)) |i| i.us else null;
}

fn dateText(a: std.mem.Allocator, day: i64) error{OutOfMemory}!Value {
    const p = datefmt.epochDayToYmd(day);
    if (p.year < 0 or p.year > 9999) return .null;
    return .{ .text = try a.print("{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(p.year)), p.month, p.day }) };
}

/// `us` in the shape of `shape`; a date drops the time of day.
fn write(a: std.mem.Allocator, us: i64, shape: Shape) error{OutOfMemory}!Value {
    switch (shape) {
        .int => return .{ .int = us },
        .date => return dateText(a, @divFloor(us, us_per_day)),
        .text_ts => {
            var buf: [vm.max_iso_timestamp_len]u8 = undefined;
            return .{ .text = try a.dupe(u8, vm.formatIsoTimestamp(&buf, us)) };
        },
    }
}

fn partsOf(us: i64) datefmt.DateParts {
    var p = datefmt.unixToParts(@divFloor(us, us_per_s));
    p.nanosecond = @intCast(@mod(us, us_per_s) * 1000);
    return p;
}

/// `us` from parts, null outside `i64`.
fn usOf(p: datefmt.DateParts) ?i64 {
    const s = @as(i128, datefmt.partsToUnix(p)) * us_per_s + @divFloor(p.nanosecond, 1000);
    return std.math.cast(i64, s);
}

const month_names = [_][]const u8{ "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };
const day_names = [_][]const u8{ "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" };

/// One calendar component of a temporal cell; null for anything else.
pub fn part(a: std.mem.Allocator, v: Value, which: DtPart) error{OutOfMemory}!Value {
    const per: i64 = switch (which) {
        .total_days => us_per_day,
        .total_hours => 3600 * us_per_s,
        .total_minutes => 60 * us_per_s,
        .total_seconds => us_per_s,
        .total_milliseconds => 1000,
        .total_microseconds => 1,
        else => 0,
    };
    if (per != 0) return if (v == .int) .{ .int = @divTrunc(v.int, per) } else .null;
    switch (which) {
        .total_seconds_f64, .td_days, .td_seconds, .td_microseconds, .td_nanoseconds => {
            if (v != .int) return .null;
            const us = v.int;
            return switch (which) {
                .total_seconds_f64 => .{ .float = @as(f64, @floatFromInt(us)) / @as(f64, @floatFromInt(us_per_s)) },
                .td_days => .{ .int = @divFloor(us, us_per_day) },
                .td_seconds => .{ .int = @divFloor(@mod(us, us_per_day), us_per_s) },
                .td_microseconds => .{ .int = @mod(us, us_per_s) },
                else => .{ .int = 0 },
            };
        },
        else => {},
    }
    const in = read(v) orelse return .null;
    const p = partsOf(in.us);
    const day = @divFloor(in.us, us_per_day);
    const frac_us = @mod(in.us, us_per_s);
    const dim = datefmt.daysInMonth(p.year, p.month);
    return switch (which) {
        .year => .{ .int = p.year },
        .month => .{ .int = p.month },
        .day => .{ .int = p.day },
        .hour => .{ .int = p.hour },
        .minute => .{ .int = p.minute },
        .second => .{ .int = p.second },
        .millisecond => .{ .int = @divFloor(frac_us, 1000) },
        .microsecond => .{ .int = frac_us },
        .nanosecond => .{ .int = frac_us * 1000 },
        .weekday => .{ .int = datefmt.isoWeekday(day) },
        .day_of_year => .{ .int = datefmt.dayOfYear(p) },
        .iso_week => .{ .int = datefmt.isoWeek(p).week },
        .iso_year => .{ .int = datefmt.isoWeek(p).year },
        .quarter => .{ .int = (p.month - 1) / 3 + 1 },
        .days_in_month => .{ .int = dim },
        .is_leap_year => .{ .bool = datefmt.isLeapYear(p.year) },
        .is_month_start => .{ .bool = p.day == 1 },
        .is_month_end => .{ .bool = p.day == dim },
        .is_quarter_start => .{ .bool = p.day == 1 and (p.month - 1) % 3 == 0 },
        .is_quarter_end => .{ .bool = p.day == dim and p.month % 3 == 0 },
        .is_year_start => .{ .bool = p.day == 1 and p.month == 1 },
        .is_year_end => .{ .bool = p.day == 31 and p.month == 12 },
        .is_business_day => .{ .bool = datefmt.isoWeekday(day) <= 5 },
        .month_name => .{ .text = month_names[p.month - 1] },
        .day_name => .{ .text = day_names[datefmt.isoWeekday(day) - 1] },
        .epoch_days => .{ .int = day },
        .epoch_seconds => .{ .int = @divFloor(in.us, us_per_s) },
        .epoch_ms => .{ .int = @divFloor(in.us, 1000) },
        .epoch_us => .{ .int = in.us },
        .date => dateText(a, day),
        // A time of day: the microseconds since midnight (a `.time` cell), not text.
        .time => .{ .int = @mod(in.us, us_per_day) },
        .month_start, .month_end => blk: {
            var q = p;
            q.day = if (which == .month_start) 1 else dim;
            break :blk write(a, usOf(q) orelse return .null, in.shape);
        },
        .total_days, .total_hours, .total_minutes, .total_seconds, .total_milliseconds, .total_microseconds, .total_seconds_f64, .td_days, .td_seconds, .td_microseconds, .td_nanoseconds => unreachable, // answered above
    };
}

// ── formats ─────────────────────────────────────────────────────────────────

pub const FormatError = error{ OutOfMemory, BadFormat };

/// pandas' and polars' `%` directives (C `strftime`, chrono) as a `datefmt` layout:
/// `%Y %y %m %d %H %I %M %S %p %f %z %:z %b %h %B %a %A %j %u %V %G %F %T %R %D %%`,
/// the text between them literal (`[` and `]` included). Another directive, or a `%`
/// at the end, is `error.BadFormat`.
pub fn translateFormat(a: std.mem.Allocator, fmt: []const u8) FormatError![]const u8 {
    return translateImpl(a, fmt, false, false);
}

/// `translateFormat` for parsing a time of day (`strptime` to a `.time`): `%H %I %M %S` read one
/// or two digits, as chrono's parser does (polars `str.to_time("%I.%M%p")` reads `1.30pm`).
pub fn translateTimeParse(a: std.mem.Allocator, fmt: []const u8) FormatError![]const u8 {
    return translateImpl(a, fmt, false, true);
}

/// `translateFormat` that also takes `%-d` and `%-m` (glibc, chrono: no leading zero; one or
/// two digits when parsing). Used by the formats `inferFormats` lists; the public format
/// language of `strptime`/`strftime` stays the engines' documented one, which refuses them.
pub fn translateInfer(a: std.mem.Allocator, fmt: []const u8) FormatError![]const u8 {
    return translateImpl(a, fmt, true, false);
}

fn translateImpl(a: std.mem.Allocator, fmt: []const u8, nopad_ok: bool, lenient_clock: bool) FormatError![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var lit: std.ArrayList(u8) = .empty;
    defer lit.deinit(a);
    var i: usize = 0;
    while (i < fmt.len) {
        const c = fmt[i];
        if (c != '%') {
            // `[` is fine inside a `[...]` literal; a `]` ends it, so it is written
            // bare, which `datefmt` takes as a literal run of its own.
            if (c == ']') {
                if (lit.items.len > 0) {
                    try out.append(a, '[');
                    try out.appendSlice(a, lit.items);
                    try out.append(a, ']');
                    lit.clearRetainingCapacity();
                }
                try out.append(a, ']');
            } else try lit.append(a, c);
            i += 1;
            continue;
        }
        if (i + 1 >= fmt.len) return error.BadFormat;
        var d = fmt[i + 1];
        var step: usize = 2;
        // `%-d`, `%-m`: no leading zero (glibc, chrono): one or two digits on parsing.
        var nopad = false;
        if (nopad_ok and d == '-' and i + 2 < fmt.len) {
            d = fmt[i + 2];
            step = 3;
            nopad = true;
        }
        if (d == ':' and i + 2 < fmt.len and fmt[i + 2] == 'z') {
            d = 'Z'; // `%:z`, an internal marker
            step = 3;
        }
        if (d == '%') {
            try lit.append(a, '%');
            i += step;
            continue;
        }
        if (d == 'Z' and step == 2) {
            // `%Z`, the zone name: every instant here is UTC.
            try lit.appendSlice(a, "UTC");
            i += step;
            continue;
        }
        const tok: []const u8 = if (nopad) switch (d) {
            'd' => "D",
            'm' => "M",
            else => return error.BadFormat,
        } else switch (d) {
            'Y' => "YYYY",
            'y' => "YY",
            'm' => "MM",
            'd' => "DD",
            'H' => if (lenient_clock) "h" else "hh",
            'I' => if (lenient_clock) "i" else "ii",
            'M' => if (lenient_clock) "m" else "mm",
            'S' => if (lenient_clock) "s" else "ss",
            'p' => "A",
            'f' => "SSSSSS",
            'z' => "ZZZ",
            'Z' => "ZZ",
            'b', 'h' => "MMM",
            'B' => "MMMM",
            'a' => "EEE",
            'A' => "EEEE",
            'j' => "DDDD",
            'u' => "e",
            'V' => "WW",
            'G' => "GGGG",
            'F' => "YYYY[-]MM[-]DD",
            'T' => "hh[:]mm[:]ss",
            'R' => "hh[:]mm",
            'D' => "MM[/]DD[/]YY",
            else => return error.BadFormat,
        };
        if (lit.items.len > 0) {
            try out.append(a, '[');
            try out.appendSlice(a, lit.items);
            try out.append(a, ']');
            lit.clearRetainingCapacity();
        }
        try out.appendSlice(a, tok);
        i += step;
    }
    if (lit.items.len > 0) {
        try out.append(a, '[');
        try out.appendSlice(a, lit.items);
        try out.append(a, ']');
    }
    // `datefmt` refuses a layout it cannot tokenize; find out now, not per cell.
    _ = datefmt.format(a, .{}, out.items) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.BadFormat,
    };
    return out.items;
}

pub const ParseTo = enum { date, timestamp, time };

/// pandas `to_datetime(format=)`, polars `str.strptime`/`to_date`/`to_datetime`: the
/// whole text must match `layout` (`translateFormat`'s output), else null (polars'
/// `strict=False`, pandas' `errors="coerce"`). An offset in the text is applied, so a
/// timestamp is UTC; a date drops the time of day.
pub fn strptime(a: std.mem.Allocator, v: Value, layout: []const u8, to: ParseTo) error{OutOfMemory}!Value {
    if (v != .text) return .null;
    var l = compileLayout(layout);
    return strptimeWith(a, v, if (l) |*p| p else null, to);
}

/// A `translateFormat` layout tokenized once, for `strptimeWith` over a whole column
/// (`strptime` tokenizes it again for every cell). Literal tokens point into `layout`,
/// which must outlive it. Null: `datefmt` cannot tokenize it, and every text is null.
pub const Layout = datefmt.Layout;
pub fn compileLayout(layout: []const u8) ?Layout {
    return Layout.compile(layout) catch null;
}

/// `strptime` with the layout already compiled (null: one `compileLayout` refused).
pub fn strptimeWith(a: std.mem.Allocator, v: Value, layout: ?*const Layout, to: ParseTo) error{OutOfMemory}!Value {
    if (v != .text) return .null;
    const l = layout orelse return .null;
    const m = l.parsePrefix(v.text) catch return .null;
    if (m.len != v.text.len) return .null;
    if (to == .time) {
        // polars `str.to_time(format)`: only the clock fields count; an offset in the text is ignored.
        const t = m.parts;
        const us = (@as(i64, t.hour) * 3600 + @as(i64, t.minute) * 60 + t.second) * us_per_s + @divFloor(t.nanosecond, 1000);
        return if (vm.isTimeOfDay(us)) .{ .int = us } else .null;
    }
    const p = if (m.parts.off_min != null) datefmt.toUtc(m.parts) else m.parts;
    const us = usOf(p) orelse return .null;
    return write(a, us, if (to == .date) .date else .int);
}

/// pandas `dt.strftime`, polars `dt.strftime`/`to_string`.
pub fn strftime(a: std.mem.Allocator, v: Value, layout: []const u8) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    var p = partsOf(in.us);
    p.off_min = 0;
    const t = datefmt.format(a, p, layout) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .null,
    };
    return .{ .text = t };
}

// ── durations ───────────────────────────────────────────────────────────────

/// A polars duration string: calendar months and a fixed number of microseconds.
pub const Duration = struct {
    months: i64 = 0,
    us: i64 = 0,
    /// Whole weeks given (`truncate` aligns those to Monday).
    weeks: i64 = 0,
    /// The calendar days given, a week as seven (already inside `us`): `offsetByZoned` moves
    /// these on the wall clock, the rest of `us` as elapsed time.
    days: i64 = 0,
};

/// polars' duration language: `[-]` then integer-unit pairs, units `ns us ms s m h d w
/// mo q y` (`"1y2mo"`, `"-3d12h"`, `"90m"`). Nanoseconds are cut to microseconds.
/// Anything else, an empty string or an overflow is null.
pub fn parseDuration(s: []const u8) ?Duration {
    var i: usize = 0;
    var neg = false;
    if (i < s.len and s[i] == '-') {
        neg = true;
        i += 1;
    }
    if (i >= s.len) return null;
    var d: Duration = .{};
    while (i < s.len) {
        const st = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == st) return null;
        const n = std.fmt.parseInt(i64, s[st..i], 10) catch return null;
        const us_ = i;
        while (i < s.len and std.ascii.isAlphabetic(s[i])) i += 1;
        const unit = s[us_..i];
        const eq = struct {
            fn f(x: []const u8, y: []const u8) bool {
                return std.mem.eql(u8, x, y);
            }
        }.f;
        if (eq(unit, "mo") or eq(unit, "q") or eq(unit, "y")) {
            const k: i64 = if (eq(unit, "mo")) 1 else if (eq(unit, "q")) 3 else 12;
            d.months = std.math.add(i64, d.months, std.math.mul(i64, n, k) catch return null) catch return null;
            continue;
        }
        const per: i64 = if (eq(unit, "ns"))
            0
        else if (eq(unit, "us"))
            1
        else if (eq(unit, "ms"))
            1000
        else if (eq(unit, "s"))
            us_per_s
        else if (eq(unit, "m"))
            60 * us_per_s
        else if (eq(unit, "h"))
            3600 * us_per_s
        else if (eq(unit, "d"))
            us_per_day
        else if (eq(unit, "w"))
            7 * us_per_day
        else
            return null;
        const add = if (per == 0) @divTrunc(n, 1000) else std.math.mul(i64, n, per) catch return null;
        d.us = std.math.add(i64, d.us, add) catch return null;
        if (eq(unit, "w")) d.weeks += n;
        if (eq(unit, "d")) d.days = std.math.add(i64, d.days, n) catch return null;
        if (eq(unit, "w")) d.days = std.math.add(i64, d.days, std.math.mul(i64, n, 7) catch return null) catch return null;
    }
    if (neg) {
        d.days = -d.days;
        d.months = -d.months;
        d.us = -d.us;
        d.weeks = -d.weeks;
    }
    return d;
}

/// polars `dt.offset_by`, pandas `+ DateOffset(...)`: the months first (the day
/// clamped to the new month, Jan 31 + 1mo = Feb 28/29), then the fixed part. The
/// input's shape; null past the representable range.
pub fn offsetBy(a: std.mem.Allocator, v: Value, d: Duration) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    var us = in.us;
    if (d.months != 0) {
        const p = partsOf(us);
        const months = std.math.cast(i32, d.months) orelse return .null;
        var q = datefmt.addMonths(p, months);
        q.nanosecond = p.nanosecond;
        us = usOf(q) orelse return .null;
    }
    us = std.math.add(i64, us, d.us) catch return .null;
    return write(a, us, in.shape);
}

/// polars `dt.offset_by` on a zoned instant: the calendar part (months, days, weeks) moves
/// the WALL CLOCK of `zone` (`1d` keeps 12:00 across a DST change, so the elapsed time is 23 or
/// 25 hours), then the sub-day part (`h m s ms us ns`) is added as elapsed time (`1d1h` is the
/// wall-clock day, then an hour of elapsed time). A wall-clock result the zone shows twice (a
/// fold) is the pass the input was in (the same UTC offset), the earlier one when the input's
/// offset is neither; one it skips (a gap) is the instant `local - offset after the gap`,
/// so 02:30 in a 02:00 to 03:00 jump is 01:30 (all as polars answers, checked against 2.1). A
/// duration with no calendar part, and a date cell (no zone), are `offsetBy`. Null past the
/// representable range.
pub fn offsetByZoned(a: std.mem.Allocator, v: Value, d: Duration, zone: *const tz.Zone) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    if (in.shape == .date or (d.months == 0 and d.days == 0)) return offsetBy(a, v, d);
    const off0 = tz.offsetAt(zone, @divFloor(in.us, us_per_s)).off;
    var local = std.math.add(i64, in.us, @as(i64, off0) * us_per_s) catch return .null;
    if (d.months != 0) {
        const p = partsOf(local);
        const months = std.math.cast(i32, d.months) orelse return .null;
        var q = datefmt.addMonths(p, months);
        q.nanosecond = p.nanosecond;
        local = usOf(q) orelse return .null;
    }
    const day_us = std.math.mul(i64, d.days, us_per_day) catch return .null;
    local = std.math.add(i64, local, day_us) catch return .null;
    const secs = @divFloor(local, us_per_s);
    const frac = @mod(local, us_per_s);
    const inst: i64 = switch (tz.resolveLocal(zone, secs)) {
        .unique => |u| u,
        .nonexistent => |g| g.earlier,
        // A fold: the pass the input was in, else the earlier one.
        .ambiguous => |g| if (tz.offsetAt(zone, g.later).off == off0 and tz.offsetAt(zone, g.earlier).off != off0) g.later else g.earlier,
    };
    var us = std.math.add(i64, std.math.mul(i64, inst, us_per_s) catch return .null, frac) catch return .null;
    const sub = std.math.sub(i64, d.us, std.math.mul(i64, d.days, us_per_day) catch return .null) catch return .null;
    us = std.math.add(i64, us, sub) catch return .null;
    return write(a, us, in.shape);
}

/// polars `dt.truncate(every)`, pandas `dt.floor`: down to a multiple of `every`
/// counted from 1970-01-01 (months from January 1970, weeks from Monday 1970-01-05,
/// as polars). The compiler refuses an `every` that is zero, negative, or mixes months
/// with a fixed part.
pub fn truncate(a: std.mem.Allocator, v: Value, d: Duration) error{OutOfMemory}!Value {
    return roundTo(a, v, d, .floor);
}

/// Which end of its `every` bucket a temporal goes to.
pub const RoundTo = enum {
    /// The bucket's start (polars `dt.truncate`, pandas `dt.floor`).
    floor,
    /// The next bucket's start unless already on one (pandas `dt.ceil`).
    ceil,
    /// The nearer of the two, a tie to the later (polars `dt.round`; pandas
    /// `dt.round` ties to the even multiple).
    nearest,
};

/// The start of the `every` bucket holding `us` (null past the i64 range) and of the
/// next one (null when that alone is past it).
fn bucket(us: i64, d: Duration) ?struct { lo: i64, hi: ?i64 } {
    // A step that is not positive has no buckets (the callers refuse it first; this keeps a
    // zero step from dividing by zero should a new caller forget).
    if (d.months < 0 or (d.months == 0 and d.us <= 0)) return null;
    if (d.months > 0) {
        const p = partsOf(us);
        const idx = (@as(i64, p.year) - 1970) * 12 + (@as(i64, p.month) - 1);
        const t = @divFloor(idx, d.months) * d.months;
        return .{ .lo = monthStart(t) orelse return null, .hi = monthStart(t + d.months) };
    }
    // Weeks count from Monday 1970-01-05 (polars; a two-week step shows it: from Monday
    // 1969-12-29 it would land on the other Mondays).
    const origin: i64 = if (d.weeks != 0 and @mod(d.us, 7 * us_per_day) == 0) 4 * us_per_day else 0;
    const lo = @divFloor(@as(i128, us) - origin, d.us) * d.us + origin;
    return .{ .lo = std.math.cast(i64, lo) orelse return null, .hi = std.math.cast(i64, lo + d.us) };
}

/// Microseconds at the first day of month `m` counted from January 1970.
fn monthStart(m: i64) ?i64 {
    const year = std.math.cast(i32, 1970 + @divFloor(m, 12)) orelse return null;
    return usOf(.{ .year = year, .month = @intCast(@mod(m, 12) + 1), .day = 1 });
}

/// `truncate` with a choice of end: see `RoundTo`. The compiler refuses the same
/// `every` values. A value already on a bucket start stays (all three modes); null
/// when the answer is past the i64 range.
pub fn roundTo(a: std.mem.Allocator, v: Value, d: Duration, mode: RoundTo) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    const b = bucket(in.us, d) orelse return .null;
    const t = switch (mode) {
        .floor => b.lo,
        .ceil => if (b.lo == in.us) b.lo else b.hi orelse return .null,
        // i128: the differences of two i64 values.
        .nearest => blk: {
            const hi = b.hi orelse break :blk b.lo; // only `lo` exists: it is the nearer
            break :blk if (@as(i128, in.us) - b.lo >= @as(i128, hi) - in.us) hi else b.lo;
        },
    };
    return write(a, t, in.shape);
}

/// Monday to Friday after `n` business days (polars `add_business_days` with
/// `roll="forward"`; pandas' `+ BDay(n)` agrees from a weekday, but from a weekend it
/// counts the roll as the first day): a start on a weekend first rolls to the next
/// Monday. The time of day is kept; the input's shape.
pub fn addBusinessDays(a: std.mem.Allocator, v: Value, n: i64) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    const us = addBusinessDaysInt(in.us, n) orelse return .null;
    return write(a, us, in.shape);
}

/// `addBusinessDays` on microseconds since the epoch; null past the i64 range.
pub fn addBusinessDaysInt(at_us: i64, n: i64) ?i64 {
    var day = @divFloor(at_us, us_per_day);
    const tod = @mod(at_us, us_per_day);
    const wd = datefmt.isoWeekday(day);
    if (wd > 5) day += 8 - @as(i64, wd);
    // Business-day index from Monday 1969-12-29 (epoch day -3).
    const rel = day + 3;
    const week = @divFloor(rel, 7);
    const idx = @mod(rel, 7); // 0..4 after the roll
    const step = std.math.add(i64, idx, n) catch return null;
    const total = std.math.add(i64, std.math.mul(i64, week, 5) catch return null, step) catch return null;
    const nweek = @divFloor(total, 5);
    const nidx = @mod(total, 5);
    const nday = std.math.add(i64, std.math.mul(i64, nweek, 7) catch return null, nidx - 3) catch return null;
    return std.math.add(i64, std.math.mul(i64, nday, us_per_day) catch return null, tod) catch null;
}

/// How `fromLocal` settles a wall-clock time a zone shows twice (a fold) or never
/// (a gap). polars `replace_time_zone(ambiguous=, non_existent=)`, pandas
/// `tz_localize(ambiguous=, nonexistent=)`.
pub const TzPolicy = enum {
    /// Fold: the earlier instant; gap: moved forward by the gap's size (Python's
    /// `fold=0`, java.time, Temporal's `compatible`).
    compatible,
    /// Fold and gap: the earlier instant (polars `ambiguous="earliest"`).
    earlier,
    /// Fold and gap: the later instant (polars `ambiguous="latest"`).
    later,
    /// Either: null (polars `"null"`, pandas `"NaT"`).
    null,
};

/// The UTC instant `v` as the wall clock of `zone` shows it, as a zone-less temporal
/// (polars `convert_time_zone(zone)` then reading the wall clock, pandas
/// `tz_convert(zone).tz_localize(None)`). A timestamp cell stays an `.int`, an ISO
/// text stays text without its `Z`; a date is null (it names no instant). Offsets are the zone's from
/// 1970 on (`tz.zones`); before that, the zone's state at the epoch.
pub fn toLocal(a: std.mem.Allocator, v: Value, zone: *const tz.Zone) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    if (in.shape == .date) return .null;
    const off = tz.offsetAt(zone, @divFloor(in.us, us_per_s)).off;
    const us = std.math.add(i64, in.us, @as(i64, off) * us_per_s) catch return .null;
    if (in.shape == .text_ts) {
        // A wall-clock time has no zone: the ISO text without the `Z` (pandas and
        // polars print a zone-less timestamp the same way).
        var buf: [vm.max_iso_timestamp_len]u8 = undefined;
        const t = vm.formatIsoTimestamp(&buf, us);
        return .{ .text = try a.dupe(u8, t[0 .. t.len - 1]) };
    }
    return write(a, us, in.shape);
}

/// The wall-clock time `v` read in `zone`, as the UTC instant it names (polars
/// `replace_time_zone(zone)` then `convert_time_zone("UTC")`, pandas
/// `tz_localize(zone).tz_convert("UTC")`); `policy` settles folds and gaps. Shapes
/// as `toLocal`.
pub fn fromLocal(a: std.mem.Allocator, v: Value, zone: *const tz.Zone, policy: TzPolicy) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    if (in.shape == .date) return .null;
    const secs = @divFloor(in.us, us_per_s);
    const frac = @mod(in.us, us_per_s);
    const utc = tz.localToUtc(zone, secs, switch (policy) {
        .compatible => .compatible,
        .earlier => .earlier,
        .later => .later,
        .null => .reject,
    }) catch return .null;
    // `utc` is within a day or two of `secs`, which came from an i64 of microseconds:
    // the product only overflows at the very edge of the range.
    const us = std.math.add(i64, std.math.mul(i64, utc, us_per_s) catch return .null, frac) catch return .null;
    return write(a, us, in.shape);
}

/// `roundTo` of a zoned instant (polars `dt.truncate`/`dt.round`, pandas `dt.floor`/`dt.ceil`
/// of a tz-aware column): the bucket is cut on the zone's WALL CLOCK for every step, a day or
/// an hour alike (the engines agree, also in `Asia/Kolkata`, +05:30: a `1h` bucket starts at
/// local `:00`), so a DST day's bucket is 23 or 25 hours long. The bucket boundary is read back
/// in the zone: in a fold it is the instant of the pass that keeps the result on the right side
/// of the input (floor: the later pass if not after the input, else the earlier; ceil: the
/// earlier pass if not before it, else the later; nearest: the closer one), in a gap the
/// boundary moves forward by the jump (the first instant of that day). A date cell has no zone.
pub fn roundToZoned(a: std.mem.Allocator, v: Value, d: Duration, mode: RoundTo, zone: *const tz.Zone) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    if (in.shape == .date) return roundTo(a, v, d, mode);
    const off = @as(i64, tz.offsetAt(zone, @divFloor(in.us, us_per_s)).off) * us_per_s;
    const local = std.math.add(i64, in.us, off) catch return .null;
    const b = bucket(local, d) orelse return .null;
    const t_local = switch (mode) {
        .floor => b.lo,
        .ceil => if (b.lo == local) b.lo else b.hi orelse return .null,
        .nearest => blk: {
            const hi = b.hi orelse break :blk b.lo;
            break :blk if (@as(i128, local) - b.lo >= @as(i128, hi) - local) hi else b.lo;
        },
    };
    const secs = @divFloor(t_local, us_per_s);
    const frac = @mod(t_local, us_per_s);
    const inst: struct { early: i64, late: i64 } = switch (tz.resolveLocal(zone, secs)) {
        .unique => |u| .{ .early = u, .late = u },
        .nonexistent => |g| .{ .early = g.later, .late = g.later },
        .ambiguous => |g| .{ .early = g.earlier, .late = g.later },
    };
    const e = std.math.add(i64, std.math.mul(i64, inst.early, us_per_s) catch return .null, frac) catch return .null;
    const l = std.math.add(i64, std.math.mul(i64, inst.late, us_per_s) catch return .null, frac) catch return .null;
    const t = if (e == l) e else switch (mode) {
        .floor => if (l <= in.us) l else e,
        .ceil => if (e >= in.us) e else l,
        .nearest => if (@abs(@as(i128, in.us) - e) <= @abs(@as(i128, l) - in.us)) e else l,
    };
    return write(a, t, in.shape);
}

/// `fmt` with every `%Z` replaced by `abbr` (the zone abbreviation, plain text for
/// `translateFormat`); `%%` and the other directives are left as they are.
fn substituteAbbr(a: std.mem.Allocator, fmt: []const u8, abbr: []const u8) error{OutOfMemory}![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < fmt.len) {
        if (fmt[i] == '%' and i + 1 < fmt.len) {
            try out.appendSlice(a, if (fmt[i + 1] == 'Z') abbr else fmt[i .. i + 2]);
            i += 2;
            continue;
        }
        try out.append(a, fmt[i]);
        i += 1;
    }
    return out.items;
}

/// Whether a format with a `%Z` (translated per cell by `strftimeZoned`) is one the
/// translator accepts: checked at compile time so that a bad format is `error.BadExpr`, not a
/// column of nulls.
pub fn checkZonedFormat(a: std.mem.Allocator, fmt: []const u8) FormatError!void {
    _ = try translateFormat(a, try substituteAbbr(a, fmt, "UTC"));
}

/// `fmt` with every `%.f` (chrono: the fraction of the second with a leading dot, as few
/// digits as hold it in groups of three, nothing when it is zero) replaced by that text for
/// the microseconds `frac_us`; `%%` and the other directives are left as they are.
fn substituteFrac(a: std.mem.Allocator, fmt: []const u8, frac_us: i64) error{OutOfMemory}![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < fmt.len) {
        if (fmt[i] == '%' and i + 1 < fmt.len) {
            if (fmt[i + 1] == '.' and i + 2 < fmt.len and fmt[i + 2] == 'f') {
                if (frac_us != 0) {
                    if (@mod(frac_us, 1000) == 0) try out.print(a, ".{d:0>3}", .{@as(u64, @intCast(@divFloor(frac_us, 1000)))}) else try out.print(a, ".{d:0>6}", .{@as(u64, @intCast(frac_us))});
                }
                i += 3;
                continue;
            }
            try out.appendSlice(a, fmt[i .. i + 2]);
            i += 2;
            continue;
        }
        try out.append(a, fmt[i]);
        i += 1;
    }
    return out.items;
}

/// Whether `fmt` has a `%.f` (so it is translated per cell by `strftimeFrac`).
pub fn hasFrac(fmt: []const u8) bool {
    var i: usize = 0;
    while (i + 1 < fmt.len) {
        if (fmt[i] != '%') {
            i += 1;
        } else if (i + 2 < fmt.len and fmt[i + 1] == '.' and fmt[i + 2] == 'f') {
            return true;
        } else i += 2;
    }
    return false;
}

/// Whether a format with `%.f` (and maybe `%Z`) is one the translator accepts: checked at
/// compile time so that a bad format is `error.BadExpr`, not a column of nulls.
pub fn checkFracFormat(a: std.mem.Allocator, fmt: []const u8) FormatError!void {
    _ = try translateFormat(a, try substituteAbbr(a, try substituteFrac(a, fmt, 120_000), "UTC"));
}

/// `strftime` of a format with `%.f`: the wall clock of `zone` (null: the cell as it is), the
/// format translated per cell. A format `translateFormat` refuses is null.
pub fn strftimeFrac(a: std.mem.Allocator, v: Value, fmt: []const u8, zone: ?*const tz.Zone) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    const secs = @divFloor(in.us, us_per_s);
    const off: i32 = if (zone != null and in.shape != .date) tz.offsetAt(zone.?, secs).off else 0;
    const local = std.math.add(i64, in.us, @as(i64, off) * us_per_s) catch return .null;
    const abbr: []const u8 = if (zone) |z| tz.abbrevAt(z, secs) else "UTC";
    const lay = translateFormat(a, try substituteAbbr(a, try substituteFrac(a, fmt, @mod(local, us_per_s)), abbr)) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.BadFormat => return .null,
    };
    var p = partsOf(local);
    p.off_min = @divTrunc(off, 60);
    const t = datefmt.format(a, p, lay) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .null,
    };
    return .{ .text = t };
}

/// `strftime` of a zoned instant (polars `dt.strftime` and pandas `dt.strftime` of a
/// tz-aware column): the wall clock of `zone`, `%z`/`%:z` its offset at that instant and
/// `%Z` its abbreviation (`CEST`, `EST`; `+03` for a zone with no letters). `layout` is the
/// translated format, or null when `fmt` has a `%Z` (the abbreviation changes with the
/// cell, so the format is translated per cell). A date cell has no zone: formatted as is.
/// An instant whose wall clock is out of range, or a format `translateFormat` refuses, is null.
pub fn strftimeZoned(a: std.mem.Allocator, v: Value, fmt: []const u8, layout: ?[]const u8, zone: *const tz.Zone) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    const secs = @divFloor(in.us, us_per_s);
    const off = tz.offsetAt(zone, secs).off;
    const local = std.math.add(i64, in.us, @as(i64, off) * us_per_s) catch return .null;
    const lay = layout orelse (translateFormat(a, try substituteAbbr(a, fmt, tz.abbrevAt(zone, secs))) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.BadFormat => return .null,
    });
    var p = partsOf(if (in.shape == .date) in.us else local);
    p.off_min = if (in.shape == .date) 0 else @divTrunc(off, 60);
    const t = datefmt.format(a, p, lay) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .null,
    };
    return .{ .text = t };
}

// ── constructors and business-day counts (dataframe S2 wave W3) ──────────────

/// `d` repeated `k` times (`k * d`), null on overflow. Ranges step from the start by
/// whole multiples of the interval, never from the previous point, so a month-end start
/// does not drift (Jan 31 + 1mo + 1mo is Mar 31, not Mar 28).
pub fn scaleDuration(d: Duration, k: i64) ?Duration {
    return .{
        .months = std.math.mul(i64, d.months, k) catch return null,
        .us = std.math.mul(i64, d.us, k) catch return null,
        .weeks = d.weeks,
        .days = std.math.mul(i64, d.days, k) catch return null,
    };
}

/// The point `k` intervals after the instant `us` (whole microseconds since the epoch),
/// null past the representable range. The months go first, the day clamped to the new
/// month (`offsetBy`).
pub fn stepInstant(us: i64, d: Duration, k: i64) ?i64 {
    const s = scaleDuration(d, k) orelse return null;
    var t = us;
    if (s.months != 0) {
        const p = partsOf(t);
        const months = std.math.cast(i32, s.months) orelse return null;
        var q = datefmt.addMonths(p, months);
        q.nanosecond = p.nanosecond;
        t = usOf(q) orelse return null;
    }
    return std.math.add(i64, t, s.us) catch null;
}

/// Monday-first week mask of polars' default (Mon to Fri are business days).
pub const monday_to_friday: [7]bool = .{ true, true, true, true, true, false, false };

/// polars `business_day_count(start, end, week_mask, holidays)`, numpy `busday_count`:
/// the days of `[start_day, end_day)` (epoch days) whose weekday is on in `mask`
/// (index 0 = Monday) and that are not in `holidays` (sorted ascending, no duplicates;
/// a holiday on an off weekday is not counted twice). `end_day < start_day` gives the
/// negated count of `[end_day, start_day)`, as numpy.
pub fn businessDayCount(start_day: i64, end_day: i64, mask: [7]bool, holidays: []const i64) i64 {
    if (end_day < start_day) return -businessDayCount(end_day, start_day, mask, holidays);
    var per_week: i64 = 0;
    for (mask) |m| per_week += @intFromBool(m);
    const n = end_day - start_day;
    var count = @divFloor(n, 7) * per_week;
    var i: i64 = 0;
    while (i < @mod(n, 7)) : (i += 1) {
        count += @intFromBool(mask[datefmt.isoWeekday(start_day + i) - 1]);
    }
    // `holidays` is sorted: start at the first one on or after `start_day` (a search, not a
    // scan from the front, which made every row pay for the whole list).
    const from = std.sort.lowerBound(i64, holidays, start_day, struct {
        fn order(k: i64, item: i64) std.math.Order {
            return std.math.order(k, item);
        }
    }.order);
    for (holidays[from..]) |h| {
        if (h >= end_day) break;
        count -= @intFromBool(mask[datefmt.isoWeekday(h) - 1]);
    }
    return count;
}

/// The date part of a temporal cell (a date, a timestamp, an ISO timestamp text) as an
/// epoch day, null when the cell is none of those.
pub fn dayOf(v: Value) ?i64 {
    const in = read(v) orelse return null;
    return @divFloor(in.us, us_per_day);
}

/// The unit an integer epoch count is in (polars `from_epoch(time_unit=)`).
pub const EpochUnit = enum { day, s, ms, us, ns };

/// polars `from_epoch`, pandas `to_datetime(unit=)`: an integer count of `unit` since
/// 1970-01-01 as a timestamp (microseconds, `.int`) or, for `.day`, as an ISO date text.
/// `ns` truncates toward the earlier microsecond. Not an int, or past the range (a date
/// outside years 0 to 9999): null.
pub fn fromEpoch(a: std.mem.Allocator, v: Value, unit: EpochUnit) error{OutOfMemory}!Value {
    if (v != .int) return .null;
    const n = v.int;
    switch (unit) {
        .day => return dateText(a, n),
        .s => return .{ .int = std.math.mul(i64, n, us_per_s) catch return .null },
        .ms => return .{ .int = std.math.mul(i64, n, 1000) catch return .null },
        .us => return v,
        .ns => return .{ .int = @divFloor(n, 1000) },
    }
}

/// polars `pl.date(year, month, day)`: the ISO date text, null when the day does not exist
/// or the year is outside 0 to 9999.
pub fn makeDate(a: std.mem.Allocator, y: i64, m: i64, d: i64) error{OutOfMemory}!Value {
    const day = civilDay(y, m, d) orelse return .null;
    return dateText(a, day);
}

fn civilDay(y: i64, m: i64, d: i64) ?i64 {
    const yy = std.math.cast(i32, y) orelse return null;
    if (m < 1 or m > 12 or d < 1) return null;
    if (d > vm.Date.daysInMonth(yy, @intCast(m))) return null;
    return datefmt.ymdToEpochDay(yy, @intCast(m), @intCast(d));
}

/// polars `pl.datetime(year, month, day, hour, minute, second, microsecond)`: the
/// instant as microseconds since the epoch (a `.timestamp` cell). A day that does not
/// exist, an hour past 23, a minute or second past 59 or a microsecond past 999999: null.
pub fn makeDatetime(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64, micro: i64) Value {
    const day = civilDay(y, mo, d) orelse return .null;
    if (h < 0 or h > 23 or mi < 0 or mi > 59 or s < 0 or s > 59 or micro < 0 or micro > 999_999) return .null;
    const tod = (h * 3600 + mi * 60 + s) * us_per_s + micro;
    const t = std.math.add(i64, std.math.mul(i64, day, us_per_day) catch return .null, tod) catch return .null;
    return .{ .int = t };
}

/// polars `pl.duration(weeks, days, hours, minutes, seconds, milliseconds, microseconds)`:
/// the sum as microseconds (a `.duration` cell); overflow is null.
pub fn makeDuration(parts: [7]i64) Value {
    const per = [7]i64{ 7 * us_per_day, us_per_day, 3600 * us_per_s, 60 * us_per_s, us_per_s, 1000, 1 };
    var total: i64 = 0;
    for (parts, per) |p, u| {
        const x = std.math.mul(i64, p, u) catch return .null;
        total = std.math.add(i64, total, x) catch return .null;
    }
    return .{ .int = total };
}

/// ISO date text of epoch day `day` (null outside years 0 to 9999).
pub fn dayText(a: std.mem.Allocator, day: i64) error{OutOfMemory}!Value {
    return dateText(a, day);
}

// ── dataframe S2 wave W4: parsing without a format, durations, replace, zones ─────────

/// pandas `Timedelta.components` of a duration in microseconds: days (floored), hours,
/// minutes, seconds, milliseconds, microseconds, nanoseconds, the last six being the
/// non-negative remainders (so -1 microsecond is -1 day 23:59:59.999999).
pub const component_names = [7][]const u8{ "days", "hours", "minutes", "seconds", "milliseconds", "microseconds", "nanoseconds" };

pub fn components(us: i64) [7]i64 {
    const rem = @mod(us, us_per_day);
    return .{
        @divFloor(us, us_per_day),
        @divFloor(rem, 3600 * us_per_s),
        @divFloor(@mod(rem, 3600 * us_per_s), 60 * us_per_s),
        @divFloor(@mod(rem, 60 * us_per_s), us_per_s),
        @divFloor(@mod(rem, us_per_s), 1000),
        @mod(rem, 1000),
        0,
    };
}

/// How `to_datetime` reads text without a format.
pub const DateMode = enum {
    /// polars `str.strptime` with no format, pandas `to_datetime` default: the pattern is
    /// found once, from the first non-null cell of the column, among `infer_formats` (ISO
    /// first), and every cell is then read by that pattern alone. The expression must name
    /// a column.
    infer,
    /// pandas `format="ISO8601"`: every cell is an ISO 8601 date or instant of its own form.
    iso8601,
    /// pandas `format="mixed"`: every cell is tried against ISO 8601 then `infer_formats`.
    mixed,
};

/// The non-ISO patterns `infer` and `mixed` try, in this order: `%d/%m/%Y`, `%d-%m-%Y` and
/// `%d.%m.%Y` and their month-first twins (day first before month first with `dayfirst`,
/// else after; pandas/dateutil's rule, polars always reads day first), each with and without
/// ` %H:%M:%S`; then `%Y/%m/%d` with `%H:%M:%S` / `%H:%M` / none, `%Y.%m.%d`, and English
/// month names (`%d %b %Y`, `%b %d, %Y`, ...). A pattern needs a complete match of the cell.
/// Polars itself knows no month-name pattern (its `str.to_datetime` gives null there); the
/// names are pandas'.
pub fn inferFormats(dayfirst: bool) []const []const u8 {
    return if (dayfirst) &day_first_formats else &month_first_formats;
}

const common_formats = [_][]const u8{
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y/%m/%d",
    "%Y.%m.%d",
    "%-d %b %Y",
    "%-d %B %Y",
    "%b %-d, %Y",
    "%B %-d, %Y",
    "%b %-d %Y",
    "%B %-d %Y",
};
const day_first_formats = [_][]const u8{
    "%-d/%-m/%Y %H:%M:%S", "%-d/%-m/%Y", "%-m/%-d/%Y %H:%M:%S", "%-m/%-d/%Y",
    "%-d-%-m-%Y %H:%M:%S", "%-d-%-m-%Y", "%-m-%-d-%Y %H:%M:%S", "%-m-%-d-%Y",
    "%-d.%-m.%Y %H:%M:%S", "%-d.%-m.%Y", "%-m.%-d.%Y %H:%M:%S", "%-m.%-d.%Y",
} ++ common_formats;
const month_first_formats = [_][]const u8{
    "%-m/%-d/%Y %H:%M:%S", "%-m/%-d/%Y", "%-d/%-m/%Y %H:%M:%S", "%-d/%-m/%Y",
    "%-m-%-d-%Y %H:%M:%S", "%-m-%-d-%Y", "%-d-%-m-%Y %H:%M:%S", "%-d-%-m-%Y",
    "%-m.%-d.%Y %H:%M:%S", "%-m.%-d.%Y", "%-d.%-m.%Y %H:%M:%S", "%-d.%-m.%Y",
} ++ common_formats;

/// An ISO 8601 date (`YYYY-MM-DD`) or instant (`parseIsoTimestamp`'s forms) as `to`
/// (a date drops the time of day); anything else is null.
pub fn parseIso(a: std.mem.Allocator, v: Value, to: ParseTo) error{OutOfMemory}!Value {
    if (v != .text) return .null;
    const t = v.text;
    if (to == .time) return if (vm.parseTimeOfDay(t)) |us| .{ .int = us } else .null;
    const us = if (t.len == 10)
        (if (vm.parseIsoDate(t)) |d| d.ordinal() * us_per_day else return .null)
    else
        vm.parseIsoTimestamp(t) orelse return .null;
    return write(a, us, if (to == .date) .date else .int);
}

/// ISO 8601 first, then each of `layouts` (already `translateFormat`ed): the first that
/// reads the whole cell. Null when none does.
pub fn parseMixed(a: std.mem.Allocator, v: Value, to: ParseTo, layouts: []const []const u8) error{OutOfMemory}!Value {
    const iso = try parseIso(a, v, to);
    if (iso != .null) return iso;
    for (layouts) |l| {
        const r = try strptime(a, v, l, to);
        if (r != .null) return r;
    }
    return .null;
}

fn timeOfDayUs(v: Value) ?i64 {
    switch (v) {
        .int => |i| return i,
        .text => |t| {
            // HH:MM[:SS[.ffffff]]
            if (t.len < 5 or t[2] != ':') return null;
            // Digits only: `parseInt` would take a sign ("-1:30" as 23:30 the day before).
            for (t, 0..) |ch, k| switch (k) {
                2, 5 => {},
                8 => if (ch != '.') return null,
                else => if (!std.ascii.isDigit(ch)) return null,
            };
            const h = std.fmt.parseInt(i64, t[0..2], 10) catch return null;
            const m = std.fmt.parseInt(i64, t[3..5], 10) catch return null;
            var s: i64 = 0;
            var frac: i64 = 0;
            if (t.len > 5) {
                if (t.len < 8 or t[5] != ':') return null;
                s = std.fmt.parseInt(i64, t[6..8], 10) catch return null;
                if (t.len > 8) {
                    if (t[8] != '.' or t.len == 9 or t.len > 15) return null;
                    const digits = t[9..];
                    frac = std.fmt.parseInt(i64, digits, 10) catch return null;
                    var k: usize = digits.len;
                    while (k < 6) : (k += 1) frac *= 10;
                }
            }
            if (h > 23 or m > 59 or s > 59) return null;
            return (h * 3600 + m * 60 + s) * us_per_s + frac;
        },
        else => return null,
    }
}

/// polars `dt.combine(time)`: the date of `d` (a date or an instant; its time of day is
/// dropped) plus a time of day `t`: a duration since midnight (microseconds) or the text
/// `HH:MM[:SS[.f]]` (what `dt.time` gives), as a timestamp. Any other `t` is null; an int
/// `t` is not limited to one day (it is added as `pandas Timestamp + Timedelta` does).
pub fn combine(d: Value, t: Value) Value {
    const day = dayOf(d) orelse return .null;
    const tod = timeOfDayUs(t) orelse return .null;
    const base = std.math.mul(i64, day, us_per_day) catch return .null;
    return .{ .int = std.math.add(i64, base, tod) catch return .null };
}

/// The fields `replace` can set, in `parts` order.
pub const replace_fields = [7][]const u8{ "year", "month", "day", "hour", "minute", "second", "microsecond" };

/// polars `dt.replace(year=, month=, day=, hour=, minute=, second=, microsecond=)`: the
/// listed fields (non-null entries of `set`) of the instant `v` replaced; the input's
/// shape. A result that does not exist (a 31st of February, an hour of 24) is null.
pub fn replaceParts(a: std.mem.Allocator, v: Value, set: [7]?i64) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    const p = partsOf(in.us);
    const frac = @mod(in.us, us_per_s);
    const y = set[0] orelse p.year;
    const mo = set[1] orelse p.month;
    const d = set[2] orelse p.day;
    const h = set[3] orelse p.hour;
    const mi = set[4] orelse p.minute;
    const s = set[5] orelse p.second;
    const micro = set[6] orelse frac;
    return switch (makeDatetime(y, mo, d, h, mi, s, micro)) {
        .int => |us| write(a, us, in.shape),
        else => .null,
    };
}

/// Which part of a zone's UTC offset `zoneOffset` gives (all as a duration).
pub const OffsetKind = enum {
    /// The whole offset at the instant (pandas `utcoffset`, polars `dt.utc_offset`).
    total,
    /// The standard offset without daylight saving (polars `dt.base_utc_offset`).
    base,
    /// The daylight-saving part (polars `dt.dst_offset`): 0 outside DST.
    dst,
};

/// The UTC offset of `zone` at the instant `v` as a duration in microseconds. The standard
/// offset of a zone that is in DST is read from the nearest instant (within 14 months) at
/// which it is not; a zone that never leaves DST in that range reports its whole offset as
/// base. A date, or a non-instant, is null.
pub fn zoneOffset(v: Value, zone: *const tz.Zone, kind: OffsetKind) Value {
    const in = read(v) orelse return .null;
    if (in.shape == .date) return .null;
    const unix = @divFloor(in.us, us_per_s);
    const cur = tz.offsetAt(zone, unix);
    var base: i32 = cur.off;
    if (cur.dst) probe: {
        var k: i64 = 1;
        while (k <= 14) : (k += 1) {
            inline for (.{ -1, 1 }) |dir| {
                const o = tz.offsetAt(zone, unix + dir * k * 30 * 86_400);
                if (!o.dst) {
                    base = o.off;
                    break :probe;
                }
            }
        }
    }
    const secs: i64 = switch (kind) {
        .total => cur.off,
        .base => base,
        .dst => cur.off - base,
    };
    return .{ .int = secs * us_per_s };
}

/// How `addBusinessDaysMask` treats a start that is not a business day.
pub const Roll = enum {
    /// To the next business day (polars `roll="forward"`).
    forward,
    /// To the previous business day (polars `roll="backward"`).
    backward,
};

fn isBizDay(day: i64, mask: [7]bool, holidays: []const i64) bool {
    if (!mask[datefmt.isoWeekday(day) - 1]) return false;
    return std.sort.binarySearch(i64, holidays, day, struct {
        fn order(k: i64, item: i64) std.math.Order {
            return std.math.order(k, item);
        }
    }.order) == null;
}

/// polars `is_business_day(week_mask, holidays)`: whether the date of `v` is on in the
/// Monday-first `mask` and not in `holidays` (sorted ascending epoch days). A non-temporal
/// cell is null.
pub fn isBusinessDay(v: Value, mask: [7]bool, holidays: []const i64) Value {
    const day = dayOf(v) orelse return .null;
    return .{ .bool = isBizDay(day, mask, holidays) };
}

/// Days a business-day search may reach from the epoch (about 2.7 million years): past it,
/// null, so the day counts cannot overflow.
const max_biz_span: i64 = 1 << 30;

/// The business day `n` business days after (`n` negative: before) `day`, after rolling a
/// start that is no business day by `roll`; null when the mask has no day on, the search
/// leaves `max_biz_span` days or takes more than 4096 refinement steps (a holiday list
/// that covers thousands of consecutive days).
pub fn addBizDaysGeneral(day: i64, n: i64, mask: [7]bool, holidays: []const i64, roll: Roll) ?i64 {
    var k: i64 = 0;
    for (mask) |m| k += @intFromBool(m);
    if (k == 0 or n == std.math.minInt(i64)) return null;
    if (@abs(day) > max_biz_span) return null;
    var d = day;
    var guard: usize = 0;
    while (!isBizDay(d, mask, holidays)) {
        d += if (roll == .forward) 1 else -1;
        guard += 1;
        if (guard > 7 * (holidays.len + 2)) return null;
    }
    if (n == 0) return d;
    const fwd = n > 0;
    const want: i64 = if (fwd) n else -n;
    var p = d;
    var iter: usize = 0;
    while (iter < 4096) : (iter += 1) {
        const c = if (fwd) businessDayCount(d + 1, p + 1, mask, holidays) else businessDayCount(p, d, mask, holidays);
        if (c == want and p != d and isBizDay(p, mask, holidays)) return p;
        const diff = want - c;
        // Away from `d` while short of `want`, a whole week per `k` days missing (that never
        // overshoots), one day near it; toward `d` once the count is right but `p` is no
        // business day, or too many were counted.
        const step: i64 = if (diff >= k) (std.math.mul(i64, 7, @divTrunc(diff, k)) catch return null) else if (diff > 0) 1 else -1;
        const q = std.math.add(i64, p, if (fwd) step else -step) catch return null;
        p = q;
        if (fwd and p < d) p = d;
        if (!fwd and p > d) p = d;
        if (@abs(p) > max_biz_span) return null;
    }
    return null;
}

/// polars `add_business_days(n, week_mask, holidays, roll)` on a temporal cell; the time of
/// day is kept and the input's shape. See `addBizDaysGeneral` for the null cases.
pub fn addBusinessDaysMask(a: std.mem.Allocator, v: Value, n: i64, mask: [7]bool, holidays: []const i64, roll: Roll) error{OutOfMemory}!Value {
    const in = read(v) orelse return .null;
    const day = @divFloor(in.us, us_per_day);
    const tod = @mod(in.us, us_per_day);
    const nd = addBizDaysGeneral(day, n, mask, holidays, roll) orelse return .null;
    const base = std.math.mul(i64, nd, us_per_day) catch return .null;
    return write(a, std.math.add(i64, base, tod) catch return .null, in.shape);
}
