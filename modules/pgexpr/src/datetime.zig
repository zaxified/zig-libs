// SPDX-License-Identifier: MIT

//! `timestamp`, `timestamp with time zone`, `time` and `interval`: their
//! text in `DateStyle` ISO and `IntervalStyle` postgres, and their
//! arithmetic, after PostgreSQL's (checked against a live server).

const std = @import("std");
const datefmt = @import("datefmt");
const tz = @import("tz");

pub const Zone = tz.Zone;

pub const Error = error{
    /// 22008, 22015.
    OutOfRange,
    /// 22007.
    InvalidText,
    /// A form or a value the module does not read.
    Unsupported,
    /// The session's time zone is needed and the caller gave none.
    NeedsZone,
};

pub const usecs_per_sec: i64 = 1_000_000;
pub const usecs_per_day: i64 = 86_400 * usecs_per_sec;

/// PostgreSQL's three fields, none carried into another.
pub const Interval = struct {
    months: i32 = 0,
    days: i32 = 0,
    micros: i64 = 0,

    /// The value comparisons see: a month of 30 days, a day of 24 hours.
    pub fn span(i: Interval) i128 {
        return (@as(i128, i.months) * 30 + i.days) * usecs_per_day + i.micros;
    }
};

/// Timestamps count microseconds from 2000-01-01 00:00, as the server's do
/// (the wall clock for `timestamp`, UTC for `timestamptz`): from 1970 the
/// last one, in 294276, would not fit.
pub const epoch_day = datefmt.ymdToEpochDay(2000, 1, 1);
/// 2000-01-01 in Unix microseconds.
pub const unix_epoch: i64 = epoch_day * usecs_per_day;
const ts_min = (datefmt.ymdToEpochDay(-4713, 11, 24) - epoch_day) * usecs_per_day;
const ts_end = (datefmt.ymdToEpochDay(294277, 1, 1) - epoch_day) * usecs_per_day;

pub fn inRange(t: i64) Error!i64 {
    return if (t < ts_min or t >= ts_end) error.OutOfRange else t;
}

/// A value for a date or a timestamp `v` that left the range: one before
/// the first timestamp or after the last, as `v` lies.
pub fn beyond(v: anytype) i64 {
    const late = switch (v) {
        .date => |d| d > 0,
        .timestamp, .timestamptz => |t| t > 0,
        else => unreachable,
    };
    return if (late) ts_end else ts_min - 1;
}

/// Midnight of a day (days since 1970), as a timestamp.
pub fn dayStart(d: i64) Error!i64 {
    return inRange(try mul64(d - epoch_day, usecs_per_day));
}

/// The day (since 1970) of a timestamp.
pub fn dayOf(t: i64) i64 {
    return @divFloor(t, usecs_per_day) + epoch_day;
}

fn unixSeconds(t: i64) i64 {
    return @divFloor(t, usecs_per_sec) + epoch_day * 86_400;
}

// ---- reading ---------------------------------------------------------------

/// A date and time as written, and the offset written after it, if any.
const Written = struct { local: i64, offset: ?i32 = null, zone: ?Where = null };

fn digits(s: []const u8) Error!u32 {
    if (s.len == 0) return error.Unsupported;
    for (s) |c| if (!std.ascii.isDigit(c)) return error.Unsupported;
    return std.fmt.parseInt(u32, s, 10) catch error.Unsupported;
}

/// `hh:mm[:ss[.ffffff]]` in microseconds; 24:00:00 is allowed, as is a 60th
/// second.
fn timeOfDay(s: []const u8) Error!i64 {
    if (s.len < 5 or s[2] != ':') return error.Unsupported;
    const h = try digits(s[0..2]);
    const m = try digits(s[3..5]);
    var sec: u32 = 0;
    var frac: i64 = 0;
    if (s.len > 5) {
        if (s[5] != ':' or s.len < 8) return error.Unsupported;
        sec = try digits(s[6..8]);
        if (s.len > 8) {
            if (s[8] != '.') return error.Unsupported;
            const f = s[9..];
            // more places than a microsecond would be rounded half to even
            if (f.len == 0 or f.len > 6) return error.Unsupported;
            frac = try digits(f);
            for (f.len..6) |_| frac *= 10;
        }
    }
    if (m > 59 or sec > 60 or h > 24) return error.OutOfRange;
    const t = (@as(i64, h) * 3600 + @as(i64, m) * 60 + sec) * usecs_per_sec + frac;
    if (t > usecs_per_day) return error.OutOfRange;
    return t;
}

/// `+hh`, `+hhmm`, `+hh:mm`, `+hh:mm:ss`, `Z`, `UTC`, `GMT`: seconds east.
fn offset(s: []const u8) Error!i32 {
    if (std.ascii.eqlIgnoreCase(s, "z") or std.ascii.eqlIgnoreCase(s, "utc") or std.ascii.eqlIgnoreCase(s, "gmt")) return 0;
    if (s.len < 3 or (s[0] != '+' and s[0] != '-')) return error.Unsupported;
    const r = s[1..];
    var h: u32 = 0;
    var m: u32 = 0;
    var sec: u32 = 0;
    if (r.len == 2) {
        h = try digits(r);
    } else if (r.len == 4) {
        h = try digits(r[0..2]);
        m = try digits(r[2..4]);
    } else if (r.len == 5 and r[2] == ':') {
        h = try digits(r[0..2]);
        m = try digits(r[3..5]);
    } else if (r.len == 8 and r[2] == ':' and r[5] == ':') {
        h = try digits(r[0..2]);
        m = try digits(r[3..5]);
        sec = try digits(r[6..8]);
    } else return error.Unsupported;
    if (h > 15 or m > 59 or sec > 59) return error.Unsupported;
    const v: i32 = @intCast(h * 3600 + m * 60 + sec);
    return if (s[0] == '-') -v else v;
}

/// The date of `yyyy-mm-dd` (four to seven digits of year), as days.
pub fn date(x: []const u8, bc: bool) Error!i64 {
    const y = std.mem.findScalar(u8, x, '-') orelse return error.Unsupported;
    if (y < 4 or y > 7 or x.len != y + 6 or x[y + 3] != '-') return error.Unsupported;
    var n: [3]u32 = undefined;
    for ([_][]const u8{ x[0..y], x[y + 1 ..][0..2], x[y + 4 ..] }, &n) |part, *out| out.* = try digits(part);
    if (n[0] < 1 or n[1] < 1 or n[1] > 12 or n[2] < 1) return error.OutOfRange;
    // 1 BC is the year 0
    const year: i32 = @intCast(n[0]);
    const day = datefmt.ymdToEpochDay(if (bc) 1 - year else year, n[1], n[2]);
    const back = datefmt.epochDayToYmd(day);
    if (back.month != n[1] or back.day != n[2]) return error.OutOfRange;
    return day;
}

/// `yyyy-mm-dd[ hh:mm[:ss[.f]]][offset][ BC]`, also with `T`.
fn written(text: []const u8) Error!Written {
    // `BC` ends the text, or stands before a zone's name
    const bc_end = std.mem.endsWith(u8, text, " BC");
    const bc_inline = !bc_end and std.mem.find(u8, text, " BC ") != null;
    const bc = bc_end or bc_inline;
    var s = if (bc_end) text[0 .. text.len - 3] else text;
    const cut = std.mem.findAny(u8, s, " T") orelse s.len;
    const day = try date(s[0..cut], bc);
    // the callers check the range: of the instant, for a timestamptz
    var r: Written = .{ .local = try mul64(day - epoch_day, usecs_per_day) };
    if (cut == s.len) return r;
    s = s[cut + 1 ..];
    // the time ends where its offset or zone begins; a date may be followed by the zone alone
    var end: usize = 0;
    if (s.len == 0 or !std.ascii.isAlphabetic(s[0])) {
        while (end < s.len and (std.ascii.isDigit(s[end]) or s[end] == ':' or s[end] == '.')) end += 1;
        r.local += try timeOfDay(s[0..end]);
    }
    var rest = std.mem.trimStart(u8, s[end..], " ");
    if (bc_inline) {
        if (!std.mem.startsWith(u8, rest, "BC ")) return error.Unsupported;
        rest = std.mem.trimStart(u8, rest[3..], " ");
    }
    if (rest.len > 0) {
        if (offset(rest)) |o| r.offset = o else |_| r.zone = try zoneNamed(rest);
    }
    return r;
}

/// `timestamp`: an offset or a zone written after it is ignored, as the server does.
pub fn timestamp(s: []const u8) Error!i64 {
    return inRange((try written(s)).local);
}

/// `timestamptz`: with its offset or the zone it names, or in `zone`. Only the instant must be in
/// range, not the time written: in Prague `294277-01-01 00:59:59` is.
pub fn timestamptz(s: []const u8, zone: ?*const Zone) Error!i64 {
    const w = try written(s);
    if (w.offset) |o| return inRange(w.local - @as(i64, o) * usecs_per_sec);
    if (w.zone) |named| return whereToUtc(named, w.local);
    return inRange(try toUtc(w.local, zone orelse return error.NeedsZone));
}

pub fn time(s: []const u8) Error!i64 {
    return timeOfDay(s);
}

const Unit = enum { micro, milli, second, minute, hour, day, week, month, year };

const units: std.StaticStringMap(Unit) = .initComptime(.{
    .{ "microsecond", .micro }, .{ "microseconds", .micro }, .{ "usec", .micro },   .{ "usecs", .micro }, .{ "us", .micro },
    .{ "millisecond", .milli }, .{ "milliseconds", .milli }, .{ "msec", .milli },   .{ "msecs", .milli }, .{ "ms", .milli },
    .{ "second", .second },     .{ "seconds", .second },     .{ "sec", .second },   .{ "secs", .second }, .{ "s", .second },
    .{ "minute", .minute },     .{ "minutes", .minute },     .{ "min", .minute },   .{ "mins", .minute }, .{ "m", .minute },
    .{ "hour", .hour },         .{ "hours", .hour },         .{ "hr", .hour },      .{ "hrs", .hour },    .{ "h", .hour },
    .{ "day", .day },           .{ "days", .day },           .{ "d", .day },        .{ "week", .week },   .{ "weeks", .week },
    .{ "w", .week },            .{ "month", .month },        .{ "months", .month }, .{ "mon", .month },   .{ "mons", .month },
    .{ "year", .year },         .{ "years", .year },         .{ "yr", .year },      .{ "yrs", .year },    .{ "y", .year },
});

fn add32(a: i32, b: i64) Error!i32 {
    return std.math.cast(i32, @as(i64, a) + b) orelse error.OutOfRange;
}

fn add64(a: i64, b: i64) Error!i64 {
    return std.math.add(i64, a, b) catch error.OutOfRange;
}

fn mul64(a: i64, b: i64) Error!i64 {
    return std.math.mul(i64, a, b) catch error.OutOfRange;
}

/// `n unit` pairs and one `[+-]hh:mm[:ss[.f]]`, as the server writes an
/// interval and as people do (`1 hour`, `7 days`, `1 day 02:00:00`); an `@`
/// before a field is noise, and `ago` at the end negates every field. ISO 8601
/// (`P1Y2M3DT4H5M6S`, `P0001-02-03T04:05:06`) is `isoInterval`.
pub fn interval(text: []const u8) Error!Interval {
    if (text.len > 0 and text[0] == 'P') return isoInterval(text);
    var r: Interval = .{};
    var it = std.mem.tokenizeAny(u8, text, " \t");
    // each field once, as the server's field mask has it: `1 day 1 day`
    // is no interval
    var seen: std.EnumSet(Unit) = .empty;
    var any = false;
    var ago = false;
    while (it.next()) |raw| {
        if (std.ascii.eqlIgnoreCase(raw, "ago")) {
            // the last word (after at least one field: the check after the loop)
            if (it.peek() != null) return error.InvalidText;
            ago = true;
            break;
        }
        const tok = std.mem.trimStart(u8, raw, "@");
        if (tok.len == 0) continue;
        any = true;
        const sign: i64 = if (tok[0] == '-') -1 else 1;
        const body = if (tok[0] == '-' or tok[0] == '+') tok[1..] else tok;
        if (std.mem.findScalar(u8, body, ':')) |colon| {
            try claim(&seen, &.{ .hour, .minute, .second, .milli, .micro });
            // the hours may run past a day: 25:00:00
            if (colon == 0 or colon > 9) return error.Unsupported;
            const h = try digits(body[0..colon]);
            // the minutes and seconds read as a time of day after 00
            var buf: [16]u8 = undefined;
            const rest = body[colon..];
            if (rest.len + 2 > buf.len) return error.Unsupported;
            @memcpy(buf[0..2], "00");
            @memcpy(buf[2..][0..rest.len], rest);
            const t = try timeOfDay(buf[0 .. rest.len + 2]);
            r.micros = try add64(r.micros, sign * try add64(try mul64(h, 3600 * usecs_per_sec), t));
            continue;
        }
        const unit = units.get(it.next() orelse return error.Unsupported) orelse return error.Unsupported;
        const point = std.mem.findScalar(u8, body, '.');
        const n = sign * @as(i64, try digits(if (point) |p| body[0..p] else body));
        // the fraction in millionths of the unit, with the number's sign
        var frac: i64 = 0;
        if (point) |p| {
            const f = body[p + 1 ..];
            if (f.len == 0 or f.len > 6) return error.Unsupported;
            frac = try digits(f);
            for (f.len..6) |_| frac *= 10;
            frac *= sign;
        }
        // a fraction of a second takes its smaller fields too
        try claim(&seen, if (frac != 0 and unit == .second) &.{ .second, .milli, .micro } else &.{unit});
        try addField(&r, n, frac, unit);
    }
    if (!any) return error.InvalidText;
    return if (ago) negate(r) else r;
}

/// `n` of `unit` and `frac` millionths more, both with the number's sign, added to `r`.
fn addField(r: *Interval, n: i64, frac: i64, unit: Unit) Error!void {
    switch (unit) {
        .micro => {
            if (frac != 0) return error.Unsupported;
            r.micros = try add64(r.micros, n);
        },
        .milli => {
            if (@rem(frac, 1000) != 0) return error.Unsupported;
            r.micros = try add64(r.micros, try add64(try mul64(n, 1000), @divExact(frac, 1000)));
        },
        .second => r.micros = try add64(r.micros, try add64(try mul64(n, usecs_per_sec), frac)),
        .minute => r.micros = try add64(r.micros, try add64(try mul64(n, 60 * usecs_per_sec), frac * 60)),
        .hour => r.micros = try add64(r.micros, try add64(try mul64(n, 3600 * usecs_per_sec), frac * 3600)),
        .day => {
            r.days = try add32(r.days, n);
            try spread(r, frac);
        },
        .week => {
            r.days = try add32(r.days, try mul64(n, 7));
            try spread(r, frac * 7);
        },
        .month => {
            r.months = try add32(r.months, n);
            // a month of 30 days
            try spread(r, frac * 30);
        },
        .year => {
            if (frac != 0) return error.Unsupported;
            r.months = try add32(r.months, try mul64(n, 12));
        },
    }
}

/// ISO 8601 as the server reads it: `P1Y2M3W4DT5H6M7.5S` (a designator may
/// repeat and the amounts add; `M` is a month before the `T` and a minute
/// after it), or `P0001-02-03T04:05:06` (fields as written, no range of their own).
/// A fraction of a year, a number with no designator and a fraction of more than
/// six places are `Unsupported`.
fn isoInterval(text: []const u8) Error!Interval {
    const body = text[1..];
    if (body.len == 0) return error.InvalidText;
    var r: Interval = .{};
    // the alternative form has a dash after the first number, the designators a letter
    var first: usize = if (body[0] == '-' or body[0] == '+') 1 else 0;
    while (first < body.len and std.ascii.isDigit(body[first])) first += 1;
    if (first < body.len and body[first] == '-') {
        const t = std.mem.findScalar(u8, body, 'T');
        const date_part = body[0 .. t orelse body.len];
        var parts = std.mem.splitScalar(u8, date_part, '-');
        // a sign belongs to the year alone
        var year_text = parts.next().?;
        var negative = false;
        // a `-` splits off an empty piece, handled below; only `+` can stand here
        if (year_text.len > 0 and year_text[0] == '+') year_text = year_text[1..];
        if (year_text.len == 0 and date_part.len > 0 and date_part[0] == '-') {
            // `-0001-02-03` splits into an empty piece first
            negative = true;
            year_text = parts.next() orelse return error.Unsupported;
        }
        const month_text = parts.next() orelse return error.Unsupported;
        const day_text = parts.next() orelse return error.Unsupported;
        if (parts.next() != null) return error.Unsupported;
        const years: i64 = @as(i64, try digits(year_text)) * @as(i64, if (negative) -1 else 1);
        r.months = try add32(0, try add64(try mul64(years, 12), try digits(month_text)));
        r.days = try add32(0, try digits(day_text));
        if (t) |at| {
            const clock = body[at + 1 ..];
            var f = std.mem.splitScalar(u8, clock, ':');
            const h = try digits(f.next().?);
            const m = try digits(f.next() orelse return error.Unsupported);
            var micros = try add64(try mul64(h, 3600 * usecs_per_sec), try mul64(m, 60 * usecs_per_sec));
            if (f.next()) |sec| {
                if (f.next() != null) return error.Unsupported;
                const point = std.mem.findScalar(u8, sec, '.');
                micros = try add64(micros, try mul64(try digits(if (point) |p| sec[0..p] else sec), usecs_per_sec));
                if (point) |p| {
                    const frac = sec[p + 1 ..];
                    if (frac.len == 0 or frac.len > 6) return error.Unsupported;
                    var us: i64 = try digits(frac);
                    for (frac.len..6) |_| us *= 10;
                    micros = try add64(micros, us);
                }
            }
            r.micros = micros;
        }
        return r;
    }
    var in_time = false;
    var i: usize = 0;
    while (i < body.len) {
        if (body[i] == 'T') {
            // as often as written: `PTT1M` is a minute
            in_time = true;
            i += 1;
            continue;
        }
        const sign: i64 = if (body[i] == '-') -1 else 1;
        if (body[i] == '-' or body[i] == '+') i += 1;
        const start = i;
        while (i < body.len and std.ascii.isDigit(body[i])) i += 1;
        const whole = body[start..i];
        var frac: i64 = 0;
        if (i < body.len and body[i] == '.') {
            const f_start = i + 1;
            i = f_start;
            while (i < body.len and std.ascii.isDigit(body[i])) i += 1;
            const f = body[f_start..i];
            if (f.len == 0 or f.len > 6) return error.Unsupported;
            frac = try digits(f);
            for (f.len..6) |_| frac *= 10;
            frac *= sign;
        }
        // a number with no designator after it
        if (whole.len == 0 and i == start) return error.InvalidText;
        if (i >= body.len) return error.Unsupported;
        const n = sign * @as(i64, try digits(whole));
        const unit: Unit = switch (body[i]) {
            'Y' => if (in_time) return error.InvalidText else .year,
            'W' => if (in_time) return error.InvalidText else .week,
            'D' => if (in_time) return error.InvalidText else .day,
            'M' => if (in_time) .minute else .month,
            'H' => if (in_time) .hour else return error.InvalidText,
            'S' => if (in_time) .second else return error.InvalidText,
            // `P1DT02:00:00`: a clock after the `T`, to the end
            ':' => {
                if (!in_time or sign < 0 or frac != 0) return error.Unsupported;
                var buf: [16]u8 = undefined;
                const clock = body[i..];
                if (clock.len + 2 > buf.len) return error.Unsupported;
                @memcpy(buf[0..2], "00");
                @memcpy(buf[2..][0..clock.len], clock);
                const hours = try digits(whole);
                const t = try timeOfDay(buf[0 .. clock.len + 2]);
                r.micros = try add64(r.micros, try add64(try mul64(hours, 3600 * usecs_per_sec), t));
                return r;
            },
            else => return error.InvalidText,
        };
        i += 1;
        try addField(&r, n, frac, unit);
    }
    return r;
}

fn claim(seen: *std.EnumSet(Unit), list: []const Unit) Error!void {
    for (list) |u| {
        if (seen.contains(u)) return error.InvalidText;
        seen.insert(u);
    }
}

/// Millionths of a day: the whole days, the rest as time.
fn spread(r: *Interval, millionths: i64) Error!void {
    r.days = try add32(r.days, @divTrunc(millionths, 1_000_000));
    r.micros = try add64(r.micros, @rem(millionths, 1_000_000) * 86_400);
}

// ---- the session's time zone -----------------------------------------------

/// The offset of `zone` at the UTC instant `t`, in microseconds.
pub fn offsetAt(t: i64, zone: *const Zone) i64 {
    return @as(i64, tz.offsetAt(zone, unixSeconds(t)).off) * usecs_per_sec;
}

/// The abbreviation (`CET`) `zone` has at the UTC instant `t`.
pub fn abbrevAt(t: i64, zone: *const Zone) []const u8 {
    return tz.abbrevAt(zone, unixSeconds(t));
}

/// The instant a local wall-clock time names in `zone`. A time the clocks
/// skipped takes the offset before the change, a time they showed twice the
/// offset after it: the later instant either way, as the server does.
pub fn toUtc(local: i64, zone: *const Zone) Error!i64 {
    const sec = unixSeconds(local);
    const utc = tz.localToUtc(zone, sec, .later) catch unreachable;
    return inRange(local - (sec - utc) * usecs_per_sec);
}

pub fn toLocal(utc: i64, zone: *const Zone) i64 {
    return utc + offsetAt(utc, zone);
}

/// A zone a text or an interval names (`AT TIME ZONE`, `date_trunc`, a literal).
pub const Where = union(enum) {
    zone: *const Zone,
    /// Microseconds east of UTC.
    fixed: i64,
};

/// `UTC`, `GMT` and `Z`, and the IANA names with a slash (`Europe/Prague`, `Etc/GMT+5`)
/// spelled as the database has them. What else the server reads (abbreviations
/// such as `CET`, which are a fixed offset there, POSIX strings, other spellings of
/// the case, the links) is `Unsupported`: the module cannot tell what it means there.
pub fn zoneNamed(name: []const u8) Error!Where {
    if (std.ascii.eqlIgnoreCase(name, "utc") or std.ascii.eqlIgnoreCase(name, "gmt") or std.ascii.eqlIgnoreCase(name, "z")) return .{ .fixed = 0 };
    if (std.mem.findScalar(u8, name, '/') == null) return error.Unsupported;
    const z = tz.full.find(name) orelse return error.Unsupported;
    if (z.canonical != null) return error.Unsupported;
    return .{ .zone = z };
}

/// An interval as a zone: its time, whole seconds (the rest is cut off), east of UTC.
/// Months and days are the server's error 22023, which the module does not have.
pub fn zoneInterval(i: Interval) Error!Where {
    if (i.months != 0 or i.days != 0) return error.Unsupported;
    return .{ .fixed = @divTrunc(i.micros, usecs_per_sec) * usecs_per_sec };
}

/// The offset of `w` at the UTC instant `utc`, in microseconds.
pub fn whereOffset(w: Where, utc: i64) i64 {
    return switch (w) {
        .zone => |z| offsetAt(utc, z),
        .fixed => |f| f,
    };
}

/// The wall clock of the instant `utc` in `w`.
pub fn whereToLocal(w: Where, utc: i64) Error!i64 {
    return inRange(utc + whereOffset(w, utc));
}

/// The instant a wall clock names in `w` (a zone: as `toUtc`).
pub fn whereToUtc(w: Where, local: i64) Error!i64 {
    return switch (w) {
        .zone => |z| toUtc(local, z),
        .fixed => |f| inRange(local - f),
    };
}

// ---- printing --------------------------------------------------------------

fn writeTime(w: *std.Io.Writer, t: i64) std.Io.Writer.Error!void {
    const s = @divTrunc(t, usecs_per_sec);
    try w.print("{d:0>2}:{d:0>2}:{d:0>2}", .{ @as(u64, @intCast(@divTrunc(s, 3600))), @as(u64, @intCast(@mod(@divTrunc(s, 60), 60))), @as(u64, @intCast(@mod(s, 60))) });
    try fraction(w, @intCast(@mod(t, usecs_per_sec)));
}

fn fraction(w: *std.Io.Writer, f: u64) std.Io.Writer.Error!void {
    if (f == 0) return;
    var buf: [6]u8 = undefined;
    _ = std.fmt.bufPrint(&buf, "{d:0>6}", .{f}) catch unreachable;
    try w.print(".{s}", .{std.mem.trimEnd(u8, &buf, "0")});
}

/// `2026-01-01 10:00:00[.5][+01][ BC]`.
pub fn printTimestamp(a: std.mem.Allocator, local: i64, off: ?i64) error{OutOfMemory}![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    const d = datefmt.epochDayToYmd(dayOf(local));
    const year: u32 = @abs(if (d.year > 0) d.year else d.year - 1);
    w.print("{d:0>4}-{d:0>2}-{d:0>2} ", .{ year, d.month, d.day }) catch return error.OutOfMemory;
    writeTime(w, @mod(local, usecs_per_day)) catch return error.OutOfMemory;
    if (off) |o| {
        const s = @divTrunc(o, usecs_per_sec);
        const v: u64 = @abs(s);
        w.print("{c}{d:0>2}", .{ @as(u8, if (s < 0) '-' else '+'), v / 3600 }) catch return error.OutOfMemory;
        if (v % 3600 != 0) w.print(":{d:0>2}", .{v / 60 % 60}) catch return error.OutOfMemory;
        if (v % 60 != 0) w.print(":{d:0>2}", .{v % 60}) catch return error.OutOfMemory;
    }
    if (d.year <= 0) w.writeAll(" BC") catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

pub fn printTime(a: std.mem.Allocator, t: i64) error{OutOfMemory}![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    writeTime(&out.writer, t) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// `IntervalStyle` postgres: `1 year 2 mons -3 days +04:05:06.5`.
pub fn printInterval(a: std.mem.Allocator, i: Interval) error{OutOfMemory}![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    var zero = true;
    var before = false;
    const parts = [_]struct { i64, []const u8 }{
        .{ @divTrunc(i.months, 12), "year" },
        .{ @rem(i.months, 12), "mon" },
        .{ i.days, "day" },
    };
    for (parts) |p| {
        if (p[0] == 0) continue;
        w.print("{s}{s}{d} {s}{s}", .{ if (zero) "" else " ", if (before and p[0] > 0) "+" else "", p[0], p[1], if (p[0] != 1) "s" else "" }) catch return error.OutOfMemory;
        before = p[0] < 0;
        zero = false;
    }
    if (zero or i.micros != 0) {
        const minus = i.micros < 0;
        const t: u64 = @abs(i.micros);
        const s = t / 1_000_000;
        w.print("{s}{s}{d:0>2}:{d:0>2}:{d:0>2}", .{ if (zero) "" else " ", if (minus) "-" else if (before) "+" else "", s / 3600, s / 60 % 60, s % 60 }) catch return error.OutOfMemory;
        fraction(w, t % 1_000_000) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice();
}

// ---- computing -------------------------------------------------------------

/// `t` (a wall clock) moved by the months and days of `i`, the day of the
/// month cut to the month's last.
fn calendar(t: i64, months: i32, days: i32) Error!i64 {
    var day = dayOf(t);
    const tod = @mod(t, usecs_per_day);
    if (months != 0) {
        const d = datefmt.epochDayToYmd(day);
        const m0: i64 = @as(i64, d.year) * 12 + (d.month - 1) + months;
        const y: i32 = std.math.cast(i32, @divFloor(m0, 12)) orelse return error.OutOfRange;
        if (y < -4713 or y > 294276) return error.OutOfRange;
        const m: u32 = @intCast(@mod(m0, 12) + 1);
        day = datefmt.ymdToEpochDay(y, m, @min(d.day, datefmt.daysInMonth(y, m)));
    }
    day += days;
    return inRange(try add64(try dayStart(day), tod));
}

pub fn timestampAdd(t: i64, i: Interval) Error!i64 {
    return inRange(try add64(try calendar(t, i.months, i.days), i.micros));
}

/// In `zone`'s calendar: months, then days, each step read back in the zone.
pub fn timestamptzAdd(t: i64, i: Interval, zone: ?*const Zone) Error!i64 {
    if (i.months == 0 and i.days == 0) return timestamptzAddIn(t, i, .{ .fixed = 0 });
    return timestamptzAddIn(t, i, .{ .zone = zone orelse return error.NeedsZone });
}

/// `timestamptzAdd` in a zone a text or an interval named (`date_add` with a zone).
pub fn timestamptzAddIn(t: i64, i: Interval, w: Where) Error!i64 {
    var r = t;
    if (i.months != 0) r = try whereToUtc(w, try calendar(try whereToLocalRaw(w, r), i.months, 0));
    if (i.days != 0) r = try whereToUtc(w, try calendar(try whereToLocalRaw(w, r), 0, i.days));
    return inRange(try add64(r, i.micros));
}

/// The wall clock of `utc` in `w`, which may lie past the range of a timestamp.
fn whereToLocalRaw(w: Where, utc: i64) Error!i64 {
    return add64(utc, whereOffset(w, utc));
}

/// `date_bin(stride, source, origin)` (`timestamp_bin`): the start of the bin of
/// `stride` (days and time, never months) that holds `source`, the bins laid
/// out from `origin`. Both are finite here.
pub fn bin(stride: Interval, source: i64, origin: i64) Error!i64 {
    // 0A000
    if (stride.months != 0) return error.Unsupported;
    const width = add64(try mul64(stride.days, usecs_per_day), stride.micros) catch return error.OutOfRange;
    // 22008 as well, not 22023
    if (width <= 0) return error.OutOfRange;
    const diff = std.math.sub(i64, source, origin) catch return error.OutOfRange;
    const modulo = @rem(diff, width);
    var r = origin + (diff - modulo);
    // towards -infinity: this step may leave the range
    if (modulo < 0) r = inRange(std.math.sub(i64, r, width) catch return error.OutOfRange) catch return error.OutOfRange;
    return r;
}

/// `make_interval` of its seven arguments; `secs` is the double precision one.
pub fn makeInterval(years: i32, months: i32, weeks: i32, days: i32, hours: i32, mins: i32, secs: f64) Error!Interval {
    // NaN and infinity fail the range test below as well
    const m = std.math.add(i32, std.math.mul(i32, years, 12) catch return error.OutOfRange, months) catch return error.OutOfRange;
    const d = std.math.add(i32, std.math.mul(i32, weeks, 7) catch return error.OutOfRange, days) catch return error.OutOfRange;
    const us = rint(secs * usecs_per_sec);
    if (!(us >= -9223372036854775808.0 and us < 9223372036854775808.0)) return error.OutOfRange;
    const whole = @as(i64, hours) * 3_600 * usecs_per_sec + @as(i64, mins) * 60 * usecs_per_sec;
    return .{ .months = m, .days = d, .micros = try add64(whole, @intFromFloat(us)) };
}

/// The microseconds of a time of day from `make_time`'s fields, and whether
/// they are one (`float_time_overflows`): 24:00:00 and a `sec` of 60 are.
pub fn makeTime(hour: i32, min: i32, sec: f64) Error!i64 {
    if (hour < 0 or hour > 24 or min < 0 or min >= 60) return error.OutOfRange;
    const us = rint(sec * usecs_per_sec);
    if (!(us >= 0 and us <= 60 * usecs_per_sec)) return error.OutOfRange;
    const frac: i64 = @intFromFloat(us);
    if (hour == 24 and (min > 0 or frac > 0)) return error.OutOfRange;
    return (@as(i64, hour) * 60 + min) * 60 * usecs_per_sec + frac;
}

/// `make_date`'s day (since 1970) from the year as a person says it (negative is BC).
pub fn makeDay(year: i32, month: i32, mday: i32) Error!i64 {
    if (year == 0) return error.OutOfRange;
    const y: i32 = if (year < 0) year + 1 else year;
    if (month < 1 or month > 12) return error.OutOfRange;
    if (mday < 1 or mday > datefmt.daysInMonth(y, @intCast(month))) return error.OutOfRange;
    const day = datefmt.ymdToEpochDay(y, @intCast(month), @intCast(mday));
    if (day < datefmt.ymdToEpochDay(-4713, 11, 24) or day > datefmt.ymdToEpochDay(5874897, 12, 31)) return error.OutOfRange;
    return day;
}

/// `make_timestamp` from the day and the time of day.
pub fn makeTimestamp(day: i64, time_of_day: i64) Error!i64 {
    const days = day - epoch_day;
    const r = add64(try mul64(days, usecs_per_day), time_of_day) catch return error.OutOfRange;
    return inRange(r);
}

pub fn negate(i: Interval) Error!Interval {
    return .{
        .months = std.math.negate(i.months) catch return error.OutOfRange,
        .days = std.math.negate(i.days) catch return error.OutOfRange,
        .micros = std.math.negate(i.micros) catch return error.OutOfRange,
    };
}

pub fn intervalAdd(x: Interval, y: Interval) Error!Interval {
    return .{
        .months = std.math.add(i32, x.months, y.months) catch return error.OutOfRange,
        .days = std.math.add(i32, x.days, y.days) catch return error.OutOfRange,
        .micros = try add64(x.micros, y.micros),
    };
}

/// PostgreSQL's `interval_mul` and `interval_div` (17): each field times the
/// double `factor` (or divided by it), truncated; what the month and day
/// fields lose is carried down, a month as 30 days and a day as 86,400
/// seconds, rounded to a microsecond on the way (`TSROUND`); never up.
/// A `factor` of 0 to divide by is the caller's to refuse (22012).
pub fn intervalScale(i: Interval, factor: f64, divide: bool) Error!Interval {
    std.debug.assert(!(divide and factor == 0));
    const scale = struct {
        fn f(x: f64, k: f64, div: bool) f64 {
            return if (div) x / k else x * k;
        }
    }.f;
    const months_f = scale(@floatFromInt(i.months), factor, divide);
    const days_f = scale(@floatFromInt(i.days), factor, divide);
    if (!fitsI32(months_f) or !fitsI32(days_f)) return error.OutOfRange;
    var r: Interval = .{ .months = @intFromFloat(months_f), .days = @intFromFloat(days_f) };
    const month_rest_days = tsRound((months_f - @as(f64, @floatFromInt(r.months))) * 30);
    var sec_rest = tsRound((days_f - @as(f64, @floatFromInt(r.days)) + month_rest_days - @trunc(month_rest_days)) * 86_400);
    if (@abs(sec_rest) >= 86_400) {
        const whole: i32 = @intFromFloat(sec_rest / 86_400);
        r.days = std.math.add(i32, r.days, whole) catch return error.OutOfRange;
        sec_rest -= @as(f64, @floatFromInt(whole)) * 86_400;
    }
    r.days = std.math.add(i32, r.days, @as(i32, @intFromFloat(month_rest_days))) catch return error.OutOfRange;
    const micros_f = rint(scale(@floatFromInt(i.micros), factor, divide) + sec_rest * 1_000_000);
    if (std.math.isNan(micros_f) or !(micros_f >= -9223372036854775808.0 and micros_f < 9223372036854775808.0)) return error.OutOfRange;
    r.micros = @intFromFloat(micros_f);
    // the encodings of -infinity and infinity are no result
    if ((r.months == std.math.minInt(i32) and r.days == std.math.minInt(i32) and r.micros == std.math.minInt(i64)) or
        (r.months == std.math.maxInt(i32) and r.days == std.math.maxInt(i32) and r.micros == std.math.maxInt(i64))) return error.OutOfRange;
    return r;
}

/// `justify_days` (`days`), `justify_hours` (`hours`), `justify_interval`
/// (both): 30 days to a month, 24 hours to a day, the sign of the smaller
/// field made that of the larger one, as PostgreSQL 17 does.
pub fn justify(i: Interval, days: bool, hours: bool) Error!Interval {
    var r = i;
    if (days) {
        const whole = @divTrunc(r.days, 30);
        r.days -= whole * 30;
        r.months = std.math.add(i32, r.months, whole) catch return error.OutOfRange;
        if (r.months > 0 and (r.days < 0 or (hours and r.days == 0 and r.micros < 0))) {
            r.days += 30;
            r.months -= 1;
        } else if (r.months < 0 and (r.days > 0 or (hours and r.days == 0 and r.micros > 0))) {
            r.days -= 30;
            r.months += 1;
        }
    }
    if (hours) {
        const whole = @divTrunc(r.micros, usecs_per_day);
        r.micros -= whole * usecs_per_day;
        r.days = std.math.add(i32, r.days, std.math.cast(i32, whole) orelse return error.OutOfRange) catch return error.OutOfRange;
        if (r.days > 0 and r.micros < 0) {
            r.micros += usecs_per_day;
            r.days -= 1;
        } else if (r.days < 0 and r.micros > 0) {
            r.micros -= usecs_per_day;
            r.days += 1;
        }
    }
    return r;
}

fn fitsI32(x: f64) bool {
    return !std.math.isNan(x) and x >= -2147483648.0 and x < 2147483648.0;
}

/// C's `rint` in the default mode: to the nearest, a half to even.
pub fn rint(x: f64) f64 {
    const r = @round(x);
    return if (@abs(x - @trunc(x)) == 0.5) 2 * @round(x / 2) else r;
}

/// `TSROUND`: to a millionth.
fn tsRound(x: f64) f64 {
    return rint(x * 1_000_000) / 1_000_000;
}

/// The difference of two instants: whole days and the rest, of one sign.
pub fn difference(x: i64, y: i64) Error!Interval {
    const d = std.math.sub(i64, x, y) catch return error.OutOfRange;
    return .{ .days = std.math.cast(i32, @divTrunc(d, usecs_per_day)) orelse return error.OutOfRange, .micros = @rem(d, usecs_per_day) };
}

pub fn timeAdd(t: i64, us: i64) i64 {
    return @mod(@rem(t, usecs_per_day) + @rem(us, usecs_per_day), usecs_per_day);
}

/// A typmod's places of a second: half away from zero (from the server's
/// epoch, for a timestamp).
pub fn round(t: i64, places: u8) i64 {
    if (places >= 6) return t;
    var scale: i64 = 1;
    for (places..6) |_| scale *= 10;
    return if (t >= 0) @divTrunc(t + @divTrunc(scale, 2), scale) * scale else -@divTrunc(-t + @divTrunc(scale, 2), scale) * scale;
}

/// Rounding past the last timestamp is `Unsupported`: the server keeps a
/// value beyond its own range there, which it can neither read back nor add to.
pub fn roundTimestamp(t: i64, places: u8) Error!i64 {
    return inRange(round(t, places)) catch error.Unsupported;
}
