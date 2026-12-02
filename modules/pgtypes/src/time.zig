// SPDX-License-Identifier: MIT

//! date, time, timetz, timestamp, timestamptz, interval.
//!
//! Binary forms (integer datetimes, the only build the server has had since
//! PostgreSQL 10): a date is an i32 count of days since 2000-01-01; a time an
//! i64 count of microseconds since midnight (24:00:00 included); timetz adds
//! an i32 zone offset in seconds WEST of UTC (`+05:30` is -19800); a
//! timestamp (and timestamptz, which is UTC) an i64 count of microseconds
//! since 2000-01-01 00:00:00; an interval is microseconds (i64), days (i32)
//! and months (i32), in that order. The extreme values of a date, timestamp
//! and interval are `infinity` / `-infinity`.
//!
//! Text is the output under the server's default styles: `DateStyle` ISO
//! (`2000-01-01`, `0044-03-15 BC`, a timestamptz in the session's zone with
//! a numeric offset) and `IntervalStyle` postgres (`1 year 2 mons 3 days
//! 04:05:06.789`). Text in another style is refused (`InvalidText`): it does
//! not parse as these forms. `formatText` of a timestamptz writes UTC (`+00`).

const std = @import("std");
const Writer = std.Io.Writer;
const datefmt = @import("datefmt");
const scalar = @import("scalar.zig");
const Error = scalar.Error;

/// Days from 1970-01-01 to 2000-01-01.
const pg_epoch_day: i64 = 10957;
const usecs_per_day: i64 = 86_400_000_000;
const usecs_per_sec: i64 = 1_000_000;

/// The first valid date, 4714-11-24 BC, and the first invalid one past the
/// end, 5874898-01-01, as days since 2000-01-01.
const date_min: i64 = datefmt.ymdToEpochDay(-4713, 11, 24) - pg_epoch_day;
const date_end: i64 = datefmt.ymdToEpochDay(5874898, 1, 1) - pg_epoch_day;
/// The first valid timestamp, 4714-11-24 00:00:00 BC, and the first invalid
/// one past the end, 294277-01-01 00:00:00, in microseconds since 2000.
const ts_min: i64 = date_min * usecs_per_day;
const ts_end: i64 = (datefmt.ymdToEpochDay(294277, 1, 1) - pg_epoch_day) * usecs_per_day;
/// The largest timetz zone offset the server accepts, in seconds (15:59).
const tz_limit: i32 = (15 * 60 + 59) * 60;

pub const date_infinity: i32 = std.math.maxInt(i32);
pub const date_neg_infinity: i32 = std.math.minInt(i32);
pub const ts_infinity: i64 = std.math.maxInt(i64);
pub const ts_neg_infinity: i64 = std.math.minInt(i64);

/// A timestamp (µs since 2000-01-01) as µs since the Unix epoch; null for
/// ±infinity and for a hand-built value past i64 there.
pub fn toUnixMicros(ts: i64) ?i64 {
    if (ts == ts_infinity or ts == ts_neg_infinity) return null;
    return std.math.add(i64, ts, pg_epoch_day * usecs_per_day) catch null;
}

/// µs since the Unix epoch as a timestamp; null outside the server's range.
pub fn fromUnixMicros(us: i64) ?i64 {
    const ts = std.math.sub(i64, us, pg_epoch_day * usecs_per_day) catch return null;
    return if (ts >= ts_min and ts < ts_end) ts else null;
}

/// A timestamp as calendar parts (UTC for a timestamptz; `off_min` null);
/// null for ±infinity.
pub fn timestampToParts(ts: i64) ?datefmt.DateParts {
    if (ts == ts_infinity or ts == ts_neg_infinity) return null;
    const day = @divFloor(ts, usecs_per_day);
    const us: u64 = @intCast(ts - day * usecs_per_day);
    var p = datefmt.epochDayToYmd(day + pg_epoch_day);
    p.hour = @intCast(us / 3_600_000_000);
    p.minute = @intCast(us / 60_000_000 % 60);
    p.second = @intCast(us / 1_000_000 % 60);
    p.nanosecond = @intCast(us % 1_000_000 * 1000);
    return p;
}

/// Calendar parts as a timestamp, moved to UTC by `off_min` when it is set
/// (a timestamptz); nanoseconds past the microsecond are cut. Null when the
/// parts are not a valid date and time or fall outside the server's range.
pub fn partsToTimestamp(p: datefmt.DateParts) ?i64 {
    if (!datefmt.validate(p)) return null;
    const day = datefmt.ymdToEpochDay(p.year, p.month, p.day) - pg_epoch_day;
    const secs: i64 = @as(i64, p.hour) * 3600 + @as(i64, p.minute) * 60 + p.second - @as(i64, p.off_min orelse 0) * 60;
    const ts = std.math.add(i64, std.math.mul(i64, day, usecs_per_day) catch return null, secs * usecs_per_sec + p.nanosecond / 1000) catch return null;
    return if (ts >= ts_min and ts < ts_end) ts else null;
}

/// A date as calendar parts (the time fields zero); null for ±infinity.
pub fn dateToParts(d: i32) ?datefmt.DateParts {
    if (d == date_infinity or d == date_neg_infinity) return null;
    return datefmt.epochDayToYmd(@as(i64, d) + pg_epoch_day);
}

/// The date of calendar parts (the time fields ignored); null when invalid
/// or outside the server's range.
pub fn partsToDate(p: datefmt.DateParts) ?i32 {
    if (!datefmt.validate(.{ .year = p.year, .month = p.month, .day = p.day })) return null;
    const d = datefmt.ymdToEpochDay(p.year, p.month, p.day) - pg_epoch_day;
    return if (d >= date_min and d < date_end) @intCast(d) else null;
}

pub const TimeTz = struct {
    micros: i64,
    /// Seconds WEST of UTC, as on the wire (`+05:30` is -19800).
    zone: i32,
};

pub const Interval = struct {
    micros: i64,
    days: i32,
    months: i32,

    pub const infinity: Interval = .{ .micros = std.math.maxInt(i64), .days = std.math.maxInt(i32), .months = std.math.maxInt(i32) };
    pub const neg_infinity: Interval = .{ .micros = std.math.minInt(i64), .days = std.math.minInt(i32), .months = std.math.minInt(i32) };

    pub fn eql(a: Interval, b: Interval) bool {
        return a.micros == b.micros and a.days == b.days and a.months == b.months;
    }
};

// ── text helpers ─────────────────────────────────────────────────────────────

/// Writes a date's `YYYY-MM-DD` (year at least four digits, the BC year
/// for years before 1) and returns whether it is BC.
fn writeYmd(w: *Writer, days: i64) Writer.Error!bool {
    const p = datefmt.epochDayToYmd(days + pg_epoch_day);
    const bc = p.year <= 0;
    const y: u32 = @intCast(if (bc) 1 - p.year else p.year);
    try w.print("{d:0>4}-{d:0>2}-{d:0>2}", .{ y, p.month, p.day });
    return bc;
}

/// `HH:MM:SS[.ffffff]`, trailing fraction zeros dropped; hours not wrapped.
fn writeClock(w: *Writer, micros: u64) Writer.Error!void {
    const secs = micros / 1_000_000;
    const frac = micros % 1_000_000;
    try w.print("{d:0>2}:{d:0>2}:{d:0>2}", .{ secs / 3600, secs / 60 % 60, secs % 60 });
    if (frac != 0) {
        var buf: [6]u8 = undefined;
        _ = std.fmt.bufPrint(&buf, "{d:0>6}", .{frac}) catch unreachable;
        var n: usize = 6;
        while (buf[n - 1] == '0') n -= 1;
        try w.writeByte('.');
        try w.writeAll(buf[0..n]);
    }
}

/// A UTC offset in seconds EAST: `+HH`, `+HH:MM` or `+HH:MM:SS`, as short as
/// exact.
fn writeOffset(w: *Writer, east: i32) Writer.Error!void {
    const mag: u32 = @abs(east);
    try w.print("{c}{d:0>2}", .{ @as(u8, if (east < 0) '-' else '+'), mag / 3600 });
    if (mag % 3600 != 0) {
        try w.print(":{d:0>2}", .{mag / 60 % 60});
        if (mag % 60 != 0) try w.print(":{d:0>2}", .{mag % 60});
    }
}

/// A strict reader over the server's output.
const Cursor = struct {
    s: []const u8,
    i: usize = 0,

    fn done(c: *const Cursor) bool {
        return c.i == c.s.len;
    }

    fn eat(c: *Cursor, ch: u8) Error!void {
        if (c.i >= c.s.len or c.s[c.i] != ch) return error.InvalidText;
        c.i += 1;
    }

    fn tryEat(c: *Cursor, lit: []const u8) bool {
        if (!std.mem.startsWith(u8, c.s[c.i..], lit)) return false;
        c.i += lit.len;
        return true;
    }

    /// Exactly `n` digits (`n` 0: one or more).
    fn digits(c: *Cursor, n: usize) Error!u64 {
        const start = c.i;
        while (c.i < c.s.len and c.s[c.i] >= '0' and c.s[c.i] <= '9') : (c.i += 1) {
            if (n != 0 and c.i - start == n) break;
        }
        const len = c.i - start;
        if (len == 0 or (n != 0 and len != n) or len > 18) return error.InvalidText;
        return std.fmt.parseInt(u64, c.s[start..c.i], 10) catch error.InvalidText;
    }

    /// `HH:MM:SS[.f]` into microseconds (hours unbounded).
    fn clock(c: *Cursor) Error!u64 {
        const start = c.i;
        const h = try c.digits(0);
        if (c.i - start < 2) return error.InvalidText;
        try c.eat(':');
        const m = try c.digits(2);
        try c.eat(':');
        const s = try c.digits(2);
        if (m > 59 or s > 59) return error.InvalidText;
        var frac: u64 = 0;
        if (c.tryEat(".")) {
            const fstart = c.i;
            const f = try c.digits(0);
            const len = c.i - fstart;
            if (len > 6) return error.InvalidText;
            frac = f * std.math.pow(u64, 10, 6 - len);
        }
        return std.math.add(u64, std.math.mul(u64, h, 3600 * usecs_per_sec) catch return error.InvalidText, (m * 60 + s) * usecs_per_sec + frac) catch error.InvalidText;
    }

    /// `YYYY-MM-DD` into days since 2000-01-01 (the year astronomical:
    /// the caller applies BC).
    fn ymd(c: *Cursor) Error!struct { u64, u32, u32 } {
        const start = c.i;
        const y = try c.digits(0);
        const ylen = c.i - start;
        if (ylen < 4 or (ylen > 4 and c.s[start] == '0')) return error.InvalidText;
        try c.eat('-');
        const m = try c.digits(2);
        try c.eat('-');
        const d = try c.digits(2);
        if (m < 1 or m > 12 or d < 1) return error.InvalidText;
        return .{ y, @intCast(m), @intCast(d) };
    }

    /// `+HH[:MM[:SS]]` into seconds EAST.
    fn offset(c: *Cursor) Error!i32 {
        const neg = if (c.tryEat("-")) true else if (c.tryEat("+")) false else return error.InvalidText;
        const h = try c.digits(2);
        var m: u64 = 0;
        var s: u64 = 0;
        if (c.tryEat(":")) {
            m = try c.digits(2);
            if (c.tryEat(":")) s = try c.digits(2);
        }
        if (m > 59 or s > 59) return error.InvalidText;
        const v: i32 = @intCast(h * 3600 + m * 60 + s);
        return if (neg) -v else v;
    }
};

/// Days since 2000 for a parsed date; the year is the printed one (BC when
/// `bc`). Null for a day the month has not or a year out of i32.
fn daysOf(y: u64, m: u32, d: u32, bc: bool) ?i64 {
    if (y == 0 or y > std.math.maxInt(i32)) return null;
    const year: i32 = if (bc) 1 - @as(i32, @intCast(y)) else @intCast(y);
    if (d > datefmt.daysInMonth(year, m)) return null;
    return datefmt.ymdToEpochDay(year, m, d) - pg_epoch_day;
}

/// The text must be exactly what `format` writes for the value read back:
/// the reader is lenient on widths, this check makes it strict.
fn canonical(s: []const u8, v: anytype, comptime format: fn (*Writer, @TypeOf(v)) Writer.Error!void) Error!void {
    var buf: [128]u8 = undefined;
    var w: Writer = .fixed(&buf);
    format(&w, v) catch return error.InvalidText;
    if (!std.mem.eql(u8, w.buffered(), s)) return error.InvalidText;
}

// ── date ─────────────────────────────────────────────────────────────────────

pub const date = struct {
    pub fn decodeBinary(b: []const u8) Error!i32 {
        const v = try scalar.int4.decodeBinary(b);
        if (v == date_infinity or v == date_neg_infinity) return v;
        if (v < date_min or v >= date_end) return error.InvalidBinary;
        return v;
    }

    pub fn decodeText(s: []const u8) Error!i32 {
        if (std.mem.eql(u8, s, "infinity")) return date_infinity;
        if (std.mem.eql(u8, s, "-infinity")) return date_neg_infinity;
        var c: Cursor = .{ .s = s };
        const y, const m, const d = try c.ymd();
        const bc = c.tryEat(" BC");
        if (!c.done()) return error.InvalidText;
        const days = daysOf(y, m, d, bc) orelse return error.InvalidText;
        if (days < date_min or days >= date_end) return error.InvalidText;
        const v: i32 = @intCast(days);
        try canonical(s, v, formatText);
        return v;
    }

    pub const encodeBinary = scalar.int4.encodeBinary;

    pub fn formatText(w: *Writer, v: i32) Writer.Error!void {
        if (v == date_infinity) return w.writeAll("infinity");
        if (v == date_neg_infinity) return w.writeAll("-infinity");
        if (try writeYmd(w, v)) try w.writeAll(" BC");
    }
};

// ── time, timetz ─────────────────────────────────────────────────────────────

pub const time = struct {
    pub fn decodeBinary(b: []const u8) Error!i64 {
        const v = try scalar.int8.decodeBinary(b);
        if (v < 0 or v > usecs_per_day) return error.InvalidBinary;
        return v;
    }

    pub fn decodeText(s: []const u8) Error!i64 {
        var c: Cursor = .{ .s = s };
        const v = try c.clock();
        if (!c.done() or v > usecs_per_day) return error.InvalidText;
        const r: i64 = @intCast(v);
        try canonical(s, r, formatText);
        return r;
    }

    pub const encodeBinary = scalar.int8.encodeBinary;

    pub fn formatText(w: *Writer, v: i64) Writer.Error!void {
        // Decode gives 00:00..24:00; a hand-built value outside is the caller's bug.
        if (v < 0 or v > usecs_per_day) @panic("pgtypes: a time outside 00:00..24:00");
        try writeClock(w, @intCast(v));
    }
};

pub const timetz = struct {
    pub fn decodeBinary(b: []const u8) Error!TimeTz {
        if (b.len != 12) return error.InvalidBinary;
        const v: TimeTz = .{ .micros = std.mem.readInt(i64, b[0..8], .big), .zone = std.mem.readInt(i32, b[8..12], .big) };
        if (v.micros < 0 or v.micros > usecs_per_day) return error.InvalidBinary;
        if (v.zone < -tz_limit or v.zone > tz_limit) return error.InvalidBinary;
        return v;
    }

    pub fn decodeText(s: []const u8) Error!TimeTz {
        var c: Cursor = .{ .s = s };
        const t = try c.clock();
        const east = try c.offset();
        if (!c.done() or t > usecs_per_day or east < -tz_limit or east > tz_limit) return error.InvalidText;
        const v: TimeTz = .{ .micros = @intCast(t), .zone = -east };
        try canonical(s, v, formatText);
        return v;
    }

    pub fn encodeBinary(w: *Writer, v: TimeTz) Writer.Error!void {
        var buf: [12]u8 = undefined;
        std.mem.writeInt(i64, buf[0..8], v.micros, .big);
        std.mem.writeInt(i32, buf[8..12], v.zone, .big);
        try w.writeAll(&buf);
    }

    pub fn formatText(w: *Writer, v: TimeTz) Writer.Error!void {
        if (v.micros < 0 or v.micros > usecs_per_day) @panic("pgtypes: a timetz outside 00:00..24:00");
        if (v.zone < -tz_limit or v.zone > tz_limit) @panic("pgtypes: a timetz zone past +-15:59:59");
        try writeClock(w, @intCast(v.micros));
        try writeOffset(w, -v.zone);
    }
};

// ── timestamp, timestamptz ───────────────────────────────────────────────────

fn Timestamp(comptime with_zone: bool) type {
    return struct {
        pub fn decodeBinary(b: []const u8) Error!i64 {
            const v = try scalar.int8.decodeBinary(b);
            if (v == ts_infinity or v == ts_neg_infinity) return v;
            if (v < ts_min or v >= ts_end) return error.InvalidBinary;
            return v;
        }

        /// timestamptz text carries any offset (the session's zone); the
        /// value is UTC.
        pub fn decodeText(s: []const u8) Error!i64 {
            if (std.mem.eql(u8, s, "infinity")) return ts_infinity;
            if (std.mem.eql(u8, s, "-infinity")) return ts_neg_infinity;
            var c: Cursor = .{ .s = s };
            const y, const m, const d = try c.ymd();
            try c.eat(' ');
            const t = try c.clock();
            if (t >= usecs_per_day) return error.InvalidText;
            const east: i32 = if (with_zone) try c.offset() else 0;
            const bc = c.tryEat(" BC");
            if (!c.done()) return error.InvalidText;
            const days = daysOf(y, m, d, bc) orelse return error.InvalidText;
            const local = std.math.add(i64, std.math.mul(i64, days, usecs_per_day) catch return error.InvalidText, @intCast(t)) catch return error.InvalidText;
            const v = std.math.sub(i64, local, @as(i64, east) * usecs_per_sec) catch return error.InvalidText;
            if (v < ts_min or v >= ts_end) return error.InvalidText;
            if (!with_zone) try canonical(s, v, formatText);
            return v;
        }

        pub const encodeBinary = scalar.int8.encodeBinary;

        pub fn formatText(w: *Writer, v: i64) Writer.Error!void {
            if (v == ts_infinity) return w.writeAll("infinity");
            if (v == ts_neg_infinity) return w.writeAll("-infinity");
            const days = @divFloor(v, usecs_per_day);
            const bc = try writeYmd(w, days);
            try w.writeByte(' ');
            try writeClock(w, @intCast(v - days * usecs_per_day));
            if (with_zone) try w.writeAll("+00");
            if (bc) try w.writeAll(" BC");
        }
    };
}

pub const timestamp = Timestamp(false);
pub const timestamptz = Timestamp(true);

// ── interval ─────────────────────────────────────────────────────────────────

pub const interval = struct {
    pub fn decodeBinary(b: []const u8) Error!Interval {
        if (b.len != 16) return error.InvalidBinary;
        return .{
            .micros = std.mem.readInt(i64, b[0..8], .big),
            .days = std.mem.readInt(i32, b[8..12], .big),
            .months = std.mem.readInt(i32, b[12..16], .big),
        };
    }

    /// IntervalStyle postgres: `[N year[s]] [N mon[s]] [N day[s]] [[+-]H:MM:SS[.f]]`.
    pub fn decodeText(s: []const u8) Error!Interval {
        if (std.mem.eql(u8, s, "infinity")) return Interval.infinity;
        if (std.mem.eql(u8, s, "-infinity")) return Interval.neg_infinity;
        var v: Interval = .{ .micros = 0, .days = 0, .months = 0 };
        var it = std.mem.splitScalar(u8, s, ' ');
        var stage: u8 = 0; // 1 years, 2 mons, 3 days, 4 time
        while (it.next()) |tok| {
            if (std.mem.indexOfScalar(u8, tok, ':') != null) {
                if (stage >= 4) return error.InvalidText;
                stage = 4;
                var c: Cursor = .{ .s = tok };
                const neg = c.tryEat("-");
                if (!neg) _ = c.tryEat("+");
                const t = try c.clock();
                if (!c.done() or t > std.math.maxInt(i64)) return error.InvalidText;
                v.micros = if (neg) -@as(i64, @intCast(t)) else @intCast(t);
                continue;
            }
            const unit = it.next() orelse return error.InvalidText;
            const n = std.fmt.parseInt(i64, tok, 10) catch return error.InvalidText;
            const k: u8 = if (std.mem.eql(u8, unit, "year") or std.mem.eql(u8, unit, "years")) 1 else if (std.mem.eql(u8, unit, "mon") or std.mem.eql(u8, unit, "mons")) 2 else if (std.mem.eql(u8, unit, "day") or std.mem.eql(u8, unit, "days")) 3 else return error.InvalidText;
            if (k <= stage) return error.InvalidText;
            stage = k;
            switch (k) {
                1 => v.months = std.math.cast(i32, std.math.mul(i64, n, 12) catch return error.InvalidText) orelse return error.InvalidText,
                2 => v.months = std.math.cast(i32, std.math.add(i64, v.months, n) catch return error.InvalidText) orelse return error.InvalidText,
                3 => v.days = std.math.cast(i32, n) orelse return error.InvalidText,
                else => unreachable,
            }
        }
        if (stage == 0) return error.InvalidText;
        try canonical(s, v, formatText);
        return v;
    }

    pub fn encodeBinary(w: *Writer, v: Interval) Writer.Error!void {
        var buf: [16]u8 = undefined;
        std.mem.writeInt(i64, buf[0..8], v.micros, .big);
        std.mem.writeInt(i32, buf[8..12], v.days, .big);
        std.mem.writeInt(i32, buf[12..16], v.months, .big);
        try w.writeAll(&buf);
    }

    /// Each non-zero field with its unit (plural unless exactly 1); a
    /// positive field after a negative one gets `+`; the time part when it
    /// is non-zero or nothing else was written.
    pub fn formatText(w: *Writer, v: Interval) Writer.Error!void {
        if (v.eql(Interval.infinity)) return w.writeAll("infinity");
        if (v.eql(Interval.neg_infinity)) return w.writeAll("-infinity");
        const years = @divTrunc(v.months, 12);
        const mons = @rem(v.months, 12);
        var first = true;
        var after_neg = false;
        const fields = [_]struct { i64, []const u8 }{ .{ years, "year" }, .{ mons, "mon" }, .{ v.days, "day" } };
        for (fields) |f| {
            if (f[0] == 0) continue;
            if (!first) try w.writeByte(' ');
            const plus = after_neg and f[0] > 0;
            try w.print("{s}{d} {s}{s}", .{ if (plus) "+" else "", f[0], f[1], if (f[0] == 1) "" else "s" });
            after_neg = f[0] < 0;
            first = false;
        }
        if (v.micros != 0 or first) {
            if (!first) try w.writeByte(' ');
            if (v.micros < 0) try w.writeByte('-') else if (after_neg and v.micros > 0) try w.writeByte('+');
            try writeClock(w, @abs(v.micros));
        }
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn textOf(comptime f: anytype, v: anytype) ![]u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try f(&aw.writer, v);
    return aw.toOwnedSlice();
}

test "date: days since 2000, BC years, infinity, range (observed with date_send)" {
    try testing.expectEqual(@as(i32, 1), try date.decodeBinary("\x00\x00\x00\x01"));
    try testing.expectEqual(@as(i32, -730_485), try date.decodeBinary("\xff\xf4\xda\x8b")); // 0001-01-01 BC
    for ([_]struct { i32, []const u8 }{
        .{ 0, "2000-01-01" },                     .{ -730_485, "0001-01-01 BC" },               .{ date_infinity, "infinity" },
        .{ @intCast(date_min), "4714-11-24 BC" }, .{ @intCast(date_end - 1), "5874897-12-31" },
    }) |c| {
        const t = try textOf(date.formatText, c[0]);
        defer testing.allocator.free(t);
        try testing.expectEqualStrings(c[1], t);
        try testing.expectEqual(c[0], try date.decodeText(c[1]));
    }
    try testing.expectError(error.InvalidBinary, date.decodeBinary("\x7f\xff\xff\xfe"));
    for ([_][]const u8{ "2000-1-01", "2000-02-30", "0000-01-01", "01/02/2000", "2000-01-01 AD", "5874898-01-01", "4714-11-23 BC" }) |s|
        try testing.expectError(error.InvalidText, date.decodeText(s));
}

test "time, timetz: 24:00:00, fractions, west offsets" {
    try testing.expectEqual(usecs_per_day, try time.decodeText("24:00:00"));
    try testing.expectError(error.InvalidBinary, time.decodeBinary("\x00\x00\x00\x14\x1d\xd7\x60\x01"));
    const tz = try timetz.decodeBinary("\x00\x00\x00\x0a\x0e\xeb\xb0\x00\xff\xff\xb2\xa8");
    try testing.expectEqual(@as(i32, -19800), tz.zone);
    const t = try textOf(timetz.formatText, tz);
    defer testing.allocator.free(t);
    try testing.expectEqualStrings("12:00:00+05:30", t);
    try testing.expectEqual(TimeTz{ .micros = 0, .zone = -(15 * 3600 + 59 * 60) }, try timetz.decodeText("00:00:00+15:59"));
    for ([_][]const u8{ "12:00:00.500", "1:00:00", "24:00:01", "12:60:00", "12:00:00" }) |s|
        try testing.expectError(error.InvalidText, timetz.decodeText(s));
    try testing.expectError(error.InvalidText, time.decodeText("12:00:00.1234567"));
}

test "timestamp(tz): text with BC and offsets, binary range" {
    try testing.expectEqual(@as(i64, 1_000_000), try timestamp.decodeBinary("\x00\x00\x00\x00\x00\x0f\x42\x40"));
    try testing.expectEqual(ts_infinity, try timestamp.decodeBinary("\x7f\xff\xff\xff\xff\xff\xff\xff"));
    try testing.expectEqual(@as(i64, -7200 * usecs_per_sec), try timestamptz.decodeText("2000-01-01 00:00:00+02"));
    const bc = try timestamp.decodeText("0044-03-15 12:00:00 BC");
    const t = try textOf(timestamp.formatText, bc);
    defer testing.allocator.free(t);
    try testing.expectEqualStrings("0044-03-15 12:00:00 BC", t);
    const z = try textOf(timestamptz.formatText, bc);
    defer testing.allocator.free(z);
    try testing.expectEqualStrings("0044-03-15 12:00:00+00 BC", z);
    try testing.expectError(error.InvalidBinary, timestamp.decodeBinary("\x7f\xff\xff\xff\xff\xff\xff\xfe"));
    try testing.expectError(error.InvalidText, timestamp.decodeText("2000-01-01 24:00:00"));
    try testing.expectError(error.InvalidText, timestamp.decodeText("2000-01-01T00:00:00"));
}

test "interval: postgres style, signs and plurals" {
    const cases = [_]struct { Interval, []const u8 }{
        .{ .{ .micros = 4 * 3600_000_000 + 5 * 60_000_000 + 6_789_000, .days = 3, .months = 14 }, "1 year 2 mons 3 days 04:05:06.789" },
        .{ .{ .micros = -(4 * 3600_000_000 + 5 * 60_000_000 + 6_000_000), .days = 3, .months = -14 }, "-1 years -2 mons +3 days -04:05:06" },
        .{ .{ .micros = 0, .days = 0, .months = 0 }, "00:00:00" },
        .{ .{ .micros = 3600_000_000, .days = 1, .months = -1 }, "-1 mons +1 day 01:00:00" },
        .{ .{ .micros = 0, .days = 2, .months = 0 }, "2 days" },
        .{ .{ .micros = std.math.maxInt(i64), .days = 0, .months = 0 }, "2562047788:00:54.775807" },
        .{ Interval.infinity, "infinity" },
    };
    for (cases) |c| {
        const t = try textOf(interval.formatText, c[0]);
        defer testing.allocator.free(t);
        try testing.expectEqualStrings(c[1], t);
        try testing.expect(c[0].eql(try interval.decodeText(c[1])));
    }
    const b = try interval.decodeBinary("\x00\x00\x00\x03\x6c\x97\xca\x88\x00\x00\x00\x03\x00\x00\x00\x0e");
    try testing.expect(b.eql(cases[0][0]));
    for ([_][]const u8{ "", "1 years", "2 mon", "1 day 1 year", "P1Y", "1-2", "+1 day", "1 day +01:00:00" }) |s|
        try testing.expectError(error.InvalidText, interval.decodeText(s));
}
