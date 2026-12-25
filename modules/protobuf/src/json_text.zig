// SPDX-License-Identifier: MIT

//! The text forms of the JSON mapping that are not JSON itself: numbers as the
//! specification lets a parser take them, floats as it wants them written,
//! base64 in both alphabets, `Timestamp`, `Duration` and `FieldMask` strings,
//! lowerCamelCase names. Pure functions over slices; `json_decode.zig` and
//! `json_encode.zig` do the rest.

const std = @import("std");
const wkt = @import("wkt.zig");

const Writer = std.Io.Writer;

pub const ValueError = error{ InvalidValue, OutOfRange };

// ── numbers ─────────────────────────────────────────────────────────────────

/// A JSON number (RFC 8259 §6) taken apart. The slices point into the text.
pub const Number = struct {
    text: []const u8,
    negative: bool,
    int: []const u8,
    frac: []const u8,
    /// The exponent, saturated far beyond anything a 64-bit integer needs.
    exp: i64,

    /// `null` when `text` is not exactly one JSON number: a space, a `+`, a
    /// leading zero or an empty string are all refused. Numbers inside JSON
    /// strings are held to the same grammar.
    pub fn parse(text: []const u8) ?Number {
        var i: usize = 0;
        const negative = text.len > 0 and text[0] == '-';
        if (negative) i = 1;
        const int = digits(text, i);
        if (int.len == 0 or (int.len > 1 and int[0] == '0')) return null;
        i += int.len;
        var frac: []const u8 = "";
        if (i < text.len and text[i] == '.') {
            frac = digits(text, i + 1);
            if (frac.len == 0) return null;
            i += 1 + frac.len;
        }
        var exp: i64 = 0;
        if (i < text.len and (text[i] == 'e' or text[i] == 'E')) {
            i += 1;
            const down = i < text.len and text[i] == '-';
            if (i < text.len and (text[i] == '-' or text[i] == '+')) i += 1;
            const e = digits(text, i);
            if (e.len == 0) return null;
            i += e.len;
            for (e) |c| exp = @min(exp * 10 + (c - '0'), 1 << 56);
            if (down) exp = -exp;
        }
        if (i != text.len) return null;
        return .{ .text = text, .negative = negative, .int = int, .frac = frac, .exp = exp };
    }

    fn digits(text: []const u8, start: usize) []const u8 {
        var end = start;
        while (end < text.len and std.ascii.isDigit(text[end])) end += 1;
        return text[start..end];
    }

    fn digit(self: Number, i: usize) u8 {
        return if (i < self.int.len) self.int[i] else self.frac[i - self.int.len];
    }

    /// The number as an integer of type `I`, exactly: `1.0`, `1e3` and
    /// `12.50e2` are integers, `0.5` is `InvalidValue`, a value `I` cannot hold
    /// is `OutOfRange`. No float is involved, and an exponent costs its digits,
    /// not its size.
    pub fn toInt(self: Number, comptime I: type) ValueError!I {
        var first: usize = 0;
        var end = self.int.len + self.frac.len;
        while (first < end and self.digit(first) == '0') first += 1;
        // The power of ten the digits up to `end` stand for.
        var scale: i64 = self.exp - @as(i64, @intCast(self.frac.len));
        while (end > first and self.digit(end - 1) == '0') {
            end -= 1;
            scale += 1;
        }
        if (first == end) return 0; // also -0
        if (scale < 0) return error.InvalidValue;
        const max_digits = 20; // of maxInt(u64)
        if (@as(i64, @intCast(end - first)) + scale > max_digits) return error.OutOfRange;
        var v: i128 = 0;
        for (first..end) |i| v = v * 10 + (self.digit(i) - '0');
        for (0..@intCast(scale)) |_| v *= 10;
        return std.math.cast(I, if (self.negative) -v else v) orelse error.OutOfRange;
    }

    /// The nearest `F`; a value beyond its largest finite one is `OutOfRange`,
    /// one below the smallest is zero.
    pub fn toFloat(self: Number, comptime F: type) ValueError!F {
        const v = std.fmt.parseFloat(F, self.text) catch return error.InvalidValue;
        return if (std.math.isInf(v)) error.OutOfRange else v;
    }
};

/// A map key: a decimal integer in its one canonical spelling, so that two
/// different keys of an object are never the same key of the map.
pub fn parseKey(comptime I: type, text: []const u8) ValueError!I {
    const unsigned = if (text.len > 0 and text[0] == '-') text[1..] else text;
    if (unsigned.len == 0 or (unsigned[0] == '0' and text.len > 1)) return error.InvalidValue;
    for (unsigned) |c| if (!std.ascii.isDigit(c)) return error.InvalidValue;
    return std.fmt.parseInt(I, text, 10) catch error.OutOfRange;
}

/// Shortest text that reads back as the same `F`; plain decimal from 1e-6 up to
/// 1e21, else with an exponent (ECMAScript's limits, and what protobuf-go
/// writes). The three values JSON has no number for are strings.
pub fn writeFloat(w: *Writer, comptime F: type, v: F) Writer.Error!void {
    if (std.math.isNan(v)) return w.writeAll("\"NaN\"");
    if (std.math.isInf(v)) return w.writeAll(if (v > 0) "\"Infinity\"" else "\"-Infinity\"");
    const abs = @abs(v);
    const plain = abs == 0 or (abs >= 1e-6 and abs < 1e21);
    var buf: [64]u8 = undefined;
    const text = std.fmt.float.render(&buf, v, .{ .mode = if (plain) .decimal else .scientific }) catch unreachable;
    if (plain) return w.writeAll(text);
    const e = std.mem.findScalar(u8, text, 'e').?;
    try w.writeAll(text[0 .. e + 1]);
    if (text[e + 1] != '-') try w.writeByte('+');
    try w.writeAll(text[e + 1 ..]);
}

// ── base64 ──────────────────────────────────────────────────────────────────

/// Standard or URL-safe alphabet (not both in one string), with the exact
/// padding or none. Bits left over in the last character are ignored, as the
/// reference does (the conformance suite reads `"-_"` as one byte). A line
/// break is not part of the encoding (RFC 4648 §3.1) and is refused.
pub fn decodeBase64(gpa: std.mem.Allocator, text: []const u8) error{ InvalidValue, OutOfMemory }![]u8 {
    var in = text;
    if (in.len % 4 == 0) {
        if (std.mem.endsWith(u8, in, "==")) {
            in = in[0 .. in.len - 2];
        } else if (std.mem.endsWith(u8, in, "=")) {
            in = in[0 .. in.len - 1];
        }
    }
    if (in.len % 4 == 1) return error.InvalidValue;
    const out = try gpa.alloc(u8, in.len / 4 * 3 + (in.len % 4) * 3 / 4);
    errdefer gpa.free(out);
    var n: usize = 0;
    var acc: u32 = 0;
    var bits: u5 = 0;
    var standard = false;
    var url = false;
    for (in) |c| {
        const v: u32 = switch (c) {
            'A'...'Z' => c - 'A',
            'a'...'z' => c - 'a' + 26,
            '0'...'9' => c - '0' + 52,
            '+', '-' => 62,
            '/', '_' => 63,
            else => return error.InvalidValue,
        };
        if (c == '+' or c == '/') standard = true;
        if (c == '-' or c == '_') url = true;
        acc = (acc << 6 | v) & 0xffff;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[n] = @truncate(acc >> bits);
            n += 1;
        }
    }
    if (standard and url) return error.InvalidValue;
    std.debug.assert(n == out.len);
    return out;
}

/// Standard alphabet with padding, without the quotes.
pub fn writeBase64(w: *Writer, bytes: []const u8) Writer.Error!void {
    const enc = std.base64.standard.Encoder;
    var buf: [1024]u8 = undefined;
    var rest = bytes;
    while (rest.len > 0) {
        const n: usize = @min(rest.len, buf.len / 4 * 3);
        try w.writeAll(enc.encode(&buf, rest[0..n]));
        rest = rest[n..];
    }
}

// ── Timestamp ───────────────────────────────────────────────────────────────

const Civil = struct { year: i64, month: i64, day: i64 };

/// Days since 1970-01-01 of a proleptic Gregorian date, and back. Years start
/// in March here, so the leap day is the last day of a year.
fn daysFromCivil(c: Civil) i64 {
    const y = if (c.month <= 2) c.year - 1 else c.year;
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const mp = @mod(c.month + 9, 12);
    const doy = @divFloor(153 * mp + 2, 5) + c.day - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146_097 + doe - 719_468;
}

fn civilFromDays(days: i64) Civil {
    const z = days + 719_468;
    const era = @divFloor(z, 146_097);
    const doe = z - era * 146_097;
    const yoe = @divFloor(doe - @divFloor(doe, 1460) + @divFloor(doe, 36_524) - @divFloor(doe, 146_096), 365);
    const doy = doe - (365 * yoe + @divFloor(yoe, 4) - @divFloor(yoe, 100));
    const mp = @divFloor(5 * doy + 2, 153);
    const month = if (mp < 10) mp + 3 else mp - 9;
    return .{
        .year = yoe + era * 400 + @intFromBool(month <= 2),
        .month = month,
        .day = doy - @divFloor(153 * mp + 2, 5) + 1,
    };
}

fn daysInMonth(year: i64, month: i64) i64 {
    return switch (month) {
        2 => if (@mod(year, 4) == 0 and (@mod(year, 100) != 0 or @mod(year, 400) == 0)) 29 else 28,
        4, 6, 9, 11 => 30,
        else => 31,
    };
}

/// `n` digits at `at.*`, or `null`.
fn fixed(text: []const u8, at: *usize, n: usize) ?i64 {
    if (text.len - at.* < n) return null;
    var v: i64 = 0;
    for (text[at.*..][0..n]) |c| {
        if (!std.ascii.isDigit(c)) return null;
        v = v * 10 + (c - '0');
    }
    at.* += n;
    return v;
}

fn eat(text: []const u8, at: *usize, c: u8) bool {
    if (at.* >= text.len or text[at.*] != c) return false;
    at.* += 1;
    return true;
}

/// One to nine digits at `at.*` as nanoseconds, or `null`.
fn fraction(text: []const u8, at: *usize) ?i32 {
    var v: i32 = 0;
    var n: usize = 0;
    while (at.* < text.len and std.ascii.isDigit(text[at.*])) : (at.* += 1) {
        if (n == 9) return null;
        v = v * 10 + (text[at.*] - '0');
        n += 1;
    }
    if (n == 0) return null;
    while (n < 9) : (n += 1) v *= 10;
    return v;
}

/// The strict RFC 3339 form the specification asks for: upper-case `T` and `Z`,
/// two digits everywhere, at most nine of a fraction, `Z` or `±hh:mm`. A leap
/// second (`:60`) is refused, as the reference does: `Timestamp` cannot hold it.
pub fn parseTimestamp(text: []const u8) ValueError!wkt.Timestamp {
    const bad = error.InvalidValue;
    var at: usize = 0;
    const year = fixed(text, &at, 4) orelse return bad;
    if (!eat(text, &at, '-')) return bad;
    const month = fixed(text, &at, 2) orelse return bad;
    if (!eat(text, &at, '-')) return bad;
    const day = fixed(text, &at, 2) orelse return bad;
    if (!eat(text, &at, 'T')) return bad;
    const hour = fixed(text, &at, 2) orelse return bad;
    if (!eat(text, &at, ':')) return bad;
    const minute = fixed(text, &at, 2) orelse return bad;
    if (!eat(text, &at, ':')) return bad;
    const second = fixed(text, &at, 2) orelse return bad;
    if (month < 1 or month > 12 or day < 1 or day > daysInMonth(year, month)) return bad;
    if (hour > 23 or minute > 59 or second > 59) return bad;
    const nanos = if (eat(text, &at, '.')) fraction(text, &at) orelse return bad else 0;
    var offset: i64 = 0;
    if (!eat(text, &at, 'Z')) {
        const west = eat(text, &at, '-');
        if (!west and !eat(text, &at, '+')) return bad;
        const oh = fixed(text, &at, 2) orelse return bad;
        if (!eat(text, &at, ':')) return bad;
        const om = fixed(text, &at, 2) orelse return bad;
        if (oh > 23 or om > 59) return bad;
        offset = (oh * 60 + om) * 60;
        if (west) offset = -offset;
    }
    if (at != text.len) return bad;
    const days = daysFromCivil(.{ .year = year, .month = month, .day = day });
    const t: wkt.Timestamp = .{
        .seconds = days * std.time.s_per_day + (hour * 60 + minute) * 60 + second - offset,
        .nanos = nanos,
    };
    return if (t.isValid()) t else error.OutOfRange;
}

/// `yyyy-mm-ddThh:mm:ss[.fff[fff[fff]]]Z`, without the quotes.
pub fn writeTimestamp(w: *Writer, t: wkt.Timestamp) (Writer.Error || error{OutOfRange})!void {
    if (!t.isValid()) return error.OutOfRange;
    const c = civilFromDays(@divFloor(t.seconds, std.time.s_per_day));
    const s: u64 = @intCast(@mod(t.seconds, std.time.s_per_day));
    try w.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}", .{
        @as(u64, @intCast(c.year)), @as(u64, @intCast(c.month)), @as(u64, @intCast(c.day)),
        s / 3600,                   s / 60 % 60,                 s % 60,
    });
    try writeFraction(w, @intCast(t.nanos));
    try w.writeByte('Z');
}

/// Nothing, or a point and 3, 6 or 9 digits: as few as hold the value.
fn writeFraction(w: *Writer, nanos: u32) Writer.Error!void {
    if (nanos == 0) return;
    if (nanos % 1_000_000 == 0) return w.print(".{d:0>3}", .{nanos / 1_000_000});
    if (nanos % 1000 == 0) return w.print(".{d:0>6}", .{nanos / 1000});
    return w.print(".{d:0>9}", .{nanos});
}

// ── Duration ────────────────────────────────────────────────────────────────

/// `[+-](digits | digits.[digits] | .digits)s` with at most nine digits of a
/// fraction, as the reference reads it (`"1.s"` and `"+1s"` included).
pub fn parseDuration(text: []const u8) ValueError!wkt.Duration {
    const bad = error.InvalidValue;
    if (text.len < 2 or text[text.len - 1] != 's') return bad;
    const body = text[0 .. text.len - 1];
    var at: usize = 0;
    const negative = eat(body, &at, '-');
    if (!negative) _ = eat(body, &at, '+');
    const start = at;
    var seconds: i64 = 0;
    while (at < body.len and std.ascii.isDigit(body[at])) : (at += 1) {
        // Saturated: anything above `max_seconds` is out of range below.
        seconds = @min(seconds * 10 + (body[at] - '0'), 1 << 56);
    }
    const int_len = at - start;
    if (int_len > 1 and body[start] == '0') return bad;
    var nanos: i32 = 0;
    if (eat(body, &at, '.')) {
        if (at < body.len) {
            nanos = fraction(body, &at) orelse return bad;
        } else if (int_len == 0) return bad;
    } else if (int_len == 0) return bad;
    if (at != body.len) return bad;
    const d: wkt.Duration = .{
        .seconds = if (negative) -seconds else seconds,
        .nanos = if (negative) -nanos else nanos,
    };
    return if (d.isValid()) d else error.OutOfRange;
}

/// The seconds, a fraction of 3, 6 or 9 digits when there is one, `s`; without
/// the quotes.
pub fn writeDuration(w: *Writer, d: wkt.Duration) (Writer.Error || error{OutOfRange})!void {
    if (!d.isValid()) return error.OutOfRange;
    if (d.seconds < 0 or d.nanos < 0) try w.writeByte('-');
    try w.print("{d}", .{@abs(d.seconds)});
    try writeFraction(w, @abs(d.nanos));
    try w.writeByte('s');
}

// ── FieldMask ───────────────────────────────────────────────────────────────

/// Identifiers joined by points (`foo_bar.baz`).
fn isPath(path: []const u8) bool {
    var start = true;
    for (path) |c| {
        switch (c) {
            'a'...'z', 'A'...'Z', '_' => start = false,
            '0'...'9' => if (start) return false,
            '.' => {
                if (start) return false;
                start = true;
            },
            else => return false,
        }
    }
    return !start;
}

/// One path in lowerCamelCase. A path that would not come back the same
/// (`fooBar`, `foo_3`, `foo__bar`) is `InvalidFieldMask`.
pub fn writeMaskPath(w: *Writer, path: []const u8) (Writer.Error || error{InvalidFieldMask})!void {
    if (!isPath(path)) return error.InvalidFieldMask;
    for (path, 0..) |c, i| {
        if (std.ascii.isUpper(c)) return error.InvalidFieldMask;
        if (c == '_' and (i + 1 == path.len or !std.ascii.isLower(path[i + 1]))) return error.InvalidFieldMask;
    }
    for (path, 0..) |c, i| {
        if (c == '_') continue;
        try w.writeByte(if (i > 0 and path[i - 1] == '_') std.ascii.toUpper(c) else c);
    }
}

/// One path of a mask back to snake_case.
pub fn parseMaskPath(gpa: std.mem.Allocator, text: []const u8) error{ InvalidValue, OutOfMemory }![]u8 {
    var upper: usize = 0;
    for (text) |c| {
        if (c == '_') return error.InvalidValue;
        if (std.ascii.isUpper(c)) upper += 1;
    }
    if (!isPath(text)) return error.InvalidValue;
    const out = try gpa.alloc(u8, text.len + upper);
    var n: usize = 0;
    for (text) |c| {
        if (std.ascii.isUpper(c)) {
            out[n] = '_';
            n += 1;
        }
        out[n] = std.ascii.toLower(c);
        n += 1;
    }
    return out;
}

// ── names ───────────────────────────────────────────────────────────────────

/// protoc's default JSON name: every `_` dropped, an ASCII letter after one in
/// upper case.
pub fn lowerCamel(comptime name: []const u8) []const u8 {
    comptime {
        var out: []const u8 = "";
        for (name, 0..) |c, i| {
            if (c == '_') continue;
            out = out ++ [_]u8{if (i > 0 and name[i - 1] == '_') std.ascii.toUpper(c) else c};
        }
        return out;
    }
}
