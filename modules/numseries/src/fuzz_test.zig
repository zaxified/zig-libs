// SPDX-License-Identifier: MIT

//! Deterministic fuzz harnesses for numseries' pure part (`NUMSERIES_FUZZ=<runs>[,<seed>]`,
//! testkit's driver; harness names `numseries-pattern` and `numseries-gaps`).
//! The functions that need a live PostgreSQL (`Store`) are not here: the live
//! oracle is `tools/interop.zig`.
//!
//! `numseries-pattern`: the pattern text is raw bytes, bytes mapped onto the
//! pattern alphabet (braces, `#`, `YMD`, separators, digits), or built from
//! known pieces with a model of what `parse` must say (the set of refusals
//! that apply). Properties, from the SPEC:
//!   - a pattern is refused (a `ParseError`) or accepted with one counter of
//!     1..18 digits, at most 16 tokens and 40 bytes, and a reset period that
//!     follows from the date tokens (day > month > year > never) -- derived
//!     here by scanning the tokens, not from `parse`'s own fields;
//!   - the text built from a model that violates a rule is refused with one
//!     of the errors that rule names; one that violates none is accepted;
//!   - every number an accepted pattern formats on a valid date has exactly
//!     `len` bytes, shows the date and counter it was given, `match` reads it
//!     back, and re-formatting what `match` read gives the same bytes;
//!   - an invalid date or a counter of 0 or past the width is refused, a
//!     buffer one byte short gives `NoSpaceLeft`;
//!   - a damaged number is rejected by `match` or round-trips again;
//!   - `periodKey` has 0/4/7/10 bytes by reset and nests (day extends month
//!     extends year);
//!   - `digitsOnly` is the digits of its input in order, null exactly when
//!     the buffer is shorter than their count;
//!   - `Date.valid` agrees with a calendar table written here.
//! `numseries-gaps`: `gaps` against a set-based reference.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const ns = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum {
    raw_text,
    mapped_text,
    built_text,
    accepted,
    refused,
    model_refusal,
    reset_never,
    reset_year,
    reset_month,
    reset_day,
    damaged_matches,
    damaged_rejected,
    digits_short_buffer,
    gaps_found,
    gaps_truncated,
};

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const alphabet = "{}{}###YYYYMMDD-/ AB0129";

const Err = ns.Pattern.ParseError;

const Refusal = enum { no_counter, two_counters, unknown_token, unclosed_brace, counter_too_wide, day_without_month, month_without_year, too_long };

/// What `parse` must say about a text built from pieces: the refusals that
/// apply (any of them may be the one reported).
const Model = struct {
    refusals: std.EnumSet(Refusal) = .empty,
};

fn errTag(e: Err) Refusal {
    return switch (e) {
        error.NoCounter => .no_counter,
        error.TwoCounters => .two_counters,
        error.UnknownToken => .unknown_token,
        error.UnclosedBrace => .unclosed_brace,
        error.CounterTooWide => .counter_too_wide,
        error.DayWithoutMonth => .day_without_month,
        error.MonthWithoutYear => .month_without_year,
        error.TooLong => .too_long,
    };
}

/// Builds pattern text from pieces into `out`; returns the text and what
/// `parse` must refuse for it.
fn build(src: anytype, out: []u8, model: *Model) []const u8 {
    if (src.index(2) == 0) return buildValid(src, out);
    var n: usize = 0;
    var counters: usize = 0;
    var widest: usize = 0;
    var has_y = false;
    var has_m = false;
    var has_d = false;
    var len: usize = 0;
    var tokens: usize = 0;
    var prev_literal = false;
    const items = src.index(14);
    for (0..items) |_| {
        const kind = src.index(8);
        var piece: []const u8 = "";
        var lit = false;
        var tmp: [24]u8 = undefined;
        switch (kind) {
            0 => {
                piece = "{YYYY}";
                has_y = true;
                len += 4;
            },
            1 => {
                piece = "{YY}";
                has_y = true;
                len += 2;
            },
            2 => {
                piece = "{MM}";
                has_m = true;
                len += 2;
            },
            3 => {
                piece = "{DD}";
                has_d = true;
                len += 2;
            },
            4, 5 => {
                const w = if (src.index(8) == 0) 19 + src.index(3) else 1 + src.index(8);
                tmp[0] = '{';
                @memset(tmp[1 .. w + 1], '#');
                tmp[w + 1] = '}';
                piece = tmp[0 .. w + 2];
                counters += 1;
                widest = @max(widest, w);
                len += w;
            },
            else => {
                const lens = [_][]const u8{ "FV", "-", "/", "2026", " ", "INV-" };
                piece = lens[src.index(lens.len)];
                lit = true;
                len += piece.len;
            },
        }
        if (n + piece.len > out.len) break;
        @memcpy(out[n..][0..piece.len], piece);
        n += piece.len;
        if (!(lit and prev_literal)) tokens += 1;
        prev_literal = lit;
    }
    if (counters == 0) model.refusals.insert(.no_counter);
    if (counters > 1) model.refusals.insert(.two_counters);
    if (widest > ns.max_counter_digits) model.refusals.insert(.counter_too_wide);
    if (has_d and !has_m) model.refusals.insert(.day_without_month);
    if ((has_m or has_d) and !has_y) model.refusals.insert(.month_without_year);
    if (tokens > ns.max_tokens or len > ns.max_len) model.refusals.insert(.too_long);
    return out[0..n];
}

/// A pattern that follows every rule: literal, optional year / month / day
/// chain, one counter, literals between; `parse` must accept it.
fn buildValid(src: anytype, out: []u8) []const u8 {
    var w: std.Io.Writer = .fixed(out);
    const lits = [_][]const u8{ "", "FV", "-", "/", "INV-", " " };
    w.writeAll(lits[src.index(lits.len)]) catch unreachable;
    const depth = src.index(4); // 0 none, 1 year, 2 + month, 3 + day
    if (depth >= 1) w.writeAll(if (src.value(bool)) "{YYYY}" else "{YY}") catch unreachable;
    if (depth >= 2) {
        w.writeAll(lits[src.index(lits.len)]) catch unreachable;
        w.writeAll("{MM}") catch unreachable;
    }
    if (depth >= 3) {
        w.writeAll(lits[src.index(lits.len)]) catch unreachable;
        w.writeAll("{DD}") catch unreachable;
    }
    w.writeAll(lits[src.index(lits.len)]) catch unreachable;
    w.writeAll("{") catch unreachable;
    for (0..1 + src.index(6)) |_| w.writeAll("#") catch unreachable;
    w.writeAll("}") catch unreachable;
    w.writeAll(lits[src.index(lits.len)]) catch unreachable;
    return w.buffered();
}

fn leap(y: u32) bool {
    return (y % 4 == 0 and y % 100 != 0) or y % 400 == 0;
}

fn refValid(d: ns.Date) bool {
    const dim = [_]u8{ 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (d.year > 9999 or d.month < 1 or d.month > 12 or d.day < 1) return false;
    const max: u8 = if (d.month == 2 and leap(d.year)) 29 else dim[d.month - 1];
    return d.day <= max;
}

pub fn fuzzPattern(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // First draw: raw bytes, so a corpus entry is the pattern text.
    var raw: [48]u8 = undefined;
    const raw_len = src.slice(&raw);
    var text_buf: [96]u8 = undefined;
    var text: []const u8 = raw[0..raw_len];
    var model: Model = .{};
    var built = false;
    switch (src.index(3)) {
        0 => mark(.raw_text),
        1 => {
            for (raw[0..raw_len], 0..) |c, i| text_buf[i] = alphabet[c % alphabet.len];
            text = text_buf[0..raw_len];
            mark(.mapped_text);
        },
        else => {
            text = build(src, &text_buf, &model);
            built = true;
            mark(.built_text);
        },
    }

    const p = ns.Pattern.parse(text) catch |e| {
        mark(.refused);
        if (built) {
            if (model.refusals.count() == 0) return error.ValidPatternRefused;
            if (!model.refusals.contains(errTag(e))) return error.RefusedForAnotherReason;
            mark(.model_refusal);
        }
        return;
    };
    mark(.accepted);
    if (built and model.refusals.count() != 0) return error.InvalidPatternAccepted;

    // shape, derived by scanning the tokens
    var counter_tokens: usize = 0;
    var total: usize = 0;
    var has_y = false;
    var has_m = false;
    var has_d = false;
    for (p.tokens()) |t| switch (t) {
        .literal => |s| total += s.len,
        .year4 => {
            has_y = true;
            total += 4;
        },
        .year2 => {
            has_y = true;
            total += 2;
        },
        .month => {
            has_m = true;
            total += 2;
        },
        .day => {
            has_d = true;
            total += 2;
        },
        .counter => |n| {
            counter_tokens += 1;
            total += n;
            if (n < 1 or n > ns.max_counter_digits or n != p.counter_digits) return error.BadCounterWidth;
        },
    };
    if (counter_tokens != 1) return error.NotExactlyOneCounter;
    if (p.tokens().len > ns.max_tokens or total > ns.max_len or total != p.len) return error.BadLength;
    if (has_d and !has_m or (has_m and !has_y)) return error.AcceptedRepeatingPattern;
    const want_reset: ns.Reset = if (has_d) .day else if (has_m) .month else if (has_y) .year else .never;
    if (p.reset != want_reset) return error.WrongReset;
    switch (p.reset) {
        .never => mark(.reset_never),
        .year => mark(.reset_year),
        .month => mark(.reset_month),
        .day => mark(.reset_day),
    }
    var maxc: u64 = 1;
    for (0..p.counter_digits) |_| maxc *= 10;
    if (p.maxCounter() != maxc - 1) return error.WrongMaxCounter;

    // dates: the validity predicate on a fuzzed date, then a valid one
    const any: ns.Date = .{ .year = src.valueRangeAtMost(u16, 0, 10000), .month = src.valueRangeAtMost(u8, 0, 13), .day = src.valueRangeAtMost(u8, 0, 32) };
    if (any.valid() != refValid(any)) return error.DateValidity;
    var nbuf: [64]u8 = undefined;
    if (!any.valid()) {
        if (p.format(&nbuf, any, 1)) |_| return error.InvalidDateFormatted else |e| if (e != error.InvalidDate) return e;
    }
    const month = src.valueRangeAtMost(u8, 1, 12);
    const dim = [_]u8{ 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    const year = src.valueRangeAtMost(u16, 0, 9999);
    const maxd: u8 = if (month == 2 and leap(year)) 29 else dim[month - 1];
    const date: ns.Date = .{ .year = year, .month = month, .day = src.valueRangeAtMost(u8, 1, maxd) };
    if (!date.valid()) return error.ValidDateRefused;
    const counter: u64 = switch (src.index(4)) {
        0 => 1,
        1 => p.maxCounter(),
        else => 1 + src.value(u64) % p.maxCounter(),
    };
    const formatted = try p.format(&nbuf, date, counter);
    var numbuf: [64]u8 = undefined;
    @memcpy(numbuf[0..formatted.len], formatted);
    const num = numbuf[0..formatted.len];
    var rbuf: [64]u8 = undefined;
    if (num.len != p.len) return error.NumberLength;
    // the date and counter it shows
    const m = p.match(num) orelse return error.OwnNumberNotMatched;
    if (m.counter != counter) return error.MatchCounter;
    if (has_y) {
        // the last year token is the one `match` reports
        const four = lastYearIsFour(&p);
        if (m.year != (if (four) date.year else date.year % 100)) return error.MatchYear;
    } else if (m.year != null) return error.MatchInventedYear;
    if (has_m != (m.month != null) or (has_m and m.month.? != date.month)) return error.MatchMonth;
    if (has_d != (m.day != null) or (has_d and m.day.? != date.day)) return error.MatchDay;
    // counter width: zero padded, the digits are the counter
    {
        var at: usize = 0;
        for (p.tokens()) |t| switch (t) {
            .literal => |s| {
                if (!std.mem.eql(u8, num[at..][0..s.len], s)) return error.LiteralNotKept;
                at += s.len;
            },
            .year4 => at += 4,
            .year2, .month, .day => at += 2,
            .counter => |n| {
                const v = try std.fmt.parseInt(u64, num[at..][0..n], 10);
                if (v != counter) return error.CounterDigits;
                at += n;
            },
        };
    }
    // refusals of the counter and the buffer
    if (p.format(&nbuf, date, 0)) |_| return error.ZeroCounterFormatted else |e| if (e != error.CounterExhausted) return e;
    if (p.maxCounter() < std.math.maxInt(u64)) {
        if (p.format(&nbuf, date, p.maxCounter() + 1)) |_| return error.WideCounterFormatted else |e| if (e != error.CounterExhausted) return e;
    }
    if (p.format(nbuf[0 .. num.len - 1], date, counter)) |_| return error.ShortBufferFormatted else |e| if (e != error.NoSpaceLeft) return e;

    // period key
    var key: [10]u8 = undefined;
    const k = try p.periodKey(date, &key);
    var yk: [10]u8 = undefined;
    const want_len: usize = switch (p.reset) {
        .never => 0,
        .year => 4,
        .month => 7,
        .day => 10,
    };
    if (k.len != want_len) return error.PeriodKeyLength;
    const full = try std.mem.print(&yk, "{d:0>4}-{d:0>2}-{d:0>2}", .{ date.year, date.month, date.day });
    if (!std.mem.eql(u8, k, full[0..want_len])) return error.PeriodKeyNotAPrefix;

    // a round trip from what match reads, and a damaged number
    try roundTrip(&p, num, &rbuf);
    var dam: [64]u8 = @splat('0');
    @memcpy(dam[0..num.len], num);
    for (0..1 + src.index(2)) |_| dam[src.index(num.len)] = alphabet[src.index(alphabet.len)];
    if (p.match(dam[0..num.len])) |_| {
        mark(.damaged_matches);
        // a date part written twice may disagree with itself: match reads the last one
        if (single_date_tokens(&p)) try roundTrip(&p, dam[0..num.len], &rbuf);
    } else mark(.damaged_rejected);
    if (p.match(dam[0 .. num.len + 1]) != null or (num.len > 0 and p.match(dam[0 .. num.len - 1]) != null)) return error.WrongLengthMatched;

    // digitsOnly: the digits in order, null iff the buffer is too short
    var want_digits: [64]u8 = undefined;
    var nd: usize = 0;
    for (num) |c| if (c >= '0' and c <= '9') {
        want_digits[nd] = c;
        nd += 1;
    };
    var dbuf: [64]u8 = undefined;
    const cap = src.index(nd + 3);
    const got = ns.digitsOnly(num, dbuf[0..@min(cap, dbuf.len)]);
    if (cap >= nd) {
        if (got == null or !std.mem.eql(u8, got.?, want_digits[0..nd])) return error.DigitsOnly;
    } else {
        if (got != null) return error.DigitsOnlyShortBuffer;
        mark(.digits_short_buffer);
    }
}

fn lastYearIsFour(p: *const ns.Pattern) bool {
    var four = false;
    for (p.tokens()) |t| switch (t) {
        .year4 => four = true,
        .year2 => four = false,
        else => {},
    };
    return four;
}

/// Every date token appears at most once (and not both year forms).
fn single_date_tokens(p: *const ns.Pattern) bool {
    var y: u8 = 0;
    var m: u8 = 0;
    var d: u8 = 0;
    for (p.tokens()) |t| switch (t) {
        .year4, .year2 => y += 1,
        .month => m += 1,
        .day => d += 1,
        else => {},
    };
    return y <= 1 and m <= 1 and d <= 1;
}

/// What `match` reads from a number, formatted again on the date it shows
/// (a missing part filled with 1, the year of `{YY}` as 2000+yy), is the
/// same number, unless the date it shows does not exist.
fn roundTrip(p: *const ns.Pattern, num: []const u8, buf: []u8) !void {
    const m = p.match(num) orelse return error.RoundTripNotMatched;
    // `{YYYY}` and `{YY}` together: the year is not recoverable from the last one
    var any4 = false;
    var any2 = false;
    for (p.tokens()) |t| {
        any4 = any4 or t == .year4;
        any2 = any2 or t == .year2;
    }
    if (any4 and any2) return;
    const four = lastYearIsFour(p);
    const date: ns.Date = .{
        .year = if (m.year) |y| (if (four) y else 2000 + y) else 2000,
        .month = m.month orelse 1,
        .day = m.day orelse 1,
    };
    if (!date.valid()) return;
    const again = try p.format(buf, date, m.counter);
    if (!std.mem.eql(u8, again, num)) {
        std.debug.print("round trip: number '{s}' read as {any}, formatted again '{s}'\n", .{ num, m, again });
        return error.RoundTrip;
    }
}

pub fn fuzzGaps(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [24]u8 = undefined;
    const n = src.slice(&raw);
    // ascending, duplicates allowed
    var used: [24]u64 = undefined;
    var acc: u64 = 0;
    for (raw[0..n], 0..) |b, i| {
        acc += b % 4;
        used[i] = acc;
    }
    const last = src.valueRangeAtMost(u64, 0, 40);
    var out: [48]u64 = undefined;
    const cap = src.index(out.len + 1);
    const got = ns.gaps(used[0..n], last, out[0..cap]);

    var want: [48]u64 = undefined;
    var nw: usize = 0;
    var c: u64 = 1;
    while (c <= last) : (c += 1) {
        var present = false;
        for (used[0..n]) |u| present = present or u == c;
        if (!present) {
            if (nw < cap) {
                want[nw] = c;
                nw += 1;
            } else {
                mark(.gaps_truncated);
                break;
            }
        }
    }
    if (nw > 0) mark(.gaps_found);
    if (!std.mem.eql(u64, got, want[0..nw])) return error.GapsDisagree;
}

fn fuzzPatternSmith(_: void, smith: *testing.Smith) !void {
    try fuzzPattern(testing.Smith, smith, testing.allocator);
}
fn fuzzGapsSmith(_: void, smith: *testing.Smith) !void {
    try fuzzGaps(testing.Smith, smith, testing.allocator);
}

test "fuzz: patterns are refused or format numbers of the declared shape" {
    try testing.fuzz({}, fuzzPatternSmith, .{});
}

test "fuzz: gaps agree with a set reference" {
    try testing.fuzz({}, fuzzGapsSmith, .{});
}

test "fuzz driver: NUMSERIES_FUZZ" {
    try fuzz_driver.runAll(.{
        .{ fuzzPattern, .{ .prefix = "NUMSERIES_FUZZ", .name = "numseries-pattern" } },
        .{ fuzzGaps, .{ .prefix = "NUMSERIES_FUZZ", .name = "numseries-gaps" } },
    });
}

test "fuzz harness: 500 seeds reach every label" {
    counts = @splat(0);
    for (0..500) |seed| {
        inline for (.{ fuzzPattern, fuzzGaps }) |h| {
            var prng = std.Random.DefaultPrng.init(seed);
            var rng: fuzz_driver.Rng = .{ .r = prng.random() };
            try h(fuzz_driver.Rng, &rng, testing.allocator);
        }
    }
    for (counts, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit in 500 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
