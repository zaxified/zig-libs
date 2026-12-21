// SPDX-License-Identifier: MIT

//! numseries — document number series: a pattern such as `{YY}{MM}{DD}{####}`
//! (2612160123), the period it resets in, and the next number kept in
//! PostgreSQL either **gapless** (in the document's own transaction: a
//! rollback gives the number back) or as a **sequence** (fast, gaps on
//! rollback).
//!
//!     const invoices: numseries.Series = .{ .code = "FV", .pattern = try .parse("{YY}{MM}{DD}{####}") };
//!     try store.ensure(conn);                    // the counter table, once
//!     _ = try conn.exec("BEGIN", .{});
//!     var buf: [32]u8 = undefined;
//!     const number = try store.next(conn, invoices, .{ .year = 2026, .month = 12, .day = 16 }, &buf);
//!     // INSERT the invoice with `number` in the same transaction, then COMMIT
//!
//! Patterns: literal text, and in braces `{YYYY}`, `{YY}`, `{MM}`, `{DD}` and
//! the counter `{#…#}` (as many digits as `#`, exactly once; `{{` is a
//! literal `{`; a `}` outside a token is plain text and needs no escape). The period the counter restarts in follows from the date
//! tokens (`{DD}` daily, `{MM}` monthly, a year yearly, none never), and a
//! pattern that would repeat a number (a day without its month or year) is
//! refused. The date is the caller's (the document's issue date): the module
//! reads no clock.
//!
//! Czech practice, for which the defaults were chosen: the law asks for a unique number in one or
//! more series, not a gapless one, but a gapless series is what an auditor
//! expects to see; a number of at most 10 digits is also the payment's
//! variabilní symbol (`digitsOnly`).

const std = @import("std");
const pg = @import("pg");

const Conn = pg.conn.Conn;

pub const meta = .{
    .doc = "Document number series: patterns with date tokens and a fixed-width counter ({YY}{MM}{DD}{####}), the reset period derived from them, the next number kept in PostgreSQL gapless (in the document's transaction) or as a sequence; parse a number back, list the gaps; Frappe naming series, Odoo ir.sequence date ranges and Czech invoicing practice as the model",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .client,
    .concurrency = .reentrant,
    .model_after = "Frappe/ERPNext naming series (pattern tokens), Odoo ir.sequence (no_gap vs standard, date-range reset), Czech ERPs' číselné řady (Pohoda, iDoklad, Fakturoid: date tokens, yearly reset, VS ≤ 10 digits)",
    .deps = .{"pg"}, // pg: the connection the counters are kept on
};

pub const Date = struct {
    year: u16,
    month: u8,
    day: u8,

    pub fn valid(d: Date) bool {
        if (d.year > 9999 or d.month < 1 or d.month > 12 or d.day < 1) return false;
        return d.day <= daysIn(d.year, d.month);
    }

    fn daysIn(year: u16, month: u8) u8 {
        return switch (month) {
            2 => if ((year % 4 == 0 and year % 100 != 0) or year % 400 == 0) 29 else 28,
            4, 6, 9, 11 => 30,
            else => 31,
        };
    }
};

pub const Reset = enum { never, year, month, day };

pub const Token = union(enum) {
    literal: []const u8,
    year4,
    year2,
    month,
    day,
    /// The counter, this many digits.
    counter: u8,
};

pub const max_tokens = 16;
/// The longest number a pattern may produce.
pub const max_len = 40;
/// u64 holds every 18-digit counter.
pub const max_counter_digits = 18;

pub const Pattern = struct {
    tokens_buf: [max_tokens]Token = undefined,
    tokens_len: u8 = 0,
    counter_digits: u8 = 0,
    reset: Reset = .never,
    /// Every number has this many bytes.
    len: u8 = 0,

    pub const ParseError = error{
        /// No `{#…#}`.
        NoCounter,
        TwoCounters,
        /// Braces around something that is not a token.
        UnknownToken,
        UnclosedBrace,
        /// More than `max_counter_digits`.
        CounterTooWide,
        /// `{DD}` without `{MM}`: the 16th of every month would share numbers.
        DayWithoutMonth,
        /// `{MM}` (or `{DD}`) without a year.
        MonthWithoutYear,
        /// More than `max_tokens` pieces or `max_len` bytes.
        TooLong,
    };

    /// The pattern's pieces borrow from `text`, which must outlive it.
    pub fn parse(text: []const u8) ParseError!Pattern {
        var p: Pattern = .{};
        var has: struct { y: bool = false, m: bool = false, d: bool = false } = .{};
        var len: usize = 0;
        var i: usize = 0;
        var lit_start: usize = 0;
        while (i < text.len) {
            if (text[i] != '{') {
                i += 1;
                continue;
            }
            if (i + 1 < text.len and text[i + 1] == '{') {
                // `{{`: the literal so far, including one brace
                try p.push(.{ .literal = text[lit_start .. i + 1] }, &len);
                i += 2;
                lit_start = i;
                continue;
            }
            if (i > lit_start) try p.push(.{ .literal = text[lit_start..i] }, &len);
            const close = std.mem.findScalarPos(u8, text, i + 1, '}') orelse return error.UnclosedBrace;
            const tok = text[i + 1 .. close];
            const t: Token = if (std.mem.eql(u8, tok, "YYYY"))
                .year4
            else if (std.mem.eql(u8, tok, "YY"))
                .year2
            else if (std.mem.eql(u8, tok, "MM"))
                .month
            else if (std.mem.eql(u8, tok, "DD"))
                .day
            else if (tok.len > 0 and std.mem.allEqual(u8, tok, '#')) blk: {
                if (tok.len > max_counter_digits) return error.CounterTooWide;
                if (p.counter_digits != 0) return error.TwoCounters;
                p.counter_digits = @intCast(tok.len);
                break :blk .{ .counter = @intCast(tok.len) };
            } else return error.UnknownToken;
            switch (t) {
                .year4, .year2 => has.y = true,
                .month => has.m = true,
                .day => has.d = true,
                else => {},
            }
            try p.push(t, &len);
            i = close + 1;
            lit_start = i;
        }
        if (lit_start < text.len) try p.push(.{ .literal = text[lit_start..] }, &len);
        if (p.counter_digits == 0) return error.NoCounter;
        if (has.d and !has.m) return error.DayWithoutMonth;
        if ((has.m or has.d) and !has.y) return error.MonthWithoutYear;
        p.reset = if (has.d) .day else if (has.m) .month else if (has.y) .year else .never;
        p.len = @intCast(len);
        return p;
    }

    fn push(p: *Pattern, t: Token, len: *usize) ParseError!void {
        if (p.tokens_len == max_tokens) return error.TooLong;
        len.* += switch (t) {
            .literal => |s| s.len,
            .year4 => 4,
            .year2, .month, .day => 2,
            .counter => |n| n,
        };
        if (len.* > max_len) return error.TooLong;
        p.tokens_buf[p.tokens_len] = t;
        p.tokens_len += 1;
    }

    pub fn tokens(p: *const Pattern) []const Token {
        return p.tokens_buf[0..p.tokens_len];
    }

    /// The largest counter the pattern can show: 9999 for `{####}`.
    pub fn maxCounter(p: *const Pattern) u64 {
        return std.math.pow(u64, 10, p.counter_digits) - 1;
    }

    /// The period a date's number belongs to: "" (never resets), "2026",
    /// "2026-12" or "2026-12-16" — always the full year, so a two-digit
    /// year in the pattern never merges two centuries' counters.
    /// `InvalidDate` for a date `Date.valid` refuses (also when the pattern
    /// never resets: one rule for every pattern).
    pub fn periodKey(p: *const Pattern, date: Date, buf: *[10]u8) error{InvalidDate}![]const u8 {
        if (!date.valid()) return error.InvalidDate;
        // A valid date has a year of at most 4 digits: "YYYY-MM-DD" fills `buf` exactly.
        return switch (p.reset) {
            .never => "",
            .year => std.mem.print(buf, "{d:0>4}", .{date.year}) catch unreachable,
            .month => std.mem.print(buf, "{d:0>4}-{d:0>2}", .{ date.year, date.month }) catch unreachable,
            .day => std.mem.print(buf, "{d:0>4}-{d:0>2}-{d:0>2}", .{ date.year, date.month, date.day }) catch unreachable,
        };
    }

    pub const FormatError = error{ InvalidDate, CounterExhausted, NoSpaceLeft };

    /// The number for `counter` (1-based) on `date`.
    pub fn format(p: *const Pattern, buf: []u8, date: Date, counter: u64) FormatError![]const u8 {
        if (!date.valid()) return error.InvalidDate;
        if (counter == 0 or counter > p.maxCounter()) return error.CounterExhausted;
        var w: std.Io.Writer = .fixed(buf);
        for (p.tokens()) |t| (switch (t) {
            .literal => |s| w.writeAll(s),
            .year4 => w.print("{d:0>4}", .{date.year}),
            .year2 => w.print("{d:0>2}", .{date.year % 100}),
            .month => w.print("{d:0>2}", .{date.month}),
            .day => w.print("{d:0>2}", .{date.day}),
            .counter => |n| w.printInt(counter, 10, .lower, .{ .width = n, .fill = '0' }),
        }) catch return error.NoSpaceLeft;
        return w.buffered();
    }

    pub const Match = struct {
        counter: u64,
        /// What the number shows of its date; null where the pattern has no
        /// such token. A two-digit year is given as written (26).
        year: ?u16 = null,
        month: ?u8 = null,
        day: ?u8 = null,
    };

    /// Reads a number back: its counter and the date parts it shows, or
    /// null when `text` is not one of this pattern's numbers.
    pub fn match(p: *const Pattern, text: []const u8) ?Match {
        if (text.len != p.len) return null;
        var m: Match = .{ .counter = 0 };
        var at: usize = 0;
        for (p.tokens()) |t| switch (t) {
            .literal => |s| {
                if (!std.mem.eql(u8, text[at..][0..s.len], s)) return null;
                at += s.len;
            },
            .year4 => {
                m.year = digits(u16, text[at..][0..4]) orelse return null;
                at += 4;
            },
            .year2 => {
                m.year = digits(u16, text[at..][0..2]) orelse return null;
                at += 2;
            },
            .month => {
                m.month = digits(u8, text[at..][0..2]) orelse return null;
                if (m.month.? < 1 or m.month.? > 12) return null;
                at += 2;
            },
            .day => {
                m.day = digits(u8, text[at..][0..2]) orelse return null;
                if (m.day.? < 1 or m.day.? > 31) return null;
                at += 2;
            },
            .counter => |n| {
                m.counter = digits(u64, text[at..][0..n]) orelse return null;
                if (m.counter == 0) return null;
                at += n;
            },
        };
        return m;
    }
};

fn digits(comptime T: type, s: []const u8) ?T {
    for (s) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(T, s, 10) catch null;
}

/// The digits of a number, for a payment reference: "FV-2026/0123" →
/// "20260123". Null when `buf` is too short.
pub fn digitsOnly(number: []const u8, buf: []u8) ?[]const u8 {
    var n: usize = 0;
    for (number) |c| if (std.ascii.isDigit(c)) {
        if (n == buf.len) return null;
        buf[n] = c;
        n += 1;
    };
    return buf[0..n];
}

/// The counters missing from 1…`last`, given the ones in use in ascending
/// order (duplicates ignored): an audit's gap list. At most `out.len`.
pub fn gaps(used: []const u64, last: u64, out: []u64) []u64 {
    var n: usize = 0;
    var want: u64 = 1;
    var i: usize = 0;
    while (want <= last and n < out.len) {
        while (i < used.len and used[i] < want) i += 1;
        if (i < used.len and used[i] == want) {
            want += 1;
            continue;
        }
        out[n] = want;
        n += 1;
        want += 1;
    }
    return out[0..n];
}

// ── PostgreSQL ────────────────────────────────────────────────────────────────

pub const Mode = enum {
    /// In the caller's transaction: the counter row stays locked until it
    /// commits or rolls back, so a rollback gives the number back and
    /// numbers of one series are handed out one transaction at a time.
    gapless,
    /// Outside any transaction: a number is used up as soon as it is taken
    /// (a rolled-back document leaves a gap); no lock is held.
    sequence,
};

pub const Series = struct {
    /// The series' key in the counter table ("FV", "invoice").
    code: []const u8,
    pattern: Pattern,
    mode: Mode = .gapless,
};

pub const Store = struct {
    /// The counter table: ONE identifier, quoted when used (`a.b` is a
    /// table named "a.b", not table b of schema a; the table is found by
    /// `search_path`). At most about 100 bytes: longer names do not fit the
    /// statement buffers and are `BadTableName` (PostgreSQL cuts identifiers
    /// to 63 bytes anyway).
    table: []const u8 = "numseries_counter",

    pub const Error = pg.conn.CallError || pg.conn.RowsError || Pattern.FormatError || error{
        /// `gapless` outside a transaction: the number would be committed
        /// before the document is.
        NotInTransaction,
        /// `sequence` inside a transaction: it would hold the counter's lock.
        InTransaction,
        /// Inside a transaction an earlier statement made fail: the server
        /// would refuse any statement (25P02) until ROLLBACK.
        TransactionFailed,
        /// The table name cannot be quoted (a NUL byte, an encoding error) or
        /// is too long for the statement buffers.
        BadTableName,
        NoRow,
    };

    /// Creates the counter table if it is missing.
    pub fn ensure(s: Store, c: *Conn) Error!void {
        var buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        w.writeAll("CREATE TABLE IF NOT EXISTS ") catch unreachable;
        c.escapeIdentifier(&w, s.table) catch return error.BadTableName;
        w.writeAll(" (series text NOT NULL, period text NOT NULL, last_value bigint NOT NULL CHECK (last_value > 0), PRIMARY KEY (series, period))") catch return error.BadTableName;
        _ = try c.exec(w.buffered(), .{});
    }

    /// The next number of `series` on `date`, written into `out`.
    /// `gapless` must run inside the transaction that stores the document
    /// (take the number last, just before the INSERT, to hold the lock
    /// briefly); `sequence` outside any transaction. `CounterExhausted`
    /// leaves the counter as it was. `InvalidDate` and `NoSpaceLeft` (`out`
    /// shorter than `series.pattern.len`) are returned before any number is
    /// taken.
    ///
    /// Isolation: under the default READ COMMITTED a second writer of the
    /// same series waits for the first one's transaction and then takes the
    /// next number. Under REPEATABLE READ or SERIALIZABLE it fails instead
    /// with `serialization_failure` (SQLSTATE 40001, "could not serialize
    /// access due to concurrent update") once the first one commits: retry
    /// the whole transaction, as for any such conflict.
    pub fn next(s: Store, c: *Conn, series: Series, date: Date, out: []u8) Error![]const u8 {
        if (!date.valid()) return error.InvalidDate;
        // Checked before the counter moves: a number taken and then not
        // written would be a gap (sequence) or a lost row lock (gapless).
        if (out.len < series.pattern.len) return error.NoSpaceLeft;
        if (c.transactionStatus() == .in_error) return error.TransactionFailed;
        switch (series.mode) {
            .gapless => if (c.transactionStatus() != .in_transaction) return error.NotInTransaction,
            .sequence => if (c.transactionStatus() != .idle) return error.InTransaction,
        }
        var sql_buf: [384]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sql_buf);
        w.writeAll("INSERT INTO ") catch unreachable;
        c.escapeIdentifier(&w, s.table) catch return error.BadTableName;
        w.writeAll(" AS c (series, period, last_value) VALUES ($1, $2, 1) ON CONFLICT (series, period) DO UPDATE SET last_value = c.last_value + 1 WHERE c.last_value < $3::bigint RETURNING last_value") catch return error.BadTableName;
        var key_buf: [10]u8 = undefined;
        const period = try series.pattern.periodKey(date, &key_buf);
        var max_buf: [24]u8 = undefined;
        const max = std.mem.print(&max_buf, "{d}", .{series.pattern.maxCounter()}) catch unreachable;
        var rows = try c.query(w.buffered(), .{ .values = &.{ series.code, period, max } });
        defer rows.deinit();
        var value: ?u64 = null;
        while (try rows.next()) |r| {
            if (value == null) value = std.fmt.parseInt(u64, r.get(0) orelse "", 10) catch return error.NoRow;
        }
        // no row: the conflict's WHERE refused, the counter is at its maximum
        return series.pattern.format(out, date, value orelse return error.CounterExhausted);
    }

    /// The last counter handed out in `date`'s period (0: none yet),
    /// without taking a number or a lock. `InvalidDate` as for `next`.
    pub fn last(s: Store, c: *Conn, series: Series, date: Date) Error!u64 {
        var key_buf: [10]u8 = undefined;
        const period = try series.pattern.periodKey(date, &key_buf);
        var sql_buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sql_buf);
        w.writeAll("SELECT last_value FROM ") catch unreachable;
        c.escapeIdentifier(&w, s.table) catch return error.BadTableName;
        w.writeAll(" WHERE series = $1 AND period = $2") catch return error.BadTableName;
        var rows = try c.query(w.buffered(), .{ .values = &.{ series.code, period } });
        defer rows.deinit();
        var value: u64 = 0;
        // The column is `bigint NOT NULL CHECK (last_value > 0)`: anything
        // else is not our table, and is not read as "no number yet".
        while (try rows.next()) |r| value = std.fmt.parseInt(u64, r.get(0) orelse return error.NoRow, 10) catch return error.NoRow;
        return value;
    }
};

// ── tests ─────────────────────────────────────────────────────────────────────
//
// The counters run against a real server in `tools/interop.zig` (the pinned
// PostgreSQL: rollback gives a number back, concurrent writers end up with
// 1…N and no gap, a full counter refuses, the modes refuse the wrong
// transaction state). These tests cover the patterns.

const testing = std.testing;

test {
    _ = @import("fuzz_test.zig");
    _ = @import("boundary_test.zig");
}

const dec16: Date = .{ .year = 2026, .month = 12, .day = 16 };

test "YYMMDD and a 4-digit daily counter: 10 digits, a valid variabilni symbol" {
    const p = try Pattern.parse("{YY}{MM}{DD}{####}");
    try testing.expectEqual(Reset.day, p.reset);
    try testing.expectEqual(@as(u8, 10), p.len);
    try testing.expectEqual(@as(u64, 9999), p.maxCounter());
    var buf: [32]u8 = undefined;
    try testing.expectEqualStrings("2612160123", try p.format(&buf, dec16, 123));
    try testing.expectEqualStrings("2612169999", try p.format(&buf, dec16, 9999));
    try testing.expectError(error.CounterExhausted, p.format(&buf, dec16, 10000));
    try testing.expectError(error.CounterExhausted, p.format(&buf, dec16, 0));
    var key: [10]u8 = undefined;
    try testing.expectEqualStrings("2026-12-16", try p.periodKey(dec16, &key));
    const m = p.match("2612160123").?;
    try testing.expectEqual(@as(u64, 123), m.counter);
    try testing.expectEqual(@as(?u16, 26), m.year);
    try testing.expectEqual(@as(?u8, 16), m.day);
}

test "other presets and literals" {
    var buf: [32]u8 = undefined;
    var key: [10]u8 = undefined;
    const yearly = try Pattern.parse("{YYYY}{######}");
    try testing.expectEqual(Reset.year, yearly.reset);
    try testing.expectEqualStrings("2026000123", try yearly.format(&buf, dec16, 123));
    try testing.expectEqualStrings("2026", try yearly.periodKey(dec16, &key));
    const lit = try Pattern.parse("FV-{YYYY}/{MM}-{####}");
    try testing.expectEqual(Reset.month, lit.reset);
    const n = try lit.format(&buf, dec16, 7);
    try testing.expectEqualStrings("FV-2026/12-0007", n);
    try testing.expectEqual(@as(usize, lit.len), n.len);
    try testing.expectEqualStrings("2026-12", try lit.periodKey(dec16, &key));
    try testing.expectEqual(@as(u64, 7), lit.match(n).?.counter);
    try testing.expect(lit.match("FV-2026/13-0007") == null); // month 13
    try testing.expect(lit.match("FX-2026/12-0007") == null);
    try testing.expect(lit.match("FV-2026/12-007") == null);
    try testing.expect(lit.match("FV-2026/12-0000") == null);
    var d: [32]u8 = undefined;
    try testing.expectEqualStrings("2026120007", digitsOnly(n, &d).?);
    const never = try Pattern.parse("ORD{#####}");
    try testing.expectEqual(Reset.never, never.reset);
    try testing.expectEqualStrings("", try never.periodKey(dec16, &key));
    try testing.expectEqualStrings("ORD00042", try never.format(&buf, dec16, 42));
    // `{{` is one literal brace
    const brace = try Pattern.parse("{{{##}");
    try testing.expectEqualStrings("{07", try brace.format(&buf, dec16, 7));
    try testing.expectEqual(@as(u64, 7), brace.match("{07").?.counter);
}

test "patterns that would repeat a number, or are not patterns, are refused" {
    try testing.expectError(error.NoCounter, Pattern.parse("{YYYY}"));
    try testing.expectError(error.TwoCounters, Pattern.parse("{##}{##}"));
    try testing.expectError(error.UnknownToken, Pattern.parse("{YYY}{##}"));
    try testing.expectError(error.UnknownToken, Pattern.parse("{}{##}"));
    try testing.expectError(error.UnclosedBrace, Pattern.parse("{##}{YY"));
    try testing.expectError(error.UnknownToken, Pattern.parse("{YY{##}"));
    try testing.expectError(error.CounterTooWide, Pattern.parse("{###################}"));
    try testing.expectError(error.DayWithoutMonth, Pattern.parse("{YYYY}{DD}{##}"));
    try testing.expectError(error.MonthWithoutYear, Pattern.parse("{MM}{##}"));
    try testing.expectError(error.TooLong, Pattern.parse(comptime &@as([39]u8, @splat('x')) ++ "{##}"));
    _ = try Pattern.parse("{##################}"); // 18 digits fit a u64
}

test "dates are checked" {
    const p = try Pattern.parse("{YYYY}{MM}{DD}{####}");
    var buf: [32]u8 = undefined;
    try testing.expectError(error.InvalidDate, p.format(&buf, .{ .year = 2026, .month = 2, .day = 29 }, 1));
    _ = try p.format(&buf, .{ .year = 2028, .month = 2, .day = 29 }, 1);
    try testing.expectError(error.InvalidDate, p.format(&buf, .{ .year = 2026, .month = 13, .day = 1 }, 1));
    try testing.expectError(error.InvalidDate, p.format(&buf, .{ .year = 2026, .month = 4, .day = 31 }, 1));
    try testing.expectError(error.NoSpaceLeft, p.format(buf[0..5], dec16, 1));
}

test "gaps in a series" {
    var out: [8]u64 = undefined;
    try testing.expectEqualSlices(u64, &.{ 2, 5, 6 }, gaps(&.{ 1, 3, 4, 4, 7 }, 7, &out));
    try testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, gaps(&.{}, 3, &out));
    try testing.expectEqualSlices(u64, &.{}, gaps(&.{ 1, 2, 3 }, 3, &out));
    // past `last`: ignored; more gaps than room: the first ones
    try testing.expectEqualSlices(u64, &.{2}, gaps(&.{ 1, 3, 9 }, 3, &out));
    try testing.expectEqual(@as(usize, 2), gaps(&.{}, 100, out[0..2]).len);
}
