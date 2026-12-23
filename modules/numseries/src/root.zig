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

/// Made by `parse`. The fields are not re-checked: a value filled by hand
/// (`len` that does not match the tokens, `counter_digits` over
/// `max_counter_digits`, `tokens_len` over `max_tokens`) makes `match`,
/// `maxCounter` and `mayCollide` panic in a safe build and is undefined
/// behaviour in ReleaseFast.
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
        return p.formatYear(buf, date, date.year, counter);
    }

    /// `format` with the number's year given (`Series.numberYear`: a fiscal
    /// year is not the date's calendar year).
    fn formatYear(p: *const Pattern, buf: []u8, date: Date, year: u16, counter: u64) FormatError![]const u8 {
        if (!date.valid()) return error.InvalidDate;
        if (counter == 0 or counter > p.maxCounter()) return error.CounterExhausted;
        var w: std.Io.Writer = .fixed(buf);
        for (p.tokens()) |t| (switch (t) {
            .literal => |s| w.writeAll(s),
            .year4 => w.print("{d:0>4}", .{year}),
            .year2 => w.print("{d:0>2}", .{year % 100}),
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

/// What one byte of every number of a pattern can be. A range is cut to its
/// leading digit (a month starts with 0 or 1, a day with 0 to 3): the rest of
/// the range (a month of at most 12, a day of at most the month's length, a
/// counter of at least 1) is left out, so the check below can say "may" but
/// never misses a collision.
const Cell = union(enum) {
    lit: u8,
    digit,
    month_lead,
    day_lead,

    fn admits(c: Cell, b: u8) bool {
        return switch (c) {
            .lit => |l| l == b,
            .digit => std.ascii.isDigit(b),
            .month_lead => b == '0' or b == '1',
            .day_lead => b >= '0' and b <= '3',
        };
    }
};

fn cellAt(p: *const Pattern, pos: usize) Cell {
    var at: usize = 0;
    for (p.tokens()) |t| {
        const w: usize = switch (t) {
            .literal => |s| s.len,
            .year4 => 4,
            .year2, .month, .day => 2,
            .counter => |n| n,
        };
        if (pos < at + w) return switch (t) {
            .literal => |s| .{ .lit = s[pos - at] },
            .month => if (pos == at) .month_lead else .digit,
            .day => if (pos == at) .day_lead else .digit,
            else => .digit,
        };
        at += w;
    }
    unreachable; // `pos` is below `p.len`, which the tokens add up to
}

/// Whether two patterns may hand out the same number: every number of a
/// pattern has `len` bytes, and the patterns may collide when each byte
/// position admits a byte both allow (a literal against a literal or a
/// digit, a month's or a day's leading digit, any other digit). "May": the
/// ranges of a month (at most 12), a day (at most the month's length) and a
/// counter (at least 1) are not followed beyond their leading digit, so a
/// true answer can be one for numbers no date and counter produce, a false
/// one is certain. The counters of two series are keyed by `(code, period)`;
/// two codes with colliding patterns can hand out one number twice
/// (POHODA warns about this).
pub fn mayCollide(a: *const Pattern, b: *const Pattern) bool {
    if (a.len != b.len) return false;
    for (0..a.len) |pos| {
        const ca = cellAt(a, pos);
        const cb = cellAt(b, pos);
        var common = false;
        for (0..256) |byte| {
            if (ca.admits(@intCast(byte)) and cb.admits(@intCast(byte))) {
                common = true;
                break;
            }
        }
        if (!common) return false;
    }
    return true;
}

/// The first two series of the list, under different codes, whose patterns
/// `mayCollide`, as their indexes; null when none do. Two series of one code
/// share their counters, so they are not a pair.
pub fn firstCollision(list: []const Series) ?[2]usize {
    for (list, 0..) |x, i| {
        for (list[i + 1 ..], i + 1..) |y, j| {
            if (std.mem.eql(u8, x.code, y.code)) continue;
            if (mayCollide(&x.pattern, &y.pattern)) return .{ i, j };
        }
    }
    return null;
}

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

pub const Month = enum(u4) {
    january = 1,
    february,
    march,
    april,
    may,
    june,
    july,
    august,
    september,
    october,
    november,
    december,
};

/// Which calendar year a fiscal year that spans two carries in `{YYYY}` and `{YY}`.
pub const FiscalLabel = enum {
    /// The year it starts in (Fakturoid: a year starting in October 2026 is 2026 until
    /// September 2027). The default.
    start,
    /// The year it ends in.
    end,
};

pub const Series = struct {
    /// The series' key in the counter table ("FV", "invoice").
    code: []const u8,
    pattern: Pattern,
    mode: Mode = .gapless,
    /// The month the fiscal year starts in; `.january` is the calendar year. The year tokens
    /// and a yearly reset follow the fiscal year; `{MM}` and `{DD}` stay the calendar month and
    /// day, and a monthly or daily reset is unchanged.
    fiscal_start_month: Month = .january,
    fiscal_label: FiscalLabel = .start,

    /// The calendar year the fiscal year of `date` starts in. `InvalidDate` for a date
    /// `Date.valid` refuses, and for the one a fiscal year would put before year 0.
    fn startYear(series: Series, date: Date) error{InvalidDate}!u16 {
        if (!date.valid()) return error.InvalidDate;
        if (date.month >= @backingInt(series.fiscal_start_month)) return date.year;
        if (date.year == 0) return error.InvalidDate;
        return date.year - 1;
    }

    /// The year `{YYYY}` and `{YY}` show for `date`: the calendar year for a series that starts
    /// in January, else the fiscal year's label (`fiscal_label`). `InvalidDate` for an invalid
    /// date and for a label that would pass 9999.
    pub fn numberYear(series: Series, date: Date) error{InvalidDate}!u16 {
        const y = try series.startYear(date);
        if (series.fiscal_start_month == .january or series.fiscal_label == .start) return y;
        if (y == 9999) return error.InvalidDate;
        return y + 1;
    }

    /// `Pattern.periodKey` for this series: a yearly reset of a fiscal year that does not start in
    /// January is keyed "FY2026-04" (the year and month it starts in, whatever the label), so a
    /// series whose start month is changed gets a counter of its own, never one shared with the
    /// calendar year's "2026". A monthly or daily reset is keyed by its calendar date, as before.
    pub fn periodKey(series: Series, date: Date, buf: *[10]u8) error{InvalidDate}![]const u8 {
        if (series.pattern.reset == .year and series.fiscal_start_month != .january) {
            const y = try series.startYear(date);
            return std.mem.print(buf, "FY{d:0>4}-{d:0>2}", .{ y, @backingInt(series.fiscal_start_month) }) catch unreachable;
        }
        return series.pattern.periodKey(date, buf);
    }

    /// `Pattern.format` with the fiscal year in the year tokens.
    pub fn format(series: Series, buf: []u8, date: Date, counter: u64) Pattern.FormatError![]const u8 {
        return series.pattern.formatYear(buf, date, try series.numberYear(date), counter);
    }
};

/// A counter that was taken and is not in use, with the reason recorded for it.
pub const Gap = struct {
    number: u64,
    reason: ?[]const u8,
};

pub const Store = struct {
    /// The counter table: ONE identifier, quoted when used (`a.b` is a
    /// table named "a.b", not table b of schema a; the table is found by
    /// `search_path`). At most about 100 bytes: longer names do not fit the
    /// statement buffers and are `BadTableName` (PostgreSQL cuts identifiers
    /// to 63 bytes anyway).
    table: []const u8 = "numseries_counter",
    /// The table of reasons for explained gaps (`explainGap`); same naming rules as `table`.
    gap_table: []const u8 = "numseries_gap",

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
        /// `adopt`: the number is not one of the series' pattern.
        NotThisSeries,
        /// `adopt`: the number shows other date parts than the date given.
        WrongPeriod,
    };

    /// `explainGap` and `gaps`: the above, plus the refusals of an explanation.
    pub const GapError = Error || error{
        OutOfMemory,
        /// The number is in the caller's list of used numbers: a document has it.
        NumberUsed,
        /// The number is 0, or above the series' counter in the period: it was never taken.
        NotTaken,
        EmptyReason,
    };

    fn requireState(c: *Conn, mode: Mode) Error!void {
        if (c.transactionStatus() == .in_error) return error.TransactionFailed;
        switch (mode) {
            .gapless => if (c.transactionStatus() != .in_transaction) return error.NotInTransaction,
            .sequence => if (c.transactionStatus() != .idle) return error.InTransaction,
        }
    }

    /// Creates the counter table and the table of gap reasons if they are missing (an installation
    /// from before the reasons only needs to call it again: no ALTER, the old table is unchanged).
    pub fn ensure(s: Store, c: *Conn) Error!void {
        var buf: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        w.writeAll("CREATE TABLE IF NOT EXISTS ") catch unreachable;
        c.escapeIdentifier(&w, s.table) catch return error.BadTableName;
        w.writeAll(" (series text NOT NULL, period text NOT NULL, last_value bigint NOT NULL CHECK (last_value > 0), PRIMARY KEY (series, period))") catch return error.BadTableName;
        _ = try c.exec(w.buffered(), .{});
        w = .fixed(&buf);
        w.writeAll("CREATE TABLE IF NOT EXISTS ") catch unreachable;
        c.escapeIdentifier(&w, s.gap_table) catch return error.BadTableName;
        w.writeAll(" (series text NOT NULL, period text NOT NULL, number bigint NOT NULL CHECK (number > 0), reason text NOT NULL CHECK (reason <> ''), PRIMARY KEY (series, period, number))") catch return error.BadTableName;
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
        _ = try series.numberYear(date);
        // Checked before the counter moves: a number taken and then not
        // written would be a gap (sequence) or a lost row lock (gapless).
        if (out.len < series.pattern.len) return error.NoSpaceLeft;
        try requireState(c, series.mode);
        var sql_buf: [384]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sql_buf);
        w.writeAll("INSERT INTO ") catch unreachable;
        c.escapeIdentifier(&w, s.table) catch return error.BadTableName;
        w.writeAll(" AS c (series, period, last_value) VALUES ($1, $2, 1) ON CONFLICT (series, period) DO UPDATE SET last_value = c.last_value + 1 WHERE c.last_value < $3::bigint RETURNING last_value") catch return error.BadTableName;
        var key_buf: [10]u8 = undefined;
        const period = try series.periodKey(date, &key_buf);
        var max_buf: [24]u8 = undefined;
        const max = std.mem.print(&max_buf, "{d}", .{series.pattern.maxCounter()}) catch unreachable;
        var rows = try c.query(w.buffered(), .{ .values = &.{ series.code, period, max } });
        defer rows.deinit();
        var value: ?u64 = null;
        while (try rows.next()) |r| {
            if (value == null) value = std.fmt.parseInt(u64, r.get(0) orelse "", 10) catch return error.NoRow;
        }
        // no row: the conflict's WHERE refused, the counter is at its maximum
        return series.format(out, date, value orelse return error.CounterExhausted);
    }

    /// Moves the counter of `series` in `date`'s period forward to `value`,
    /// for a start value (a series that begins at 1000) or numbers imported
    /// from an old system: the next number is `value + 1`. Only forward:
    /// returns true when the counter moved, false when it already was at
    /// `value` or beyond (nothing changes), and for `value` 0 (a counter
    /// below 1 does not exist). `CounterExhausted` when `value` is more than
    /// the pattern's counter can show. Same transaction rules, errors and
    /// locking as `next` (a gapless series inside the document's
    /// transaction, a sequence outside any).
    pub fn setCounter(s: Store, c: *Conn, series: Series, date: Date, value: u64) Error!bool {
        _ = try series.numberYear(date);
        if (value > series.pattern.maxCounter()) return error.CounterExhausted;
        try requireState(c, series.mode);
        if (value == 0) return false;
        var sql_buf: [384]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sql_buf);
        w.writeAll("INSERT INTO ") catch unreachable;
        c.escapeIdentifier(&w, s.table) catch return error.BadTableName;
        w.writeAll(" AS c (series, period, last_value) VALUES ($1, $2, $3::bigint) ON CONFLICT (series, period) DO UPDATE SET last_value = EXCLUDED.last_value WHERE c.last_value < EXCLUDED.last_value RETURNING last_value") catch return error.BadTableName;
        var key_buf: [10]u8 = undefined;
        const period = try series.periodKey(date, &key_buf);
        var val_buf: [24]u8 = undefined;
        const text = std.mem.print(&val_buf, "{d}", .{value}) catch unreachable;
        var rows = try c.query(w.buffered(), .{ .values = &.{ series.code, period, text } });
        defer rows.deinit();
        var moved = false;
        while (try rows.next()) |_| moved = true;
        return moved;
    }

    /// `setCounter` to the counter of a number the series already issued
    /// elsewhere (an imported document): the number must be one this
    /// pattern writes for `date` (`NotThisSeries` when it does not read
    /// back, `WrongPeriod` when it reads back but shows another date's
    /// digits, since it would raise another period's counter). Returns as
    /// `setCounter` does.
    pub fn adopt(s: Store, c: *Conn, series: Series, date: Date, number: []const u8) Error!bool {
        _ = try series.numberYear(date);
        const m = series.pattern.match(number) orelse return error.NotThisSeries;
        var buf: [max_len]u8 = undefined;
        const again = try series.format(&buf, date, m.counter);
        if (!std.mem.eql(u8, again, number)) return error.WrongPeriod;
        return s.setCounter(c, series, date, m.counter);
    }

    /// The last counter handed out in `date`'s period (0: none yet),
    /// without taking a number or a lock. `InvalidDate` as for `next`.
    pub fn last(s: Store, c: *Conn, series: Series, date: Date) Error!u64 {
        var key_buf: [10]u8 = undefined;
        const period = try series.periodKey(date, &key_buf);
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

    /// Records why the counter `number` of `series` in `date`'s period is not in use (cancelled,
    /// voided, a test): the reason is listed with the gap by `gaps`; a second call replaces it.
    /// `used` is the caller's list of the counters its documents carry (the module keeps no
    /// documents): `NumberUsed` when `number` is in it, `NotTaken` when the counter was never handed
    /// out (0, or above the period's counter as this connection sees it: a number taken in an open or rolled-back transaction counts only while it is visible), `EmptyReason` for "".
    /// Takes no counter lock and no transaction: it may run in the transaction that voids the document.
    pub fn explainGap(s: Store, c: *Conn, series: Series, date: Date, number: u64, reason: []const u8, used: []const u64) GapError!void {
        _ = try series.numberYear(date);
        if (reason.len == 0) return error.EmptyReason;
        if (std.mem.findScalar(u64, used, number) != null) return error.NumberUsed;
        if (number == 0 or number > series.pattern.maxCounter()) return error.NotTaken;
        if (c.transactionStatus() == .in_error) return error.TransactionFailed;
        var sql_buf: [768]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sql_buf);
        w.writeAll("INSERT INTO ") catch unreachable;
        c.escapeIdentifier(&w, s.gap_table) catch return error.BadTableName;
        w.writeAll(" (series, period, number, reason) SELECT $1::text, $2::text, $3::bigint, $4::text WHERE EXISTS (SELECT 1 FROM ") catch return error.BadTableName;
        c.escapeIdentifier(&w, s.table) catch return error.BadTableName;
        w.writeAll(" WHERE series = $1::text AND period = $2::text AND last_value >= $3::bigint) ON CONFLICT (series, period, number) DO UPDATE SET reason = EXCLUDED.reason RETURNING number") catch return error.BadTableName;
        var key_buf: [10]u8 = undefined;
        const period = try series.periodKey(date, &key_buf);
        var num_buf: [24]u8 = undefined;
        const num = std.mem.print(&num_buf, "{d}", .{number}) catch unreachable;
        var rows = try c.query(w.buffered(), .{ .values = &.{ series.code, period, num, reason } });
        defer rows.deinit();
        var written = false;
        while (try rows.next()) |_| written = true;
        if (!written) return error.NotTaken;
    }

    /// The gaps of `series` in `date`'s period: the counters up to the period's counter that are not
    /// in `used` (the caller's counters in ascending order, as for the free function `gaps`), at
    /// most `max_gaps` of them, ascending, each with the reason `explainGap` recorded (null:
    /// unexplained). The slice and the reasons are allocated from `arena`.
    pub fn gaps(s: Store, c: *Conn, arena: std.mem.Allocator, series: Series, date: Date, used: []const u64, max_gaps: usize) GapError![]Gap {
        const top = try s.last(c, series, date);
        var list: std.ArrayList(Gap) = .empty;
        var i: usize = 0;
        var want: u64 = 1;
        while (want <= top and list.items.len < max_gaps) : (want += 1) {
            while (i < used.len and used[i] < want) i += 1;
            if (i < used.len and used[i] == want) continue;
            try list.append(arena, .{ .number = want, .reason = null });
        }
        if (list.items.len == 0) return list.items;
        var sql_buf: [384]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sql_buf);
        w.writeAll("SELECT number, reason FROM ") catch unreachable;
        c.escapeIdentifier(&w, s.gap_table) catch return error.BadTableName;
        w.writeAll(" WHERE series = $1 AND period = $2 AND number BETWEEN $3::bigint AND $4::bigint ORDER BY number") catch return error.BadTableName;
        var key_buf: [10]u8 = undefined;
        const period = try series.periodKey(date, &key_buf);
        var lo_buf: [24]u8 = undefined;
        var hi_buf: [24]u8 = undefined;
        const lo = std.mem.print(&lo_buf, "{d}", .{list.items[0].number}) catch unreachable;
        const hi = std.mem.print(&hi_buf, "{d}", .{list.items[list.items.len - 1].number}) catch unreachable;
        var rows = try c.query(w.buffered(), .{ .values = &.{ series.code, period, lo, hi } });
        defer rows.deinit();
        var at: usize = 0;
        while (try rows.next()) |r| {
            const n = std.fmt.parseInt(u64, r.get(0) orelse return error.NoRow, 10) catch return error.NoRow;
            while (at < list.items.len and list.items[at].number < n) at += 1;
            if (at == list.items.len) break;
            if (list.items[at].number == n) list.items[at].reason = try arena.dupe(u8, r.get(1) orelse return error.NoRow);
        }
        return list.items;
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

fn collides(a: []const u8, b: []const u8) !bool {
    const pa = try Pattern.parse(a);
    const pb = try Pattern.parse(b);
    const ab = mayCollide(&pa, &pb);
    // symmetric
    try testing.expectEqual(ab, mayCollide(&pb, &pa));
    return ab;
}

test "mayCollide: same shape, a literal that differs, a different length" {
    try testing.expect(try collides("{YY}{MM}{DD}{####}", "{YY}{MM}{DD}{####}"));
    // an equal-length shape of other tokens: 8 digit-ish bytes against 8
    try testing.expect(try collides("{YY}{MM}{####}", "{YYYY}{####}"));
    try testing.expect(try collides("FV{####}", "FV{####}"));
    // the prefix decides: 'V' against 'A'
    try testing.expect(!try collides("FV{####}", "FA{####}"));
    // a different length: a number of one cannot be one of the other
    try testing.expect(!try collides("FV{####}", "FV{#####}"));
    try testing.expect(!try collides("FV{####}", "{####}"));
    // a literal digit against a digit field; a letter against it
    try testing.expect(try collides("2026{####}", "{YYYY}{####}"));
    try testing.expect(!try collides("A026{####}", "{YYYY}{####}"));
    // a letter against a digit field, in the first place and in the last
    try testing.expect(!try collides("x{###}", "{YY}{##}"));
    try testing.expect(!try collides("FV{####}", "FV{###}x"));
    // a literal byte of any value, the highest too
    try testing.expect(try collides("\xff{#}", "\xff{#}"));
    try testing.expect(!try collides("\xff{#}", "\xfe{#}"));
}

test "mayCollide: the leading digit of a month and of a day" {
    // a month starts with 0 or 1, a day with 0 to 3 (the rest of the range is not followed)
    try testing.expect(!try collides("{YYYY}5{##}", "{YYYY}{MM}{#}"));
    try testing.expect(try collides("{YYYY}1{##}", "{YYYY}{MM}{#}"));
    try testing.expect(try collides("{YYYY}0{##}", "{YYYY}{MM}{#}"));
    try testing.expect(!try collides("{YYYY}2{##}", "{YYYY}{MM}{#}"));
    try testing.expect(!try collides("{YYYY}{MM}4{##}", "{YYYY}{MM}{DD}{#}"));
    try testing.expect(try collides("{YYYY}{MM}3{##}", "{YYYY}{MM}{DD}{#}"));
    try testing.expect(try collides("{YYYY}{MM}0{##}", "{YYYY}{MM}{DD}{#}"));
    // the second digit of a month or a day is any digit
    try testing.expect(try collides("{YYYY}{MM}{DD}{#}", "{YYYY}{#####}"));
    // ... and a literal there is checked too
    try testing.expect(!try collides("{YYYY}{MM}{DD}{#}", "{YYYY}{MM}x9{#}"));
}

test "firstCollision: the first pair of different codes; one code is one counter" {
    const fv: Series = .{ .code = "FV", .pattern = try .parse("{YY}{MM}{####}") };
    const fa: Series = .{ .code = "FA", .pattern = try .parse("{YY}{MM}{####}") };
    const ob: Series = .{ .code = "OB", .pattern = try .parse("OB{YYYY}{####}") };
    const fv2: Series = .{ .code = "FV", .pattern = try .parse("{YY}{MM}{####}") };
    try testing.expectEqual(@as(?[2]usize, null), firstCollision(&.{}));
    try testing.expectEqual(@as(?[2]usize, null), firstCollision(&.{fv}));
    try testing.expectEqual(@as(?[2]usize, null), firstCollision(&.{ fv, ob }));
    try testing.expectEqual(@as(?[2]usize, .{ 0, 1 }), firstCollision(&.{ fv, fa }));
    try testing.expectEqual(@as(?[2]usize, .{ 1, 2 }), firstCollision(&.{ ob, fv, fa }));
    // the same code twice shares its counters: not a pair
    try testing.expectEqual(@as(?[2]usize, null), firstCollision(&.{ fv, fv2 }));
    try testing.expectEqual(@as(?[2]usize, .{ 0, 3 }), firstCollision(&.{ fv, fv2, ob, fa }));
}

test "Store: an invalid date is refused before the connection is touched" {
    // the connection is never used: every refusal below happens before the first statement
    const c: *Conn = undefined;
    const series: Series = .{ .code = "X", .pattern = try .parse("{YYYY}{####}") };
    const bad: Date = .{ .year = 2026, .month = 2, .day = 30 };
    const store: Store = .{};
    try testing.expectError(error.InvalidDate, store.setCounter(c, series, bad, 5));
    try testing.expectError(error.InvalidDate, store.setCounter(c, series, bad, 0));
    // a number that does not read back is still the date's fault first
    try testing.expectError(error.InvalidDate, store.adopt(c, series, bad, "not a number"));
    try testing.expectError(error.InvalidDate, store.adopt(c, series, bad, "20260005"));
    // a number that is not the pattern's, on a valid date
    try testing.expectError(error.NotThisSeries, store.adopt(c, series, dec16, "not a number"));
    try testing.expectError(error.NotThisSeries, store.adopt(c, series, dec16, "20260000"));
    // a counter beyond the width: refused before any statement
    try testing.expectError(error.CounterExhausted, store.setCounter(c, series, dec16, 10000));
    // digits of another year
    try testing.expectError(error.WrongPeriod, store.adopt(c, series, dec16, "20250005"));
}

test "fiscal year: the year follows the start month, the month stays the calendar month" {
    var buf: [32]u8 = undefined;
    var key: [10]u8 = undefined;
    const yearly = try Pattern.parse("{YYYY}-{####}");
    const apr: Series = .{ .code = "F", .pattern = yearly, .fiscal_start_month = .april };
    // the last day before the start belongs to the year that began the spring before
    try testing.expectEqualStrings("2025-0007", try apr.format(&buf, .{ .year = 2026, .month = 3, .day = 31 }, 7));
    try testing.expectEqualStrings("2026-0007", try apr.format(&buf, .{ .year = 2026, .month = 4, .day = 1 }, 7));
    try testing.expectEqualStrings("2026-0007", try apr.format(&buf, .{ .year = 2027, .month = 3, .day = 31 }, 7));
    try testing.expectEqualStrings("FY2025-04", try apr.periodKey(.{ .year = 2026, .month = 3, .day = 31 }, &key));
    try testing.expectEqualStrings("FY2026-04", try apr.periodKey(.{ .year = 2026, .month = 12, .day = 31 }, &key));
    // the label can be the year it ends in; the period key stays the start's
    const apr_end: Series = .{ .code = "F", .pattern = yearly, .fiscal_start_month = .april, .fiscal_label = .end };
    try testing.expectEqualStrings("2026-0007", try apr_end.format(&buf, .{ .year = 2026, .month = 3, .day = 31 }, 7));
    try testing.expectEqualStrings("2027-0007", try apr_end.format(&buf, .{ .year = 2026, .month = 4, .day = 1 }, 7));
    try testing.expectEqualStrings("FY2026-04", try apr_end.periodKey(.{ .year = 2026, .month = 4, .day = 1 }, &key));
    // a two-digit year follows too
    const yy: Series = .{ .code = "F", .pattern = try .parse("{YY}/{###}"), .fiscal_start_month = .october };
    try testing.expectEqualStrings("26/001", try yy.format(&buf, .{ .year = 2027, .month = 9, .day = 30 }, 1));
    try testing.expectEqualStrings("27/001", try yy.format(&buf, .{ .year = 2027, .month = 10, .day = 1 }, 1));
    // January is the calendar year, whatever the label, and the key is the plain year
    const jan_end: Series = .{ .code = "F", .pattern = yearly, .fiscal_label = .end };
    try testing.expectEqualStrings("2026-0007", try jan_end.format(&buf, .{ .year = 2026, .month = 1, .day = 1 }, 7));
    try testing.expectEqualStrings("2026", try jan_end.periodKey(.{ .year = 2026, .month = 12, .day = 31 }, &key));
    // a series that starts in December: December opens the year
    const dec: Series = .{ .code = "F", .pattern = yearly, .fiscal_start_month = .december };
    try testing.expectEqualStrings("2025-0001", try dec.format(&buf, .{ .year = 2026, .month = 11, .day = 30 }, 1));
    try testing.expectEqualStrings("2026-0001", try dec.format(&buf, .{ .year = 2026, .month = 12, .day = 1 }, 1));
}

test "fiscal year: a month or day token is the calendar one, a monthly or daily reset is unchanged" {
    var buf: [32]u8 = undefined;
    var key: [10]u8 = undefined;
    const monthly: Series = .{ .code = "M", .pattern = try .parse("{YYYY}{MM}{###}"), .fiscal_start_month = .april };
    try testing.expectEqualStrings("202503001", try monthly.format(&buf, .{ .year = 2026, .month = 3, .day = 9 }, 1));
    try testing.expectEqualStrings("202604001", try monthly.format(&buf, .{ .year = 2026, .month = 4, .day = 9 }, 1));
    try testing.expectEqualStrings("2026-03", try monthly.periodKey(.{ .year = 2026, .month = 3, .day = 9 }, &key));
    const daily: Series = .{ .code = "D", .pattern = try .parse("{YY}{MM}{DD}{###}"), .fiscal_start_month = .april };
    try testing.expectEqualStrings("250309001", try daily.format(&buf, .{ .year = 2026, .month = 3, .day = 9 }, 1));
    try testing.expectEqualStrings("2026-03-09", try daily.periodKey(.{ .year = 2026, .month = 3, .day = 9 }, &key));
    // a series that never resets has no year in its key
    const never: Series = .{ .code = "N", .pattern = try .parse("N{###}"), .fiscal_start_month = .april };
    try testing.expectEqualStrings("", try never.periodKey(dec16, &key));
}

test "fiscal year: a leap day, and the ends of the year range" {
    var buf: [32]u8 = undefined;
    var key: [10]u8 = undefined;
    const mar: Series = .{ .code = "F", .pattern = try .parse("{YYYY}/{##}"), .fiscal_start_month = .march };
    // 2028-02-29 exists in the calendar, its fiscal year (labelled 2027) has no such day: no date is rebuilt
    const leap: Date = .{ .year = 2028, .month = 2, .day = 29 };
    try testing.expectEqualStrings("2027/01", try mar.format(&buf, leap, 1));
    try testing.expectEqualStrings("FY2027-03", try mar.periodKey(leap, &key));
    try testing.expectEqualStrings("2028/01", try mar.format(&buf, .{ .year = 2028, .month = 3, .day = 1 }, 1));
    const mar_end: Series = .{ .code = "F", .pattern = mar.pattern, .fiscal_start_month = .march, .fiscal_label = .end };
    try testing.expectEqual(@as(u16, 2028), try mar_end.numberYear(leap));
    // an invalid date; year 0 before the start has no fiscal year; 9999 after it has no label "10000"
    try testing.expectError(error.InvalidDate, mar.numberYear(.{ .year = 2026, .month = 2, .day = 29 }));
    try testing.expectError(error.InvalidDate, mar.numberYear(.{ .year = 0, .month = 1, .day = 1 }));
    try testing.expectEqual(@as(u16, 0), try mar.numberYear(.{ .year = 0, .month = 3, .day = 1 }));
    try testing.expectEqual(@as(u16, 9998), try mar.numberYear(.{ .year = 9999, .month = 2, .day = 1 }));
    try testing.expectEqual(@as(u16, 9999), try mar.numberYear(.{ .year = 9999, .month = 12, .day = 31 }));
    try testing.expectError(error.InvalidDate, mar_end.numberYear(.{ .year = 9999, .month = 3, .day = 1 }));
    try testing.expectEqual(@as(u16, 9999), try mar_end.numberYear(.{ .year = 9999, .month = 2, .day = 1 }));
    try testing.expectEqual(@as(u16, 0), try mar.numberYear(.{ .year = 1, .month = 1, .day = 1 }));
    try testing.expectError(error.InvalidDate, mar.format(&buf, .{ .year = 0, .month = 1, .day = 1 }, 1));
    try testing.expectError(error.InvalidDate, mar.periodKey(.{ .year = 0, .month = 1, .day = 1 }, &key));
    try testing.expectError(error.InvalidDate, mar_end.format(&buf, .{ .year = 9999, .month = 12, .day = 31 }, 1));
}

test "Store: gap explanations are refused before the connection is touched" {
    const c: *Conn = undefined;
    const series: Series = .{ .code = "X", .pattern = try .parse("{YYYY}{####}") };
    const store: Store = .{};
    const bad: Date = .{ .year = 2026, .month = 2, .day = 30 };
    try testing.expectError(error.InvalidDate, store.explainGap(c, series, bad, 3, "test", &.{}));
    try testing.expectError(error.EmptyReason, store.explainGap(c, series, dec16, 3, "", &.{}));
    try testing.expectError(error.NumberUsed, store.explainGap(c, series, dec16, 3, "test", &.{ 1, 3, 4 }));
    try testing.expectError(error.NotTaken, store.explainGap(c, series, dec16, 0, "test", &.{}));
    try testing.expectError(error.NotTaken, store.explainGap(c, series, dec16, 10000, "test", &.{}));
    // the date is checked before the value and before the connection, for a fiscal label too
    try testing.expectError(error.InvalidDate, store.setCounter(c, series, bad, 10000));
    const over: Date = .{ .year = 9999, .month = 3, .day = 1 };
    const late_end: Series = .{ .code = "X", .pattern = series.pattern, .fiscal_start_month = .march, .fiscal_label = .end };
    try testing.expectError(error.InvalidDate, store.setCounter(c, late_end, over, 5));
    try testing.expectError(error.InvalidDate, store.adopt(c, late_end, over, "not a number"));
    try testing.expectError(error.InvalidDate, store.adopt(c, late_end, over, "99990005"));
    // a fiscal label past 9999 is the date's fault, before the connection
    const late: Series = .{ .code = "X", .pattern = series.pattern, .fiscal_start_month = .march, .fiscal_label = .end };
    try testing.expectError(error.InvalidDate, store.explainGap(c, late, .{ .year = 9999, .month = 3, .day = 1 }, 3, "test", &.{}));
}
