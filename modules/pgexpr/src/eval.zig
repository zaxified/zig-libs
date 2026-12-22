// SPDX-License-Identifier: MIT

//! Values: reading PostgreSQL's text of them, computing, printing them back.

const std = @import("std");
const Allocator = std.mem.Allocator;
const BigDecimal = @import("decimal").BigDecimal;
const datefmt = @import("datefmt");
const unitext = @import("unitext");
const ast = @import("ast.zig");
const datetime = @import("datetime.zig");
const format = @import("format.zig");
const are = @import("are.zig");
const jsonb = @import("jsonb.zig");
const array = @import("array.zig");
const Node = ast.Node;
const Type = ast.Type;
const Value = ast.Value;

pub const Error = error{
    /// SQLSTATE 22012.
    DivisionByZero,
    /// A number outside its type or a date outside the calendar: 22003, 22008.
    OutOfRange,
    /// A text that is no value of the type it is converted to: 22P02, 22007; and
    /// 22P05, a `\u0000` escape in a `jsonb` (or in a `json` its accessors read).
    InvalidText,
    /// A LIKE pattern that ends with its escape character, an escape of
    /// `SIMILAR` longer than one character: 22025.
    InvalidPattern,
    /// A negative length of `substr`: 22011.
    NegativeLength,
    /// A value this module has no form for (`NaN`, `infinity`, a date typed
    /// other than `yyyy-mm-dd`), or what the caller did not give: `CURRENT_DATE`
    /// without `Row.today` (or `now` and `time_zone`), `now()` without
    /// `Row.now`, a time zone the session's would decide without `Row.time_zone`.
    /// Ask the server.
    Unsupported,
    OutOfMemory,
};

/// What an expression is computed over.
pub const Row = struct {
    /// Per column of `compile`'s list: the value in PostgreSQL's text form
    /// (as a query returns it), null for NULL. A column past its end is
    /// `Unsupported`.
    values: []const ?[]const u8,
    /// `CURRENT_DATE`, in days since 1970-01-01. Without it, the day of
    /// `now` in `time_zone`.
    today: ?i64 = null,
    /// `now()` and `CURRENT_TIMESTAMP`: the start of the transaction, in
    /// microseconds since 1970-01-01 00:00 UTC.
    now: ?i64 = null,
    /// The session's `TimeZone` (`tz.find("Europe/Prague")`): what a
    /// `timestamp with time zone` reads and prints in. `tz.zones` begin in
    /// 1970; for older instants give a zone of `tz.full`.
    time_zone: ?*const datetime.Zone = null,
};

fn dtErr(e: datetime.Error) Error {
    return switch (e) {
        error.OutOfRange => error.OutOfRange,
        error.InvalidText => error.InvalidText,
        error.Unsupported, error.NeedsZone => error.Unsupported,
    };
}

fn zoneOf(row: Row) Error!*const datetime.Zone {
    return row.time_zone orelse error.Unsupported;
}

/// The dates of PostgreSQL: 4714-11-24 BC to 5874897-12-31.
const day_min = datefmt.ymdToEpochDay(-4713, 11, 24);
const day_max = datefmt.ymdToEpochDay(5874897, 12, 31);

/// PostgreSQL's smallest number of significant digits of a quotient, and the
/// most digits after the point it shows.
const min_sig_digits = 16;
const max_display_scale = 1000;
/// Digits a `numeric` has at most before and after its point: the limits of
/// `round` and `trunc` (PostgreSQL 17; 16 and older stop at 2000 digits).
const max_digits = 131072;
const max_scale = 16383;

const blanks = " \t\r\n\x0b\x0c";

/// The most bytes a function builds that can make a text longer than the one
/// it was given (`repeat`, `lpad`, `rpad`, `replace`, `regexp_replace`,
/// `overlay`, `like_escape`, `similar_to_escape`, the separators of
/// `array_to_string`, an array written as text); past it they are
/// `Unsupported` (the server's limit is 1 GB, then its 54000).
pub const max_built_text = 1 << 20;
/// The largest `factorial` computed (2,568 digits); above it up to the server's
/// 32,177 it is `Unsupported`.
pub const max_factorial = 1000;

// ---- text to value ---------------------------------------------------------

/// The value of type `t` PostgreSQL's input function reads from `s`;
/// `zone` is the session's, for a `timestamptz` written without an offset.
pub fn input(a: Allocator, s: []const u8, t: Type, zone: ?*const datetime.Zone) Error!Value {
    return inputDt(a, s, t, zone) catch |e| switch (e) {
        error.NeedsZone => error.Unsupported,
        else => |x| x,
    };
}

/// `input`, telling apart a `timestamptz` that only lacks the zone.
pub fn inputDt(a: Allocator, s: []const u8, t: Type, zone: ?*const datetime.Zone) (Error || error{NeedsZone})!Value {
    const x = std.mem.trim(u8, s, blanks);
    switch (t) {
        .timestamp => return .{ .timestamp = datetime.timestamp(x) catch |e| return dtErr(e) },
        .timestamptz => return .{ .timestamptz = datetime.timestamptz(x, zone) catch |e| return if (e == error.NeedsZone) error.NeedsZone else dtErr(e) },
        .time => return .{ .time = datetime.time(x) catch |e| return dtErr(e) },
        .interval => {
            // the server refuses blanks round an ISO 8601 interval, which the trim above cannot show
            if (x.len > 0 and x[0] == 'P' and x.len != s.len) return error.Unsupported;
            return .{ .interval = datetime.interval(x) catch |e| return dtErr(e) };
        },
        else => if (t.elem()) |e| return .{ .array = try array.parse(a, s, e, zone) } else return inputPlain(a, s, t),
    }
}

fn inputPlain(a: Allocator, s: []const u8, t: Type) Error!Value {
    switch (t) {
        .text => return .{ .text = s },
        .bool => return .{ .bool = try inputBool(std.mem.trim(u8, s, blanks)) },
        .int2, .int4, .int8 => {
            const x = std.mem.trim(u8, s, blanks);
            // 0x1F and 1_000 are numbers to PostgreSQL 16 and later
            for (x, 0..) |c, i| if (!std.ascii.isDigit(c) and !(i == 0 and (c == '-' or c == '+')))
                return if (c == '_' or std.ascii.isAlphabetic(c)) unusual(x) else error.InvalidText;
            const n = std.fmt.parseInt(i64, x, 10) catch |e| return switch (e) {
                error.Overflow => error.OutOfRange,
                error.InvalidCharacter => error.InvalidText,
            };
            return .{ .int = try inRange(n, t) };
        },
        .numeric => {
            const x = std.mem.trim(u8, s, blanks);
            for (x) |c| if (!std.ascii.isDigit(c) and std.mem.findScalar(u8, "+-.eE", c) == null) return unusual(x);
            return .{ .numeric = try inputNumeric(a, x) };
        },
        .date => return .{ .date = try inputDate(std.mem.trim(u8, s, blanks)) },
        .jsonb => return .{ .jsonb = jsonb.parse(a, s, jsonNumber) catch |e| return jsonErr(e) },
        .json => {
            jsonb.validate(a, s) catch |e| return jsonErr(e);
            return .{ .json = s };
        },
        .timestamp, .timestamptz, .time, .interval => unreachable,
        .bool_array, .int2_array, .int4_array, .int8_array, .numeric_array, .text_array, .varchar_array, .date_array, .timestamp_array, .timestamptz_array, .time_array, .interval_array, .jsonb_array => unreachable,
        .other => return error.Unsupported,
    }
}

/// Text with letters or `_` in a number: PostgreSQL knows a few such forms.
fn unusual(x: []const u8) Error {
    const t = std.mem.trimStart(u8, x, "+-");
    for ([_][]const u8{ "nan", "inf", "infinity" }) |w| if (std.ascii.eqlIgnoreCase(t, w)) return error.Unsupported;
    if (t.len > 1 and std.ascii.isDigit(t[0]) and (t[0] == '0' or std.mem.findScalar(u8, t, '_') != null)) return error.Unsupported;
    return error.InvalidText;
}

/// `true`, `yes`, `on`, `1` and their opposites, also begun (`t`, `fal`).
fn inputBool(x: []const u8) Error!bool {
    var buf: [5]u8 = undefined;
    if (x.len == 0 or x.len > buf.len) return error.InvalidText;
    const s = std.ascii.lowerString(&buf, x);
    const starts = std.mem.startsWith;
    if (starts(u8, "true", s) or starts(u8, "yes", s) or std.mem.eql(u8, s, "on") or std.mem.eql(u8, s, "1")) return true;
    if (starts(u8, "false", s) or starts(u8, "no", s) or std.mem.eql(u8, s, "of") or std.mem.eql(u8, s, "off") or std.mem.eql(u8, s, "0")) return false;
    return error.InvalidText;
}

/// `numeric_in` of a number of a `jsonb`.
pub fn jsonNumber(a: Allocator, x: []const u8) jsonb.NumberError!BigDecimal {
    return inputNumeric(a, x);
}

fn jsonErr(e: jsonb.Error) Error {
    return switch (e) {
        error.InvalidText => error.InvalidText,
        error.OutOfRange => error.OutOfRange,
        error.Unsupported => error.Unsupported,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn inputNumeric(a: Allocator, x: []const u8) Error!BigDecimal {
    const d = BigDecimal.parse(a, x) catch |e| return switch (e) {
        error.InvalidCharacter => error.InvalidText,
        // more digits than `decimal` reads may still be a number to the server
        error.Overflow => if (x.len > BigDecimal.max_parse_digits) error.Unsupported else error.OutOfRange,
        error.OutOfMemory => error.OutOfMemory,
    };
    // 1e30 has 31 digits and no scale; a scale past PostgreSQL's is no number
    if (d.exponent > 1000 or d.exponent < -16383) return error.Unsupported;
    return if (d.exponent > 0) scaled(a, d, 0, .half_up) else d;
}

/// ISO `yyyy-mm-dd`, also `12026-01-31` and `0044-03-15 BC`: the form every
/// `DateStyle` reads the same way and the server prints under ISO.
fn inputDate(text: []const u8) Error!i64 {
    const bc = std.mem.endsWith(u8, text, " BC");
    return dayInRange(datetime.date(if (bc) text[0 .. text.len - 3] else text, bc) catch |e| return dtErr(e));
}

// ---- value to text ---------------------------------------------------------

/// PostgreSQL's text of a value; null for NULL. A boolean is `t` or `f`, as
/// a query returns it (a cast to text spells it out). A `timestamptz` is
/// printed in `zone`.
pub fn print(a: Allocator, v: Value, zone: ?*const datetime.Zone) Error!?[]const u8 {
    return switch (v) {
        .null => null,
        .bool => |b| if (b) "t" else "f",
        .int => |n| try a.print("{d}", .{n}),
        .text => |s| s,
        .numeric => |d| d.toStringFixed(a, -d.exponent, .half_up) catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Overflow => error.OutOfRange,
        },
        .date => |day| {
            const d = datefmt.epochDayToYmd(day);
            // 0 is the year 1 BC
            const year: u32 = @abs(if (d.year > 0) d.year else d.year - 1);
            return try a.print("{d:0>4}-{d:0>2}-{d:0>2}{s}", .{ year, d.month, d.day, if (d.year > 0) "" else " BC" });
        },
        .timestamp => |t| try datetime.printTimestamp(a, t, null),
        .timestamptz => |t| {
            const z = zone orelse return error.Unsupported;
            const off = datetime.offsetAt(t, z);
            return try datetime.printTimestamp(a, t + off, off);
        },
        .time => |t| try datetime.printTime(a, t),
        .interval => |i| try datetime.printInterval(a, i),
        .jsonb => |j| jsonb.print(a, j) catch |e| return jsonErr(e),
        .json => |s| s,
        .array => |x| try array.print(a, x, zone),
    };
}

// ---- computing -------------------------------------------------------------

fn decErr(e: BigDecimal.DivError) Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.Overflow => error.OutOfRange,
        error.DivisionByZero => error.DivisionByZero,
    };
}

fn scaled(a: Allocator, d: BigDecimal, scale: i32, mode: @import("decimal").RoundingMode) Error!BigDecimal {
    return BigDecimal.rescale(a, d, -scale, mode) catch |e| decErr(e);
}

fn inRange(n: i64, t: Type) Error!i64 {
    const ok = switch (t) {
        .int2 => std.math.cast(i16, n) != null,
        .int4 => std.math.cast(i32, n) != null,
        else => true,
    };
    return if (ok) n else error.OutOfRange;
}

fn dayInRange(day: i64) Error!i64 {
    return if (day < day_min or day > day_max) error.OutOfRange else day;
}

/// Refuses a text of `len` bytes built from one of `from`: longer than it and
/// than `max_built_text`. Without it `replace` inside `replace` doubles a text
/// at every level of an expression.
fn grown(len: u64, from: usize) Error!void {
    if (len > max_built_text and len > from) return error.Unsupported;
}

/// The microseconds of a timestamp or a timestamptz.
fn stamp(v: Value) i64 {
    return switch (v) {
        .timestamp, .timestamptz => |t| t,
        else => unreachable,
    };
}

const Ctx = struct {
    a: Allocator,
    row: Row,
    case: ast.CaseMapping,
    /// The values of `shared` nodes computed so far.
    slots: []?Value,

    fn get(c: Ctx, n: *const Node) Error!Value {
        switch (n.op) {
            .constant => |v| {
                if (v == .array and v.array.elem == .numeric) {
                    const x = try c.a.create(array.Array);
                    x.* = v.array.*;
                    const items = try c.a.alloc(Value, x.items.len);
                    for (items, x.items) |*out, e| out.* = c.home(e);
                    x.items = items;
                    return .{ .array = x };
                }
                return c.home(v);
            },
            .column => |i| {
                if (i >= c.row.values.len) return error.Unsupported;
                const s = c.row.values[i] orelse return .null;
                // only a test for null reaches a column of another type
                if (n.type == .other) return .{ .text = s };
                return input(c.a, s, n.type, c.row.time_zone);
            },
            .today => return .{ .date = try dayInRange(c.row.today orelse
                datetime.dayOf(datetime.toLocal(try c.now(), try zoneOf(c.row)))) },
            .clock => |k| {
                const now_ = try c.now();
                if (k == .now) return .{ .timestamptz = now_ };
                const local = datetime.toLocal(now_, try zoneOf(c.row));
                return if (k == .localtimestamp) .{ .timestamp = local } else .{ .time = @mod(local, datetime.usecs_per_day) };
            },
            .cast => |x| return c.cast(try c.get(x.arg), x.arg.type, n.type, x.mod),
            .neg => |x| switch (try c.get(x)) {
                .int => |v| return .{ .int = try inRange(std.math.negate(v) catch return error.OutOfRange, n.type) },
                .numeric => |d| {
                    var r = try d.clone();
                    r.negate();
                    return .{ .numeric = r };
                },
                .interval => |i| return .{ .interval = datetime.negate(i) catch |e| return dtErr(e) },
                else => return .null,
            },
            .not => |x| return switch (try c.get(x)) {
                .bool => |b| .{ .bool = !b },
                else => .null,
            },
            .@"and", .@"or" => |ab| {
                const decides = n.op == .@"or";
                const a = try c.get(ab[0]);
                if (a == .bool and a.bool == decides) return a;
                const b = try c.get(ab[1]);
                if (b == .bool and b.bool == decides) return b;
                return if (a == .null or b == .null) .null else .{ .bool = !decides };
            },
            .cmp => |x| {
                const a = try c.get(x.a);
                const b = try c.get(x.b);
                if (a == .null or b == .null) return .null;
                return .{ .bool = try c.holds(x.op, a, b) };
            },
            .arith => |x| {
                const a = try c.get(x.a);
                const b = try c.get(x.b);
                if (a == .null or b == .null) return .null;
                return c.arith(x.op, a, b, n.type);
            },
            .concat => |ab| {
                const a = try c.get(ab[0]);
                const b = try c.get(ab[1]);
                if (a == .null or b == .null) return .null;
                return .{ .text = try std.mem.concat(c.a, u8, &.{ a.text, b.text }) };
            },
            .is => |x| {
                // whether an array is null, its text says without being read
                if (x.what == .null and x.arg.op == .column and x.arg.type.isArray()) {
                    if (x.arg.op.column >= c.row.values.len) return error.Unsupported;
                    return .{ .bool = (c.row.values[x.arg.op.column] == null) != x.negate };
                }
                const v = try c.get(x.arg);
                const yes = switch (x.what) {
                    .null => v == .null,
                    .true => v == .bool and v.bool,
                    .false => v == .bool and !v.bool,
                };
                return .{ .bool = yes != x.negate };
            },
            .distinct => |x| {
                const a = try c.get(x.a);
                const b = try c.get(x.b);
                const differ = if (a == .null or b == .null) a != .null or b != .null else !try c.equal(a, b);
                return .{ .bool = differ != x.negate };
            },
            .any => |x| {
                const v = try c.get(x.arg);
                // the elements first: an array is computed before it is searched
                const items = try c.a.alloc(Value, x.list.len);
                for (items, x.list) |*out, e| out.* = try c.get(e);
                return c.anyOf(x.op, v, items, x.all);
            },
            .any_array => |x| {
                const v = try c.get(x.arg);
                const list = try c.get(x.array);
                return if (list == .null) .null else c.anyOf(x.op, v, list.array.items, x.all);
            },
            .array => |list| {
                const items = try c.a.alloc(Value, list.len);
                for (items, list) |*out, e| out.* = try c.get(e);
                return .{ .array = try array.fromItems(c.a, n.type.elem().?, items) };
            },
            .like => |x| {
                const s = try c.get(x.arg);
                const p = try c.get(x.pattern);
                if (s == .null or p == .null) return .null;
                // the server lowers both, then compares as LIKE does
                if (x.fold) return .{ .bool = try like(try c.mapCase(s.text, .lower), try c.mapCase(p.text, .lower)) != x.negate };
                return .{ .bool = try like(s.text, p.text) != x.negate };
            },
            .regex => |x| {
                const s = try c.get(x.arg);
                const p = try c.get(x.pattern);
                const f: Value = if (x.flags) |fl| try c.get(fl) else .{ .text = "" };
                if (s == .null or p == .null or f == .null) return .null;
                const prog = x.prog orelse try c.compileRe(p.text, if (x.flags != null) f.text else null, x.icase, .match);
                try prog.check(s.text, c.case);
                return .{ .bool = prog.re.isMatch(s.text) != x.negate };
            },
            .case => |x| {
                for (x.whens) |w| {
                    const v = try c.get(w.cond);
                    if (v == .bool and v.bool) return c.get(w.then);
                }
                return if (x.default) |d| c.get(d) else .null;
            },
            .call => |x| return switch (x.func) {
                .regexp_substring, .similar_substring, .regexp_count, .regexp_instr, .regexp_substr, .regexp_replace, .regexp_replace_at => c.regexpCall(x.func, x.args, x.prog, x.similar),
                .is_json => c.isJson(x.args[0], x.json),
                .json_path, .json_path_text, .jsonb_exists_any, .jsonb_exists_all => c.jsonList(x.func, x.args),
                .array_get => c.arrayGet(x.args),
                .array_position => c.arrayPosition(x.args),
                .array_to_string => c.arrayToString(x.args),
                else => c.call(x.func, x.args, x.field, x.unit),
            },
            .shared => |x| {
                if (c.slots[x.slot]) |v| return v;
                const v = try c.get(x.arg);
                c.slots[x.slot] = v;
                return v;
            },
        }
    }

    /// `Row.now` from the server's epoch.
    fn now(c: Ctx) Error!i64 {
        const unix = c.row.now orelse return error.Unsupported;
        return datetime.inRange(std.math.sub(i64, unix, datetime.unix_epoch) catch return error.OutOfRange) catch |e| dtErr(e);
    }

    /// Both of one type, neither null.
    fn order(c: Ctx, a: Value, b: Value) Error!std.math.Order {
        return switch (a) {
            .null => unreachable,
            .bool => |x| std.math.order(@intFromBool(x), @intFromBool(b.bool)),
            .int => |x| std.math.order(x, b.int),
            .numeric => |x| BigDecimal.order(c.a, x, b.numeric) catch |e| decErr(e),
            // only (in)equality is asked of texts: bytes, as under every
            // deterministic collation
            .text => |x| std.mem.order(u8, x, b.text),
            .date => |x| std.math.order(x, b.date),
            .timestamp => |x| std.math.order(x, b.timestamp),
            .timestamptz => |x| std.math.order(x, b.timestamptz),
            .time => |x| std.math.order(x, b.time),
            .interval => |x| std.math.order(x.span(), b.interval.span()),
            // two strings that differ: the database's collation orders them
            .jsonb => |x| switch (jsonb.order(c.a, x, b.jsonb) catch |e| return jsonErr(e)) {
                .lt => .lt,
                .eq => .eq,
                .gt => .gt,
                .collation => error.Unsupported,
            },
            // the server has no comparison of `json`; the parser refuses it
            .json => unreachable,
            .array => |x| c.orderArrays(x, b.array),
        };
    }

    /// `array_cmp`: the elements in storage order (NULL after every value, equal to
    /// NULL), then how many there are, the number of dimensions, their lengths, their
    /// lower bounds.
    fn orderArrays(c: Ctx, x: *const array.Array, y: *const array.Array) Error!std.math.Order {
        for (x.items[0..@min(x.items.len, y.items.len)], y.items[0..@min(x.items.len, y.items.len)]) |p, q| {
            if (p == .null and q == .null) continue;
            if (p == .null) return .gt;
            if (q == .null) return .lt;
            const o = try c.order(p, q);
            if (o != .eq) return o;
        }
        if (x.items.len != y.items.len) return std.math.order(x.items.len, y.items.len);
        if (x.dims.len != y.dims.len) return std.math.order(x.dims.len, y.dims.len);
        const o = std.mem.order(u32, x.dims, y.dims);
        return if (o != .eq) o else std.mem.order(i32, x.lower, y.lower);
    }

    /// `array_eq`: the same dimensions and bounds, and equal elements (two NULLs are).
    fn equalArrays(c: Ctx, x: *const array.Array, y: *const array.Array) Error!bool {
        if (!std.mem.eql(u32, x.dims, y.dims) or !std.mem.eql(i32, x.lower, y.lower)) return false;
        for (x.items, y.items) |p, q| {
            if (p == .null and q == .null) continue;
            if (p == .null or q == .null or !try c.equal(p, q)) return false;
        }
        return true;
    }

    /// `array_contain_compare`: whether every element of `x` (with `all`), or any,
    /// has an equal one in `y`; a NULL has none. Dimensions do not count.
    fn arrayWithin(c: Ctx, x: *const array.Array, y: *const array.Array, all: bool) Error!bool {
        for (x.items) |p| {
            const found = p != .null and for (y.items) |q| {
                if (q != .null and try c.equal(p, q)) break true;
            } else false;
            if (found != all) return !all;
        }
        return all;
    }

    /// `a[i]…`: the subscripts of a null array are not computed.
    fn arrayGet(c: Ctx, args: []const *const Node) Error!Value {
        const x = try c.get(args[0]);
        if (x == .null) return .null;
        var at: [array.max_dims]Value = undefined;
        for (at[0 .. args.len - 1], args[1..]) |*v, n| v.* = try c.get(n);
        for (at[0 .. args.len - 1]) |v| if (v == .null) return .null;
        return x.array.get(at[0 .. args.len - 1]) orelse .null;
    }

    /// `array_position(a, element [, start])`: the subscript of the first element that
    /// is equal, or is null as `element` is.
    fn arrayPosition(c: Ctx, args: []const *const Node) Error!Value {
        const a = try c.get(args[0]);
        const v = try c.get(args[1]);
        const start: Value = if (args.len > 2) try c.get(args[2]) else .{ .int = std.math.minInt(i32) };
        if (a == .null) return .null;
        const x = a.array;
        // the server's 0A000
        if (x.dims.len > 1) return error.Unsupported;
        if (x.items.len == 0) return .null;
        // a null start is an error (22004), but not where the search is over before it is looked at
        if (start == .null) return if (v == .null and !hasNull(x.items)) .null else error.Unsupported;
        for (x.items, 0..) |e, k| {
            const at = x.lower[0] + @as(i64, @intCast(k));
            if (at < start.int) continue;
            if (if (e == .null or v == .null) e == .null and v == .null else try c.equal(v, e)) return .{ .int = at };
        }
        return .null;
    }

    fn hasNull(items: []const Value) bool {
        for (items) |e| if (e == .null) return true;
        return false;
    }

    /// The text of a value that is not NULL. An array doubles its backslashes
    /// and quotes, so an array of an array's text is bounded like a built one.
    fn written(c: Ctx, v: Value) Error![]const u8 {
        const s = (try print(c.a, v, c.row.time_zone)).?;
        if (v == .array) try grown(s.len, 0);
        return s;
    }

    /// `array_to_string(a, delimiter [, null_string])`: the elements in storage order;
    /// a NULL one is left out, or `null_string` when that is not null.
    fn arrayToString(c: Ctx, args: []const *const Node) Error!Value {
        const a = try c.get(args[0]);
        const sep = try c.get(args[1]);
        const missing: Value = if (args.len > 2) try c.get(args[2]) else .null;
        if (a == .null or sep == .null) return .null;
        var out: std.ArrayList(u8) = .empty;
        var first = true;
        // the bytes the separators and `null_string` add to the elements
        var added: usize = 0;
        for (a.array.items) |e| {
            const s = try print(c.a, e, c.row.time_zone) orelse if (missing == .null) continue else missing.text;
            if (e == .null) added += s.len;
            if (!first) {
                added += sep.text.len;
                try out.appendSlice(c.a, sep.text);
            }
            if (added > max_built_text) return error.Unsupported;
            first = false;
            try out.appendSlice(c.a, s);
        }
        return .{ .text = out.items };
    }

    /// `v op ANY (items)`, or `ALL`.
    fn anyOf(c: Ctx, op: ast.Cmp, v: Value, items: []const Value, all: bool) Error!Value {
        if (items.len == 0) return .{ .bool = all };
        if (v == .null) return .null;
        var seen_null = false;
        for (items) |e| {
            if (e == .null) {
                seen_null = true;
                continue;
            }
            if (try c.holds(op, v, e) != all) return .{ .bool = !all };
        }
        return if (seen_null) .null else .{ .bool = all };
    }

    /// A constant's digits stay the tree's; copies of them must come from this
    /// call's memory, not from the arena of `compile`.
    fn home(c: Ctx, v: Value) Value {
        if (v != .numeric) return v;
        var d = v.numeric;
        d.coeff.allocator = c.a;
        return .{ .numeric = d };
    }

    /// Whether two values of one type, neither null, are equal: `jsonb`'s strings
    /// are equal by their bytes, whatever the collation.
    fn equal(c: Ctx, a: Value, b: Value) Error!bool {
        if (a == .jsonb) return (jsonb.order(c.a, a.jsonb, b.jsonb) catch |e| return jsonErr(e)) == .eq;
        if (a == .array) return c.equalArrays(a.array, b.array);
        return try c.order(a, b) == .eq;
    }

    /// `op` of two values, neither null.
    fn holds(c: Ctx, op: ast.Cmp, a: Value, b: Value) Error!bool {
        if (op == .eq or op == .ne) return try c.equal(a, b) == (op == .eq);
        return op.holds(try c.order(a, b));
    }

    fn arith(c: Ctx, op: ast.Arith, a: Value, b: Value, t: Type) Error!Value {
        return c.arithDt(op, a, b, t) catch |e| switch (e) {
            error.NeedsZone => error.Unsupported,
            else => |x| x,
        };
    }

    /// The operands as the parser put them: a point in time or a time of
    /// day first, an interval second (`date + time`: the date first).
    fn arithDt(c: Ctx, op: ast.Arith, a: Value, b: Value, t: Type) (Error || datetime.Error)!Value {
        const day = datetime.usecs_per_day;
        switch (a) {
            .date => |x| switch (b) {
                .date => |y| return .{ .int = x - y },
                .time => |y| return .{ .timestamp = try datetime.inRange(try datetime.dayStart(x) + if (op == .add) y else -y) },
                else => return .{ .date = try dayInRange(if (op == .add) x + b.int else x - b.int) },
            },
            .timestamp => |x| switch (b) {
                .timestamp => |y| return .{ .interval = try datetime.difference(x, y) },
                else => return .{ .timestamp = try datetime.timestampAdd(x, if (op == .add) b.interval else try datetime.negate(b.interval)) },
            },
            .timestamptz => |x| switch (b) {
                .timestamptz => |y| return .{ .interval = try datetime.difference(x, y) },
                else => return .{ .timestamptz = try datetime.timestamptzAdd(x, if (op == .add) b.interval else try datetime.negate(b.interval), c.row.time_zone) },
            },
            .time => |x| switch (b) {
                .time => |y| return .{ .interval = .{ .micros = x - y } },
                else => {
                    // the server adds in 64 bits and wraps past them: its answer is no time of day
                    if (op == .add) _ = std.math.add(i64, x, b.interval.micros) catch return error.Unsupported;
                    return .{ .time = datetime.timeAdd(x, if (op == .add) b.interval.micros else -@rem(b.interval.micros, day)) };
                },
            },
            .interval => |x| switch (op) {
                .mul, .div => {
                    const k = try c.float8(b);
                    if (op == .div and k == 0) return error.DivisionByZero;
                    return .{ .interval = try datetime.intervalScale(x, k, op == .div) };
                },
                else => return .{ .interval = try datetime.intervalAdd(x, if (op == .add) b.interval else try datetime.negate(b.interval)) },
            },
            else => {},
        }
        if (a == .int) {
            const x = a.int;
            const y = b.int;
            if ((op == .div or op == .mod) and y == 0) return error.DivisionByZero;
            const r = switch (op) {
                .add => std.math.add(i64, x, y),
                .sub => std.math.sub(i64, x, y),
                .mul => std.math.mul(i64, x, y),
                // the smallest divided by -1 does not fit
                .div => std.math.divTrunc(i64, x, y),
                .mod => if (y == -1) @as(i64, 0) else @as(error{Overflow}!i64, @rem(x, y)),
            } catch return error.OutOfRange;
            return .{ .int = try inRange(r, t) };
        }
        const x = a.numeric;
        const y = b.numeric;
        return .{ .numeric = try c.bounded(switch (op) {
            .add => BigDecimal.add(c.a, x, y),
            .sub => BigDecimal.sub(c.a, x, y),
            .mul => BigDecimal.mul(c.a, x, y),
            .mod => BigDecimal.remainder(c.a, x, y),
            .div => if (y.isZero()) error.DivisionByZero else BigDecimal.div(c.a, x, y, try quotientScale(c.a, x, y), .half_up),
        } catch |e| return decErr(e)) };
    }

    /// A result no larger than PostgreSQL's `numeric`: digits past the last
    /// place are rounded off, too many before the point are 22003.
    fn bounded(c: Ctx, d: BigDecimal) Error!BigDecimal {
        const r = if (-d.exponent > max_scale) try scaled(c.a, d, max_scale, .half_up) else d;
        // counting digits is slow; max_digits of them have 435 412 bits
        if (r.coeff.toConst().bitCountAbs() < 435_000) return r;
        if (@as(i64, try r.precision(c.a)) + r.exponent > max_digits) return error.OutOfRange;
        return r;
    }

    fn cast(c: Ctx, v: Value, from: Type, to: Type, mod: ast.Mod) Error!Value {
        if (v == .null) return .null;
        // the factor of an interval: `float8` reads the number itself
        if (mod == .float8) return v;
        if (mod == .compared and v != .array) return c.castCompared(v, from, to) catch |e| switch (e) {
            error.OutOfRange => switch (to) {
                // past either end of the range: below or above every timestamp
                .timestamp => .{ .timestamp = datetime.beyond(v) },
                else => .{ .timestamptz = datetime.beyond(v) },
            },
            else => e,
        };
        if (to.elem()) |te| {
            const x = if (v == .array) v.array else (try input(c.a, v.text, to, c.row.time_zone)).array;
            const fe = if (v == .array) from.elem().? else te;
            if (fe == te and mod == .none) return .{ .array = x };
            // each element by the cast of its type
            const out = try c.a.create(array.Array);
            const items = try c.a.alloc(Value, x.items.len);
            for (items, x.items) |*o, e| o.* = try c.cast(e, fe, te, mod);
            out.* = .{ .elem = te, .dims = x.dims, .lower = x.lower, .items = items };
            return .{ .array = out };
        }
        const zone = c.row.time_zone;
        const day = datetime.usecs_per_day;
        const r: Value = if (from == to or (from.isInt() and to.isInt())) v else switch (to) {
            .text => .{ .text = if (v == .bool) (if (v.bool) "true" else "false") else try c.written(v) },
            .numeric => if (v == .int) .{ .numeric = BigDecimal.fromInt(c.a, v.int) catch return error.OutOfMemory } else try input(c.a, v.text, to, zone),
            .int2, .int4, .int8 => switch (v) {
                .numeric => |d| .{ .int = (try scaled(c.a, d, 0, .half_up)).coeff.toInt(i64) catch return error.OutOfRange },
                .bool => |b| .{ .int = @intFromBool(b) },
                else => try input(c.a, v.text, to, zone),
            },
            .bool => if (v == .int) .{ .bool = v.int != 0 } else try input(c.a, v.text, to, zone),
            .date => switch (v) {
                .timestamp => |t| .{ .date = datetime.dayOf(t) },
                .timestamptz => |t| .{ .date = datetime.dayOf(datetime.toLocal(t, try zoneOf(c.row))) },
                else => try input(c.a, v.text, to, zone),
            },
            .timestamp => switch (v) {
                .date => |d| .{ .timestamp = datetime.dayStart(d) catch |e| return dtErr(e) },
                .timestamptz => |t| .{ .timestamp = datetime.inRange(datetime.toLocal(t, try zoneOf(c.row))) catch |e| return dtErr(e) },
                else => try input(c.a, v.text, to, zone),
            },
            .timestamptz => switch (v) {
                .date => |d| .{ .timestamptz = datetime.toUtc(datetime.dayStart(d) catch |e| return dtErr(e), try zoneOf(c.row)) catch |e| return dtErr(e) },
                .timestamp => |t| .{ .timestamptz = datetime.toUtc(t, try zoneOf(c.row)) catch |e| return dtErr(e) },
                else => try input(c.a, v.text, to, zone),
            },
            .time => switch (v) {
                .timestamp => |t| .{ .time = @mod(t, day) },
                .interval => |i| .{ .time = @mod(i.micros, day) },
                .timestamptz => |t| .{ .time = @mod(datetime.toLocal(t, try zoneOf(c.row)), day) },
                else => try input(c.a, v.text, to, zone),
            },
            .interval => switch (v) {
                .time => |t| .{ .interval = .{ .micros = t } },
                else => try input(c.a, v.text, to, zone),
            },
            .jsonb => switch (v) {
                .json => |s| try input(c.a, s, .jsonb, zone),
                else => try input(c.a, v.text, to, zone),
            },
            .json => switch (v) {
                .jsonb => |j| .{ .json = jsonb.print(c.a, j) catch |e| return jsonErr(e) },
                else => try input(c.a, v.text, to, zone),
            },
            .bool_array, .int2_array, .int4_array, .int8_array, .numeric_array, .text_array, .varchar_array, .date_array, .timestamp_array, .timestamptz_array, .time_array, .interval_array, .jsonb_array => unreachable,
            .other => return error.Unsupported,
        };
        switch (mod) {
            .compared, .float8 => unreachable,
            .precision => |p| return switch (r) {
                .timestamp => |t| .{ .timestamp = datetime.roundTimestamp(t, p) catch |e| return dtErr(e) },
                .timestamptz => |t| .{ .timestamptz = datetime.roundTimestamp(t, p) catch |e| return dtErr(e) },
                .time => |t| .{ .time = datetime.round(t, p) },
                .interval => |i| .{ .interval = .{ .months = i.months, .days = i.days, .micros = datetime.round(i.micros, p) } },
                else => unreachable,
            },
            .none => return if (r == .int) .{ .int = try inRange(r.int, to) } else r,
            .length => |n| return .{ .text = prefix(r.text, n) },
            .numeric => |m| {
                // PostgreSQL 15+ (`apply_typmod`): rounded at the scale (a negative one rounds to
                // tens, hundreds…), then no more digits than the precision allows; the result of a
                // negative scale is written with no places. A scale above the precision leaves no
                // digit before the point and `scale - precision` zeros after it.
                const d = try scaled(c.a, r.numeric, m.scale, .half_up);
                if (!d.isZero() and try d.precision(c.a) > m.precision) return error.OutOfRange;
                return .{ .numeric = if (m.scale < 0) try scaled(c.a, d, 0, .half_up) else d };
            },
        }
    }

    fn castCompared(c: Ctx, v: Value, from: Type, to: Type) Error!Value {
        return c.cast(v, from, to, .none);
    }

    /// `lower` or `upper` of the collation's provider.
    fn mapCase(c: Ctx, s: []const u8, to: enum { lower, upper }) Error![]const u8 {
        switch (c.case) {
            .ascii => {
                const out = try c.a.dupe(u8, s);
                for (out) |*x| x.* = if (to == .lower) std.ascii.toLower(x.*) else std.ascii.toUpper(x.*);
                return out;
            },
            .full => return (if (to == .lower) unitext.lower(c.a, s, .{}) else unitext.upper(c.a, s, .{})) catch |e| switch (e) {
                error.OutOfMemory => error.OutOfMemory,
                // a database holds no such text
                error.InvalidUtf8, error.TooLarge => error.Unsupported,
            },
            .simple => {
                // a simple mapping changes a character's length by one byte at most
                const out = try c.a.alloc(u8, s.len * 2);
                var n: usize = 0;
                var i: usize = 0;
                while (i < s.len) {
                    const len = std.unicode.utf8ByteSequenceLength(s[i]) catch return error.Unsupported;
                    if (i + len > s.len) return error.Unsupported;
                    const cp = std.unicode.utf8Decode(s[i..][0..len]) catch return error.Unsupported;
                    const m = if (to == .lower) unitext.toLowerCp(cp) else unitext.toUpperCp(cp);
                    n += std.unicode.utf8Encode(m, out[n..]) catch unreachable;
                    i += len;
                }
                return out[0..n];
            },
        }
    }

    fn call(c: Ctx, f: ast.Func, args: []const *const Node, field: ast.Field, unit: ast.Unit) Error!Value {
        switch (f) {
            .coalesce => {
                for (args) |n| {
                    const v = try c.get(n);
                    if (v != .null) return v;
                }
                return .null;
            },
            .greatest, .least => {
                var best: Value = .null;
                for (args) |n| {
                    const v = try c.get(n);
                    if (v == .null) continue;
                    if (best == .null or try c.order(v, best) == @as(std.math.Order, if (f == .greatest) .gt else .lt)) best = v;
                }
                return best;
            },
            .nullif => {
                const a = try c.get(args[0]);
                const b = try c.get(args[1]);
                if (a == .null or b == .null) return a;
                return if (try c.equal(a, b)) .null else a;
            },
            .concat, .concat_ws => {
                // every value is computed; then each one that is not null by its type's output
                // function, as `concat_internal` does (a boolean is `t`)
                const v = try c.a.alloc(Value, args.len);
                for (v, args) |*out, n| out.* = try c.get(n);
                const sep: []const u8 = if (f == .concat) "" else switch (v[0]) {
                    .null => return .null,
                    else => v[0].text,
                };
                var out: std.ArrayList(u8) = .empty;
                var first = true;
                for (v[@intFromBool(f == .concat_ws)..]) |x| {
                    if (x == .null) continue;
                    if (!first) try out.appendSlice(c.a, sep);
                    first = false;
                    try out.appendSlice(c.a, try c.written(x));
                }
                return .{ .text = out.items };
            },
            .num_nulls, .num_nonnulls => {
                var nulls: i64 = 0;
                for (args) |n| {
                    if (try c.get(n) == .null) nulls += 1;
                }
                return .{ .int = if (f == .num_nulls) nulls else @as(i64, @intCast(args.len)) - nulls };
            },
            .make_date, .make_time, .make_timestamp, .make_timestamptz, .make_interval => return c.make(f, args),
            else => {},
        }
        // the strict ones: every argument computed, then NULL in, NULL out
        var vals: [8]Value = undefined;
        for (vals[0..args.len], args) |*v, n| v.* = try c.get(n);
        for (vals[0..args.len]) |v| if (v == .null) return .null;
        const a = vals[0];
        const b: Value = if (args.len > 1) vals[1] else .null;
        // the third argument of the strict ones with three
        const third: Value = if (args.len > 2) vals[2] else .null;
        switch (f) {
            .coalesce, .greatest, .least, .nullif => unreachable,
            .regexp_substring, .similar_substring, .regexp_count, .regexp_instr, .regexp_substr, .regexp_replace, .regexp_replace_at => unreachable,
            .similar_to_escape => {
                const sim = are.similarEscape(c.a, a.text, if (args.len > 1) b.text else null) catch |e| return regexErr(e);
                try grown(sim.text.len, a.text.len);
                return .{ .text = sim.text };
            },
            .abs => switch (a) {
                .int => |n| return if (n >= 0) a else .{ .int = try inRange(std.math.negate(n) catch return error.OutOfRange, args[0].type) },
                else => {
                    var r = try a.numeric.clone();
                    r.absVal();
                    return .{ .numeric = r };
                },
            },
            .round, .trunc => {
                const places: i32 = if (args.len > 1) @intCast(std.math.clamp(b.int, -max_digits, max_scale)) else 0;
                const r = try scaled(c.a, a.numeric, places, if (f == .round) .half_up else .down);
                // 1234 rounded to hundreds is 1200, without a scale
                return .{ .numeric = if (places < 0) try scaled(c.a, r, 0, .half_up) else r };
            },
            .ceil => return .{ .numeric = try scaled(c.a, a.numeric, 0, .ceiling) },
            .floor => return .{ .numeric = try scaled(c.a, a.numeric, 0, .floor) },
            .length => return .{ .int = @intCast(characters(a.text)) },
            .btrim, .ltrim, .rtrim => return .{ .text = trim(a.text, if (args.len > 1) b.text else " ", f != .rtrim, f != .ltrim) },
            .lower => return .{ .text = try c.mapCase(a.text, .lower) },
            .upper => return .{ .text = try c.mapCase(a.text, .upper) },
            .like_escape => {
                const out = try likeEscape(c.a, a.text, b.text);
                try grown(out.len, a.text.len);
                return .{ .text = out };
            },
            .left, .right => {
                // a negative count: all but so many of the other end
                const len: i64 = @intCast(characters(a.text));
                const n: u64 = @intCast(std.math.clamp(if (b.int < 0) len + b.int else b.int, 0, len));
                if (f == .left) return .{ .text = prefix(a.text, n) };
                return .{ .text = a.text[prefix(a.text, @as(u64, @intCast(len)) - n).len..] };
            },
            .strpos => {
                const at = std.mem.find(u8, a.text, b.text) orelse return .{ .int = 0 };
                return .{ .int = @intCast(characters(a.text[0..at]) + 1) };
            },
            .substr => {
                // characters start .. start + count - 1, counted from 1; before the first is nothing;
                // `to` is never below `from`: a count is not negative
                const start: i64 = b.int;
                const len: i64 = @intCast(characters(a.text));
                const end: i64 = if (args.len > 2) blk: {
                    if (third.int < 0) return error.NegativeLength;
                    break :blk start + third.int;
                } else len + 1;
                const from: u64 = @intCast(std.math.clamp(start, 1, len + 1) - 1);
                const to: u64 = @intCast(std.math.clamp(end, 1, len + 1) - 1);
                const head = prefix(a.text, from).len;
                return .{ .text = a.text[head..][0..prefix(a.text[head..], to - from).len] };
            },
            .replace => {
                if (b.text.len == 0) return a;
                // counted in `u64`: on a 32-bit target the product may not fit `usize`
                const hits: u64 = std.mem.count(u8, a.text, b.text);
                try grown(a.text.len - hits * b.text.len + hits * third.text.len, a.text.len);
                const out = std.mem.replaceOwned(u8, c.a, a.text, b.text, third.text) catch return error.OutOfMemory;
                return .{ .text = out };
            },
            .starts_with => return .{ .bool = std.mem.startsWith(u8, a.text, b.text) },
            .extract => return .{ .numeric = try c.extract(field, a) },
            .date_trunc => return c.dateTrunc(unit, a, if (args.len > 1) b else null),
            .timezone => {
                const w = (switch (a) {
                    .text => |z| datetime.zoneNamed(z),
                    .interval => |i| datetime.zoneInterval(i),
                    else => unreachable,
                }) catch |e| return dtErr(e);
                return switch (b) {
                    .timestamp => |t| .{ .timestamptz = datetime.whereToUtc(w, t) catch |e| return dtErr(e) },
                    .timestamptz => |u| .{ .timestamp = datetime.whereToLocal(w, u) catch |e| return dtErr(e) },
                    else => unreachable,
                };
            },
            .age => return .{ .interval = try c.age(a, b) },
            .justify_days => return .{ .interval = datetime.justify(a.interval, true, false) catch |e| return dtErr(e) },
            .justify_hours => return .{ .interval = datetime.justify(a.interval, false, true) catch |e| return dtErr(e) },
            .justify_interval => return .{ .interval = datetime.justify(a.interval, true, true) catch |e| return dtErr(e) },
            .concat, .concat_ws, .num_nulls, .num_nonnulls => unreachable,
            .lpad, .rpad => return .{ .text = try pad(c.a, a.text, b.int, if (args.len > 2) third.text else " ", f == .lpad) },
            .repeat => {
                // a count below zero is none; the server's limit is 1 GB, the module's `max_built_text`
                if (a.text.len == 0 or b.int <= 0) return .{ .text = "" };
                const wide: u64 = @intCast(b.int);
                if (wide > max_built_text / a.text.len) return error.Unsupported;
                const count: usize = @intCast(wide); // at most `max_built_text`, fits 32 bits
                const out = try c.a.alloc(u8, count * a.text.len);
                for (0..count) |i| @memcpy(out[i * a.text.len ..][0..a.text.len], a.text);
                return .{ .text = out };
            },
            .reverse => {
                const out = try c.a.alloc(u8, a.text.len);
                var i: usize = 0;
                while (i < a.text.len) {
                    const n = charLen(a.text[i..]);
                    @memcpy(out[a.text.len - i - n ..][0..n], a.text[i..][0..n]);
                    i += n;
                }
                return .{ .text = out };
            },
            .split_part => return .{ .text = try splitPart(a.text, b.text, third.int) },
            .translate => return .{ .text = try translate(c.a, a.text, b.text, third.text) },
            .octet_length => return .{ .int = @intCast(a.text.len) },
            .bit_length => return .{ .int = @as(i64, @intCast(a.text.len)) * 8 },
            .ascii => {
                // the code point of the first character; a text that is no UTF-8 is the server's 22021
                if (a.text.len == 0) return .{ .int = 0 };
                const n = std.unicode.utf8ByteSequenceLength(a.text[0]) catch return error.Unsupported;
                if (n > a.text.len) return error.Unsupported;
                return .{ .int = std.unicode.utf8Decode(a.text[0..n]) catch return error.Unsupported };
            },
            .chr => {
                // below 1 (22023, 54000), past U+10FFFF and a surrogate (54000): the server's errors
                const cp = a.int;
                if (cp < 1 or cp > 0x10FFFF or (cp >= 0xD800 and cp <= 0xDFFF)) return error.Unsupported;
                var buf: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(@intCast(cp), &buf) catch unreachable;
                return .{ .text = try c.a.dupe(u8, buf[0..n]) };
            },
            .overlay => {
                // `text_overlay`: the characters before `start`, the new text, the rest after `start + count`
                const start = third.int;
                if (start <= 0) return error.NegativeLength;
                const count: i64 = if (args.len > 3) vals[3].int else @intCast(characters(b.text));
                const after = std.math.cast(i32, start + count) orelse return error.OutOfRange;
                const head = prefix(a.text, @intCast(start - 1));
                const skip = prefix(a.text, @intCast(@max(after, 1) - 1));
                // a count below zero repeats a part of the text
                const rest = a.text[skip.len..];
                try grown(@as(u64, head.len) + b.text.len + rest.len, a.text.len);
                return .{ .text = try std.mem.concat(c.a, u8, &.{ head, b.text, rest }) };
            },
            // a negative value in two's complement of its own width
            .to_hex => return .{ .text = if (args[0].type == .int8)
                try c.a.print("{x}", .{@as(u64, @bitCast(a.int))})
            else
                try c.a.print("{x}", .{@as(u32, @bitCast(@as(i32, @intCast(a.int))))}) },
            .initcap => {
                // the word boundary is the collation's `isalnum`: decided here only within ASCII
                // (the C collation's own rule, `asc_initcap`, takes no other byte for a letter)
                if (c.case != .ascii) for (a.text) |x| if (x >= 0x80) return error.Unsupported;
                const out = try c.a.dupe(u8, a.text);
                var word = false;
                for (out) |*x| {
                    x.* = if (word) std.ascii.toLower(x.*) else std.ascii.toUpper(x.*);
                    word = std.ascii.isAlphanumeric(x.*);
                }
                return .{ .text = out };
            },
            .sign => return .{ .numeric = try fixed(c.a, a.numeric.signum(), 0) },
            // a zero divisor is BigDecimal's DivisionByZero
            .div => return .{ .numeric = try c.bounded(BigDecimal.div(c.a, a.numeric, b.numeric, 0, .down) catch |e| return decErr(e)) },
            .gcd, .lcm => {
                if (a == .int) return .{ .int = try gcdInt(a.int, b.int, f == .lcm, args[0].type) };
                return .{ .numeric = try c.bounded(try gcdNumeric(c.a, a.numeric, b.numeric, f == .lcm)) };
            },
            .scale => return .{ .int = -a.numeric.exponent },
            .min_scale => return .{ .int = try minScale(c.a, a.numeric) },
            .trim_scale => return .{ .numeric = try scaled(c.a, a.numeric, try minScale(c.a, a.numeric), .half_up) },
            .factorial => {
                // PostgreSQL 17: a negative number is 22003, as is one past 32177
                if (a.int < 0 or a.int > 32177) return error.OutOfRange;
                if (a.int > max_factorial) return error.Unsupported;
                var r = BigDecimal.fromInt(c.a, 1) catch return error.OutOfMemory;
                var k: i64 = 2;
                while (k <= a.int) : (k += 1) r = BigDecimal.mul(c.a, r, BigDecimal.fromInt(c.a, k) catch return error.OutOfMemory) catch |e| return decErr(e);
                return .{ .numeric = r };
            },
            .make_date, .make_time, .make_timestamp, .make_timestamptz, .make_interval => unreachable,
            .is_json, .json_path, .json_path_text, .jsonb_exists_any, .jsonb_exists_all => unreachable,
            .array_get, .array_position, .array_to_string => unreachable,
            .array_contains => return .{ .bool = try c.arrayWithin(b.array, a.array, true) },
            .array_contained => return .{ .bool = try c.arrayWithin(a.array, b.array, true) },
            .array_overlaps => return .{ .bool = try c.arrayWithin(a.array, b.array, false) },
            .cardinality => return .{ .int = @intCast(a.array.items.len) },
            .array_ndims => return if (a.array.dims.len == 0) .null else .{ .int = @intCast(a.array.dims.len) },
            .array_dims => return if (a.array.dims.len == 0) .null else .{ .text = try array.dimsText(c.a, a.array) },
            .array_length, .array_lower, .array_upper => {
                const x = a.array;
                // a dimension the array does not have gives null; an empty array has none
                if (b.int <= 0 or b.int > x.dims.len) return .null;
                const d: usize = @intCast(b.int - 1);
                return .{ .int = switch (f) {
                    .array_length => x.dims[d],
                    .array_lower => x.lower[d],
                    else => x.upper(d),
                } };
            },
            .json_get, .json_get_text => {
                const as_text = f == .json_get_text;
                if (a == .json) {
                    const step: jsonb.Step = if (b == .int) .{ .index = b.int } else .{ .key = b.text };
                    const r = jsonb.jsonGet(c.a, a.json, &.{step}, as_text) catch |e| return jsonErr(e);
                    const t = r orelse return .null;
                    return if (as_text) .{ .text = t } else .{ .json = t };
                }
                const j = (if (b == .int) jsonb.element(a.jsonb, b.int) else jsonb.field(a.jsonb, b.text)) orelse return .null;
                return c.jsonResult(j, as_text);
            },
            .jsonb_exists => return .{ .bool = jsonb.exists(a.jsonb, b.text) },
            .jsonb_contains => return .{ .bool = jsonb.contains(c.a, a.jsonb, b.jsonb) catch |e| return jsonErr(e) },
            .jsonb_contained => return .{ .bool = jsonb.contains(c.a, b.jsonb, a.jsonb) catch |e| return jsonErr(e) },
            .jsonb_typeof => return .{ .text = jsonb.typeName(a.jsonb) },
            .json_typeof => return .{ .text = jsonb.jsonTypeName(a.json) },
            .to_char => switch (a) {
                .int => |n| return .{ .text = try format.intToChar(c.a, n, args[0].type == .int8, b.text) },
                .numeric => |d| return .{ .text = try format.numericToChar(c.a, d, b.text) },
                .timestamp => |t| return if (try format.timestampToChar(c.a, t, null, b.text)) |s| .{ .text = s } else .null,
                .timestamptz => |t| {
                    const z = try zoneOf(c.row);
                    const off = datetime.offsetAt(t, z);
                    const zone: format.ZoneInfo = .{ .off = @as(i32, @intCast(@divTrunc(off, datetime.usecs_per_sec))), .abbr = datetime.abbrevAt(t, z) };
                    return if (try format.timestampToChar(c.a, t + off, zone, b.text)) |s| .{ .text = s } else .null;
                },
                .interval => |i| return if (try format.intervalToChar(c.a, i, b.text)) |s| .{ .text = s } else .null,
                else => unreachable,
            },
            .to_date => return .{ .date = try format.toDate(c.a, a.text, b.text) },
            .to_timestamp => return .{ .timestamptz = try format.toTimestamp(c.a, a.text, b.text, c.row.time_zone) },
            .to_number => return if (try format.toNumber(c.a, a.text, b.text)) |d| .{ .numeric = d } else .null,
            .isfinite => return .{ .bool = true },
            .date_bin => {
                const stride = a.interval;
                const bin = datetime.bin(stride, stamp(b), stamp(third)) catch |e| return dtErr(e);
                return if (b == .timestamp) .{ .timestamp = bin } else .{ .timestamptz = bin };
            },
            .date_add, .date_subtract => {
                const iv = if (f == .date_add) b.interval else datetime.negate(b.interval) catch |e| return dtErr(e);
                const r = if (args.len > 2)
                    datetime.timestamptzAddIn(a.timestamptz, iv, datetime.zoneNamed(third.text) catch |e| return dtErr(e))
                else
                    datetime.timestamptzAdd(a.timestamptz, iv, c.row.time_zone);
                return .{ .timestamptz = r catch |e| return dtErr(e) };
            },
            .width_bucket => {
                const count = vals[3].int;
                // the server's 2201G
                if (count <= 0) return error.Unsupported;
                if (args[0].type == .numeric) return .{ .int = try widthBucket(c.a, a.numeric, b.numeric, third.numeric, count) };
                return .{ .int = try widthBucketFloat(try c.real(a), try c.real(b), try c.real(third), count) };
            },
        }
    }

    /// A part of a `jsonb` as `->`/`#>` give it, or as `->>`/`#>>` do: JSON's null is NULL.
    fn jsonResult(c: Ctx, j: *const jsonb.Json, as_text: bool) Error!Value {
        if (!as_text) return .{ .jsonb = j };
        const t = jsonb.asText(c.a, j) catch |e| return jsonErr(e);
        return if (t) |x| .{ .text = x } else .null;
    }

    /// `#>`, `#>>`, `?|`, `?&`: the value, then a `text[]`, whose dimensions do not count.
    fn jsonList(c: Ctx, f: ast.Func, args: []const *const Node) Error!Value {
        const x = try c.get(args[0]);
        const list = try c.get(args[1]);
        if (x == .null or list == .null) return .null;
        const items = try c.a.alloc(?[]const u8, list.array.items.len);
        for (items, list.array.items) |*it, v| it.* = if (v == .null) null else v.text;
        if (f == .jsonb_exists_any or f == .jsonb_exists_all) {
            // a null key is skipped
            const all = f == .jsonb_exists_all;
            for (items) |k| {
                const key = k orelse continue;
                if (jsonb.exists(x.jsonb, key) != all) return .{ .bool = !all };
            }
            return .{ .bool = all };
        }
        // a path with a null element gives null
        for (items) |k| if (k == null) return .null;
        const as_text = f == .json_path_text;
        if (x == .json) {
            const steps = try c.a.alloc(jsonb.Step, items.len);
            for (steps, items) |*st, k| st.* = .{ .any = k.? };
            const r = jsonb.jsonGet(c.a, x.json, steps, as_text) catch |e| return jsonErr(e);
            const t = r orelse return .null;
            return if (as_text) .{ .text = t } else .{ .json = t };
        }
        const j = jsonb.path(x.jsonb, items) orelse return .null;
        return c.jsonResult(j, as_text);
    }

    /// `v IS JSON …`: a text or `json` checked as `json_validate` does, a `jsonb` valid by itself.
    fn isJson(c: Ctx, n: *const Node, t: ast.JsonTest) Error!Value {
        const v = try c.get(n);
        return switch (v) {
            .null => .null,
            .jsonb => |j| .{ .bool = jsonb.isJsonb(j, t.kind) },
            .json => |s| .{ .bool = jsonb.isJson(c.a, s, t.kind, t.unique) catch |e| return jsonErr(e) },
            else => .{ .bool = jsonb.isJson(c.a, v.text, t.kind, t.unique) catch |e| return jsonErr(e) },
        };
    }

    /// `make_date` … `make_interval`: the seconds are converted to a double where
    /// the server converts them, before a null argument is looked at.
    fn make(c: Ctx, f: ast.Func, args: []const *const Node) Error!Value {
        var v: [7]Value = undefined;
        for (v[0..args.len], args) |*out, n| out.* = try c.get(n);
        var secs: f64 = 0;
        const sec_at: usize = switch (f) {
            .make_time => 2,
            .make_interval => 6,
            else => 5,
        };
        if (f != .make_date and v[sec_at] != .null) secs = try c.real(v[sec_at]);
        for (v[0..args.len]) |x| if (x == .null) return .null;
        const n = struct {
            fn at(vs: []const Value, i: usize) i32 {
                return @intCast(vs[i].int);
            }
        }.at;
        const vs = v[0..args.len];
        switch (f) {
            .make_date => return .{ .date = datetime.makeDay(n(vs, 0), n(vs, 1), n(vs, 2)) catch |e| return dtErr(e) },
            .make_time => return .{ .time = datetime.makeTime(n(vs, 0), n(vs, 1), secs) catch |e| return dtErr(e) },
            .make_interval => return .{ .interval = datetime.makeInterval(n(vs, 0), n(vs, 1), n(vs, 2), n(vs, 3), n(vs, 4), n(vs, 5), secs) catch |e| return dtErr(e) },
            else => {
                // the date is read before the time of day
                const day = datetime.makeDay(n(vs, 0), n(vs, 1), n(vs, 2)) catch |e| return dtErr(e);
                const tod = datetime.makeTime(n(vs, 3), n(vs, 4), secs) catch |e| return dtErr(e);
                const t = datetime.makeTimestamp(day, tod) catch |e| return dtErr(e);
                if (f == .make_timestamp) return .{ .timestamp = t };
                const w: datetime.Where = if (args.len > 6)
                    datetime.zoneNamed(v[6].text) catch |e| return dtErr(e)
                else
                    .{ .zone = try zoneOf(c.row) };
                return .{ .timestamptz = datetime.whereToUtc(w, t) catch |e| return dtErr(e) };
            },
        }
    }

    /// A value of the `double precision` form of a function: an integer, or a
    /// number cast to it.
    fn real(c: Ctx, v: Value) Error!f64 {
        return c.float8(v) catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.OutOfRange,
        };
    }

    /// A pattern known only now, compiled as `parse.zig` compiles a literal one.
    fn compileRe(c: Ctx, pattern: []const u8, flags: ?[]const u8, icase: bool, use: are.Use) Error!*const are.Program {
        var f: are.Flags = .{ .icase = icase };
        if (flags) |s| {
            const parsed = are.parseFlags(s) catch |e| return regexErr(e);
            // the server's 22023
            if (parsed.global and use != .replace) return error.Unsupported;
            f = parsed.flags;
        }
        const prog = try c.a.create(are.Program);
        prog.* = are.compile(c.a, pattern, f, c.case, null) catch |e| return regexErr(e);
        are.fitFor(prog, use, null) catch |e| return regexErr(e);
        return prog;
    }

    /// The functions that look for the matches of a pattern; their arguments
    /// as `parse.zig` lays them out (see `ast.Func`), all of them strict.
    fn regexpCall(c: Ctx, f: ast.Func, args: []const *const Node, prog_: ?*const are.Program, similar: ?*const are.SimilarSubstring) Error!Value {
        const v = try c.a.alloc(Value, args.len);
        for (v, args) |*out, n| out.* = try c.get(n);
        if (f == .similar_substring) {
            // `substring(t, similar_to_escape(p, e))`: the pattern is made before the
            // text is asked whether it is null
            if (v[1] == .null or v[2] == .null) return .null;
            const s = similar orelse blk: {
                const sim = are.similarEscape(c.a, v[1].text, v[2].text) catch |e| return regexErr(e);
                if (v[0] == .null) return .null;
                const x = try c.a.create(are.SimilarSubstring);
                x.* = are.SimilarSubstring.init(c.a, sim, c.case, null) catch |e| return regexErr(e);
                break :blk x;
            };
            if (v[0] == .null) return .null;
            return if (try s.run(v[0].text, c.case)) |r| .{ .text = r } else .null;
        }
        for (v) |x| if (x == .null) return .null;
        const text = v[0].text;
        // where the start, the count and the flags stand
        const Layout = struct { start: usize, n: ?usize = null, flags: ?usize = null };
        const l: Layout = switch (f) {
            .regexp_substring => .{ .start = 0 },
            .regexp_count => .{ .start = 2, .flags = 3 },
            .regexp_instr => .{ .start = 2, .n = 3, .flags = 5 },
            .regexp_substr => .{ .start = 2, .n = 3, .flags = 4 },
            .regexp_replace => .{ .start = 3, .flags = 4 },
            else => .{ .start = 3, .n = 4, .flags = 5 },
        };
        const start_at = l.start;
        const n_at = l.n;
        const flags_at = l.flags;
        // the server's 22023: a start before the text, a count below one (zero is all for a replace)
        if (start_at > 0 and v[start_at].int <= 0) return error.Unsupported;
        if (n_at) |i| if (v[i].int < @intFromBool(f != .regexp_replace_at)) return error.Unsupported;
        if (f == .regexp_instr and v[4].int != 0 and v[4].int != 1) return error.Unsupported;
        // a subexpression below 0 (parse.zig takes no other but 0)
        if ((f == .regexp_instr or f == .regexp_substr) and v[v.len - 1].int < 0) return error.Unsupported;
        const use: are.Use = switch (f) {
            .regexp_substring => .substring,
            .regexp_replace, .regexp_replace_at => .replace,
            else => .span,
        };
        const flags: ?[]const u8 = if (flags_at) |i| v[i].text else null;
        const global = if (flags) |s| (are.parseFlags(s) catch |e| return regexErr(e)).global else false;
        const prog = prog_ orelse try c.compileRe(v[1].text, flags, false, use);
        try prog.check(text, c.case);
        // the start in characters, counted from 1: past the end nothing is found
        const skip: u64 = if (start_at > 0) @intCast(v[start_at].int - 1) else 0;
        const head = prefix(text, skip);
        const from = if (skip > characters(head)) text.len + 1 else head.len;
        var w = try are.Walk.init(c.a, prog, text, from);
        switch (f) {
            .regexp_substring => {
                const m = w.next() orelse return .null;
                return .{ .text = text[m.start..m.end] };
            },
            .regexp_count => {
                var n: i64 = 0;
                while (w.next()) |_| n += 1;
                return .{ .int = n };
            },
            .regexp_instr, .regexp_substr => {
                var left = v[n_at.?].int;
                while (w.next()) |m| {
                    left -= 1;
                    if (left > 0) continue;
                    if (f == .regexp_substr) return .{ .text = text[m.start..m.end] };
                    const at = if (v[4].int == 1) m.end else m.start;
                    return .{ .int = @intCast(characters(text[0..at]) + 1) };
                }
                return if (f == .regexp_substr) .null else .{ .int = 0 };
            },
            else => {
                const repl = v[2].text;
                // a group's match follows Spencer's rules: refused before any is needed
                try expand(null, repl, text, .{ .start = 0, .end = 0 }, prog.groups);
                const n: i64 = if (n_at) |i| v[i].int else @intFromBool(!global);
                var out: std.ArrayList(u8) = .empty;
                var done: usize = 0;
                var seen: i64 = 0;
                while (w.next()) |m| {
                    seen += 1;
                    if (n > 0 and seen != n) continue;
                    try out.appendSlice(c.a, text[done..m.start]);
                    try expand(.{ .list = &out, .a = c.a }, repl, text, m, prog.groups);
                    try grown(out.items.len, text.len);
                    done = m.end;
                    if (n > 0) break;
                }
                try out.appendSlice(c.a, text[done..]);
                try grown(out.items.len, text.len);
                return .{ .text = out.items };
            },
        }
    }

    /// A number as the server's `float8`: the nearest double (a numeric
    /// through its text, as `numeric_float8` does); too large or so small it
    /// would be zero is 22003.
    fn float8(c: Ctx, v: Value) (Error || datetime.Error)!f64 {
        switch (v) {
            .int => |n| return @floatFromInt(n),
            .numeric => |d| {
                const text = (try print(c.a, v, null)).?;
                const f = std.fmt.parseFloat(f64, text) catch return error.OutOfRange;
                if (std.math.isInf(f) or (f == 0 and !d.isZero())) return error.OutOfRange;
                return f;
            },
            else => unreachable,
        }
    }

    /// `extract(field FROM v)`: a `numeric`, with 6 places for `second` and
    /// `epoch` of a time of day, 3 for `milliseconds` (PostgreSQL 14 and later).
    fn extract(c: Ctx, field: ast.Field, v: Value) Error!BigDecimal {
        const us_hour = 3_600 * datetime.usecs_per_sec;
        const us_min = 60 * datetime.usecs_per_sec;
        if (v == .interval) {
            const i = v.interval;
            const years = @divTrunc(i.months, 12);
            const months = @rem(i.months, 12);
            const hours = @divTrunc(i.micros, us_hour);
            const minutes = @divTrunc(i.micros - hours * us_hour, us_min);
            const sec_us = i.micros - hours * us_hour - minutes * us_min;
            return switch (field) {
                .year => fixed(c.a, years, 0),
                .quarter => fixed(c.a, @divTrunc(months, 3) + 1, 0),
                .month => fixed(c.a, months, 0),
                .day => fixed(c.a, i.days, 0),
                .hour => fixed(c.a, hours, 0),
                .minute => fixed(c.a, minutes, 0),
                .second => fixed(c.a, sec_us, 6),
                .milliseconds => fixed(c.a, sec_us, 3),
                .microseconds => fixed(c.a, sec_us, 0),
                // a year of 365.25 days, a month of 30
                .epoch => fixed(c.a, @as(i128, years) * 31_557_600 * datetime.usecs_per_sec +
                    (@as(i128, months) * 30 + i.days) * datetime.usecs_per_day + i.micros, 6),
                .century => fixed(c.a, @divTrunc(years, 100), 0),
                .decade => fixed(c.a, @divTrunc(years, 10), 0),
                .millennium => fixed(c.a, @divTrunc(years, 1000), 0),
                .dow, .isodow, .doy, .week, .isoyear, .julian, .timezone, .timezone_hour, .timezone_minute => unreachable,
            };
        }
        switch (field) {
            // the offset at the instant, in seconds east of UTC
            .timezone, .timezone_hour, .timezone_minute => {
                const east = @divTrunc(datetime.offsetAt(v.timestamptz, try zoneOf(c.row)), datetime.usecs_per_sec);
                return fixed(c.a, switch (field) {
                    .timezone => east,
                    .timezone_hour => @divTrunc(east, 3600),
                    else => @rem(@divTrunc(east, 60), 60),
                }, 0);
            },
            else => {},
        }
        // the day (since 1970) and the microseconds into it, on the wall clock
        const day: i64, const tod: i64 = switch (v) {
            .date => |d| .{ d, 0 },
            .time => |t| .{ 0, t },
            .timestamp => |t| .{ datetime.dayOf(t), t - (datetime.dayOf(t) - datetime.epoch_day) * datetime.usecs_per_day },
            .timestamptz => |u| blk: {
                const t = datetime.toLocal(u, try zoneOf(c.row));
                break :blk .{ datetime.dayOf(t), t - (datetime.dayOf(t) - datetime.epoch_day) * datetime.usecs_per_day };
            },
            else => unreachable,
        };
        const d = datefmt.epochDayToYmd(day);
        const iso: i64 = datefmt.isoWeekday(day);
        const sec_us = @mod(tod, us_min);
        // the year as the server counts it, 1 BC being 0
        const yr: i64 = d.year;
        return switch (field) {
            .century => fixed(c.a, if (yr > 0) @divTrunc(yr + 99, 100) else -@divTrunc(99 - (yr - 1), 100), 0),
            .decade => fixed(c.a, if (yr > 0) @divTrunc(yr, 10) else -@divTrunc(8 - (yr - 1), 10), 0),
            .millennium => fixed(c.a, if (yr > 0) @divTrunc(yr + 999, 1000) else -@divTrunc(999 - (yr - 1), 1000), 0),
            .julian => blk: {
                // the Julian day number of 1970-01-01 is 2440588
                const number = try fixed(c.a, day + 2_440_588, 0);
                if (v == .date) break :blk number;
                // plus the part of the day, a quotient as the server divides
                const part = try fixed(c.a, tod, 0);
                const whole_day = try fixed(c.a, datetime.usecs_per_day, 0);
                const q = BigDecimal.div(c.a, part, whole_day, try quotientScale(c.a, part, whole_day), .half_up) catch |e| return decErr(e);
                break :blk BigDecimal.add(c.a, number, q) catch |e| return decErr(e);
            },
            .timezone, .timezone_hour, .timezone_minute => unreachable,
            .year => fixed(c.a, if (d.year > 0) d.year else d.year - 1, 0),
            .quarter => fixed(c.a, (d.month - 1) / 3 + 1, 0),
            .month => fixed(c.a, d.month, 0),
            .day => fixed(c.a, d.day, 0),
            .isodow => fixed(c.a, iso, 0),
            .dow => fixed(c.a, @mod(iso, 7), 0),
            .doy => fixed(c.a, day - datefmt.ymdToEpochDay(d.year, 1, 1) + 1, 0),
            .week => fixed(c.a, datefmt.isoWeek(d).week, 0),
            .isoyear => blk: {
                const y = datefmt.isoWeek(d).year;
                break :blk fixed(c.a, if (y > 0) y else y - 1, 0);
            },
            .hour => fixed(c.a, @divTrunc(tod, us_hour), 0),
            .minute => fixed(c.a, @mod(@divTrunc(tod, us_min), 60), 0),
            .second => fixed(c.a, sec_us, 6),
            .milliseconds => fixed(c.a, sec_us, 3),
            .microseconds => fixed(c.a, sec_us, 0),
            .epoch => switch (v) {
                .date => fixed(c.a, @as(i128, day) * 86_400, 0),
                .time => |t| fixed(c.a, t, 6),
                // a timestamp is read as UTC, a timestamptz is its instant
                .timestamp, .timestamptz => |t| fixed(c.a, @as(i128, t) + datetime.unix_epoch, 6),
                else => unreachable,
            },
        };
    }

    /// `age(a, b)` (PostgreSQL's `timestamp_age`): the fields of the two wall
    /// clocks subtracted one by one on the larger minus the smaller, a negative
    /// field borrowed from the next larger one; a month borrowed into the days
    /// has the length of `a`'s month when `a` is the earlier, else of `b`'s.
    fn age(c: Ctx, a: Value, b: Value) Error!datetime.Interval {
        const x: i64, const y: i64 = switch (a) {
            .timestamp => .{ a.timestamp, b.timestamp },
            .timestamptz => blk: {
                const z = try zoneOf(c.row);
                break :blk .{ datetime.toLocal(a.timestamptz, z), datetime.toLocal(b.timestamptz, z) };
            },
            else => unreachable,
        };
        const later = (if (a == .timestamp) a.timestamp else a.timestamptz) < (if (b == .timestamp) b.timestamp else b.timestamptz);
        const f1 = Fields.of(x);
        const f2 = Fields.of(y);
        var r: Fields = .{
            .year = f1.year - f2.year,
            .mon = f1.mon - f2.mon,
            .mday = f1.mday - f2.mday,
            .hour = f1.hour - f2.hour,
            .min = f1.min - f2.min,
            .sec = f1.sec - f2.sec,
            .fsec = f1.fsec - f2.fsec,
        };
        if (later) r = r.negated();
        while (r.fsec < 0) : (r.sec -= 1) r.fsec += datetime.usecs_per_sec;
        while (r.sec < 0) : (r.min -= 1) r.sec += 60;
        while (r.min < 0) : (r.hour -= 1) r.min += 60;
        while (r.hour < 0) : (r.mday -= 1) r.hour += 24;
        while (r.mday < 0) : (r.mon -= 1) {
            const from = if (later) f1 else f2;
            r.mday += datefmt.daysInMonth(@intCast(from.year), @intCast(from.mon));
        }
        while (r.mon < 0) : (r.year -= 1) r.mon += 12;
        if (later) r = r.negated();
        const months = std.math.cast(i32, r.year * 12 + r.mon) orelse return error.OutOfRange;
        const days = std.math.cast(i32, r.mday) orelse return error.OutOfRange;
        return .{ .months = months, .days = days, .micros = ((r.hour * 60 + r.min) * 60 + r.sec) * datetime.usecs_per_sec + r.fsec };
    }

    /// `date_trunc(unit, v [, zone])`: a timestamptz is cut on the wall clock of
    /// `zone` (the session's without one); from a day up its offset is found
    /// again, below that it keeps its own. An interval is cut field by field.
    fn dateTrunc(c: Ctx, unit: ast.Unit, v: Value, zone_arg: ?Value) Error!Value {
        if (v == .interval) return .{ .interval = truncInterval(v.interval, unit) };
        const where: ?datetime.Where = if (zone_arg) |z|
            datetime.zoneNamed(z.text) catch |e| return dtErr(e)
        else if (v == .timestamptz) .{ .zone = try zoneOf(c.row) } else null;
        const t = switch (v) {
            .timestamp => |t| t,
            // the wall clock may lie past the range of a timestamp: the cut need not
            .timestamptz => |u| u + datetime.whereOffset(where.?, u),
            else => unreachable,
        };
        const day = datetime.dayOf(t);
        const tod = t - (day - datetime.epoch_day) * datetime.usecs_per_day;
        const d = datefmt.epochDayToYmd(day);
        // the year as the server counts it, 1 BC being 0
        const y: i64 = d.year;
        const start_day: i64 = switch (unit) {
            .microseconds, .milliseconds, .second, .minute, .hour, .day => day,
            .week => day - (@as(i64, datefmt.isoWeekday(day)) - 1),
            .month => datefmt.ymdToEpochDay(d.year, d.month, 1),
            .quarter => datefmt.ymdToEpochDay(d.year, (d.month - 1) / 3 * 3 + 1, 1),
            .year => datefmt.ymdToEpochDay(d.year, 1, 1),
            .decade => datefmt.ymdToEpochDay(@intCast(if (y > 0) @divTrunc(y, 10) * 10 else -@divTrunc(8 - (y - 1), 10) * 10), 1, 1),
            .century => datefmt.ymdToEpochDay(@intCast(if (y > 0) @divTrunc(y + 99, 100) * 100 - 99 else -@divTrunc(99 - (y - 1), 100) * 100 + 1), 1, 1),
            .millennium => datefmt.ymdToEpochDay(@intCast(if (y > 0) @divTrunc(y + 999, 1000) * 1000 - 999 else -@divTrunc(999 - (y - 1), 1000) * 1000 + 1), 1, 1),
        };
        const step: i64 = switch (unit) {
            .microseconds => 1,
            .milliseconds => 1_000,
            .second => datetime.usecs_per_sec,
            .minute => 60 * datetime.usecs_per_sec,
            .hour => 3_600 * datetime.usecs_per_sec,
            else => datetime.usecs_per_day,
        };
        // from a day up `step` is a day, which leaves no rest of `tod`
        const local = (start_day - datetime.epoch_day) * datetime.usecs_per_day + tod - @mod(tod, step);
        const r = switch (v) {
            .timestamp => local,
            else => if (step < datetime.usecs_per_day)
                local - (t - v.timestamptz)
            else
                datetime.whereToUtc(where.?, local) catch |e| return dtErr(e),
        };
        const in = datetime.inRange(r) catch |e| return dtErr(e);
        return if (v == .timestamp) .{ .timestamp = in } else .{ .timestamptz = in };
    }
};

/// `date_trunc` of an interval (PostgreSQL's `interval_trunc`): its fields as the
/// server splits them, every one of them below `unit` set to 0, each cut
/// towards zero. `week` has no meaning for one and the parser refuses it.
fn truncInterval(i: datetime.Interval, unit: ast.Unit) datetime.Interval {
    const us_hour = 3_600 * datetime.usecs_per_sec;
    const us_min = 60 * datetime.usecs_per_sec;
    var years: i64 = @divTrunc(i.months, 12);
    var mon: i64 = @rem(i.months, 12);
    var days: i64 = i.days;
    var hour: i64 = @divTrunc(i.micros, us_hour);
    var min: i64 = @divTrunc(@rem(i.micros, us_hour), us_min);
    var sec: i64 = @divTrunc(@rem(i.micros, us_min), datetime.usecs_per_sec);
    var fsec: i64 = @rem(i.micros, datetime.usecs_per_sec);
    // the fields fall through, from the largest unit to the smallest
    const rank: u8 = switch (unit) {
        .millennium => 0,
        .century => 1,
        .decade => 2,
        .year => 3,
        .quarter => 4,
        .month => 5,
        .day => 6,
        .hour => 7,
        .minute => 8,
        .second => 9,
        .milliseconds => 10,
        .microseconds => 11,
        .week => unreachable,
    };
    if (rank <= 0) years = @divTrunc(years, 1000) * 1000;
    if (rank <= 1) years = @divTrunc(years, 100) * 100;
    if (rank <= 2) years = @divTrunc(years, 10) * 10;
    if (rank <= 3) mon = 0;
    if (rank <= 4) mon = @divTrunc(mon, 3) * 3;
    if (rank <= 5) days = 0;
    if (rank <= 6) hour = 0;
    if (rank <= 7) min = 0;
    if (rank <= 8) sec = 0;
    if (rank <= 9) fsec = 0;
    if (rank == 10) fsec = @divTrunc(fsec, 1000) * 1000;
    return .{
        .months = @intCast(years * 12 + mon),
        .days = @intCast(days),
        .micros = ((hour * 60 + min) * 60 + sec) * datetime.usecs_per_sec + fsec,
    };
}

/// The fields of a wall-clock timestamp, as the server's `pg_tm` holds them.
const Fields = struct {
    year: i64,
    mon: i64,
    mday: i64,
    hour: i64,
    min: i64,
    sec: i64,
    fsec: i64,

    fn of(t: i64) Fields {
        const day = datetime.dayOf(t);
        const tod = t - (day - datetime.epoch_day) * datetime.usecs_per_day;
        const d = datefmt.epochDayToYmd(day);
        const s = @divTrunc(tod, datetime.usecs_per_sec);
        return .{ .year = d.year, .mon = d.month, .mday = d.day, .hour = @divTrunc(s, 3600), .min = @mod(@divTrunc(s, 60), 60), .sec = @mod(s, 60), .fsec = @mod(tod, datetime.usecs_per_sec) };
    }

    fn negated(f: Fields) Fields {
        return .{ .year = -f.year, .mon = -f.mon, .mday = -f.mday, .hour = -f.hour, .min = -f.min, .sec = -f.sec, .fsec = -f.fsec };
    }
};

/// `n` × 10^-`scale` as a numeric with that display scale.
fn fixed(a: Allocator, n: i128, scale: i32) Error!BigDecimal {
    var d = BigDecimal.fromInt(a, n) catch return error.OutOfMemory;
    d.exponent = -scale;
    return d;
}

/// `gcd` or `lcm` of two integers of type `t` (`int4gcd`, `int8lcm` …): never
/// negative, and a result the type cannot hold (`gcd` of its smallest value
/// and 0, an `lcm` past its largest) is 22003. `lcm` of a 0 is 0.
fn gcdInt(x: i64, y: i64, lcm: bool, t: Type) Error!i64 {
    var p: u64 = @abs(x);
    var q: u64 = @abs(y);
    const ax = p;
    const ay = q;
    while (q != 0) {
        const r = p % q;
        p = q;
        q = r;
    }
    const r: u128 = if (!lcm) p else if (ay == 0) 0 else @as(u128, ax / p) * ay;
    return inRange(std.math.cast(i64, r) orelse return error.OutOfRange, t);
}

/// `gcd` or `lcm` of two numerics (`gcd_var`): Euclid's algorithm is exact on
/// them, so it is the integers' at the larger of the two scales, shown with
/// it; never negative, `lcm` of a 0 is 0.
fn gcdNumeric(a: Allocator, x: BigDecimal, y: BigDecimal, lcm: bool) Error!BigDecimal {
    const Managed = std.math.big.int.Managed;
    const scale = @max(-x.exponent, -y.exponent);
    var xs = try scaled(a, x, scale, .half_up);
    var ys = try scaled(a, y, scale, .half_up);
    xs.absVal();
    ys.absVal();
    if (xs.isZero() or ys.isZero()) {
        if (lcm) return fixed(a, 0, scale);
        return if (xs.isZero()) ys else xs;
    }
    var g = Managed.init(a) catch return error.OutOfMemory;
    g.gcd(&xs.coeff, &ys.coeff) catch return error.OutOfMemory;
    if (!lcm) return .{ .coeff = g, .exponent = -scale };
    // x / gcd is an integer: the lcm is a multiple of both
    var q = Managed.init(a) catch return error.OutOfMemory;
    var rem = Managed.init(a) catch return error.OutOfMemory;
    q.divTrunc(&rem, &xs.coeff, &g) catch return error.OutOfMemory;
    var r = Managed.init(a) catch return error.OutOfMemory;
    r.mul(&q, &ys.coeff) catch return error.OutOfMemory;
    return .{ .coeff = r, .exponent = -scale };
}

/// The fewest places that show `d` exactly (`get_min_scale`).
fn minScale(a: Allocator, d: BigDecimal) Error!i32 {
    if (d.isZero()) return 0;
    const digits = d.coeff.toConst().toStringAlloc(a, 10, .lower) catch return error.OutOfMemory;
    var places: i32 = -d.exponent;
    var end = digits.len;
    while (places > 0 and digits[end - 1] == '0') : (end -= 1) places -= 1;
    return places;
}

/// `width_bucket` of numerics (`width_bucket_numeric`, `compute_bucket`):
/// the quotient is the server's rounded division, a quotient rounded up to
/// `count` is clamped to it.
fn widthBucket(a: Allocator, x: BigDecimal, lo: BigDecimal, hi: BigDecimal, count: i64) Error!i64 {
    const up = switch (BigDecimal.order(a, lo, hi) catch |e| return decErr(e)) {
        // the server's 2201G
        .eq => return error.Unsupported,
        .lt => true,
        .gt => false,
    };
    const below = BigDecimal.order(a, x, lo) catch |e| return decErr(e);
    const above = BigDecimal.order(a, x, hi) catch |e| return decErr(e);
    if (below == (if (up) std.math.Order.lt else .gt)) return 0;
    if (above != (if (up) std.math.Order.lt else .gt)) return inRange(count + 1, .int4);
    const num = (if (up) BigDecimal.sub(a, x, lo) else BigDecimal.sub(a, lo, x)) catch |e| return decErr(e);
    const den = (if (up) BigDecimal.sub(a, hi, lo) else BigDecimal.sub(a, lo, hi)) catch |e| return decErr(e);
    const times = BigDecimal.mul(a, num, try fixed(a, count, 0)) catch |e| return decErr(e);
    const q = BigDecimal.div(a, times, den, try quotientScale(a, times, den), .half_up) catch |e| return decErr(e);
    const whole = try scaled(a, q, 0, .floor);
    // the operand lies below the upper bound: the quotient is at most `count`
    const bucket = whole.coeff.toInt(i64) catch unreachable;
    return @min(bucket + 1, count);
}

/// `width_bucket` of double precision (`width_bucket_float8`), with the
/// server's order of operations: the same doubles give the same bucket.
fn widthBucketFloat(x: f64, lo: f64, hi: f64, count: i64) Error!i64 {
    if (lo == hi) return error.Unsupported;
    const up = lo < hi;
    if (if (up) x < lo else x > lo) return 0;
    if (if (up) x >= hi else x <= hi) return inRange(count + 1, .int4);
    const n: f64 = @floatFromInt(count);
    const span = if (up) hi - lo else lo - hi;
    // a span past the largest double: every value halved
    const q = if (!std.math.isInf(span))
        (if (up) x - lo else lo - x) / span
    else if (up)
        (x / 2 - lo / 2) / (hi / 2 - lo / 2)
    else
        (lo / 2 - x / 2) / (lo / 2 - hi / 2);
    const bucket: i64 = @intFromFloat(n * q);
    return @min(bucket, count - 1) + 1;
}

/// Digits after the point of a quotient, after PostgreSQL's
/// `select_div_scale`: at least 16 significant digits, estimated from the
/// first base-10000 digit of both, and no less than either operand shows.
pub fn quotientScale(a: Allocator, x: BigDecimal, y: BigDecimal) Error!i32 {
    const fx = try firstGroup(a, x);
    const fy = try firstGroup(a, y);
    var weight = fx.weight - fy.weight;
    if (fx.digit <= fy.digit) weight -= 1;
    var scale: i64 = min_sig_digits - weight * 4;
    scale = @max(scale, -@as(i64, x.exponent), -@as(i64, y.exponent), 0);
    return @intCast(@min(scale, max_display_scale));
}

const Group = struct {
    /// Power of 10000 of the first group that is not zero.
    weight: i64 = 0,
    digit: u32 = 0,
};

/// The group `d` starts in, from the leading digits of its coefficient, never
/// from its text and never from `BigDecimal.precision` (both quadratic in the
/// digits). A coefficient of 64 bits is read as a `u64`. A longer one is cut by
/// one division by a power of ten that stays at most five digits short of the
/// coefficient (the bit length gives a lower bound of its digit count), so the
/// quotient has five to seven digits, from which both the digit count and the
/// leading digits follow exactly. The power costs a squaring or two of the
/// coefficient's width, the division a single pass over it.
fn firstGroup(a: Allocator, d: BigDecimal) Error!Group {
    const Managed = std.math.big.int.Managed;
    if (d.isZero()) return .{};
    var num = d.coeff.clone() catch return error.OutOfMemory;
    defer num.deinit();
    num.abs();
    var lead: u64 = undefined; // the coefficient, cut to the digits that matter
    var digits: u64 = undefined; // of the coefficient
    var kept: u64 = undefined; // of `lead`
    var cut: u64 = 0; // powers of ten `lead` is short of the coefficient
    if (num.toInt(u64)) |v| {
        lead = v;
        digits = decimalDigits(v);
        kept = digits;
    } else |_| {
        // above 2^64, so at least 20 digits and a bit-length bound of at least 19
        const bits: u64 = num.toConst().bitCountAbs();
        // 78913 / 2^18 < log10(2): a lower bound of floor((bits - 1) * log10(2)), then 4 less
        cut = (((bits - 1) * 78913) >> 18) - 4;
        var ten = Managed.initSet(a, 10) catch return error.OutOfMemory;
        defer ten.deinit();
        var tens = Managed.init(a) catch return error.OutOfMemory;
        defer tens.deinit();
        tens.pow(&ten, @intCast(cut)) catch return error.OutOfMemory;
        var q = Managed.init(a) catch return error.OutOfMemory;
        defer q.deinit();
        var rem = Managed.init(a) catch return error.OutOfMemory;
        defer rem.deinit();
        q.divTrunc(&rem, &num, &tens) catch return error.OutOfMemory;
        lead = q.toInt(u64) catch unreachable; // below 10^7: the bound is at most 5 short
        kept = decimalDigits(lead);
        digits = cut + kept;
    }
    // the power of ten of the first digit, and its place in its group of four
    const top: i64 = @as(i64, @intCast(digits)) - 1 + d.exponent;
    const take: u64 = @intCast(@mod(top, 4) + 1);
    const first = if (kept >= take)
        lead / std.math.pow(u64, 10, kept - take)
    else
        lead * std.math.pow(u64, 10, take - kept);
    return .{ .weight = @divFloor(top, 4), .digit = @intCast(first) };
}

fn decimalDigits(v: u64) u64 {
    var n: u64 = 1;
    var rest = v;
    while (rest >= 10) : (rest /= 10) n += 1;
    return n;
}

// ---- text ------------------------------------------------------------------

/// Bytes of the character at the start of `s`; a byte that starts none is
/// taken alone.
fn charLen(s: []const u8) usize {
    const n = std.unicode.utf8ByteSequenceLength(s[0]) catch return 1;
    return @min(n, s.len);
}

fn characters(s: []const u8) u64 {
    var n: u64 = 0;
    var i: usize = 0;
    while (i < s.len) : (n += 1) i += charLen(s[i..]);
    return n;
}

/// The first `n` characters.
fn prefix(s: []const u8, n: u64) []const u8 {
    var left = n;
    var i: usize = 0;
    while (i < s.len and left > 0) : (left -= 1) i += charLen(s[i..]);
    return s[0..i];
}

fn trim(s: []const u8, set: []const u8, start: bool, end: bool) []const u8 {
    var from: usize = 0;
    if (start) while (from < s.len) {
        const n = charLen(s[from..]);
        if (!inSet(set, s[from..][0..n])) break;
        from += n;
    };
    var to = s.len;
    if (end) while (to > from) {
        var at = to - 1;
        while (at > from and s[at] & 0xC0 == 0x80) at -= 1;
        if (!inSet(set, s[at..to])) break;
        to = at;
    };
    return s[from..to];
}

fn inSet(set: []const u8, ch: []const u8) bool {
    var i: usize = 0;
    while (i < set.len) {
        const n = charLen(set[i..]);
        if (std.mem.eql(u8, set[i..][0..n], ch)) return true;
        i += n;
    }
    return false;
}

/// The place of the character `ch` in `set`, counted in characters from 0.
fn charIndex(set: []const u8, ch: []const u8) ?u64 {
    var i: usize = 0;
    var k: u64 = 0;
    while (i < set.len) : (k += 1) {
        const n = charLen(set[i..]);
        if (std.mem.eql(u8, set[i..][0..n], ch)) return k;
        i += n;
    }
    return null;
}

/// `lpad` and `rpad` (`oracle_compat.c`): `s` cut to `len` characters, then
/// filled up to them with `fill` repeated from its start, before or after it.
fn pad(a: Allocator, s: []const u8, len_in: i64, fill: []const u8, left: bool) Error![]const u8 {
    const len: u64 = @intCast(@max(len_in, 0));
    const keep = prefix(s, len);
    const missing = len - characters(keep);
    if (fill.len == 0) return keep;
    const per = characters(fill);
    const rest = prefix(fill, missing % per);
    // the server's limit is 1 GB, the module's `max_built_text`; `len` is an int4,
    // so the product cannot overflow a u64, and fits `usize` once checked
    const fill_wide = missing / per * fill.len + rest.len;
    if (fill_wide > max_built_text) return error.Unsupported;
    const fill_bytes: usize = @intCast(fill_wide);
    const out = try a.alloc(u8, fill_bytes + keep.len);
    const at = if (left) out[0..fill_bytes] else out[keep.len..];
    @memcpy(if (left) out[fill_bytes..] else out[0..keep.len], keep);
    var i: usize = 0;
    while (i + fill.len <= fill_bytes) : (i += fill.len) @memcpy(at[i..][0..fill.len], fill);
    @memcpy(at[i..], rest);
    return out;
}

/// `split_part` (`varlena.c`): the fields between the matches of `sep`, each
/// match searched from the end of the last one; a negative field counts from
/// the end, one that does not exist is empty, 0 is the server's 22023.
fn splitPart(s: []const u8, sep: []const u8, field: i64) Error![]const u8 {
    if (field == 0) return error.Unsupported;
    var fields: i64 = 1;
    if (sep.len > 0) {
        var at: usize = 0;
        while (std.mem.findPos(u8, s, at, sep)) |m| : (fields += 1) at = m + sep.len;
    }
    const want = if (field > 0) field else fields + 1 + field;
    if (want < 1 or want > fields) return "";
    var start: usize = 0;
    var k: i64 = 1;
    while (k < want) : (k += 1) start = std.mem.findPos(u8, s, start, sep).? + sep.len;
    const end = if (sep.len == 0) s.len else std.mem.findPos(u8, s, start, sep) orelse s.len;
    return s[start..end];
}

/// `translate` (`oracle_compat.c`): each character found in `from` becomes the
/// one at its place in `to`, or nothing when `to` is shorter; the first place
/// of a character counts.
fn translate(a: Allocator, s: []const u8, from: []const u8, to: []const u8) Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(a, s.len);
    var i: usize = 0;
    while (i < s.len) {
        const n = charLen(s[i..]);
        const ch = s[i..][0..n];
        i += n;
        const k = charIndex(from, ch) orelse {
            try out.appendSlice(a, ch);
            continue;
        };
        const before = prefix(to, k).len;
        try out.appendSlice(a, to[before..prefix(to, k + 1).len]);
    }
    return out.items;
}

/// The pattern `like_escape` makes of `p` (`do_like_escape`): `e` becomes
/// the backslash, a backslash a literal one; an empty `e` escapes nothing.
fn likeEscape(a: Allocator, p: []const u8, e: []const u8) Error![]const u8 {
    if (e.len > 0 and charLen(e) != e.len) return error.InvalidPattern;
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(a, p.len * 2);
    var after = false;
    var i: usize = 0;
    while (i < p.len) {
        const n = charLen(p[i..]);
        const ch = p[i..][0..n];
        if (e.len > 0 and !after and std.mem.eql(u8, ch, e)) {
            out.appendAssumeCapacity('\\');
            after = true;
        } else if (ch[0] == '\\') {
            out.appendAssumeCapacity('\\');
            if (!after) out.appendAssumeCapacity('\\');
            after = false;
        } else {
            out.appendSliceAssumeCapacity(ch);
            after = false;
        }
        i += n;
    }
    return out.items;
}

/// An error of `are.zig` as the evaluation's: what the server refuses is
/// refused here (the server's 2201B, 22023, 2200C).
fn regexErr(e: (are.Error || error{InvalidPattern})) Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidPattern => error.InvalidPattern,
        error.Unsupported, error.Invalid => error.Unsupported,
    };
}

const Sink = struct { list: *std.ArrayList(u8), a: Allocator };

/// The replacement of `regexp_replace` for one match (`appendStringInfoRegexpSubstr`):
/// `\&` the match, `\\` a backslash, `\1`…`\9` a group (refused when the
/// pattern has it, nothing when not); a backslash before anything else
/// stays. `out` null only checks.
fn expand(out: ?Sink, repl: []const u8, text: []const u8, m: @import("regex").Span, groups: u32) Error!void {
    var i: usize = 0;
    while (i < repl.len) {
        const bs = std.mem.findScalarPos(u8, repl, i, '\\') orelse repl.len;
        if (out) |o| try o.list.appendSlice(o.a, repl[i..bs]);
        if (bs == repl.len) return;
        i = bs + 1;
        const ch: u8 = if (i < repl.len) repl[i] else 0;
        const piece: []const u8 = switch (ch) {
            '1'...'9' => blk: {
                if (ch - '0' <= groups) return error.Unsupported;
                i += 1;
                break :blk "";
            },
            '&' => blk: {
                i += 1;
                break :blk text[m.start..m.end];
            },
            '\\' => blk: {
                i += 1;
                break :blk "\\";
            },
            // what follows is copied as it is
            else => "\\",
        };
        if (out) |o| {
            try o.list.appendSlice(o.a, piece);
            // one replacement may name its match many times
            try grown(o.list.items.len, text.len);
        }
    }
}

/// SQL `LIKE` with `\` as the escape: `%` any text, `_` one character.
fn like(s: []const u8, p: []const u8) Error!bool {
    var si: usize = 0;
    var pi: usize = 0;
    // where to go on when what follows the last % does not match
    var retry_p: ?usize = null;
    var retry_s: usize = 0;
    while (si < s.len) {
        if (pi < p.len and p[pi] == '%') {
            while (pi < p.len and p[pi] == '%') pi += 1;
            if (pi == p.len) return true;
            retry_p = pi;
            retry_s = si;
            continue;
        }
        var matched: usize = 0;
        var width: usize = 1;
        if (pi < p.len) {
            if (p[pi] == '_') {
                matched = charLen(s[si..]);
            } else {
                if (p[pi] == '\\') {
                    if (pi + 1 == p.len) return error.InvalidPattern;
                    width = 2;
                }
                if (p[pi + width - 1] == s[si]) matched = 1;
            }
        }
        if (matched > 0) {
            si += matched;
            pi += width;
        } else if (retry_p) |rp| {
            pi = rp;
            retry_s += charLen(s[retry_s..]);
            si = retry_s;
        } else return false;
    }
    while (pi < p.len and p[pi] == '%') pi += 1;
    return pi == p.len;
}

/// The order of two values that are not null, of one type or numbers.
pub fn order(a: Allocator, x: Value, y: Value) Error!std.math.Order {
    if (x == .int and y == .numeric) return order(a, .{ .numeric = BigDecimal.fromInt(a, x.int) catch return error.OutOfMemory }, y);
    if (x == .numeric and y == .int) return order(a, x, .{ .numeric = BigDecimal.fromInt(a, y.int) catch return error.OutOfMemory });
    const c: Ctx = .{ .a = a, .row = .{ .values = &.{} }, .case = .simple, .slots = &.{} };
    return c.order(x, y);
}

/// The value of `n` over `row`; what it points to lives in `a` (an arena),
/// in `row` or in the tree. `slots`: how many `shared` nodes the tree has.
pub fn run(a: Allocator, n: *const Node, slots: u32, row: Row, case: ast.CaseMapping) Error!Value {
    const c: Ctx = .{ .a = a, .row = row, .case = case, .slots = try a.alloc(?Value, slots) };
    @memset(c.slots, null);
    return c.get(n);
}
