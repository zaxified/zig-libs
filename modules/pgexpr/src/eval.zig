// SPDX-License-Identifier: MIT

//! Values: reading PostgreSQL's text of them, computing, printing them back.

const std = @import("std");
const Allocator = std.mem.Allocator;
const BigDecimal = @import("decimal").BigDecimal;
const datefmt = @import("datefmt");
const unitext = @import("unitext");
const ast = @import("ast.zig");
const Node = ast.Node;
const Type = ast.Type;
const Value = ast.Value;

pub const Error = error{
    /// SQLSTATE 22012.
    DivisionByZero,
    /// A number outside its type or a date outside the calendar: 22003, 22008.
    OutOfRange,
    /// A text that is no value of the type it is converted to: 22P02, 22007.
    InvalidText,
    /// A LIKE pattern that ends with its escape character: 22025.
    InvalidPattern,
    /// A value this module has no form for (`NaN`, `infinity`, a date typed
    /// other than `yyyy-mm-dd`) or `CURRENT_DATE` without `Row.today`: ask the server.
    Unsupported,
    OutOfMemory,
};

/// What an expression is computed over.
pub const Row = struct {
    /// Per column of `compile`'s list: the value in PostgreSQL's text form
    /// (as a query returns it), null for NULL. A column past its end is
    /// `Unsupported`.
    values: []const ?[]const u8,
    /// `CURRENT_DATE`, in days since 1970-01-01.
    today: ?i64 = null,
};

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

// ---- text to value ---------------------------------------------------------

/// The value of type `t` PostgreSQL's input function reads from `s`.
pub fn input(a: Allocator, s: []const u8, t: Type) Error!Value {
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
    const x = if (bc) text[0 .. text.len - 3] else text;
    const y = std.mem.findScalar(u8, x, '-') orelse return error.Unsupported;
    if (y < 4 or y > 7 or x.len != y + 6 or x[y + 3] != '-') return error.Unsupported;
    var n: [3]u32 = undefined;
    for ([_][]const u8{ x[0..y], x[y + 1 ..][0..2], x[y + 4 ..] }, &n) |part, *out| {
        for (part) |c| if (!std.ascii.isDigit(c)) return error.Unsupported;
        out.* = std.fmt.parseInt(u32, part, 10) catch return error.Unsupported;
    }
    if (n[0] < 1 or n[1] < 1 or n[1] > 12 or n[2] < 1) return error.OutOfRange;
    // 1 BC is the year 0
    const year: i32 = @intCast(n[0]);
    const day = datefmt.ymdToEpochDay(if (bc) 1 - year else year, n[1], n[2]);
    const back = datefmt.epochDayToYmd(day);
    if (back.month != n[1] or back.day != n[2]) return error.OutOfRange;
    return dayInRange(day);
}

// ---- value to text ---------------------------------------------------------

/// PostgreSQL's text of a value; null for NULL. A boolean is `t` or `f`, as
/// a query returns it (a cast to text spells it out).
pub fn print(a: Allocator, v: Value) Error!?[]const u8 {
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

const Ctx = struct {
    a: Allocator,
    row: Row,
    case: ast.CaseMapping,
    /// The values of `shared` nodes computed so far.
    slots: []?Value,

    fn get(c: Ctx, n: *const Node) Error!Value {
        switch (n.op) {
            .constant => |v| {
                if (v != .numeric) return v;
                // the digits stay the tree's; copies of them must come from
                // this call's memory, not from the arena of `compile`
                var d = v.numeric;
                d.coeff.allocator = c.a;
                return .{ .numeric = d };
            },
            .column => |i| {
                if (i >= c.row.values.len) return error.Unsupported;
                const s = c.row.values[i] orelse return .null;
                // only a test for null reaches a column of another type
                if (n.type == .other) return .{ .text = s };
                return input(c.a, s, n.type);
            },
            .today => return .{ .date = try dayInRange(c.row.today orelse return error.Unsupported) },
            .cast => |x| return c.cast(try c.get(x.arg), x.arg.type, n.type, x.mod),
            .neg => |x| switch (try c.get(x)) {
                .int => |v| return .{ .int = try inRange(std.math.negate(v) catch return error.OutOfRange, n.type) },
                .numeric => |d| {
                    var r = try d.clone();
                    r.negate();
                    return .{ .numeric = r };
                },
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
                return .{ .bool = x.op.holds(try c.order(a, b)) };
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
                const differ = if (a == .null or b == .null) a != .null or b != .null else try c.order(a, b) != .eq;
                return .{ .bool = differ != x.negate };
            },
            .any => |x| {
                const v = try c.get(x.arg);
                var seen_null = false;
                // the elements first: an array is computed before it is searched
                const items = try c.a.alloc(Value, x.list.len);
                for (items, x.list) |*out, e| out.* = try c.get(e);
                if (x.list.len == 0) return .{ .bool = x.all };
                if (v == .null) return .null;
                for (items) |e| {
                    if (e == .null) {
                        seen_null = true;
                        continue;
                    }
                    if (x.op.holds(try c.order(v, e)) != x.all) return .{ .bool = !x.all };
                }
                return if (seen_null) .null else .{ .bool = x.all };
            },
            .like => |x| {
                const s = try c.get(x.arg);
                const p = try c.get(x.pattern);
                if (s == .null or p == .null) return .null;
                // the server lowers both, then compares as LIKE does
                if (x.fold) return .{ .bool = try like(try c.mapCase(s.text, .lower), try c.mapCase(p.text, .lower)) != x.negate };
                return .{ .bool = try like(s.text, p.text) != x.negate };
            },
            .case => |x| {
                for (x.whens) |w| {
                    const v = try c.get(w.cond);
                    if (v == .bool and v.bool) return c.get(w.then);
                }
                return if (x.default) |d| c.get(d) else .null;
            },
            .call => |x| return c.call(x.func, x.args, x.field),
            .shared => |x| {
                if (c.slots[x.slot]) |v| return v;
                const v = try c.get(x.arg);
                c.slots[x.slot] = v;
                return v;
            },
        }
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
        };
    }

    fn arith(c: Ctx, op: ast.Arith, a: Value, b: Value, t: Type) Error!Value {
        if (a == .date) {
            if (b == .date) return .{ .int = a.date - b.date };
            return .{ .date = try dayInRange(if (op == .add) a.date + b.int else a.date - b.int) };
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
        const r: Value = if (from == to or (from.isInt() and to.isInt())) v else switch (to) {
            .text => .{ .text = if (v == .bool) (if (v.bool) "true" else "false") else (try print(c.a, v)).? },
            .numeric => if (v == .int) .{ .numeric = BigDecimal.fromInt(c.a, v.int) catch return error.OutOfMemory } else try input(c.a, v.text, to),
            .int2, .int4, .int8 => switch (v) {
                .numeric => |d| .{ .int = (try scaled(c.a, d, 0, .half_up)).coeff.toInt(i64) catch return error.OutOfRange },
                .bool => |b| .{ .int = @intFromBool(b) },
                else => try input(c.a, v.text, to),
            },
            .bool => if (v == .int) .{ .bool = v.int != 0 } else try input(c.a, v.text, to),
            .date => try input(c.a, v.text, to),
            .other => return error.Unsupported,
        };
        switch (mod) {
            .none => return if (r == .int) .{ .int = try inRange(r.int, to) } else r,
            .length => |n| return .{ .text = prefix(r.text, n) },
            .numeric => |m| {
                const d = try scaled(c.a, r.numeric, m.scale, .half_up);
                if (!d.isZero() and try d.precision(c.a) > m.precision) return error.OutOfRange;
                return .{ .numeric = d };
            },
        }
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

    fn call(c: Ctx, f: ast.Func, args: []const *const Node, field: ast.Field) Error!Value {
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
                return if (try c.order(a, b) == .eq) .null else a;
            },
            else => {},
        }
        // the strict ones: NULL in, NULL out
        const a = try c.get(args[0]);
        const b: Value = if (args.len > 1) try c.get(args[1]) else .null;
        if (a == .null or (args.len > 1 and b == .null)) return .null;
        switch (f) {
            .coalesce, .greatest, .least, .nullif => unreachable,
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
            .like_escape => return .{ .text = try likeEscape(c.a, a.text, b.text) },
            .left, .right => {
                // a negative count: all but so many of the other end
                const len: i64 = @intCast(characters(a.text));
                const n: u64 = @intCast(std.math.clamp(if (b.int < 0) len + b.int else b.int, 0, len));
                if (f == .left) return .{ .text = prefix(a.text, n) };
                return .{ .text = a.text[prefix(a.text, @as(u64, @intCast(len)) - n).len..] };
            },
            .extract => {
                const d = datefmt.epochDayToYmd(a.date);
                const iso: i64 = datefmt.isoWeekday(a.date);
                const n: i64 = switch (field) {
                    .year => if (d.year > 0) d.year else d.year - 1,
                    .quarter => (d.month - 1) / 3 + 1,
                    .month => d.month,
                    .day => d.day,
                    .isodow => iso,
                    .dow => @mod(iso, 7),
                    .doy => a.date - datefmt.ymdToEpochDay(d.year, 1, 1) + 1,
                };
                return .{ .numeric = BigDecimal.fromInt(c.a, n) catch return error.OutOfMemory };
            },
        }
    }
};

/// Digits after the point of a quotient, after PostgreSQL's
/// `select_div_scale`: at least 16 significant digits, estimated from the
/// first base-10000 digit of both, and no less than either operand shows.
fn quotientScale(a: Allocator, x: BigDecimal, y: BigDecimal) Error!i32 {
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

fn firstGroup(a: Allocator, d: BigDecimal) Error!Group {
    if (d.isZero()) return .{};
    const all = d.coeff.toConst().toStringAlloc(a, 10, .lower) catch return error.OutOfMemory;
    const s = std.mem.trimStart(u8, all, "-");
    // the power of ten of the first digit, and its place in its group of four
    const top: i64 = @as(i64, @intCast(s.len)) - 1 + d.exponent;
    const take: usize = @intCast(@mod(top, 4) + 1);
    var digit: u32 = 0;
    for (0..take) |i| digit = digit * 10 + (if (i < s.len) s[i] - '0' else 0);
    return .{ .weight = @divFloor(top, 4), .digit = digit };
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
