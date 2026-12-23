// SPDX-License-Identifier: MIT

//! pgexpr — a subset of PostgreSQL's scalar expressions, compiled against a
//! list of columns and computed over one record on the client, with the
//! server's results: three-valued logic, `numeric` arithmetic with its
//! display scales and half-away rounding, integer types that overflow where
//! the server's do.
//!
//! One text then serves both sides: a rule of a form that is also a `CHECK`
//! of the table, a computed field shown before the record is saved, the text
//! `pg_get_constraintdef` prints (its casts, `= ANY (ARRAY[…])`, `~~`).
//!
//! Regular expressions (`~`, `SIMILAR TO`, `substring … FROM pattern`, the
//! `regexp_*` functions) run on the `regex` module, the pattern rewritten
//! from PostgreSQL's ARE language in `are.zig`; what that engine cannot
//! match exactly as the server's does is refused.
//!
//! `compile` refuses what it does not know (`error.Unsupported`) instead of
//! guessing: the caller leaves such a rule to the server. So do values it
//! has no form for while computing.
//!
//! Values come in and go out in PostgreSQL's text form.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ast = @import("ast.zig");
const parse = @import("parse.zig");
const eval = @import("eval.zig");
const tz = @import("tz");
const datetime = @import("datetime.zig");

pub const meta = .{
    .doc = "A subset of PostgreSQL scalar expressions compiled against a record's columns and computed on the client with the server's results: three-valued logic, numeric arithmetic with display scales and half-away rounding, integer overflow, dates, CASE, IN, BETWEEN, LIKE, regular expressions and SIMILAR TO, COALESCE and the text pg_get_constraintdef prints; what it does not know it refuses, so a CHECK constraint can be tested before the write and the rest left to the server",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "PostgreSQL's expression evaluation (parse_expr.c's type resolution, numeric.c, like_match.c), checked against a live server",
    .deps = .{ "decimal", "datefmt", "unitext", "tz", "regex" },
};

pub const Type = ast.Type;
pub const CaseMapping = ast.CaseMapping;
pub const Column = ast.Column;
pub const Value = ast.Value;
pub const Row = eval.Row;
pub const CompileError = parse.Error;
pub const EvalError = eval.Error;
pub const Diagnostic = parse.Diagnostic;
/// Deepest nesting, and longest chain of one operator, `compile` takes.
pub const max_depth = parse.max_depth;

/// A compiled expression. It keeps nothing of the text or the column list
/// it was compiled from; several threads may compute it at once.
pub const Expr = struct {
    arena: std.heap.ArenaAllocator.State,
    root: *const ast.Node,
    /// The type of its value; an undecided literal alone is text.
    type: Type,
    /// The columns it reads, as indices into `compile`'s list, ascending.
    columns: []const u32,
    /// Operands whose value is kept while it is computed.
    slots: u32,
    case_mapping: CaseMapping,

    pub fn deinit(e: *Expr, gpa: Allocator) void {
        e.arena.promote(gpa).deinit();
        e.* = undefined;
    }

    /// The value over `row`. Its memory is `arena`'s, or `row`'s.
    pub fn value(e: *const Expr, arena: Allocator, row: Row) EvalError!Value {
        return eval.run(arena, e.root, e.slots, row, e.case_mapping);
    }

    /// The value as the server would return it in text; null for NULL, `t`
    /// and `f` for booleans.
    pub fn text(e: *const Expr, arena: Allocator, row: Row) EvalError!?[]const u8 {
        return eval.print(arena, try e.value(arena, row), row.time_zone);
    }

    /// As `WHERE` reads a condition: NULL is not true. False for a value
    /// that is no boolean.
    pub fn isTrue(e: *const Expr, arena: Allocator, row: Row) EvalError!bool {
        const v = try e.value(arena, row);
        return v == .bool and v.bool;
    }

    /// As `CHECK` reads a condition: only false breaks it, NULL does not.
    pub fn holds(e: *const Expr, arena: Allocator, row: Row) EvalError!bool {
        const v = try e.value(arena, row);
        return !(v == .bool and !v.bool);
    }
};

/// What the server's settings decide, and the text does not say.
pub const Options = struct {
    /// The provider of the database's collation, for `lower`, `upper` and
    /// `ILIKE`. The default is a libc locale's, PostgreSQL's own default.
    case_mapping: CaseMapping = .simple,
};

/// Reads `text` as an expression over `columns`. `diag` learns where and
/// why it was refused.
pub fn compile(gpa: Allocator, text: []const u8, columns: []const Column, diag: ?*Diagnostic) CompileError!Expr {
    return compileWith(gpa, text, columns, .{}, diag);
}

/// `compile` for a server whose settings differ from `Options`' defaults.
pub fn compileWith(gpa: Allocator, text: []const u8, columns: []const Column, options: Options, diag: ?*Diagnostic) CompileError!Expr {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    var p: parse.Parser = .{ .arena = arena.allocator(), .src = text, .columns = columns, .case = options.case_mapping };
    const root = p.run() catch |e| {
        if (diag) |d| d.* = .{ .offset = p.tok.at, .reason = p.reason };
        return e;
    };
    // a double precision's text is not the number's
    if (root.op == .cast and root.op.cast.mod == .float8) {
        if (diag) |d| d.* = .{ .offset = 0, .reason = "a double precision value" };
        return error.Unsupported;
    }
    std.mem.sort(u32, p.used.items, {}, std.sort.asc(u32));
    return .{ .arena = arena.state, .root = root, .type = root.type, .columns = p.used.items, .slots = p.slots, .case_mapping = options.case_mapping };
}

/// One end of the range a `CHECK` allows a column.
pub const Bound = struct {
    /// The constant as the server prints a value of `type`, without quotes
    /// or casts: `0`, `9.99`, `2000-01-01`, `2020-01-01 11:30:00+01`. A
    /// `timestamptz` is written in the zone given to `columnBoundsIn`, else in
    /// UTC (`+00`).
    text: []const u8,
    /// The type the comparison is made in (`numeric` for `qty > 0.5` over
    /// an integer column).
    type: Type,
    inclusive: bool,
};

pub const Bounds = struct {
    min: ?Bound = null,
    max: ?Bound = null,
};

/// The range a condition allows `column`, when it says nothing else:
/// comparisons of the column with constants (`=`, `<`, `<=`, `>`, `>=`,
/// `BETWEEN`) joined by `AND`; the tightest one wins at each end. Null for
/// any other condition, one about another column too, and one `compile`
/// refuses. The texts of the bounds are `gpa`'s: the caller frees them.
///
/// Without the session's zone: a `timestamptz` bound is in UTC, and a
/// constant that only that zone can read (written without an offset, a date,
/// a `timestamp`) gives null. `columnBoundsIn` takes the zone. Null too for a
/// column of another type compared as a `timestamptz` (a `date` or `timestamp`
/// column beside such a constant): what the column may hold then depends on the
/// zone of whoever writes it. `infinity` is not read, so it gives null.
pub fn columnBounds(gpa: Allocator, condition: []const u8, columns: []const Column, column: []const u8) Allocator.Error!?Bounds {
    return columnBoundsIn(gpa, condition, columns, column, null);
}

/// `columnBounds` for a session whose `TimeZone` is `time_zone` (as
/// `Row.time_zone`): constants without an offset are read in it and a
/// `timestamptz` bound is printed in it, as the server prints one. Null as
/// `time_zone` is `columnBounds`.
pub fn columnBoundsIn(gpa: Allocator, condition: []const u8, columns: []const Column, column: []const u8, time_zone: ?*const datetime.Zone) Allocator.Error!?Bounds {
    const idx: u32 = for (columns, 0..) |c, i| {
        if (std.mem.eql(u8, c.name, column)) break @intCast(i);
    } else return null;
    var scratch: std.heap.ArenaAllocator = .init(gpa);
    defer scratch.deinit();
    const a = scratch.allocator();
    const e = compile(a, condition, columns, null) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else null;
    var b: Bounds = .{};
    const q: Query = .{ .column = idx, .type = columns[idx].type, .slots = e.slots, .zone = time_zone };
    if (!try bounds(a, e.root, q, &b)) return null;
    if (b.min == null and b.max == null) return null;
    const min_text = if (b.min) |m| try gpa.dupe(u8, m.text) else null;
    errdefer if (min_text) |t| gpa.free(t);
    if (b.min) |*m| m.text = min_text.?;
    if (b.max) |*m| m.text = try gpa.dupe(u8, m.text);
    return b;
}

/// What `bounds` reads: the column asked about and the compiled condition's
/// slot count, and the session's zone if the caller has it.
const Query = struct { column: u32, type: Type, slots: u32, zone: ?*const datetime.Zone };

/// Adds what `n` says of the column to `b`; false when it says anything else.
fn bounds(a: Allocator, n: *const ast.Node, q: Query, b: *Bounds) Allocator.Error!bool {
    switch (n.op) {
        .@"and" => |ab| return try bounds(a, ab[0], q, b) and try bounds(a, ab[1], q, b),
        .cmp => |x| {
            // the column on the left: `0 < qty` is `qty > 0`
            const left = isColumn(x.a, q.column);
            if (!left and !isColumn(x.b, q.column)) return false;
            const other = if (left) x.b else x.a;
            if (other.vars) return false;
            const v = eval.run(a, other, q.slots, .{ .values = &.{}, .time_zone = q.zone }, .simple) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else false;
            if (v == .null) return false;
            const text = if (v == .timestamptz) text: {
                // a `date` or `timestamp` column compared as an instant
                if (q.type != .timestamptz) return false;
                // a date far outside the range is converted to a mark beyond it
                _ = datetime.inRange(v.timestamptz) catch return false;
                if (q.zone == null) break :text try datetime.printTimestamp(a, v.timestamptz, 0);
                break :text (eval.print(a, v, q.zone) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else false).?;
            } else (eval.print(a, v, null) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else false).?;
            const bound: Bound = .{ .text = text, .type = other.type, .inclusive = x.op != .lt and x.op != .gt };
            const op: ast.Cmp = if (left) x.op else switch (x.op) {
                .lt => .gt,
                .le => .ge,
                .gt => .lt,
                .ge => .le,
                else => x.op,
            };
            switch (op) {
                .ne => return false,
                .eq => return try tighter(a, &b.min, bound, v, .gt) and try tighter(a, &b.max, bound, v, .lt),
                .gt, .ge => return tighter(a, &b.min, bound, v, .gt),
                .lt, .le => return tighter(a, &b.max, bound, v, .lt),
            }
        },
        else => return false,
    }
}

/// `n` is the column, or the column widened to the type of a comparison.
fn isColumn(n: *const ast.Node, idx: u32) bool {
    return switch (n.op) {
        .column => |i| i == idx,
        .cast => |c| c.mod == .none and c.arg.op == .column and c.arg.op.column == idx,
        else => false,
    };
}

/// Keeps the narrower of `end` and `new` (whose value is `v`): the one further
/// `inward`, or at the same value the exclusive one.
fn tighter(a: Allocator, end: *?Bound, new: Bound, v: ast.Value, inward: std.math.Order) Allocator.Error!bool {
    const old = end.* orelse {
        end.* = new;
        return true;
    };
    const ov = eval.input(a, old.text, old.type, null) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else false;
    const o = eval.order(a, v, ov) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else false;
    if (o == inward or (o == .eq and !new.inclusive)) end.* = new;
    return true;
}

/// The condition of a `CHECK` constraint as `pg_get_constraintdef` prints
/// it: `CHECK ((price >= (0)::numeric)) NOT VALID` gives
/// `(price >= (0)::numeric)`. Null for another kind of constraint.
pub fn checkCondition(definition: []const u8) ?[]const u8 {
    const head = "CHECK (";
    if (!std.mem.startsWith(u8, definition, head)) return null;
    var s = definition;
    for ([_][]const u8{ " NOT ENFORCED", " NOT VALID", " NO INHERIT" }) |tail| if (std.mem.endsWith(u8, s, tail)) {
        s = s[0 .. s.len - tail.len];
    };
    if (s.len <= head.len or s[s.len - 1] != ')') return null;
    return s[head.len .. s.len - 1];
}

test {
    _ = ast;
    _ = parse;
    _ = eval;
    _ = @import("vectors_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("datetime_kill_test.zig");
    _ = @import("temporal_test.zig");
    _ = @import("kill_test.zig");
    _ = @import("are.zig");
    _ = @import("regex_test.zig");
    _ = @import("funcs_test.zig");
    _ = @import("make_test.zig");
    _ = @import("format.zig");
    _ = @import("format_test.zig");
    _ = @import("jsonb.zig");
    _ = @import("jsonb_test.zig");
    _ = @import("array.zig");
    _ = @import("array_test.zig");
}

// ---- tests -----------------------------------------------------------------

const testing = std.testing;

const cols = [_]Column{
    .{ .name = "paid", .type = .bool },
    .{ .name = "paid_at", .type = .other },
    .{ .name = "qty", .type = .int4 },
    .{ .name = "price", .type = .numeric },
    .{ .name = "kind", .type = .text },
    .{ .name = "issued", .type = .date },
    .{ .name = "Due Date", .type = .date },
};

fn expectText(want: ?[]const u8, src: []const u8, values: []const ?[]const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var d: Diagnostic = .{};
    var e = compile(testing.allocator, src, &cols, &d) catch |err| {
        std.debug.print("{s}: {t} at {d} ({s})\n", .{ src, err, d.offset, d.reason });
        return err;
    };
    defer e.deinit(testing.allocator);
    const got = try e.text(arena.allocator(), .{ .values = values, .today = 20_000 });
    errdefer std.debug.print("{s}\n", .{src});
    if (want) |w| try testing.expectEqualStrings(w, got orelse "NULL") else try testing.expectEqual(@as(?[]const u8, null), got);
}

test "a rule over several columns, as a CHECK and as the server prints it" {
    const def = "CHECK (((NOT paid) OR (paid_at IS NOT NULL))) NOT VALID";
    var e = try compile(testing.allocator, checkCondition(def).?, &cols, null);
    defer e.deinit(testing.allocator);
    try testing.expectEqual(Type.bool, e.type);
    try testing.expectEqualSlices(u32, &.{ 0, 1 }, e.columns);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const broken: Row = .{ .values = &.{ "t", null, null, null, null, null, null } };
    const open: Row = .{ .values = &.{ "f", null, null, null, null, null, null } };
    const unknown: Row = .{ .values = &.{ null, null, null, null, null, null, null } };
    const done: Row = .{ .values = &.{ "t", "2026-12-18 10:00:00+01", null, null, null, null, null } };
    try testing.expect(!try e.holds(a, broken));
    try testing.expect(try e.holds(a, open));
    // NULL breaks no CHECK, and is not true either
    try testing.expect(try e.holds(a, unknown));
    try testing.expect(!try e.isTrue(a, unknown));
    try testing.expect(try e.isTrue(a, done));
}

test "a computed field: the server's scale and rounding" {
    const row = [_]?[]const u8{ null, null, "3", "0.335", "a", "2026-01-30", null };
    try expectText("1.005", "qty * price", &row);
    try expectText("1.01", "round(qty * price, 2)", &row);
    try expectText("1.01", "(qty * price)::numeric(14,2)", &row);
    try expectText("2026-02-13", "issued + 14", &row);
    try expectText(null, "issued - \"Due Date\"", &row);
    try expectText("2024-10-04", "CURRENT_DATE", &row);
    try expectText("a: 3", "kind || ': ' || qty", &row);
    // PostgreSQL documentation, 9.3: round to nearest, ties away from zero
    try expectText("42.44", "round(42.4382, 2)", &row);
    try expectText("1230", "round(1234.56, -1)", &row);
    try expectText("-3", "round(-2.5)", &row);
}

test "the limits of numeric, as the server has them" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var e = try compile(gpa, "price * 1.1", &cols, null);
    defer e.deinit(gpa);
    // a product has at most 16383 places: 0.0…015 * 1.1 = 0.0…0165
    const tiny = try a.alloc(u8, 2 + 16383);
    @memset(tiny, '0');
    tiny[1] = '.';
    @memcpy(tiny[tiny.len - 2 ..], "15");
    const r = (try e.text(a, .{ .values = &.{ null, null, null, tiny, null, null, null } })).?;
    try testing.expectEqual(tiny.len, r.len);
    try testing.expectEqualStrings("0017", r[r.len - 4 ..]);
    // and 131072 digits before its point
    var sq = try compile(gpa, "price * price", &cols, null);
    defer sq.deinit(gpa);
    const huge = try a.alloc(u8, 100_001);
    @memset(huge, '0');
    huge[0] = '1';
    try testing.expectEqual(131_071, (try sq.text(a, .{ .values = &.{ null, null, null, huge[0..65_536], null, null, null } })).?.len);
    try testing.expectError(error.OutOfRange, sq.text(a, .{ .values = &.{ null, null, null, huge[0..65_537], null, null, null } }));
    var ten = try compile(gpa, "price * price * 10", &cols, null);
    defer ten.deinit(gpa);
    try testing.expectEqual(131_072, (try ten.text(a, .{ .values = &.{ null, null, null, huge[0..65_536], null, null, null } })).?.len);
    // `decimal` reads 100 000 digits: a longer value is the server's to judge
    try testing.expectError(error.Unsupported, sq.text(a, .{ .values = &.{ null, null, null, huge, null, null, null } }));
    // at that very length it is the exponent that is too large
    const power = "1e99999999999";
    @memcpy(huge[100_000 - power.len ..][0..power.len], power);
    huge[0] = '0';
    try testing.expectError(error.OutOfRange, sq.text(a, .{ .values = &.{ null, null, null, huge[0..100_000], null, null, null } }));
}

test "the range a CHECK allows a column" {
    // definitions as PostgreSQL 17.12 prints them
    const bcols = [_]Column{
        .{ .name = "qty", .type = .int4 },
        .{ .name = "s", .type = .int2 },
        .{ .name = "price", .type = .numeric },
        .{ .name = "d", .type = .date },
        .{ .name = "t", .type = .text },
    };
    const Want = struct { min: ?struct { []const u8, Type, bool } = null, max: ?struct { []const u8, Type, bool } = null };
    const cases = [_]struct { []const u8, []const u8, ?Want }{
        .{ "CHECK ((qty >= 0))", "qty", .{ .min = .{ "0", .int4, true } } },
        .{ "CHECK (((qty >= 1) AND (qty <= 100)))", "qty", .{ .min = .{ "1", .int4, true }, .max = .{ "100", .int4, true } } },
        .{ "CHECK (((price > (0)::numeric) AND (price <= 9999.99)))", "price", .{ .min = .{ "0", .numeric, false }, .max = .{ "9999.99", .numeric, true } } },
        .{ "CHECK ((0 < s))", "s", .{ .min = .{ "0", .int4, false } } },
        .{ "CHECK (((d >= '2000-01-01'::date) AND (d < '2100-01-01'::date)))", "d", .{ .min = .{ "2000-01-01", .date, true }, .max = .{ "2100-01-01", .date, false } } },
        .{ "CHECK (((price >= 0.5) AND (price >= (1)::numeric)))", "price", .{ .min = .{ "1", .numeric, true } } },
        .{ "CHECK (((price >= (1)::numeric) AND (price >= 0.5)))", "price", .{ .min = .{ "1", .numeric, true } } },
        .{ "CHECK (((qty >= 1) AND (qty > 1)))", "qty", .{ .min = .{ "1", .int4, false } } },
        .{ "CHECK (((qty > 1) AND (qty >= 1)))", "qty", .{ .min = .{ "1", .int4, false } } },
        .{ "CHECK ((qty = 7))", "qty", .{ .min = .{ "7", .int4, true }, .max = .{ "7", .int4, true } } },
        .{ "CHECK (((s)::numeric > 0.5))", "s", .{ .min = .{ "0.5", .numeric, false } } },
        .{ "CHECK (((price >= ('-10'::integer)::numeric) AND (price <= 10.50)))", "price", .{ .min = .{ "-10", .numeric, true }, .max = .{ "10.50", .numeric, true } } },
        .{ "CHECK ((qty > '-2147483648'::integer))", "qty", .{ .min = .{ "-2147483648", .int4, false } } },
        .{ "CHECK ((qty < CASE 1 WHEN 1 THEN 2 END))", "qty", .{ .max = .{ "2", .int4, false } } },
        // the tighter end of an integer and a numeric
        .{ "CHECK (((s > 0) AND ((s)::numeric > 0.5)))", "s", .{ .min = .{ "0.5", .numeric, false } } },
        // anything else said: no range
        .{ "CHECK ((qty <> 5))", "qty", null },
        .{ "CHECK (((qty > 0) AND (s > 0)))", "qty", null },
        .{ "CHECK ((length(t) <= 50))", "t", null },
        .{ "CHECK (((qty IS NOT NULL) AND (qty > 0)))", "qty", null },
        .{ "CHECK (((qty < 1) OR (qty > 3)))", "qty", null },
        .{ "CHECK ((qty > NULL::integer))", "qty", null },
        .{ "CHECK ((qty > (s + 1)))", "qty", null },
        .{ "CHECK ((d < CURRENT_DATE))", "d", null },
        .{ "CHECK ((qty > (1 / 0)))", "qty", null },
        .{ "CHECK ((qty >= 0))", "s", null },
        .{ "CHECK ((qty >= 0))", "nothing", null },
        .{ "CHECK ((t ~~ 'a%'::text))", "t", null },
        .{ "CHECK ((t < 'b'::text))", "t", null },
    };
    for (cases) |c| {
        errdefer std.debug.print("{s} of {s}\n", .{ c[1], c[0] });
        const got = try columnBounds(testing.allocator, checkCondition(c[0]).?, &bcols, c[1]) orelse {
            try testing.expect(c[2] == null);
            continue;
        };
        defer for ([_]?Bound{ got.min, got.max }) |b| if (b) |x| testing.allocator.free(x.text);
        const want = c[2] orelse return error.TestUnexpectedResult;
        for ([_]?Bound{ got.min, got.max }, [_]@TypeOf(want.min){ want.min, want.max }) |g, w| {
            if (w) |x| {
                const b = g orelse return error.TestUnexpectedResult;
                try testing.expectEqualStrings(x[0], b.text);
                try testing.expectEqual(x[1], b.type);
                try testing.expectEqual(x[2], b.inclusive);
            } else try testing.expect(g == null);
        }
    }
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: Allocator, columns: []const Column) !void {
            const b = (try columnBounds(gpa, "(price >= 0.5) AND (price <= 10)", columns, "price")).?;
            gpa.free(b.min.?.text);
            gpa.free(b.max.?.text);
        }
    }.run, .{&bcols});
}

test "the range a CHECK allows a timestamptz column" {
    const zcols = [_]Column{
        .{ .name = "d", .type = .timestamptz },
        .{ .name = "w", .type = .timestamp },
        .{ .name = "day", .type = .date },
    };
    const prague = tz.find("Europe/Prague").?;
    const End = struct { []const u8, bool };
    const Want = struct { min: ?End = null, max: ?End = null };
    // `utc` is the answer without a zone, `local` with Europe/Prague
    const cases = [_]struct { c: []const u8, utc: ?Want, local: ?Want }{
        // the server's form of a constant, TimeZone UTC
        .{ .c = "(d > '2020-01-01 10:30:00+00'::timestamp with time zone)", .utc = .{ .min = .{ "2020-01-01 10:30:00+00", false } }, .local = .{ .min = .{ "2020-01-01 11:30:00+01", false } } },
        .{ .c = "(d >= '2020-07-01 10:30:00+05:30'::timestamp with time zone)", .utc = .{ .min = .{ "2020-07-01 05:00:00+00", true } }, .local = .{ .min = .{ "2020-07-01 07:00:00+02", true } } },
        .{ .c = "(d < '2020-01-01 00:00:00-08'::timestamp with time zone)", .utc = .{ .max = .{ "2020-01-01 08:00:00+00", false } }, .local = .{ .max = .{ "2020-01-01 09:00:00+01", false } } },
        .{ .c = "(d <= '2020-01-01 10:30:00.000001+00'::timestamp with time zone)", .utc = .{ .max = .{ "2020-01-01 10:30:00.000001+00", true } }, .local = .{ .max = .{ "2020-01-01 11:30:00.000001+01", true } } },
        .{ .c = "((d >= '2020-01-01 00:00:00.5+00'::timestamp with time zone) AND (d <= '2021-01-01 00:00:00+00'::timestamp with time zone))", .utc = .{ .min = .{ "2020-01-01 00:00:00.5+00", true }, .max = .{ "2021-01-01 00:00:00+00", true } }, .local = .{ .min = .{ "2020-01-01 01:00:00.5+01", true }, .max = .{ "2021-01-01 01:00:00+01", true } } },
        .{ .c = "d BETWEEN '2020-01-01 00:00:00+00' AND '2021-01-01 00:00:00+00'", .utc = .{ .min = .{ "2020-01-01 00:00:00+00", true }, .max = .{ "2021-01-01 00:00:00+00", true } }, .local = .{ .min = .{ "2020-01-01 01:00:00+01", true }, .max = .{ "2021-01-01 01:00:00+01", true } } },
        // the tighter of two ends, written with different offsets
        .{ .c = "((d > '2020-01-01 12:00:00+02'::timestamptz) AND (d >= '2020-01-01 10:00:00+00'::timestamptz))", .utc = .{ .min = .{ "2020-01-01 10:00:00+00", false } }, .local = .{ .min = .{ "2020-01-01 11:00:00+01", false } } },
        // BC
        .{ .c = "(d > '0044-03-15 12:00:00+00 BC'::timestamp with time zone)", .utc = .{ .min = .{ "0044-03-15 12:00:00+00 BC", false } }, .local = .{ .min = .{ "0044-03-15 13:00:00+01 BC", false } } },
        .{ .c = "((d > '0044-03-15 12:00:00+00 BC'::timestamptz) AND (d > '0001-01-01 00:00:00+00'::timestamptz))", .utc = .{ .min = .{ "0001-01-01 00:00:00+00", false } }, .local = .{ .min = .{ "0001-01-01 01:00:00+01", false } } },
        // without an offset the constant is the session's to read, never UTC
        .{ .c = "(d > '2020-01-01 10:30:00'::timestamp with time zone)", .utc = null, .local = .{ .min = .{ "2020-01-01 10:30:00+01", false } } },
        .{ .c = "(d > '2020-01-01'::date)", .utc = null, .local = .{ .min = .{ "2020-01-01 00:00:00+01", false } } },
        .{ .c = "(d > '2020-01-01 10:30:00'::timestamp without time zone)", .utc = null, .local = .{ .min = .{ "2020-01-01 10:30:00+01", false } } },
        .{ .c = "((d > '2020-01-01 10:00:00+00'::timestamptz) AND (d < '2021-01-01'::timestamptz))", .utc = null, .local = .{ .min = .{ "2020-01-01 11:00:00+01", false }, .max = .{ "2021-01-01 00:00:00+01", false } } },
        // not a timestamptz column: its range would depend on the writer's zone
        .{ .c = "(w > '2020-01-01 10:30:00+00'::timestamp with time zone)", .utc = null, .local = null },
        .{ .c = "(day > '2020-01-01 10:30:00+00'::timestamp with time zone)", .utc = null, .local = null },
        .{ .c = "((w)::timestamp with time zone > '2020-01-01 10:30:00+00'::timestamp with time zone)", .utc = null, .local = null },
        // values the module does not read
        .{ .c = "(d > '-infinity'::timestamp with time zone)", .utc = null, .local = null },
        .{ .c = "(d < 'infinity'::timestamp with time zone)", .utc = null, .local = null },
        .{ .c = "(d < '294276-12-31'::date)", .utc = null, .local = .{ .max = .{ "294276-12-31 00:00:00+01", false } } },
        .{ .c = "(d < '294278-01-01'::date)", .utc = null, .local = null },
        .{ .c = "(d < now())", .utc = null, .local = null },
    };
    for (cases) |c| {
        const column = c.c[std.mem.findAny(u8, c.c, "dw").?..][0..if (std.mem.indexOf(u8, c.c, "day ") != null) 3 else 1];
        for ([_]?*const datetime.Zone{ null, prague }, [_]?Want{ c.utc, c.local }) |zone, want| {
            errdefer std.debug.print("{s} with a zone: {}\n", .{ c.c, zone != null });
            const got = try columnBoundsIn(testing.allocator, c.c, &zcols, column, zone) orelse {
                try testing.expect(want == null);
                continue;
            };
            defer for ([_]?Bound{ got.min, got.max }) |b| if (b) |x| testing.allocator.free(x.text);
            const w = want orelse return error.TestUnexpectedResult;
            for ([_]?Bound{ got.min, got.max }, [_]?End{ w.min, w.max }) |g, x| {
                const end = x orelse {
                    try testing.expect(g == null);
                    continue;
                };
                const b = g orelse return error.TestUnexpectedResult;
                try testing.expectEqualStrings(end[0], b.text);
                try testing.expectEqual(Type.timestamptz, b.type);
                try testing.expectEqual(end[1], b.inclusive);
            }
        }
    }
    // the two-argument form is the one without a zone
    const b = (try columnBounds(testing.allocator, "(d > '2020-01-01 10:30:00+00'::timestamp with time zone)", &zcols, "d")).?;
    defer testing.allocator.free(b.min.?.text);
    try testing.expectEqualStrings("2020-01-01 10:30:00+00", b.min.?.text);
}

test "rules over timestamps, with the caller's clock and time zone" {
    // definitions and answers of PostgreSQL 17.12, TimeZone Europe/Prague
    const hcols = [_]Column{
        .{ .name = "changed_at", .type = .of("timestamp with time zone") },
        .{ .name = "started_at", .type = .of("timestamp without time zone") },
        .{ .name = "ended_at", .type = .of("timestamp(0) without time zone") },
        .{ .name = "due", .type = .date },
        .{ .name = "at", .type = .of("time without time zone") },
        .{ .name = "span", .type = .of("interval") },
    };
    const prague = tz.find("Europe/Prague").?;
    // 2026-03-30 10:00:00+02, after the change to summer time
    const now: i64 = 1_774_857_600_000_000;
    const row: Row = .{
        .values = &.{ "2026-03-28 10:00:00+01", "2026-03-30 08:00:00", "2026-03-30 07:59:59", "2026-03-30", "17:00:00", "08:00:00.000001" },
        .now = now,
        .time_zone = prague,
    };
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "CHECK ((changed_at > (CURRENT_DATE - 7)))", "t" },
        .{ "CHECK ((changed_at < (now() - '01:00:00'::interval)))", "t" },
        .{ "CHECK ((ended_at >= started_at))", "f" },
        .{ "CHECK ((span <= '08:00:00'::interval))", "f" },
        .{ "CHECK ((changed_at <= CURRENT_TIMESTAMP))", "t" },
        .{ "CHECK ((started_at < LOCALTIMESTAMP))", "t" },
        .{ "CHECK (((at >= '08:00:00'::time without time zone) AND (at <= '17:00:00'::time without time zone)))", "t" },
        .{ "CHECK (((started_at)::date = due))", "t" },
    };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for (cases) |c| {
        var e = try compile(testing.allocator, checkCondition(c[0]).?, &hcols, null);
        defer e.deinit(testing.allocator);
        errdefer std.debug.print("{s}\n", .{c[0]});
        try testing.expectEqualStrings(c[1], (try e.text(a, row)).?);
    }
    const values = [_]struct { []const u8, []const u8 }{
        .{ "now()", "2026-03-30 10:00:00+02" },
        .{ "transaction_timestamp()", "2026-03-30 10:00:00+02" },
        .{ "CURRENT_DATE", "2026-03-30" },
        .{ "LOCALTIMESTAMP", "2026-03-30 10:00:00" },
        .{ "LOCALTIME", "10:00:00" },
        .{ "now() - changed_at", "1 day 23:00:00" },
        // a day in the zone's calendar is 23 hours across the change
        .{ "changed_at + interval '1 day'", "2026-03-29 10:00:00+02" },
        .{ "changed_at + interval '24 hours'", "2026-03-29 11:00:00+02" },
        .{ "'2026-03-29 02:30'::timestamptz", "2026-03-29 03:30:00+02" },
        .{ "'2026-10-25 02:30'::timestamptz", "2026-10-25 02:30:00+01" },
        .{ "due + at", "2026-03-30 17:00:00" },
        .{ "ended_at - started_at", "-00:00:01" },
        // the range is the instant's: the wall clock may be past its last year
        .{ "'294276-12-31 23:59:59+00'::timestamptz", "294277-01-01 00:59:59+01" },
        .{ "'294277-01-01 00:59:59'::timestamptz", "294277-01-01 00:59:59+01" },
    };
    for (values) |c| {
        var e = try compile(testing.allocator, c[0], &hcols, null);
        defer e.deinit(testing.allocator);
        errdefer std.debug.print("{s}\n", .{c[0]});
        try testing.expectEqualStrings(c[1], (try e.text(a, row)).?);
    }
    // a literal past the range is refused when compiled, as the server's parser does
    for ([_][]const u8{ "'294277-01-01 01:00:00+01'::timestamptz", "'294277-01-01 00:59:59'::timestamp" }) |src|
        try testing.expectError(error.InvalidLiteral, compile(testing.allocator, src, &hcols, null));
    // what the caller did not give is the server's to answer
    for ([_]struct { []const u8, Row }{
        .{ "now()", .{ .values = row.values, .time_zone = prague } },
        .{ "CURRENT_DATE", .{ .values = row.values, .time_zone = prague } },
        .{ "CURRENT_DATE", .{ .values = row.values, .now = now } },
        .{ "LOCALTIMESTAMP", .{ .values = row.values, .now = now } },
        .{ "changed_at", .{ .values = row.values } },
        .{ "changed_at > due", .{ .values = row.values } },
        .{ "changed_at + interval '1 day'", .{ .values = row.values } },
        .{ "'2026-01-01 10:00'::timestamptz", .{ .values = row.values } },
    }) |c| {
        var e = try compile(testing.allocator, c[0], &hcols, null);
        defer e.deinit(testing.allocator);
        errdefer std.debug.print("{s}\n", .{c[0]});
        try testing.expectError(error.Unsupported, e.text(a, c[1]));
    }
    // an offset written, or an hour that is no matter of the calendar, needs no zone
    for ([_]struct { []const u8, []const u8 }{
        .{ "changed_at > '2026-03-28 08:00:00+00'", "t" },
        .{ "changed_at + interval '1 hour' = '2026-03-28 11:00:00+01'", "t" },
        .{ "now() > changed_at", "t" },
    }) |c| {
        var e = try compile(testing.allocator, c[0], &hcols, null);
        defer e.deinit(testing.allocator);
        try testing.expectEqualStrings(c[1], (try e.text(a, .{ .values = row.values, .now = now })).?);
    }
    // CURRENT_DATE given outright wins over the clock
    var day = try compile(testing.allocator, "CURRENT_DATE", &hcols, null);
    defer day.deinit(testing.allocator);
    try testing.expectEqualStrings("2024-10-04", (try day.text(a, .{ .values = row.values, .today = 20_000, .now = now, .time_zone = prague })).?);
}

test "quarters, trimming characters of several bytes, no integer minus a date" {
    // answers of PostgreSQL 17.12
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for ([_]struct { []const u8, []const u8 }{
        .{ "extract(quarter from date '2026-05-01')", "2" },
        .{ "extract(quarter from date '2026-12-31')", "4" },
        .{ "extract(quarter from date '2026-03-31')", "1" },
        .{ "rtrim('xéé', 'é')", "x" },
        .{ "btrim('éxé', 'é')", "x" },
        .{ "rtrim('xé', 'ěé')", "x" },
    }) |c| {
        var e = try compile(testing.allocator, c[0], &.{}, null);
        defer e.deinit(testing.allocator);
        errdefer std.debug.print("{s}\n", .{c[0]});
        try testing.expectEqualStrings(c[1], (try e.text(arena.allocator(), .{ .values = &.{} })).?);
    }
    // 42883 on the server
    for ([_][]const u8{ "1 - CURRENT_DATE", "1.5 + CURRENT_DATE" }) |src|
        try testing.expectError(error.TypeMismatch, compile(testing.allocator, src, &.{}, null));
    // the SQL standard's `time with time zone` is a type the module does not have
    for ([_][]const u8{ "'10:00'::time with time zone", "CAST('10:00' AS time with time zone)" }) |src|
        try testing.expectError(error.Unsupported, compile(testing.allocator, src, &.{}, null));
}

test "BETWEEN SYMMETRIC: the bounds in either order, as the server expands it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    // PostgreSQL: `a BETWEEN SYMMETRIC x AND y` is `(a >= x AND a <= y) OR (a >= y AND a <= x)`, and
    // `a NOT BETWEEN SYMMETRIC x AND y` is `(a < x OR a > y) AND (a < y OR a > x)`
    for ([_][2][]const u8{
        .{ "5 BETWEEN SYMMETRIC 10 AND 1", "t" },
        .{ "5 BETWEEN SYMMETRIC 1 AND 10", "t" },
        .{ "11 BETWEEN SYMMETRIC 10 AND 1", "f" },
        .{ "0 BETWEEN SYMMETRIC 1 AND 10", "f" },
        .{ "10 BETWEEN SYMMETRIC 10 AND 1", "t" },
        .{ "1 BETWEEN SYMMETRIC 10 AND 1", "t" },
        .{ "5 BETWEEN ASYMMETRIC 10 AND 1", "f" },
        .{ "5 NOT BETWEEN SYMMETRIC 10 AND 1", "f" },
        .{ "11 NOT BETWEEN SYMMETRIC 10 AND 1", "t" },
        .{ "0 NOT BETWEEN SYMMETRIC 1 AND 10", "t" },
        .{ "5 BETWEEN SYMMETRIC 5 AND 5", "t" },
        // a value equal to a bound is inside, in either order, and is not "not between"
        .{ "1 BETWEEN SYMMETRIC 1 AND 10", "t" },
        .{ "10 BETWEEN SYMMETRIC 1 AND 10", "t" },
        .{ "1 NOT BETWEEN SYMMETRIC 1 AND 10", "f" },
        .{ "10 NOT BETWEEN SYMMETRIC 1 AND 10", "f" },
        .{ "1 NOT BETWEEN SYMMETRIC 10 AND 1", "f" },
        .{ "10 NOT BETWEEN SYMMETRIC 10 AND 1", "f" },
        .{ "5 NOT BETWEEN SYMMETRIC 5 AND 5", "f" },
        .{ "6 NOT BETWEEN SYMMETRIC 5 AND 5", "t" },
        .{ "4.5 BETWEEN SYMMETRIC 10 AND 1.5", "t" },
        // a NULL anywhere: the three-valued logic of the expansion
        .{ "7 BETWEEN SYMMETRIC NULL AND 5", "null" },
        .{ "7 NOT BETWEEN SYMMETRIC 5 AND NULL", "null" },
        .{ "NULL::int BETWEEN SYMMETRIC 1 AND 2", "null" },
        .{ "NULL::int NOT BETWEEN SYMMETRIC 2 AND 1", "null" },
        // a bound read twice is computed once and decides the same way both times
        .{ "5 BETWEEN SYMMETRIC (2 * 5) AND (1 + 0)", "t" },
    }) |c| {
        var e = try compile(testing.allocator, c[0], &.{}, null);
        defer e.deinit(testing.allocator);
        errdefer std.debug.print("{s}\n", .{c[0]});
        const got = try e.text(arena.allocator(), .{ .values = &.{} });
        try testing.expectEqualStrings(c[1], got orelse "null");
    }
    // 42601 on the server: one keyword, both bounds
    for ([_][]const u8{ "1 BETWEEN SYMMETRIC 1", "1 BETWEEN SYMMETRIC ASYMMETRIC 1 AND 2", "1 BETWEEN SYMMETRIC 1 AND 2 LIKE 'a'" }) |src|
        try testing.expectError(error.Syntax, compile(testing.allocator, src, &.{}, null));
}

test "the constraint definitions of other kinds have no condition" {
    try testing.expectEqual(@as(?[]const u8, null), checkCondition("PRIMARY KEY (id)"));
    try testing.expectEqual(@as(?[]const u8, null), checkCondition("CHECK ("));
    try testing.expectEqual(@as(?[]const u8, null), checkCondition("CHECK ((a > 0)) AND MORE"));
    try testing.expectEqualStrings("(a > 0)", checkCondition("CHECK ((a > 0)) NO INHERIT").?);
    try testing.expectEqualStrings("(a > 0)", checkCondition("CHECK ((a > 0)) NO INHERIT NOT VALID").?);
}

test "what is refused, and where" {
    const cases = [_]struct { CompileError, usize, []const u8 }{
        .{ error.Syntax, 6, "qty + " },
        .{ error.Syntax, 0, "" },
        .{ error.Syntax, 4, "qty qty" },
        .{ error.Syntax, 8, "qty < 1 < 2" },
        .{ error.Syntax, 4, "(qty" },
        .{ error.Syntax, 7, "kind = 'abc" },
        .{ error.UnknownColumn, 5, "sum1 > 0" },
        .{ error.UnknownColumn, 11, "\"due date\" IS NULL" },
        .{ error.Unsupported, 11, "to_regclass(kind) = kind" },
        .{ error.TypeMismatch, 14, "to_char(kind) = kind" },
        .{ error.TypeMismatch, 10, "lower(qty)" },
        .{ error.Unsupported, 14, "upper(paid_at)" },
        .{ error.TypeMismatch, 13, "kind LIKE qty" },
        .{ error.TypeMismatch, 24, "kind LIKE 'a' ESCAPE qty" },
        .{ error.Syntax, 18, "kind ILIKE 'a' || " },
        .{ error.Unsupported, 10, "kind < 'b'" },
        .{ error.Unsupported, 1, "t.qty = 1" },
        .{ error.Unsupported, 1, "t.\"qty\" = 1" },
        .{ error.Syntax, 3, "qty. = 1" },
        .{ error.Unsupported, 15, "paid_at = 'now'" },
        .{ error.Unsupported, 1, "(SELECT 1) = qty" },
        .{ error.TypeMismatch, 10, "kind = qty" },
        .{ error.TypeMismatch, 7, "NOT qty" },
        .{ error.InvalidLiteral, 11, "qty = 'abc'" },
        .{ error.InvalidLiteral, 21, "issued > '2026-02-30'" },
        // the lexer
        .{ error.UnknownColumn, 3, "\u{100} = 1" },
        .{ error.Unsupported, 0, "b'1'" },
        .{ error.Unsupported, 0, "u&'x'" },
        .{ error.Unsupported, 0, "u&\"x\"" },
        .{ error.UnknownColumn, 1, "u&" },
        .{ error.Unsupported, 7, "kind ||/* c */ 'x'" },
        .{ error.Unsupported, 4, "qty !=-1" },
        .{ error.Unsupported, 4, "qty & 2" },
        .{ error.Unsupported, 4, "qty *| 2" },
        .{ error.Syntax, 0, "." },
        .{ error.Syntax, 0, "1e" },
        .{ error.Syntax, 0, "12ab" },
        .{ error.Syntax, 0, "1.2.3" },
        .{ error.Unsupported, 0, "1_000" },
        .{ error.Unsupported, 0, "0x1F" },
        .{ error.Syntax, 0, "E'abc" },
        .{ error.Syntax, 0, "E'abc\\" },
        // chains
        .{ error.Syntax, 15, "kind LIKE 'a%' LIKE 'b'" },
        .{ error.Syntax, 20, "qty BETWEEN 1 AND 2 LIKE 'a'" },
        .{ error.Syntax, 27, "paid IS DISTINCT FROM paid IS NULL" },
        .{ error.Syntax, 7, "qty IS 5" },
        .{ error.Unsupported, 7, "qty IS DOCUMENT" },
        // values and types
        .{ error.Syntax, 0, "* 5" },
        .{ error.Unsupported, 0, "~5" },
        .{ error.UnknownColumn, 4, "foo 5" },
        .{ error.Unsupported, 6, "ARRAY[[1]]" },
        .{ error.Unsupported, 0, "ROW (1, 2)" },
        .{ error.Unsupported, 0, "EXISTS (SELECT 1)" },
        .{ error.Unsupported, 8, "qty IN (SELECT 1)" },
        .{ error.Unsupported, 1, "(WITH x AS (SELECT 1) SELECT 1)" },
        .{ error.Unsupported, 4, "-'5'" },
        .{ error.TypeMismatch, 5, "-kind" },
        .{ error.Unsupported, 8, "-paid_at" },
        .{ error.Unsupported, 15, "kind::character(5)" },
        .{ error.Unsupported, 16, "issued + paid_at" },
        .{ error.Unsupported, 12, "issued + '1'" },
        .{ error.Unsupported, 21, "'2026-01-01' + issued" },
        .{ error.Unsupported, 15, "kind || paid_at" },
        .{ error.Unsupported, 16, "paid_at LIKE 'a'" },
        .{ error.TypeMismatch, 12, "qty LIKE 'a'" },
        // functions
        .{ error.Unsupported, 15, "length(paid_at)" },
        .{ error.TypeMismatch, 12, "length(paid)" },
        .{ error.Unsupported, 9, "coalesce(DISTINCT kind)" },
        .{ error.Unsupported, 19, "greatest(kind, 'a')" },
        .{ error.Unsupported, 13, "mod('5', qty)" },
        .{ error.Unsupported, 8, "abs('5')" },
        .{ error.TypeMismatch, 9, "abs(kind)" },
        .{ error.Unsupported, 12, "abs(paid_at)" },
        .{ error.TypeMismatch, 11, "round(kind)" },
        .{ error.Unsupported, 26, "extract(year from paid_at)" },
        .{ error.TypeMismatch, 23, "extract(year from kind)" },
    };
    var wrong: usize = 0;
    for (cases) |c| {
        var d: Diagnostic = .{};
        if (compile(testing.allocator, c[2], &cols, &d)) |e| {
            var x = e;
            x.deinit(testing.allocator);
            std.debug.print("accepted: {s}\n", .{c[2]});
            wrong += 1;
        } else |e| if (e != c[0] or d.offset != c[1]) {
            std.debug.print("{s}: {t} at {d} ({s})\n", .{ c[2], e, d.offset, d.reason });
            wrong += 1;
        }
    }
    try testing.expectEqual(0, wrong);
}

test "the reason is the innermost one" {
    var d: Diagnostic = .{};
    try testing.expectError(error.Syntax, compile(testing.allocator, "coalesce(qty < 1 < 2)", &cols, &d));
    try testing.expectEqualStrings("comparisons do not chain", d.reason);
}

test "a comment ends an operator" {
    const row = [_]?[]const u8{ null, null, "3", null, "a", null, null };
    try expectText("5", "qty +-- two\n 2", &row);
    try expectText("ax", "kind ||-- c\n 'x'", &row);
}

test "a tree as deep as it may be takes nothing around it" {
    const gpa = testing.allocator;
    var buf: [2][8192]u8 = undefined;
    var text_chain: std.Io.Writer = .fixed(&buf[0]);
    try text_chain.writeAll("kind");
    for (0..max_depth - 1) |_| try text_chain.writeAll("||kind");
    var bool_chain: std.Io.Writer = .fixed(&buf[1]);
    try bool_chain.writeAll("paid");
    for (0..max_depth - 1) |_| try bool_chain.writeAll(" AND paid");
    for ([_]struct { []const u8, []const u8, []const u8 }{
        .{ "", text_chain.buffered(), "" },
        .{ "", bool_chain.buffered(), "" },
    }) |c| {
        var e = try compile(gpa, c[1], &cols, null);
        e.deinit(gpa);
    }
    for ([_]struct { []const u8, []const u8, []const u8 }{
        .{ "", text_chain.buffered(), "||kind" },
        .{ "", text_chain.buffered(), " = kind" },
        .{ "", text_chain.buffered(), " LIKE 'a'" },
        .{ "", text_chain.buffered(), " IS NULL" },
        .{ "", text_chain.buffered(), " = ANY (ARRAY['a', 'b'])" },
        .{ "kind = ANY (ARRAY[", text_chain.buffered(), ", 'b'])" },
        .{ "coalesce('a', ", text_chain.buffered(), ")" },
        .{ "coalesce(", text_chain.buffered(), ", 'a')" },
        .{ "(", text_chain.buffered(), ")::date" },
        .{ "CASE WHEN paid THEN ", text_chain.buffered(), " END" },
        .{ "CASE WHEN paid THEN 'a' ELSE ", text_chain.buffered(), " END" },
        .{ "", bool_chain.buffered(), " AND paid" },
        .{ "", bool_chain.buffered(), " OR paid" },
        .{ "NOT (", bool_chain.buffered(), ")" },
        .{ "CASE WHEN ", bool_chain.buffered(), " THEN 1 END" },
    }) |c| {
        const src = try std.mem.concat(gpa, u8, &.{ c[0], c[1], c[2] });
        defer gpa.free(src);
        testing.expectError(error.TooDeep, compile(gpa, src, &cols, null)) catch |e| {
            std.debug.print("{s}…{s}\n", .{ c[0], c[2] });
            return e;
        };
    }
    // parentheses around an empty array have nothing else to stop them
    for ([_]usize{ 248, 249 }) |n| {
        const left: [249]u8 = @splat('(');
        const right: [249]u8 = @splat(')');
        const src = try std.mem.concat(gpa, u8, &.{ "qty = ANY (", left[0..n], "ARRAY[]::int[]", right[0..n], ")" });
        defer gpa.free(src);
        if (compile(gpa, src, &cols, null)) |e| {
            var x = e;
            x.deinit(gpa);
            try testing.expectEqual(248, n);
        } else |e| {
            try testing.expectEqual(error.TooDeep, e);
            try testing.expectEqual(249, n);
        }
    }
}

test "too deep is refused, before and after the parser's own nesting" {
    var buf: [4 * max_depth + 8]u8 = undefined;
    @memset(buf[0..max_depth], '(');
    try testing.expectError(error.TooDeep, compile(testing.allocator, buf[0..max_depth], &cols, null));
    try testing.expectError(error.Syntax, compile(testing.allocator, buf[0 .. max_depth - 1], &cols, null));
    // 1+1+1+… nests only in the tree
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeAll("1");
    for (0..max_depth - 1) |_| try w.writeAll("+1");
    var e = try compile(testing.allocator, w.buffered(), &cols, null);
    e.deinit(testing.allocator);
    try w.writeAll("+1");
    try testing.expectError(error.TooDeep, compile(testing.allocator, w.buffered(), &cols, null));
}

test "an IN list stops where the server's does" {
    // answers of PostgreSQL 17.11; qty = 12, price = 0
    const row = [_]?[]const u8{ null, null, "12", "0", null, null, null };
    try expectText("t", "qty IN (12, qty / price)", &row);
    try expectText("t", "qty IN (qty + price, qty / price)", &row);
    try expectText("f", "qty NOT IN (12, qty / price)", &row);
    // two constants are an array, ahead of the rest
    try expectText("t", "qty IN (qty / price, 12, 3)", &row);
    try expectText("t", "qty IN (NULL, qty)", &row);
    try expectText(null, "qty IN (NULL, price)", &row);
    try expectText(null, "qty NOT IN (NULL, 1, price)", &row);
    for ([_][]const u8{
        "qty IN (qty / price, 12)", "qty IN (qty / price)",               "qty IN (NULL, qty / price)",
        "qty IN (12, 1 / 0)",       "qty = ANY (ARRAY[12, qty / price])",
    }) |src| try testing.expectError(error.DivisionByZero, expectText(null, src, &row));
}

test "an operand used twice is computed once" {
    // each would double, or triple, the work of the one inside it
    const forms = [_][2][]const u8{
        .{ "CASE WHEN (", ") BETWEEN 1 AND 12 THEN 1 ELSE 0 END" },
        .{ "CASE WHEN (", ") NOT BETWEEN 1 AND 12 THEN 0 ELSE 1 END" },
        .{ "CASE (", ") WHEN 7 THEN 0 WHEN 8 THEN 0 ELSE 1 END" },
        .{ "CASE WHEN (", ") IN (qty + 1, qty - 11, 5) THEN 1 ELSE 0 END" },
    };
    var buf: [8192]u8 = undefined;
    for (forms) |f| {
        var w: std.Io.Writer = .fixed(&buf);
        for (0..40) |_| try w.writeAll(f[0]);
        try w.writeAll("qty - 11");
        for (0..40) |_| try w.writeAll(f[1]);
        try expectText("1", w.buffered(), &.{ null, null, "12", null, null, null, null });
    }
}

test "LIKE goes back to what stands behind the last %" {
    // answers of PostgreSQL 19.0
    try expectText("f", "'aXbc' LIKE '%Xc'", &.{});
    try expectText("t", "'aXbXc' LIKE '%Xc'", &.{});
}

test "lower, upper and ILIKE change the case as the collation's provider does" {
    // answers of PostgreSQL 17.12: the default collation en_US.utf8 (glibc),
    // the same expression with COLLATE "und-x-icu", and with COLLATE "C"
    const cases = [_]struct { CaseMapping, []const u8, []const u8 }{
        .{ .simple, "lower('ÀΣİǅ')", "àσiǆ" },
        .{ .simple, "upper('ßǅﬁ')", "ßǄﬁ" },
        .{ .simple, "upper('ǆ') || lower('\u{212A}')", "Ǆk" },
        .{ .full, "lower('AΣ b')", "aς b" },
        .{ .full, "lower('İ')", "i\u{307}" },
        .{ .full, "upper('ß') || upper('ﬁ') || upper('ŉ')", "SSFIʼN" },
        .{ .ascii, "lower('ÀΣİ AB')", "ÀΣİ ab" },
        .{ .ascii, "upper('àb')", "àB" },
        .{ .simple, "'ABC' ILIKE 'a_C'", "t" },
        .{ .simple, "'ŽLUŤ' ILIKE 'žluť'", "t" },
        .{ .simple, "'ΑΣ' ILIKE 'ας'", "f" },
        .{ .full, "'ΑΣ' ILIKE 'ας'", "t" },
        .{ .ascii, "'X' ILIKE 'x'", "t" },
        .{ .ascii, "'É' ILIKE 'é'", "f" },
        .{ .simple, "'É' NOT ILIKE 'é'", "f" },
        .{ .simple, "'É' !~~* 'é'", "f" },
        .{ .simple, "'É' ~~* 'é'", "t" },
    };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for (cases) |c| {
        var e = try compileWith(testing.allocator, c[1], &cols, .{ .case_mapping = c[0] }, null);
        defer e.deinit(testing.allocator);
        errdefer std.debug.print("{t}: {s}\n", .{ c[0], c[1] });
        try testing.expectEqualStrings(c[2], (try e.text(arena.allocator(), .{ .values = &.{} })).?);
    }
    // a text that is no UTF-8 is not the server's
    var e = try compileWith(testing.allocator, "lower(kind)", &cols, .{}, null);
    defer e.deinit(testing.allocator);
    try testing.expectError(error.Unsupported, e.value(arena.allocator(), .{ .values = &.{ null, null, null, null, "\xff" } }));
    // a first byte that promises a second the text does not have
    try testing.expectError(error.Unsupported, e.value(arena.allocator(), .{ .values = &.{ null, null, null, null, "\xc3(" } }));
    var full = try compileWith(testing.allocator, "upper(kind)", &cols, .{ .case_mapping = .full }, null);
    defer full.deinit(testing.allocator);
    try testing.expectError(error.Unsupported, full.value(arena.allocator(), .{ .values = &.{ null, null, null, null, "a\xc3" } }));
}

test "LIKE … ESCAPE, and the like_escape the server prints for it" {
    // answers of PostgreSQL 17.12
    const row = [_]?[]const u8{ null, null, null, null, "a%b", null, null };
    try expectText("t", "kind LIKE 'a!%b' ESCAPE '!'", &row);
    try expectText("f", "kind LIKE 'a!%c' ESCAPE '!'", &row);
    try expectText("t", "'a\\b' LIKE 'a\\b' ESCAPE '!'", &row);
    try expectText("t", "'a\\b' LIKE 'a\\b' ESCAPE ''", &row);
    try expectText("t", "'a!b' LIKE 'a!!b' ESCAPE '!'", &row);
    try expectText("f", "'a\\b' LIKE 'a\\b' ESCAPE '\\'", &row);
    try expectText("f", "'aŘb' LIKE 'ař_' ESCAPE 'ř'", &row);
    try expectText(null, "'x' LIKE 'x' ESCAPE NULL", &row);
    try expectText("t", "kind ~~ like_escape('a!%b'::text, '!'::text)", &row);
    try expectText("t", "'A%B' ~~* like_escape('a!%b'::text, '!'::text)", &row);
    try expectText("t", "'A%B' ILIKE 'a!%b' ESCAPE '!'", &row);
    try expectText("a\\\\b\\%", "like_escape('a\\b!%', '!')", &row);
    try testing.expectError(error.InvalidPattern, expectText(null, "'ab' LIKE 'a!' ESCAPE '!'", &row));
    try testing.expectError(error.InvalidPattern, expectText(null, "'x' LIKE 'x' ESCAPE 'ab'", &row));
}

test "the backslash escapes of an E'' string, as the server's lexer reads them" {
    const values = [_]struct { []const u8, []const u8 }{
        // hex: one or two digits; no digit is the letter itself
        .{ "AJ", "E'\\x41\\x4A'" },          .{ "A1", "E'\\x411'" },                             .{ "\x04g", "E'\\x4g'" },         .{ "xg", "E'\\xg'" },
        .{ "\x7f", "E'\\x7f'" },
        // octal: one to three digits, the value cut to a byte
                    .{ "AA2", "E'\\101\\1012'" },                       .{ "A", "E'\\501'" },             .{ "\x07", "E'\\7'" },
        .{ "\x018", "E'\\18'" },             .{ "\x3f", "E'\\77'" },
        // two escaped bytes that are one character
        .{ "ž", "E'\\xc5\\xbe'" },
        .{ "ž", "E'\\305\\276'" },
        // Unicode: four or eight digits, a surrogate pair from two escapes of either kind
        .{ "ž😀", "E'\\u017e\\U0001F600'" },
        .{ "😀", "E'\\uD83D\\uDE00'" },
        .{ "😀", "E'\\uD83D\\U0000DE00'" },
        .{ "😀", "E'\\U0000D83D\\uDE00'" },
        .{ "\u{10FFFF}", "E'\\U0010FFFF'" }, .{ "\u{10000}", "E'\\uD800\\uDC00'" },              .{ "\u{1}", "E'\\u0001'" },       .{ "\u{D7FF}\u{E000}", "E'\\uD7FF\\uE000'" },
        .{ "\u{1}5", "E'\\u00015'" },
        // the letters, and any other character is itself
               .{ "\x08\x0c\n\r\t\x0b", "E'\\b\\f\\n\\r\\t\\v'" }, .{ "q8'\\", "E'\\q\\8\\'\\\\'" },
        .{ "ž", "E'\\ž'" },
        .{ "a''b", "E'a\\'''b'" },
    };
    for (values) |c| try expectText(c[0], c[1], &.{});

    const refused = [_]struct { CompileError, []const u8 }{
        // a zero byte, or bytes that are no UTF-8: 22021
        .{ error.InvalidLiteral, "E'\\x00'" },        .{ error.InvalidLiteral, "E'\\0'" },             .{ error.InvalidLiteral, "E'a\\400'" },
        .{ error.InvalidLiteral, "E'\\xc5'" },        .{ error.InvalidLiteral, "E'\\xc5a'" },          .{ error.InvalidLiteral, "E'\\777'" },
        .{ error.InvalidLiteral, "E'\\x80'" },        .{ error.InvalidLiteral, "E'\\xed\\xa0\\x80'" }, .{ error.InvalidLiteral, "E'\\xf4\\x90\\x80\\x80'" },
        // too few digits after \u or \U: 22025
        .{ error.InvalidLiteral, "E'\\u12'" },        .{ error.InvalidLiteral, "E'\\u'" },             .{ error.InvalidLiteral, "E'\\U0001F60'" },
        .{ error.InvalidLiteral, "E'\\uD83D\\u12'" }, .{ error.InvalidLiteral, "E'\\u12" },            .{ error.InvalidLiteral, "E'\\U0001F60" },
        // a lone surrogate, an escape of no character: 42601
        .{ error.Syntax, "E'\\uD83D'" },              .{ error.Syntax, "E'\\uD83Dx'" },                .{ error.Syntax, "E'\\uD83D\\x41'" },
        .{ error.Syntax, "E'\\uDE00'" },              .{ error.Syntax, "E'\\uD83D\\uD83D'" },          .{ error.Syntax, "E'\\U00110000'" },
        .{ error.Syntax, "E'\\u0000'" },              .{ error.Syntax, "E'\\UFFFFFFFF'" },             .{ error.Syntax, "E'\\uD83D\\U0001F600'" },
        .{ error.Syntax, "E'\\uDBFF\\uE000'" },       .{ error.Syntax, "E'\\uDC00'" },                 .{ error.Syntax, "E'\\uDFFF'" },
        .{ error.Syntax, "E'\\uD83DxuDE00'" },        .{ error.Syntax, "E'\\uDBFF\\uDBFF'" },          .{ error.Syntax, "E'\\uD83D" },
        .{ error.Syntax, "E'\\uD83D\\" },             .{ error.Syntax, "E'\\x4" },                     .{ error.Syntax, "E'\\12" },
    };
    for (refused) |c| {
        var d: Diagnostic = .{};
        errdefer std.debug.print("{s}: {s}\n", .{ c[1], d.reason });
        try testing.expectError(c[0], compile(testing.allocator, c[1], &cols, &d));
        try testing.expectEqual(@as(usize, 0), d.offset);
    }
}

test "a record shorter than the columns" {
    try testing.expectError(error.Unsupported, expectText(null, "qty", &.{ "t", null }));
}

test "values the module has no form for are left to the server" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var e = try compile(testing.allocator, "price > 0", &cols, null);
    defer e.deinit(testing.allocator);
    try testing.expectError(error.Unsupported, e.value(a, .{ .values = &.{ null, null, null, "NaN", null, null, null } }));
    try testing.expectError(error.Unsupported, e.value(a, .{ .values = &.{ null, null, null, "-Infinity", null, null, null } }));
    try testing.expectError(error.InvalidText, e.value(a, .{ .values = &.{ null, null, null, "12,5", null, null, null } }));
    // forms PostgreSQL 16 and later know; an exponent or a scale past what is kept
    for ([_][]const u8{ "1_000", "0x1F", "1e1001", "1e-16384" }) |x|
        try testing.expectError(error.Unsupported, e.value(a, .{ .values = &.{ null, null, null, x, null, null, null } }));
    for ([_][]const u8{ "1e1000", "1e-16383" }) |x| try testing.expect((try e.value(a, .{ .values = &.{ null, null, null, x, null, null, null } })).bool);
    var i = try compile(testing.allocator, "qty", &cols, null);
    defer i.deinit(testing.allocator);
    for ([_][]const u8{ "1_000", "0x1F" }) |x| try testing.expectError(error.Unsupported, i.value(a, .{ .values = &.{ null, null, x } }));
    for ([_][]const u8{ "1.5", "1-5" }) |x| try testing.expectError(error.InvalidText, i.value(a, .{ .values = &.{ null, null, x } }));
    var day = try compile(testing.allocator, "issued", &cols, null);
    defer day.deinit(testing.allocator);
    for ([_][]const u8{ "99-01-01", "10000000-01-01", "2026-01-1", "2026-01-011", "2026-01x01", "2026-1-001" }) |x|
        try testing.expectError(error.Unsupported, day.value(a, .{ .values = &.{ null, null, null, null, null, x } }));
    // a text that is not UTF-8 is trimmed byte by byte
    try expectText("\x80", "rtrim(kind)", &.{ null, null, null, null, "\x80 " });
    var t = try compile(testing.allocator, "issued < CURRENT_DATE", &cols, null);
    defer t.deinit(testing.allocator);
    try testing.expectError(error.Unsupported, t.value(a, .{ .values = &.{ null, null, null, null, null, "2026-01-01", null } }));
    try testing.expectError(error.Unsupported, t.value(a, .{ .values = &.{ null, null, null, null, null, "15.3.2026", null }, .today = 0 }));
}

test "compile frees what it took when memory runs out" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: Allocator) !void {
            var e = try compile(gpa, "CASE WHEN paid THEN round(qty * price, 2) ELSE 0 END > 10.5 AND kind IN ('a', E'b\\n')", &cols, null);
            defer e.deinit(gpa);
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            _ = try e.value(arena.allocator(), .{ .values = &.{ "t", null, "3", "4.25", "a", null, null } });
        }
    }.run, .{});
}

test "type names" {
    try testing.expectEqual(Type.int4, Type.of("int4"));
    try testing.expectEqual(Type.numeric, Type.of("numeric(12,2)"));
    try testing.expectEqual(Type.text, Type.of("character varying(20)"));
    try testing.expectEqual(Type.other, Type.of("bpchar"));
    try testing.expectEqual(Type.other, Type.of(""));
    // the names of arrays: `pg_type.typname`, and SQL's with any number of brackets
    for ([_]struct { []const u8, Type }{
        .{ "_int4", .int4_array },                                                             .{ "integer[]", .int4_array },
        .{ "numeric(12,2)[]", .numeric_array },                                                .{ "integer[3][]", .int4_array },
        .{ "_varchar", .varchar_array },                                                       .{ "character varying(9)[]", .varchar_array },
        .{ "text[]", .text_array },                                                            .{ "_text", .text_array },
        .{ "timestamp(3) with time zone[]", .timestamptz_array },                              .{ "_timestamp", .timestamp_array },
        .{ "bool[]", .bool_array },                                                            .{ "smallint[]", .int2_array },
        .{ "bigint[]", .int8_array },                                                          .{ "date[]", .date_array },
        .{ "time without time zone[]", .time_array },                                          .{ "interval[]", .interval_array },
        .{ "jsonb[]", .jsonb_array },                                                          .{ "json[]", .other },
        .{ "_json", .other },                                                                  .{ "uuid[]", .other },
        .{ "_uuid", .other },                                                                  .{ "_", .other },
        .{ "integer[x]", .other },                                                             .{ "integer[] x", .other },
        .{ "_bpchar", .other },                                                                .{ "[]", .other },
        .{ "a_name_of_a_type_longer_than_any_the_module_has_and_sixty_four_bytes[]", .other },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        try testing.expectEqual(c[1], Type.of(c[0]));
    }
}

test "text functions: SUBSTRING by place and by pattern" {
    const row = [_]?[]const u8{ null, null, "2", null, "abc", null, null };
    try expectText("bc", "substring(kind from 2)", &row);
    try expectText("b", "substring(kind from qty for 1)", &row);
    try expectText("ab", "substring(kind for 2)", &row);
    try expectText("3", "strpos(kind, 'b') + position('' in kind)", &row);
    // a text where the place stands is a pattern
    try expectText(null, "substring(kind, '2')", &row);
    try expectText("bc", "substring(kind from 'b.')", &row);
    try expectText("abc", "substring(kind, kind)", &row);
    try expectText("b", "substring(kind from 'a#\"b#\"c' for '#')", &row);
    try expectText("b", "substring(kind similar '%#\"b#\"%' escape '#')", &row);
    try expectText("b", "substring(kind, '_#\"_#\"_', '#')", &row);
    // a literal place beside a number count is a number
    try testing.expectError(error.InvalidLiteral, compile(testing.allocator, "substring(kind from 'b' for 2)", &cols, null));
    try testing.expectError(error.NegativeLength, expectText(null, "substr(kind, 1, -1)", &row));
}

test "extract and date_trunc: what the module refuses" {
    const tcols = [_]Column{ .{ .name = "o", .type = .timestamptz }, .{ .name = "k", .type = .interval }, .{ .name = "t", .type = .text }, .{ .name = "w", .type = .timestamp } };
    for ([_][]const u8{
        "extract(dow from k)",  "extract(julian from k)", "extract(timezone from w)",        "extract(timezone from k)",                    "date_trunc('week', k)",
        "date_trunc('foo', o)", "date_trunc(t, o)",       "date_trunc('day', '2026-01-01')", "date_trunc('a_unit_longer_than_sixteen', o)", "extract(century from '10:00'::time)",
        "o AT LOCAL",
    }) |src| {
        try testing.expectError(error.Unsupported, compile(testing.allocator, src, &tcols, null));
    }
    try testing.expectError(error.TypeMismatch, compile(testing.allocator, "date_trunc(1, o)", &tcols, null));
    try testing.expectError(error.TypeMismatch, compile(testing.allocator, "extract(year from t)", &tcols, null));
}

test "double precision is only the factor of an interval; age from today is the server's" {
    const tcols = [_]Column{ .{ .name = "k", .type = .interval }, .{ .name = "p", .type = .numeric }, .{ .name = "w", .type = .timestamp } };
    for ([_][]const u8{ "p::double precision", "(p)::double precision + 1", "p::float8 = 1", "age('2026-01-01')", "k * '2'" }) |src| {
        try testing.expectError(error.Unsupported, compile(testing.allocator, src, &tcols, null));
    }
    var e = try compile(testing.allocator, "k * (p)::double precision", &tcols, null);
    defer e.deinit(testing.allocator);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqualStrings("15 days", (try e.text(arena.allocator(), .{ .values = &.{ "1 mon", "0.5", null } })).?);
    // a literal cast to it is read as the number it spells
    var lit = try compile(testing.allocator, "'1.5'::double precision * k", &tcols, null);
    defer lit.deinit(testing.allocator);
    try testing.expectEqualStrings("3 days", (try lit.text(arena.allocator(), .{ .values = &.{ "2 days", null, null } })).?);
    // a factor that is no double: 22003
    try testing.expectError(error.OutOfRange, e.text(arena.allocator(), .{ .values = &.{ "1 mon", "1e400", null } }));
}
