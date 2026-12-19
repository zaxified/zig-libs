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

pub const meta = .{
    .doc = "A subset of PostgreSQL scalar expressions compiled against a record's columns and computed on the client with the server's results: three-valued logic, numeric arithmetic with display scales and half-away rounding, integer overflow, dates, CASE, IN, BETWEEN, LIKE, COALESCE and the text pg_get_constraintdef prints; what it does not know it refuses, so a CHECK constraint can be tested before the write and the rest left to the server",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "PostgreSQL's expression evaluation (parse_expr.c's type resolution, numeric.c, like_match.c), checked against a live server",
    .deps = .{ "decimal", "datefmt" },
};

pub const Type = ast.Type;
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

    pub fn deinit(e: *Expr, gpa: Allocator) void {
        e.arena.promote(gpa).deinit();
        e.* = undefined;
    }

    /// The value over `row`. Its memory is `arena`'s, or `row`'s.
    pub fn value(e: *const Expr, arena: Allocator, row: Row) EvalError!Value {
        return eval.run(arena, e.root, e.slots, row);
    }

    /// The value as the server would return it in text; null for NULL, `t`
    /// and `f` for booleans.
    pub fn text(e: *const Expr, arena: Allocator, row: Row) EvalError!?[]const u8 {
        return eval.print(arena, try e.value(arena, row));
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

/// Reads `text` as an expression over `columns`. `diag` learns where and
/// why it was refused.
pub fn compile(gpa: Allocator, text: []const u8, columns: []const Column, diag: ?*Diagnostic) CompileError!Expr {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    var p: parse.Parser = .{ .arena = arena.allocator(), .src = text, .columns = columns };
    const root = p.run() catch |e| {
        if (diag) |d| d.* = .{ .offset = p.tok.at, .reason = p.reason };
        return e;
    };
    std.mem.sort(u32, p.used.items, {}, std.sort.asc(u32));
    return .{ .arena = arena.state, .root = root, .type = root.type, .columns = p.used.items, .slots = p.slots };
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
    // `decimal` reads 100 000 digits: a longer value is the server's to judge
    try testing.expectError(error.Unsupported, sq.text(a, .{ .values = &.{ null, null, null, huge, null, null, null } }));
}

test "the constraint definitions of other kinds have no condition" {
    try testing.expectEqual(@as(?[]const u8, null), checkCondition("PRIMARY KEY (id)"));
    try testing.expectEqual(@as(?[]const u8, null), checkCondition("CHECK ("));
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
        .{ error.Unsupported, 5, "lower(kind) = kind" },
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
    };
    for (cases) |c| {
        var d: Diagnostic = .{};
        if (compile(testing.allocator, c[2], &cols, &d)) |e| {
            var x = e;
            x.deinit(testing.allocator);
            std.debug.print("accepted: {s}\n", .{c[2]});
            return error.TestUnexpectedResult;
        } else |e| if (e != c[0] or d.offset != c[1]) {
            std.debug.print("{s}: {t} at {d} ({s})\n", .{ c[2], e, d.offset, d.reason });
            return error.TestUnexpectedResult;
        }
    }
}

test "too deep is refused, before and after the parser's own nesting" {
    var buf: [4 * max_depth + 8]u8 = undefined;
    @memset(buf[0 .. max_depth + 1], '(');
    try testing.expectError(error.TooDeep, compile(testing.allocator, buf[0 .. max_depth + 1], &cols, null));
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
    try testing.expectEqual(Type.other, Type.of("_int4"));
    try testing.expectEqual(Type.other, Type.of("integer[]"));
    try testing.expectEqual(Type.other, Type.of(""));
}
