// SPDX-License-Identifier: MIT

//! What a consumer of `pgexpr` does: a form compiles the `CHECK` constraints the catalog prints
//! for a table, tests an unsaved record against them before the write, computes a derived field,
//! reads the range a constraint allows a column (for an editor's limits), filters with ILIKE and
//! date arithmetic, and leaves to the server whatever the module refuses. No server is needed:
//! the record's values are in PostgreSQL's text form. Checks only what the module documents.
//!
//! This is an example in the gate sense -- it is built by `zig build check-examples` against
//! the PUBLISHED module (`deps` only, no `test_deps`, no access to anything the module does
//! not export).

const std = @import("std");
const pgexpr = @import("pgexpr");

/// A check that survives every optimize mode (the examples are RUN in the lane's mode; a
/// debug-only assert would vanish in ReleaseFast).
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

const columns = [_]pgexpr.Column{
    .{ .name = "paid", .type = .of("boolean") },
    .{ .name = "paid_at", .type = .of("timestamp with time zone") },
    .{ .name = "qty", .type = .of("integer") },
    .{ .name = "price", .type = .of("numeric(12,2)") },
    .{ .name = "name", .type = .of("text") },
    .{ .name = "due", .type = .of("date") },
};

pub fn main() !void {
    var sa: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (sa.deinit() != 0) @panic("leak");
    const gpa = sa.allocator();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // 1. A CHECK constraint as `pg_get_constraintdef` prints it; the unsaved record breaks it.
    const def = "CHECK (((NOT paid) OR (paid_at IS NOT NULL)))";
    var diag: pgexpr.Diagnostic = .{};
    var rule = try pgexpr.compile(gpa, pgexpr.checkCondition(def).?, &columns, &diag);
    defer rule.deinit(gpa);
    const unpaid: pgexpr.Row = .{ .values = &.{ "f", null, "3", "0.34", "Novak", "2026-12-24" } };
    const bad: pgexpr.Row = .{ .values = &.{ "t", null, "3", "0.34", "Novak", "2026-12-24" } };
    const good: pgexpr.Row = .{ .values = &.{ "t", "2026-12-01 10:00:00+00", "3", "0.34", "Novak", "2026-12-24" } };
    must(try rule.holds(arena, unpaid), @src());
    must(!try rule.holds(arena, bad), @src());
    must(try rule.holds(arena, good), @src());
    // the fields to show the message at: paid and paid_at
    must(rule.columns.len == 2 and rule.columns[0] == 0 and rule.columns[1] == 1, @src());
    must(rule.type == .bool, @src());
    must(pgexpr.checkCondition("UNIQUE (name)") == null, @src());

    // 2. A computed field: numeric arithmetic with the server's display scale and rounding.
    var total = try pgexpr.compile(gpa, "round(qty * price, 1)", &columns, null);
    defer total.deinit(gpa);
    must(std.mem.eql(u8, (try total.text(arena, unpaid)).?, "1.0"), @src());
    var sum = try pgexpr.compile(gpa, "price * 2 + 0.005", &columns, null);
    defer sum.deinit(gpa);
    must(std.mem.eql(u8, (try sum.text(arena, unpaid)).?, "0.685"), @src());

    // 3. Three-valued logic: NULL passes a CHECK (`holds`) but not a WHERE (`isTrue`).
    var positive = try pgexpr.compile(gpa, "qty > 0", &columns, null);
    defer positive.deinit(gpa);
    const no_qty: pgexpr.Row = .{ .values = &.{ "f", null, null, "1.00", "x", null } };
    must(try positive.holds(arena, no_qty), @src());
    must(!try positive.isTrue(arena, no_qty), @src());
    must(try positive.isTrue(arena, unpaid), @src());
    must((try positive.text(arena, no_qty)) == null, @src());
    var coalesced = try pgexpr.compile(gpa, "coalesce(qty, 0) = 0", &columns, null);
    defer coalesced.deinit(gpa);
    must(try coalesced.isTrue(arena, no_qty), @src());

    // 4. ILIKE and the case of letters.
    var search = try pgexpr.compile(gpa, "name ILIKE 'nov%' AND lower(name) = 'novak'", &columns, null);
    defer search.deinit(gpa);
    must(try search.isTrue(arena, unpaid), @src());
    const other: pgexpr.Row = .{ .values = &.{ "f", null, "1", "1.00", "Svoboda", null } };
    must(!try search.isTrue(arena, other), @src());
    var upper = try pgexpr.compile(gpa, "upper(name) || '!'", &columns, null);
    defer upper.deinit(gpa);
    must(std.mem.eql(u8, (try upper.text(arena, unpaid)).?, "NOVAK!"), @src());

    // 5. Date arithmetic; today is the caller's (no clock inside the module).
    var overdue = try pgexpr.compile(gpa, "due < CURRENT_DATE", &columns, null);
    defer overdue.deinit(gpa);
    const days_2026_12_20: i64 = 20807;
    var due_row = unpaid;
    due_row.today = days_2026_12_20;
    must(!try overdue.isTrue(arena, due_row), @src()); // due 2026-12-24
    due_row.today = days_2026_12_20 + 10;
    must(try overdue.isTrue(arena, due_row), @src());
    var week = try pgexpr.compile(gpa, "due + 7", &columns, null);
    defer week.deinit(gpa);
    must(std.mem.eql(u8, (try week.text(arena, unpaid)).?, "2026-12-31"), @src());

    // 6. The range a CHECK allows a column, for an editor.
    const range_def = "CHECK (((price > (0)::numeric) AND (price <= 9999.99)))";
    const b = (try pgexpr.columnBounds(gpa, pgexpr.checkCondition(range_def).?, &columns, "price")).?;
    defer gpa.free(b.min.?.text);
    defer gpa.free(b.max.?.text);
    must(std.mem.eql(u8, b.min.?.text, "0") and !b.min.?.inclusive, @src());
    must(std.mem.eql(u8, b.max.?.text, "9999.99") and b.max.?.inclusive, @src());
    must((try pgexpr.columnBounds(gpa, "name <> 'x'", &columns, "name")) == null, @src());

    // 7. Errors while computing are the server's.
    var ratio = try pgexpr.compile(gpa, "10 / qty", &columns, null);
    defer ratio.deinit(gpa);
    const zero: pgexpr.Row = .{ .values = &.{ "f", null, "0", "1.00", "x", null } };
    if (ratio.value(arena, zero)) |_| must(false, @src()) else |err| must(err == error.DivisionByZero, @src());
    var overflow = try pgexpr.compile(gpa, "qty + 1", &columns, null);
    defer overflow.deinit(gpa);
    const max_int: pgexpr.Row = .{ .values = &.{ "f", null, "2147483647", "1.00", "x", null } };
    if (overflow.value(arena, max_int)) |_| must(false, @src()) else |err| must(err == error.OutOfRange, @src());
    // without a clock from the caller, now() is refused rather than guessed
    var stamp = try pgexpr.compile(gpa, "now() > paid_at", &columns, null);
    defer stamp.deinit(gpa);
    if (stamp.value(arena, good)) |_| must(false, @src()) else |err| must(err == error.Unsupported, @src());

    // 8. What it does not know it refuses at compile time, with where and why.
    if (pgexpr.compile(gpa, "qty +", &columns, &diag)) |_| must(false, @src()) else |err| must(err == error.Syntax, @src());
    must(diag.offset > 0, @src());
    if (pgexpr.compile(gpa, "missing > 1", &columns, null)) |_| must(false, @src()) else |err| must(err == error.UnknownColumn, @src());
    if (pgexpr.compile(gpa, "qty > 'abc'::boolean", &columns, null)) |_| must(false, @src()) else |_| {}

    std.debug.print("pgexpr example: ok\n", .{});
}
