// SPDX-License-Identifier: MIT
//! Tests that pin what the mutation audit of 2026-12-21 found unpinned in
//! the parser, the evaluator and `columnBounds`; expected values are a PostgreSQL 17.12 server's.

const std = @import("std");
const testing = std.testing;
const tz = @import("tz");
const pgexpr = @import("root.zig");

const Type = pgexpr.Type;
const Column = pgexpr.Column;
const Row = pgexpr.Row;
const Diagnostic = pgexpr.Diagnostic;

// ---- helpers ----------------------------------------------------------------

const cols = [_]Column{
    .{ .name = "due", .type = .date },
    .{ .name = "started_at", .type = .timestamp },
    .{ .name = "changed_at", .type = .timestamptz },
    .{ .name = "at", .type = .time },
    .{ .name = "span", .type = .interval },
    .{ .name = "qty", .type = .int4 },
    .{ .name = "s", .type = .int2 },
    .{ .name = "kind", .type = .text },
    .{ .name = "price", .type = .numeric },
};

/// The values of one record, by column name.
const V = struct {
    due: ?[]const u8 = null,
    started_at: ?[]const u8 = null,
    changed_at: ?[]const u8 = null,
    at: ?[]const u8 = null,
    span: ?[]const u8 = null,
    qty: ?[]const u8 = null,
    s: ?[]const u8 = null,
    kind: ?[]const u8 = null,
    price: ?[]const u8 = null,

    fn all(v: V) [9]?[]const u8 {
        return .{ v.due, v.started_at, v.changed_at, v.at, v.span, v.qty, v.s, v.kind, v.price };
    }
};

const Opts = struct {
    /// The session's time zone is Europe/Prague.
    zone: bool = false,
    now: ?i64 = null,
    mapping: pgexpr.CaseMapping = .simple,
};

fn rowOf(vals: *const [9]?[]const u8, o: Opts) Row {
    return .{ .values = vals, .now = o.now, .time_zone = if (o.zone) tz.find("Europe/Prague").? else null };
}

fn expectText(want: ?[]const u8, src: []const u8, v: V, o: Opts) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var d: Diagnostic = .{};
    var e = pgexpr.compileWith(testing.allocator, src, &cols, .{ .case_mapping = o.mapping }, &d) catch |err| {
        std.debug.print("{s}: {t} at {d} ({s})\n", .{ src, err, d.offset, d.reason });
        return err;
    };
    defer e.deinit(testing.allocator);
    const vals = v.all();
    const got = e.text(arena.allocator(), rowOf(&vals, o)) catch |err| {
        std.debug.print("{s}: {t}\n", .{ src, err });
        return err;
    };
    errdefer std.debug.print("{s}\n", .{src});
    if (want) |w| try testing.expectEqualStrings(w, got orelse "NULL") else try testing.expectEqual(@as(?[]const u8, null), got);
}

fn expectEvalError(want: anyerror, src: []const u8, v: V, o: Opts) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var e = try pgexpr.compileWith(testing.allocator, src, &cols, .{ .case_mapping = o.mapping }, null);
    defer e.deinit(testing.allocator);
    const vals = v.all();
    errdefer std.debug.print("{s}\n", .{src});
    try testing.expectError(want, e.text(arena.allocator(), rowOf(&vals, o)));
}

fn expectCompileError(want: pgexpr.CompileError, src: []const u8) !void {
    errdefer std.debug.print("{s}\n", .{src});
    if (pgexpr.compile(testing.allocator, src, &cols, null)) |e| {
        var x = e;
        x.deinit(testing.allocator);
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(want, err);
}

/// Every allocation that fails is reported as `OutOfMemory`, whatever
/// the allocation was for: none is turned into another error or a value.
fn expectOnlyMemoryFails(src: []const u8, v: V, o: Opts) !void {
    var e = try pgexpr.compileWith(testing.allocator, src, &cols, .{ .case_mapping = o.mapping }, null);
    defer e.deinit(testing.allocator);
    const vals = v.all();
    var i: usize = 0;
    while (true) : (i += 1) {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        var fa = std.testing.FailingAllocator.init(arena.allocator(), .{ .fail_index = i });
        const result = e.text(fa.allocator(), rowOf(&vals, o));
        const induced = fa.has_induced_failure;
        arena.deinit();
        if (result) |_| {
            try testing.expect(!induced);
            return;
        } else |err| {
            errdefer std.debug.print("{s}: fail_index {d} gave {t}\n", .{ src, i, err });
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expect(induced);
        }
    }
}

// ---- type names -------------------------------------------------------------

test "type names: a size inside, and spaces around it" {
    // format_type prints these (PostgreSQL 17.12): `timestamp(3) with time zone`
    try testing.expectEqual(Type.timestamptz, Type.of("timestamp(3) with time zone"));
    try testing.expectEqual(Type.timestamp, Type.of("timestamp(3) without time zone"));
    try testing.expectEqual(Type.time, Type.of("time(2) without time zone"));
    // SQL takes blanks before the size: `'x'::timestamp (3) with time zone`
    try testing.expectEqual(Type.timestamptz, Type.of("timestamp (3) with time zone"));
    try testing.expectEqual(Type.timestamp, Type.of("timestamp (3)"));
    try testing.expectEqual(Type.numeric, Type.of("numeric (12,2)"));
    try testing.expectEqual(Type.int4, Type.of(" int4"));
    // a name longer than the module's buffer is no type of its own
    const long: [65]u8 = @splat('x');
    try testing.expectEqual(Type.other, Type.of(&long));
    const longer: [200]u8 = @splat(' ');
    try testing.expectEqual(Type.other, Type.of(&(@as([64]u8, @splat('y')) ++ longer)));
}

// ---- reading and printing values --------------------------------------------

test "a value of a temporal column may have blanks around it" {
    // PostgreSQL 17.12: ' 2026-03-30 08:00:00 '::timestamp, ' 17:00:00'::time and
    // ' 2026-03-28 10:00:00+01 '::timestamptz are all valid
    try expectText("2026-03-30 08:00:00", "started_at", .{ .started_at = " 2026-03-30 08:00:00 " }, .{});
    try expectText("2026-03-28 10:00:00+01", "changed_at", .{ .changed_at = " 2026-03-28 10:00:00+01 " }, .{ .zone = true });
    try expectText("17:00:00", "at", .{ .at = " 17:00:00" }, .{});
}

test "a timestamptz written without an offset is read in the session's time zone" {
    // SET timezone='Europe/Prague'; SELECT '2026-03-28 10:00:00'::timestamptz
    try expectText("2026-03-28 10:00:00+01", "changed_at", .{ .changed_at = "2026-03-28 10:00:00" }, .{ .zone = true });
    try expectEvalError(error.Unsupported, "changed_at", .{ .changed_at = "2026-03-28 10:00:00" }, .{});
}

test "the transaction clock may lie outside the range of timestamps" {
    // no server has such a clock; the instant is no timestamp: 22008 -> OutOfRange
    try expectEvalError(error.OutOfRange, "now()", .{}, .{ .zone = true, .now = std.math.minInt(i64) });
    try expectEvalError(error.OutOfRange, "now()", .{}, .{ .zone = true, .now = -9_000_000_000_000_000_000 });
    try expectEvalError(error.OutOfRange, "CURRENT_DATE", .{}, .{ .zone = true, .now = -9_000_000_000_000_000_000 });
}

test "casts: a size of the fractional seconds, a boolean, a date out of range" {
    // answers of PostgreSQL 17.12, TimeZone Europe/Prague
    const frac: V = .{
        .changed_at = "2026-03-28 10:00:00.123456+01",
        .at = "17:00:00.123456",
        .span = "08:00:00.123456",
        .started_at = "2026-03-30 07:59:59.123956",
    };
    const z: Opts = .{ .zone = true };
    try expectText("2026-03-28 10:00:00.123+01", "changed_at::timestamptz(3)", frac, z);
    try expectText("17:00:00.123", "at::time(3)", frac, z);
    try expectText("08:00:00.123", "span::interval(3)", frac, z);
    try expectText("2026-03-30 07:59:59.124", "started_at::timestamp(3)", frac, z);
    // `timestamp(7)`: a warning, and the six places there are
    try expectText("2026-03-28 10:00:00.123456+01", "changed_at::timestamptz(7)", frac, z);
    try expectText("17:00:00.123456", "at::time(7)", frac, z);
    try expectText("08:00:00.123456", "span::interval(7)", frac, z);
    try expectText("2026-03-30 07:59:59.123956", "started_at::timestamp(7)", frac, z);
    // 5::boolean is t, 0::boolean f, (-3)::boolean t
    try expectText("t", "qty::boolean", .{ .qty = "5" }, .{});
    try expectText("f", "qty::boolean", .{ .qty = "0" }, .{});
    try expectText("t", "qty::boolean", .{ .qty = "-3" }, .{});
    // 22008 "date out of range for timestamp"
    const late: V = .{ .due = "5874897-12-31" };
    try expectEvalError(error.OutOfRange, "due::timestamp", late, z);
    try expectEvalError(error.OutOfRange, "due::timestamptz", late, z);
    // the first date is the first timestamp, and in Prague its instant is before it:
    // '4714-11-24 BC'::date::timestamptz is 22008, ::timestamp is '4714-11-24 00:00:00 BC'
    try expectEvalError(error.OutOfRange, "due::timestamptz", .{ .due = "4714-11-24 BC" }, z);
    try expectText("4714-11-24 00:00:00 BC", "due::timestamp", .{ .due = "4714-11-24 BC" }, z);
}

// ---- dates against timestamps -----------------------------------------------

test "a date past the range of timestamps is compared, not refused" {
    // answers of PostgreSQL 17.12, TimeZone Europe/Prague
    const z: Opts = .{ .zone = true };
    const late: V = .{ .due = "5874897-12-31", .started_at = "2026-01-01 00:00:00", .changed_at = "2026-01-01 00:00:00+01" };
    const early: V = .{ .due = "4714-11-24 BC", .started_at = "2026-01-01 00:00:00", .changed_at = "2026-01-01 00:00:00+01" };
    for ([_]struct { []const u8, []const u8 }{
        .{ "due > started_at", "t" },
        .{ "started_at < due", "t" },
        .{ "due > changed_at", "t" },
        .{ "changed_at < due", "t" },
        .{ "due < started_at", "f" },
        .{ "due < changed_at", "f" },
        .{ "changed_at > due", "f" },
        .{ "due IS DISTINCT FROM started_at", "t" },
        .{ "started_at IS DISTINCT FROM due", "t" },
        .{ "due IN ('2026-01-01'::timestamp, '2026-01-02'::timestamp)", "f" },
        .{ "due = ANY (ARRAY['2026-01-01'::timestamp, '2026-01-02'::timestamp])", "f" },
    }) |c| try expectText(c[1], c[0], late, z);
    for ([_]struct { []const u8, []const u8 }{
        .{ "due < started_at", "t" },
        .{ "started_at > due", "t" },
        .{ "due < changed_at", "t" },
        .{ "changed_at > due", "t" },
        .{ "due > changed_at", "f" },
        .{ "due IS DISTINCT FROM changed_at", "t" },
    }) |c| try expectText(c[1], c[0], early, z);
}

// ---- time, interval and the types they meet ---------------------------------

test "a time against an interval: where the server refuses and where it takes both" {
    // SQLSTATE 42804 for CASE and COALESCE, 22008 for '25:00:00' as a time
    for ([_][]const u8{
        "CASE WHEN qty > 0 THEN at ELSE span END",
        "CASE WHEN qty > 0 THEN span ELSE at END",
        "coalesce(at, span)",
        "coalesce(span, at)",
    }) |src| try expectCompileError(error.TypeMismatch, src);
    // a literal beside a time is a time: `'10:00'::time < '25:00:00'` is 22008
    try expectCompileError(error.InvalidLiteral, "at < '25:00:00'");
}

test "arithmetic with a time, an interval and a point in time" {
    // answers of PostgreSQL 17.12
    const row: V = .{ .at = "17:00:00", .due = "2026-03-30", .span = "08:00:00", .started_at = "2026-01-01 00:00:00" };
    try expectText("2026-03-30 17:00:00", "at + due", row, .{});
    try expectText("2026-03-30 17:00:00", "due + at", row, .{});
    try expectText("09:00:00", "at - '08:00:00'::time", row, .{});
    try expectText("-09:00:00", "'08:00:00'::time - at", row, .{});
    try expectText("-17:00:00", "-at", row, .{});
    try expectText("t", "-at < span", row, .{});
    // a time moved by more than a day
    try expectText("16:00:00", "at - '25:00:00'::interval", row, .{});
    try expectText("18:00:00", "at + '25:00:00'::interval", row, .{});
    try expectText("18:00:00", "at - '-25:00:00'::interval", row, .{});
    // LOCALTIME is a time: 2026-03-30 10:00:00+02 in Prague
    try expectText("02:00:00", "LOCALTIME - '08:00:00'::time", row, .{ .zone = true, .now = 1_774_857_600_000_000 });
    var e = try pgexpr.compile(testing.allocator, "LOCALTIME", &cols, null);
    defer e.deinit(testing.allocator);
    try testing.expectEqual(Type.time, e.type);
    var n = try pgexpr.compile(testing.allocator, "-at", &cols, null);
    defer n.deinit(testing.allocator);
    try testing.expectEqual(Type.interval, n.type);
}

test "operators the server has no form of, and those only the module lacks" {
    // 42883: operator does not exist
    for ([_][]const u8{
        "started_at * 2",
        "2 * started_at",
        "qty + span",
        "qty - span",
        "started_at + started_at",
        "started_at - qty",
        "+at",
    }) |src| try expectCompileError(error.TypeMismatch, src);
    // the server computes these; the module leaves them to it
    for ([_][]const u8{
        // a literal beside an interval is taken as an interval, and two do not multiply
        "span * '2'",
        // `'01:00:00' - time` is `time - time` to the server: -09:00:00
        "'01:00:00' - at",
        "'1 day' - started_at",
    }) |src| try expectCompileError(error.Unsupported, src);
}

test "a type with fields, a quoted type name: the server's, not the module's" {
    // 'interval day' and "int4" are valid PostgreSQL
    for ([_][]const u8{
        "span::interval day",
        "interval '1 day' hour",
        "qty::\"int4\"",
    }) |src| try expectCompileError(error.Unsupported, src);
}

test "functions with a wrong number of arguments" {
    // 42883: function like_escape(unknown) does not exist, now(integer) likewise
    for ([_][]const u8{
        "like_escape('a')",
        "like_escape('a', 'b', 'c')",
        "now(1)",
        "transaction_timestamp(1)",
    }) |src| try expectCompileError(error.TypeMismatch, src);
}

test "the diagnostic says which text was expected" {
    for ([_]struct { []const u8, []const u8 }{
        .{ "qty LIKE 'a'", "LIKE takes texts" },
        .{ "kind LIKE 'a' ESCAPE qty", "ESCAPE takes texts" },
        .{ "lower(qty)", "a text is expected" },
        .{ "upper(s)", "a text is expected" },
    }) |c| {
        var d: Diagnostic = .{};
        try testing.expectError(error.TypeMismatch, pgexpr.compile(testing.allocator, c[0], &cols, &d));
        errdefer std.debug.print("{s}: {s}\n", .{ c[0], d.reason });
        try testing.expectEqualStrings(c[1], d.reason);
    }
}

test "a literal naming a timestamptz beyond the range is the server's to refuse" {
    // `changed_at < '294277-01-01 01:00:00'`: 22008 once the zone reads it
    try expectEvalError(error.OutOfRange, "changed_at < '294277-01-01 01:00:00'", .{ .changed_at = "2026-01-01 00:00:00+01" }, .{ .zone = true });
}

// ---- case mapping and LIKE ---------------------------------------------------

test "simple case mapping: a character that grows, a text that is cut" {
    // PostgreSQL 17.12 (en_US.utf8): upper('ɐ') is 'Ɐ' (U+2C6F, 3 bytes for 2),
    // lower('Ⱥ') is 'ⱥ' (U+2C65)
    try expectText("ⱯⱯ", "upper('ɐɐ')", .{}, .{});
    try expectText("ⱥⱥx", "lower('ȺȺX')", .{}, .{});
    try expectText("ⱯⱯ", "upper(kind)", .{ .kind = "ɐɐ" }, .{});
    // a text that ends inside a character is no database's
    try expectEvalError(error.Unsupported, "lower(kind)", .{ .kind = "a\xc3" }, .{});
    try expectEvalError(error.Unsupported, "upper(kind)", .{ .kind = "a\xe2\xb1" }, .{});
}

test "like_escape after the escape character a backslash is the pattern's own" {
    // answers of PostgreSQL 17.12
    try expectText("\\\\\\x", "like_escape('!\\!x', '!')", .{}, .{});
    try expectText("\\\\\\", "like_escape('!\\!', '!')", .{}, .{});
    try expectText("a\\!\\\\b", "like_escape('a!!\\b', '!')", .{}, .{});
}

test "only memory fails when memory runs out" {
    const v: V = .{ .price = "1.5", .kind = "AΣ b" };
    // numeric arithmetic
    try expectOnlyMemoryFails("price * price - price", v, .{});
    try expectOnlyMemoryFails("price / price + price", v, .{});
    // a collation provider that allocates
    try expectOnlyMemoryFails("lower(kind)", v, .{ .mapping = .full });
    try expectOnlyMemoryFails("upper(kind)", v, .{ .mapping = .full });
}

// ---- columnBounds ------------------------------------------------------------

const bcols = [_]Column{
    .{ .name = "qty", .type = .int4 },
    .{ .name = "s", .type = .int2 },
    .{ .name = "price", .type = .numeric },
};

const Want = ?struct { []const u8, Type, bool };

fn expectBounds(condition: []const u8, column: []const u8, min: Want, max: Want) !void {
    errdefer std.debug.print("{s} of {s}\n", .{ column, condition });
    const got = (try pgexpr.columnBounds(testing.allocator, condition, &bcols, column)) orelse return error.TestUnexpectedResult;
    defer for ([_]?pgexpr.Bound{ got.min, got.max }) |b| if (b) |x| testing.allocator.free(x.text);
    for ([_]?pgexpr.Bound{ got.min, got.max }, [_]Want{ min, max }) |g, w| {
        if (w) |x| {
            const b = g orelse return error.TestUnexpectedResult;
            try testing.expectEqualStrings(x[0], b.text);
            try testing.expectEqual(x[1], b.type);
            try testing.expectEqual(x[2], b.inclusive);
        } else try testing.expect(g == null);
    }
}

fn expectNoBounds(condition: []const u8, column: []const u8) !void {
    errdefer std.debug.print("{s} of {s}\n", .{ column, condition });
    if (try pgexpr.columnBounds(testing.allocator, condition, &bcols, column)) |got| {
        for ([_]?pgexpr.Bound{ got.min, got.max }) |b| if (b) |x| testing.allocator.free(x.text);
        return error.TestUnexpectedResult;
    }
}

test "columnBounds: the constant on the left, every comparison" {
    // `0 < qty` is `qty > 0`, as the doc comment says: the comparison turned round
    try expectBounds("(0 <= qty)", "qty", .{ "0", .int4, true }, null);
    try expectBounds("(0 < qty)", "qty", .{ "0", .int4, false }, null);
    try expectBounds("(100 > qty)", "qty", null, .{ "100", .int4, false });
    try expectBounds("(100 >= qty)", "qty", null, .{ "100", .int4, true });
    try expectBounds("(qty <= 100)", "qty", null, .{ "100", .int4, true });
}

test "columnBounds: the tighter bound wins at each end" {
    try expectBounds("((qty >= 3) AND (qty = 7))", "qty", .{ "7", .int4, true }, .{ "7", .int4, true });
    try expectBounds("((qty = 7) AND (qty >= 3))", "qty", .{ "7", .int4, true }, .{ "7", .int4, true });
    try expectBounds("((qty <= 20) AND (qty = 7))", "qty", .{ "7", .int4, true }, .{ "7", .int4, true });
    try expectBounds("((qty = 7) AND (qty <= 20))", "qty", .{ "7", .int4, true }, .{ "7", .int4, true });
    try expectBounds("((qty < 20) AND (qty < 10))", "qty", null, .{ "10", .int4, false });
    try expectBounds("((qty < 10) AND (qty < 20))", "qty", null, .{ "10", .int4, false });
    try expectBounds("((qty <= 10) AND (qty <= 20))", "qty", null, .{ "10", .int4, true });
    try expectBounds("((qty <= 10) AND (qty < 10))", "qty", null, .{ "10", .int4, false });
    try expectBounds("((qty < 10) AND (qty <= 10))", "qty", null, .{ "10", .int4, false });
    // the old end is an integer, the new one is read in its own type: 0.5 against 0
    try expectBounds("((((s)::numeric > 0.5)) AND (s > 0))", "s", .{ "0.5", .numeric, false }, null);
}

test "columnBounds: anything else said is no range" {
    // `<>` says no range, and one condition is enough to say anything else
    try expectNoBounds("((qty > 0) AND (qty <> 5))", "qty");
    try expectNoBounds("((qty <> 5) AND (qty > 0))", "qty");
    // a comparison of other things
    try expectNoBounds("((qty > 0) AND (1 < 2))", "qty");
    try expectNoBounds("((qty > 0) AND (s > 0))", "qty");
    // the other side reads a column, even when this record would not need it
    try expectNoBounds("(qty > coalesce(1, s))", "qty");
    try expectNoBounds("(qty > CASE WHEN true THEN 1 ELSE s END)", "qty");
    try expectNoBounds("(coalesce(1, s) < qty)", "qty");
}

test "columnBounds: memory that runs out is reported, never taken for a condition that says no range" {
    // numbers of 20 000 digits: the arena of `columnBounds` asks the allocator for them
    const gpa = testing.allocator;
    const ones = try gpa.alloc(u8, 20_001);
    defer gpa.free(ones);
    @memset(ones, '0');
    ones[0] = '1';
    const cond = try std.mem.concat(gpa, u8, &.{ "((price >= ", ones, ") AND (price >= ", ones, ".5))" });
    defer gpa.free(cond);
    const want = try std.mem.concat(gpa, u8, &.{ ones, ".5" });
    defer gpa.free(want);
    var i: usize = 0;
    while (true) : (i += 1) {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = i });
        errdefer std.debug.print("fail_index {d}\n", .{i});
        const got = pgexpr.columnBounds(fa.allocator(), cond, &bcols, "price") catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        const b = got orelse return error.TestUnexpectedResult;
        defer gpa.free(b.min.?.text);
        try testing.expectEqualStrings(want, b.min.?.text);
        try testing.expect(b.max == null);
        try testing.expect(!fa.has_induced_failure);
        return;
    }
}
