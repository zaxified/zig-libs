// SPDX-License-Identifier: MIT

//! The string, counting and numeric functions of 2026-12-22: what the vectors
//! cannot hold. Characters psql does not carry (a zero byte, U+10FFFF), the
//! limits of the texts built, the collations other than the oracle's, and the
//! refusals where the server answers. Expected values are PostgreSQL 17.12's.

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");
const eval = @import("eval.zig");
const tz = @import("tz");

const cols = [_]root.Column{
    .{ .name = "t", .type = .text },
    .{ .name = "n", .type = .int4 },
    .{ .name = "l", .type = .int8 },
    .{ .name = "p", .type = .numeric },
    .{ .name = "o", .type = .timestamptz },
    .{ .name = "x", .type = .other },
    .{ .name = "s", .type = .int2 },
};

const Row = [cols.len]?[]const u8;
const empty: Row = @splat(null);

/// The text of `src` over `row` with `case`, or the error it ends with.
fn run(case: root.CaseMapping, src: []const u8, row: Row, zone: ?*const tz.Zone) !?[]const u8 {
    var d: root.Diagnostic = .{};
    var e = root.compileWith(testing.allocator, src, &cols, .{ .case_mapping = case }, &d) catch |err| {
        std.debug.print("{s}: {t} ({s})\n", .{ src, err, d.reason });
        return err;
    };
    defer e.deinit(testing.allocator);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try e.text(arena.allocator(), .{ .values = &row, .time_zone = zone });
    return if (got) |s| try testing.allocator.dupe(u8, s) else null;
}

fn expectCase(want: ?[]const u8, case: root.CaseMapping, src: []const u8, row: Row) !void {
    const got = try run(case, src, row, null);
    defer if (got) |s| testing.allocator.free(s);
    errdefer std.debug.print("{s}: {?s}\n", .{ src, got });
    if (want) |w| try testing.expectEqualStrings(w, got orelse "NULL") else try testing.expectEqual(@as(?[]const u8, null), got);
}

fn expect(want: ?[]const u8, src: []const u8, row: Row) !void {
    return expectCase(want, .simple, src, row);
}

fn expectError(want: anyerror, src: []const u8, row: Row) !void {
    try testing.expectError(want, run(.simple, src, row, null));
}

fn expectRefused(want: anyerror, src: []const u8) !void {
    var d: root.Diagnostic = .{};
    try testing.expectError(want, root.compile(testing.allocator, src, &cols, &d));
    // a refusal says where, inside the text
    try testing.expect(d.offset <= src.len);
}

fn with(t: ?[]const u8) Row {
    var r = empty;
    r[0] = t;
    return r;
}

test "characters psql does not carry: a zero byte cannot be made, U+10FFFF can" {
    try expectError(error.Unsupported, "chr(0)", empty);
    try expect("\u{10FFFF}", "chr(1114111)", empty);
    try expectError(error.Unsupported, "chr(1114112)", empty);
    try expect("1114111", "ascii(t)", with("\u{10FFFF}x"));
    try expect("\u{10FFFF}a\u{17E}", "reverse(t)", with("\u{17E}a\u{10FFFF}"));
    try expect("4", "octet_length(t)", with("\u{10FFFF}"));
    try expect("\u{10FFFF}\u{10FFFF}x", "lpad(t, 3, chr(1114111))", with("x"));
    try expect("x\u{10FFFF}", "translate(t, 'a', chr(1114111))", with("xa"));
}

test "chr: a surrogate and a negative number are the server's errors" {
    for ([_][]const u8{ "chr(55296)", "chr(57343)", "chr(-1)", "chr(-2147483648)" }) |src| try expectError(error.Unsupported, src, empty);
    try expect("\u{D7FF}", "chr(55295)", empty);
    try expect("\u{E000}", "chr(57344)", empty);
    try expect("\u{7F}", "chr(127)", empty);
    try expect("\u{80}", "chr(128)", empty);
}

test "ascii of a text that is no UTF-8 is refused, as the server refuses it" {
    try expectError(error.Unsupported, "ascii(t)", with("\xc5"));
    try expectError(error.Unsupported, "ascii(t)", with("\xff"));
    try expectError(error.Unsupported, "ascii(t)", with("\xc5a"));
    try expect("0", "ascii(t)", with(""));
    try expect("97", "ascii(t)", with("a\xff"));
}

test "the texts repeat, lpad and rpad build are at most max_built_text bytes" {
    try testing.expectEqual(1 << 20, eval.max_built_text);
    // exactly the limit is built, one byte more is left to the server
    try expect("1048576", "length(repeat('a', 1048576))", empty);
    try expectError(error.Unsupported, "repeat('a', 1048577)", empty);
    try expectError(error.Unsupported, "repeat('ab', 524289)", empty);
    try expect("1048576", "octet_length(repeat('ab', 524288))", empty);
    try expectError(error.Unsupported, "repeat('ab', 2147483647)", empty);
    try expect("", "repeat('', 2147483647)", empty);
    try expect("1048576", "length(lpad('', 1048576, 'a'))", empty);
    try expectError(error.Unsupported, "lpad('', 1048577, 'a')", empty);
    try expectError(error.Unsupported, "rpad('x', 2147483647)", empty);
    // a fill of several bytes counts them
    try expectError(error.Unsupported, "lpad('', 524289, 'ž')", empty);
    try expect("524288", "length(lpad('', 524288, 'ž'))", empty);
    try expectError(error.Unsupported, "lpad('', 2147483647, '\u{1F600}')", empty);
    try expectError(error.Unsupported, "rpad('x', 2147483647, 'a\u{1F600}')", empty);
    // cutting and an empty fill build nothing
    try expect("x", "rpad('x', 2147483647, '')", empty);
    try expect("ab", "lpad('abc', 2, 'xyz')", empty);
}

test "lpad and rpad count characters and repeat the fill from its start" {
    try expect("žlžlkůň", "lpad(t, 7, 'žl')", with("kůň"));
    try expect("kůňžlžl", "rpad(t, 7, 'žl')", with("kůň"));
    try expect("žkůň", "lpad(t, 4, 'žl')", with("kůň"));
    try expect("kůň", "lpad(t, 3, 'žl')", with("kůň"));
    try expect("ků", "rpad(t, 2, 'žl')", with("kůň"));
    try expect("", "lpad(t, -5)", with("kůň"));
    try expect("  kůň", "lpad(t, 5)", with("kůň"));
    try expect("kůň  ", "rpad(t, 5)", with("kůň"));
    try expect("abab", "lpad('', 4, 'ab')", empty);
}

test "initcap: ASCII words, a text past ASCII only under the C collation" {
    try expect("Hello O'Neil 1st_X-Y Zz9a", "initcap(t)", with("hELLO o'neil 1ST_x-y zZ9A"));
    try expect("", "initcap(t)", with(""));
    try expectError(error.Unsupported, "initcap(t)", with("žluť"));
    try expectError(error.Unsupported, "initcap(t)", with("ab \u{10FFFF}"));
    // C: a byte past ASCII is no letter and keeps its case
    try expectCase("\u{17E}Lu\u{165} Ab", .ascii, "initcap(t)", with("\u{17E}lu\u{165} aB"));
    try expectCase("Ab Cd", .ascii, "initcap(t)", with("aB cD"));
    // ICU breaks words by its own rules and its locale's (Dutch `ij`)
    var d: root.Diagnostic = .{};
    try testing.expectError(error.Unsupported, root.compileWith(testing.allocator, "initcap(t)", &cols, .{ .case_mapping = .full }, &d));
    try testing.expect(std.mem.find(u8, d.reason, "ICU") != null);
}

test "concat and concat_ws: the output of each type, NULLs skipped" {
    var row = empty;
    row[0] = "a";
    row[1] = "-7";
    row[3] = "1.50";
    row[4] = "2026-07-15 12:00:00+00";
    try expect("a-71.50", "concat(t, n, NULL, p)", row);
    try expect("a,-7,1.50", "concat_ws(',', t, NULL, n, p)", row);
    try expect(null, "concat_ws(NULL, t, n)", row);
    try expect("", "concat(NULL, NULL)", row);
    try expect("", "concat_ws(',', NULL)", row);
    try expect("tf", "concat(true, n < 0 AND false)", row);
    // a timestamptz is printed in the session's zone, and without one there is no text
    try expectError(error.Unsupported, "concat(t, o)", row);
    const got = (try run(.simple, "concat_ws(' ', t, o)", row, tz.full.find("Europe/Prague").?)).?;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("a 2026-07-15 14:00:00+02", got);
    // a NULL separator: no value is printed, so no zone is asked for
    try expect(null, "concat_ws(NULL, o)", row);
    // the separator is a text
    try expectRefused(error.TypeMismatch, "concat_ws(1, t)");
    try expectRefused(error.Unsupported, "concat(x)");
    try expectRefused(error.TypeMismatch, "concat()");
    // the separator alone is no call of concat_ws (42883)
    try expectRefused(error.TypeMismatch, "concat_ws(',')");
    try expectRefused(error.Unsupported, "concat(VARIADIC t)");
    try expectRefused(error.Unsupported, "concat(t, (p)::double precision)");
}

test "num_nulls and num_nonnulls take any type, a column the module only tests for null too" {
    var row = empty;
    row[5] = "{1,2}";
    try expect("5", "num_nulls(t, n, l, NULL, s)", row);
    try expect("1", "num_nonnulls(t, n, x)", row);
    try expect("2", "num_nulls(t, n, x)", row);
    try expect("1", "num_nonnulls(1 + 1, NULL)", row);
    try expect("1", "num_nonnulls((p)::double precision, 'a')", row);
    try expectRefused(error.TypeMismatch, "num_nulls()");
    // every value is computed, an error in one is the expression's
    try expectError(error.DivisionByZero, "num_nulls(NULL, 1 / 0)", row);
}

test "split_part: negative fields, the separator searched after the last one" {
    try expect("", "split_part(t, 'aa', 2)", with("aaaa"));
    try expect("", "split_part(t, 'aa', 3)", with("aaaa"));
    try expect("", "split_part(t, 'aa', 4)", with("aaaa"));
    try expect("a", "split_part(t, 'aa', -1)", with("aaa"));
    try expect("c", "split_part(t, '-', -1)", with("a-b-c"));
    try expect("a", "split_part(t, '-', -3)", with("a-b-c"));
    try expect("", "split_part(t, '-', -4)", with("a-b-c"));
    try expect("a-b-c", "split_part(t, '', -1)", with("a-b-c"));
    try expect("", "split_part(t, '', 2)", with("a-b-c"));
    try expect("", "split_part(t, '-', 1)", with(""));
    try expectError(error.Unsupported, "split_part(t, '-', 0)", with("a"));
    try expectError(error.Unsupported, "split_part(t, '-', 0)", with(""));
}

test "overlay: every form, and the server's errors" {
    try expect("abXbcdef", "overlay(t placing 'X' from 3 for -1)", with("abcdef"));
    try expect("abXYef", "OVERLAY(t PLACING 'XY' FROM 3)", with("abcdef"));
    try expect("abXYef", "overlay(t, 'XY', 3, 2)", with("abcdef"));
    try expect("abcdefXY", "overlay(t, 'XY', 9)", with("abcdef"));
    try expect("XYabcdef", "overlay(t, 'XY', 1, 0)", with("abcdef"));
    try expect("XYabcdef", "overlay(t, 'XY', 1, -2147483647)", with("abcdef"));
    try expectError(error.NegativeLength, "overlay(t, 'X', 0)", with("abc"));
    try expectError(error.OutOfRange, "overlay(t, 'X', 2, 2147483647)", with("abc"));
    try expect(null, "overlay(t, 'X', 2, NULL)", with("abc"));
    try expectRefused(error.TypeMismatch, "overlay(t, 'X')");
    try expectRefused(error.TypeMismatch, "overlay(n placing 'X' from 1)");
}

test "to_hex: two's complement of the type's own width" {
    var row = empty;
    row[1] = "-1";
    row[2] = "-1";
    row[6] = "-1";
    try expect("ffffffff", "to_hex(n)", row);
    try expect("ffffffffffffffff", "to_hex(l)", row);
    // a smallint fits both forms: ambiguous on the server (42725)
    try expectRefused(error.TypeMismatch, "to_hex(s)");
    try expect("ffffffff", "to_hex(s::int)", row);
    try expect("80000000", "to_hex(-2147483648)", row);
    try expect("8000000000000000", "to_hex(-9223372036854775808)", row);
    try expect("0", "to_hex(0)", row);
    try expectRefused(error.TypeMismatch, "to_hex('10')");
    try expectRefused(error.TypeMismatch, "to_hex(p)");
    try expectRefused(error.Unsupported, "to_hex(x)");
}

test "gcd and lcm of integers: the type's smallest value and the overflow of lcm" {
    try expectError(error.OutOfRange, "gcd(-2147483648, 0)", empty);
    try expectError(error.OutOfRange, "gcd(-2147483648, -2147483648)", empty);
    try expect("1073741824", "gcd(-2147483648, 1073741824)", empty);
    try expect("1", "gcd(-2147483648, -1)", empty);
    try expectError(error.OutOfRange, "gcd(-9223372036854775808, 0)", empty);
    try expect("0", "gcd(0, 0)", empty);
    try expect("0", "lcm(-2147483648, 0)", empty);
    try expectError(error.OutOfRange, "lcm(-2147483648, -1)", empty);
    try expectError(error.OutOfRange, "lcm(65536, 65537)", empty);
    try expect("2147483646", "lcm(1073741823, 2)", empty);
    try expect("6", "lcm(-2, 3)", empty);
    try expectError(error.OutOfRange, "lcm(9223372036854775807, 2)", empty);
    // two smallints fit three forms equally (42725); a smallint beside an integer takes the integer form
    try expectRefused(error.TypeMismatch, "gcd(s, s)");
    try expectRefused(error.TypeMismatch, "lcm(s, '4')");
    var e = try root.compile(testing.allocator, "gcd(s, 1)", &cols, null);
    defer e.deinit(testing.allocator);
    try testing.expectEqual(root.Type.int4, e.type);
    try expectRefused(error.TypeMismatch, "gcd('4', '6')");
    try expectRefused(error.TypeMismatch, "gcd(t, 1)");
    try expectRefused(error.TypeMismatch, "gcd(t, t)");
    try expectRefused(error.TypeMismatch, "lcm(o, o)");
}

test "gcd and lcm of numerics, factorial, the scales" {
    try expect("0.2", "gcd(0.6, 0.4)", empty);
    try expect("1.50", "lcm(1.5, 0.25)", empty);
    try expect("0.00", "lcm(1.5, 0.00)", empty);
    try expect("7.250", "gcd(-7.25, 0.000)", empty);
    try expect("1", "factorial(0)", empty);
    try expect("1", "factorial(1)", empty);
    try expectError(error.OutOfRange, "factorial(-1)", empty);
    try expectError(error.OutOfRange, "factorial(32178)", empty);
    try expectError(error.Unsupported, "factorial(1001)", empty);
    try expectError(error.Unsupported, "factorial(32177)", empty);
    try expect("2568", "length(factorial(1000)::text)", empty);
    try expect("0", "min_scale(0.000)", empty);
    try expect("3", "scale(0.000)", empty);
    try expect("0", "trim_scale(0.000)", empty);
    try expect("100", "trim_scale(100.00)", empty);
    try expect("2", "min_scale(-1.250)", empty);
    try expect("0", "min_scale(100)", empty);
    try expect("1", "min_scale(100.10)", empty);
    try expect("2", "factorial(2)", empty);
    try expect("120", "factorial(5)", empty);
    try expectRefused(error.Unsupported, "sign(1)");
    try expectRefused(error.Unsupported, "sign('1')");
    try expectRefused(error.TypeMismatch, "factorial(1.5)");
}

test "div truncates toward zero, its quotient has no places" {
    try expect("0", "div(-1, 3)", empty);
    try expect("-2", "div(-7.5, 3)", empty);
    try expect("3", "div(10, 3.3)", empty);
    try expectError(error.DivisionByZero, "div(1, 0.0)", empty);
}

test "width_bucket: the numeric form rounds its quotient as the server does" {
    // 10^21 / (10^21 + 1) has 20 places at the server's scale: it rounds to 1, the bucket is 2
    try expect("2", "width_bucket(1000000000000000000000, 0, 2000000000000000000002, 2)", empty);
    try expect("3", "width_bucket(0.99999999999999999999, 0, 1, 3)", empty);
    try expect("1", "width_bucket(0.9, 0.0, 1, 1)", empty);
    try expectError(error.Unsupported, "width_bucket(5.0, 1, 1, 3)", empty);
    try expectError(error.Unsupported, "width_bucket(5.0, 1, 2, 0)", empty);
    try expectError(error.OutOfRange, "width_bucket(5.0, 1, 2, 2147483647)", empty);
    try expect("2147483647", "width_bucket(1.9999999999, 1, 2, 2147483647)", empty);
    try expect("0", "width_bucket(3.0, 2, 1, 5)", empty);
    try expect("6", "width_bucket(1.0, 2, 1, 5)", empty);
    // 1 - 10^-19 at the server's 20 places: below 1, the first bucket
    try expect("1", "width_bucket(10000000000000000000, 0, 10000000000000000001, 1)", empty);
    // 1 - 10^-21 rounds up to the count at 20 places, below the upper bound: the last bucket, not the one past it
    try expect("1", "width_bucket(999999999999999999999, 0, 1000000000000000000000, 1)", empty);
    // no double holds these: the numeric form computes them
    try expect("2", "width_bucket(1e400, 0, 1e401, 10)", empty);
}

test "width_bucket: the double precision form, with the server's order of operations" {
    try expect("2", "width_bucket(5, 0, 10, 3)", empty);
    try expect("3", "width_bucket((p)::double precision, 0, 10, 3)", blk: {
        var r = empty;
        r[3] = "9.99";
        break :blk r;
    });
    // bounds whose span is no double: halved
    try expect("2", "width_bucket(0::double precision, (-1e308)::double precision, (1e308)::double precision, 3)", empty);
    try expect("2", "width_bucket(0::double precision, (1e308)::double precision, (-1e308)::double precision, 3)", empty);
    try expectError(error.OutOfRange, "width_bucket(1::double precision, (1e400)::double precision, 0, 3)", empty);
    try expectError(error.Unsupported, "width_bucket(1, 2, 2, 3)", empty);
    try expect("0", "width_bucket(1, 2, 3, 3)", empty);
    try expect("0", "width_bucket(4, 3, 2, 3)", empty);
    try expect("4", "width_bucket(2, 3, 2, 3)", empty);
    // the upper bound of a descending range is in the first bucket
    try expect("1", "width_bucket(3, 3, 2, 3)", empty);
    // the span rounds to 1: the quotient is 1 below the upper bound, the last bucket
    try expect("5", "width_bucket(0, -1, (1e-17)::double precision, 5)", empty);
    try expectRefused(error.Unsupported, "width_bucket('1', 0, 10, 2)");
    try expectRefused(error.TypeMismatch, "width_bucket(t, 0, 10, 2)");
    try expectRefused(error.TypeMismatch, "width_bucket(1, 0, 10, 2::bigint)");
}

test "the functions refuse what the server refuses, by the number and the types of the arguments" {
    for ([_][]const u8{
        "lpad(t)",           "lpad(n, 2)",      "lpad(t, 2::bigint)", "repeat(t)",                "reverse(n)",            "split_part(t, '-')",
        "translate(t, 'a')", "octet_length(n)", "bit_length()",       "ascii(n)",                 "chr(2147483648)",       "chr(t)",
        "div(t, 1)",         "gcd(1)",          "scale(t)",           "factorial(t)",             "width_bucket(1, 2, 3)", "sign(t)",
        "initcap(n)",        "min_scale(1, 2)", "trim_scale(t)",      "overlay(t, 'X', 1, 1, 1)", "concat_ws(',')",
    }) |src| try expectRefused(error.TypeMismatch, src);
    for ([_][]const u8{ "reverse(x)", "lpad(x, 2)", "div(x, 1)", "gcd(x, 1)", "scale(x)", "sign(x)", "width_bucket(x, 1, 2, 3)", "num_nulls(VARIADIC t)" }) |src|
        try expectRefused(error.Unsupported, src);
}

// ---- the scale of a quotient (`select_div_scale`) ---------------------------

const BigDec = @import("decimal").BigDecimal;

fn scaleOf(x: []const u8, y: []const u8) !i32 {
    const a = testing.allocator;
    var bx = try BigDec.parse(a, x);
    defer bx.deinit();
    var by = try BigDec.parse(a, y);
    defer by.deinit();
    return eval.quotientScale(a, bx, by);
}

/// The estimate as it was before: the first group read off the decimal text.
fn scaleByText(x: []const u8, y: []const u8) !i32 {
    const a = testing.allocator;
    var bx = try BigDec.parse(a, x);
    defer bx.deinit();
    var by = try BigDec.parse(a, y);
    defer by.deinit();
    const Group = struct { weight: i64, digit: u32 };
    const first = struct {
        fn of(al: std.mem.Allocator, d: BigDec) !Group {
            if (d.isZero()) return .{ .weight = 0, .digit = 0 };
            const all = try d.coeff.toConst().toStringAlloc(al, 10, .lower);
            defer al.free(all);
            const s = std.mem.trimStart(u8, all, "-");
            const top: i64 = @as(i64, @intCast(s.len)) - 1 + d.exponent;
            const take: usize = @intCast(@mod(top, 4) + 1);
            var digit: u32 = 0;
            for (0..take) |i| digit = digit * 10 + (if (i < s.len) s[i] - '0' else 0);
            return .{ .weight = @divFloor(top, 4), .digit = digit };
        }
    }.of;
    const fx = try first(a, bx);
    const fy = try first(a, by);
    var weight = fx.weight - fy.weight;
    if (fx.digit <= fy.digit) weight -= 1;
    var scale: i64 = 16 - weight * 4;
    scale = @max(scale, -@as(i64, bx.exponent), -@as(i64, by.exponent), 0);
    return @intCast(@min(scale, 1000));
}

test "quotient scale: the estimate of select_div_scale, by hand" {
    // weight and first digit of both: 1 / 3 estimates the quotient below 1
    try testing.expectEqual(20, try scaleOf("1", "3"));
    try testing.expectEqual(16, try scaleOf("7", "3"));
    // equal first groups count as the smaller dividend
    try testing.expectEqual(16, try scaleOf("12345678", "1234"));
    try testing.expectEqual(12, try scaleOf("99999999", "1"));
    try testing.expectEqual(12, try scaleOf("1000000", "3"));
    // leading zeros after the point move the weight by groups of four places
    try testing.expectEqual(24, try scaleOf("0.0001", "3"));
    try testing.expectEqual(24, try scaleOf("0.00012", "3"));
    try testing.expectEqual(20, try scaleOf("0.001234", "0.5"));
    try testing.expectEqual(40, try scaleOf("0.00000000000000000001", "3"));
    // the sign is no part of it, a zero dividend has weight 0 and digit 0
    try testing.expectEqual(20, try scaleOf("-0.5", "2"));
    try testing.expectEqual(20, try scaleOf("0", "3"));
    // never fewer places than an operand shows
    try testing.expectEqual(24, try scaleOf("1", "3.000000000000000000000000"));
    try testing.expectEqual(30, try scaleOf("1.000000000000000000000000000000", "3"));
    // a negative estimate is no places at all
    try testing.expectEqual(0, try scaleOf("100000000000000000000", "1"));
    try testing.expectEqual(0, try scaleOf("1e40", "1"));
    // and a huge one stops at 1000
    try testing.expectEqual(1000, try scaleOf("1e-1000", "3"));
    try testing.expectEqual(1000, try scaleOf("1e-5000", "3"));
}

test "quotient scale: a zero dividend has weight 0 whatever its exponent" {
    try testing.expectEqual(20, try scaleOf("0.0000", "3"));
    try testing.expectEqual(20, try scaleOf("0e12", "3"));
}

test "quotient scale: a coefficient of 200 000 digits, a product of two operands of 100 000" {
    // The largest coefficient the module builds. The estimate of its digit count
    // from the bit length may be 2 digits short at this size; the first group
    // must still be read exactly: 1236 against 1235 in the same group is weight 0.
    const a = testing.allocator;
    const xs = try a.alloc(u8, 100_002);
    defer a.free(xs);
    @memset(xs, '0');
    @memcpy(xs[0..4], "1236");
    xs[100_000] = 'e';
    xs[100_001] = '1';
    const ys = try a.alloc(u8, 100_000);
    defer a.free(ys);
    @memset(ys, '0');
    ys[0] = '1';
    var bx = try BigDec.parse(a, xs);
    defer bx.deinit();
    var by = try BigDec.parse(a, ys);
    defer by.deinit();
    var prod = try BigDec.mul(a, bx, by);
    defer prod.deinit();
    var y = try BigDec.parse(a, "1235e199996");
    defer y.deinit();
    try testing.expectEqual(16, try eval.quotientScale(a, prod, y));
    var y2 = try BigDec.parse(a, "1237e199996");
    defer y2.deinit();
    try testing.expectEqual(20, try eval.quotientScale(a, prod, y2));
}

test "quotient scale: the same as reading the text, over digit counts around each group edge" {
    var prng: std.Random.DefaultPrng = .init(0x5ca1e);
    const r = prng.random();
    var xb: [200]u8 = undefined;
    var yb: [200]u8 = undefined;
    for (0..400) |round| {
        const xn = if (round < 120) round % 40 + 1 else r.intRangeAtMost(usize, 1, 150);
        const yn = r.intRangeAtMost(usize, 1, 60);
        // digits with an optional run of leading zeros after the point
        for (xb[0..xn]) |*c| c.* = '0' + r.uintLessThan(u8, 10);
        for (yb[0..yn]) |*c| c.* = '0' + r.uintLessThan(u8, 10);
        if (xb[0] == '0') xb[0] = '1';
        if (yb[0] == '0') yb[0] = '9';
        var xs: [320]u8 = undefined;
        var ys: [320]u8 = undefined;
        const xe = r.intRangeAtMost(i32, -(@as(i32, @intCast(xn)) + 8), 8);
        const ye = r.intRangeAtMost(i32, -(@as(i32, @intCast(yn)) + 8), 8);
        const xt = try std.fmt.bufPrint(&xs, "{s}{s}e{d}", .{ if (round % 3 == 0) "-" else "", xb[0..xn], xe });
        const yt = try std.fmt.bufPrint(&ys, "{s}e{d}", .{ yb[0..yn], ye });
        try testing.expectEqual(try scaleByText(xt, yt), try scaleOf(xt, yt));
    }
}

test "quotient scale: operands of 100 000 digits" {
    // The old estimate read both coefficients as decimal text, quadratic in the
    // digits: 845 ms at 100 000 digits (ReleaseFast; 49 ms at 25 000, 209 ms at
    // 50 000) against 6 ms now. Measured once, not asserted: an upper bound on
    // measured time would make the module a `timing` one (build.zig), so the
    // test checks only the answer on operands that large.
    const a = testing.allocator;
    for ([_]usize{ 25_000, 50_000, 100_000 }) |n| {
        const x = try a.alloc(u8, n);
        defer a.free(x);
        @memset(x, '7');
        const y = try a.alloc(u8, n / 2);
        defer a.free(y);
        @memset(y, '3');
        var bx = try BigDec.parse(a, x);
        defer bx.deinit();
        var by = try BigDec.parse(a, y);
        defer by.deinit();
        // 77..7 (weight 24999) over 33..3 (weight 12499): 7 > 3, weight 12500, no places
        try testing.expectEqual(0, try eval.quotientScale(a, bx, by));
    }
}

test "no-panic 2026-12-22: a function that lengthens a text stops at max_built_text" {
    // one replacement inside another multiplies
    try expect("1048576", "length(replace(repeat('a', 524288), 'a', 'bb'))", empty);
    try expectError(error.Unsupported, "replace(repeat('a', 524289), 'a', 'bb')", empty);
    try expectError(error.Unsupported, "replace(replace(repeat('a', 1024), 'a', repeat('b', 1024)), 'b', 'cc')", empty);
    try expect("1048576", "length(regexp_replace(repeat('a', 524288), 'a', 'bb', 'g'))", empty);
    try expectError(error.Unsupported, "regexp_replace(repeat('a', 524289), 'a', 'bb', 'g')", empty);
    // one replacement that names its match many times, and the text behind the last match
    try expectError(error.Unsupported, "regexp_replace(repeat('a', 600000), '^a*$', '\\&\\&')", empty);
    try expectError(error.Unsupported, "regexp_replace(repeat('a', 1048576), '^a', 'xx')", empty);
    try expect("1048576", "length(like_escape(repeat('\\', 524288), ''))", empty);
    try expectError(error.Unsupported, "like_escape(repeat('\\', 524289), '')", empty);
    try expectError(error.Unsupported, "similar_to_escape(repeat('(', 400000))", empty);
    // a count below zero keeps a part twice
    try expect("1048576", "length(overlay(repeat('a', 524288) placing '' from 524289 for -524288))", empty);
    try expectError(error.Unsupported, "overlay(repeat('a', 524289) placing '' from 524290 for -524289)", empty);
    // separators and the text for a NULL
    try expect("1048579", "length(array_to_string(ARRAY[1,2,3], repeat('x', 524288)))", empty);
    try expectError(error.Unsupported, "array_to_string(ARRAY[1,2,3], repeat('x', 524289))", empty);
    try expectError(error.Unsupported, "array_to_string(ARRAY[NULL,NULL,NULL]::text[], '', repeat('x', 524289))", empty);
    // an array written as text, by a cast and by `concat`
    try expect("1048576", "length((ARRAY[repeat('x', 1048574)])::text)", empty);
    try expectError(error.Unsupported, "(ARRAY[repeat('x', 1048575)])::text", empty);
    try expectError(error.Unsupported, "concat(ARRAY[repeat('x', 1048575)])", empty);
    // a longer text that was given stays readable
    const long: []const u8 = &@as([max_built + 10]u8, @splat('a'));
    try expect("1048586", "length(replace(t, 'a', 'b'))", with(long));
    try expect("1048586", "length(regexp_replace(t, 'a', 'b', 'g'))", with(long));
    try expect("1048586", "length(overlay(t placing 'b' from 1))", with(long));
}

const max_built = 1 << 20;

test "no-panic 2026-12-22: regexp_replace stops while it builds, not after" {
    // a thousand replacements of a megabyte, and one replacement that names a megabyte a thousand times
    const many = "regexp_replace(repeat('a', 1000), 'a', repeat('b', 1000000), 'g')";
    const named = "regexp_replace(repeat('a', 1000000), '^a*$', repeat('\\&', 1000))";
    const buf = try testing.allocator.alloc(u8, 32 << 20);
    defer testing.allocator.free(buf);
    for ([_][]const u8{ many, named }) |src| {
        var e = try root.compile(testing.allocator, src, &cols, null);
        defer e.deinit(testing.allocator);
        var fixed: std.heap.FixedBufferAllocator = .init(buf);
        try testing.expectError(error.Unsupported, e.value(fixed.allocator(), .{ .values = &empty }));
    }
}
