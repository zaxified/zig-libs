// SPDX-License-Identifier: MIT

//! A calculation typed in a number field: `12*3,5`, `(1 200 + 300) / 4`.
//! The numbers are the locale's (`parsePrefix`), the arithmetic is exact.

const std = @import("std");
const numparse = @import("root.zig");
const Decimal = @import("decimal").Decimal;
const Options = numparse.Options;

pub const CalculateError = error{
    /// Not a calculation: an unknown character, an operand or a parenthesis
    /// missing, two operators or two signs in a row, nothing at all, or
    /// deeper than `max_depth`.
    InvalidSyntax,
    DivisionByZero,
    /// A result or a step on the way past `Decimal`'s range.
    Overflow,
};

/// Parentheses in parentheses.
pub const max_depth = 32;

/// The value of `s`:
///
///     expr   = term { ("+" | "-") term }
///     term   = factor { ("*" | "/") factor }
///     factor = [ "+" | "-" ] ( number | "(" expr ")" )
///
/// A number is what `parse` reads under `opts` without a sign of its own,
/// and takes as much of the text as it can (`1 234,5` is one number where a
/// space groups). Percent, exponents, accounting parentheses and a trailing
/// minus are not read whatever `opts` says: they would mean two things here.
/// `×`, `·` and `÷` stand for `*` and `/`, U+2212 for `-`. Spaces (also
/// U+00A0, U+202F, U+2009) and tabs are free between the tokens. No names,
/// no functions, no leading `=`: that is the caller's mark.
///
/// Every step is `Decimal`'s: sums and differences exact, products and
/// quotients rounded at the 12th fractional digit, half away from zero
/// (`1/3*3` is 0.999999999999). No allocation.
pub fn calculate(s: []const u8, opts: Options) CalculateError!Decimal {
    var o = opts;
    o.percent = false;
    o.exponent = false;
    o.parentheses = false;
    o.trailing_minus = false;
    var p: Parser = .{ .s = s, .o = o };
    const v = try p.expr(0);
    p.skipBlanks();
    if (p.at != s.len) return error.InvalidSyntax;
    return v;
}

const Op = enum { add, sub, mul, div };

const ops = [_]struct { []const u8, Op }{
    .{ "+", .add }, .{ "-", .sub },        .{ "\u{2212}", .sub },
    .{ "*", .mul }, .{ "\u{00D7}", .mul }, .{ "\u{00B7}", .mul },
    .{ "/", .div }, .{ "\u{00F7}", .div },
};

const blanks = [_][]const u8{ " ", "\t", "\u{00A0}", "\u{202F}", "\u{2009}" };

const Parser = struct {
    s: []const u8,
    at: usize = 0,
    o: Options,

    fn rest(p: *const Parser) []const u8 {
        return p.s[p.at..];
    }

    fn skipBlanks(p: *Parser) void {
        outer: while (true) {
            for (blanks) |b| if (std.mem.startsWith(u8, p.rest(), b)) {
                p.at += b.len;
                continue :outer;
            };
            return;
        }
    }

    /// Takes the operator that stands next when it is one of `of`.
    fn take(p: *Parser, of: [2]Op) ?Op {
        p.skipBlanks();
        for (ops) |x| if ((x[1] == of[0] or x[1] == of[1]) and std.mem.startsWith(u8, p.rest(), x[0])) {
            p.at += x[0].len;
            return x[1];
        };
        return null;
    }

    fn expr(p: *Parser, depth: usize) CalculateError!Decimal {
        var v = try p.term(depth);
        while (p.take(.{ .add, .sub })) |op| {
            const r = try p.term(depth);
            v = if (op == .add) try v.add(r) else try v.sub(r);
        }
        return v;
    }

    fn term(p: *Parser, depth: usize) CalculateError!Decimal {
        var v = try p.factor(depth);
        while (p.take(.{ .mul, .div })) |op| {
            const r = try p.factor(depth);
            v = if (op == .mul) try v.mul(r) else try v.div(r);
        }
        return v;
    }

    fn factor(p: *Parser, depth: usize) CalculateError!Decimal {
        const sign = p.take(.{ .add, .sub });
        p.skipBlanks();
        const v = if (std.mem.startsWith(u8, p.rest(), "(")) blk: {
            if (depth == max_depth) return error.InvalidSyntax;
            p.at += 1;
            const in = try p.expr(depth + 1);
            p.skipBlanks();
            if (!std.mem.startsWith(u8, p.rest(), ")")) return error.InvalidSyntax;
            p.at += 1;
            break :blk in;
        } else try p.number();
        return if (sign == .sub) try v.neg() else v;
    }

    fn number(p: *Parser) CalculateError!Decimal {
        // one sign only, and it is taken by `factor`
        for ([_][]const u8{ "+", "-", "\u{2212}" }) |sg| if (std.mem.startsWith(u8, p.rest(), sg)) return error.InvalidSyntax;
        // only as far as the next operator or parenthesis: `parsePrefix` tries
        // every length from the longest down
        var end: usize = 0;
        scan: while (end < p.rest().len) : (end += 1) {
            const t = p.rest()[end..];
            if (t[0] == '(' or t[0] == ')') break;
            for (ops) |x| if (std.mem.startsWith(u8, t, x[0])) break :scan;
        }
        const m = numparse.parsePrefix(p.rest()[0..end], p.o) orelse return error.InvalidSyntax;
        p.at += m.len;
        return m.value;
    }
};

const testing = std.testing;

fn expect(want: []const u8, s: []const u8, o: Options) !void {
    const got = calculate(s, o) catch |e| {
        std.debug.print("\"{s}\": {t}\n", .{ s, e });
        return e;
    };
    var buf: [Decimal.str_buf_len]u8 = undefined;
    try testing.expectEqualStrings(want, got.toString(&buf));
}

test "calculate: precedence, parentheses, signs" {
    const en = numparse.locale("en").?;
    for ([_][2][]const u8{
        .{ "12*3.5", "42" },            .{ "2+3*4", "14" },       .{ "(2+3)*4", "20" },
        .{ "20/4/5", "1" },             .{ "20-4-5", "11" },      .{ "2-3+4", "3" },
        .{ "-(2+3)", "-5" },            .{ "2*-3", "-6" },        .{ "2--3", "5" },
        .{ "+5", "5" },                 .{ "-2*-2", "4" },        .{ " 2 +\t3 ", "5" },
        .{ "7/2", "3.5" },              .{ "((7))", "7" },        .{ "1,234.5*2", "2469" },
        .{ "2\u{D7}3", "6" },           .{ "2\u{B7}3", "6" },     .{ "6\u{F7}3", "2" },
        .{ "5\u{2212}3", "2" },         .{ "\u{2212}5+3", "-2" }, .{ "2\u{A0}*\u{202F}3", "6" },
        .{ "- 5", "-5" },               .{ "12", "12" },          .{ ".5+.5", "1" },
        .{ "10*(1+(2-3)*(4/8))", "5" },
    }) |c| try expect(c[1], c[0], en);
}

test "calculate: numbers of the locale" {
    var cs = numparse.locale("cs").?;
    cs.lenient_spaces = true;
    try expect("42", "12*3,5", cs);
    try expect("1500", "1 200 + 300", cs);
    try expect("1234.5", "1 234,5", cs);
    try expect("-1", "1 234 - 1\u{A0}235", cs);
    // an English number in Czech, and the other way round
    for ([_][]const u8{ "3.5*2", "2 3", "1 23*2", "3,5,1" }) |s| try testing.expectError(error.InvalidSyntax, calculate(s, cs));
    try testing.expectError(error.InvalidSyntax, calculate("3,5*2", numparse.locale("en").?));
    const ar = numparse.localeNative("ar_EG").?;
    try expect("6", "\u{662}*\u{663}", ar);
}

test "calculate: exact in base ten, rounded at the 12th place" {
    for ([_][2][]const u8{
        .{ "0.1+0.2", "0.3" },
        .{ "0.1*3", "0.3" },
        .{ "1/3", "0.333333333333" },
        .{ "2/3", "0.666666666667" },
        .{ "-2/3", "-0.666666666667" },
        .{ "1/3*3", "0.999999999999" },
        .{ "100000000000000000000*0.01", "1000000000000000000" },
    }) |c| try expect(c[1], c[0], .{});
}

test "calculate: refusals" {
    var all: Options = .{ .percent = true, .exponent = true, .parentheses = true, .trailing_minus = true };
    for ([_][]const u8{
        "",    " ",   "+",    "-",     "2*",   "*2",   "2**3", "2+*3", "--3",    "+-3",  "2---3", "2 3", "(",   ")",
        "()",  "(2",  "2)",   "(2))",  "2(3)", "(2)3", "abc",  "2x3",  "1e3",    "0x10", "5%",    "5-",  "2=2", "=2",
        "2;3", "2^3", "\xff", "2\xc3", "5.",   "5.*2", "1,23", "2*(",  "(2+)*3",
    }) |s| {
        for ([_]Options{ .{}, all }) |o| if (calculate(s, o)) |_| {
            std.debug.print("accepted \"{s}\"\n", .{s});
            return error.TestUnexpectedResult;
        } else |e| try testing.expectEqual(error.InvalidSyntax, e);
    }
    all = .{};
    for ([_][]const u8{ "1/0", "5/(2-2)", "0/0" }) |s| try testing.expectError(error.DivisionByZero, calculate(s, all));
    for ([_][]const u8{ "99999999999999*99999999999999", "170141183460469231731687303+1", "1/0.000000000001*1000000000000000000" }) |s|
        try testing.expectError(error.Overflow, calculate(s, all));
}

test "calculate: depth and length" {
    const gpa = testing.allocator;
    var buf: [2 * max_depth + 3]u8 = undefined;
    @memset(buf[0..max_depth], '(');
    buf[max_depth] = '1';
    @memset(buf[max_depth + 1 ..][0..max_depth], ')');
    try expect("1", buf[0 .. 2 * max_depth + 1], .{});
    @memset(buf[0 .. max_depth + 1], '(');
    buf[max_depth + 1] = '1';
    @memset(buf[max_depth + 2 ..], ')');
    try testing.expectError(error.InvalidSyntax, calculate(&buf, .{}));
    // long text neither recurses nor overruns
    const long = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(long);
    for ("(-+ 1") |ch| {
        @memset(long, ch);
        try testing.expectError(error.InvalidSyntax, calculate(long, .{}));
    }
    // 1+1+1+…+1
    for (long[0..200_001], 0..) |*ch, i| ch.* = if (i % 2 == 0) '1' else '+';
    try expect("100001", long[0..200_001], .{});
}

/// `lead`, `n` opening parentheses, `1`, `n` closing ones.
fn nested(buf: []u8, lead: []const u8, n: usize) []const u8 {
    @memcpy(buf[0..lead.len], lead);
    @memset(buf[lead.len..][0..n], '(');
    buf[lead.len + n] = '1';
    @memset(buf[lead.len + n + 1 ..][0..n], ')');
    return buf[0 .. lead.len + 2 * n + 1];
}

test "calculate: max_depth counts from the operand, whatever stands before it" {
    var buf: [2 * max_depth + 8]u8 = undefined;
    // parentheses in parentheses are counted, the length of the sum or product before them is not
    for ([_][2][]const u8{ .{ "1+", "2" }, .{ "1-", "0" }, .{ "2*", "2" }, .{ "2/", "2" }, .{ "1+1+", "3" }, .{ "2*1*", "2" }, .{ "1+2*", "3" } }) |c| {
        try expect(c[1], nested(&buf, c[0], max_depth), .{});
        try testing.expectError(error.InvalidSyntax, calculate(nested(&buf, c[0], max_depth + 1), .{}));
    }
}

test "calculate: an operator or a parenthesis ends a number, also where the locale's separator is one" {
    // `parsePrefix` alone would read `3·5` as 3.5 here; the operator comes first (the code's own rule)
    try expect("15", "3\u{B7}5", .{ .decimal_sep = "\u{B7}" });
    try expect("12", "3/1,5*6", .{ .decimal_sep = ",", .group_sep = "." });
    try testing.expectError(error.InvalidSyntax, calculate("3(5", .{ .decimal_sep = "(" }));
    try testing.expectError(error.InvalidSyntax, calculate("3)5", .{ .decimal_sep = ")" }));
}

/// An expression drawn at random, written as text and worked out beside it
/// by plain recursion over the tree: parentheses only where the tree needs
/// them, or at random.
const Drawn = struct {
    r: std.Random,
    w: *std.Io.Writer,
    o: Options,

    const Made = struct { value: CalculateError!Decimal };

    /// `level`: 0 a sum may stand here bare, 1 a product, 2 only a factor.
    fn draw(d: *Drawn, level: u8, depth: usize) std.Io.Writer.Error!Made {
        if (depth == 0 or d.r.uintLessThan(u8, 4) == 0) {
            const v: Decimal = .{ .raw = @as(i128, d.r.intRangeAtMost(i64, 0, 2_000_000)) * 1_000_000_000 };
            const neg = d.r.uintLessThan(u8, 5) == 0;
            if (neg) try d.w.writeByte('-');
            try numparse.format(d.w, v, d.o, .{ .max_frac = 12 });
            return .{ .value = if (neg) v.neg() else v };
        }
        const op = d.r.enumValue(Op);
        const sum = op == .add or op == .sub;
        const paren = level == 2 or (sum and level == 1) or d.r.uintLessThan(u8, 5) == 0;
        if (paren) try d.w.writeByte('(');
        const a = try d.draw(if (sum) 0 else 1, depth - 1);
        if (d.r.boolean()) try d.w.writeByte('\t');
        try d.w.writeByte("+-*/"[@backingInt(op)]);
        const b = try d.draw(if (sum) 1 else 2, depth - 1);
        if (paren) try d.w.writeByte(')');
        return .{ .value = work(op, a.value, b.value) };
    }

    fn work(op: Op, a: CalculateError!Decimal, b: CalculateError!Decimal) CalculateError!Decimal {
        const x = try a;
        const y = try b;
        return switch (op) {
            .add => try x.add(y),
            .sub => try x.sub(y),
            .mul => try x.mul(y),
            .div => try x.div(y),
        };
    }
};

test "calculate: random expressions against their trees" {
    var prng: std.Random.DefaultPrng = .init(0x6361_6c63);
    var buf: [8192]u8 = undefined;
    const locales = [_]Options{ numparse.locale("en").?, numparse.locale("cs").?, numparse.locale("de_CH").?, numparse.localeNative("ar_EG").? };
    var good: usize = 0;
    for (0..6_000) |i| {
        var w: std.Io.Writer = .fixed(&buf);
        var d: Drawn = .{ .r = prng.random(), .w = &w, .o = locales[i % locales.len] };
        const want = try d.draw(0, 5);
        const got = calculate(w.buffered(), d.o);
        errdefer std.debug.print("{d}: {s}\n", .{ i, w.buffered() });
        if (want.value) |v| {
            try testing.expectEqual(v.raw, (try got).raw);
            good += 1;
        } else |e| try testing.expectError(e, got);
    }
    try testing.expect(good > 4_500);
}

test "calculate: any bytes are refused or a number, never a crash" {
    var prng: std.Random.DefaultPrng = .init(7);
    const r = prng.random();
    const bits = "0123456789+-*/(),. \u{A0}\u{D7}\u{2212}\xff";
    var buf: [40]u8 = undefined;
    for (0..50_000) |_| {
        const s = buf[0..r.uintAtMost(usize, buf.len)];
        for (s) |*ch| ch.* = bits[r.uintLessThan(usize, bits.len)];
        _ = calculate(s, .{ .lenient_spaces = true }) catch {};
    }
}
