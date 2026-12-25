// SPDX-License-Identifier: MIT

const std = @import("std");
const testing = std.testing;
const plural = @import("root.zig");
const cldr = @import("cldr_plurals.zig");
const Operands = plural.Operands;
const Category = plural.Category;

fn num(s: []const u8) Operands {
    return Operands.parse(s).?;
}

test "operands: TR35's table of examples" {
    // source, i, v, w, f, t, e ("Plural Operand Examples", UTS #35 part 3)
    const cases = .{
        .{ "1", 1, 0, 0, 0, 0, 0 },
        .{ "1.0", 1, 1, 0, 0, 0, 0 },
        .{ "1.00", 1, 2, 0, 0, 0, 0 },
        .{ "1.3", 1, 1, 1, 3, 3, 0 },
        .{ "1.30", 1, 2, 1, 30, 3, 0 },
        .{ "1.03", 1, 2, 2, 3, 3, 0 },
        .{ "1.230", 1, 3, 2, 230, 23, 0 },
        .{ "1200000", 1200000, 0, 0, 0, 0, 0 },
        .{ "1.2c6", 1200000, 0, 0, 0, 0, 6 },
        .{ "123c6", 123000000, 0, 0, 0, 0, 6 },
        .{ "123c5", 12300000, 0, 0, 0, 0, 5 },
        .{ "1200.50", 1200, 2, 1, 50, 5, 0 },
        .{ "1.20050c3", 1200, 2, 1, 50, 5, 3 },
    };
    inline for (cases) |c| {
        const want: Operands = .{ .i = c[1], .v = c[2], .w = c[3], .f = c[4], .t = c[5], .e = c[6] };
        try testing.expectEqual(want, num(c[0]));
    }
}

test "operands: signs, exponents and what is refused" {
    for ([_][]const u8{ "-1.5", "+1.5", "\u{2212}1.5" }) |s| try testing.expectEqual(num("1.5"), num(s));
    for ([_][]const u8{ "1.2e6", "1.2E6", "1.2C6", "1.2c06" }) |s| try testing.expectEqual(num("1.2c6"), num(s));
    try testing.expectEqual(Operands.max_exponent, num("1c999").e);
    for ([_][]const u8{
        "",   "-",  "--1",  "-+1",  ".",    ".5",   "1.",    "1..2",   "1.2.3", "1,5",    "1 000",         "a",  "1a", "1.a",     "1.5a",
        "1c", "c6", "1.c6", "1c-6", "1c+6", "1c6c", "1c1.5", "1c1000", "1.ac3", "1.5ac1", "1c99999999999", " 1", "1 ", "\u{661}",
    }) |s| testing.expectEqual(null, Operands.parse(s)) catch |err| {
        std.debug.print("'{s}' was read\n", .{s});
        return err;
    };
}

test "operands: integers of any width, the same as their text" {
    try testing.expectEqual(num("5"), Operands.fromInt(5));
    try testing.expectEqual(num("5"), Operands.fromInt(-5));
    try testing.expectEqual(num("128"), Operands.fromInt(@as(i8, -128)));
    try testing.expectEqual(num("1"), Operands.fromInt(@as(u1, 1)));
    try testing.expectEqual(num("0"), Operands.fromInt(@as(u0, 0)));
    var buf: [128]u8 = undefined;
    inline for (.{ u64, i64, u128, i128, u200 }) |T| inline for (.{ std.math.maxInt(T), std.math.minInt(T) }) |n| {
        const x: T = n;
        try testing.expectEqual(num(try std.mem.print(&buf, "{d}", .{x})), Operands.fromInt(x));
    };
    try testing.expectEqual(num("100000000000000000"), Operands.fromInt(100_000_000_000_000_000));
    try testing.expectEqual(99_999_999_999_999_999, num("99999999999999999").i);
}

test "long numbers keep their last digits and stay long" {
    const uk = plural.rules("uk").?;
    try testing.expectEqual(.one, uk.cardinal(num("123456789012345678901234567890121")));
    try testing.expectEqual(.many, uk.cardinal(num("123456789012345678901234567890111")));
    // 10^40 is a whole million, and not 0
    const es = plural.rules("es").?;
    try testing.expectEqual(.many, es.cardinal(num("1" ++ zeros40)));
    try testing.expectEqual(.other, es.cardinal(num("1" ++ zeros40[1..] ++ "1")));
    try testing.expectEqual(.other, plural.rules("en").?.cardinal(num("1" ++ zeros40[1..] ++ "1")));
    // the digits after the point too: hr asks f % 10 and f % 100
    const hr = plural.rules("hr").?;
    try testing.expectEqual(.one, hr.cardinal(num("0." ++ zeros40 ++ "21")));
    try testing.expectEqual(.other, hr.cardinal(num("0." ++ zeros40 ++ "11")));
}
const zeros40 = "0000000000000000000000000000000000000000";

fn expectCategory(want: Category, r: plural.Rules, kind: []const u8, number: []const u8) !void {
    const got = if (std.mem.eql(u8, kind, "cardinal")) r.cardinal(num(number)) else r.ordinal(num(number));
    testing.expectEqual(want, got) catch |err| {
        std.debug.print("{s} {s} of {s}\n", .{ r.name(), kind, number });
        return err;
    };
}

test "CLDR's samples of every rule in every language" {
    var lines = std.mem.tokenizeScalar(u8, @embedFile("testdata/cldr_samples.txt"), '\n');
    var checked: usize = 0;
    var cardinals: usize = 0;
    var ordinals: usize = 0;
    while (lines.next()) |line| {
        var cols = std.mem.splitScalar(u8, line, '\t');
        const kind = cols.next().?;
        var locales = std.mem.tokenizeScalar(u8, cols.next().?, ' ');
        const want = std.meta.stringToEnum(Category, cols.next().?).?;
        const numbers = cols.next().?;
        while (locales.next()) |locale| {
            if (std.mem.eql(u8, locale, "root")) continue;
            const r = plural.rules(locale).?;
            try testing.expectEqualStrings(locale, r.name());
            const is_cardinal = std.mem.eql(u8, kind, "cardinal");
            if (want == .other) {
                if (is_cardinal) cardinals += 1 else ordinals += 1;
            }
            const set = if (is_cardinal) r.cardinalCategories() else r.ordinalCategories();
            try testing.expect(set.contains(want));
            if (!is_cardinal) try testing.expect(r.hasOrdinals());
            var it = std.mem.tokenizeScalar(u8, numbers, ' ');
            while (it.next()) |n| : (checked += 1) try expectCategory(want, r, kind, n);
        }
    }
    // no row of the table without its samples, and none without a number
    var rows: [2]usize = @splat(0);
    for (cldr.rows) |row| {
        rows[0] += @intFromBool(row.cardinal != null);
        rows[1] += @intFromBool(row.ordinal != null);
    }
    try testing.expectEqual(rows, [2]usize{ cardinals, ordinals });
    try testing.expect(checked > 10_000);
}

test "Babel's categories in every locale it has" {
    var lines = std.mem.tokenizeScalar(u8, @embedFile("testdata/babel_plurals.txt"), '\n');
    const numbers = lines.next().?;
    var compared: usize = 0;
    while (lines.next()) |line| {
        var cols = std.mem.splitScalar(u8, line, '\t');
        const locale = cols.next().?;
        // CLDR gives plural rules no parents but the shorter names, so these
        // have Brazil's; Babel takes Portugal's (SPEC, "Design decisions")
        if (std.mem.startsWith(u8, locale, "pt_") and !std.mem.eql(u8, locale, "pt_PT")) continue;
        const r = plural.rules(locale);
        for ([_][]const u8{ "cardinal", "ordinal" }) |kind| {
            const letters = cols.next().?;
            if (changedSinceBabel(locale, kind)) continue;
            var it = std.mem.tokenizeScalar(u8, numbers, ' ');
            for (letters) |letter| {
                const n = it.next().?;
                const want: Category = switch (letter) {
                    'z' => .zero,
                    'o' => .one,
                    't' => .two,
                    'f' => .few,
                    'm' => .many,
                    'x' => .other,
                    else => unreachable,
                };
                // Babel answers `other` for a language CLDR has no rules of
                if (r == null) try testing.expectEqual(.other, want) else try expectCategory(want, r.?, kind, n);
            }
            try testing.expectEqual(null, it.next());
            compared += @intFromBool(r != null);
        }
    }
    try testing.expect(compared > 300);
}

/// Babel 2.17 is older than CLDR 49: the languages whose rules changed in between,
/// per kind. `cldr_samples.txt` and "the rules CLDR 49 changed" cover them.
fn changedSinceBabel(locale: []const u8, kind: []const u8) bool {
    const changed = if (std.mem.eql(u8, kind, "cardinal"))
        [_][]const u8{ "gl", "vi", "cv", "ie", "kok", "sgs", "tg" }
    else
        [_][]const u8{ "af", "bg", "es", "scn", "cv", "ie", "kok" };
    var it = std.mem.splitScalar(u8, locale, '_');
    const language = it.first();
    for (changed) |c| if (std.mem.eql(u8, c, language)) return true;
    return false;
}

test "the rules CLDR 49 changed" {
    // by hand from the rule text of release 49
    const gl = plural.rules("gl").?;
    try testing.expectEqual(.many, gl.cardinal(num("1000000")));
    try testing.expectEqual(.many, gl.cardinal(num("1c6")));
    try testing.expectEqual(.other, gl.cardinal(num("1000001")));
    try testing.expectEqual(.one, gl.cardinal(num("1")));
    const vi = plural.rules("vi").?;
    try testing.expectEqual(.one, vi.cardinal(num("0")));
    try testing.expectEqual(.one, vi.cardinal(num("0.5")));
    try testing.expectEqual(.one, vi.cardinal(num("1.0")));
    try testing.expectEqual(.other, vi.cardinal(num("2")));
    try testing.expectEqual(.other, vi.selectRange(.one, .other));
    const cases = .{
        .{ "af", "1", Category.other },   .{ "af", "2", Category.few },     .{ "af", "19", Category.few },
        .{ "af", "20", Category.other },  .{ "bg", "1", Category.one },     .{ "bg", "2", Category.two },
        .{ "bg", "3", Category.few },     .{ "bg", "5", Category.other },   .{ "bg", "11", Category.other },
        .{ "es", "1", Category.one },     .{ "es", "3", Category.one },     .{ "es", "13", Category.one },
        .{ "es", "11", Category.other },  .{ "es", "2", Category.other },   .{ "scn", "85", Category.many },
        .{ "scn", "899", Category.many }, .{ "scn", "90", Category.other },
    };
    inline for (cases) |c| try testing.expectEqual(c[2], plural.rules(c[0]).?.ordinal(num(c[1])));
    for ([_][]const u8{ "cv", "ie", "kok", "kok_Latn", "sgs", "tg" }) |name|
        try testing.expectEqualStrings(name, plural.rules(name).?.name());
}

test "Czech and English by hand" {
    const cs = plural.rules("cs_CZ.UTF-8").?;
    const days: plural.Forms = .{ .one = "den", .few = "dny", .many = "dne", .other = "dní" };
    inline for (.{ .{ "0", "dní" }, .{ "1", "den" }, .{ "2", "dny" }, .{ "4", "dny" }, .{ "5", "dní" }, .{ "22", "dní" }, .{ "1.5", "dne" }, .{ "1.0", "dne" } }) |c|
        try testing.expectEqualStrings(c[1], days.get(cs.cardinal(num(c[0]))));
    const en = plural.rules("en-US").?;
    const th: plural.Forms = .{ .one = "st", .two = "nd", .few = "rd", .other = "th" };
    inline for (.{ .{ 1, "st" }, .{ 2, "nd" }, .{ 3, "rd" }, .{ 4, "th" }, .{ 11, "th" }, .{ 12, "th" }, .{ 13, "th" }, .{ 21, "st" }, .{ 112, "th" }, .{ 123, "rd" } }) |c|
        try testing.expectEqualStrings(c[1], th.get(en.ordinal(.fromInt(c[0]))));
    try testing.expectEqual(.other, en.cardinal(num("1.0")));
}

test "Forms: the one given, else other" {
    const f: plural.Forms = .{ .zero = "z", .two = "t", .other = "x" };
    inline for (.{ .{ Category.zero, "z" }, .{ Category.one, "x" }, .{ Category.two, "t" }, .{ Category.few, "x" }, .{ Category.many, "x" }, .{ Category.other, "x" } }) |c|
        try testing.expectEqualStrings(c[1], f.get(c[0]));
    const g: plural.Forms = .{ .one = "o", .few = "f", .many = "m", .other = "x" };
    inline for (.{ .{ Category.zero, "x" }, .{ Category.one, "o" }, .{ Category.few, "f" }, .{ Category.many, "m" } }) |c|
        try testing.expectEqualStrings(c[1], g.get(c[0]));
}

test "rules: names" {
    inline for (.{
        .{ "cs", "cs" },          .{ "CS-cz", "cs" },      .{ "pt", "pt" }, .{ "pt-pt", "pt_PT" }, .{ "pt_PT@euro", "pt_PT" }, .{ "pt_PT_x", "pt_PT" },
        .{ "pt_AO", "pt" },       .{ "zh_Hant_TW", "zh" }, .{ "af", "af" }, .{ "zu", "zu" },       .{ "fil_PH", "fil" },       .{ "sr_Latn", "sr" },
        .{ "en_US_POSIX", "en" }, .{ "-cs", "cs" },
    }) |c| try testing.expectEqualStrings(c[1], plural.rules(c[0]).?.name());
    for ([_][]const u8{ "", "C", "POSIX", "xx", "xx_CZ", "c", "csx", "root", ".UTF-8", "@", "_", "aa", "zz" }) |n|
        try testing.expectEqual(null, plural.rules(n));
    for (cldr.rows[1..], cldr.rows[0 .. cldr.rows.len - 1]) |b, a| try testing.expect(std.ascii.lessThanIgnoreCase(a.name, b.name));
}

test "categories of a language" {
    const set = std.EnumSet(Category).initMany;
    const cs = plural.rules("cs").?;
    try testing.expectEqual(set(&.{ .one, .few, .many, .other }), cs.cardinalCategories());
    try testing.expectEqual(set(&.{.other}), cs.ordinalCategories());
    try testing.expect(cs.hasOrdinals());
    try testing.expectEqual(set(&.{.other}), plural.rules("ja").?.cardinalCategories());
    try testing.expectEqual(std.EnumSet(Category).full, plural.rules("ar").?.cardinalCategories());
    const ak = plural.rules("ak").?;
    try testing.expect(!ak.hasOrdinals());
    try testing.expectEqual(.other, ak.ordinal(.fromInt(1)));
    try testing.expectEqual(set(&.{.other}), ak.ordinalCategories());
}

test "ranges: Intl.PluralRules.selectRange in every locale it was asked" {
    // tools/plural_ranges_oracle.js; its locales are those whose rules and ranges
    // CLDR 45 (Bun's ICU 75) and CLDR 49 agree on
    var lines = std.mem.tokenizeScalar(u8, @embedFile("testdata/intl_ranges.txt"), '\n');
    try testing.expect(std.mem.startsWith(u8, lines.next().?, "# Intl.PluralRules.selectRange, ICU "));
    var compared: usize = 0;
    var non_other: usize = 0;
    while (lines.next()) |line| {
        var cols = std.mem.splitScalar(u8, line, '\t');
        const locale = cols.next().?;
        const start = num(cols.next().?);
        const end = num(cols.next().?);
        const want = std.meta.stringToEnum(Category, cols.next().?).?;
        const r = plural.rules(locale).?;
        testing.expectEqual(want, r.cardinalRange(start, end)) catch |err| {
            std.debug.print("{s}: {any} to {any}\n", .{ locale, start, end });
            return err;
        };
        try testing.expectEqual(want, r.selectRange(r.cardinal(start), r.cardinal(end)));
        try testing.expectEqual(want, plural.selectRange(locale, r.cardinal(start), r.cardinal(end)).?);
        compared += 1;
        non_other += @intFromBool(want != .other);
    }
    try testing.expect(compared > 2500);
    try testing.expect(non_other > 500);
}

test "ranges: by hand" {
    const ru = plural.rules("ru").?;
    try testing.expectEqual(.few, ru.cardinalRange(.fromInt(1), .fromInt(2))); // 1-2 дня
    try testing.expectEqual(.many, ru.cardinalRange(.fromInt(1), .fromInt(5))); // 1-5 дней
    try testing.expectEqual(.one, ru.cardinalRange(.fromInt(21), .fromInt(31)));
    const en = plural.rules("en-US").?;
    try testing.expectEqual(.other, en.cardinalRange(.fromInt(1), .fromInt(2)));
    try testing.expectEqual(.other, en.cardinalRange(.fromInt(1), .fromInt(1)));
    const da = plural.rules("da").?;
    try testing.expectEqual(.one, da.selectRange(.one, .one));
    try testing.expectEqual(.one, da.selectRange(.other, .one));
    try testing.expectEqual(.other, da.selectRange(.one, .other));
    // the order of the ends matters
    const ka = plural.rules("ka").?;
    try testing.expectEqual(.one, ka.selectRange(.one, .other));
    try testing.expectEqual(.other, ka.selectRange(.other, .one));
    // ICU's fallback is `other`: for a language with no ranges, and for a pair the ranges do not list
    const ast = plural.rules("ast").?;
    try testing.expectEqual(null, ast.row.ranges);
    for ([_]Category{ .one, .other, .zero }) |a| for ([_]Category{ .one, .other, .many }) |b|
        try testing.expectEqual(.other, ast.selectRange(a, b));
    try testing.expectEqual(.other, en.selectRange(.many, .few));
    // an unknown language has no rules, so no answer
    try testing.expectEqual(null, plural.selectRange("xx", .one, .one));
    try testing.expectEqual(Category.one, plural.selectRange("pt_BR", .one, .one).?);
}

test "ranges: the table" {
    // every set is one entry per start and end at most, and every language that has ranges
    // lists a result for the pair of its two most common forms
    for (cldr.range_sets) |set| {
        try testing.expect(set.len > 0);
        for (set, 0..) |a, i| for (set[i + 1 ..]) |b| try testing.expect(a.start != b.start or a.end != b.end);
    }
    var with: usize = 0;
    for (cldr.rows) |row| {
        const set = row.ranges orelse continue;
        with += 1;
        try testing.expect(set < cldr.range_sets.len);
        const r: plural.Rules = .{ .row = &row };
        // a range with `other` at both ends is listed
        var listed = false;
        for (cldr.range_sets[set]) |e| listed = listed or (e.start == .other and e.end == .other);
        try testing.expect(listed);
        try testing.expect(r.cardinalCategories().contains(.other));
    }
    try testing.expect(with > 80);
}
