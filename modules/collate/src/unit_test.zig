// SPDX-License-Identifier: MIT

const std = @import("std");
const collate = @import("root.zig");
const Collator = collate.Collator;
const testing = std.testing;

fn expectSorted(c: Collator, words: []const []const u8) !void {
    for (words[0 .. words.len - 1], words[1..]) |a, b| {
        if (c.compare(a, b) != .lt) {
            std.debug.print("expected {s} < {s} ({s})\n", .{ a, b, c.locale() });
            return error.TestUnexpectedResult;
        }
        try testing.expectEqual(std.math.Order.gt, c.compare(b, a));
    }
}

test "Czech: č after c, ch after h, ř after r, š after s, ž after z (CLDR cs, Poldauf)" {
    const cs = try Collator.init("cs", .{});
    try testing.expectEqualStrings("cs", cs.locale());
    try expectSorted(cs, &.{
        "a",
        "á",
        "b",
        "c",
        "cukr",
        "č",
        "čaj",
        "d",
        "ď",
        "e",
        "é",
        "ě",
        "f",
        "h",
        "hrad",
        "ch",
        "chata",
        "i",
        "í",
        "k",
        "n",
        "ň",
        "o",
        "r",
        "rys",
        "ř",
        "řeka",
        "s",
        "sůl",
        "š",
        "šum",
        "t",
        "ť",
        "u",
        "ú",
        "ů",
        "z",
        "zub",
        "ž",
        "žena",
    });
    // the same in root: č, ř, š, ž are c, r, s, z with an accent; ch is c + h
    const r = Collator.root;
    try testing.expectEqual(std.math.Order.lt, r.compare("čaj", "cukr"));
    try testing.expectEqual(std.math.Order.lt, r.compare("chata", "hrad"));
    try testing.expectEqual(std.math.Order.gt, cs.compare("chata", "hrad"));
    // case: lower before upper at the tertiary level, after the letters decide
    try expectSorted(cs, &.{ "ch", "cH", "Ch", "CH" });
    try expectSorted(cs, &.{ "čaj", "Čaj", "čajník" });
}

test "the locale name: BCP 47, POSIX, parents, root and refused tailorings" {
    try testing.expectEqualStrings("cs", (try Collator.init("cs-CZ", .{})).locale());
    try testing.expectEqualStrings("cs", (try Collator.init("cs_CZ.UTF-8", .{})).locale());
    try testing.expectEqualStrings("cs", (try Collator.init("CS-cz-u-co-standard", .{})).locale());
    try testing.expectEqualStrings("sk", (try Collator.init("sk_SK", .{})).locale());
    try testing.expectEqualStrings("no", (try Collator.init("nb-NO", .{})).locale());
    try testing.expectEqualStrings("en-US-POSIX", (try Collator.init("en_US_POSIX", .{})).locale());
    try testing.expectEqualStrings("root", (try Collator.init("en-US", .{})).locale());
    try testing.expectEqualStrings("root", (try Collator.init("de", .{})).locale());
    try testing.expectEqualStrings("root", (try Collator.init("", .{})).locale());
    try testing.expectEqualStrings("root", (try Collator.init("C", .{})).locale());
    try testing.expectEqualStrings("ru", (try Collator.init("ru-RU", .{})).locale());
    try testing.expectEqualStrings("sr-Latn", (try Collator.init("sr-Latn-RS", .{})).locale());
    try testing.expectEqualStrings("ar", (try Collator.init("ar-EG", .{})).locale());
    try testing.expectError(error.UnsupportedLocale, Collator.init("ko-KR", .{}));
    try testing.expectError(error.UnsupportedLocale, Collator.init("zh-CN", .{}));
    for (collate.unsupportedLocales()) |name| try testing.expectError(error.UnsupportedLocale, Collator.init(name, .{}));
    for (collate.tailoredLocales()) |t| try testing.expectEqualStrings(t.name, (try Collator.init(t.name, .{})).locale());
}

test "strength: primary ignores accents and case, secondary case only" {
    const p = try Collator.init("cs", .{ .strength = .primary });
    try testing.expect(p.equal("Zlín", "zlin"));
    try testing.expect(p.equal("ÚŘAD", "urad") == false); // ř is a letter of its own in Czech
    try testing.expect(p.equal("Ďábel", "dabel") == true); // ď and á are d and a with accents
    const s = try Collator.init("cs", .{ .strength = .secondary });
    try testing.expect(s.equal("Zlín", "zlín"));
    try testing.expect(!s.equal("Zlín", "zlin"));
    const t = try Collator.init("cs", .{});
    try testing.expect(!t.equal("Zlín", "zlín"));
    // the identical level breaks ties of canonically different but tertiary-equal strings
    const id = try Collator.init("cs", .{ .strength = .identical });
    try testing.expect(id.equal("e\u{301}", "\u{e9}")); // canonically equivalent: equal everywhere
}

test "alternate shifted: spaces and punctuation count only at the fourth level" {
    const ni = Collator.root;
    try testing.expect(!ni.equal("de luca", "deluca"));
    const sh = Collator.root.withOptions(.{ .alternate = .shifted });
    try testing.expect(sh.equal("de luca", "deluca"));
    try testing.expect(sh.equal("de-luca", "deluca"));
    const q = Collator.root.withOptions(.{ .alternate = .shifted, .strength = .quaternary });
    try testing.expect(!q.equal("de luca", "deluca"));
    // the space's fourth-level weight is low, a letter's is the maximum: "de luca" first
    try testing.expectEqual(std.math.Order.gt, q.compare("deluca", "de luca"));
}

test "implicit weights: Han by code point, unassigned after Han" {
    const r = Collator.root;
    try testing.expectEqual(std.math.Order.lt, r.compare("\u{4E00}", "\u{4E01}"));
    try testing.expectEqual(std.math.Order.lt, r.compare("\u{9FFF}", "\u{20000}")); // core Han before extension B
    try testing.expectEqual(std.math.Order.lt, r.compare("\u{20000}", "\u{E0080}")); // unassigned last
    try testing.expectEqual(std.math.Order.lt, r.compare("z", "\u{4E00}"));
    // Hangul syllables sort through their jamo
    try testing.expectEqual(std.math.Order.lt, r.compare("\u{AC00}", "\u{AC01}"));
}

test "ill-formed UTF-8 compares as U+FFFD per maximal subpart" {
    const r = Collator.root;
    try testing.expect(r.equal("a\xFFb", "a\u{FFFD}b"));
    try testing.expect(r.equal("a\xE2\x82", "a\u{FFFD}"));
    try testing.expect(r.equal("\xED\xA0\x80", "\u{FFFD}\u{FFFD}\u{FFFD}"));
    try testing.expect(r.equal("\xF0\x9F", "\u{FFFD}"));
    try testing.expectEqual(std.math.Order.gt, r.compare("\xC0", "z"));
}

test "a long run of marks is cut, not refused" {
    var buf: [2 + 200 * 2]u8 = undefined;
    buf[0] = 'a';
    buf[1] = 'b';
    var i: usize = 2;
    while (i < buf.len) : (i += 2) {
        buf[i] = 0xCC;
        buf[i + 1] = 0x81; // U+0301
    }
    const r = Collator.root;
    try testing.expectEqual(std.math.Order.gt, r.compare(&buf, "ab"));
    try testing.expectEqual(std.math.Order.lt, r.compare(&buf, "ac"));
}

const sample_words = [_][]const u8{
    "",         "a",               "A",
    "á",
    "Á",
    "ab",       "a b",             "a-b",
    "ä",
    "c",
    "č",
    "Č",
    "ch",       "CH",              "chata",
    "hrad",     "h",
    "ř",
    "r",
    "š",
    "s",
    "ß",
    "ss",
    "æ",
    "ae",
    "ø",
    "o",        "1",               "2",
    "10",       " ",               "!",
    "010",      "9a",
    "²",
    "€",
    "Ω",
    "ω",
    "ж",
    "\u{4E00}", "\u{AC00}",        "e\u{301}",
    "\u{e9}",   "\u{1E9B}\u{323}", "x\u{0334}\u{0301}",
    "Zlín",
    "zlin",     "ZLIN",            "a+b",
    "a$b",      "a$12",            "\u{1C5}",
    "\u{3B1}",  "\u{FF41}B",
};

test "numeric: numbers by value, whatever the script and the leading zeros" {
    const Order = std.math.Order;
    const cs = try Collator.init("cs", .{ .numeric = true });
    try expectSorted(cs, &.{ "Faktura", "Faktura 2", "Faktura 10", "Faktura 10a", "Faktura 10b", "Faktura 100", "Fakturace 1" });
    try expectSorted(Collator.root, &.{ "Faktura 10", "Faktura 100", "Faktura 2" });
    // the sizes ICU writes in two, three, four bytes and in pairs of digits
    try expectSorted(cs, &.{ "0", "1", "9", "10", "73", "74", "99", "100", "10233", "10234", "999999", "1000000", "1042489", "1042490", "9999999", "10000000", "99999999999999", "100000000000000", "100000000000001" });
    // a number: after symbols and currency signs, before the characters that only mean a number, and letters
    try expectSorted(cs, &.{ "-", "$", "\u{20C0}", "0", "99999999999999999999", "〇", "①", "²", "a", "č" });
    // leading zeros and the digits' script count only at the identical level
    for ([_]collate.Strength{ .primary, .secondary, .tertiary, .quaternary }) |st| {
        const c = cs.withOptions(.{ .numeric = true, .strength = st });
        for ([_][2][]const u8{ .{ "01", "1" }, .{ "000", "0" }, .{ "a007b", "a7b" }, .{ "٣", "3" }, .{ "1٣", "0013" }, .{ "４２", "42" }, .{ "\u{1D7CE}\u{1D7D9}", "1" } }) |p| {
            try testing.expectEqual(Order.eq, c.compare(p[0], p[1]));
            try testing.expectEqual(Order.eq, c.compare(p[1], p[0]));
        }
    }
    try testing.expectEqual(Order.lt, cs.withOptions(.{ .numeric = true, .strength = .identical }).compare("01", "1"));
    // what follows equal numbers decides, also after leading zeros
    try testing.expectEqual(Order.lt, cs.compare("x01y", "x1z"));
    try testing.expectEqual(Order.lt, cs.compare("7a", "07A"));
    // a zero, or seven of them in a long number, still holds its place before what follows
    try testing.expectEqual(Order.lt, cs.compare("0b", "1a"));
    try testing.expectEqual(Order.lt, cs.compare("10000000000000b", "10000000000001a"));
    // a number has the accent weight of a letter: a mark before it is not a mark after it
    try testing.expectEqual(cs.compare("\u{301}a", "a\u{301}"), cs.compare("\u{301}1", "1\u{301}"));
    try testing.expectEqual(Order.gt, cs.compare("\u{301}1", "1\u{301}"));
    // only digits: a sign, a point, a separator or an ignorable ends the number
    try expectSorted(cs, &.{ "1.2", "1.9", "1.10" });
    try testing.expectEqual(Order.lt, cs.compare("1\u{1}2", "12"));
    try testing.expectEqual(Order.lt, cs.compare("1\u{301}2", "12"));
    try testing.expectEqual(Order.lt, cs.compare("1 000", "999"));
    // a digit of a later Unicode than the collation data is unassigned here, so no number
    try testing.expectEqual(Order.gt, cs.compare("\u{11DE1}", "2"));
    // en-US-POSIX tailors the digits themselves; numbers still go before its letters
    const posix = try Collator.init("en-US-POSIX", .{ .numeric = true });
    try expectSorted(posix, &.{ "2", "10", "A", "a" });
    // numbers are not variable
    const sh = cs.withOptions(.{ .numeric = true, .alternate = .shifted });
    try testing.expectEqual(Order.eq, sh.compare("a-2", "a2"));
    try testing.expectEqual(Order.lt, sh.compare("a-2", "a10"));
    try testing.expectEqual(Order.gt, sh.compare("12345678", "1234567"));
    try testing.expectEqual(Order.gt, sh.compare("0", ""));
}

test "numeric: random numbers of 1 to 254 digits order by count of digits, then digits" {
    var prng: std.Random.DefaultPrng = .init(0x2718);
    const r = prng.random();
    const c: Collator = .{ .options = .{ .numeric = true } };
    const gpa = testing.allocator;
    var close: usize = 0;
    for (0..4000) |_| {
        var bufs: [2][300]u8 = undefined;
        var digits: [2][]u8 = undefined; // without leading zeros
        var text: [2][]u8 = undefined;
        const len = r.intRangeAtMost(usize, 1, if (r.boolean()) 16 else 254);
        for (&bufs, &digits, &text, 0..) |*b, *d, *t, i| {
            const zeros = r.uintLessThan(usize, 40);
            @memset(b[0..zeros], '0');
            const n = if (i == 1 and r.uintLessThan(u8, 4) == 0) r.intRangeAtMost(usize, 1, 254) else len;
            if (i == 1 and n == len and r.boolean()) { // one digit changed
                @memcpy(b[zeros..][0..n], digits[0]);
                const at = r.uintLessThan(usize, n);
                b[zeros + at] = r.intRangeAtMost(u8, if (at == 0) '1' else '0', '9');
                close += 1;
            } else {
                for (b[zeros..][0..n]) |*ch| ch.* = r.intRangeAtMost(u8, '0', '9');
                if (b[zeros] == '0') b[zeros] = '1';
            }
            d.* = b[zeros..][0..n];
            t.* = b[0 .. zeros + n];
        }
        const by_len = std.math.order(digits[0].len, digits[1].len);
        const want = if (by_len == .eq) std.mem.order(u8, digits[0], digits[1]) else by_len;
        try testing.expectEqual(want, c.compare(text[0], text[1]));
        const ka = try c.sortKeyAlloc(gpa, text[0]);
        defer gpa.free(ka);
        const kb = try c.sortKeyAlloc(gpa, text[1]);
        defer gpa.free(kb);
        try testing.expectEqual(want, std.mem.order(u8, ka, kb));
    }
    try testing.expect(close > 1000);
}

test "numeric: a run of more than 254 digits is several numbers, as in ICU" {
    const Order = std.math.Order;
    const c: Collator = .{ .options = .{ .numeric = true } };
    const d254 = "1" ++ @as([253]u8, @splat('2'));
    try testing.expectEqual(Order.lt, c.compare(d254, d254 ++ "0"));
    try testing.expectEqual(Order.eq, c.compare(d254 ++ "01", d254 ++ "1"));
    try testing.expectEqual(Order.eq, c.compare("000" ++ d254 ++ "1", d254 ++ "001"));
    try testing.expectEqual(Order.lt, c.compare(d254 ++ "2", d254 ++ "10"));
    try testing.expectEqual(Order.gt, c.compare("2" ++ @as([254]u8, @splat('0')), "1" ++ @as([299]u8, @splat('0'))));
}

test "sort keys order like compare, at every strength and both alternates" {
    const gpa = testing.allocator;
    for ([_][]const u8{ "root", "cs", "hu", "lt", "es" }) |loc| {
        for ([_]collate.Strength{ .primary, .secondary, .tertiary, .quaternary, .identical }) |st| {
            const grek_digit = try collate.Reorder.init(&.{ "Grek", "digit" });
            for ([_]collate.Options{
                .{},
                .{ .alternate = .shifted },
                .{ .numeric = true },
                .{ .alternate = .shifted, .numeric = true },
                .{ .case_level = true },
                .{ .case_level = true, .case_first = .upper, .alternate = .shifted },
                .{ .alternate = .shifted, .max_variable = .currency, .numeric = true },
                .{ .reorder = grek_digit, .numeric = true },
            }, 0..) |opts, oi| {
                var o = opts;
                o.strength = st;
                const c = try Collator.init(if (std.mem.eql(u8, loc, "root")) "und" else loc, o);
                var keys: [sample_words.len][]u8 = undefined;
                for (sample_words, 0..) |w, i| keys[i] = try c.sortKeyAlloc(gpa, w);
                defer for (keys) |k| gpa.free(k);
                for (sample_words, 0..) |a, i| for (sample_words, 0..) |b, j| {
                    const by_cmp = c.compare(a, b);
                    const by_key = std.mem.order(u8, keys[i], keys[j]);
                    if (by_cmp != by_key) {
                        std.debug.print("{s} {t} options #{d}: '{s}' vs '{s}': compare {t}, key {t}\n", .{ loc, st, oi, a, b, by_cmp, by_key });
                        return error.TestUnexpectedResult;
                    }
                    try testing.expectEqual(by_cmp.invert(), c.compare(b, a));
                };
            }
        }
    }
}

fn hexLine(line: []const u8, buf: []u8) ![]const u8 {
    var n: usize = 0;
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    while (it.next()) |h| {
        const cp = try std.fmt.parseInt(u21, h, 16);
        n += try std.unicode.utf8Encode(cp, buf[n..]);
    }
    return buf[0..n];
}

/// Each line of a CollationTest file is >= the one before (UTS #10 §9.1; ties are allowed).
fn conformance(text: []const u8, c: Collator) !usize {
    var prev_buf: [256]u8 = undefined;
    var cur_buf: [256]u8 = undefined;
    var prev: []const u8 = "";
    var have_prev = false;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    var n: usize = 0;
    while (lines.next()) |line| {
        if (line[0] == '#') continue;
        const cur = try hexLine(line, &cur_buf);
        if (have_prev and c.compare(prev, cur) == .gt) {
            std.debug.print("out of order after line {d}: {s}\n", .{ n, line });
            var kb: [2][1024]u8 = undefined;
            var w0: std.Io.Writer = .fixed(&kb[0]);
            var w1: std.Io.Writer = .fixed(&kb[1]);
            c.sortKey(&w0, prev) catch {};
            c.sortKey(&w1, cur) catch {};
            std.debug.print("  prev key {x}\n  this key {x}\n", .{ w0.buffered(), w1.buffered() });
            return error.TestUnexpectedResult;
        }
        @memcpy(prev_buf[0..cur.len], cur);
        prev = prev_buf[0..cur.len];
        have_prev = true;
        n += 1;
    }
    return n;
}

test "CLDR CollationTest NON_IGNORABLE (every 8th line, root)" {
    const n = try conformance(@embedFile("testdata/collation_test_non_ignorable.txt"), Collator.root.withOptions(.{ .strength = .identical }));
    try testing.expect(n > 25_000);
}

test "CLDR CollationTest SHIFTED (every 8th line, root)" {
    const n = try conformance(@embedFile("testdata/collation_test_shifted.txt"), Collator.root.withOptions(.{ .strength = .identical, .alternate = .shifted }));
    try testing.expect(n > 28_000);
}

test "compare and equal take the collator by address: method calls on a const, a var, a parameter and an rvalue" {
    const c = try Collator.init("cs", .{});
    try testing.expectEqual(std.math.Order.gt, c.compare("chata", "hrad"));
    var v = c;
    _ = &v;
    try testing.expect(v.equal("chata", "chata"));
    // an rvalue: Zig takes the address of the temporary
    try testing.expectEqual(std.math.Order.gt, (try Collator.init("cs", .{})).compare("chata", "hrad"));
    try testing.expect(Collator.root.withOptions(.{ .strength = .primary }).equal("Zl\u{ED}n", "zlin"));
    try testing.expectEqual(std.math.Order.lt, Collator.root.compare("chata", "hrad"));
    // a parameter taken by value, as `lessThan` takes it (the `std.mem.sort` context)
    const T = struct {
        fn viaParam(p: Collator) std.math.Order {
            return p.compare("chata", "hrad");
        }
    };
    try testing.expectEqual(std.math.Order.gt, T.viaParam(c));
    try testing.expect(c.lessThan("hrad", "chata"));
    try testing.expectEqual(std.math.Order.gt, Collator.compare(&c, "chata", "hrad"));
}
