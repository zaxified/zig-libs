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
    try testing.expectError(error.UnsupportedLocale, Collator.init("ru", .{}));
    try testing.expectError(error.UnsupportedLocale, Collator.init("sr-Latn-RS", .{}));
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
    "€",
    "Ω",
    "ω",
    "ж",
    "\u{4E00}", "\u{AC00}",        "e\u{301}",
    "\u{e9}",   "\u{1E9B}\u{323}", "x\u{0334}\u{0301}",
    "Zlín",
    "zlin",     "ZLIN",
};

test "sort keys order like compare, at every strength and both alternates" {
    const gpa = testing.allocator;
    for ([_][]const u8{ "root", "cs", "hu", "lt", "es" }) |loc| {
        for ([_]collate.Strength{ .primary, .secondary, .tertiary, .quaternary, .identical }) |st| {
            for ([_]collate.Alternate{ .non_ignorable, .shifted }) |alt| {
                const c = try Collator.init(if (std.mem.eql(u8, loc, "root")) "und" else loc, .{ .strength = st, .alternate = alt });
                var keys: [sample_words.len][]u8 = undefined;
                for (sample_words, 0..) |w, i| keys[i] = try c.sortKeyAlloc(gpa, w);
                defer for (keys) |k| gpa.free(k);
                for (sample_words, 0..) |a, i| for (sample_words, 0..) |b, j| {
                    const by_cmp = c.compare(a, b);
                    const by_key = std.mem.order(u8, keys[i], keys[j]);
                    if (by_cmp != by_key) {
                        std.debug.print("{s} {t} {t}: '{s}' vs '{s}': compare {t}, key {t}\n", .{ loc, st, alt, a, b, by_cmp, by_key });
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
