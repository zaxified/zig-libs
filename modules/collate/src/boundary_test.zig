// SPDX-License-Identifier: MIT

//! Boundary tests of collate through its public API: the UTF-8 decoder's edges
//! (Unicode Table 3-7, WHATWG maximal subpart), locale names, sort key layout,
//! canonical equivalence, discontiguous contractions, implicit weights and long
//! inputs. Expected values come from UTS #10 / UTS #35 / UAX #15 / the Unicode
//! Standard (Hangul decomposition, Table 3-7) and the CLDR orders quoted in
//! `unit_test.zig`, not from what the module prints.

const std = @import("std");
const testing = std.testing;
const collate = @import("root.zig");
const Collator = collate.Collator;

const root = Collator.root;
const ident = Collator.root.withOptions(.{ .strength = .identical });

const fffd = "\u{FFFD}";

fn expectSameCodePoints(bytes: []const u8, want: []const u8) !void {
    if (!ident.equal(bytes, want) or ident.compare(bytes, want) != .eq) {
        std.debug.print("ill-formed {x} must read as {x}\n", .{ bytes, want });
        return error.TestUnexpectedResult;
    }
}

test "UTF-8 decoder: every row of Unicode Table 3-7 refuses its neighbours, one U+FFFD per maximal subpart" {
    const Case = struct { []const u8, []const u8 };
    const cases = [_]Case{
        .{ "\x80", fffd },
        .{ "\xC0\x80", fffd ++ fffd }, // C0, C1 never start a sequence
        .{ "\xC1\xBF", fffd ++ fffd },
        .{ "\xC3\xC0", fffd ++ fffd }, // 80..BF only after C2..DF
        .{ "\xC3\x7F", fffd ++ "\x7F" },
        .{ "\xE0\x9F\xBF", fffd ++ fffd ++ fffd }, // E0 needs A0..BF: no overlongs
        .{ "\xE0\xC0\x80", fffd ++ fffd ++ fffd },
        .{ "\xE1\x7F\x80", fffd ++ "\x7F" ++ fffd },
        .{ "\xE1\x80\xC0", fffd ++ fffd },
        .{ "\xE1\xC0\x80", fffd ++ fffd ++ fffd },
        .{ "\xF1\xC0\x80\x80", fffd ++ fffd ++ fffd ++ fffd },
        .{ "\xF1\x7F\x80\x80", fffd ++ "\x7F" ++ fffd ++ fffd },
        .{ "\xED\x7F\x80", fffd ++ "\x7F" ++ fffd },
        .{ "\xED\xA0\x80", fffd ++ fffd ++ fffd }, // ED needs 80..9F: no surrogates
        .{ "\xF0\x8F\xBF\xBF", fffd ++ fffd ++ fffd ++ fffd }, // F0 needs 90..BF
        .{ "\xF0\xC0\x80\x80", fffd ++ fffd ++ fffd ++ fffd },
        .{ "\xF4\x90\x80\x80", fffd ++ fffd ++ fffd ++ fffd }, // F4 needs 80..8F: <= U+10FFFF
        .{ "\xF4\x7F\x80\x80", fffd ++ "\x7F" ++ fffd ++ fffd },
        .{ "\xF5\x80\x80\x80", fffd ++ fffd ++ fffd ++ fffd }, // F5..FF never start one
        .{ "\xF8\x80", fffd ++ fffd },
        .{ "\xFF", fffd },
        .{ "\xF0\x9F\x98", fffd }, // a truncated sequence is one subpart
        .{ "\xE2\x82", fffd },
        .{ "\xC3", fffd },
    };
    for (cases) |c| try expectSameCodePoints(c[0], c[1]);
}

test "UTF-8 decoder: valid characters of every length keep their order" {
    // 2, 3 and 4 byte characters with a lead byte whose low bits matter
    try testing.expectEqual(std.math.Order.gt, root.compare("\u{436}", "a")); // Cyrillic zhe (D0 B6) after Latin
    try testing.expectEqual(std.math.Order.lt, root.compare("\u{436}", "\u{437}")); // zhe < ze
    try testing.expectEqual(std.math.Order.gt, root.compare("\u{8000}", "\u{4E00}")); // E8 80 80: Han by code point
    try testing.expectEqual(std.math.Order.gt, root.compare("\u{9FA0}", "\u{8000}"));
    try testing.expectEqual(std.math.Order.lt, root.compare("\u{20000}", "\u{2A700}")); // F0 lead
    try testing.expectEqual(std.math.Order.lt, root.compare("\u{2A700}", "\u{30000}")); // F0 and F0 (plane 3)
    try testing.expectEqual(std.math.Order.lt, root.compare("\u{30000}", "\u{E0080}")); // F0 vs F3: Han before unassigned
}

test "locale names: extensions stop the tag, case is normalised, parents and prefixes" {
    try testing.expectEqualStrings("root", (try Collator.init("en-x-US-POSIX", .{})).locale());
    // `co` without a value is `co-true`: not a collation this module has
    try testing.expectError(error.UnsupportedLocale, Collator.init("en-u-co-US-POSIX", .{}));
    try testing.expectEqualStrings("en-US-POSIX", (try Collator.init("en_us_posix", .{})).locale());
    try testing.expectEqualStrings("en-US-POSIX", (try Collator.init("EN-US-POSIX", .{})).locale());
    try testing.expectEqualStrings("ff-Adlm", (try Collator.init("ff-adlm-gn", .{})).locale());
    try testing.expectEqualStrings("ff-Adlm", (try Collator.init("FF-ADLM", .{})).locale());
    try testing.expectEqualStrings("ff-Adlm", (try Collator.init("ff-Adlm-GN", .{})).locale());
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs@collation=search", .{}));
    try testing.expectEqualStrings("cs", (try Collator.init("cs@collation=standard", .{})).locale());
    try testing.expectEqualStrings("cs", (try Collator.init("cs_CZ.ISO-8859-2@euro", .{})).locale());
    try testing.expectEqualStrings("cs", (try Collator.init("cs.UTF-8", .{})).locale());
    try testing.expectEqualStrings("es", (try Collator.init("es-419", .{})).locale());
    try testing.expectEqualStrings("no", (try Collator.init("nn", .{})).locale());
    try testing.expectEqualStrings("no", (try Collator.init("no-NO", .{})).locale());
    // CLDR parentLocales: yue is Traditional Chinese, a refused tailoring
    try testing.expectError(error.UnsupportedLocale, Collator.init("yue", .{}));
    try testing.expectError(error.UnsupportedLocale, Collator.init("yue-Hant", .{}));
    try testing.expectEqualStrings("sr-Latn", (try Collator.init("sr-latn-rs", .{})).locale());
    try testing.expectEqualStrings("my", (try Collator.init("my-mm", .{})).locale());
    // a prefix of a locale's name is not that locale
    for ([_][]const u8{ "c", "e", "s", "n", "h", "f", "en-US-POS" }) |name| {
        try testing.expectEqualStrings("root", (try Collator.init(name, .{})).locale());
    }
    // the tag buffer is 64 bytes: an over-long subtag is dropped, one that fits is tried and cut
    var buf: [80]u8 = undefined;
    for ([_]usize{ 60, 61, 62, 63 }) |n| {
        @memcpy(buf[0..3], "cs-");
        @memset(buf[3..][0..n], 'A');
        try testing.expectEqualStrings("cs", (try Collator.init(buf[0 .. 3 + n], .{})).locale());
    }
}

test "strength and alternate: a mark after a variable is ignored, one after a letter is not" {
    const sh = root.withOptions(.{ .alternate = .shifted, .strength = .secondary });
    try testing.expectEqual(std.math.Order.gt, sh.compare("-a\u{301}", "-a"));
    try testing.expect(sh.equal("-\u{301}a", "-a"));
    try testing.expect(sh.equal("a-b", "ab"));
}

test "sort key layout: weights per level, zero separators, identical level appends the code points" {
    const gpa = testing.allocator;
    const Case = struct { Collator, usize };
    const cases = [_]Case{
        .{ root.withOptions(.{ .strength = .primary }), 3 },
        .{ root.withOptions(.{ .strength = .secondary }), 3 + 3 + 3 },
        .{ root, 3 + 3 + 3 + 3 + 2 },
        .{ root.withOptions(.{ .strength = .quaternary }), 14 }, // non_ignorable: same as tertiary
        .{ root.withOptions(.{ .strength = .quaternary, .alternate = .shifted }), 14 + 2 + 3 },
        .{ root.withOptions(.{ .strength = .identical }), 14 + 2 + 3 },
        .{ root.withOptions(.{ .strength = .identical, .alternate = .shifted }), 14 + 2 + 3 + 3 + 3 },
        // the case level: one byte per element, between the secondary and the tertiary level
        .{ root.withOptions(.{ .strength = .primary, .case_level = true }), 3 + 3 + 1 },
        .{ root.withOptions(.{ .case_level = true }), 3 + 3 + 3 + 3 + 1 + 1 + 2 },
    };
    for (cases) |c| {
        const key = try c[0].sortKeyAlloc(gpa, "a");
        defer gpa.free(key);
        try testing.expectEqual(c[1], key.len);
        try testing.expect(key[0] != 0 or key[1] != 0 or key[2] != 0); // the primary weight of a letter
    }
    const t = try root.sortKeyAlloc(gpa, "a");
    defer gpa.free(t);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, t[3..6]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, t[9..12]);
    // the case level of a lowercase letter is 1, after a primary separator; uppercase is 3
    const cl = try root.withOptions(.{ .strength = .primary, .case_level = true }).sortKeyAlloc(gpa, "a");
    defer gpa.free(cl);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 1 }, cl[3..]);
    const cu = try root.withOptions(.{ .strength = .primary, .case_level = true }).sortKeyAlloc(gpa, "A");
    defer gpa.free(cu);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 3 }, cu[3..]);
    // nothing to weigh: only the separators
    const e = try root.sortKeyAlloc(gpa, "");
    defer gpa.free(e);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0 }, e);
    // the fourth level of a letter under shifted is the maximum
    const q = try root.withOptions(.{ .strength = .quaternary, .alternate = .shifted }).sortKeyAlloc(gpa, "a");
    defer gpa.free(q);
    try testing.expectEqualSlices(u8, &.{ 0xFF, 0xFF, 0xFF }, q[q.len - 3 ..]);
    try testing.expectEqualSlices(u8, &.{ 0, 0 }, q[14..16]);
    // identical: a zero separator, then each NFD code point plus one in 3 bytes, big endian
    // (U+FFFE, ICU's merge separator, is 0: below every other code point)
    const id1 = try ident.sortKeyAlloc(gpa, "a");
    defer gpa.free(id1);
    try testing.expectEqualSlices(u8, &.{ 0, 0 }, id1[14..16]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0x62 }, id1[16..]);
    const id2 = try ident.sortKeyAlloc(gpa, "\u{10000}");
    defer gpa.free(id2);
    try testing.expectEqualSlices(u8, &.{ 1, 0, 1 }, id2[id2.len - 3 ..]);
    const id3 = try ident.sortKeyAlloc(gpa, "\u{E9}"); // NFD: e, U+0301
    defer gpa.free(id3);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0x66, 0, 0x03, 0x02 }, id3[id3.len - 6 ..]);
    const id4 = try ident.sortKeyAlloc(gpa, "\u{FFFE}");
    defer gpa.free(id4);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, id4[id4.len - 3 ..]);
}

test "canonical equivalence: reordering of marks, precomposed letters, Hangul" {
    // U+00C0 + dot below = A + dot below (220) + grave (230) in NFD
    try testing.expect(root.equal("\u{C0}\u{323}", "A\u{323}\u{300}"));
    try testing.expect(ident.equal("\u{C0}\u{323}", "A\u{323}\u{300}"));
    // marks of equal combining class keep their order: these differ
    try testing.expect(root.compare("a\u{301}\u{300}", "a\u{300}\u{301}") != .eq);
    try testing.expectEqual(root.compare("a\u{301}\u{300}", "a\u{300}\u{301}"), root.compare("a\u{300}\u{301}", "a\u{301}\u{300}").invert());
    // Hangul syllable = L V T, UAX #15 / Unicode 3.12: U+AC1B is L=1100 V=1161 T=11C2 (T index 27)
    try testing.expect(ident.equal("\u{AC1B}", "\u{1100}\u{1161}\u{11C2}"));
    try testing.expect(ident.equal("\u{AC00}", "\u{1100}\u{1161}"));
    try testing.expect(ident.equal("\u{D7A3}", "\u{1112}\u{1175}\u{11C2}")); // the last syllable, LVT
    // the code point after the last syllable is not one
    try testing.expect(ident.compare("\u{D7A4}", "\u{1113}\u{1161}") != .eq);
}

test "contractions: Czech c + caron is found across an unblocked mark, not across a blocked one" {
    const cs = try Collator.init("cs", .{});
    // c, dot below (220), caron (230): the dot below does not block the caron, so "c caron" is the
    // Czech letter c-hacek, a letter after c: "c-hacek + mark" sorts after "ca"
    try testing.expectEqual(std.math.Order.gt, cs.compare("c\u{323}\u{30C}", "ca"));
    // c, acute (230), caron (230): the caron is blocked by a mark of the same class
    try testing.expectEqual(std.math.Order.lt, cs.compare("c\u{301}\u{30C}", "ca"));
    // the plain contraction
    try testing.expectEqual(std.math.Order.gt, cs.compare("\u{10D}", "ca"));
}

test "tailoring of a single code point: Norwegian ae, o-slash after z, root o-slash after o" {
    const no = try Collator.init("nb", .{});
    try testing.expectEqual(std.math.Order.gt, no.compare("\u{F8}", "z"));
    try testing.expectEqual(std.math.Order.lt, no.compare("z", "\u{E6}"));
    try testing.expectEqual(std.math.Order.lt, no.compare("\u{E6}", "\u{F8}"));
    try testing.expectEqual(std.math.Order.lt, root.compare("\u{F8}", "z"));
    try testing.expectEqual(std.math.Order.gt, root.compare("\u{F8}", "o"));
}

test "a character with 18 collation elements" {
    // U+FDFA decomposes (compatibility) to 18 letters and spaces; its elements equal theirs at level 1
    const p = root.withOptions(.{ .strength = .primary });
    try testing.expect(p.equal("\u{FDFA}", "\u{635}\u{644}\u{649} \u{627}\u{644}\u{644}\u{647} \u{639}\u{644}\u{64A}\u{647} \u{648}\u{633}\u{644}\u{645}"));
}

test "implicit weights: Tangut < Nushu < Khitan < Han < Han extension < unassigned (UTS #10 10.1.3)" {
    const order = [_][]const u8{ "\u{17000}", "\u{1B170}", "\u{18B00}", "\u{4E00}", "\u{3400}", "\u{20000}", "\u{378}", "\u{E0080}" };
    for (order[0 .. order.len - 1], order[1..]) |a, b| {
        if (root.compare(a, b) != .lt) {
            std.debug.print("{x} must sort before {x}\n", .{ a, b });
            return error.TestUnexpectedResult;
        }
    }
}

test "implicit weights of a code point without an entry: AAAA = FBC0 + (cp >> 15), BBBB = (cp & 7FFF) | 8000 (UTS #10 10.1.3)" {
    // The primary level of the sort key holds each weight W as W >> 8, W & 0xFF and 0x80
    // (this module's key format, `widen`); the weights are the specification's arithmetic.
    // Order tests cannot see a shifted base: no other primary meets these at the same position
    // (mutation 2026-12-16, ids 247 and 248).
    const gpa = testing.allocator;
    const c = root.withOptions(.{ .strength = .primary });
    const Case = struct { []const u8, [6]u8 };
    const cases = [_]Case{
        // U+50000, plane 5 (unassigned): FBC0 + 0xA = FBCA; 0x0000 | 0x8000.
        .{ "\u{50000}", .{ 0xFB, 0xCA, 0x80, 0x80, 0x00, 0x80 } },
        // U+10FFFD, private use (no entry): FBC0 + 0x21 = FBE1; 0x7FFD | 0x8000 = FFFD.
        .{ "\u{10FFFD}", .{ 0xFB, 0xE1, 0x80, 0xFF, 0xFD, 0x80 } },
    };
    for (cases) |k| {
        const key = try c.sortKeyAlloc(gpa, k[0]);
        defer gpa.free(key);
        try testing.expectEqualSlices(u8, &k[1], key);
    }
}

test "long inputs: the window of the normaliser is refilled, not exhausted" {
    var a: [101]u8 = undefined;
    var b: [101]u8 = undefined;
    @memset(&a, 'a');
    @memset(&b, 'a');
    a[100] = 'b';
    b[100] = 'c';
    try testing.expectEqual(std.math.Order.lt, root.compare(&a, &b));
    try testing.expectEqual(std.math.Order.gt, root.compare(&b, &a));
    // letters that differ along the way, so a stale window shows
    var c: [201]u8 = undefined;
    var d: [201]u8 = undefined;
    for (0..200) |i| {
        c[i] = "abcdefghij"[i % 10];
        d[i] = c[i];
    }
    c[200] = 'x';
    d[200] = 'y';
    try testing.expectEqual(std.math.Order.lt, root.compare(&c, &d));
    // equal at every level, different code points (completely ignorable controls): only identical decides
    var e: [102]u8 = undefined;
    var f: [102]u8 = undefined;
    @memset(&e, 'a');
    @memset(&f, 'a');
    e[100] = 1;
    f[100] = 2;
    e[101] = 'z';
    f[101] = 'z';
    try testing.expectEqual(std.math.Order.eq, root.compare(&e, &f));
    try testing.expectEqual(std.math.Order.lt, ident.compare(&e, &f));
    // and a long string of marks after a letter does not hide a later difference
    var g: [300]u8 = undefined;
    var h: [300]u8 = undefined;
    @memset(&g, 'a');
    @memset(&h, 'a');
    h[299] = 'b';
    try testing.expectEqual(std.math.Order.lt, ident.compare(&g, &h));
}

test "identical level: a string that is a prefix of the other in NFD code points" {
    // U+0001 is completely ignorable: equal at every level, so only the code points decide
    try testing.expectEqual(std.math.Order.lt, ident.compare("a", "a\u{1}"));
    try testing.expectEqual(std.math.Order.gt, ident.compare("a\u{1}", "a"));
    try testing.expectEqual(std.math.Order.eq, ident.compare("a\u{1}", "a\u{1}"));
    try testing.expectEqual(std.math.Order.lt, ident.compare("", "\u{1}"));
    try testing.expectEqual(std.math.Order.gt, ident.compare("\u{2}", "\u{1}"));
}

test "contraction look-ahead survives the refill of the window at any alignment" {
    const cs = try Collator.init("cs", .{});
    var a: [140]u8 = undefined;
    var b: [140]u8 = undefined;
    var n: usize = 50;
    while (n <= 130) : (n += 1) {
        @memset(a[0..n], 'c');
        @memset(b[0..n], 'c');
        a[n] = 'h'; // the last c and h are the letter "ch", which sorts after "h"
        b[n] = 'a';
        try testing.expectEqual(std.math.Order.gt, cs.compare(a[0 .. n + 1], b[0 .. n + 1]));
        try testing.expectEqual(std.math.Order.lt, cs.compare(b[0 .. n + 1], a[0 .. n + 1]));
    }
}

test "-u- keywords: ks and ka are applied and win over options, the rest is refused or has no effect" {
    const Order = std.math.Order;
    // ks: the strength
    const l1 = try Collator.init("cs-CZ-u-ks-level1", .{});
    try testing.expectEqual(collate.Strength.primary, l1.options.strength);
    try testing.expectEqual(Order.eq, l1.compare("cote", "Côté"));
    const l2 = try Collator.init("und-u-ks-level2", .{ .strength = .primary });
    try testing.expectEqual(collate.Strength.secondary, l2.options.strength);
    try testing.expectEqual(Order.eq, l2.compare("cote", "COTE"));
    try testing.expectEqual(Order.lt, l2.compare("cote", "côte"));
    try testing.expectEqual(collate.Strength.tertiary, (try Collator.init("cs-u-ks-LEVEL3", .{ .strength = .primary })).options.strength);
    try testing.expectEqual(collate.Strength.quaternary, (try Collator.init("cs-u-ks-level4", .{})).options.strength);
    try testing.expectEqual(collate.Strength.identical, (try Collator.init("cs-u-ks-identic", .{})).options.strength);
    // ka: the alternate handling
    const sh = try Collator.init("en-u-ka-shifted", .{});
    try testing.expectEqual(@as(?collate.Alternate, .shifted), sh.options.alternate);
    try testing.expectEqual(Order.eq, sh.compare("e-mail", "email"));
    try testing.expectEqual(@as(?collate.Alternate, .non_ignorable), (try Collator.init("en-u-ka-noignore", .{ .alternate = .shifted })).options.alternate);
    // both, with a non-collation key between them and options left alone otherwise
    const both = try Collator.init("cs_CZ-u-ka-shifted-ca-gregory-ks-level1", .{});
    try testing.expectEqual(collate.Strength.primary, both.options.strength);
    try testing.expectEqual(@as(?collate.Alternate, .shifted), both.options.alternate);
    try testing.expectEqualStrings("cs", both.locale());
    // settings at their default value are accepted
    for ([_][]const u8{ "cs-u-co-standard", "cs-u-kn-false", "cs-u-kf-false", "cs-u-kc-false", "cs-u-kb-false", "cs-u-kh-false", "cs-u-kv-punct", "cs-u-kk", "cs-u-kk-true", "cs-u-nu-latn", "cs-CZ-x-icu", "cs-t-en-x-icu", "cs-x-u-co-phonebk" }) |name|
        try testing.expectEqualStrings("cs", (try Collator.init(name, .{})).locale());
    // settings this module does not apply are refused, never approximated
    for ([_][]const u8{ "de-u-co-foo", "cs-u-co-search", "sv-u-co-eor", "cs-u-kn-yes", "cs-u-kf-true", "cs-u-kc-yes", "fr-u-kb-yes", "cs-u-kh-true", "cs-u-kr-latn-latn", "cs-u-kv-digit", "cs-u-vt-0041", "cs-u-ks-level5", "cs-u-ka-blanked", "cs-u-ks", "cs-u-ka", "cs-u-co-standard-phonebk" }) |name|
        try testing.expectError(error.UnsupportedLocale, Collator.init(name, .{}));
}

test "-u- keywords: the extension grammar (singletons, case, attributes, a language that spells a key)" {
    const Order = std.math.Order;
    // a language or a -t- source language that spells a keyword key is not a keyword
    for ([_][]const u8{ "ks", "kv", "kr", "co", "ks-IN", "cs-t-kn", "cs-t-ks", "cs-t-co" }) |name|
        _ = try Collator.init(name, .{});
    _ = try Collator.init("cs-u-ks-level2-t-kn-x-co", .{});
    // the singleton `u` is case-insensitive, an attribute before the first key is skipped, `x` ends the parse in any case
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs-U-co-search", .{}));
    try testing.expectEqual(collate.Strength.secondary, (try Collator.init("cs-u-abc-ks-level2", .{})).options.strength);
    _ = try Collator.init("cs-X-u-co-phonebk", .{});
    _ = try Collator.init("cs-u-ks-level2-x-co-phonebk", .{});
    // a key without a value closes at a singleton and at the next key
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs-u-kf-x-icu", .{}));
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs-u-kf-t-en", .{}));
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs-u-kf-ks-level2", .{}));
    // `kc` without a value is `true` (the case level)
    for ([_][]const u8{ "cs-u-kc", "cs-u-kc-x-icu", "cs-u-kc-t-en", "cs-u-kc-ks-level1", "cs-u-ks-level1-kc", "cs-u-kc-true" }) |name| {
        const c = try Collator.init(name, .{});
        try testing.expect(c.options.case_level);
        try testing.expectEqual(Order.lt, c.compare("a", "A"));
    }
    try testing.expect(!(try Collator.init("cs-u-kc-false", .{ .case_level = true })).options.case_level);
    // `kb` without a value is `true` too (ICU: "fr-u-kb" orders côte after coté)
    for ([_][]const u8{ "fr-u-kb", "fr-u-kb-x-icu", "fr-u-kb-t-en", "fr-u-kb-ks-level2", "fr-u-ks-level2-kb", "fr-u-kb-true" }) |name| {
        const c = try Collator.init(name, .{});
        try testing.expectEqual(@as(?bool, true), c.options.backwards);
        try testing.expectEqual(Order.lt, c.compare("côte", "coté"));
    }
    try testing.expectEqual(@as(?bool, false), (try Collator.init("fr-CA-u-kb-false", .{})).options.backwards);
    // `kn` is the one that has a meaning without a value: `true`
    for ([_][]const u8{ "cs-u-kn", "cs-u-kn-x-icu", "cs-u-kn-t-en", "cs-u-kn-ks-level2", "cs-u-ks-level2-kn", "cs-u-kn-true", "CS-U-KN-TRUE", "cs_u_kn.UTF-8" }) |name| {
        const c = try Collator.init(name, .{});
        try testing.expect(c.options.numeric);
        try testing.expectEqual(Order.lt, c.compare("a2", "a10"));
        try testing.expectEqualStrings("cs", c.locale());
    }
    try testing.expectEqual(collate.Strength.secondary, (try Collator.init("cs-u-kn-ks-level2", .{})).options.strength);
    try testing.expect(!(try Collator.init("cs-u-kn-false", .{ .numeric = true })).options.numeric);
    try testing.expect((try Collator.init("cs-u-ks-level2", .{ .numeric = true })).options.numeric);
    try testing.expect(!(try Collator.init("cs-t-kn", .{})).options.numeric);
    for ([_][]const u8{ "cs-u-kn-true-true", "cs-u-kn-true-false", "cs-u-kn-maybe" }) |name|
        try testing.expectError(error.UnsupportedLocale, Collator.init(name, .{}));
    // keywords stop at `.` and `@`
    try testing.expectEqual(collate.Strength.secondary, (try Collator.init("cs-u-ks-level2.UTF-8", .{})).options.strength);
    try testing.expectEqual(collate.Strength.secondary, (try Collator.init("cs-u-ks-level2@euro", .{})).options.strength);
    try testing.expectEqual(collate.Strength.secondary, (try Collator.init("cs_u_ks_level2", .{})).options.strength);
    // ICU's @key=value form: collation= with CLDR's long type names, names and values in any case, `;` separates
    try testing.expectEqualStrings("cs", (try Collator.init("cs@COLLATION=Standard", .{})).locale());
    try testing.expectEqualStrings("cs", (try Collator.init("cs@collation=standard;collation=standard", .{})).locale());
    try testing.expectEqualStrings("cs", (try Collator.init("cs_CZ@euro", .{})).locale());
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs@foo=standard", .{}));
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs@foo=bar;collation=phonebook", .{}));
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs@euro;collation=search", .{}));
    try testing.expectError(error.UnsupportedLocale, Collator.init("de@collation=phonebk", .{}));
    try testing.expectEqualStrings("phonebk", (try Collator.init("de@euro;Collation=PhoneBook", .{})).collation());
    try testing.expectEqualStrings("standard", (try Collator.init("de@collation=phonebook;collation=standard", .{})).collation());
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs@collation=standard;collation=search", .{}));
    // a key that is given no value means `true`: refused for every other collation key
    for ([_][]const u8{ "co", "ks", "ka", "kf", "kh", "kr", "kv", "vt" }) |key| {
        var buf: [32]u8 = undefined;
        try testing.expectError(error.UnsupportedLocale, Collator.init(try std.fmt.bufPrint(&buf, "cs-u-{s}", .{key}), .{}));
        try testing.expectError(error.UnsupportedLocale, Collator.init(try std.fmt.bufPrint(&buf, "cs-u-{s}-x-icu", .{key}), .{}));
    }
    // each of these keys takes one value: a second one is refused, even when it repeats the first
    for ([_][]const u8{ "co-standard", "ks-level2", "ka-shifted", "kn-false", "kf-false", "kc-false", "kb-false", "kh-false", "kv-punct" }) |kv| {
        var buf: [48]u8 = undefined;
        _ = try Collator.init(try std.fmt.bufPrint(&buf, "cs-u-{s}", .{kv}), .{});
        try testing.expectError(error.UnsupportedLocale, Collator.init(try std.fmt.bufPrint(&buf, "cs-u-{s}-{s}", .{ kv, kv[3..] }), .{}));
        try testing.expectError(error.UnsupportedLocale, Collator.init(try std.fmt.bufPrint(&buf, "cs-u-{s}-xyz", .{kv}), .{}));
    }
    // `vt` (variable top) takes values this module does not apply: one value is enough to refuse
    try testing.expectError(error.UnsupportedLocale, Collator.init("cs-u-vt-0041", .{}));
    // `kr` takes a list: codes of any case, `zzzz` once (ICU 76 refuses `others`); a code of no group, a group twice, too many codes refused
    for ([_][]const u8{ "cs-u-kr-latn", "cs-u-kr-digit", "cs-u-kr-GREK-Latn-x-icu", "cs-u-kr-zzzz-grek", "cs-u-kr-grek-ZZZZ-cyrl", "cs-u-kr-zzzz", "cs-u-kr-hira-hang-ks-level2", "cs-u-kr-space-punct-symbol-currency-digit-latn-grek-cyrl-copt-geor-armn-hebr-arab-deva-beng-guru" }) |name| {
        const c = try Collator.init(name, .{});
        try testing.expect(c.options.reorder != null);
    }
    for ([_][]const u8{ "cs-u-kr-xxxx", "cs-u-kr-zyyy", "cs-u-kr-latn-latn", "cs-u-kr-hira-kana", "cs-u-kr-hani-hans", "cs-u-kr-zzzz-zzzz", "cs-u-kr-others", "cs-u-kr-others-latn", "cs-u-kr-space-punct-symbol-currency-digit-latn-grek-cyrl-copt-geor-armn-hebr-arab-deva-beng-guru-gujr", "cs-u-kr-latinx" }) |name|
        try testing.expectError(error.UnsupportedLocale, Collator.init(name, .{}));
    try testing.expectEqual(Order.lt, (try Collator.init("en-u-kr-grek", .{})).compare("α", "a"));
    try testing.expectEqual(Order.gt, (try Collator.init("ru-u-kr-latn", .{})).compare("я", "a"));
    try testing.expectEqual(Order.gt, (try Collator.init("ru-u-kr-zzzz", .{})).compare("я", "a"));
    // `kv`: space, punct, symbol, currency
    try testing.expectEqual(collate.MaxVariable.space, (try Collator.init("cs-u-kv-space", .{})).options.max_variable);
    try testing.expectEqual(collate.MaxVariable.currency, (try Collator.init("cs-u-kv-CURRENCY", .{ .max_variable = .space })).options.max_variable);
    try testing.expectEqual(Order.eq, (try Collator.init("en-u-ka-shifted-kv-symbol", .{})).compare("a+b", "ab"));
    try testing.expectEqual(Order.lt, (try Collator.init("en-u-ka-shifted-kv-space", .{})).compare("a-b", "ab"));
    try testing.expectEqual(Order.eq, (try Collator.init("en-u-ka-shifted-kv-space", .{})).compare("a b", "ab"));
    // true values of the on/off keys, refused
    for ([_][]const u8{ "cs-u-kb-yes", "cs-u-kh-true", "cs-u-kc-yes", "cs-u-kf-true", "cs-u-ks-level1-level2" }) |name|
        try testing.expectError(error.UnsupportedLocale, Collator.init(name, .{}));
    // names and values are case-insensitive
    const up = try Collator.init("CS-U-KA-SHIFTED-KS-LEVEL2", .{});
    try testing.expectEqual(@as(?collate.Alternate, .shifted), up.options.alternate);
    try testing.expectEqual(collate.Strength.secondary, up.options.strength);
    _ = try Collator.init("cs-u-CO-STANDARD-KN-FALSE-KV-PUNCT", .{});
    // the keyword reaches the order itself
    try testing.expectEqual(Order.eq, (try Collator.init("und-u-ks-level1", .{})).compare("a", "A"));
    try testing.expectEqual(Order.lt, (try Collator.init("und-u-ks-level3", .{})).compare("a", "A"));
}

test "collation variants: -u-co- along the locale's chain, the unbuilt ones refused" {
    const Order = std.math.Order;
    // phonebook German: "ä" is "ae"
    const pb = try Collator.init("de-u-co-phonebk", .{});
    try testing.expectEqualStrings("de", pb.locale());
    try testing.expectEqualStrings("phonebk", pb.collation());
    try testing.expectEqual(Order.gt, pb.compare("\u{E4}", "ad"));
    try testing.expectEqual(Order.lt, (try Collator.init("de", .{})).compare("\u{E4}", "ad"));
    // a locale without its own variant takes its parent's (ICU's fallback chain), a variant of its own first
    try testing.expectEqualStrings("de", (try Collator.init("de-CH-u-co-phonebk", .{})).locale());
    try testing.expectEqualStrings("de-AT", (try Collator.init("de-AT-u-co-phonebk", .{})).locale());
    try testing.expectEqualStrings("de-AT", (try Collator.init("de_AT@collation=phonebook", .{})).locale());
    // no locale of the chain has it: the locale's standard order, as in ICU ("en-u-co-phonebk" is "en")
    for ([_][2][]const u8{ .{ "fr-u-co-phonebk", "root" }, .{ "cs-u-co-trad", "cs" }, .{ "de-AT-u-co-trad", "root" }, .{ "es-u-co-dict", "es" } }) |c| {
        const coll = try Collator.init(c[0], .{});
        try testing.expectEqualStrings(c[1], coll.locale());
        try testing.expectEqualStrings("standard", coll.collation());
    }
    // traditional Spanish: "ch" after "c", "ll" after "l"
    const trad = try Collator.init("es-u-co-trad", .{});
    try testing.expectEqualStrings("trad", trad.collation());
    try testing.expectEqual(Order.gt, trad.compare("chico", "cuna"));
    try testing.expectEqual(Order.lt, (try Collator.init("es", .{})).compare("chico", "cuna"));
    try testing.expectEqualStrings("trad", (try Collator.init("es-MX-u-co-TRAD", .{})).collation());
    for ([_][]const u8{ "fi-u-co-trad", "sv-u-co-trad", "vi-u-co-trad", "ar-u-co-compat", "si-u-co-dict", "ln-u-co-phonetic" }) |name|
        try testing.expect(!std.mem.eql(u8, "standard", (try Collator.init(name, .{})).collation()));
    // CLDR has these, the module does not build them (search and eor fall back to the root's)
    for ([_][]const u8{ "cs-u-co-search", "de-u-co-search", "en-u-co-search", "de-u-co-eor", "en-u-co-eor", "bn-u-co-trad", "kn-u-co-trad", "ko-u-co-search", "sr-Latn-u-co-search", "sr-Latn-RS-u-co-search", "cs@collation=search" }) |name|
        try testing.expectError(error.UnsupportedLocale, Collator.init(name, .{}));
    // a type CLDR does not have, where ICU falls back to the standard order silently
    for ([_][]const u8{ "de-u-co-pinyin", "en-u-co-emoji", "de-u-co-foo", "de@collation=pinyin", "de-u-co-phonebook" }) |name|
        try testing.expectError(error.UnsupportedLocale, Collator.init(name, .{}));
    // variants keep their locale's settings and take the options
    try testing.expectEqual(Order.eq, (try Collator.init("de-u-co-phonebk-ks-level1", .{})).compare("\u{C4}", "ae"));
}

test "Reorder.init: codes longer than any group code are refused, not read past" {
    try testing.expectError(error.InvalidReorder, collate.Reorder.init(&.{"latnlatnx"}));
    try testing.expectError(error.InvalidReorder, collate.Reorder.init(&.{ "Grek", "currencyx" }));
    _ = try collate.Reorder.init(&.{ "currency", "LATN" });
}
