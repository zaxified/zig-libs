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

// ── the common-prefix skip of `compare` ─────────────────────────────────────
// `compare` skips the bytes two strings share, backed off to a safe place (ICU's `ucol_strcoll`).
// The sort key never skips, so each case checks `compare` against the order of the keys as well
// as the order the collation rules give. Each pair is one the skip would get wrong without its
// back-off or its fallback.

fn expectSkip(c: Collator, a: []const u8, b: []const u8, want: std.math.Order) !void {
    const ka = try c.sortKeyAlloc(testing.allocator, a);
    defer testing.allocator.free(ka);
    const kb = try c.sortKeyAlloc(testing.allocator, b);
    defer testing.allocator.free(kb);
    try testing.expectEqual(want, std.mem.order(u8, ka, kb));
    try testing.expectEqual(want, c.compare(a, b));
    try testing.expectEqual(want.invert(), c.compare(b, a));
}

/// `compare` orders as the sort keys do, where the rules alone do not say which way.
fn expectKeyOrder(c: Collator, a: []const u8, b: []const u8) !void {
    const ka = try c.sortKeyAlloc(testing.allocator, a);
    defer testing.allocator.free(ka);
    const kb = try c.sortKeyAlloc(testing.allocator, b);
    defer testing.allocator.free(kb);
    try expectSkip(c, a, b, std.mem.order(u8, ka, kb));
}

test "prefix skip: a contraction that spans the cut (cs ch, traditional Spanish ll)" {
    const Order = std.math.Order;
    const cs = try Collator.init("cs", .{});
    // "ch" is a letter between "h" and "i": "abch" > "abci", though "h" < "i"
    try expectSkip(cs, "abch", "abci", Order.gt);
    try expectSkip(cs, "abCH", "abCI", Order.gt);
    try expectSkip(cs, "ch", "ci", Order.gt);
    // "ll" is a letter after "l": "calla" > "calma", though "l" < "m"
    const es_trad = try Collator.init("es-u-co-trad", .{});
    try expectSkip(es_trad, "calla", "calma", Order.gt);
    try expectSkip(es_trad, "caLLa", "caLMa", Order.gt);
    // in standard Spanish both are plain letters
    try expectSkip(try Collator.init("es", .{}), "calla", "calma", Order.lt);
    // root: Thai prevowel + consonant contractions, Catalan l with middle dot
    try expectSkip(root, "\u{E40}\u{E01}", "\u{E40}\u{E02}", Order.lt);
    try expectKeyOrder(root, "\u{E40}\u{E01}", "\u{E40}!");
    // a precomposed letter whose decomposition starts with the second letter of a contraction
    try expectSkip(cs, "abc\u{125}", "abci", Order.gt);
    // Danish "AA" (a letter after z): U+00C0, the first code point that decomposes, is A + grave
    try expectSkip(try Collator.init("da", .{}), "xA\u{C0}", "xAb", Order.gt);
    // Maltese "għ" (a letter after g): a key's second letter outside ASCII
    const mt = try Collator.init("mt", .{});
    try expectSkip(mt, "ag\u{127}", "agi", Order.gt);
    try expectSkip(mt, "ag\u{126}", "agi", Order.gt);
    try expectKeyOrder(root, "\u{E40}\u{E01}", "\u{E40}");
    try expectKeyOrder(root, "l\u{B7}", "la");
    try expectKeyOrder(root, "l\u{B7}", "l");
    // a table that is not one of the module's own gets no skip, and the right answer
    var copy = collate.tailoredLocales()[0];
    for (collate.tailoredLocales()) |t| {
        if (std.mem.eql(u8, t.name, "cs")) copy = t;
    }
    const cs_copy: Collator = .{ .tailoring = &copy };
    try testing.expectEqual(Order.gt, cs_copy.compare("abch", "abci"));
    try testing.expectEqual(Order.lt, cs_copy.compare("abci", "abch"));
}

test "prefix skip: a combining mark right after the shared prefix" {
    const Order = std.math.Order;
    // NFD "č" is c + caron, a Czech letter after c; "ć" is c with an accent, c at the first level
    const cs1 = try Collator.init("cs", .{ .strength = .primary });
    try expectSkip(cs1, "c\u{30C}", "c\u{301}", Order.gt);
    try expectSkip(cs1, "xc\u{30C}", "xc", Order.gt);
    // marks out of canonical order are reordered with the letter before them
    try expectSkip(root, "a\u{323}\u{301}", "a\u{301}\u{323}", Order.eq);
    try expectSkip(root, "ba\u{301}\u{323}", "ba\u{323}\u{302}", Order.lt);
    // a dot below after the cut moves before the acute in the prefix: below (0x42) against
    // acute (0x24), not against the dot above right (0x4D) the other string has after the cut
    try expectSkip(root, "a\u{301}\u{323}", "a\u{301}\u{358}", Order.gt);
    // U+0080 after the prefix: a code point at the edge of the ASCII table
    try expectKeyOrder(root, "x\u{80}", "x");
    // a character cut in the middle, a truncated sequence, a stray continuation byte
    try expectSkip(root, "x\u{E9}", "x\u{E8}", Order.lt); // acute before grave
    try expectKeyOrder(root, "x\xC3", "x\xC3\xA9");
    try expectKeyOrder(root, "x\xC3\xA9", "x\xC3\x80");
    try expectKeyOrder(root, "x\xC3\xA9", "x\xC3\xA9\x80");
    try expectKeyOrder(root, "x\xE2\x82", "x\xE2\x82\xAC");
}

test "prefix skip: a variable element just before the cut under alternate = shifted" {
    const Order = std.math.Order;
    // U+0A70 GURMUKHI TIPPI is a starter without a primary weight: after a variable element
    // it is ignored at every level (UTS #10 Table 11), after a letter it is a secondary difference
    try testing.expectEqual(Order.eq, root.withOptions(.{ .strength = .primary }).compare("\u{A70}", ""));
    try testing.expectEqual(Order.gt, root.compare("\u{A70}", ""));
    const sh = root.withOptions(.{ .alternate = .shifted, .strength = .quaternary });
    try expectSkip(sh, "a-\u{A70}", "a-", Order.eq);
    try expectSkip(sh, "a-\u{A70}b", "a-b", Order.eq);
    try expectSkip(sh, "a\u{A70}", "a", Order.gt);
    try expectSkip(sh, "a-b\u{A70}", "a-b", Order.gt);
    // non-ignorable: the hyphen is a letter-like element, the tippi counts
    try expectSkip(root, "a-\u{A70}", "a-", Order.gt);
    // Thai is shifted by default: a space before the cut
    const th = try Collator.init("th", .{ .strength = .quaternary });
    try expectKeyOrder(th, "\u{E01} \u{E47}", "\u{E01} ");
}

test "prefix skip: a run of digits across the cut under numeric" {
    const Order = std.math.Order;
    const kn = root.withOptions(.{ .numeric = true });
    try expectSkip(kn, "x100", "x19", Order.gt);
    try expectSkip(kn, "x10", "x1", Order.gt);
    try expectSkip(kn, "x0100", "x19", Order.gt);
    try expectSkip(kn, "a 25 b", "a 3 b", Order.gt);
    // without numeric, digit by digit
    try expectSkip(root, "x100", "x19", Order.lt);
}

test "prefix skip: backwards secondaries compare the whole strings (fr-CA, pa-u-kb)" {
    const Order = std.math.Order;
    const fr_ca = try Collator.init("fr-CA", .{});
    // cote < côte < coté < côté
    try expectSkip(fr_ca, "cote", "c\u{F4}te", Order.lt);
    try expectSkip(fr_ca, "c\u{F4}te", "cot\u{E9}", Order.lt);
    try expectSkip(fr_ca, "cot\u{E9}", "c\u{F4}t\u{E9}", Order.lt);
    try expectSkip(fr_ca, "cote", "cot\u{E9}", Order.lt);
    // the tippi after a nukta: the rest alone would be shorter, so less; ICU's sort keys say greater
    const pa_kb = try Collator.init("pa-u-kb", .{});
    try expectSkip(pa_kb, "\u{A3C}", "\u{A3C}\u{A70}", Order.gt);
    // a starter with a small secondary weight after one with a large one: from the end, the
    // tippi's weight meets the voiced sound mark's (greater), while the rest alone would be shorter
    try expectSkip(root.withOptions(.{ .backwards = true }), "\u{A70}", "\u{A70}\u{FF9E}", Order.gt);
    try expectSkip(root, "\u{A70}", "\u{A70}\u{FF9E}", Order.lt);
}

test "prefix skip: case level, case first and a script order" {
    const Order = std.math.Order;
    const kc = root.withOptions(.{ .strength = .primary, .case_level = true });
    try expectSkip(kc, "abcA", "abca", Order.gt);
    try expectSkip(kc, "abcA", "abc\u{E1}", Order.gt);
    try expectSkip(root.withOptions(.{ .strength = .primary, .case_level = true, .case_first = .upper }), "abcA", "abca", Order.lt);
    try expectSkip(root.withOptions(.{ .case_first = .upper }), "xyA", "xya", Order.lt);
    const gl = root.withOptions(.{ .reorder = try collate.Reorder.init(&.{ "Grek", "Latn" }) });
    try expectSkip(gl, "xx\u{3B1}", "xxa", Order.lt);
    try expectSkip(root, "xx\u{3B1}", "xxa", Order.gt);
    // ru's own [reorder]: Cyrillic before Latin
    try expectSkip(try Collator.init("ru", .{}), "ab\u{44F}", "abz", Order.lt);
}

test "prefix skip: a long run of marks after the cut decides as without the skip" {
    // The window cuts a segment of more than 64 code points; where depends on what it held. In
    // cs, "c" looks ahead for "ch" and loads the segment after it with itself still in the
    // window, so the cut there falls one mark earlier than in a window started after "c". M and
    // M' put acute (230) and dot below (220) so that the two cuts reorder them differently.
    var a: [2 + 64 * 2]u8 = undefined;
    var b: [2 + 64 * 2]u8 = undefined;
    a[0] = 'c';
    a[1] = 'd';
    b[0] = 'c';
    b[1] = 'd';
    const acute = "\u{301}";
    const below = "\u{323}";
    for (0..64) |i| {
        // M: acute, below, acute, below, …
        @memcpy(a[2 + 2 * i ..][0..2], if (i % 2 == 0) acute else below);
        // M': 31 below, 31 acute, below, acute
        const m: []const u8 = if (i < 31) below else if (i < 62) acute else if (i == 62) below else acute;
        @memcpy(b[2 + 2 * i ..][0..2], m);
    }
    const cs = try Collator.init("cs", .{});
    try expectSkip(cs, &a, &b, std.math.Order.eq);
    try expectKeyOrder(root, &a, &b);
}

// ── bounded work and hand-built options (no-panic sweep) ────────────────────

/// The secondary weights of `s` in the order `backwards` puts them in a sort key, from the forward
/// key of each of its segments (between U+FFFE) alone, reversed, with 1 between segments.
fn backwardsByHand(c: Collator, s: []const u8, out: *std.ArrayList(u8)) !void {
    const gpa = testing.allocator;
    var o = c.options;
    o.strength = .secondary;
    o.backwards = false;
    const forward = c.withOptions(o);
    o.strength = .primary;
    const primary = c.withOptions(o);
    var it = std.mem.splitSequence(u8, s, "\u{FFFE}");
    var first = true;
    while (it.next()) |seg| {
        if (!first) try out.appendSlice(gpa, &.{ 0, 0, 1 });
        first = false;
        const k = try collate.test_hooks.sortKeyFull(forward, gpa, seg);
        defer gpa.free(k);
        const p = try collate.test_hooks.sortKeyFull(primary, gpa, seg);
        defer gpa.free(p);
        // the key is the primary weights, a zero of three bytes, the secondary ones, three bytes each
        var n = k.len;
        while (n > p.len + 3) : (n -= 3) try out.appendSlice(gpa, k[n - 3 .. n]);
    }
}

/// The sort key of `s` under `backwards` ends with `backwardsByHand`'s weights; returns how many
/// weights `Backwards` walked over for it.
fn expectBackwards(c: Collator, s: []const u8) !usize {
    const gpa = testing.allocator;
    var o = c.options;
    o.strength = .secondary;
    o.backwards = true;
    var want: std.ArrayList(u8) = .empty;
    defer want.deinit(gpa);
    try backwardsByHand(c, s, &want);
    const was = collate.test_hooks.secondary_steps;
    const k = try c.withOptions(o).sortKeyAlloc(gpa, s);
    defer gpa.free(k);
    const steps = collate.test_hooks.secondary_steps - was;
    o.strength = .primary;
    const p = try c.withOptions(o).sortKeyAlloc(gpa, s);
    defer gpa.free(p);
    try testing.expectEqualSlices(u8, p, k[0..p.len]);
    try testing.expectEqualSlices(u8, want.items, k[p.len + 3 ..]);
    return steps;
}

test "backwards: weights that run out first sort first" {
    // UTS #10: from the end, "a" gives its common weight, a mark before the "a" one more after it
    const kb = root.withOptions(.{ .strength = .secondary, .backwards = true });
    try testing.expectEqual(std.math.Order.lt, kb.compare("a", "\u{301}a"));
    try testing.expectEqual(std.math.Order.gt, kb.compare("\u{301}a", "a"));
    try testing.expectEqual(std.math.Order.eq, kb.compare("\u{301}a", "\u{301}A"));
    for ([_][]const u8{ "a", "\u{301}a", "\u{301}\u{FFFE}a" }) |s| _ = try expectBackwards(root, s);
}

/// Characters for long strings: accents, marks (alone, and one that starts a contraction with the
/// next), a contraction's letters, a variable character, an expansion.
const long_pieces = [_][]const u8{ "a", "\u{E9}", "c", "h", "\u{301}", "\u{323}", "-", "\u{DF}", "\u{E40}", "\u{E01}", "\u{FDFA}", "\xff" };

test "backwards: a string of any length gives each segment's weights from its end" {
    var prng: std.Random.DefaultPrng = .init(0xBAC_F0D);
    const r = prng.random();
    const gpa = testing.allocator;
    var s: std.ArrayList(u8) = .empty;
    defer s.deinit(gpa);
    const collators = [_]Collator{
        root,
        try Collator.init("cs", .{}),
        try Collator.init("fr-CA", .{ .alternate = .shifted }),
    };
    // one weight per letter: every length around the ends of the chunks
    for (0..1100) |n| {
        if (n > 20 and n % 128 > 2 and n % 128 < 126) continue;
        s.clearRetainingCapacity();
        for (0..n) |i| try s.appendSlice(gpa, if (i % 7 == 3) "\u{E8}" else if (i % 5 == 1) "\u{E9}" else "e");
        _ = try expectBackwards(root, s.items);
    }
    for (collators) |c| for ([_]usize{ 0, 4, 40, 400, 2000 }) |seg_len| for (0..2) |_| {
        s.clearRetainingCapacity();
        for (0..3000) |_| {
            if (seg_len > 0 and r.uintLessThan(usize, seg_len) == 0) try s.appendSlice(gpa, "\u{FFFE}");
            try s.appendSlice(gpa, long_pieces[r.uintLessThan(usize, long_pieces.len)]);
        }
        _ = try expectBackwards(c, s.items);
    };
}

test "backwards: the work grows as n log n with the string, and as n with its segments" {
    const gpa = testing.allocator;
    const n = 40_000;
    var s: std.ArrayList(u8) = .empty;
    defer s.deinit(gpa);
    // one segment: a walk from its start for every chunk was about n * n / 128 steps
    for (0..n) |i| try s.appendSlice(gpa, if (i % 7 == 3) "\u{E9}" else "e");
    try testing.expect(try expectBackwards(root, s.items) < 10 * n);
    // `compare` too, where the answer is at the segment's start: the accent there is the last one met
    const t = try gpa.dupe(u8, s.items);
    defer gpa.free(t);
    const at = std.mem.find(u8, t, "\u{E9}").?;
    t[at + 1] = 0xA8; // e acute to e grave
    const kb = root.withOptions(.{ .strength = .secondary, .backwards = true });
    const was = collate.test_hooks.secondary_steps;
    try testing.expectEqual(root.compare("\u{E9}", "\u{E8}"), kb.compare(s.items, t));
    try testing.expect(collate.test_hooks.secondary_steps - was < 20 * n);
    // n empty segments: a walk from the string's start to each was n * n / 2 steps
    s.clearRetainingCapacity();
    for (0..n / 4) |_| try s.appendSlice(gpa, "\u{FFFE}");
    try testing.expect(try expectBackwards(root, s.items) < 4 * n);
}

test "long runs of one hostile piece: an answer at every strength, and the key agrees" {
    const gpa = testing.allocator;
    const Run = struct { name: []const u8, piece: []const u8, options: collate.Options = .{} };
    const runs = [_]Run{
        .{ .name = "root", .piece = "\u{301}" }, // one segment without end
        .{ .name = "root", .piece = "\u{301}\u{323}", .options = .{ .alternate = .shifted } }, // out of order
        .{ .name = "cs", .piece = "c" }, // a contraction's head
        .{ .name = "th", .piece = "\u{E40}" },
        .{ .name = "my", .piece = "\u{1037}\u{1038}" }, // marks that are a key
        .{ .name = "root", .piece = "\u{FDFA}" }, // 18 elements
        .{ .name = "root", .piece = "\xff" },
        .{ .name = "root", .piece = "\xf0\x9f" }, // cut characters
        .{ .name = "root", .piece = "\u{FFFE}" },
        .{ .name = "root", .piece = "0", .options = .{ .numeric = true } }, // leading zeros
        .{ .name = "root", .piece = "9", .options = .{ .numeric = true } },
        .{ .name = "root", .piece = "-", .options = .{ .alternate = .shifted } },
    };
    var s: std.ArrayList(u8) = .empty;
    defer s.deinit(gpa);
    for (runs) |run| {
        s.clearRetainingCapacity();
        for (0..3000) |_| try s.appendSlice(gpa, run.piece);
        const n = s.items.len;
        try s.append(gpa, 'z');
        for ([_]bool{ false, true }) |kb| for ([_]collate.Strength{ .primary, .secondary, .identical }) |st| {
            var o = run.options;
            o.strength = st;
            o.backwards = kb;
            const c = try Collator.init(run.name, o);
            try testing.expectEqual(std.math.Order.lt, c.compare(s.items[0..n], s.items));
            const a = try c.sortKeyAlloc(gpa, s.items[0..n]);
            defer gpa.free(a);
            const b = try c.sortKeyAlloc(gpa, s.items);
            defer gpa.free(b);
            try testing.expectEqual(std.math.Order.lt, std.mem.order(u8, a, b));
        };
    }
}

test "Reorder: a hand-built len past the moves is the whole list, not a read past it" {
    const want = try collate.Reorder.init(&.{ "Grek", "Latn" });
    var r = want;
    for (r.moves[want.len..]) |*m| m.* = .{ .lo = 1, .hi = 0, .to = 0 }; // moves nothing
    r.len = std.math.maxInt(u8);
    const c = root.withOptions(.{ .reorder = r });
    const d = root.withOptions(.{ .reorder = want });
    try testing.expectEqual(std.math.Order.lt, c.compare("\u{3B1}", "a"));
    for ([_][]const u8{ "\u{3B1}", "a", "\u{430}", "1", "-" }) |s| {
        const k = try c.sortKeyAlloc(testing.allocator, s);
        defer testing.allocator.free(k);
        const w = try d.sortKeyAlloc(testing.allocator, s);
        defer testing.allocator.free(w);
        try testing.expectEqualSlices(u8, w, k);
    }
}
