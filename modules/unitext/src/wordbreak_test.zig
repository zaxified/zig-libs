// SPDX-License-Identifier: MIT

//! Word boundaries and word-boundary titlecase against vectors from outside this module:
//!
//!   testdata/word_break_test.txt  Unicode's WordBreakTest.txt (17.0.0; the tables here are
//!                                 18.0.0, and no line of the file reads a code point whose
//!                                 Word_Break value changed), data lines only.

const std = @import("std");
const ut = @import("root.zig");
const wb = ut.wordbreak;
const testing = std.testing;

const word_break_test = @embedFile("testdata/word_break_test.txt");

test "UAX #29: every line of WordBreakTest.txt, boundary for boundary" {
    const gpa = testing.allocator;
    var lines: usize = 0;
    var it = std.mem.tokenizeScalar(u8, word_break_test, '\n');
    while (it.next()) |line| {
        if (line[0] == '#') continue;
        var s: std.ArrayList(u8) = .empty;
        defer s.deinit(gpa);
        var want: std.ArrayList(usize) = .empty;
        defer want.deinit(gpa);
        var toks = std.mem.tokenizeScalar(u8, line, ' ');
        while (toks.next()) |tok| {
            if (std.mem.eql(u8, tok, "÷")) {
                if (s.items.len > 0) try want.append(gpa, s.items.len);
            } else if (std.mem.eql(u8, tok, "×")) {} else {
                var b: [4]u8 = undefined;
                const n = try std.unicode.utf8Encode(try std.fmt.parseInt(u21, tok, 16), &b);
                try s.appendSlice(gpa, b[0..n]);
            }
        }
        var w = wb.Words.init(s.items, .reject);
        var end: usize = 0;
        var k: usize = 0;
        while (try w.next()) |seg| {
            end += seg.len;
            if (k >= want.items.len or want.items[k] != end) {
                std.debug.print("WordBreakTest mismatch: {s}\n", .{line});
                return error.WordBreakMismatch;
            }
            k += 1;
        }
        try testing.expectEqual(want.items.len, k);
        lines += 1;
    }
    try testing.expectEqual(@as(usize, 1944), lines);
}

const go_title = @embedFile("testdata/go_title_vectors.txt");

fn unhex(gpa: std.mem.Allocator, h: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, h.len / 2);
    errdefer gpa.free(out);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

test "titleWords equals Go x/text cases.Title on 4,465 strings" {
    // `testdata/go_title_vectors.txt`: golang.org/x/text v0.15.0 `cases.Title(language.Und)`
    // (BSD-3-Clause; Unicode 15 tables) over (a) the 1,944 strings of WordBreakTest.txt,
    // (b) 21 hand-picked ones, (c) 2,500 seeded strings of words (Latin, Cyrillic,
    // CJK, Hebrew letters, digit groups, ' ’ . · inside words, combining marks, ǆ ß ŉ ﬁ İ) joined by spaces,
    // hyphens, underscores, commas, dots and tabs. Greek sigma is left out of (c): Go lowers a
    // sigma by the word, not by Unicode's Final_Sigma context, and `lower` here is
    // anchored to CPython and Rust (SPEC Anchoring). Hex input, tab, hex output.
    const gpa = testing.allocator;
    var total: usize = 0;
    var it = std.mem.tokenizeScalar(u8, go_title, '\n');
    while (it.next()) |line| {
        var f = std.mem.splitScalar(u8, line, '\t');
        const inp = try unhex(gpa, f.next().?);
        defer gpa.free(inp);
        const want = try unhex(gpa, f.next().?);
        defer gpa.free(want);
        const got = try ut.titleWords(gpa, inp, .{});
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, want, got);
        var buf: [1024]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try ut.titleWordsTo(&w, inp, .{});
        try testing.expectEqualSlices(u8, want, w.buffered());
        total += 1;
    }
    try testing.expectEqual(@as(usize, 4465), total);
}

test "titleWords: the words differ from title's runs, and the first cased code point is titlecased" {
    const gpa = testing.allocator;
    const cases = [_][2][]const u8{
        .{ "they're here", "They're Here" },
        .{ "o\u{2019}neil\u{2019}s", "O\u{2019}neil\u{2019}s" },
        .{ "1st place", "1St Place" }, // the first *cased* code point of the word `1st`
        .{ "ǆungla ß", "ǅungla Ss" },
        .{ "ΣΑΣ ΟΔΟΣ", "Σας Οδος" },
        .{ "", "" },
        .{ "\n\r\nab\ncd", "\n\r\nAb\nCd" },
    };
    for (cases) |c| {
        const got = try ut.titleWords(gpa, c[0], .{});
        defer gpa.free(got);
        try testing.expectEqualStrings(c[1], got);
    }
    // CPython's rule is another rule: `title` breaks at every non-cased code point.
    const py = try ut.title(gpa, "they're", .{});
    defer gpa.free(py);
    try testing.expectEqualStrings("They'Re", py);
}

test "titleWords: ill-formed bytes follow the policy and end a word" {
    const gpa = testing.allocator;
    const bad = "ab\xffcd";
    try testing.expectError(error.InvalidUtf8, ut.titleWords(gpa, bad, .{}));
    const r = try ut.titleWords(gpa, bad, .{ .invalid_utf8 = .replace });
    defer gpa.free(r);
    try testing.expectEqualStrings("Ab\u{FFFD}Cd", r);
    const p = try ut.titleWords(gpa, bad, .{ .invalid_utf8 = .pass_through });
    defer gpa.free(p);
    try testing.expectEqualStrings("Ab\xffCd", p);
    try testing.expectError(error.TooLarge, ut.titleWords(gpa, "abc def", .{ .max_output = 3 }));
}

test "wordbreak: the segments of any input tile it, and the property lookup agrees with the tables" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const r = prng.random();
    var buf: [64]u8 = undefined;
    for (0..2000) |_| {
        const n = r.uintLessThan(usize, buf.len);
        for (buf[0..n]) |*b| b.* = switch (r.uintLessThan(u8, 4)) {
            0 => r.int(u8),
            1 => " 'a.0\xcc\x81"[r.uintLessThan(usize, 8)],
            else => 'a' + r.uintLessThan(u8, 3),
        };
        inline for (.{ ut.InvalidUtf8.replace, ut.InvalidUtf8.pass_through }) |pol| {
            var w = wb.Words.init(buf[0..n], pol);
            var pos: usize = 0;
            while (try w.next()) |seg| {
                try testing.expect(seg.len > 0);
                try testing.expectEqual(@intFromPtr(buf[pos..].ptr), @intFromPtr(seg.ptr));
                pos += seg.len;
            }
            try testing.expectEqual(n, pos);
        }
    }
    try testing.expectEqual(wb.Class.aletter, wb.classOf('a'));
    try testing.expectEqual(wb.Class.hebrew_letter, wb.classOf(0x05D0));
    try testing.expectEqual(wb.Class.single_quote, wb.classOf('\''));
    try testing.expectEqual(wb.Class.mid_num_let, wb.classOf('.'));
    try testing.expectEqual(wb.Class.numeric, wb.classOf('7'));
    try testing.expectEqual(wb.Class.katakana, wb.classOf(0x30AB));
    try testing.expectEqual(wb.Class.regional_indicator, wb.classOf(0x1F1E6));
    try testing.expectEqual(wb.Class.extend, wb.classOf(0x0301));
    try testing.expectEqual(wb.Class.zwj, wb.classOf(0x200D));
    try testing.expectEqual(wb.Class.other, wb.classOf(0x4E00));
    // The replacement character an ill-formed stretch stands for is Word_Break=Other.
    try testing.expectEqual(wb.Class.other, wb.classOf(0xFFFD));
    try testing.expect(!wb.isExtendedPictographic(0xFFFD));
    try testing.expect(wb.isExtendedPictographic(0x1F600));
    try testing.expect(!wb.isExtendedPictographic('a'));
}

test "UAX #29 WB7b/WB7c: a double quote joins Hebrew letters only when a Hebrew letter follows" {
    const cases = [_]struct { s: []const u8, words: []const []const u8 }{
        .{ .s = "\u{5D0}\"\u{5D0}", .words = &.{"\u{5D0}\"\u{5D0}"} }, // HL DQ HL: no break
        .{ .s = "\u{5D0}\"a", .words = &.{ "\u{5D0}", "\"", "a" } }, // the next letter is ALetter, not Hebrew
        .{ .s = "\u{5D0}\"1", .words = &.{ "\u{5D0}", "\"", "1" } },
        .{ .s = "a\"\u{5D0}", .words = &.{ "a", "\"", "\u{5D0}" } }, // WB7c needs a Hebrew letter before the quote
        .{ .s = "\u{5D0}\"", .words = &.{ "\u{5D0}", "\"" } },
    };
    for (cases) |c| {
        var w = wb.Words.init(c.s, .reject);
        for (c.words) |want| try testing.expectEqualStrings(want, (try w.next()).?);
        try testing.expectEqual(@as(?[]const u8, null), try w.next());
    }
}
