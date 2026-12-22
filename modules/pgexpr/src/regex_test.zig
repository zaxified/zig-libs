// SPDX-License-Identifier: MIT

//! Regular expressions: what the vectors cannot hold. A refusal where the
//! server answers, a pattern refused only for a row that is not null, the
//! collations other than the oracle's, the limits on a pattern and a text.

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");

const cols = [_]root.Column{ .{ .name = "t", .type = .text }, .{ .name = "p", .type = .text }, .{ .name = "n", .type = .int4 } };

/// The text of `src` over the row `t`, `p` (and `n` = 1), with `case`.
fn run(case: root.CaseMapping, src: []const u8, t: ?[]const u8, p: ?[]const u8) !?[]const u8 {
    var d: root.Diagnostic = .{};
    var e = root.compileWith(testing.allocator, src, &cols, .{ .case_mapping = case }, &d) catch |err| {
        std.debug.print("{s}: {t} ({s})\n", .{ src, err, d.reason });
        return err;
    };
    defer e.deinit(testing.allocator);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try e.text(arena.allocator(), .{ .values = &.{ t, p, "1" } });
    return if (got) |s| try testing.allocator.dupe(u8, s) else null;
}

fn expectRun(want: ?[]const u8, case: root.CaseMapping, src: []const u8, t: ?[]const u8, p: ?[]const u8) !void {
    const got = try run(case, src, t, p);
    defer if (got) |s| testing.allocator.free(s);
    errdefer std.debug.print("{s} over {?s}, {?s}: {?s}\n", .{ src, t, p, got });
    if (want) |w| try testing.expectEqualStrings(w, got orelse "NULL") else try testing.expectEqual(@as(?[]const u8, null), got);
}

fn expectRefused(src: []const u8, reason: []const u8) !void {
    var d: root.Diagnostic = .{};
    try testing.expectError(error.Unsupported, root.compile(testing.allocator, src, &cols, &d));
    errdefer std.debug.print("{s}: {s}\n", .{ src, d.reason });
    try testing.expect(std.mem.find(u8, d.reason, reason) != null);
}

test "regular expressions the server reads and the module refuses before any row" {
    try expectRefused("t ~ '(?=a)'", "lookahead");
    try expectRefused("t ~ '(?!a)b'", "lookahead");
    try expectRefused("t ~ '(?<=a)b'", "lookahead");
    try expectRefused("t ~ '(?<!a)b'", "lookahead");
    try expectRefused("t ~ '(a)\\1'", "back reference");
    try expectRefused("t ~ '(?x)a b'", "expanded");
    try expectRefused("t ~ '(?n)^a'", "newline");
    try expectRefused("t ~ '(?b)a'", "another grammar");
    try expectRefused("regexp_like(t, 'a', 'n')", "flag");
    try expectRefused("regexp_like(t, 'a', 'x')", "flag");
    try expectRefused("t ~ '[[.a.]]'", "collating");
    try expectRefused("t ~ '[[=a=]]'", "collating");
    try expectRefused("t ~ '\\x000000041'", "eight digits");
    try expectRefused("t ~ '[^\\x00-\\U0010FFFF]'", "nothing");
    // a surrogate is a character of the server's pattern, never of a text
    try expectRefused("t ~ '\\uD800'", "no character");
    try expectRefused("t ~ '\\uDFFF'", "no character");
    try expectRun("f", .simple, "t ~ '\\uD7FF|\\uE000'", "a", null);
    // the complement of a class reaches U+10FFFF (PostgreSQL 17.12: t; the oracle's
    // output loses U+10FFFF, so the vectors cannot hold it)
    try expectRun("t", .simple, "t ~ '[^\\x01-\\x10FFFE]'", "\u{10FFFF}", null);
    try expectRun("f", .simple, "t ~ '[^\\x01-\\x10FFFF]'", "\u{10FFFF}", null);
    // the same subject written as an escape of an E'' string
    try expectRun("t", .simple, "E'\\U0010FFFF' ~ '[^\\x01-\\x10FFFE]'", null, null);
    try expectRun("f", .simple, "E'\\uDBFF\\uDFFF' ~ '[^\\x01-\\x10FFFF]'", null, null);
    // a range may end with a collating element on the server
    try expectRefused("t ~ '[a-[.z.]]'", "collating");
    // case-insensitive ranges walk at most 100,000 characters
    try expectRun("t", .simple, "t ~* '[\\x0001-\\x186A0]'", "a", null);
    try expectRefused("t ~* '[\\x0001-\\x186A1]'", "too many");
    // the parts of a SIMILAR substring are split between characters, never inside one
    try expectRun("žlut", .simple, "substring(t similar '%#\"%#\"_' escape '#')", "žlutý", null);
    var deep: [256]u8 = undefined;
    const opens: []const u8 = comptime &@as([101]u8, @splat('('));
    const closes: []const u8 = comptime &@as([101]u8, @splat(')'));
    try expectRefused(try std.mem.print(&deep, "t ~ '{s}a{s}'", .{ opens, closes }), "deep");
    try expectRefused("t ~ '((a{255}){255}){255}'", "too large");
    // the whole match is the shortest: the engine finds the longest
    try expectRefused("regexp_substr(t, 'a*?')", "shortest");
    try expectRefused("regexp_count(t, 'x(a+?)')", "shortest");
    try expectRefused("substring(t from 'a{1,3}?b*')", "shortest");
    try expectRefused("regexp_replace(t, '.??', '-')", "shortest");
    // a count without a range keeps what it repeats: still the shortest
    try expectRefused("regexp_substr(t, '(?:a+?){2}')", "shortest");
    // what parentheses match follows Spencer's rules, not the engine's
    try expectRefused("substring(t from '(b)')", "parentheses");
    try expectRefused("regexp_instr(t, 'b', 1, 1, 0, '', 1)", "subexpression");
    try expectRefused("regexp_substr(t, 'b', 1, 1, '', n)", "subexpression");
    // a constraint inside a part of SIMILAR sees another context than the whole
    try expectRefused("substring(t similar 'a#\"#Ab#\"c' escape '#')", "constraint");
    // ICU and libc differ on punct and space within ASCII
    var d: root.Diagnostic = .{};
    try testing.expectError(error.Unsupported, root.compileWith(testing.allocator, "t ~ '[[:punct:]]'", &cols, .{ .case_mapping = .full }, &d));
    try testing.expectError(error.Unsupported, root.compileWith(testing.allocator, "t ~ '\\s'", &cols, .{ .case_mapping = .full }, &d));
    try expectRun("t", .full, "t ~ '[[:alpha:]]'", "a", null);
    // a lazy quantifier inside, behind two branches, leaves the whole match the longest
    try expectRun("aaxbxb", .simple, "regexp_substr(t, 'a+.*?b|QQ')", "aaxbxb", null);
    try expectRun("aaxbxb", .simple, "substring(t from 'a+.*?b')", "aaxbxb", null);
}

test "a pattern the server refuses is the error of a row that is not null" {
    for ([_][]const u8{
        "t ~ '('",             "t ~ 'a{2,1}'",    "t ~ 'a**'",                         "t ~ '[z-a]'",              "t ~ '\\q'",
        "t ~ '[[:foo:]]'",     "t ~ '(?z)a'",     "regexp_like(t, 'a', 'g')",          "regexp_like(t, 'a', 'z')", "regexp_count(t, 'a', 1, 'g')",
        "t ~ '[ǅ-ǅ'",
        "t ~ '[!-[:alpha:]]'", "t ~ '[!-[=a=]]'", "regexp_replace(t, 'a', 'b', 'gz')", "t ~ p",
    }) |src| {
        try expectRun(null, .simple, src, null, "(");
        try testing.expectError(error.Unsupported, run(.simple, src, "abc", "("));
    }
    // the SQL pattern is made before the text is asked whether it is null
    try testing.expectError(error.Unsupported, run(.simple, "t similar to 'a#\"b#\"c#\"d' escape '#'", null, null));
    try testing.expectError(error.InvalidPattern, run(.simple, "t similar to 'a' escape 'ab'", null, null));
    try testing.expectError(error.InvalidPattern, run(.simple, "substring(t similar 'a' escape 'ab')", null, null));
    try expectRun(null, .simple, "t similar to p escape 'ab'", "a", null);
    // a start, a count or an end option the server refuses: 22023
    for ([_][]const u8{ "regexp_count(t, 'a', 0)", "regexp_instr(t, 'a', 1, 0)", "regexp_instr(t, 'a', 1, 1, 2)", "regexp_substr(t, 'a', 1, 0)", "regexp_replace(t, 'a', 'b', 0)", "regexp_replace(t, 'a', 'b', 1, -1)" }) |src| {
        try testing.expectError(error.Unsupported, run(.simple, src, "abc", null));
        try expectRun(null, .simple, src, null, null);
    }
}

test "classes and word constraints past ASCII are the collation's" {
    inline for (.{ "t ~ '\\w'", "t ~ '[[:alpha:]]'", "t ~ '[^[:digit:]]'", "t ~ '\\S'", "t ~ '\\mž'" }) |src| {
        try testing.expectError(error.Unsupported, run(.simple, src, "ž", null));
        try expectRun("t", .simple, src ++ " or true", "a", null);
    }
    // the C collation: ASCII only, and nothing past it is a letter
    try expectRun("f", .ascii, "t ~ '\\w'", "ž", null);
    try expectRun("t", .ascii, "t ~ '^\\W$'", "ž", null);
    // a word constraint asks the collation in every one
    try testing.expectError(error.Unsupported, run(.ascii, "t ~ '\\ya'", "ža", null));
    try expectRun("t", .simple, "t ~ '\\yb\\y'", "a b-c", null);
    try expectRun("f", .simple, "t ~ '\\yb\\y'", "a_b c", null);
    // without a class the text may hold anything
    try expectRun("t", .simple, "t ~ 'ž..ť'", "žluť", null);
}

test "case-insensitive matching takes each character's lower and upper case" {
    try expectRun("t", .simple, "t ~* 'ž'", "Ž", null);
    try expectRun("f", .ascii, "t ~* 'ž'", "Ž", null);
    try expectRun("t", .simple, "t ~* '[a-c]'", "B", null);
    // a title-case letter is neither its lower nor its upper case
    try expectRun("f", .simple, "t ~* 'ǅ'", "ǅ", null);
    try expectRun("t", .simple, "t ~* 'ǅ'", "ǆ", null);
    try expectRun("f", .simple, "t ~* 'k'", "\u{212A}", null);
    try expectRun("t", .simple, "t ~ '[[:lower:]]'", "a", null);
    try expectRun("t", .simple, "t ~* '[[:lower:]]'", "A", null);
    try expectRun("t", .simple, "regexp_like(t, 'ABC', 'i')", "xabcx", null);
    try expectRun("f", .simple, "regexp_like(t, 'ABC', 'ic')", "xabcx", null);
    try expectRun("t", .simple, "t ~* '(?c)abc'", "abc", null);
    try expectRun("t", .simple, "regexp_like(t, 'a.c', 'q')", "a.c", null);
    try expectRun("f", .simple, "regexp_like(t, 'a.c', 'q')", "abc", null);
}

test "regexp_* walk the matches as the server does" {
    try expectRun("-b--c-", .simple, "regexp_replace(t, 'a*', '-', 'g')", "baaac", null);
    try expectRun("1", .simple, "regexp_count(t, '^a')", "aaa", null);
    try expectRun("1", .simple, "regexp_count(t, '', 4)", "abc", null);
    try expectRun("0", .simple, "regexp_count(t, '', 5)", "abc", null);
    try expectRun("4", .simple, "regexp_instr(t, 'X', 1, 2)", "aXbXc", null);
    try expectRun("5", .simple, "regexp_instr(t, 'X', 1, 2, 1)", "aXbXc", null);
    try expectRun("4", .simple, "regexp_instr(t, 'ť')", "žluť", null);
    try expectRun("Xc", .simple, "regexp_substr(t, 'x.', 1, 2, 'i')", "aXbXc", null);
    try expectRun(null, .simple, "regexp_substr(t, 'Z')", "aXbXc", null);
    try expectRun("a-bXc", .simple, "regexp_replace(t, 'X', '-')", "aXbXc", null);
    try expectRun("aXb-c", .simple, "regexp_replace(t, 'X', '-', 1, 2)", "aXbXc", null);
    try expectRun("a-b-c", .simple, "regexp_replace(t, 'X', '-', 1, 0)", "aXbXc", null);
    try expectRun("aXb-c", .simple, "regexp_replace(t, 'X', '-', 3)", "aXbXc", null);
    // \& the match, \\ a backslash, \1 nothing without parentheses, a lone backslash kept
    try expectRun("a[b]c", .simple, "regexp_replace(t, 'b', '[\\&]')", "abc", null);
    try expectRun("a\\c", .simple, "regexp_replace(t, 'b', '\\\\')", "abc", null);
    try expectRun("ac", .simple, "regexp_replace(t, 'b', '\\1')", "abc", null);
    try expectRun("a\\qc", .simple, "regexp_replace(t, 'b', '\\q')", "abc", null);
    try expectRun("ax\\c", .simple, "regexp_replace(t, 'b', 'x\\')", "abc", null);
    try expectRun("a<b>c", .simple, "regexp_replace(t, '(b)', '<\\&>')", "abc", null);
    // a group's match is Spencer's: refused, also where nothing matches
    try testing.expectError(error.Unsupported, run(.simple, "regexp_replace(t, '(b)', '\\1')", "abc", null));
    try testing.expectError(error.Unsupported, run(.simple, "regexp_replace(t, '(b)', '\\1')", "xyz", null));
    try testing.expectError(error.Unsupported, run(.simple, "regexp_replace(t, p, '\\1')", "abc", "(b)"));
}

test "SIMILAR TO and the substring between escape-double-quotes" {
    try expectRun("t", .simple, "t similar to 'a%'", "abc", null);
    try expectRun("f", .simple, "t similar to 'a.c'", "abc", null);
    try expectRun("t", .simple, "t similar to '(a|x)_c'", "abc", null);
    try expectRun("t", .simple, "t similar to 'a!%' escape '!'", "a%", null);
    try expectRun("^(?:a.*)$", .simple, "similar_to_escape('a%')", null, null);
    try expectRun("^(?:a){1,1}?(b){1,1}(?:c)$", .simple, "similar_to_escape('a#\"b#\"c', '#')", null, null);
    try expectRun("Xb", .simple, "substring(t similar '%#\"X_#\"%' escape '#')", "aXbXc", null);
    try expectRun("aXbXc", .simple, "substring(t similar '%#\"%' escape '#')", "aXbXc", null);
    try expectRun(null, .simple, "substring(t similar 'a#\"x#\"%' escape '#')", "aXbXc", null);
    try expectRun("abc", .simple, "substring(t similar 'a%' escape '#')", "abc", null);
    try expectRun("b", .simple, "substring(t, p, '#')", "abc", "a#\"b#\"c");
    // the search for the parts takes the square of the text: a long one is refused
    const long: []const u8 = comptime &@as([3000]u8, @splat('a'));
    try testing.expectError(error.Unsupported, run(.simple, "substring(t similar '%#\"a#\"%' escape '#')", long, null));
    try expectRun(long, .simple, "substring(t similar 'a%' escape '#')", long, null);
}

test "the forms pg_get_expr prints" {
    try expectRun("t", .simple, "(t ~ similar_to_escape('a%'::text))", "abc", null);
    try expectRun("f", .simple, "(t !~ similar_to_escape('x#\"y#\"z'::text, '#'::text))", "xyz", null);
    try expectRun("bc", .simple, "\"substring\"(t, 'b.'::text)", "abc", null);
    try expectRun("b", .simple, "SUBSTRING(t SIMILAR 'a#\"b#\"c'::text ESCAPE '#'::text)", "abc", null);
    try expectRun("b", .simple, "\"substring\"(t, 'a#\"b#\"c'::text, '#'::text)", "abc", null);
    try expectRun("t", .simple, "regexp_like(t, 'B'::text, 'i'::text)", "abc", null);
    try expectRun("axc", .simple, "regexp_replace(t, 'b'::text, 'x'::text, 'g'::text)", "abc", null);
    try expectRun("2", .simple, "regexp_instr(t, 'b'::text)", "abc", null);
    // ~ binds tighter than a comparison and as tight as ||
    try expectRun("t", .simple, "t ~ 'a' = true", "abc", null);
    try expectRun("t", .simple, "t || 'x' ~ 'cx'", "abc", null);
}

test "a pattern from a row is bounded as a literal one" {
    // a program past the engine's limit is refused, not built
    try testing.expectError(error.Unsupported, run(.simple, "t ~ p", "abc", "((a{255}){255}){255}"));
    try testing.expectError(error.Unsupported, run(.simple, "t ~* p", "abc", "[\\u0001-\\uFFFF][\\u0001-\\uFFFF]"));
    try expectRun("t", .simple, "t ~* p", "ǆ", "[ǅ-ǅ]");
    try expectRun("t", .simple, "t ~ p", "abc", "^a(b|x)c$");
}
