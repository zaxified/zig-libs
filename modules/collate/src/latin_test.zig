// SPDX-License-Identifier: MIT

//! Tests of the fast path for Latin text (`LatinIter` in root.zig) through `test_hooks`: where it
//! must leave the comparison to the full path (a contraction it cannot tell, a mark, a variable
//! element under `alternate = .shifted`, a digit under `numeric`, backwards accents, a character
//! past U+017F, ill-formed UTF-8), and that where it answers, its answer and its sort key are the
//! full path's, for every collation table and every option, over generated strings. The orders
//! themselves are checked against ICU by `tools/interop.zig`; here the full path is the oracle.

const std = @import("std");
const testing = std.testing;
const collate = @import("root.zig");
const Collator = collate.Collator;
const hooks = collate.test_hooks;

/// The fast path answers (`fast`) or leaves the pair to the full path, and `compare` and the sort
/// keys give the full path's answer either way.
fn expectPair(c: Collator, a: []const u8, b: []const u8, fast: bool) !void {
    const full = hooks.compareFull(c, a, b);
    const got = hooks.latinCompare(c, a, b);
    if (fast != (got != null) or (got != null and got.? != full) or c.compare(a, b) != full) {
        std.debug.print("{s} \"{s}\" vs \"{s}\": fast path {any}, full path {any}, expected the fast path to {s}\n", .{
            c.locale(), a, b, got, full, if (fast) "answer" else "bail out",
        });
        return error.TestUnexpectedResult;
    }
    try expectSameKey(c, a);
    try expectSameKey(c, b);
}

fn expectSameKey(c: Collator, s: []const u8) !void {
    const gpa = testing.allocator;
    const fast = try c.sortKeyAlloc(gpa, s);
    defer gpa.free(fast);
    const full = try hooks.sortKeyFull(c, gpa, s);
    defer gpa.free(full);
    if (!std.mem.eql(u8, fast, full)) {
        std.debug.print("{s} \"{s}\": sort key {x} on the fast path, {x} on the full path\n", .{ c.locale(), s, fast, full });
        return error.TestUnexpectedResult;
    }
}

fn init(name: []const u8, options: collate.Options) Collator {
    return Collator.init(name, options) catch unreachable;
}

test "fast path: a contraction of the tailoring is matched, or left to the full path where a mark may extend it" {
    const cs = init("cs", .{});
    try expectPair(cs, "chata", "hrad", true); // "ch" after "h"
    try expectPair(cs, "Chata", "chata", true);
    try expectPair(cs, "cHata", "CHata", true);
    try expectPair(cs, "cirkus", "chata", true);
    try expectPair(cs, "\u{10D}aj", "caj", true); // č: a key of the letter and its mark
    try expectPair(cs, "ch", "c", true); // the head at the end of the string
    // U+0125 (h with circumflex) after "c": "ch" takes its letter and leaves the mark
    try expectPair(cs, "c\u{125}a", "cha", false);

    const trad = init("es-u-co-trad", .{});
    try expectPair(trad, "llama", "luz", true); // "ll" after "l"
    try expectPair(trad, "chico", "cuna", true);
    try expectPair(trad, "l\u{13A}ama", "luz", false); // ĺ after "l": its letter continues "ll"

    const da = init("da", .{});
    try expectPair(da, "aase", "\u{E5}se", true); // "aa" is "å"
    try expectPair(da, "Aarhus", "Zealand", true);
    try expectPair(da, "a\u{E5}", "ab", false); // å after "a": its letter continues "aa"

    const hu = init("hu", .{});
    try expectPair(hu, "dzsungel", "dzeta", true); // keys of three code points
    try expectPair(hu, "ddzs", "dzs", true);

    // the root's own head: "l" + U+00B7 (middle dot)
    try expectPair(Collator.root, "l\u{B7}a", "la", true);
}

test "fast path: a combining mark after a Latin character goes to the full path" {
    const root = Collator.root;
    try expectPair(root, "e\u{301}", "f", false);
    try expectPair(root, "a\u{323}b", "a", false);
    // the precomposed spelling stays on the fast path
    try expectPair(root, "\u{E9}", "f", true);
    // da: "a" + U+030A is "å", a key that only the full path matches
    try expectPair(init("da", .{}), "a\u{30A}", "ab", false);
}

test "fast path: a variable element under alternate shifted goes to the full path" {
    const shifted = Collator.root.withOptions(.{ .alternate = .shifted });
    try expectPair(shifted, "a-b", "ab", false);
    try expectPair(shifted, "a b", "ac", false);
    try expectPair(shifted, "ab", "ac", true);
    try expectPair(shifted.withOptions(.{ .alternate = .shifted, .strength = .quaternary }), "abc", "ab", true);
    try expectPair(shifted.withOptions(.{ .alternate = .shifted, .strength = .quaternary }), "\u{E9}", "e", true);
    // not shifted: punctuation is an element like a letter
    try expectPair(Collator.root, "a-b", "ab", true);
}

test "fast path: digits under numeric go to the full path" {
    const numeric = Collator.root.withOptions(.{ .numeric = true });
    try expectPair(numeric, "a2", "a10", false);
    try expectPair(numeric, "ab", "ac", true);
    try expectPair(numeric, "9", "a", false);
    try expectPair(Collator.root, "a2", "a10", true);
}

test "fast path: backwards accents go to the full path" {
    try expectPair(init("fr-CA", .{}), "cote", "c\u{F4}te", false);
    try expectPair(init("fr-CA", .{}), "a", "b", false);
    try expectPair(Collator.root.withOptions(.{ .backwards = true }), "a", "b", false);
}

test "fast path: case level, case first and a tailoring's reorder are weighed as on the full path; a reorder of the caller's own goes to the full path" {
    const words = [_][]const u8{ "a", "A", "\u{E1}", "\u{C1}", "ab", "Ab", "aB", "\u{C6}", "\u{E6}", "\u{DF}", "ss", "SS", "\u{1C5}" };
    const sets = [_]collate.Options{
        .{ .case_level = true },
        .{ .case_level = true, .strength = .primary },
        .{ .case_level = true, .case_first = .upper },
        .{ .case_first = .upper },
        .{ .case_first = .lower },
        .{ .reorder = collate.Reorder.init(&.{ "Grek", "Latn" }) catch unreachable },
        .{ .reorder = collate.Reorder.init(&.{ "digit", "Latn", "punct" }) catch unreachable },
        .{ .strength = .identical },
    };
    for (sets) |o| {
        const c = Collator.root.withOptions(o);
        for (words) |a| for (words) |b| {
            // U+01C5 is past the table (U+0180 and up); a script order of the caller's own goes
            // to the full path (a tailoring's `[reorder]` does not)
            const fast = std.mem.find(u8, a, "\u{1C5}") == null and std.mem.find(u8, b, "\u{1C5}") == null and o.reorder == null;
            if (!std.mem.eql(u8, a, b)) try expectPair(c, a, b, fast);
        };
    }
    // a completely ignorable character (U+00AD, soft hyphen) counts at the identical level only
    try expectPair(Collator.root, "a\u{AD}b", "ab", true);
    try expectPair(Collator.root.withOptions(.{ .strength = .identical }), "a\u{AD}b", "ab", true);
    try expectPair(Collator.root.withOptions(.{ .strength = .quaternary, .alternate = .shifted }), "a\u{AD}b", "ab", true);
    // the locale's own: Danish uppercase first, Russian Cyrillic before Latin
    try expectPair(init("da", .{}), "a", "A", true);
    try expectPair(init("ru", .{}), "b", "a", true);
}

test "fast path: a character past the table or ill-formed UTF-8 goes to the full path" {
    const root = Collator.root;
    try expectPair(root, "a\u{3B3}d", "b\u{3B3}e", false); // γ after the first letter
    try expectPair(root, "a\u{20AC}b", "b", false);
    try expectPair(root, "\u{180}", "a", false);
    try expectPair(root, "a\xff", "b", false);
    try expectPair(root, "a\xc3", "a", false); // a cut sequence
    // a lead byte of the table after a character is no mark of it: the answer comes before it
    try expectPair(root, "a\xc3", "b", true);
    try expectPair(root, "\xc0\x80", "a", false); // an overlong one
    try expectPair(root, "a\x80", "b", false);
    try expectPair(root, "\x80", "a", false); // a stray continuation byte
    try expectPair(root, "\xc3A", "a", false); // a lead byte without its continuation
    try expectPair(root, "\xc4\x80", "B", true); // U+0100, C4 80: decoded, not a mark
    try expectPair(root, "\u{17F}", "s", true); // the last character of the table
    // a table that is not one of the module's: no fast path
    var copy = collate.tailoredLocales()[0];
    _ = &copy;
    try testing.expect(hooks.latinCompare(.{ .tailoring = &copy }, "a", "b") == null);
}

test "fast path: sort keys of strings longer than one walk's buffers are the full path's" {
    // 43 and more weights of a level no longer fit the buffers of the single walk: the fast path
    // walks the string once per level instead
    var buf: [600]u8 = undefined;
    const words = [_][]const u8{ "Chata ", "\u{E9}t\u{E9} ", "aase ", "Stra\u{DF}e ", "dzsungel " };
    for ([_]usize{ 40, 42, 43, 44, 45, 80, 100, 120, 128, 129, 130, 300 }) |len| {
        var n: usize = 0;
        var i: usize = 0;
        while (n < len) : (i += 1) {
            const w = words[i % words.len];
            if (n + w.len > buf.len) break;
            @memcpy(buf[n..][0..w.len], w);
            n += w.len;
        }
        for ([_][]const u8{ "root", "cs", "da", "hu", "de-u-co-phonebk" }) |name| {
            for ([_]collate.Strength{ .primary, .tertiary, .identical }) |st| {
                try expectSameKey(init(name, .{ .strength = st }), buf[0..len]);
                try expectSameKey(init(name, .{ .strength = st, .case_level = true }), buf[0..len]);
            }
        }
    }
}

/// Characters for generated strings: every Latin code point a table's keys use, then these.
const common = [_][]const u8{
    "a",       "b",    "c",       "d",       "e",       "h",      "l",       "n",      "o",      "s",       "z",      "A",      "C",      "H",      "L",       "Z",
    " ",       "-",    "'",       "1",       "9",       "\u{E5}", "\u{E4}",  "\u{F6}", "\u{E9}", "\u{10D}", "\u{DF}", "\u{C6}", "\u{B7}", "\u{AD}", "\u{301}", "\u{30C}",
    "\u{3B1}", "\xff", "\u{17F}", "\u{141}", "\u{142}", "\u{F1}", "\u{1C4}",
};

fn genString(r: std.Random, extra: []const []const u8, buf: []u8) []const u8 {
    var n: usize = 0;
    const len = 1 + r.uintLessThan(usize, 7);
    for (0..len) |_| {
        const piece = if (extra.len > 0 and r.boolean()) extra[r.uintLessThan(usize, extra.len)] else common[r.uintLessThan(usize, common.len)];
        if (n + piece.len > buf.len) break;
        @memcpy(buf[n..][0..piece.len], piece);
        n += piece.len;
    }
    return buf[0..n];
}

test "fast path = full path: every table, every option, generated strings" {
    var prng: std.Random.DefaultPrng = .init(0x1A71_F457);
    const r = prng.random();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const option_sets = [_]collate.Options{
        .{},
        .{ .strength = .primary },
        .{ .strength = .secondary },
        .{ .strength = .quaternary, .alternate = .shifted },
        .{ .strength = .identical },
        .{ .case_level = true },
        .{ .case_first = .upper },
        .{ .numeric = true },
        .{ .alternate = .shifted, .max_variable = .space },
        .{ .reorder = collate.Reorder.init(&.{ "Grek", "Latn" }) catch unreachable },
    };
    var tables: std.ArrayList(?*const @TypeOf(collate.tailoredLocales()[0])) = .empty;
    try tables.append(arena, null);
    for (collate.tailoredLocales()) |*t| try tables.append(arena, t);
    for (collate.collationVariants()) |*t| try tables.append(arena, t);
    var answered: usize = 0;
    var pairs: usize = 0;
    for (tables.items) |t| {
        // the Latin characters the table's keys use, each as UTF-8
        var extra: std.ArrayList([]const u8) = .empty;
        if (t) |tt| for (tt.entries) |e| {
            for (tt.cps[e.key_off..][0..e.key_len]) |cp| if (cp < 0x180) {
                var b: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(cp, &b) catch unreachable;
                try extra.append(arena, try arena.dupe(u8, b[0..n]));
            };
        };
        for (option_sets) |o| {
            const c: Collator = .{ .tailoring = t, .options = o };
            for (0..40) |_| {
                var ba: [48]u8 = undefined;
                var bb: [48]u8 = undefined;
                const a = genString(r, extra.items, &ba);
                var b = genString(r, extra.items, &bb);
                // now and then the same start, so the fast path starts after a cut
                if (r.uintLessThan(u8, 4) == 0 and a.len <= 24) {
                    var bc: [48]u8 = undefined;
                    @memcpy(bc[0..a.len], a);
                    const rest = genString(r, extra.items, bc[a.len..]);
                    @memcpy(bb[0 .. a.len + rest.len], bc[0 .. a.len + rest.len]);
                    b = bb[0 .. a.len + rest.len];
                }
                const full = hooks.compareFull(c, a, b);
                pairs += 1;
                if (hooks.latinCompare(c, a, b)) |got| {
                    answered += 1;
                    if (got != full) {
                        std.debug.print("{s} {any}: \"{s}\" vs \"{s}\": fast path {any}, full path {any}\n", .{ c.locale(), o, a, b, got, full });
                        return error.TestUnexpectedResult;
                    }
                }
                try testing.expectEqual(full, c.compare(a, b));
                try expectSameKey(c, a);
            }
        }
    }
    // the fast path is taken for a good share of the pairs (most strings stay Latin)
    try testing.expect(answered * 4 > pairs);
}
