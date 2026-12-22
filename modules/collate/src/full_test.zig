// SPDX-License-Identifier: MIT

//! Tests of the full path's shortcuts (`Iter.alone`, the binary search of a head's keys): what
//! each takes, what it leaves to the NFD queue and the lookups, and that both give the same
//! answers over generated text of many scripts, for every table and option.

const std = @import("std");
const testing = std.testing;
const collate = @import("root.zig");
const Collator = collate.Collator;
const hooks = collate.test_hooks;

fn init(name: []const u8, options: collate.Options) Collator {
    return Collator.init(name, options) catch unreachable;
}

/// How many characters of `s` `Iter.alone` loads for a sort key on the full path (one walk).
fn aloneSteps(c: Collator, s: []const u8) !usize {
    const was = hooks.alone_steps;
    const k = try hooks.sortKeyFull(c, testing.allocator, s);
    testing.allocator.free(k);
    return hooks.alone_steps - was;
}

/// `compare` and the sort keys with `Iter.alone` and without it.
fn expectSame(c: Collator, a: []const u8, b: []const u8) !void {
    const with = hooks.compareFull(c, a, b);
    const key_a = try hooks.sortKeyFull(c, testing.allocator, a);
    defer testing.allocator.free(key_a);
    hooks.no_alone = true;
    defer hooks.no_alone = false;
    const without = hooks.compareFull(c, a, b);
    const key_b = try hooks.sortKeyFull(c, testing.allocator, a);
    defer testing.allocator.free(key_b);
    if (with != without or !std.mem.eql(u8, key_a, key_b)) {
        std.debug.print("{s} {any}: \"{s}\" vs \"{s}\": alone {any}, queue {any}\n", .{ c.locale(), c.options, a, b, with, without });
        return error.TestUnexpectedResult;
    }
}

test "alone: a character that is its own NFD, before a starter, starting no key" {
    const ru = init("ru", .{});
    try testing.expectEqual(@as(usize, 3), try aloneSteps(ru, "\u{431}\u{430}\u{43A}"));
    try testing.expectEqual(@as(usize, 2), try aloneSteps(Collator.root, "\u{4E00}\u{9FA5}"));
    try testing.expectEqual(@as(usize, 2), try aloneSteps(Collator.root, "\u{3B2}x"));
    try testing.expectEqual(@as(usize, 3), try aloneSteps(init("ar", .{}), "\u{628}\u{62A}\u{62B}"));
    // ASCII and digits without `numeric`
    try testing.expectEqual(@as(usize, 4), try aloneSteps(Collator.root, "a1-z"));
}

test "alone: what goes to the queue" {
    const root = Collator.root;
    // one mark after the character: the character alone, the mark from the queue; two marks,
    // or a mark before a character the tables do not tell about: the queue holds them together
    try testing.expectEqual(@as(usize, 1), try aloneSteps(root, "\u{430}\u{301}"));
    try testing.expectEqual(@as(usize, 2), try aloneSteps(root, "\u{E01}\u{E48}\u{E01}"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{E01}\u{E38}\u{E48}"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{430}\u{301}\u{3042}"));
    try testing.expectEqual(@as(usize, 2), try aloneSteps(root, "\u{430}\u{301}\u{431}"));
    // a mark past the table: the queue
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{430}\u{302A}"));
    // a character that decomposes, a mark at the start, a Hangul syllable, past the tables
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{451}"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{301}"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{AC00}"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{3042}"));
    // a character before one the tables do not tell about goes to the queue (U+3042, U+FFFD)
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{430}\u{3042}"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{430}\xff"));
    // a root contraction's head with a mark after it (Cyrillic и + breve), or a plain character
    // before a mark (Thai prevowel, consonant, tone mark); a head whose keys run longer than two
    // code points (Kannada U+0CC6), and what the queue then already holds after the lookahead
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{438}\u{306}"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{E40}\u{E01}\u{E38}\u{E48}"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{E40}\xff"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{E40}\u{3042}"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(root, "\u{CC6}\u{C95}"));
    // a tailoring's key (th: SARA AM), and a root contraction the tailoring suppresses still goes
    // to the lookups (sr: и)
    try testing.expectEqual(@as(usize, 1), try aloneSteps(init("th", .{}), "\u{E33}\u{E01}"));
    try testing.expectEqual(@as(usize, 1), try aloneSteps(init("sr", .{}), "\u{438}\u{431}"));
    // a code point that shares its low byte with a tailoring's key first goes to the lookups
    // (cost only): th's U+0E33 and U+0F33
    try testing.expectEqual(@as(usize, 0), try aloneSteps(init("th", .{}), "\u{F33}"));
    // digits under `numeric`
    // (the number's end is found through the queue, which then holds the "b")
    try testing.expectEqual(@as(usize, 1), try aloneSteps(init("root", .{ .numeric = true }), "a12b"));
    try testing.expectEqual(@as(usize, 0), try aloneSteps(init("ar", .{ .numeric = true }), "\u{663}"));
    // a table that is not one of the module's
    var copy = collate.tailoredLocales()[0];
    const foreign: Collator = .{ .tailoring = &copy };
    try testing.expectEqual(@as(usize, 0), try aloneSteps(foreign, "abc"));
}

test "alone: a head of two-code-point keys, with the next character or alone" {
    const root = Collator.root;
    // the key of a Thai prevowel and a consonant, at the end and before a starter
    try testing.expectEqual(@as(usize, 1), try aloneSteps(root, "\u{E40}\u{E01}"));
    try testing.expectEqual(@as(usize, 2), try aloneSteps(root, "\u{E40}\u{E01}\u{E01}"));
    try testing.expectEqual(@as(usize, 2), try aloneSteps(init("th", .{}), "\u{E44}\u{E2D}a"));
    // no key with the next character: the head alone, then the next one
    try testing.expectEqual(@as(usize, 2), try aloneSteps(root, "\u{E40}\u{E40}"));
    try testing.expectEqual(@as(usize, 3), try aloneSteps(root, "lxy"));
    try testing.expectEqual(@as(usize, 2), try aloneSteps(init("ru", .{}), "\u{438}\u{43A}"));
    // the key, then a tone mark from the queue
    try testing.expectEqual(@as(usize, 1), try aloneSteps(root, "\u{E40}\u{E01}\u{E48}"));
    try expectSame(init("th", .{}), "\u{E40}\u{E01}\u{E48}", "\u{E40}\u{E01}\u{E49}");
    try expectSame(init("th", .{}), "\u{E01}\u{E48}\u{E01}", "\u{E01}\u{E01}\u{E48}");
    // a head at the end
    try testing.expectEqual(@as(usize, 1), try aloneSteps(root, "\u{E40}"));
    try testing.expectEqual(@as(usize, 1), try aloneSteps(root, "\u{438}"));
    // the same answers as the queue's
    try expectSame(init("th", .{}), "\u{E40}\u{E01}", "\u{E40}\u{E02}");
    try expectSame(init("th", .{}), "\u{E40}\u{E01}\u{E01}", "\u{E01}\u{E40}");
    try expectSame(root, "\u{E40}\u{E40}", "\u{E40}");
    try expectSame(init("ru", .{}), "\u{438}\u{43A}", "\u{439}");
}

test "alone off: the queue alone gives the same answers" {
    try expectSame(init("ru", .{}), "\u{431}\u{430}\u{43A}", "\u{431}\u{430}\u{433}");
    try expectSame(init("th", .{}), "\u{E01}\u{E32}\u{E23}", "\u{E40}\u{E01}\u{E48}");
    try expectSame(Collator.root, "\u{4E00}\u{9FA5}", "\u{4E00}\u{3042}");
}

/// Pieces for generated strings: letters of many scripts, characters that decompose, marks,
/// contraction heads, digits, variable characters and ill-formed bytes.
const pieces = [_][]const u8{
    "a",       "z",       "C",       "h",        "1",        "-",        " ",        "\u{E9}",   "e\u{301}", "\u{301}",
    "\u{430}", "\u{44F}", "\u{410}", "\u{451}",  "\u{438}",  "\u{306}",  "\u{3B1}",  "\u{3AC}",  "\u{391}",  "\u{3C9}",
    "\u{627}", "\u{628}", "\u{64B}", "\u{663}",  "\u{622}",  "\u{E01}",  "\u{E2D}",  "\u{E40}",  "\u{E44}",  "\u{E33}",
    "\u{E48}", "\u{E38}", "\u{E31}", "\u{E4C}",  "\u{E45}",  "\u{4E00}", "\u{6C34}", "\u{9FA5}", "\u{AC00}", "\u{3042}",
    "\u{5D0}", "\u{915}", "\u{93C}", "\u{1000}", "\u{1037}", "\u{FFFE}", "\xff",     "\xe0\xb8", "\u{F33}",  "\u{2F00}",
};

test "alone = queue: every table, every option, generated text of many scripts" {
    var prng: std.Random.DefaultPrng = .init(0xA1_0E5);
    const r = prng.random();
    const option_sets = [_]collate.Options{
        .{},
        .{ .strength = .primary },
        .{ .strength = .quaternary, .alternate = .shifted },
        .{ .strength = .identical },
        .{ .case_level = true },
        .{ .case_first = .upper },
        .{ .numeric = true },
        .{ .alternate = .shifted, .max_variable = .symbol },
        .{ .backwards = true },
        .{ .reorder = collate.Reorder.init(&.{ "Thai", "Grek", "Latn" }) catch unreachable },
    };
    const was = hooks.alone_steps;
    var tables: [256]?*const @TypeOf(collate.tailoredLocales()[0]) = undefined;
    var nt: usize = 0;
    tables[nt] = null;
    nt += 1;
    for (collate.tailoredLocales()) |*t| {
        tables[nt] = t;
        nt += 1;
    }
    for (collate.collationVariants()) |*t| {
        tables[nt] = t;
        nt += 1;
    }
    var pairs: usize = 0;
    for (tables[0..nt]) |t| for (option_sets) |o| {
        const c: Collator = .{ .tailoring = t, .options = o };
        for (0..12) |_| {
            var bufs: [2][40]u8 = undefined;
            var strs: [2][]const u8 = undefined;
            for (&strs, &bufs) |*s, *buf| {
                var n: usize = 0;
                for (0..1 + r.uintLessThan(usize, 8)) |_| {
                    const p = pieces[r.uintLessThan(usize, pieces.len)];
                    if (n + p.len > buf.len) break;
                    @memcpy(buf[n..][0..p.len], p);
                    n += p.len;
                }
                s.* = buf[0..n];
            }
            try expectSame(c, strs[0], strs[1]);
            // the same start: the full path from a cut
            var joined: [80]u8 = undefined;
            @memcpy(joined[0..strs[0].len], strs[0]);
            @memcpy(joined[strs[0].len..][0..strs[1].len], strs[1]);
            try expectSame(c, strs[0], joined[0 .. strs[0].len + strs[1].len]);
            pairs += 1;
        }
    };
    // the shortcut loads a good share of the characters
    try testing.expect(hooks.alone_steps - was > pairs * 4);
}
