// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness for the collator (`COLLATE_FUZZ=<runs>[,<seed>]`,
//! testkit's driver; harness name `collate-compare`).
//!
//! Three strings come from raw bytes (any UTF-8 or not), from bytes mapped
//! onto an alphabet of tricky fragments (Czech letters, combining marks, cut
//! multi-byte sequences, 0xFF), or from a pool of whole characters (with
//! canonically equivalent spellings). Under a random locale, strength,
//! alternate handling, `numeric`, `case_first`, `backwards`, `case_level`, `max_variable` and
//! `reorder` the properties
//! are UTS #10's and the SPEC's:
//!   - `compare` is a total preorder: `compare(a, a)` is equal, swapping the
//!     arguments reverses the answer, and on a triple `<=` and `==` are
//!     transitive (and `<` with either);
//!   - a difference at a coarser strength survives every finer strength (the
//!     level that decides is the first that differs; under `case_level` not
//!     from primary strength, whose case level comes before the secondary one);
//!   - the sort key orders as `compare` does (`std.mem.order` over the keys),
//!     `sortKeyAlloc` writes the same bytes, `lessThan` and `equal` are
//!     `compare`'s `.lt` and `.eq`;
//!   - ill-formed UTF-8 counts as U+FFFD per maximal subpart: a string and
//!     the same string with each such subpart spelled `EF BF BD` are equal at
//!     every strength (a reference decoder is written here from the WHATWG
//!     rules);
//!   - canonical equivalence (UTS #10 conformance C1): a string and its
//!     spelling with every character decomposed (and a differently composed
//!     one) are equal at every strength;
//!   - for ASCII letters a change of case is no primary difference (locales
//!     whose tailoring makes `i`/`I` differ are not drawn for this property);
//!   - with `numeric`, zeros put before a leading number change nothing below
//!     the identical strength;
//!   - where the fast path for Latin text answers, the full path answers the same (also after a
//!     shared prefix), and the sort keys of both paths are the same bytes;
//!   - strings that share a prefix (the third string put before the first two,
//!     and the first before the second) order as their sort keys do: `compare`
//!     skips the shared bytes, the sort key never does;
//!   - a locale in `unsupportedLocales()` is refused with `UnsupportedLocale`,
//!     one in `tailoredLocales()` is the one its collator reports.
//! The data are checked against ICU by `tools/interop.zig`, not here.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const collate = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { raw_bytes, mapped_bytes, pool_chars, invalid_utf8, tie_between_different_bytes, less, greater, equivalent_spellings, tailored_locale, unsupported_locale, shifted, numeric, leading_zeros, identical, case_property, case_first, backwards, case_level, max_variable, reorder, common_prefix, fast_latin, fast_latin_cut, fast_latin_words, key_one_walk, full_alone };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

/// Fragments for the mapped mode: ASCII, Czech/Polish/German letters, combining
/// marks, and bytes that are not UTF-8 or only the start of a character.
const fragments = [_][]const u8{
    "a",            "A",            "b",                "c",    "C",        "h",        "H",        "ch",       "Ch",           "z",
    " ",            "-",            "'",                "1",    "\xc3\xa1", "\xc4\x8d", "\xc5\x82", "\xc3\xa4", "\xc3\x9f",     "\xcc\x81",
    "\xcc\x8c",     "\xcc\xa3",     "\xff",             "\xc0", "\xe2\x82", "\xed\xa0", "\xf0\x9f", "\x80",     "\xef\xbf\xbd", "\x00",
    "\xe1\x84\x92", "\xea\xb0\x80", "\xf0\x9f\x98\x80", "0",    "00",       "9",        "10",       "\xd9\xa3", "12345678",     "\xc2\xb2",
};

/// Whole characters with a canonically equivalent second spelling.
const Pair = struct { a: []const u8, b: []const u8 };
const pool = [_]Pair{
    .{ .a = "a", .b = "a" },
    .{ .a = "A", .b = "A" },
    .{ .a = "c", .b = "c" },
    .{ .a = "h", .b = "h" },
    .{ .a = "z", .b = "z" },
    .{ .a = " ", .b = " " },
    .{ .a = "-", .b = "-" },
    .{ .a = "\u{e9}", .b = "e\u{301}" },
    .{ .a = "\u{c5}", .b = "A\u{30a}" },
    .{ .a = "\u{212b}", .b = "A\u{30a}" },
    .{ .a = "\u{10d}", .b = "c\u{30c}" },
    .{ .a = "\u{f1}", .b = "n\u{303}" },
    .{ .a = "\u{15b}", .b = "s\u{301}" },
    .{ .a = "\u{1d6}", .b = "u\u{308}\u{304}" },
    .{ .a = "\u{d55c}", .b = "\u{1112}\u{1161}\u{11ab}" },
    .{ .a = "\u{ac00}", .b = "\u{1100}\u{1161}" },
    .{ .a = "\u{fffd}", .b = "\u{fffd}" },
    .{ .a = "\u{301}", .b = "\u{301}" },
    .{ .a = "0", .b = "0" },
    .{ .a = "2", .b = "2" },
    .{ .a = "1234567", .b = "1234567" },
    // scripts a [reorder] moves, a contraction some locales suppress, a mixed-case letter, the merge separator
    .{ .a = "\u{439}", .b = "\u{438}\u{306}" },
    .{ .a = "\u{3ac}", .b = "\u{3b1}\u{301}" },
    .{ .a = "\u{1c5}", .b = "\u{1c5}" },
    .{ .a = "\u{628}", .b = "\u{628}" },
    .{ .a = "\u{958}", .b = "\u{915}\u{93c}" },
    .{ .a = "\u{fffe}", .b = "\u{fffe}" },
    // letters `Iter.alone` loads (Cyrillic, Greek, Arabic, Thai, CJK) and a Thai prevowel, tone mark
    // and SARA AM (th's own key)
    .{ .a = "\u{431}", .b = "\u{431}" },
    .{ .a = "\u{3b2}", .b = "\u{3b2}" },
    .{ .a = "\u{62a}", .b = "\u{62a}" },
    .{ .a = "\u{e01}", .b = "\u{e01}" },
    .{ .a = "\u{e40}", .b = "\u{e40}" },
    .{ .a = "\u{e48}", .b = "\u{e48}" },
    .{ .a = "\u{e33}", .b = "\u{e33}" },
    .{ .a = "\u{4e00}", .b = "\u{4e00}" },
};

const strengths = [_]collate.Strength{ .primary, .secondary, .tertiary, .quaternary, .identical };
const reorder_codes = [_][]const u8{ "Grek", "latn", "Cyrl", "Hani", "Arab", "Thai", "digit", "space", "punct", "currency", "symbol", "Zzzz", "Hira", "Kana" };

const case_safe_locales = [_][]const u8{ "root", "cs", "cs-CZ", "sk", "pl", "de", "es", "sv", "xx-unknown", "cs_CZ.UTF-8" };

/// The string with each ill-formed maximal subpart replaced by U+FFFD, by
/// the WHATWG decoder's rules; null when it does not fit `out`.
fn sanitize(s: []const u8, out: []u8) ?[]const u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const b = s[i];
        var need: usize = 0;
        var lo: u8 = 0x80;
        var hi: u8 = 0xbf;
        switch (b) {
            0x00...0x7f => {},
            0xc2...0xdf => need = 1,
            0xe0 => {
                need = 2;
                lo = 0xa0;
            },
            0xe1...0xec, 0xee, 0xef => need = 2,
            0xed => {
                need = 2;
                hi = 0x9f;
            },
            0xf0 => {
                need = 3;
                lo = 0x90;
            },
            0xf1...0xf3 => need = 3,
            0xf4 => {
                need = 3;
                hi = 0x8f;
            },
            else => need = std.math.maxInt(usize),
        }
        var j = i + 1;
        var ok = need != std.math.maxInt(usize);
        if (ok) {
            var k: usize = 0;
            while (k < need) : (k += 1) {
                const l: u8 = if (k == 0) lo else 0x80;
                const h: u8 = if (k == 0) hi else 0xbf;
                if (j >= s.len or s[j] < l or s[j] > h) {
                    ok = false;
                    break;
                }
                j += 1;
            }
        }
        const piece: []const u8 = if (ok) s[i..j] else "\xef\xbf\xbd";
        if (n + piece.len > out.len) return null;
        @memcpy(out[n..][0..piece.len], piece);
        n += piece.len;
        i = j;
    }
    return out[0..n];
}

fn concat(buf: []u8, parts: []const []const u8) []const u8 {
    var n: usize = 0;
    for (parts) |p| {
        @memcpy(buf[n..][0..p.len], p);
        n += p.len;
    }
    return buf[0..n];
}

fn orderOf(x: std.math.Order) i2 {
    return switch (x) {
        .lt => -1,
        .eq => 0,
        .gt => 1,
    };
}

pub fn fuzzCompare(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    // First draw: raw bytes (a corpus entry is a string pair's text).
    var raw: [36]u8 = undefined;
    const raw_len = src.slice(&raw);

    // locale: usually a tailored one, now and then an unsupported or unknown name
    const tailored = collate.tailoredLocales();
    const unsupported = collate.unsupportedLocales();
    var locale_name: []const u8 = "root";
    switch (src.index(8)) {
        0 => {
            locale_name = unsupported[src.index(unsupported.len)];
            if (collate.Collator.init(locale_name, .{})) |_| return error.UnsupportedLocaleAccepted else |e| if (e != error.UnsupportedLocale) return e;
            mark(.unsupported_locale);
            return;
        },
        1 => locale_name = case_safe_locales[src.index(case_safe_locales.len)],
        else => {
            const t = tailored[src.index(tailored.len)];
            locale_name = t.name;
            const probe = try collate.Collator.init(t.name, .{});
            if (!std.mem.eql(u8, probe.locale(), t.name)) return error.TailoredLocaleNotItself;
            mark(.tailored_locale);
        },
    }
    const strength = strengths[src.index(strengths.len)];
    const alternate: ?collate.Alternate = switch (src.index(3)) {
        0 => .shifted,
        1 => .non_ignorable,
        else => null, // the locale's (th: shifted)
    };
    if (alternate == .shifted) mark(.shifted);
    if (strength == .identical) mark(.identical);
    const numeric = src.value(bool);
    if (numeric) mark(.numeric);
    const case_first: ?collate.CaseFirst = switch (src.index(5)) {
        0 => .upper,
        1 => .lower,
        2 => .off,
        else => null,
    };
    if (case_first != null) mark(.case_first);
    const backwards: ?bool = switch (src.index(4)) {
        0 => true,
        1 => false,
        else => null,
    };
    if (backwards orelse false) mark(.backwards);
    const case_level = src.index(4) == 0;
    if (case_level) mark(.case_level);
    const max_variable = std.enums.values(collate.MaxVariable)[src.index(4)];
    if (max_variable != .punct) mark(.max_variable);
    const reorder: ?collate.Reorder = if (src.index(4) == 0) blk: {
        // a few codes, special groups and Zzzz among them; a list ICU refuses is refused here
        var codes: [4][]const u8 = undefined;
        const n = src.index(codes.len + 1);
        for (codes[0..n]) |*cd| cd.* = reorder_codes[src.index(reorder_codes.len)];
        const r = collate.Reorder.init(codes[0..n]) catch break :blk null;
        mark(.reorder);
        break :blk r;
    } else null;
    const opts: collate.Options = .{ .strength = strength, .alternate = alternate, .numeric = numeric, .case_first = case_first, .backwards = backwards, .case_level = case_level, .max_variable = max_variable, .reorder = reorder };
    const c = try collate.Collator.init(locale_name, opts);

    var bufs: [3][40]u8 = undefined;
    var strs: [3][]const u8 = undefined;
    var pair_b: [3][]const u8 = undefined; // the equivalent spelling, where the pool built it
    var bufs_b: [3][40]u8 = undefined;
    switch (src.index(3)) {
        0 => {
            const third = raw_len / 3;
            strs = .{ raw[0..third], raw[third .. 2 * third], raw[2 * third .. raw_len] };
            mark(.raw_bytes);
        },
        1 => {
            for (&strs, &bufs) |*s, *buf| {
                var n: usize = 0;
                for (0..src.index(6)) |_| {
                    const f = fragments[src.index(fragments.len)];
                    if (n + f.len > buf.len) break;
                    @memcpy(buf[n..][0..f.len], f);
                    n += f.len;
                }
                s.* = buf[0..n];
            }
            mark(.mapped_bytes);
        },
        else => {
            for (&strs, &bufs, &pair_b, &bufs_b) |*s, *buf, *sb, *bufb| {
                var n: usize = 0;
                var nb: usize = 0;
                for (0..src.index(6)) |_| {
                    const p = pool[src.index(pool.len)];
                    // the other spelling of an item is also drawn for the first string
                    const pa = if (src.value(bool)) p.a else p.b;
                    if (n + pa.len > buf.len or nb + p.b.len > bufb.len) break;
                    @memcpy(buf[n..][0..pa.len], pa);
                    n += pa.len;
                    @memcpy(bufb[nb..][0..p.b.len], p.b);
                    nb += p.b.len;
                }
                s.* = buf[0..n];
                sb.* = bufb[0..nb];
            }
            mark(.pool_chars);
            // canonical equivalence: any spelling of the same characters
            for (strs, pair_b) |s, sb| {
                if (c.compare(s, sb) != .eq) return error.CanonicalEquivalenceBroken;
            }
            mark(.equivalent_spellings);
        },
    }

    // total preorder
    const a = strs[0];
    const b = strs[1];
    const d = strs[2];
    for (strs) |s| if (c.compare(s, s) != .eq) return error.NotReflexive;
    const ab = c.compare(a, b);
    const bd = c.compare(b, d);
    const ad = c.compare(a, d);
    if (orderOf(ab) != -orderOf(c.compare(b, a))) return error.NotAntisymmetric;
    if (orderOf(bd) != -orderOf(c.compare(d, b))) return error.NotAntisymmetric;
    if (orderOf(ad) != -orderOf(c.compare(d, a))) return error.NotAntisymmetric;
    // transitivity: a <= b <= d gives a <= d, strictly if either step is; equal runs stay equal
    if (orderOf(ab) <= 0 and orderOf(bd) <= 0) {
        if (orderOf(ad) > 0) return error.NotTransitive;
        if ((ab == .lt or bd == .lt) and ad != .lt) return error.NotTransitive;
    }
    if (orderOf(ab) >= 0 and orderOf(bd) >= 0) {
        if (orderOf(ad) < 0) return error.NotTransitive;
        if ((ab == .gt or bd == .gt) and ad != .gt) return error.NotTransitive;
    }
    if (ab == .eq and (orderOf(c.compare(a, d)) != orderOf(c.compare(b, d)))) return error.EqualButDifferentToAThird;
    if (ab == .lt) mark(.less);
    if (ab == .gt) mark(.greater);
    if (ab == .eq and !std.mem.eql(u8, a, b)) mark(.tie_between_different_bytes);
    if (c.lessThan(a, b) != (ab == .lt) or c.equal(a, b) != (ab == .eq)) return error.LessThanOrEqualDisagree;

    // a coarser difference survives every finer strength. Not from primary strength under
    // `case_level`: there the case level follows the primary one, at the other strengths the
    // secondary one, so "á" < "A" at primary and > at secondary strength, as in ICU
    for (strengths) |other| {
        if (opts.case_level and (other == .primary or strength == .primary)) continue;
        var oo = opts;
        oo.strength = other;
        const oc = c.withOptions(oo);
        const coarse = if (@backingInt(other) < @backingInt(strength)) oc else c;
        const fine = if (@backingInt(other) < @backingInt(strength)) c else oc;
        const r = coarse.compare(a, b);
        if (r != .eq and fine.compare(a, b) != r) return error.CoarseDifferenceLost;
    }

    // sort keys
    var keys: [3][]u8 = undefined;
    var made: usize = 0;
    defer for (keys[0..made]) |k| gpa.free(k);
    for (strs, &keys) |s, *k| {
        k.* = try c.sortKeyAlloc(gpa, s);
        made += 1;
    }
    var fixed: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&fixed);
    if (c.sortKey(&w, a)) |_| {
        if (!std.mem.eql(u8, w.buffered(), keys[0])) return error.SortKeyAllocDiffers;
    } else |_| {}
    if (orderOf(std.mem.order(u8, keys[0], keys[1])) != orderOf(ab)) return error.SortKeyOrder;
    if (orderOf(std.mem.order(u8, keys[1], keys[2])) != orderOf(bd)) return error.SortKeyOrder;
    if (orderOf(std.mem.order(u8, keys[0], keys[2])) != orderOf(ad)) return error.SortKeyOrder;

    // the fast path for Latin text answers as the full path where it answers, and writes the
    // full path's sort keys (`test_hooks`)
    for ([_][2][]const u8{ .{ a, b }, .{ b, d }, .{ a, d } }) |p| {
        const steps = collate.test_hooks.prim_steps;
        if (collate.test_hooks.latinCompare(c, p[0], p[1])) |fast| {
            if (fast != collate.test_hooks.compareFull(c, p[0], p[1])) return error.FastLatinDiffers;
            mark(.fast_latin);
            // characters weighed by their primary words (`LatinIter.primaryStep`)
            if (collate.test_hooks.prim_steps != steps) mark(.fast_latin_words);
        }
    }
    // the full path's shortcut for a character alone in its segment (`Iter.alone`) against the
    // NFD queue and the lookups
    {
        const was = collate.test_hooks.alone_steps;
        const with = collate.test_hooks.compareFull(c, a, b);
        const stepped = collate.test_hooks.alone_steps != was;
        collate.test_hooks.no_alone = true;
        defer collate.test_hooks.no_alone = false;
        if (with != collate.test_hooks.compareFull(c, a, b)) return error.AloneDiffers;
        for (strs, keys) |s, k| {
            const without = try collate.test_hooks.sortKeyFull(c, gpa, s);
            defer gpa.free(without);
            if (!std.mem.eql(u8, without, k)) return error.AloneKeyDiffers;
        }
        if (stepped) mark(.full_alone);
    }
    for (strs, keys) |s, k| {
        const full = try collate.test_hooks.sortKeyFull(c, gpa, s);
        defer gpa.free(full);
        if (!std.mem.eql(u8, full, k)) return error.FastLatinKeyDiffers;
        // the full path's single walk against a walk per level
        const per = try collate.test_hooks.sortKeyPerLevel(c, gpa, s);
        defer gpa.free(per);
        if (!std.mem.eql(u8, full, per)) return error.OneWalkKeyDiffers;
        if (s.len > 0 and c.options.backwards == false) mark(.key_one_walk); // no backwards: one walk
    }

    // the common-prefix skip of `compare` against the sort keys, which never skip: d ++ a against
    // d ++ b, and d ++ a against d ++ a ++ b
    {
        var xa: [120]u8 = undefined;
        var xb: [120]u8 = undefined;
        var xab: [120]u8 = undefined;
        const pa = concat(&xa, &.{ d, a });
        const pb = concat(&xb, &.{ d, b });
        const pab = concat(&xab, &.{ d, a, b });
        const kpa = try c.sortKeyAlloc(gpa, pa);
        defer gpa.free(kpa);
        const kpb = try c.sortKeyAlloc(gpa, pb);
        defer gpa.free(kpb);
        const kpab = try c.sortKeyAlloc(gpa, pab);
        defer gpa.free(kpab);
        if (orderOf(std.mem.order(u8, kpa, kpb)) != orderOf(c.compare(pa, pb))) return error.PrefixSkipOrder;
        if (orderOf(std.mem.order(u8, kpb, kpa)) != orderOf(c.compare(pb, pa))) return error.PrefixSkipOrder;
        if (orderOf(std.mem.order(u8, kpa, kpab)) != orderOf(c.compare(pa, pab))) return error.PrefixSkipOrder;
        // the fast path after the cut
        for ([_][2][]const u8{ .{ pa, pb }, .{ pa, pab } }) |p| {
            if (collate.test_hooks.latinCompare(c, p[0], p[1])) |fast| {
                if (fast != collate.test_hooks.compareFull(c, p[0], p[1])) return error.FastLatinDiffers;
                if (d.len > 0) mark(.fast_latin_cut);
            }
        }
        if (d.len > 0 and a.len > 0 and b.len > 0) mark(.common_prefix);
    }

    // ill-formed UTF-8 is U+FFFD per maximal subpart
    for (strs) |s| {
        var sb: [160]u8 = undefined;
        const clean = sanitize(s, &sb) orelse continue;
        if (!std.unicode.utf8ValidateSlice(s)) mark(.invalid_utf8);
        if (c.compare(s, clean) != .eq) return error.IllFormedNotReplacement;
    }

    // leading zeros, before a string that starts with a number
    if (numeric and strength != .identical and a.len > 0 and std.ascii.isDigit(a[0])) {
        var zb: [64]u8 = undefined;
        const zeros = 1 + src.index(20);
        @memset(zb[0..zeros], '0');
        @memcpy(zb[zeros..][0..a.len], a);
        if (c.compare(a, zb[0 .. zeros + a.len]) != .eq) return error.LeadingZerosCount;
        mark(.leading_zeros);
    }

    // ASCII case is no primary difference
    for (case_safe_locales) |l| if (std.mem.eql(u8, l, locale_name)) {
        var up: [40]u8 = undefined;
        var ascii = true;
        for (a) |ch| ascii = ascii and std.ascii.isAlphabetic(ch);
        if (ascii and a.len > 0) {
            for (a, 0..) |ch, i| up[i] = std.ascii.toUpper(ch);
            var po = opts;
            po.strength = .primary;
            po.case_level = false;
            const p = c.withOptions(po);
            if (p.compare(a, up[0..a.len]) != .eq) return error.CaseIsAPrimaryDifference;
            mark(.case_property);
        }
    };
}

fn fuzzCompareSmith(_: void, smith: *testing.Smith) !void {
    try fuzzCompare(testing.Smith, smith, testing.allocator);
}

test "fuzz: compare is a total preorder, keys agree, ill-formed input is U+FFFD" {
    try testing.fuzz({}, fuzzCompareSmith, .{});
}

test "fuzz driver: COLLATE_FUZZ" {
    try fuzz_driver.run(fuzzCompare, .{ .prefix = "COLLATE_FUZZ", .name = "collate-compare" });
}

test "fuzz harness: 500 seeds reach every label" {
    counts = @splat(0);
    for (0..1500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzCompare(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("collate-compare seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit in 1500 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
