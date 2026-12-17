// SPDX-License-Identifier: MIT

//! Accent- and case-insensitive substring search that answers in the
//! original text's bytes: where `casefold(unaccent(needle))` occurs in
//! `casefold(unaccent(haystack))`, given as the byte range of the haystack
//! it came from. What a search box needs to highlight what PostgreSQL's
//! `unaccent(x) ILIKE unaccent('%needle%')` (or a client-side fold of both
//! sides) found: folding the haystack first loses the offsets.
//!
//! The haystack is folded one code point at a time (`unaccent`, then full
//! `casefold`), so a match starts and ends on code point boundaries; it
//! starts on a code point whose fold is not empty and takes in the
//! nonspacing marks that follow its last code point (they fold to nothing),
//! so `Cafe\u{301}` matched by `cafe` is highlighted whole. A needle that
//! starts or ends inside one code point's fold takes that code point (`s`
//! in `ß`, which folds to `ss`; `se` in `Straße` is `ße`, `eu` in `Œuvre` is
//! `Œu`), as a LIKE over the folded text finds it. Ill-formed
//! bytes compare as themselves. Per code point folding differs from folding
//! the whole string only where NFC composes two code points that are not a
//! base and a nonspacing mark (Hangul jamo, some Indic vowel signs).
//!
//! ICU's `usearch` at primary strength is the full-blown relative (collation
//! elements, locale tailoring, grapheme-aligned matches); Go's
//! `x/text/search` likewise. This is the plain fold, PostgreSQL's rule.

const std = @import("std");
const utf8 = @import("utf8.zig");
const case = @import("case.zig");
const unaccent_mod = @import("unaccent.zig");

/// A byte range of the haystack: `haystack[start..end]`.
pub const Match = struct { start: usize, end: usize };

/// A needle folded once, for any number of `findFolded` calls.
pub const FoldedNeedle = struct {
    /// Longest folded needle, in bytes.
    pub const capacity = 256;

    buf: [capacity]u8 = undefined,
    len: usize = 0,

    /// `casefold(unaccent(needle))`, code point by code point.
    /// `error.TooLarge` when the fold is longer than `capacity`.
    pub fn init(needle: []const u8) error{TooLarge}!FoldedNeedle {
        var n: FoldedNeedle = .{};
        var i: usize = 0;
        var fb: [fold_max]u8 = undefined;
        while (i < needle.len) {
            const st = utf8.step(needle, i);
            const f = foldOne(needle[i..][0..st.len], st, &fb);
            if (n.len + f.len > capacity) return error.TooLarge;
            @memcpy(n.buf[n.len..][0..f.len], f);
            n.len += f.len;
            i += st.len;
        }
        return n;
    }

    pub fn slice(n: *const FoldedNeedle) []const u8 {
        return n.buf[0..n.len];
    }
};

/// The first match of `needle` in `haystack` at or after byte `from`
/// (a code point boundary), or null; an empty needle matches nothing.
pub fn findFolded(haystack: []const u8, needle: *const FoldedNeedle, from: usize) ?Match {
    const nd = needle.slice();
    if (nd.len == 0) return null;
    var fb: [fold_max]u8 = undefined;
    var first_fb: [fold_max]u8 = undefined;
    var start = from;
    while (start < haystack.len) {
        const first = utf8.step(haystack, start);
        defer start += first.len;
        // A match does not start on a mark (its fold is empty), but it may
        // start at any code point of a longer fold: `se` in `ße` (`sse`).
        // Never inside one: U+0080's fold `C2 80` does not hold a lone `80`.
        const first_fold = foldOne(haystack[start..][0..first.len], first, &first_fb);
        for (0..first_fold.len) |skip| {
            if (skip > 0 and first_fold[skip] & 0xC0 == 0x80) continue;
            if (matchFrom(haystack, start, first_fold[skip..], first.len, nd, &fb)) |end|
                return .{ .start = start, .end = end };
        }
    }
    return null;
}

/// Whether `nd` matches the folded haystack from `head` (the rest of the
/// fold of the code point at `start`, `head_len` bytes long in the
/// haystack) onwards; the end of the range, marks after it taken in.
fn matchFrom(haystack: []const u8, start: usize, head: []const u8, head_len: usize, nd: []const u8, fb: *[fold_max]u8) ?usize {
    const m0 = @min(head.len, nd.len);
    if (!std.mem.eql(u8, head[0..m0], nd[0..m0])) return null;
    var k = m0;
    var j = start + head_len;
    while (k < nd.len) {
        if (j >= haystack.len) return null;
        const st = utf8.step(haystack, j);
        const f = foldOne(haystack[j..][0..st.len], st, fb);
        const m = @min(f.len, nd.len - k);
        if (!std.mem.eql(u8, f[0..m], nd[k..][0..m])) return null;
        k += m;
        j += st.len;
    }
    // take in the marks that fold to nothing after the last code point
    while (j < haystack.len) {
        const st = utf8.step(haystack, j);
        if (foldOne(haystack[j..][0..st.len], st, fb).len != 0) break;
        j += st.len;
    }
    return j;
}

/// Longest fold of one code point: unaccent gives at most 3 ASCII letters
/// (an expansion is never longer than its source) or the code point itself
/// after NFC; casefold of that is at most 3 code points per code point.
const fold_max = 64;

/// `casefold(unaccent(cp))` into `out`; the bytes themselves when ill-formed.
/// The fallback for a step that runs out of room never fires: the test
/// "foldOne: every code point folds within its buffers" walks all of them.
fn foldOne(bytes: []const u8, st: utf8.Step, out: *[fold_max]u8) []const u8 {
    return foldChecked(bytes, st, out) catch bytes;
}

fn foldChecked(bytes: []const u8, st: utf8.Step, out: *[fold_max]u8) ![]const u8 {
    if (!st.valid) return bytes;
    if (st.cp < 0x80) {
        out[0] = std.ascii.toLower(@intCast(st.cp));
        return out[0..1];
    }
    var scratch: [1024]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    var mid_buf: [fold_max]u8 = undefined;
    var mid: std.Io.Writer = .fixed(&mid_buf);
    try unaccent_mod.unaccentTo(fba.allocator(), &mid, bytes, .{});
    var w: std.Io.Writer = .fixed(out);
    try case.casefoldTo(&w, mid.buffered(), .{});
    return w.buffered();
}

test "foldOne: every code point folds within its buffers" {
    var out: [fold_max]u8 = undefined;
    var enc: [4]u8 = undefined;
    var cp: u21 = 0x80;
    while (cp <= 0x10FFFF) : (cp += 1) {
        if (cp >= 0xD800 and cp <= 0xDFFF) continue;
        const n = std.unicode.utf8Encode(cp, &enc) catch unreachable;
        const st = utf8.step(enc[0..n], 0);
        try std.testing.expect(st.valid and st.len == n);
        _ = foldChecked(enc[0..n], st, &out) catch |e| {
            std.debug.print("U+{X:0>4}: {t}\n", .{ cp, e });
            return e;
        };
    }
}

fn expectMatch(haystack: []const u8, needle: []const u8, want: ?[]const u8) !void {
    const n = try FoldedNeedle.init(needle);
    const got = findFolded(haystack, &n, 0);
    if (want) |w| {
        const m = got orelse return error.TestExpectedMatch;
        try std.testing.expectEqualStrings(w, haystack[m.start..m.end]);
    } else try std.testing.expectEqual(@as(?Match, null), got);
}

test "findFolded: accents and case, the range in the original bytes" {
    try expectMatch("Žluťoučký kůň", "kun", "kůň");
    try expectMatch("ŽLUŤOUČKÝ KŮŇ", "zlut", "ŽLUŤ");
    try expectMatch("Most Technik a.s.", "TECH", "Tech");
    try expectMatch("Řezný kotouč 125 mm", "rezny", "Řezný");
    try expectMatch("Lodz", "Łódź", "Lodz");
    try expectMatch("Most tisk", "most technik", null);
    try expectMatch("abc", "", null);
    try expectMatch("", "a", null);
}

test "findFolded: decomposed marks join the match, never start it" {
    try expectMatch("Cafe\u{301} noir", "cafe", "Cafe\u{301}");
    try expectMatch("Cafe\u{301}", "café", "Cafe\u{301}");
    // the needle's own mark folds away
    try expectMatch("e", "\u{301}e", "e");
    // a needle of only marks folds to nothing: no match
    try expectMatch("e\u{301}", "\u{301}", null);
}

test "findFolded: expansions, from, ill-formed bytes" {
    try expectMatch("Straße", "strasse", "Straße");
    try expectMatch("Straße", "ss", "ß");
    try expectMatch("Straße", "s", "S");
    try expectMatch("Œuvre", "oeu", "Œu");
    // a match may start inside a code point's fold, as LIKE over the folded text finds it
    try expectMatch("Straße", "se", "ße");
    try expectMatch("Straße", "sse", "ße");
    try expectMatch("STRASSE", "se", "SE");
    try expectMatch("Œuvre", "eu", "Œu");
    try expectMatch("Œuvre", "e", "Œ");
    try expectMatch("ﬁle", "ile", "ﬁle");
    try expectMatch("aßb", "sb", "ßb");
    try expectMatch("aßb", "ssb", "ßb");
    try expectMatch("aßb", "sss", null);
    // the last fold byte of a code point whose fold has a lead byte after its first (U+0587 folds to U+0565 U+0582)
    try expectMatch("\u{587}", "\u{582}", "\u{587}");
    try expectMatch("x\u{587}y", "\u{565}\u{582}y", "\u{587}y");
    // a needle that ends inside a later code point's fold takes that code point
    try expectMatch("Straße", "stras", "Straß");
    // an ill-formed byte that is a continuation byte compares as itself, also as the first byte of a match
    try expectMatch("a\x80b", "\x80b", "\x80b");
    try expectMatch("a\x80b", "\x80", "\x80");
    const n = try FoldedNeedle.init("ab");
    const h = "AB xx ab";
    const m1 = findFolded(h, &n, 0).?;
    try std.testing.expectEqual(@as(usize, 0), m1.start);
    const m2 = findFolded(h, &n, m1.end).?;
    try std.testing.expectEqual(@as(usize, 6), m2.start);
    try std.testing.expectEqual(@as(?Match, null), findFolded(h, &n, m2.end));
    try expectMatch("a\xffb", "\xffb", "\xffb");
    try expectMatch("\xc3", "a", null);
}

test "findFolded: marks inside a match fold away, a match never starts on one, partial matches are refused" {
    // a mark between two letters of the match folds to nothing (LIKE over the folded text)
    try expectMatch("e\u{301}x", "ex", "e\u{301}x");
    try expectMatch("xe\u{301}\u{302}y", "ey", "e\u{301}\u{302}y");
    // a match never starts on a mark: the start is the next letter
    try expectMatch("\u{301}e", "e", "e");
    // the haystack ends inside the needle
    try expectMatch("ab", "abc", null);
    try expectMatch("a", "ab", null);
    // U+0080 is a well-formed code point; a lone 0x80 byte is ill-formed and compares as itself
    try expectMatch("\u{80}", "\x80", null);
    try expectMatch("\u{80}x", "\u{80}x", "\u{80}x");
    // from at the end of the haystack finds nothing
    const n = try FoldedNeedle.init("a");
    try std.testing.expectEqual(@as(?Match, null), findFolded("aa", &n, 2));
}

test "FoldedNeedle: capacity" {
    const long: [FoldedNeedle.capacity]u8 = @splat('x');
    _ = try FoldedNeedle.init(&long);
    try std.testing.expectError(error.TooLarge, FoldedNeedle.init(long ++ "x"));
    // ß doubles: half the capacity of ß is exactly full
    var sz: [FoldedNeedle.capacity + 2]u8 = undefined;
    var i: usize = 0;
    while (i < sz.len) : (i += 2) @memcpy(sz[i..][0..2], "ß");
    _ = try FoldedNeedle.init(sz[0..FoldedNeedle.capacity]);
    try std.testing.expectError(error.TooLarge, FoldedNeedle.init(&sz));
}

test "findFolded agrees with a find in the whole-string fold (random strings)" {
    const a = std.testing.allocator;
    const unitext_unaccent = unaccent_mod.unaccent;
    // expansions (ß → ss, Œ → oe, ﬁ → fi) put matches that start or end inside one code point's fold
    const pieces = [_][]const u8{ "a", "A", "b", "e", "E", "á", "Á", "č", "Č", "ł", "\u{301}", "\u{30C}", " ", "x", "s", "S", "ß", "o", "Œ", "œ", "f", "i", "ﬁ" };
    var prng = std.Random.DefaultPrng.init(0x5ea7c4);
    const r = prng.random();
    var hb: [64]u8 = undefined;
    var nb: [16]u8 = undefined;
    for (0..20000) |_| {
        var hl: usize = 0;
        for (0..r.uintLessThan(usize, 10)) |_| {
            const p = pieces[r.uintLessThan(usize, pieces.len)];
            @memcpy(hb[hl..][0..p.len], p);
            hl += p.len;
        }
        var nl: usize = 0;
        for (0..1 + r.uintLessThan(usize, 3)) |_| {
            const p = pieces[r.uintLessThan(usize, pieces.len)];
            @memcpy(nb[nl..][0..p.len], p);
            nl += p.len;
        }
        const h = hb[0..hl];
        const nd = nb[0..nl];
        const hu = try unitext_unaccent(a, h, .{});
        defer a.free(hu);
        const hf = try case.casefold(a, hu, .{});
        defer a.free(hf);
        const nu = try unitext_unaccent(a, nd, .{});
        defer a.free(nu);
        const nf = try case.casefold(a, nu, .{});
        defer a.free(nf);
        const n = try FoldedNeedle.init(nd);
        try std.testing.expectEqualStrings(nf, n.slice());
        const want = nf.len > 0 and std.mem.find(u8, hf, nf) != null;
        const got = findFolded(h, &n, 0);
        try std.testing.expectEqual(want, got != null);
        if (got) |m| {
            // the range folds to text that holds the needle
            const ru = try unitext_unaccent(a, h[m.start..m.end], .{});
            defer a.free(ru);
            const rf = try case.casefold(a, ru, .{});
            defer a.free(rf);
            try std.testing.expect(std.mem.find(u8, rf, nf) != null);
        }
    }
}
