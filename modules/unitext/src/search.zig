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
//! `Œu`), as a LIKE over the folded text finds it. An ill-formed byte
//! matches only the same ill-formed byte, not a byte of a valid sequence
//! (`\xD0` does not match the start of `ж`, `D0 B6`). Per code point
//! folding differs from folding the whole string only where NFC composes
//! two code points that are not a base and a nonspacing mark (Hangul jamo,
//! some Indic vowel signs).
//!
//! ICU's `usearch` at primary strength is the full-blown relative (collation
//! elements, locale tailoring, grapheme-aligned matches); Go's
//! `x/text/search` likewise. This is the plain fold, PostgreSQL's rule.

const std = @import("std");
const utf8 = @import("utf8.zig");
const case = @import("case.zig");
const unaccent_mod = @import("unaccent.zig");
const ucd = @import("ucd.zig");
const t = @import("tables.zig");

/// A byte range of the haystack: `haystack[start..end]`.
pub const Match = struct { start: usize, end: usize };

/// A needle folded once, for any number of `findFolded` calls.
pub const FoldedNeedle = struct {
    /// Longest folded needle, in bytes.
    pub const capacity = 256;

    buf: [capacity]u8 = undefined,
    len: usize = 0,
    /// Which bytes of `buf` are ill-formed input kept as itself: such a byte
    /// matches only the same ill-formed byte, never a byte of a valid sequence.
    ill: std.StaticBitSet(capacity) = .empty,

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
            if (!st.valid) n.ill.setRangeValue(.{ .start = n.len, .end = n.len + f.len }, true);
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
/// Each code point of the haystack is folded once: the folded bytes pass
/// through a ring as long as the needle plus one fold.
pub fn findFolded(haystack: []const u8, needle: *const FoldedNeedle, from: usize) ?Match {
    const nd = needle.slice();
    if (nd.len == 0) return null;
    var w: Window = .{};
    var pos = from; // the next code point to fold
    var p: usize = 0; // the candidate start, counted in folded bytes
    while (true) {
        while (w.len - p < nd.len) {
            if (pos >= haystack.len) return null;
            pos = w.push(haystack, pos);
        }
        // A match may start at any byte of a fold (`se` in `ße`, `sse`), but
        // never inside a UTF-8 sequence: a valid needle starts on a lead
        // byte, and an ill-formed needle byte matches only ill-formed input.
        if (w.matches(p, needle)) {
            const last = (p + nd.len - 1) & Window.mask;
            return .{ .start = w.src_start[p & Window.mask], .end = marksAfter(haystack, w.src_end[last]) };
        }
        p += 1;
    }
}

/// Folded haystack bytes in a ring, each with the code point it came from;
/// byte `i` of the folded haystack sits at `i & mask`. The search holds at
/// most a needle less one byte plus one fold (256 + 64), within `cap`.
const Window = struct {
    const cap = 2 * FoldedNeedle.capacity;
    const mask = cap - 1;
    comptime {
        std.debug.assert(cap & mask == 0 and cap >= FoldedNeedle.capacity + fold_max);
    }

    bytes: [cap]u8 = undefined,
    /// The code point's byte range in the haystack.
    src_start: [cap]usize = undefined,
    src_end: [cap]usize = undefined,
    /// Ill-formed input kept as itself.
    ill: [cap]bool = undefined,
    /// Folded bytes pushed so far.
    len: usize = 0,

    /// Folds the code point at `pos`, appends its fold; the next position.
    fn push(w: *Window, haystack: []const u8, pos: usize) usize {
        var fb: [fold_max]u8 = undefined;
        const st = utf8.step(haystack, pos);
        const f = foldOne(haystack[pos..][0..st.len], st, &fb);
        for (f, 0..) |b, k| {
            const i = (w.len + k) & mask;
            w.bytes[i] = b;
            w.src_start[i] = pos;
            w.src_end[i] = pos + st.len;
            w.ill[i] = !st.valid;
        }
        w.len += f.len;
        return pos + st.len;
    }

    fn matches(w: *const Window, p: usize, needle: *const FoldedNeedle) bool {
        for (needle.slice(), 0..) |c, i| {
            const j = (p + i) & mask;
            if (w.bytes[j] != c or w.ill[j] != needle.ill.isSet(i)) return false;
        }
        return true;
    }
};

/// `j` moved past the marks that fold to nothing after the last code point.
fn marksAfter(haystack: []const u8, j0: usize) usize {
    var fb: [fold_max]u8 = undefined;
    var j = j0;
    while (j < haystack.len) {
        const st = utf8.step(haystack, j);
        if (foldOne(haystack[j..][0..st.len], st, &fb).len != 0) break;
        j += st.len;
    }
    return j;
}

/// Longest fold of one code point: unaccent gives at most 3 ASCII letters
/// (an expansion is never longer than its source) or the code point itself
/// after NFC; casefold of that is at most 3 code points per code point.
const fold_max = 64;

/// `casefold(unaccent(cp))` into `out`; the bytes themselves when ill-formed.
/// ASCII is lowercased in place; U+0080..U+07FF reads `flat_fold`; the rest
/// goes through `foldDirect`, and what that leaves undecided (an `unaccent`
/// whose NFC could compose two code points) through `foldSlow`, the
/// definition. The test "foldOne: every code point equals the definition"
/// walks all of them.
fn foldOne(bytes: []const u8, st: utf8.Step, out: *[fold_max]u8) []const u8 {
    if (!st.valid) return bytes;
    if (st.cp < 0x80) {
        out[0] = std.ascii.toLower(@intCast(st.cp));
        return out[0..1];
    }
    if (st.cp < flat_n) {
        const v = flat_fold[st.cp];
        if (v != flat_slow) {
            std.mem.writeInt(u32, out[0..4], v, .little);
            return out[0 .. 4 - @clz(v) / 8];
        }
    } else if (foldDirect(st.cp, out)) |n| return out[0..n];
    // The fallback for a step that runs out of room never fires: the same
    // test folds every code point through `foldSlow` without `catch`.
    return foldSlow(bytes, out) catch bytes;
}

/// The definition: `unaccentTo` then `casefoldTo` of the code point's bytes,
/// through fixed writers (~100 ns for a Czech letter).
fn foldSlow(bytes: []const u8, out: *[fold_max]u8) ![]const u8 {
    var scratch: [1024]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    var mid_buf: [fold_max]u8 = undefined;
    var mid: std.Io.Writer = .fixed(&mid_buf);
    try unaccent_mod.unaccentTo(fba.allocator(), &mid, bytes, .{});
    var w: std.Io.Writer = .fixed(out);
    try case.casefoldTo(&w, mid.buffered(), .{});
    return w.buffered();
}

/// Longest canonical decomposition of one code point in `t.decomp`, in code points.
const max_nfd = blk: {
    @setEvalBranchQuota(100_000);
    var m: usize = 1;
    for (t.decomp.vals) |r| m = @max(m, r.nfd_len);
    break :blk m;
};

comptime {
    @setEvalBranchQuota(10_000);
    // `foldDirect` keeps at most three ASCII letters per decomposed code point.
    for (t.unaccent_expansions) |e| if (e.len > 3) @compileError("an unaccent expansion is longer than 3");
}

/// Bit `cp >> 8` is set when an `unaccent_letters` or `unaccent_expansions`
/// entry lies in that block of 256 code points: outside them neither list
/// needs a search.
const unaccent_blocks = blk: {
    @setEvalBranchQuota(100_000);
    var b: std.StaticBitSet(0x1100) = .empty;
    for (t.unaccent_letters) |e| b.set(e.cp >> 8);
    for (t.unaccent_expansions) |e| b.set(e.cp >> 8);
    break :blk b;
};

/// `casefold(unaccent(cp))` of a well-formed code point at or above U+0080,
/// read from the tables `unaccent` and `casefold` use, into `out`; its
/// length, or null where `unaccent`'s closing NFC could compose two code
/// points (`foldSlow` decides those). For one code point `unaccent` is its
/// full canonical decomposition (already in canonical order), the filter
/// (drop Mn, map `unaccent_letters`, expand `unaccent_expansions`), then
/// NFC. When the filter changes nothing that is NFC(cp): the one code point
/// of a singleton decomposition (U+2126 OHM SIGN -> U+03A9, the CJK
/// compatibility ideographs), else cp itself when its NFC_QC is Yes. When it
/// changes something and leaves only ASCII (nothing composes into or out of
/// ASCII alone) or a single code point of the decomposition (which has none
/// of its own), NFC has nothing to do.
fn foldDirect(cp: u21, out: *[fold_max]u8) ?usize {
    // A Hangul syllable is not in the table, so it reads as its own
    // decomposition: its jamo (Lo, outside the unaccent lists) would pass
    // the filter unchanged and NFC would give the syllable back anyway.
    var dec: [max_nfd]u21 = undefined;
    var nd: usize = 1;
    const rec = ucd.look(t.decomp, cp);
    if (rec.nfd_len == 0) {
        dec[0] = cp;
    } else {
        for (t.decomp_pool[rec.nfd_off..][0..rec.nfd_len], dec[0..rec.nfd_len]) |d, *o| o.* = @intCast(d);
        nd = rec.nfd_len;
    }
    // What the filter keeps: ASCII bytes, or code points of the decomposition.
    var kept: [3 * max_nfd]u21 = undefined;
    var nk: usize = 0;
    var wide: usize = 0; // kept code points above ASCII
    var changed = false;
    for (dec[0..nd]) |c| {
        if (c < 0x80) {
            kept[nk] = c;
            nk += 1;
            continue;
        }
        if (ucd.category(c) == .Mn) {
            changed = true;
            continue;
        }
        if (unaccent_blocks.isSet(c >> 8)) {
            if (unaccent_mod.letterOf(c)) |a| {
                kept[nk] = a;
                nk += 1;
                changed = true;
                continue;
            }
            if (unaccent_mod.expansionOf(c)) |e| {
                for (e.ascii[0..e.len]) |a| {
                    kept[nk] = a;
                    nk += 1;
                }
                changed = true;
                continue;
            }
        }
        kept[nk] = c;
        nk += 1;
        wide += 1;
    }
    if (!changed) {
        // NFC of a decomposition of one code point is that code point; of
        // several, it is `cp` itself when its NFC_QC is Yes.
        if (nd > 1 and ucd.nfcQc(cp) != .yes) return null;
        kept[0] = if (nd == 1) dec[0] else cp;
        nk = 1;
    } else if (wide != 0 and nk > 1) return null;
    var o: usize = 0;
    for (kept[0..nk]) |c| {
        if (c < 0x80) {
            out[o] = std.ascii.toLower(@intCast(c));
            o += 1;
            continue;
        }
        var m: [3]u21 = undefined;
        for (m[0..case.foldFullCp(c, &m)]) |x| o += utf8.encode(x, out[o..][0..4]);
    }
    return o;
}

/// `foldDirect` of U+0000..U+07FF (every two-byte sequence: Latin-1, Latin
/// Extended-A/B, IPA, Greek, Cyrillic, Armenian, Hebrew, Arabic) computed at
/// compile time: the folded bytes little-endian in a `u32` (a fold byte is
/// never 0, so the length is the count of non-zero bytes), `flat_slow` where
/// `foldDirect` does not decide or the fold is longer than four bytes.
const flat_n = 0x800;
const flat_slow: u32 = 0xFFFF_FFFF; // 0xFF is never a UTF-8 byte
const flat_fold: [flat_n]u32 = blk: {
    @setEvalBranchQuota(10_000_000);
    var a: [flat_n]u32 = @splat(flat_slow);
    for (0x80..flat_n) |c| {
        var o: [fold_max]u8 = undefined;
        const n = foldDirect(@intCast(c), &o) orelse continue;
        if (n > 4) continue;
        var v: u32 = 0;
        for (o[0..n], 0..) |b, i| v |= @as(u32, b) << @intCast(8 * i);
        a[c] = v;
    }
    break :blk a;
};

test "foldOne: every code point equals the definition, within its buffers" {
    var want_buf: [fold_max]u8 = undefined;
    var got_buf: [fold_max]u8 = undefined;
    var direct_buf: [fold_max]u8 = undefined;
    var enc: [4]u8 = undefined;
    var undecided: usize = 0;
    var cp: u21 = 0x80;
    while (cp <= 0x10FFFF) : (cp += 1) {
        if (cp >= 0xD800 and cp <= 0xDFFF) continue;
        const n = std.unicode.utf8Encode(cp, &enc) catch unreachable;
        const st = utf8.step(enc[0..n], 0);
        try std.testing.expect(st.valid and st.len == n);
        const want = foldSlow(enc[0..n], &want_buf) catch |e| {
            std.debug.print("U+{X:0>4}: {t}\n", .{ cp, e });
            return e;
        };
        const got = foldOne(enc[0..n], st, &got_buf);
        if (!std.mem.eql(u8, want, got)) {
            std.debug.print("U+{X:0>4}: foldOne {x} != definition {x}\n", .{ cp, got, want });
            return error.TestUnexpectedResult;
        }
        if (foldDirect(cp, &direct_buf)) |d| {
            if (!std.mem.eql(u8, want, direct_buf[0..d])) {
                std.debug.print("U+{X:0>4}: foldDirect {x} != definition {x}\n", .{ cp, direct_buf[0..d], want });
                return error.TestUnexpectedResult;
            }
        } else undecided += 1;
    }
    // The undecided ones are those whose unaccent keeps a code point above
    // ASCII beside another one, or whose decomposition NFC does not give
    // back (composition exclusions without a nonspacing mark): a handful.
    if (undecided >= 100) {
        std.debug.print("foldDirect leaves {d} code points undecided\n", .{undecided});
        return error.TestUnexpectedResult;
    }
    // Every two-byte code point is decided by the flat table (Unicode 18.0);
    // `flat_slow` stays for tables where that would not hold.
    for (0x80..flat_n) |c| try std.testing.expect(flat_fold[c] != flat_slow);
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

test "findFolded: an ill-formed byte matches only the same ill-formed byte (review 2026-12-17)" {
    // `\xD0` alone is ill-formed; `Ж` folds to `ж`, `D0 B6` (no accent to strip)
    try expectMatch("Ж", "\xD0", null);
    try expectMatch("aЖ", "a\xD0", null);
    try expectMatch("Ж \xD0x", "\xD0", "\xD0");
    try expectMatch("Ж \xD0x", "\xD0X", "\xD0x");
    // a valid needle matches the same valid bytes, never ill-formed bytes that spell it apart
    try expectMatch("\xD0\xB6", "ж", "\xD0\xB6");
    try expectMatch("\xD0 \xB6", "ж", null);
    // an ill-formed byte at the start of a match after the ring has turned
    var h: [700]u8 = undefined;
    @memset(h[0..600], 'z');
    @memcpy(h[600..603], "\xD0zx");
    @memcpy(h[603..605], "Ж");
    @memset(h[605..], 'z');
    var long: [200]u8 = undefined;
    long[0] = 0xD0;
    @memset(long[1..], 'z');
    try expectMatch(&h, &long, null);
    try expectMatch(&h, "\xD0zx", "\xD0zx");
    try expectMatch("\xE0\xA0", "\xE0\xA0", "\xE0\xA0");
    // two different ill-formed bytes never match each other (both decode to
    // U+FFFD, which must not be what is compared)
    try expectMatch("a\x80b", "\xFFb", null);
    try expectMatch("\xC3x", "\xFFx", null);
    try expectMatch("\xC3x", "\xC3X", "\xC3x");
}

test "findFolded: a long haystack moves the window, offsets stay in the original bytes" {
    var h: [3000]u8 = undefined;
    var n: usize = 0;
    // 1000 × `Ž` (2 bytes), then `Řezný`, then `ß` × 200
    for (0..1000) |_| {
        @memcpy(h[n..][0..2], "Ž");
        n += 2;
    }
    const at = n;
    @memcpy(h[n..][0.."Řezný".len], "Řezný");
    n += "Řezný".len;
    for (0..200) |_| {
        @memcpy(h[n..][0..2], "ß");
        n += 2;
    }
    const hay = h[0..n];
    const r = try FoldedNeedle.init("zrezny");
    const m = findFolded(hay, &r, 0).?;
    try std.testing.expectEqual(at - 2, m.start);
    try std.testing.expectEqual(at + "Řezný".len, m.end);
    // a needle at full capacity across the ß run: 128 × ß folds to 256 bytes of `s`
    var full: FoldedNeedle = .{};
    @memset(full.buf[0..FoldedNeedle.capacity], 's');
    full.len = FoldedNeedle.capacity;
    const m2 = findFolded(hay, &full, 0).?;
    try std.testing.expectEqual(at + "Řezný".len, m2.start);
    try std.testing.expectEqual(at + "Řezný".len + 256, m2.end);
    // `from` past the start of the first match finds the one after it
    const m3 = findFolded(hay, &full, m2.start + 2).?;
    try std.testing.expectEqual(m2.start + 2, m3.start);
    // 201 ß: one too many
    full.buf[0] = 'z';
    try std.testing.expectEqual(@as(?Match, null), findFolded(hay, &full, at + 2));
    try std.testing.expectEqual(@as(?Match, null), findFolded(hay, &r, m.start + 2));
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
    var hb: [1024]u8 = undefined;
    var nb: [16]u8 = undefined;
    for (0..20000) |round| {
        var hl: usize = 0;
        // every tenth haystack is long enough to move the window
        for (0..r.uintLessThan(usize, if (round % 10 == 0) 300 else 10)) |_| {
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
