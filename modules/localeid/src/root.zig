// SPDX-License-Identifier: MIT

//! localeid — locale names as BCP 47 or POSIX spell them, in one canonical form, and the CLDR
//! fallback chain a module walks against its own locale table.
//!
//!     var fb: localeid.Fallback = .init("cs_CZ.UTF-8@euro", '_', &localeid.parents.main);
//!     while (fb.next()) |name| { // "cs_CZ", "cs"
//!         if (myTable(name)) |row| break row;
//!     }
//!
//! `es-MX-u-nu-latn` walks `es_MX`, `es_419` (CLDR parentLocales), `es`; `az_Arab_IR` walks
//! `az_Arab_IR`, `az_Arab` and stops (its parent is `root`, not the Latin-script `az`). The
//! module carries no locale data of its own beyond the parent lists: which names exist is the
//! caller's table. Extensions (`-u-`, `-t-`, `-x-`) are cut; a caller that reads `-u-`
//! keywords (`collate`) reads them from the original name.

const std = @import("std");

pub const meta = .{
    .doc = "Locale names: BCP 47 and POSIX (`cs_CZ.UTF-8@euro`) to one canonical tag, and the CLDR 49 fallback chain (shorter names, parentLocales main and collations) a module walks against its own table; no allocation.",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "ICU4X icu_locale_core + LocaleFallbacker, Babel Locale.parse",
    .deps = .{},
};

/// CLDR parentLocales (release `parents.cldr_version`): `main` for the data of most components
/// (dates, numbers), `collations` for collation. Plurals and segmentation take the shorter names
/// only: pass `&.{}`.
pub const parents = @import("cldr_parents.zig");

/// The longest canonical tag kept; subtags past it are dropped.
pub const max_len = 64;

/// Parent steps after which `Fallback` gives up (CLDR chains are at most 3 long).
pub const max_hops = 16;

/// `cs_CZ.UTF-8@euro` → `cs-CZ`; `SR-latn-rs` → `sr-Latn-RS`; `en_us_posix` → `en-US-POSIX`
/// (with `sep` `-`). A POSIX codeset or modifier (`.`…, `@`…) is cut, `-` and `_` both separate,
/// a singleton (`u`, `t`, `x`) ends the tag, empty subtags are skipped. Case: the language lower,
/// a four-letter script title, a region (two letters or three digits) and a variant (five or more)
/// upper, as CLDR spells them. Subtags that would not fit `buf` are dropped.
pub fn canonical(name: []const u8, buf: *[max_len]u8, sep: u8) []const u8 {
    const end = std.mem.findAny(u8, name, ".@") orelse name.len;
    var n: usize = 0;
    var it = std.mem.tokenizeAny(u8, name[0..end], "-_");
    var first = true;
    while (it.next()) |sub| {
        if (sub.len == 1) break; // a singleton starts an extension
        if (n + sub.len + 1 > buf.len) break;
        if (!first) {
            buf[n] = sep;
            n += 1;
        }
        for (sub, 0..) |ch, i| {
            buf[n + i] = if (!first and sub.len == 4 and i == 0)
                std.ascii.toUpper(ch)
            else if (!first and sub.len == 2) // a region; a three-digit one has no case
                std.ascii.toUpper(ch)
            else if (!first and sub.len >= 5)
                std.ascii.toUpper(ch)
            else
                std.ascii.toLower(ch);
        }
        n += sub.len;
        first = false;
    }
    return buf[0..n];
}

/// Two tags equal ASCII case-insensitively, `-` the same as `_`.
pub fn eql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| if (foldByte(x) != foldByte(y)) return false;
    return true;
}

fn foldByte(c: u8) u8 {
    return if (c == '-') '_' else std.ascii.toLower(c);
}

/// The parent `list` gives `tag` (`eql`), or null.
pub fn parentOf(list: []const [2][]const u8, tag: []const u8) ?[]const u8 {
    for (list) |p| if (eql(p[0], tag)) return p[1];
    return null;
}

/// The names to try for one locale, most specific first: the canonical tag, then each step
/// either its parent from the list (a parent `root` ends the chain) or the tag without its last
/// subtag. Returned slices point into the `Fallback`: keep it in place while one is used.
pub const Fallback = struct {
    buf: [max_len]u8,
    len: usize,
    sep: u8,
    list: []const [2][]const u8,
    started: bool = false,
    hops: usize = 0,

    pub fn init(name: []const u8, sep: u8, list: []const [2][]const u8) Fallback {
        var f: Fallback = .{ .buf = undefined, .len = 0, .sep = sep, .list = list };
        f.len = canonical(name, &f.buf, sep).len;
        return f;
    }

    pub fn next(self: *Fallback) ?[]const u8 {
        if (!self.started) {
            self.started = true;
            return if (self.len > 0) self.buf[0..self.len] else null;
        }
        self.hops += 1;
        if (self.hops > max_hops) return self.stop();
        const cur = self.buf[0..self.len];
        if (parentOf(self.list, cur)) |p| {
            if (eql(p, "root") or p.len > max_len) return self.stop();
            for (p, 0..) |c, i| self.buf[i] = if (c == '-' or c == '_') self.sep else c;
            self.len = p.len;
            return self.buf[0..self.len];
        }
        const cut = std.mem.findScalarLast(u8, cur, self.sep) orelse return self.stop();
        self.len = cut;
        return self.buf[0..cut];
    }

    fn stop(self: *Fallback) ?[]const u8 {
        self.len = 0;
        return null;
    }
};

const testing = std.testing;

fn expectChain(name: []const u8, sep: u8, list: []const [2][]const u8, want: []const []const u8) !void {
    var fb: Fallback = .init(name, sep, list);
    for (want) |w| try testing.expectEqualStrings(w, fb.next() orelse return error.ChainTooShort);
    try testing.expectEqual(@as(?[]const u8, null), fb.next());
    try testing.expectEqual(@as(?[]const u8, null), fb.next());
}

test "canonical: POSIX and BCP 47 spellings" {
    var buf: [max_len]u8 = undefined;
    const cases = [_][3][]const u8{
        .{ "cs_CZ.UTF-8@euro", "-", "cs-CZ" },
        .{ "SR-latn-rs", "-", "sr-Latn-RS" },
        .{ "en_us_posix", "_", "en_US_POSIX" },
        .{ "es-419", "_", "es_419" },
        .{ "de-AT-u-co-phonebk", "-", "de-AT" },
        .{ "x-private", "-", "" },
        .{ "__cs--CZ__", "-", "cs-CZ" },
        .{ "", "-", "" },
        .{ "de@euro", "_", "de" },
        .{ "zh-hant-tw", "_", "zh_Hant_TW" },
        .{ "ZH-HANT-tw", "_", "zh_Hant_TW" },
        .{ "yue-123", "-", "yue-123" },
        .{ "ca-ES-valencia", "-", "ca-ES-VALENCIA" },
    };
    for (cases) |c| try testing.expectEqualStrings(c[2], canonical(c[0], &buf, c[1][0]));
}

test "eql: case and separator do not matter, length does" {
    try testing.expect(eql("EN_us", "en-US"));
    try testing.expect(eql("zh_Hant", "ZH-hANT"));
    try testing.expect(!eql("en_US", "en_GB"));
    try testing.expect(!eql("en", "en_"));
}

test "canonical: subtags past max_len are dropped whole" {
    var buf: [max_len]u8 = undefined;
    const long = "en-abcdefgh-abcdefgh-abcdefgh-abcdefgh-abcdefgh-abcdefgh-abcdefgh-abcdefgh-";
    const got = canonical(long, &buf, '-');
    try testing.expect(got.len <= max_len);
    try testing.expectEqualStrings("en-ABCDEFGH-ABCDEFGH-ABCDEFGH-ABCDEFGH-ABCDEFGH-ABCDEFGH", got);
}

test "Fallback: shorter names, CLDR main parents, root ends" {
    try expectChain("cs_CZ.UTF-8", '_', &parents.main, &.{ "cs_CZ", "cs" });
    try expectChain("es-MX-u-nu-latn", '_', &parents.main, &.{ "es_MX", "es_419", "es" });
    try expectChain("en-IN", '-', &parents.main, &.{ "en-IN", "en-001", "en" });
    try expectChain("pt_AO", '_', &parents.main, &.{ "pt_AO", "pt_PT", "pt" });
    try expectChain("az_Arab_IR", '_', &parents.main, &.{ "az_Arab_IR", "az_Arab" });
    try expectChain("nb", '_', &parents.main, &.{ "nb", "no" });
    // CLDR 49: more of the English of Europe, and `ht` no longer under `fr_HT`.
    try expectChain("en_CZ", '_', &parents.main, &.{ "en_CZ", "en_150", "en_001", "en" });
    try expectChain("ht", '_', &parents.main, &.{"ht"});
    try expectChain("suz_Sunu", '_', &parents.main, &.{"suz_Sunu"});
    try expectChain("", '_', &parents.main, &.{});
}

test "Fallback: no parents (plurals) and the collations list" {
    try expectChain("pt_AO", '_', &.{}, &.{ "pt_AO", "pt" });
    try expectChain("yue", '-', &parents.collations, &.{ "yue", "zh-Hant", "zh" });
    try expectChain("yue_Hans_CN", '_', &parents.collations, &.{ "yue_Hans_CN", "zh_Hans", "zh" });
}

test "Fallback: a cycle in a caller's list stops after max_hops" {
    const loop = [_][2][]const u8{ .{ "aa", "bb" }, .{ "bb", "aa" } };
    var fb: Fallback = .init("aa", '_', &loop);
    var n: usize = 0;
    while (fb.next()) |_| n += 1;
    try testing.expectEqual(max_hops + 1, n);
}

test "parent lists: sorted, no child twice, every name canonical" {
    inline for (.{ parents.main, parents.collations }) |list| {
        var buf: [max_len]u8 = undefined;
        for (list, 0..) |p, i| {
            if (i > 0) try testing.expect(std.ascii.lessThanIgnoreCase(list[i - 1][0], p[0]));
            try testing.expectEqualStrings(p[0], canonical(p[0], &buf, '_'));
            if (!eql(p[1], "root")) try testing.expectEqualStrings(p[1], canonical(p[1], &buf, '_'));
        }
    }
    try testing.expectEqual(@as(usize, 198), parents.main.len);
    try testing.expectEqual(@as(usize, 5), parents.collations.len);
}

test {
    _ = @import("fuzz_test.zig");
}
