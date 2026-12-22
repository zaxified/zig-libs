// SPDX-License-Identifier: MIT

//! collate — language-sensitive string order: the Unicode Collation Algorithm (UTS #10) over
//! the CLDR root collation, with the CLDR tailorings ICU 76 applies, for 97 locales (Czech "ch" after "h",
//! "č" after "c"; Slovak, Polish, Hungarian, Spanish "ñ", the Nordic and Baltic orders; Russian,
//! Greek, Hebrew, Arabic, Hindi, Burmese … with their own script first; Danish uppercase first; French
//! Canadian accents …).
//!
//!     const c = try collate.Collator.init("cs-CZ", .{});
//!     c.compare("chata", "hrad") // .gt: in Czech "ch" is a letter after "h"
//!     std.mem.sort([]const u8, names, c, collate.Collator.lessThan);
//!
//!     // case- and accent-blind equality ("Zlín" == "zlin"):
//!     const blind = try collate.Collator.init("cs", .{ .strength = .primary });
//!
//! What ICU's `Collator` (and PostgreSQL's ICU collations, `ORDER BY name COLLATE "cs-CZ-x-icu"`)
//! answer, in pure Zig without the ICU data library. The data are CLDR 46 (`uca_version`
//! 16.0.0), the version ICU 76 ships, and the module's oracle compares it with ICU 76 through
//! PostgreSQL (`tools/interop.zig`); Unicode's CollationTest files check the root order.
//!
//! Strength: `.primary` compares base letters (a = á = A), `.secondary` adds accents,
//! `.tertiary` (the default) adds case and variants, `.quaternary` with `alternate = .shifted`
//! orders strings that differ only in punctuation, `.identical` breaks the last ties by code
//! points (NFD). `alternate = .shifted` makes spaces and punctuation ignorable at the first
//! three levels ("de luca" = "deluca" = "de-luca" at tertiary strength), ICU's
//! `UCOL_ALTERNATE_HANDLING = UCOL_SHIFTED`.
//!
//! `numeric = true` (or the name `cs-u-kn`) orders runs of digits by their value: "Faktura 2"
//! before "Faktura 10", ICU's `UCOL_NUMERIC_COLLATION`.
//!
//! ICU's other attributes: `max_variable` (`-u-kv`) sets which groups `.shifted` ignores (spaces
//! only, or up to symbols or currency signs); `case_level` (`-u-kc`) compares case on a level of
//! its own, so `.primary` with it tells "a" from "A" but not from "á"; `reorder` (`-u-kr`) is a
//! script order of the caller's own ("Grek Latn": Greek first).
//!
//! Collation variants: `-u-co-` (or ICU's `@collation=`) picks a locale's other collation type,
//! for the nine built in (`collationVariants`: de and de-AT `phonebk`, es, fi, sv and vi `trad`, ar
//! `compat`, si `dict`, ln `phonetic`), along the locale's fallback chain as in ICU (de-CH takes
//! de's). Where no locale of the chain has the type, the standard order applies, as in ICU; a
//! variant CLDR has but this module does not build (`search`, `eor`, bn/kn `trad`) and a type CLDR
//! does not have are `error.UnsupportedLocale`.
//!
//! A locale is a BCP 47 tag or a POSIX name (`cs`, `cs-CZ`, `cs_CZ.UTF-8`, `nb-NO`); unknown
//! languages sort as root, as in ICU. A tailoring's settings apply as in ICU: `[reorder]` (the
//! locale's scripts before Latin, by ICU's script groups), `[caseFirst upper]` (Danish, Maltese),
//! `[backwards 2]` (French Canadian), `[suppressContractions]` (Serbian, Macedonian …),
//! `[alternate shifted]` (Thai: spaces and punctuation are ignorable unless `alternate` says
//! otherwise); `case_first`, `backwards` and `alternate` set them for any locale. CLDR tailorings
//! that need rules this module does not apply (Chinese pinyin/stroke, Japanese, Korean Hanja) are
//! refused with `error.UnsupportedLocale` instead of being sorted as root; `unsupportedLocales`
//! lists them.
//!
//! CLDR also tailors aa, bal, cu, dz, sa, ssy, vo and wae, but ICU 76 sorts them as root; so does
//! this module (`not_in_icu`), so that a client agrees with the server. kk-Arab gets the kk order,
//! as in ICU 76.
//!
//! Places where ICU (and so PostgreSQL) answers differently: ICU's
//! default `normalization = off` does not reorder marks typed out of canonical order (text that
//! is not FCD; PostgreSQL collations with `-u-kk-true` agree with this module), and
//! `ucol_strcoll` with `alternate = shifted` compares what follows an identical prefix without
//! the "after a variable" context, so a mark after "x'U+0001" can count there although ICU's
//! own sort key ignores it; and with `-u-kn` in a tailored locale it can compare from the middle
//! of a number written in digits outside ASCII; with backwards accents it compares what follows
//! an identical prefix alone (pa-u-kb: U+0A3C < U+0A3C U+0A70 there, > in ICU's sort keys).
//! `ucol_strcoll`'s fast path for Latin text also ignores a `kr` list's move of ASCII digits
//! ("1" < "a" under `kr-latn-digit`), does not make U+00A0 variable under `kv-space` and puts
//! U+FFFE below variable elements at the quaternary level. This
//! module follows UTS #10 and ICU's sort keys (and so `ORDER BY`).
//!
//! Input is UTF-8; an ill-formed sequence counts as U+FFFD per maximal subpart (ICU does the
//! same). Nothing allocates except `sortKeyAlloc`.

const std = @import("std");
const builtin = @import("builtin");
const unitext = @import("unitext");
const localeid = @import("localeid");
const rt = @import("root_table.zig");
const tl = @import("tailorings.zig");

pub const not_in_icu = tl.not_in_icu;

pub const meta = .{
    .doc = "Language-sensitive string order: the Unicode Collation Algorithm over the CLDR root collation with the CLDR tailorings ICU 76 applies, for 97 locales (cs, sk, pl, ru, el, he, ar, hi, my, th, da, fr-CA …); compare, sort keys, strength primary…identical, alternate shifted with max variable, numbers by value, script reordering (the locale's or the caller's), case first, case level, backwards accents, collation variants (phonebook, traditional …); CLDR 46 = ICU 76",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "ICU Collator (ucol_strcoll, ucol_getSortKey), ICU4X icu_collator, PostgreSQL ICU collations",
    .deps = .{ "unitext", "localeid" },
};

/// The UCA / Unicode version of the root table (CLDR 46).
pub const uca_version = rt.uca_version;

/// How fine the comparison is (UTS #10 levels; ICU `UCOL_STRENGTH`).
pub const Strength = enum {
    /// Base letters only: "a" = "á" = "A".
    primary,
    /// Base letters and accents: "a" = "A", "a" < "á".
    secondary,
    /// Plus case and variants (the default): "a" < "A".
    tertiary,
    /// Plus the fourth level; with `alternate = .shifted` it orders strings that differ only
    /// in ignored spaces and punctuation. With `.non_ignorable` it is the same as tertiary.
    quaternary,
    /// Plus the code points (NFD) of strings equal at every level (U+FFFE first, as in ICU).
    identical,
};

/// How variable collation elements (spaces, punctuation) count (UTS #10 §4; ICU
/// `UCOL_ALTERNATE_HANDLING`).
pub const Alternate = enum {
    /// They count like letters (the CLDR root default).
    non_ignorable,
    /// They are ignored at levels 1–3 and count only at the quaternary level.
    shifted,
};

/// The last special group whose elements `alternate = .shifted` makes ignorable (ICU
/// `UCOL_MAX_VARIABLE`, `-u-kv`): each takes the groups before it too, in the root order space,
/// punctuation, symbols, currency signs.
pub const MaxVariable = enum {
    /// Spaces only: "a-b" < "ab" even when shifted, "a b" = "ab".
    space,
    /// Spaces and punctuation (the default).
    punct,
    /// Plus the symbols ("a+b" = "ab").
    symbol,
    /// Plus the currency signs ("a$b" = "ab"); never digits or numbers.
    currency,
};

pub const Options = struct {
    strength: Strength = .tertiary,
    /// Null keeps the locale's own setting: `.shifted` for Thai (CLDR `[alternate shifted]`),
    /// `.non_ignorable` for every other locale. ICU `UCOL_ALTERNATE_HANDLING`, `-u-ka`.
    alternate: ?Alternate = null,
    /// Which elements are variable under `alternate = .shifted` (ICU `UCOL_MAX_VARIABLE`, `-u-kv`).
    max_variable: MaxVariable = .punct,
    /// A level for case alone, between the secondary and the tertiary level (ICU
    /// `UCOL_CASE_LEVEL`, `-u-kc`): with `.primary` strength "a" < "A" but "a" = "á"; with
    /// `.secondary`, "a" < "á" < "A". Lowercase sorts first, uppercase first with `case_first =
    /// .upper`; the tertiary level then leaves case out. Elements without a secondary weight have
    /// no case (at `.primary` strength: without a primary weight).
    case_level: bool = false,
    /// A script order of the caller's own instead of the locale's `[reorder]` (ICU
    /// `ucol_setReorderCodes`, `-u-kr`); null keeps the locale's. See `Reorder`.
    reorder: ?Reorder = null,
    /// A run of decimal digits (of any script) counts as one number: "a2" < "a10", and
    /// "a02" = "a2" at every strength but `.identical` (ICU `UCOL_NUMERIC_COLLATION`, `-u-kn`).
    /// Only the digits count, not signs, decimal points or group separators ("1.10" > "1.9"),
    /// and "²", "①" or "½" are no digits: they sort after every number. As in ICU, a run longer
    /// than 254 digits after its leading zeros is several numbers of at most 254 digits.
    numeric: bool = false,
    /// Which case sorts first at the tertiary level; null keeps the locale's own setting (Danish and
    /// Maltese: uppercase first, every other locale `.off`). ICU `UCOL_CASE_FIRST`, `-u-kf`.
    case_first: ?CaseFirst = null,
    /// Accents compare from the end of the string ("cote" < "côte" < "coté" < "côté"); null keeps the
    /// locale's own setting (French Canadian: true). ICU `UCOL_FRENCH_COLLATION`, `-u-kb`.
    backwards: ?bool = null,
};

pub const CaseFirst = tl.CaseFirst;

/// A script order (ICU `ucol_setReorderCodes`, the `-u-kr` keyword): the groups named come first,
/// in the order given, after the special groups not named (space, punctuation, symbols, currency,
/// digits, in that order); the groups not named follow in root order, code points without a
/// script (unassigned) last. `Zzzz` stands for those: groups named after it go after them, at the
/// end (UTS #35 also spells it `others`, which ICU 76 refuses, and so does this module). Scripts
/// that ICU puts in one group
/// move together (Hiragana and Katakana; Han with `Hans` and `Hant`), and only their letters'
/// primary weights move: "Grek Latn" puts "α" before "a", while accents, case and the order within
/// a script stay. An empty list, or `Zzzz` alone, is the root order (no locale `[reorder]`).
pub const Reorder = struct {
    moves: [max_moves]tl.Reorder = undefined,
    len: u8 = 0,

    /// The most codes a list may have (ICU takes more; a longer list is refused).
    pub const max_codes = 16;
    /// Moved ranges: the unnamed special groups, the named groups and the unnamed runs between
    /// them break the root order in at most 2 * max_codes + 6 places.
    const max_moves = 2 * max_codes + 6;

    /// The root order: no group moves.
    pub const none: Reorder = .{ .len = 0 };

    pub const InitError = error{
        /// A code that names no group here (ISO 15924 codes of scripts without characters in
        /// the root collation, such as `Zyyy`, are refused too; ICU skips them), a group named
        /// twice (also through a code of the same group: `Hira` and `Kana`), `Zzzz` twice, or
        /// more than `max_codes` codes. ICU refuses all of these but `Zyyy` and a long list.
        InvalidReorder,
    };

    /// The order for `codes`: ISO 15924 script codes (`Grek`, `latn`; any case), `space`,
    /// `punct`, `symbol`, `currency`, `digit`, and `Zzzz`.
    pub fn init(codes: []const []const u8) InitError!Reorder {
        if (codes.len > max_codes) return error.InvalidReorder;
        const n_groups = rt.groups.len;
        var placed: [n_groups]bool = @splat(false);
        var low: [max_codes]u8 = undefined; // named before `Zzzz`
        var n_low: usize = 0;
        var high: [max_codes]u8 = undefined; // named after it
        var n_high: usize = 0;
        var others = false;
        for (codes) |code| {
            if (std.ascii.eqlIgnoreCase(code, "zzzz")) {
                if (others) return error.InvalidReorder;
                others = true;
                continue;
            }
            const g = groupOf(code) orelse return error.InvalidReorder;
            if (placed[g]) return error.InvalidReorder;
            placed[g] = true;
            if (others) {
                high[n_high] = g;
                n_high += 1;
            } else {
                low[n_low] = g;
                n_low += 1;
            }
        }
        // ICU's makeReorderRanges: the special groups not named first, then the named ones, the
        // rest in root order, and the ones named after `Zzzz` last
        var order: [n_groups]u8 = undefined;
        var n: usize = 0;
        for (0..special_groups) |g| if (!placed[g]) {
            order[n] = @intCast(g);
            n += 1;
        };
        for (low[0..n_low]) |g| {
            order[n] = g;
            n += 1;
        }
        for (special_groups..n_groups) |g| if (!placed[g]) {
            order[n] = @intCast(g);
            n += 1;
        };
        for (high[0..n_high]) |g| {
            order[n] = g;
            n += 1;
        }
        std.debug.assert(n == n_groups);
        var r: Reorder = .{};
        var at: u16 = rt.groups[0].lo;
        for (order[0..n]) |g| {
            const grp = rt.groups[g];
            if (at != grp.lo) {
                const prev = if (r.len > 0) &r.moves[r.len - 1] else null;
                if (prev != null and prev.?.hi + 1 == grp.lo and prev.?.to -% prev.?.lo == at -% grp.lo) {
                    prev.?.hi = grp.hi;
                } else {
                    std.debug.assert(r.len < max_moves);
                    r.moves[r.len] = .{ .lo = grp.lo, .hi = grp.hi, .to = at };
                    r.len += 1;
                }
            }
            at += grp.hi - grp.lo + 1;
        }
        return r;
    }

    /// The moves in effect. `len` is a public field: a value `init` never gives (more than the
    /// array holds) counts as the whole array, not as a read past it.
    fn slice(self: *const Reorder) []const tl.Reorder {
        return self.moves[0..@min(self.len, max_moves)];
    }

    fn groupOf(code: []const u8) ?u8 {
        var buf: [8]u8 = undefined;
        if (code.len > buf.len) return null;
        const lower = std.ascii.lowerString(&buf, code);
        for (rt.group_codes) |gc| if (std.mem.eql(u8, gc.code, lower)) return gc.group;
        return null;
    }
};

/// space, punct, symbol, currency, digit: the first groups of `rt.groups`.
const special_groups = 5;

pub const Error = error{
    /// CLDR tailors the locale with rules this module does not apply (see `unsupportedLocales`).
    UnsupportedLocale,
};

/// Locales whose CLDR tailoring is not applied (`Collator.init` refuses them).
pub fn unsupportedLocales() []const []const u8 {
    return &tl.unsupported;
}

/// The locales with a tailoring (`cs`, `sk`, …); every other language sorts as root.
pub fn tailoredLocales() []const tl.Tailoring {
    return &tl.all;
}

/// The collation variants built in (`-u-co-`): each a locale's (`name`) other collation type
/// (`co`: `phonebk`, `trad`, …). The other variants CLDR has are refused (`-u-co-search`).
pub fn collationVariants() []const tl.Tailoring {
    return &tl.variants;
}

pub const Collator = struct {
    /// One of the module's tables (what `init` sets, `tailoredLocales`, `collationVariants`) or null
    /// for the root. Generated data: a table built by hand is trusted, not checked.
    tailoring: ?*const tl.Tailoring = null,
    options: Options = .{},

    /// The CLDR root order (what an unknown language gets).
    pub const root: Collator = .{};

    /// The collator for `locale` (BCP 47 `cs-CZ` or POSIX `cs_CZ.UTF-8`). A language without a
    /// CLDR tailoring sorts as root.
    ///
    /// The collation keywords of a `-u-` extension are applied as ICU applies them, and win over
    /// `options` (the name is the more specific: PostgreSQL's ICU collations carry them, e.g.
    /// `und-u-ks-level2`): `ks` (`level1`…`level4`, `identic`) sets the strength, `ka` (`noignore`,
    /// `shifted`) the alternate handling, `kv` (`space`, `punct`, `symbol`, `currency`)
    /// `max_variable`, `kc` (`true`, `false`; no value is `true`) `case_level`, `kr` (script codes,
    /// as many values as `Reorder.init` takes) `reorder`, `kn` (`true`, `false`; no value is `true`)
    /// `numeric`, `kf` (`upper`, `lower`, `false`) `case_first`, `kb` (`true`, `false`; no value is
    /// `true`) `backwards`, `co` the collation type (`standard` or a variant, see the module doc;
    /// ICU's `@collation=` takes CLDR's long names, `phonebook`). Keywords naming a setting this
    /// module does not apply, and values ICU refuses (a `kr` list `Reorder.init` refuses), are
    /// `UnsupportedLocale`, never approximated: `co` with a variant not built here or a type CLDR
    /// does not have, `kh` other than `false`, `vt`. Other
    /// `-u-` keys (`ca`, `nu`, …), `-t-` and `-x-` (`cs-CZ-x-icu`) do not change the order and are
    /// ignored. ICU's `@key=value` form takes only `collation`; a glibc modifier (`@euro`) is
    /// ignored.
    pub fn init(locale_name: []const u8, options: Options) Error!Collator {
        var opts = options;
        const co = try applyKeywords(locale_name, &opts);
        return .{ .tailoring = try resolve(locale_name, co), .options = opts };
    }

    /// The CLDR locale whose rules apply ("cs"), or "root".
    pub fn locale(self: Collator) []const u8 {
        return if (self.tailoring) |t| t.name else "root";
    }

    /// The collation type of those rules: "standard", or the variant `-u-co-` chose ("phonebk").
    pub fn collation(self: Collator) []const u8 {
        return if (self.tailoring) |t| t.co else "standard";
    }

    pub fn withOptions(self: Collator, options: Options) Collator {
        return .{ .tailoring = self.tailoring, .options = options };
    }

    /// The order of `a` and `b` (ICU `ucol_strcoll`). No allocation.
    pub fn compare(self: *const Collator, a: []const u8, b: []const u8) std.math.Order {
        // ICU's `RuleBasedCollator::doCompare` (rulebasedcollator.cpp, Unicode License v3): the bytes both
        // strings share are skipped, backed off to a place where the rest of each string collates
        // on its own (`safeCut`); where that cannot be told in advance, the whole strings decide.
        // Then the fast path for Latin text, else the full path. The collator comes by address:
        // by value, every call copied all 256 bytes of it (`Options.reorder`), the fast path's too
        const same = commonPrefix(a, b) orelse return .eq;
        const facts = tableFacts(self.tailoring);
        const cut = self.safeCut(facts, a, b, same);
        if (!(builtin.is_test and test_hooks.no_fast_latin)) {
            if (self.latinCompare(facts, a, b, cut)) |o| return o;
        }
        return self.compareRest(a, b, cut);
    }

    /// `compare` on the full path, from the cut, else from the start.
    noinline fn compareRest(self: *const Collator, a: []const u8, b: []const u8, cut: usize) std.math.Order {
        if (cut > 0) if (self.compareFrom(a, b, cut)) |o| return o;
        return self.compareFrom(a, b, 0).?;
    }

    /// `compareFrom` on the fast path for Latin text (`LatinIter`); null where the full path must
    /// decide. A level's walk stops at the first weight that differs: what follows a character
    /// cannot change its elements there (`LatinIter.load` looks at the next byte).
    inline fn latinCompare(self: *const Collator, table: ?*const TableFacts, a: []const u8, b: []const u8, from: usize) ?std.math.Order {
        const facts = table orelse return null;
        if (self.backwards() or self.options.reorder != null) return null;
        // a first character past the table, the lead byte of another script: the walk would bail
        // out on it (`latinDecode`) after building its context
        if ((from < a.len and a[from] > 0xC5) or (from < b.len and b[from] > 0xC5)) return null;
        var x: LatinCtx = .init(self);
        // the table's `[reorder]` keeps the order of every primary weight the table yields: a
        // comparison that stays in it needs none (and the primary words hold unmoved weights)
        if (facts.latin_raw) x.setMoves(&.{});
        // the primary level decides most pairs: the list of levels only after it (built byte by
        // byte, it stalled the load that copied it: 15 % of `compare` in a profile)
        const p = latinLevel(facts.latin, &x, .primary, a, b, from) orelse return null;
        if (p != .eq) return p;
        x.addCase(self);
        const ls = self.levels();
        for (ls.items[1..ls.len]) |level| {
            const o = switch (level) {
                inline else => |l| latinLevel(facts.latin, &x, l, a, b, from),
            } orelse return null;
            if (o != .eq) return o;
        }
        if (self.options.strength == .identical) return compareNfd(a, b);
        return .eq;
    }

    /// `sortKey`'s levels on the fast path; false, with nothing written, where the full path must
    /// decide.
    fn latinSortKey(self: *const Collator, kw: *KeyWriter, s: []const u8, ls: *const Levels) std.Io.Writer.Error!bool {
        const facts = tableFacts(self.tailoring) orelse return false;
        if (self.backwards() or self.options.reorder != null) return false;
        var x: LatinCtx = .init(self);
        x.addCase(self);
        // one walk over the whole string first, nothing written: the full path decides alone where
        // it must. Each level's weights go to a buffer of its own on the way; a string too long
        // for them is walked again per level
        var bufs: [5][key_level_cap]u8 = undefined;
        var lens: [5]usize = @splat(0);
        var fits = true;
        var check: LatinIter = .{ .tbl = facts.latin, .s = s, .pos = 0 };
        while (true) {
            const ce = check.nextCe(&x);
            if (ce == latin_bail_ce) return false;
            if (ce == latin_end) break;
            if (!fits) continue;
            for (ls.items[0..ls.len], bufs[0..ls.len], lens[0..ls.len]) |level, *buf, *n| {
                const wt = switch (level) {
                    inline else => |l| x.weight(l, ce),
                };
                if (wt == 0) continue;
                if (n.* + 4 > key_level_cap) fits = false;
                if (!fits) break;
                const width = levelWidth(level);
                std.mem.writeInt(u32, buf[n.*..][0..4], wt << @intCast(32 - 8 * width), .big);
                n.* += width;
            }
        }
        if (fits) {
            for (bufs[0..ls.len], lens[0..ls.len], 0..) |*buf, n, k| {
                if (k > 0) try kw.put(0, levelWidth(ls.items[k - 1]));
                try kw.putSlice(buf[0..n]);
            }
            return true;
        }
        for (ls.items[0..ls.len], 0..) |level, k| {
            if (k > 0) try kw.put(0, levelWidth(ls.items[k - 1]));
            switch (level) {
                inline else => |l| {
                    var it: LatinIter = .{ .tbl = facts.latin, .s = s, .pos = 0 };
                    while (true) {
                        const wt = it.nextWeight(&x, l);
                        if (wt == 0) break;
                        try kw.put(wt, levelWidth(l));
                    }
                },
            }
        }
        return true;
    }

    /// `compare` over `a[from..]` and `b[from..]`, the bytes before `from` being equal and `from`
    /// a cut `safeCut` accepts; null when a string's rest might collate otherwise on its own than
    /// after the prefix (`Iter.unsure`). Backwards secondaries and the identical level take the
    /// whole strings: what precedes a cut counts there (ICU's `ucol_strcoll` compares only the
    /// rest, the module doc's "pa-u-kb" difference).
    fn compareFrom(self: *const Collator, a: []const u8, b: []const u8, from: usize) ?std.math.Order {
        // the primary level first, which decides most pairs: the list of levels only after it
        // (built byte by byte, it stalled the load that read it: 6 % of the full path's
        // `compare` in a profile)
        const p = self.levelFrom(.primary, a, b, from) orelse return null;
        if (p != .eq) return p;
        const ls = self.levels();
        for (ls.items[1..ls.len]) |level| {
            const o = switch (level) {
                inline else => |l| self.levelFrom(l, a, b, from),
            } orelse return null;
            if (o != .eq) return o;
        }
        if (self.options.strength == .identical) return compareNfd(a, b);
        return .eq;
    }

    /// One level of `compareFrom`.
    inline fn levelFrom(self: *const Collator, comptime level: Level, a: []const u8, b: []const u8, from: usize) ?std.math.Order {
        if (level == .secondary and self.backwards()) return self.compareBackwards(a, b);
        var ia: Iter = .initAt(self, a, from);
        var ib: Iter = .initAt(self, b, from);
        const o: std.math.Order = while (true) {
            const wa = ia.nextWeight(level);
            const wb = ib.nextWeight(level);
            if (wa == null and wb == null) break .eq;
            if (wa == null) break .lt;
            if (wb == null) break .gt;
            if (wa.? != wb.?) break std.math.order(wa.?, wb.?);
        };
        if (ia.unsure() or ib.unsure()) return null;
        return o;
    }

    /// The secondary level under `backwards`. Not inline: two `Backwards` are 30 KB of stack, which
    /// no other comparison should reserve.
    noinline fn compareBackwards(self: *const Collator, a: []const u8, b: []const u8) std.math.Order {
        var ba: Backwards = undefined;
        ba.start(self, a);
        var bb: Backwards = undefined;
        bb.start(self, b);
        while (true) {
            const wa = ba.next();
            const wb = bb.next();
            if (wa == null and wb == null) return .eq;
            if (wa == null) return .lt;
            if (wb == null) return .gt;
            if (wa.? != wb.?) return std.math.order(wa.?, wb.?);
        }
    }

    /// The secondary level of a sort key under `backwards`; not inline, as `compareBackwards`.
    noinline fn putBackwards(self: *const Collator, kw: *KeyWriter, s: []const u8) std.Io.Writer.Error!void {
        var bw: Backwards = undefined;
        bw.start(self, s);
        while (bw.next()) |wt| try kw.put(wt, levelWidth(.secondary));
    }

    /// The longest prefix of `same` bytes (equal in `a` and `b`) after which each string's rest
    /// yields the same collation elements on its own as after the prefix. ICU backs off over its
    /// "unsafe backward" set (`CollationData::isUnsafeBackward`, collationdata.h); here the code
    /// point at the cut, in both strings (or the end of one), must start a character and its
    /// decomposition, have combining class 0 (no mark is reordered or matched across the cut),
    /// stand in no key of the root or the tailoring but first (no contraction spans the cut: a
    /// discontiguous match takes only marks), and under `numeric` be no digit (a number runs
    /// on). The state that remains, a variable element before the cut (`alternate = .shifted`)
    /// and the normaliser's window, `Iter.unsure` reports.
    /// `table` is `tableFacts` of the collator's table (none: no cut).
    inline fn safeCut(self: *const Collator, table: ?*const TableFacts, a: []const u8, b: []const u8, same: usize) usize {
        const facts = table orelse return 0;
        var k = same;
        const numeric = self.options.numeric;
        while (k > 0 and !(safeAt(numeric, facts, a, k) and safeAt(numeric, facts, b, k))) k -= 1;
        return k;
    }

    fn safeAt(numeric: bool, facts: *const TableFacts, s: []const u8, k: usize) bool {
        if (k == s.len) return true;
        if (s[k] & 0xC0 == 0x80) return false; // inside a character (or a stray continuation byte)
        var p = k;
        var c0 = decode(s, &p);
        if (c0 >= 0xC0) {
            var d: [8]u21 = undefined;
            _ = decompose(c0, &d);
            c0 = d[0];
        }
        if (ccc(c0) != 0) return false;
        if (numeric and digitOf(c0) != null) return false;
        return !facts.unsafe(c0);
    }

    /// `compare(a, b) == .eq` at this collator's strength.
    pub fn equal(self: *const Collator, a: []const u8, b: []const u8) bool {
        return self.compare(a, b) == .eq;
    }

    /// For `std.mem.sort` with the collator as context.
    pub fn lessThan(self: Collator, a: []const u8, b: []const u8) bool {
        return self.compare(a, b) == .lt;
    }

    /// A byte string whose `std.mem.order` is `compare`'s order (ICU `ucol_getSortKey`, in
    /// its own format: keys from different versions of this module do not compare).
    pub fn sortKey(self: Collator, w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
        var kw: KeyWriter = .{ .w = w };
        const ls = self.levels();
        const fast = !(builtin.is_test and test_hooks.no_fast_latin) and try self.latinSortKey(&kw, s, &ls);
        if (!fast) {
            if (!self.backwards() and !(builtin.is_test and test_hooks.no_one_walk)) {
                try self.sortKeyOneWalk(&kw, s, &ls);
            } else for (ls.items[0..ls.len], 0..) |level, k| {
                if (k > 0) try kw.put(0, levelWidth(ls.items[k - 1]));
                if (level == .secondary and self.backwards()) {
                    try self.putBackwards(&kw, s);
                    continue;
                }
                var it: Iter = .init(&self, s);
                switch (level) {
                    inline else => |l| while (it.nextWeight(l)) |wt| try kw.put(wt, levelWidth(l)),
                }
            }
        }
        if (self.options.strength == .identical) {
            try kw.put(0, levelWidth(ls.items[ls.len - 1]));
            var n: Nfd = .{ .s = s };
            while (n.next()) |cp| try kw.put(identicalWeight(cp), 3);
        }
        try kw.flush();
    }

    /// `sortKey`'s levels on the full path in one walk (not for `backwards`): the primary weights
    /// straight to the key, each later level's to a buffer of its own; a level whose buffer runs
    /// full is walked again on its own afterwards. One walk serves every level because
    /// `Iter.weight` changes its state (the variable element before, under `alternate =
    /// .shifted`) alike at every level: the weights of an element at each level are those of a
    /// walk per level. ICU's `CollationKeys::writeSortKeyUpToQuaternary` walks once too.
    fn sortKeyOneWalk(self: *const Collator, kw: *KeyWriter, s: []const u8, ls: *const Levels) std.Io.Writer.Error!void {
        var bufs: [4][key_level_cap]u8 = undefined;
        var lens: [4]usize = @splat(0);
        var full: [4]bool = @splat(false);
        const later = ls.items[1..ls.len];
        var it: Iter = .init(self, s);
        while (it.nextCe()) |ce| {
            const wp = it.weight(ce, .primary);
            if (wp != 0) try kw.put(wp, levelWidth(.primary));
            for (later, bufs[0..later.len], lens[0..later.len], full[0..later.len]) |level, *buf, *n, *f| {
                const wt = switch (level) {
                    inline else => |l| it.weight(ce, l),
                };
                if (wt == 0 or f.*) continue;
                if (n.* + 4 > key_level_cap) {
                    f.* = true;
                    continue;
                }
                const width = levelWidth(level);
                std.mem.writeInt(u32, buf[n.*..][0..4], wt << @intCast(32 - 8 * width), .big);
                n.* += width;
            }
        }
        for (later, bufs[0..later.len], lens[0..later.len], full[0..later.len], 0..) |level, *buf, n, f, k| {
            try kw.put(0, levelWidth(ls.items[k]));
            if (!f) {
                try kw.putSlice(buf[0..n]);
                continue;
            }
            var again: Iter = .init(self, s);
            switch (level) {
                inline else => |l| while (again.nextWeight(l)) |wt| try kw.put(wt, levelWidth(l)),
            }
        }
    }

    /// `sortKey` into a new slice the caller frees.
    pub fn sortKeyAlloc(self: Collator, gpa: std.mem.Allocator, s: []const u8) error{OutOfMemory}![]u8 {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        self.sortKey(&aw.writer, s) catch return error.OutOfMemory;
        return aw.toOwnedSlice();
    }

    /// The case order in effect: the options', else the locale's.
    inline fn caseFirst(self: *const Collator) CaseFirst {
        if (self.options.case_first) |cf| return cf;
        return if (self.tailoring) |t| t.case_first else .off;
    }

    /// Whether secondary weights compare from the end: the options', else the locale's.
    inline fn backwards(self: *const Collator) bool {
        if (self.options.backwards) |b| return b;
        return if (self.tailoring) |t| t.backwards else false;
    }

    /// Whether variable elements are ignorable: the options', else the locale's.
    inline fn shifted(self: *const Collator) bool {
        if (self.options.alternate) |a| return a == .shifted;
        return if (self.tailoring) |t| t.shifted else false;
    }

    /// The levels compared, in order (ICU: the case level after the secondary one). The primary
    /// level is always the first (`latinCompare` relies on it).
    inline fn levels(self: *const Collator) Levels {
        var l: Levels = .{};
        const st = self.options.strength;
        l.add(.primary);
        if (st != .primary) l.add(.secondary);
        if (self.options.case_level) l.add(.case);
        if (st != .primary and st != .secondary) l.add(.tertiary);
        if ((st == .quaternary or st == .identical) and self.shifted()) l.add(.quaternary);
        return l;
    }
};

const Level = enum { primary, secondary, case, tertiary, quaternary };

const Levels = struct {
    items: [5]Level = undefined,
    len: usize = 0,

    fn add(self: *Levels, level: Level) void {
        self.items[self.len] = level;
        self.len += 1;
    }
};

/// Bytes of a level's weights in a sort key (the case level's are 1..3).
fn levelWidth(level: Level) usize {
    return switch (level) {
        .primary, .secondary, .quaternary => 3,
        .case => 1,
        .tertiary => 2,
    };
}

/// Bytes of one level's weights that `Collator.latinSortKey` gathers in one walk (a longer string
/// is walked per level).
const key_level_cap = 384;

/// A sort key's weights, gathered into a buffer before they go to the writer (a write per
/// weight cost more than the weights).
const KeyWriter = struct {
    w: *std.Io.Writer,
    buf: [256]u8 = undefined,
    n: usize = 0,

    /// `v` in its last `width` bytes (1..3), most significant first.
    fn put(self: *KeyWriter, v: u32, width: usize) std.Io.Writer.Error!void {
        if (self.n + 4 > self.buf.len) try self.flush();
        std.mem.writeInt(u32, self.buf[self.n..][0..4], v << @intCast(32 - 8 * width), .big);
        self.n += width;
    }

    fn putSlice(self: *KeyWriter, bytes: []const u8) std.Io.Writer.Error!void {
        if (self.n + bytes.len > self.buf.len) {
            try self.flush();
            if (bytes.len > self.buf.len) return self.w.writeAll(bytes);
        }
        @memcpy(self.buf[self.n..][0..bytes.len], bytes);
        self.n += bytes.len;
    }

    fn flush(self: *KeyWriter) std.Io.Writer.Error!void {
        try self.w.writeAll(self.buf[0..self.n]);
        self.n = 0;
    }
};

// ── locale names ────────────────────────────────────────────────────────────

/// The tailoring of `name` with the collation type `co` (null: the default). Like ICU, a type
/// is looked for along the locale's fallback chain, then in the root; where no locale of the chain
/// has it, the locale's default applies (ICU: "en-u-co-phonebk" is "en"). A variant CLDR has but
/// this module does not build (`unbuilt_variants`, the root's `search` and `eor` among them) is
/// refused, as is a type CLDR does not have (`collation_types`), where ICU falls back silently.
fn resolve(name: []const u8, co: ?[]const u8) Error!?*const tl.Tailoring {
    if (co) |want| {
        if (!std.mem.eql(u8, want, "standard")) return resolveVariant(name, want);
    }
    var fb: localeid.Fallback = .init(name, '-', &tl.parents);
    while (fb.next()) |tag| {
        if (find(tag)) |t| return t;
        for (tl.unsupported) |u| if (std.mem.eql(u8, u, tag)) return error.UnsupportedLocale;
    }
    return null;
}

/// `co` is one of `tl.collation_types` (`applyKeyword` and `longType` give no other).
fn resolveVariant(name: []const u8, co: []const u8) Error!?*const tl.Tailoring {
    const eql = std.mem.eql;
    var fb: localeid.Fallback = .init(name, '-', &tl.parents);
    while (fb.next()) |tag| {
        for (&tl.variants) |*t| if (eql(u8, t.name, tag) and eql(u8, t.co, co)) return t;
        if (unbuilt(tag, co)) return error.UnsupportedLocale;
    }
    if (unbuilt("root", co)) return error.UnsupportedLocale;
    return resolve(name, null);
}

fn unbuilt(tag: []const u8, co: []const u8) bool {
    for (tl.unbuilt_variants) |u| if (std.mem.eql(u8, u[0], tag) and std.mem.eql(u8, u[1], co)) return true;
    return false;
}

fn find(tag: []const u8) ?*const tl.Tailoring {
    for (&tl.all) |*t| if (std.mem.eql(u8, t.name, tag)) return t;
    return null;
}

/// The collation keywords of `name` (see `Collator.init`) applied to `opts`; returns the collation
/// type they name (`-u-co-`, `@collation=`), null for none.
fn applyKeywords(name: []const u8, opts: *Options) Error!?[]const u8 {
    var co: ?[]const u8 = null;
    // ICU's `@key=value;…` (and glibc's `@modifier`)
    if (std.mem.findScalar(u8, name, '@')) |at| {
        var kws = std.mem.tokenizeScalar(u8, name[at + 1 ..], ';');
        while (kws.next()) |kw| {
            const eq = std.mem.findScalar(u8, kw, '=') orelse continue; // `@euro`
            if (!std.ascii.eqlIgnoreCase(kw[0..eq], "collation")) return error.UnsupportedLocale;
            co = longType(kw[eq + 1 ..]) orelse return error.UnsupportedLocale;
        }
    }
    const end = std.mem.findAny(u8, name, ".@") orelse name.len;
    var it = std.mem.tokenizeAny(u8, name[0..end], "-_");
    var in_u = false;
    var key: ?[]const u8 = null; // the open keyword
    var kw: Keyword = .{};
    while (it.next()) |sub| {
        if (sub.len == 1) { // a singleton: `u`, `t`, `x`, …
            if (key) |k| try applyKeyword(k, null, &kw, opts, &co);
            key = null;
            if (std.ascii.toLower(sub[0]) == 'x') return co; // private use: the rest is opaque
            in_u = std.ascii.toLower(sub[0]) == 'u';
            continue;
        }
        if (!in_u) continue;
        if (sub.len == 2) { // a new key
            if (key) |k| try applyKeyword(k, null, &kw, opts, &co);
            key = sub;
            kw = .{};
        } else if (key) |k| { // a value of the open key (an attribute before any key is skipped)
            try applyKeyword(k, sub, &kw, opts, &co);
            kw.values += 1;
        }
    }
    if (key) |k| try applyKeyword(k, null, &kw, opts, &co);
    return co;
}

/// The BCP 47 name of an ICU `@collation=` type (CLDR's long names, any case), null if unknown.
fn longType(v: []const u8) ?[]const u8 {
    const names = [_][2][]const u8{
        .{ "standard", "standard" }, .{ "phonebook", "phonebk" }, .{ "traditional", "trad" },
        .{ "dictionary", "dict" },   .{ "search", "search" },     .{ "eor", "eor" },
        .{ "compat", "compat" },     .{ "phonetic", "phonetic" },
    };
    for (names) |n| if (std.ascii.eqlIgnoreCase(v, n[0])) return n[1];
    return null;
}

/// The values of the open `-u-` key seen so far.
const Keyword = struct {
    values: usize = 0,
    /// `kr`'s codes.
    codes: [Reorder.max_codes][]const u8 = undefined,
};

/// One `-u-` keyword: `value` null closes the key (`kw.values` values were seen; none means `true`).
fn applyKeyword(key: []const u8, value: ?[]const u8, kw: *Keyword, opts: *Options, co: *?[]const u8) Error!void {
    const eq = std.ascii.eqlIgnoreCase;
    if (eq(key, "kr")) { // a list of codes
        if (value) |v| {
            if (kw.values >= Reorder.max_codes) return error.UnsupportedLocale;
            kw.codes[kw.values] = v;
        } else {
            if (kw.values == 0) return error.UnsupportedLocale;
            opts.reorder = Reorder.init(kw.codes[0..kw.values]) catch return error.UnsupportedLocale;
        }
        return;
    }
    if (value == null) {
        if (kw.values > 0) return;
        // a key without a value means `true`
        if (eq(key, "kn")) opts.numeric = true;
        if (eq(key, "kb")) opts.backwards = true;
        if (eq(key, "kc")) opts.case_level = true;
        for ([_][]const u8{ "co", "ks", "ka", "kf", "kh", "kv", "vt" }) |k|
            if (eq(key, k)) return error.UnsupportedLocale;
        return;
    }
    const v = value.?;
    if (kw.values > 0) { // a second value: only non-collation keys have them
        for ([_][]const u8{ "co", "ks", "ka", "kn", "kf", "kc", "kb", "kh", "kv", "vt" }) |k|
            if (eq(key, k)) return error.UnsupportedLocale;
        return;
    }
    if (eq(key, "co")) {
        // the type's own spelling (lowercase) for `resolve`: BCP 47 values are case-insensitive
        co.* = for (tl.collation_types) |t| {
            if (eq(v, t)) break t;
        } else return error.UnsupportedLocale;
    } else if (eq(key, "ks")) {
        opts.strength = if (eq(v, "level1")) .primary else if (eq(v, "level2")) .secondary else if (eq(v, "level3"))
            .tertiary
        else if (eq(v, "level4")) .quaternary else if (eq(v, "identic")) .identical else return error.UnsupportedLocale;
    } else if (eq(key, "ka")) {
        opts.alternate = if (eq(v, "noignore")) .non_ignorable else if (eq(v, "shifted")) .shifted else return error.UnsupportedLocale;
    } else if (eq(key, "kn")) {
        opts.numeric = if (eq(v, "true")) true else if (eq(v, "false")) false else return error.UnsupportedLocale;
    } else if (eq(key, "kf")) {
        opts.case_first = if (eq(v, "upper")) .upper else if (eq(v, "lower")) .lower else if (eq(v, "false"))
            .off
        else
            return error.UnsupportedLocale;
    } else if (eq(key, "kb")) {
        opts.backwards = if (eq(v, "true")) true else if (eq(v, "false")) false else return error.UnsupportedLocale;
    } else if (eq(key, "kc")) {
        opts.case_level = if (eq(v, "true")) true else if (eq(v, "false")) false else return error.UnsupportedLocale;
    } else if (eq(key, "kh")) {
        if (!eq(v, "false")) return error.UnsupportedLocale;
    } else if (eq(key, "kv")) {
        opts.max_variable = if (eq(v, "space")) .space else if (eq(v, "punct")) .punct else if (eq(v, "symbol"))
            .symbol
        else if (eq(v, "currency")) .currency else return error.UnsupportedLocale;
    } else if (eq(key, "vt")) {
        return error.UnsupportedLocale;
    }
    // `kk` (normalization: this module always normalizes) and non-collation keys: no effect
}

// ── UTF-8 and NFD ───────────────────────────────────────────────────────────

/// The next scalar at `s[pos.*..]`; an ill-formed maximal subpart is U+FFFD. Well-formed
/// sequences of up to three bytes (the BMP: every script the tables tell about) are decoded
/// here, inline; anything else by `unitext.utf8Step` (a call: 7 % of the full path's `compare`
/// in a profile).
inline fn decode(s: []const u8, pos: *usize) u21 {
    const p = pos.*;
    const b0 = s[p];
    if (b0 < 0x80) {
        pos.* = p + 1;
        return b0;
    }
    if (b0 >= 0xC2 and b0 < 0xE0 and p + 1 < s.len and s[p + 1] & 0xC0 == 0x80) {
        pos.* = p + 2;
        return (@as(u21, b0 & 0x1F) << 6) | (s[p + 1] & 0x3F);
    }
    if (b0 >= 0xE0 and b0 < 0xF0 and p + 2 < s.len) {
        const b1 = s[p + 1];
        const b2 = s[p + 2];
        // UTF-8's second-byte ranges: E0 A0..BF (no overlong form), ED 80..9F (no surrogate)
        const lo: u8 = if (b0 == 0xE0) 0xA0 else 0x80;
        const hi: u8 = if (b0 == 0xED) 0x9F else 0xBF;
        if (b1 >= lo and b1 <= hi and b2 & 0xC0 == 0x80) {
            pos.* = p + 3;
            return (@as(u21, b0 & 0x0F) << 12) | (@as(u21, b1 & 0x3F) << 6) | (b2 & 0x3F);
        }
    }
    return decodeSlow(s, pos);
}

fn decodeSlow(s: []const u8, pos: *usize) u21 {
    const st = unitext.utf8Step(s, pos.*);
    pos.* += st.len;
    return st.cp;
}

/// The length of the prefix `a` and `b` share, null when they are equal (`std.mem.findDiff`, 16
/// bytes at a time).
fn commonPrefix(a: []const u8, b: []const u8) ?usize {
    const n = @min(a.len, b.len);
    const V = @Vector(16, u8);
    var i: usize = 0;
    while (i + 16 <= n) : (i += 16) {
        const va: V = a[i..][0..16].*;
        const vb: V = b[i..][0..16].*;
        const ne: u16 = @bitCast(va != vb);
        if (ne != 0) return i + @ctz(ne);
    }
    // 8 bytes at once before the last ones: short strings (a name, a word) never reach the loop
    // above
    if (i + 8 <= n) {
        const x = std.mem.readInt(u64, a[i..][0..8], .little) ^ std.mem.readInt(u64, b[i..][0..8], .little);
        if (x != 0) return i + @ctz(x) / 8;
        i += 8;
    }
    while (i < n) : (i += 1) {
        if (a[i] != b[i]) return i;
    }
    return if (a.len == b.len) null else n;
}

const hangul_s: u21 = 0xAC00;
const hangul_count: u21 = 11172;

/// The full canonical decomposition of `cp` into `out` (at most 4 code points for Unicode's
/// data, 3 for Hangul); returns the count.
fn decompose(cp: u21, out: *[8]u21) usize {
    if (cp < 0xC0) {
        out[0] = cp;
        return 1;
    }
    if (cp >= hangul_s and cp < hangul_s + hangul_count) {
        const s = cp - hangul_s;
        out[0] = 0x1100 + s / 588;
        out[1] = 0x1161 + (s % 588) / 28;
        const t = s % 28;
        if (t == 0) return 2;
        out[2] = 0x11A7 + t;
        return 3;
    }
    return decomposeInto(cp, out, 0);
}

fn decomposeInto(cp: u21, out: *[8]u21, n: usize) usize {
    if (unitext.decomposition(cp)) |d| if (d.tag == null) {
        var k = n;
        for (d.code_points) |c| k = decomposeInto(@intCast(c), out, k);
        return k;
    };
    if (n < out.len) out[n] = cp;
    return @min(n + 1, out.len);
}

fn ccc(cp: u21) u8 {
    return if (cp < 0x300) 0 else unitext.combiningClass(cp);
}

/// Below this, `nfd_props` tells two properties of a code point from one bit each (`Iter.alone`).
const nfd_limit = 0x3000;

/// Derived at compile time from `decompose` and `ccc`, the queue's own functions.
const nfd_props: struct {
    /// The code point is its own NFD, with combining class 0.
    plain: [nfd_limit / 64]u64,
    /// The first code point of its NFD has combining class 0: it starts a canonical segment
    /// (`Queue.fill` stops before it).
    starter: [nfd_limit / 64]u64,
} = blk: {
    @setEvalBranchQuota(10_000_000);
    var plain: [nfd_limit / 64]u64 = @splat(0);
    var starter: [nfd_limit / 64]u64 = @splat(0);
    for (0..nfd_limit) |i| {
        const cp: u21 = @intCast(i);
        var d: [8]u21 = undefined;
        const n = decompose(cp, &d);
        const bit = @as(u64, 1) << @intCast(i % 64);
        if (ccc(d[0]) == 0) starter[i / 64] |= bit;
        if (n == 1 and d[0] == cp and ccc(cp) == 0) plain[i / 64] |= bit;
    }
    break :blk .{ .plain = plain, .starter = starter };
};

/// The CJK Unified Ideographs of the BMP's main block: each is its own NFD, with combining class
/// 0 (the derived-tables test checks every one against `decompose` and `ccc`).
const cjk_lo: u21 = 0x4E00;
const cjk_hi: u21 = 0x9FFF;

/// Whether `cp` is its own NFD with combining class 0, where `nfd_props` or the CJK block tells;
/// false elsewhere (the queue decides).
fn plainCp(cp: u21) bool {
    if (cp < nfd_limit) return (nfd_props.plain[cp >> 6] >> @intCast(cp & 63)) & 1 != 0;
    return cp >= cjk_lo and cp <= cjk_hi;
}

/// Whether what follows `s[0..p]` starts a canonical segment (`startsSegment`): the end, an ASCII
/// character, or a code point the tables tell about.
inline fn nextStarts(s: []const u8, p: usize) bool {
    if (p >= s.len or s[p] < 0x80) return true;
    var q = p;
    return startsSegment(decode(s, &q));
}

/// `nextStarts`, or one code point below `nfd_limit` that does not start a segment (a mark,
/// Thai's tone marks) and then the start of one: the queue then holds that mark alone, as it
/// would after the character before it (a segment of two is far from `Queue.long_segment` and
/// the window's end).
inline fn nextStartsOrMark(s: []const u8, p: usize) bool {
    if (p >= s.len or s[p] < 0x80) return true;
    var q = p;
    const cp = decode(s, &q);
    if (startsSegment(cp)) return true;
    return cp < nfd_limit and nextStarts(s, q);
}

/// Whether `cp` starts a canonical segment, where `nfd_props` or the CJK block tells; false
/// elsewhere.
fn startsSegment(cp: u21) bool {
    if (cp < nfd_limit) return (nfd_props.starter[cp >> 6] >> @intCast(cp & 63)) & 1 != 0;
    return cp >= cjk_lo and cp <= cjk_hi;
}

/// Code points of `s` in NFD, one at a time (for the identical level).
const Nfd = struct {
    s: []const u8,
    pos: usize = 0,
    q: Queue = .{},

    fn next(self: *Nfd) ?u21 {
        if (self.q.head == self.q.len) {
            self.q.compact();
            if (!self.q.fill(self.s, &self.pos)) return null;
        }
        const cp = self.q.cps[self.q.head];
        self.q.head += 1;
        return cp;
    }
};

fn compareNfd(a: []const u8, b: []const u8) std.math.Order {
    var na: Nfd = .{ .s = a };
    var nb: Nfd = .{ .s = b };
    while (true) {
        const x = na.next();
        const y = nb.next();
        if (x == null and y == null) return .eq;
        if (x == null) return .lt;
        if (y == null) return .gt;
        if (x.? != y.?) return std.math.order(identicalWeight(x.?), identicalWeight(y.?));
    }
}

/// A code point's weight at the identical level: its value, except the merge separator U+FFFE,
/// which sorts before every other code point (after the end of the string), as in ICU's
/// `compareNFDIter`.
fn identicalWeight(cp: u21) u32 {
    return if (cp == 0xFFFE) 0 else @as(u32, cp) + 1;
}

/// A window of the NFD text: whole canonical segments (a starter and its non-starters,
/// reordered), loaded one at a time. A segment longer than the window is cut, as if a
/// U+034F COMBINING GRAPHEME JOINER stood there (UAX #15 Stream-Safe Text Format); real text
/// never has one (30 marks on one letter).
const Queue = struct {
    const cap = 64;
    cps: [cap]u21 = undefined,
    cc: [cap]u8 = undefined,
    head: usize = 0,
    len: usize = 0,
    /// A segment of `long_segment` code points or more was loaded. Only such a segment can be cut
    /// by the window (a fill starts with fewer than 16 code points left, `Iter.ensure`'s longest
    /// request, and appends at most 4 at a time), and where depends on what the window held.
    long: bool = false,

    const long_segment = 30;

    fn compact(self: *Queue) void {
        if (self.head == 0) return;
        const rest = self.len - self.head;
        std.mem.copyForwards(u21, self.cps[0..rest], self.cps[self.head..self.len]);
        std.mem.copyForwards(u8, self.cc[0..rest], self.cc[self.head..self.len]);
        self.head = 0;
        self.len = rest;
    }

    /// Append the next segment; false at the end of the input or with no room left.
    fn fill(self: *Queue, s: []const u8, pos: *usize) bool {
        if (pos.* >= s.len or self.len + 8 > cap) return false;
        const start = self.len;
        var first = true;
        while (pos.* < s.len) {
            if (!first and s[pos.*] < 0x80) break; // ASCII: a starter, its own decomposition
            var p = pos.*;
            const cp = decode(s, &p);
            var d: [8]u21 = undefined;
            const n = decompose(cp, &d);
            if (!first and ccc(d[0]) == 0) break;
            if (self.len + n > cap) break;
            for (d[0..n]) |c| {
                self.cps[self.len] = c;
                self.cc[self.len] = ccc(c);
                self.len += 1;
            }
            pos.* = p;
            first = false;
        }
        if (self.len - start >= long_segment) self.long = true;
        // canonical ordering: stable by combining class within each run of non-starters
        var i = start;
        while (i < self.len) : (i += 1) {
            var j = i;
            while (j > start and self.cc[j] != 0 and self.cc[j - 1] > self.cc[j]) : (j -= 1) {
                std.mem.swap(u21, &self.cps[j], &self.cps[j - 1]);
                std.mem.swap(u8, &self.cc[j], &self.cc[j - 1]);
            }
        }
        return self.len > start;
    }

    fn remove(self: *Queue, k: usize) void {
        std.mem.copyForwards(u21, self.cps[k .. self.len - 1], self.cps[k + 1 .. self.len]);
        std.mem.copyForwards(u8, self.cc[k .. self.len - 1], self.cc[k + 1 .. self.len]);
        self.len -= 1;
    }
};

// ── collation elements ──────────────────────────────────────────────────────

/// A run-time collation element: p (24 bits) << 40 | case (2) << 38 | s (22) << 16 | t (16). A
/// root weight w is (w << 8) | 0x80, a secondary one (w << 12) | 0x800; tailored weights sit in the
/// gaps (`tools/cldr_gen/gen.py`). The case is ICU's case bits (0 lower, 1 mixed, 2 upper).
const Ce = u64;

fn ceP(ce: Ce) u32 {
    return @intCast(ce >> 40);
}
fn ceS(ce: Ce) u32 {
    return @intCast((ce >> 16) & 0x3FFFFF);
}
fn ceT(ce: Ce) u32 {
    return @intCast(ce & 0xFFFF);
}
fn ceCase(ce: Ce) u32 {
    return @intCast((ce >> 38) & 3);
}

/// A primary or tertiary root weight at run time.
fn widen(w: u32) u32 {
    return if (w == 0) 0 else (w << 8) | 0x80;
}

/// A secondary root weight at run time (more room: up to 2047 tailored weights after one).
fn widenS(w: u32) u32 {
    return if (w == 0) 0 else (w << 12) | 0x800;
}

const case_upper: Ce = 2 << 38;

fn fromRoot(v: u32) Ce {
    const p = widen(v >> 15);
    const s = widenS((v >> 6) & 0x1FF);
    const t5: u5 = @intCast((v >> 1) & 0x1F);
    // ICU's case bits of a root element follow from its tertiary weight
    const upper = (rt.upper_tertiaries >> t5) & 1 != 0;
    return (@as(Ce, p) << 40) | (if (upper) case_upper else 0) | (@as(Ce, s) << 16) | widen(t5);
}

/// `ce`'s primary weight after the `[reorder]` in effect. The second element of an implicit
/// weight and the digits of a number (no secondary weight) are not a script's and keep theirs; the
/// first element of a number moves with the digits, as ICU's numeric primaries do.
fn reordered(moves: []const tl.Reorder, ce: Ce) u32 {
    const p = ceP(ce);
    if (ceS(ce) == 0) return p;
    const hi = if (p > number_base and p <= number_base + max_digits) zero_primary else p >> 8;
    for (moves) |m| if (hi >= m.lo and hi <= m.hi) return p + (@as(u32, m.to) << 8) - (@as(u32, m.lo) << 8);
    return p;
}

/// `ce`'s tertiary weight under `case_first` (ICU's CollationCompare): the case bits ahead of the
/// weight, uppercase first by inverting them; a tertiary element (no primary, no secondary weight)
/// counts as one more than uppercase there.
fn cased(case_first: CaseFirst, ce: Ce) u32 {
    const t = ceT(ce);
    if (t == 0 or case_first == .off) return t;
    const c = ceCase(ce);
    const rank = if (case_first == .lower) c else if (ceS(ce) == 0) c + 1 else c ^ 3;
    return (rank << 14) | t;
}

/// The case level's weight of `ce` (`Iter.caseWeight`), for strength primary (`case_primary`) or
/// finer, lowercase or uppercase (`upper_first`) first.
fn caseWeightOf(case_primary: bool, upper_first: bool, ce: Ce) u32 {
    const counts = if (case_primary) ceP(ce) != 0 and ce & 0xFF_FFFF_FFFF != 0 else ceS(ce) != 0;
    if (!counts) return 0;
    const c = ceCase(ce);
    return if (upper_first) 3 - c else c + 1;
}

/// The primary of U+FFFE, which splits a string into segments for `backwards`.
const merge_separator: u32 = widen(rt.ces[rootEntry(0xFFFE) >> 8] >> 15);

const var_lo: u32 = @as(u32, rt.variable_lo) << 8;
const var_hi: u32 = (@as(u32, rt.variable_hi) << 8) | 0xFF;

/// The highest variable primary under `max_variable`: the end of the group's gap, but for currency
/// the last currency sign itself, since the numbers (`numeric`) follow it and are never variable.
fn variableTop(mv: MaxVariable) u32 {
    return switch (mv) {
        .space => (@as(u32, rt.groups[0].hi) << 8) | 0xFF,
        .punct => var_hi,
        .symbol => (@as(u32, rt.groups[2].hi) << 8) | 0xFF,
        .currency => number_base,
    };
}

/// Whether `ce` is variable under `top`. The digits of a number (`group_base` and up) and the second
/// element of an implicit weight have no secondary weight and are never variable, whatever range
/// their primaries fall in.
fn isVariable(ce: Ce, top: u32) bool {
    const p = ceP(ce);
    return p >= var_lo and p <= top and ceS(ce) != 0;
}

fn rootEntry(cp: u21) u32 {
    const blk: u32 = rt.stage1[cp >> 8];
    return rt.stage2[(blk << 8) | (cp & 0xFF)];
}

/// A matched key: where its elements are.
const Match = union(enum) {
    root: struct { off: u16, len: u8 },
    tailored: struct { off: u16, len: u8 },
};

/// The entry for exactly `key` in the tailoring, then the root.
fn lookup(t: ?*const tl.Tailoring, key: []const u21) ?Match {
    if (t) |tt| if (findTailored(tt, key)) |e| return .{ .tailored = .{ .off = e.ce_off, .len = e.ce_len } };
    if (key.len == 1) {
        const e = rootEntry(key[0]);
        if (e == 0) return null;
        return .{ .root = .{ .off = @intCast(e >> 8), .len = @intCast((e >> 1) & 0x1F) } };
    }
    if (rootEntry(key[0]) & 1 == 0 or suppressed(t, key[0])) return null;
    const c = findKey(rt.Contraction, rootContractions(key[0]).items, &rt.contraction_cps, key) orelse return null;
    return .{ .root = .{ .off = c.ce_off, .len = c.ce_len } };
}

/// The entry for exactly `key` in `run`, the entries whose key starts with `key[0]`. A run is
/// sorted longer keys first, then by key (`tools/cldr_gen/gen.py`; `keyOrderHolds` checks it):
/// a binary search, where a linear one compared Thai's 46 keys of a prevowel one by one.
fn findKey(comptime E: type, run: []const E, cps: []const u21, key: []const u21) ?E {
    var lo: usize = 0;
    var hi: usize = run.len;
    while (lo < hi) {
        const m = (lo + hi) / 2;
        const e = run[m];
        const o = keyOrder(cps[e.key_off..][0..e.key_len], key);
        if (o == .eq) return e;
        if (o == .lt) lo = m + 1 else hi = m;
    }
    return null;
}

/// The order of a table's keys of one first code point: longer first, then by code points.
fn keyOrder(x: []const u21, y: []const u21) std.math.Order {
    if (x.len != y.len) return std.math.order(y.len, x.len);
    return std.mem.order(u21, x, y);
}

/// Whether the keys of `entries` are sorted by first code point, then by `keyOrder`, without
/// duplicates: what `runOf`, `findKey` and `longestKeyFrom` rely on.
fn keyOrderHolds(cps: []const u21, entries: anytype) bool {
    for (entries, 0..) |e, i| {
        if (i == 0) continue;
        const p = entries[i - 1];
        const x = cps[p.key_off..][0..p.key_len];
        const y = cps[e.key_off..][0..e.key_len];
        if (x[0] > y[0]) return false;
        if (x[0] == y[0] and keyOrder(x, y) != .lt) return false;
    }
    return true;
}

/// Whether the tailoring suppresses the root contractions that start with `cp`.
fn suppressed(t: ?*const tl.Tailoring, cp: u21) bool {
    const tt = t orelse return false;
    return std.mem.findScalar(u21, tt.suppressed, cp) != null;
}

fn findTailored(t: *const tl.Tailoring, key: []const u21) ?tl.Entry {
    return findKey(tl.Entry, tailoredWith(t, key[0]).items, t.cps, key);
}

fn EntryIter(comptime E: type) type {
    return struct {
        items: []const E,
        i: usize = 0,
        fn next(self: *@This()) ?E {
            if (self.i >= self.items.len) return null;
            self.i += 1;
            return self.items[self.i - 1];
        }
    };
}

/// The entries whose key starts with `first`: one contiguous run in a list sorted by first
/// code point.
fn runOf(comptime E: type, items: []const E, cps: []const u21, first: u21) []const E {
    var lo: usize = 0;
    var hi: usize = items.len;
    while (lo < hi) {
        const m = (lo + hi) / 2;
        if (cps[items[m].key_off] < first) lo = m + 1 else hi = m;
    }
    var end = lo;
    while (end < items.len and cps[items[end].key_off] == first) end += 1;
    return items[lo..end];
}

/// What `compare` and `Iter` derive from a collation table at compile time: the code points that
/// stand in a key but not first (ICU's unsafe-backward set without the marks and digits, which
/// `safeAt` tests on their own), the root's (contractions a tailoring suppresses included) and
/// the tailoring's; and the ASCII characters that are one root element and start no key, whose
/// element `Iter.refill` takes from `ascii_ces` without a lookup.
const TableFacts = struct {
    /// The unsafe code points below U+0080, the root's and the tailoring's.
    unsafe_ascii: u128,
    /// Sorted, without duplicates.
    unsafe_root: []const u21,
    unsafe_own: []const u21,
    /// ASCII characters with one root element, no root contraction and no tailored key.
    simple_ascii: u128,
    /// The first code points of the tailoring's keys that `plainCp` takes, by their low 8 bits:
    /// a code point `plainCp` takes whose bit is clear starts none (`Iter.alone`). The others are
    /// left out: `Iter.alone` never loads them (ar's thousand presentation forms would set
    /// every bit).
    first_cps: [4]u64,
    /// The table of the fast path (`LatinIter`).
    latin: *const LatinTable,
    /// The table's `[reorder]` keeps the order of every primary weight `latin` can yield, so
    /// `compare` may weigh them as they are (`rawOrderKept`); always with no `[reorder]`. Without
    /// it the primary words are not used (`LatinCtx.setMoves`).
    latin_raw: bool,

    fn unsafe(self: *const TableFacts, cp: u21) bool {
        if (cp < 0x80) return (self.unsafe_ascii >> @intCast(cp)) & 1 != 0;
        return sortedHas(self.unsafe_root, cp) or sortedHas(self.unsafe_own, cp);
    }
};

/// `Iter.first_cps` of a table that is not one of the module's.
const all_first_cps: [4]u64 = @splat(std.math.maxInt(u64));

fn sortedHas(list: []const u21, cp: u21) bool {
    var lo: usize = 0;
    var hi: usize = list.len;
    while (lo < hi) {
        const m = (lo + hi) / 2;
        if (list[m] < cp) lo = m + 1 else hi = m;
    }
    return lo < list.len and list[lo] == cp;
}

/// The code points after the first of every key in `entries` (with `key_off`, `key_len`), sorted.
fn nonFirst(comptime cps: []const u21, comptime entries: anytype) []const u21 {
    comptime {
        @setEvalBranchQuota(20_000_000);
        var out: [cps.len]u21 = undefined;
        var n: usize = 0;
        for (entries) |e| {
            for (cps[e.key_off..][1..e.key_len]) |c| {
                var i: usize = 0;
                while (i < n and out[i] < c) i += 1;
                if (i < n and out[i] == c) continue;
                var j = n;
                while (j > i) : (j -= 1) out[j] = out[j - 1];
                out[i] = c;
                n += 1;
            }
        }
        const final = out[0..n].*;
        return &final;
    }
}

fn asciiMask(comptime list: []const u21) u128 {
    var m: u128 = 0;
    for (list) |c| {
        if (c < 0x80) m |= @as(u128, 1) << @intCast(c);
    }
    return m;
}

const root_unsafe = nonFirst(&rt.contraction_cps, &rt.contractions);

/// The root's element of each ASCII character that has exactly one and starts no contraction.
const ascii_ces: [0x80]Ce = blk: {
    var out: [0x80]Ce = @splat(0);
    for (0..0x80) |cp| {
        const e = rootEntry(cp);
        if (e != 0 and e & 1 == 0 and (e >> 1) & 0x1F == 1) out[cp] = fromRoot(rt.ces[e >> 8]);
    }
    break :blk out;
};

const root_simple_ascii: u128 = blk: {
    var m: u128 = 0;
    for (0..0x80) |cp| {
        const e = rootEntry(cp);
        if (e != 0 and e & 1 == 0 and (e >> 1) & 0x1F == 1) m |= @as(u128, 1) << cp;
    }
    break :blk m;
};

fn factsOf(comptime t: ?tl.Tailoring) TableFacts {
    const own: []const u21 = if (t) |tt| nonFirst(tt.cps, tt.entries) else &.{};
    var first: u128 = 0; // ASCII characters a tailored key starts with
    if (t) |tt| for (tt.entries) |e| {
        const c = tt.cps[e.key_off];
        if (c < 0x80) first |= @as(u128, 1) << c;
    };
    var first_cps: [4]u64 = @splat(0);
    if (t) |tt| for (tt.entries) |e| {
        const c = tt.cps[e.key_off];
        if (plainCp(c)) first_cps[(c >> 6) & 3] |= @as(u64, 1) << @intCast(c & 63);
    };
    const latin = latinOf(if (t) |*tt| tt else null);
    return .{
        .unsafe_ascii = asciiMask(root_unsafe) | asciiMask(own),
        .unsafe_root = root_unsafe,
        .unsafe_own = own,
        .simple_ascii = root_simple_ascii & ~first,
        .first_cps = first_cps,
        .latin = latin,
        .latin_raw = if (t) |tt| rawOrderKept(latin, tt.reorder) else true,
    };
}

/// Orders the elements with a primary weight by it, those without a secondary weight first
/// (`reordered` leaves those alone).
fn primLess(x: Ce, y: Ce) bool {
    const kx = (@as(u64, ceP(x)) << 1) | @intFromBool(ceS(x) != 0);
    const ky = (@as(u64, ceP(y)) << 1) | @intFromBool(ceS(y) != 0);
    return kx < ky;
}

/// The root Latin table's elements with a primary weight, by `primLess`.
const latin_root_by_primary = blk: {
    @setEvalBranchQuota(10_000_000);
    var out: [latin_root.ces.len]Ce = undefined;
    var n: usize = 0;
    for (latin_root.ces) |ce| {
        if (ceP(ce) == 0) continue;
        var i = n;
        while (i > 0 and primLess(ce, out[i - 1])) : (i -= 1) out[i] = out[i - 1];
        out[i] = ce;
        n += 1;
    }
    const final = out[0..n].*;
    break :blk final;
};

/// Whether `moves` keeps the order of the primary weights of every element `latin` can yield
/// (its own pool and the root's, which its shared entries use): no two compare otherwise after
/// `reordered` than before, equal ones stay equal. Then a comparison that never leaves the table
/// may compare them unmoved. Every `[reorder]` of CLDR 46 does but Greek's, which puts U+00B5
/// (micro sign, a Greek letter) before the Latin letters (the derived-tables test); there the
/// primary words stay unused and the table's entries weigh every character, moved.
fn rawOrderKept(comptime latin: *const LatinTable, comptime moves: []const tl.Reorder) bool {
    comptime {
        if (moves.len == 0) return true;
        @setEvalBranchQuota(10_000_000);
        var all: [latin_root_by_primary.len + latin.ces.len]Ce = undefined;
        @memcpy(all[0..latin_root_by_primary.len], &latin_root_by_primary);
        var n: usize = latin_root_by_primary.len;
        if (latin != &latin_root) for (latin.ces) |ce| {
            if (ceP(ce) == 0) continue;
            var i = n;
            while (i > 0 and primLess(ce, all[i - 1])) : (i -= 1) all[i] = all[i - 1];
            all[i] = ce;
            n += 1;
        };
        for (all[0..n], 0..) |ce, i| {
            if (i == 0) continue;
            const prev = all[i - 1];
            const r = reordered(moves, ce);
            const rp = reordered(moves, prev);
            if (ceP(ce) == ceP(prev)) {
                if (r != rp) return false;
            } else if (r <= rp) return false;
        }
        return true;
    }
}

/// The Latin table of `t`: its own, or the root's where they would be the same.
fn latinOf(comptime t: ?*const tl.Tailoring) *const LatinTable {
    if (t == null) return &latin_root;
    const own = buildLatin(t) orelse return &latin_root;
    const final = own;
    return &final;
}

/// The facts of the root (first), of `tl.all` and of `tl.variants`, in that order.
const table_facts = blk: {
    @setEvalBranchQuota(20_000_000);
    var facts: [1 + tl.all.len + tl.variants.len]TableFacts = undefined;
    facts[0] = factsOf(null);
    for (tl.all ++ tl.variants, 1..) |t, i| facts[i] = factsOf(t);
    break :blk facts;
};

/// The facts of a collator's table; null for a table that is not one of the module's (a copy the
/// caller made), which then gets no prefix skip and no ASCII shortcut.
fn tableFacts(t: ?*const tl.Tailoring) ?*const TableFacts {
    const tt = t orelse return &table_facts[0];
    const at = @intFromPtr(tt);
    const size = @sizeOf(tl.Tailoring);
    const all = @intFromPtr(&tl.all);
    if (at >= all and at < all + tl.all.len * size) return &table_facts[1 + (at - all) / size];
    const variants = @intFromPtr(&tl.variants);
    if (at >= variants and at < variants + tl.variants.len * size) return &table_facts[1 + tl.all.len + (at - variants) / size];
    return null;
}

/// The root's runs of contractions, one per first code point (`keyOrderHolds`): the first code
/// points in order, and where each one's run starts in `rt.contractions`, then the end.
/// `rootContractions` searches these 1 KB instead of the contractions themselves, whose binary
/// search read two places per step and then walked the run to find its end (46 keys of a Thai
/// prevowel).
const root_heads = blk: {
    @setEvalBranchQuota(1_000_000);
    var cps: [rt.contractions.len]u21 = undefined;
    var starts: [rt.contractions.len + 1]u16 = undefined;
    var n: usize = 0;
    for (rt.contractions, 0..) |c, i| {
        const f = rt.contraction_cps[c.key_off];
        if (n == 0 or cps[n - 1] != f) {
            cps[n] = f;
            starts[n] = i;
            n += 1;
        }
    }
    starts[n] = rt.contractions.len;
    const final_cps = cps[0..n].*;
    const final_starts = starts[0 .. n + 1].*;
    break :blk .{ .cps = final_cps, .starts = final_starts };
};

fn rootContractions(first: u21) EntryIter(rt.Contraction) {
    var lo: usize = 0;
    var hi: usize = root_heads.cps.len;
    while (lo < hi) {
        const m = (lo + hi) / 2;
        if (root_heads.cps[m] < first) lo = m + 1 else hi = m;
    }
    if (lo == root_heads.cps.len or root_heads.cps[lo] != first) return .{ .items = &.{} };
    return .{ .items = rt.contractions[root_heads.starts[lo]..root_heads.starts[lo + 1]] };
}

fn tailoredWith(t: *const tl.Tailoring, first: u21) EntryIter(tl.Entry) {
    return .{ .items = runOf(tl.Entry, t.entries, t.cps, first) };
}

// ── backwards secondaries (`backwards`) ────────────────────────────────────

/// The secondary weights of a string in the order `backwards` compares them (ICU's
/// CollationCompare): each segment between merge separators from its end, the separator after it
/// as weight 1 (below every secondary weight, so a shorter segment sorts first). No allocation:
/// the weights come forwards only, so a chunk at a time is loaded by walking to it again, from the
/// nearest of a few places kept on the way (`marks`). A segment of n weights takes about
/// n * log2(n / chunk) / 2 steps, not the n * n / chunk of walks from its start each time, and the next
/// segment starts from the iterator the last one ended at (walking to each from the string's start, the
/// sort key of 150 KB of U+FFFE took over a minute).
const Backwards = struct {
    /// Where a walk can start, in rising order: the current segment's first weight (always there),
    /// then places on the way to the last chunk loaded.
    marks: [max_marks]Mark,
    n_marks: usize,
    /// The iterator past the separator that ends the segment (`last`: none).
    after: Iter,
    /// `left`, `last` and `after` hold for the current segment.
    scanned: bool,
    /// Whether the segment ends the string (no separator after it).
    last: bool,
    /// Weights of the segment not returned yet. Its weights are counted in 64 bits: U+FDFA has
    /// six per byte, so a string that fits 32-bit memory may have more than 2^32.
    left: u64,
    /// The segment's weights `buf_lo..` up to the last ones returned.
    buf: [chunk]u32,
    buf_lo: u64,

    const chunk = 256;
    /// The segment's start and up to 15 halvings of the way to a chunk: down to one chunk for 2^23
    /// weights; a longer segment walks its last stretch, 1/2^15 of it, again for each chunk.
    const max_marks = 16;

    /// The iterator before weight `at` of the segment.
    const Mark = struct {
        at: u64,
        it: Iter,

        fn skip(self: *Mark, n: u64) void {
            const to = self.at + n;
            while (self.at < to) : (self.at += 1) _ = self.it.nextSecondary();
        }
    };

    /// In place: the marks are large, and mostly never used.
    fn start(self: *Backwards, c: *const Collator, s: []const u8) void {
        self.startSegment(.init(c, s));
    }

    fn startSegment(self: *Backwards, it: Iter) void {
        self.marks[0] = .{ .at = 0, .it = it };
        self.n_marks = 1;
        self.scanned = false;
    }

    fn next(self: *Backwards) ?u32 {
        if (!self.scanned) self.scan();
        if (self.left == 0) {
            if (self.last) return null;
            self.startSegment(self.after);
            return 1;
        }
        self.left -= 1;
        if (self.left < self.buf_lo) self.load();
        return self.buf[@intCast(self.left - self.buf_lo)];
    }

    /// Count the segment's weights.
    fn scan(self: *Backwards) void {
        self.after = self.marks[0].it;
        var n: u64 = 0;
        self.last = while (self.after.nextSecondary()) |w| : (n += 1) {
            if (w == 1) break false;
        } else true;
        self.left = n;
        self.buf_lo = n;
        self.scanned = true;
    }

    /// Load the chunk of weights before `buf_lo`.
    fn load(self: *Backwards) void {
        const hi = self.buf_lo;
        const lo = hi -| chunk;
        while (self.marks[self.n_marks - 1].at > lo) self.n_marks -= 1;
        var m = self.marks[self.n_marks - 1];
        while (lo - m.at > chunk and self.n_marks < max_marks) {
            m.skip((lo - m.at) / 2);
            self.marks[self.n_marks] = m;
            self.n_marks += 1;
        }
        m.skip(lo - m.at);
        for (self.buf[0..@intCast(hi - lo)]) |*w| w.* = m.it.nextSecondary().?;
        self.buf_lo = lo;
    }
};

// ── numbers (`numeric`) ─────────────────────────────────────────────────────

/// Digits of one number (ICU splits a longer run).
const max_digits = 254;
/// Digits in one element after the first, the most that fit 24 bits.
const group_digits = 7;
/// A number's first primary is `number_base` plus its count of digits (1..254). These primaries
/// lie between the last currency sign and "0", where ICU puts numbers; the root data leave 255.
const number_base: u32 = ((zero_primary - 1) << 8) | 0x80;
const zero_primary: u32 = rt.ces[rootEntry('0') >> 8] >> 15;
/// Added to the digits of a group: past the variable primaries, and never 0.
const group_base: u32 = var_hi + 1;

/// The value of a decimal digit that the root collation knows. (`unitext` may know a later
/// Unicode: a digit new there has implicit weights here, like any unassigned code point.)
fn digitOf(cp: u21) ?u32 {
    if (cp < 0x660) return if (cp >= '0' and cp <= '9') cp - '0' else null;
    const d = unitext.decimalValue(cp) orelse return null;
    return if (rootEntry(cp) != 0) d else null;
}

/// The UCA main algorithm (UTS #10 §7, S2) over the NFD queue: collation elements, then their
/// weights at one level.
const Iter = struct {
    c: *const Collator,
    s: []const u8,
    pos: usize = 0,
    q: Queue = .{},
    ces: [40]Ce = undefined,
    n: usize = 0,
    i: usize = 0,
    after_variable: bool = false,
    /// Started at a cut (`Collator.safeCut`): what the elements before it would have set is unknown.
    cut: bool = false,
    /// `after_variable` is not known yet (started at a cut, under `alternate = .shifted`, and no
    /// element with a primary weight or a variable one has come yet).
    context_unknown: bool = false,
    /// A weight depended on the unknown `after_variable`.
    guessed: bool = false,
    moves: []const tl.Reorder,
    /// The case order of the tertiary level (`.off` under `case_level`, which takes case out of it).
    case_first: CaseFirst,
    /// The case level: uppercase first; only elements with a primary weight have case (strength primary).
    upper_first: bool,
    case_primary: bool,
    shifted: bool,
    var_top: u32,
    /// `TableFacts.simple_ascii` of the collator's table (none for a foreign table).
    simple_ascii: u128,
    /// `TableFacts.first_cps` of the collator's table (all set for a foreign table: `alone` never
    /// answers there).
    first_cps: *const [4]u64,
    numeric: bool,

    fn init(c: *const Collator, s: []const u8) Iter {
        return .initAt(c, s, 0);
    }

    /// The elements of `s[from..]`, `from` being 0 or a cut `Collator.safeCut` accepts. Inline:
    /// the iterator is large, and a call wrote it to a temporary and copied it.
    /// Field by field: a struct literal took the queue's default value, whose undefined arrays
    /// were written out (320 bytes per iterator, two per comparison, in a profile).
    inline fn initAt(c: *const Collator, s: []const u8, from: usize) Iter {
        const o = &c.options;
        const facts = tableFacts(c.tailoring);
        var it: Iter = undefined;
        it.c = c;
        it.s = s;
        it.pos = from;
        it.q.head = 0;
        it.q.len = 0;
        it.q.long = false;
        it.n = 0;
        it.i = 0;
        it.after_variable = false;
        it.cut = from > 0;
        it.context_unknown = from > 0 and c.shifted();
        it.guessed = false;
        it.moves = if (o.reorder) |*r| r.slice() else if (c.tailoring) |t| t.reorder else &.{};
        it.case_first = if (o.case_level) .off else c.caseFirst();
        it.upper_first = c.caseFirst() == .upper;
        it.case_primary = o.strength == .primary;
        it.shifted = c.shifted();
        it.var_top = variableTop(o.max_variable);
        it.simple_ascii = if (facts) |f| f.simple_ascii else 0;
        it.first_cps = if (facts) |f| &f.first_cps else &all_first_cps;
        it.numeric = o.numeric;
        return it;
    }

    /// Whether the weights given so far may differ from those of the same elements after the
    /// prefix the cut skipped: a weight depended on a variable element before the cut, or the
    /// normaliser's window cut a segment (`Queue.long`), where it may cut at another place when
    /// the window holds a part of the prefix too.
    fn unsure(self: *const Iter) bool {
        return self.cut and (self.guessed or self.q.long);
    }

    fn ensure(self: *Iter, count: usize) bool {
        while (self.q.len - self.q.head < count) {
            self.q.compact();
            if (!self.q.fill(self.s, &self.pos)) return false;
        }
        return true;
    }

    fn nextCe(self: *Iter) ?Ce {
        while (self.i == self.n) {
            if (!self.refill()) return null;
        }
        self.i += 1;
        return self.ces[self.i - 1];
    }

    /// The weight of the next element at `level` that is not zero there; null at the end.
    fn nextWeight(self: *Iter, comptime level: Level) ?u32 {
        while (self.nextCe()) |ce| {
            const w = self.weight(ce, level);
            if (w != 0) return w;
        }
        return null;
    }

    fn weight(self: *Iter, ce: Ce, level: Level) u32 {
        if (!self.shifted) return switch (level) {
            .primary => reordered(self.moves, ce),
            .secondary => ceS(ce),
            .case => self.caseWeight(ce),
            .tertiary => cased(self.case_first, ce),
            .quaternary => 0,
        };
        // UTS #10 §4, Shifted (Table 11)
        if (ce == 0) return 0;
        if (isVariable(ce, self.var_top)) {
            self.after_variable = true;
            self.context_unknown = false;
            return if (level == .quaternary) ceP(ce) else 0;
        }
        if (ceP(ce) == 0) {
            if (self.context_unknown) self.guessed = true;
            if (self.after_variable) return 0;
        } else {
            self.after_variable = false;
            self.context_unknown = false;
        }
        return switch (level) {
            .primary => reordered(self.moves, ce),
            .secondary => ceS(ce),
            .case => self.caseWeight(ce),
            .tertiary => cased(self.case_first, ce),
            .quaternary => 0xFFFFFF,
        };
    }

    /// The case level's weight of `ce` (ICU's CollationCompare): 0 for an element without case (no
    /// secondary weight; at primary strength, no primary weight or nothing but one), else 1..3,
    /// lowercase first or, with `case_first = .upper`, uppercase first.
    fn caseWeight(self: *const Iter, ce: Ce) u32 {
        return caseWeightOf(self.case_primary, self.upper_first, ce);
    }

    /// The next secondary weight that is not zero, 1 for a merge separator (U+FFFE); null at the end.
    fn nextSecondary(self: *Iter) ?u32 {
        if (builtin.is_test) test_hooks.secondary_steps += 1;
        while (self.nextCe()) |ce| {
            const w = self.weight(ce, .secondary);
            if (ceP(ce) == merge_separator) return 1;
            if (w != 0) return w;
        }
        return null;
    }

    /// Match the longest key at the queue's head and load its elements.
    fn refill(self: *Iter) bool {
        if (self.q.head == self.q.len and self.pos < self.s.len and self.alone()) return true;
        if (!self.ensure(1)) return false;
        const t = self.c.tailoring;
        const cp0 = self.q.cps[self.q.head];
        if (self.c.options.numeric and digitOf(cp0) != null) {
            self.number();
            return true;
        }
        if (cp0 < 0x80 and (self.simple_ascii >> @intCast(cp0)) & 1 != 0) {
            // what the lookups below give for it: one root element, no longer key to look for
            self.q.head += 1;
            self.ces[0] = ascii_ces[cp0];
            self.n = 1;
            self.i = 0;
            return true;
        }

        // S2.1: the longest contiguous key starting here
        var key: [16]u21 = undefined;
        key[0] = cp0;
        var klen: usize = 1;
        var best: ?Match = lookup(t, key[0..1]);
        var best_len: usize = 1;
        const max_len = longestKeyFrom(t, cp0);
        var want: usize = 2;
        while (want <= max_len) : (want += 1) {
            if (!self.ensure(want)) break; // may compact the queue: read head after it
            key[want - 1] = self.q.cps[self.q.head + want - 1];
            if (lookup(t, key[0..want])) |m| {
                best = m;
                best_len = want;
            }
        }
        klen = best_len;
        self.q.head += best_len;

        // S2.1.1–S2.1.3: unblocked non-starters that extend the key
        if (max_len > klen) {
            var k = self.q.head;
            var last_cc: u8 = 0;
            while (k < self.q.len and self.q.cc[k] != 0 and klen < key.len) {
                const cc = self.q.cc[k];
                if (last_cc == 0 or last_cc < cc) {
                    key[klen] = self.q.cps[k];
                    if (lookup(t, key[0 .. klen + 1])) |m| {
                        best = m;
                        klen += 1;
                        self.q.remove(k);
                        continue;
                    }
                }
                last_cc = cc;
                k += 1;
            }
        }

        self.i = 0;
        if (best) |m| switch (m) {
            .root => |r| {
                for (rt.ces[r.off..][0..r.len], 0..) |v, j| self.ces[j] = fromRoot(v);
                self.n = r.len;
            },
            .tailored => |r| {
                @memcpy(self.ces[0..r.len], t.?.ces[r.off..][0..r.len]);
                self.n = r.len;
            },
        } else {
            self.n = implicit(cp0, &self.ces);
        }
        return true;
    }

    /// Load the elements of the character at `pos` without the NFD queue, where they are what the
    /// queue and the lookups would give it: the queue is empty, the character is its own NFD with
    /// combining class 0 (`plainCp`), the code point after it starts a canonical segment
    /// (`startsSegment`), so the queue would hold the character alone, or is one mark before
    /// such a start (`nextStartsOrMark`: the character starts no key, so the mark is never part
    /// of its key and comes next from a queue that holds it alone), and no key of the root or
    /// the tailoring starts with it (a root contraction a tailoring suppresses counts as one), so
    /// the lookups look no further than the character. Under `numeric` no digit. Then its elements
    /// are its root entry's, or the implicit ones. ICU's `CollationIterator` takes such a
    /// character's element from one trie lookup too; here it skips the queue's decoding and
    /// normalising, which read every code point twice.
    inline fn alone(self: *Iter) bool {
        if (builtin.is_test and test_hooks.no_alone) return false;
        const s = self.s;
        var p = self.pos;
        const cp = decode(s, &p);
        if (!plainCp(cp)) return false;
        if ((self.first_cps[(cp >> 6) & 3] >> @intCast(cp & 63)) & 1 != 0) return false;
        const e = rootEntry(cp);
        if (self.numeric and digitOf(cp) != null) return false;
        if (e & 1 != 0) return self.aloneHead(cp, e, p);
        if (!nextStartsOrMark(s, p)) return false;
        self.pos = p;
        self.i = 0;
        if (e == 0) {
            self.n = implicit(cp, &self.ces);
        } else {
            self.loadRoot(e >> 8, (e >> 1) & 0x1F);
        }
        if (builtin.is_test) test_hooks.alone_steps += 1;
        return true;
    }

    /// `alone` for a character that starts root contractions all two code points long (Thai and
    /// Lao prevowels, Cyrillic и): the key it makes with the next character, else the character
    /// alone, where that next character is one `alone` would take (its own NFD, with combining
    /// class 0, before the start of a segment), so that the queue would hold the two alone and
    /// match nothing longer (a discontiguous match takes only marks). `p` is the end of the head.
    /// Not inline: few characters are heads.
    noinline fn aloneHead(self: *Iter, cp: u21, e: u32, p: usize) bool {
        if (suppressed(self.c.tailoring, cp)) return false;
        const run = rootContractions(cp).items;
        if (run[0].key_len != 2) return false;
        const s = self.s;
        if (p < s.len) {
            var q = p;
            const next = decode(s, &q);
            if (!plainCp(next) or !nextStartsOrMark(s, q)) return false;
            if (findKey(rt.Contraction, run, &rt.contraction_cps, &.{ cp, next })) |k| {
                self.pos = q;
                self.i = 0;
                self.loadRoot(k.ce_off, k.ce_len);
                if (builtin.is_test) test_hooks.alone_steps += 1;
                return true;
            }
        }
        self.pos = p;
        self.i = 0;
        self.loadRoot(e >> 8, (e >> 1) & 0x1F);
        if (builtin.is_test) test_hooks.alone_steps += 1;
        return true;
    }

    /// The root's elements `rt.ces[off..][0..len]`.
    inline fn loadRoot(self: *Iter, off: usize, len: usize) void {
        for (rt.ces[off..][0..len], 0..) |v, j| self.ces[j] = fromRoot(v);
        self.n = len;
    }

    /// Load the digits at the queue's head as one number: an element for the count of digits
    /// without leading zeros, then the digits, seven to an element. Equal counts split alike, so
    /// the order is that of the values.
    fn number(self: *Iter) void {
        var len: u32 = 0;
        var group: u32 = 0;
        self.n = 1;
        while (len < max_digits and self.ensure(1)) {
            const d = digitOf(self.q.cps[self.q.head]) orelse break;
            self.q.head += 1;
            if (len == 1 and group == 0) len = 0; // the digit before was a leading zero
            group = group * 10 + d;
            len += 1;
            if (len % group_digits == 0) {
                self.ces[self.n] = @as(Ce, group_base + group) << 40;
                self.n += 1;
                group = 0;
            }
        }
        if (len % group_digits != 0) {
            self.ces[self.n] = @as(Ce, group_base + group) << 40;
            self.n += 1;
        }
        self.ces[0] = (@as(Ce, number_base + len) << 40) | (@as(Ce, widenS(0x20)) << 16) | widen(0x02);
        self.i = 0;
    }
};

/// The longest key (tailored or root) that starts with `first`: the first of each run, which
/// holds the longer keys first (`keyOrderHolds`).
fn longestKeyFrom(t: ?*const tl.Tailoring, first: u21) usize {
    var m: usize = 1;
    if (t) |tt| {
        const run = tailoredWith(tt, first).items;
        if (run.len > 0) m = @max(m, run[0].key_len);
    }
    if (rootEntry(first) & 1 != 0 and !suppressed(t, first)) {
        const run = rootContractions(first).items;
        if (run.len > 0) m = @max(m, run[0].key_len);
    }
    return m;
}

/// UTS #10 §10.1.3: [.AAAA.0020.0002][.BBBB.0000.0000] for a code point without an entry.
fn implicit(cp: u21, out: *[40]Ce) usize {
    var base: u32 = 0xFBC0 + (cp >> 15);
    var bbbb: u32 = (cp & 0x7FFF) | 0x8000;
    var lo: usize = 0;
    var hi: usize = rt.implicit.len;
    while (lo < hi) {
        const m = (lo + hi) / 2;
        const r = rt.implicit[m];
        if (r.hi < cp) lo = m + 1 else if (r.lo > cp) hi = m else {
            if (r.offset == 0) {
                base = @as(u32, r.base) + (cp >> 15);
            } else {
                base = r.base;
                bbbb = (cp - r.offset) | 0x8000;
            }
            break;
        }
    }
    out[0] = (@as(Ce, widen(base)) << 40) | (@as(Ce, widenS(0x20)) << 16) | widen(0x02);
    out[1] = @as(Ce, widen(bbbb)) << 40;
    return 2;
}

// ── the fast path for Latin text ────────────────────────────────────────────

// In the spirit of ICU's `CollationFastLatin` (collationfastlatin.cpp, collationfastlatinbuilder.cpp,
// Unicode License v3): a table per collation of the elements of each character below U+0180, built
// at compile time from the same data the full path reads, and a comparison that walks the UTF-8
// directly while both strings stay inside the table, falling back to the full path on anything
// else. Unlike ICU's 16-bit "mini" elements, the table keeps the run-time elements themselves, so
// every option is weighed by the full path's own functions; it bails out only where an element's
// context matters (a contraction it cannot tell, a mark that may follow, a variable element under
// `alternate = .shifted`, a digit under `numeric`) or the option needs the whole string
// (`backwards`).

/// The code points with an entry in a Latin table: Latin-1 and Latin Extended-A (ICU's
/// `CollationFastLatin::LATIN_LIMIT`). Their decompositions are a letter, or an ASCII letter and
/// one mark.
const latin_limit = 0x180;

/// The canonical decomposition of each Latin character: `first`, the character itself when it has
/// none, else an ASCII letter followed by `mark`.
const latin_nfd: struct { first: [latin_limit]u16, mark: [latin_limit]u21 } = blk: {
    @setEvalBranchQuota(1_000_000);
    var first: [latin_limit]u16 = undefined;
    var mark: [latin_limit]u21 = @splat(0);
    for (0..latin_limit) |cp| {
        var d: [8]u21 = undefined;
        const n = decompose(cp, &d);
        if (n == 1 and d[0] != cp) @compileError("a Latin character with a singleton decomposition");
        if (n > 1 and (n != 2 or d[0] >= 0x80 or ccc(d[1]) == 0)) @compileError("a Latin decomposition not an ASCII letter and one mark");
        first[cp] = d[0];
        if (n == 2) mark[cp] = d[1];
    }
    break :blk .{ .first = first, .mark = mark };
};

/// What a Latin table says about a character.
const LatinEntry = packed struct(u32) {
    kind: enum(u2) {
        /// The full path decides.
        bail,
        /// `len` elements at `off` of the pool, whatever precedes or follows (no key spans the
        /// character, unless a mark follows it).
        ces,
        /// A contraction may start here: `len` candidates at `off` of the contraction list, the
        /// longest first, the character alone (an empty suffix) last.
        head,
    },
    /// In the table's own pool and contraction list, else the root table's.
    own: bool = false,
    len: u5 = 0,
    off: u24 = 0,
};

/// A key that starts with a head character: the code points after it (NFD; one that is not a
/// Latin character never matches) and the elements of the whole key.
const LatinCont = struct {
    suffix: [max_suffix]u21 = @splat(0),
    len: u8,
    ce_off: u16,
    ce_len: u8,

    const max_suffix = 3;
};

const LatinTable = struct {
    map: [latin_limit]LatinEntry,
    ces: []const Ce,
    conts: []const LatinCont,
    /// Each character's primary word for `LatinIter.primaryStep`, derived from `map` (`primWord`).
    prim: [latin_limit]u32,
    /// The ASCII characters that start a suffix of some head's key: after a head, any other ASCII
    /// character leaves the head alone.
    head_next: u128,

    fn pool(self: *const LatinTable, e: LatinEntry) []const Ce {
        return if (e.own) self.ces else latin_root.ces;
    }

    fn contsOf(self: *const LatinTable, e: LatinEntry) []const LatinCont {
        return (if (e.own) self.conts else latin_root.conts)[e.off..][0..e.len];
    }
};

/// Whether the first element of `ces` that is not 0 (if any) has a primary weight: one that has
/// none may be ignorable after a variable element under `alternate = .shifted`, which a walk
/// started at a cut cannot know (`Iter.unsure`), so such a character is left to the full path.
fn firstPrimary(ces: []const Ce) bool {
    for (ces) |ce| if (ce != 0) return ceP(ce) != 0;
    return true;
}

/// Collects a table's own pool and contraction list at compile time.
const LatinBuilder = struct {
    t: ?*const tl.Tailoring,
    own: bool,
    ces: [4096]Ce = undefined,
    n_ces: usize = 0,
    conts: [256]LatinCont = undefined,
    n_conts: usize = 0,

    /// Append the elements of `key`'s match (or of the implicit weights of `key[0]` when nothing
    /// matches it alone): what `Iter.refill` loads.
    fn add(self: *LatinBuilder, key: []const u21) struct { off: usize, len: usize } {
        const off = self.n_ces;
        if (lookup(self.t, key)) |m| switch (m) {
            .root => |r| for (rt.ces[r.off..][0..r.len]) |v| self.push(fromRoot(v)),
            .tailored => |r| for (self.t.?.ces[r.off..][0..r.len]) |ce| self.push(ce),
        } else {
            if (key.len != 1) @compileError("no match for a key the table lists");
            var out: [40]Ce = undefined;
            const n = implicit(key[0], &out);
            for (out[0..n]) |ce| self.push(ce);
        }
        return .{ .off = off, .len = self.n_ces - off };
    }

    fn push(self: *LatinBuilder, ce: Ce) void {
        self.ces[self.n_ces] = ce;
        self.n_ces += 1;
    }

    fn cesEntry(self: *LatinBuilder, off: usize, len: usize) LatinEntry {
        if (len > std.math.maxInt(u5) or !firstPrimary(self.ces[off..][0..len])) return .{ .kind = .bail };
        return .{ .kind = .ces, .own = self.own, .len = @intCast(len), .off = @intCast(off) };
    }

    /// The entry of `cp` (comptime).
    fn entry(self: *LatinBuilder, cp: u21) LatinEntry {
        const t = self.t;
        const mark = latin_nfd.mark[cp];
        if (mark != 0) {
            const base: u21 = latin_nfd.first[cp];
            // a key that starts with the letter and its mark and goes on, or one that starts
            // with the mark, may take what follows the character
            if (longestKeyFrom(t, mark) > 1) return .{ .kind = .bail };
            var keys = keysFrom(t, base);
            while (keys.next()) |k| {
                if (k.len > 2 and k[1] == mark) return .{ .kind = .bail };
            }
            // `refill` at the letter: the letter and its mark as one key, else each alone
            if (lookup(t, &.{ base, mark }) != null) {
                const r = self.add(&.{ base, mark });
                return self.cesEntry(r.off, r.len);
            }
            const r = self.add(&.{base});
            const r2 = self.add(&.{mark});
            return self.cesEntry(r.off, r.len + r2.len);
        }
        const longest = longestKeyFrom(t, cp);
        if (longest == 1) {
            const r = self.add(&.{cp});
            return self.cesEntry(r.off, r.len);
        }
        if (longest > 1 + LatinCont.max_suffix) return .{ .kind = .bail };
        // a head: its keys, longest first (a key in both the tailoring and the root once), then
        // the character alone
        const first = self.n_conts;
        var len: usize = longest;
        while (len >= 2) : (len -= 1) {
            var keys = keysFrom(t, cp);
            while (keys.next()) |k| {
                if (k.len != len) continue;
                const dup = for (self.conts[first..self.n_conts]) |c| {
                    if (std.mem.eql(u21, c.suffix[0..c.len], k[1..])) break true;
                } else false;
                if (dup) continue;
                const r = self.add(k);
                var c: LatinCont = .{ .len = @intCast(k.len - 1), .ce_off = @intCast(r.off), .ce_len = @intCast(r.len) };
                @memcpy(c.suffix[0..c.len], k[1..]);
                self.conts[self.n_conts] = c;
                self.n_conts += 1;
            }
        }
        const r = self.add(&.{cp});
        self.conts[self.n_conts] = .{ .len = 0, .ce_off = @intCast(r.off), .ce_len = @intCast(r.len) };
        self.n_conts += 1;
        if (self.n_conts - first > std.math.maxInt(u5)) return .{ .kind = .bail };
        for (self.conts[first..self.n_conts]) |c| {
            if (!firstPrimary(self.ces[c.ce_off..][0..c.ce_len])) return .{ .kind = .bail };
        }
        return .{ .kind = .head, .own = self.own, .len = @intCast(self.n_conts - first), .off = @intCast(first) };
    }
};

/// The keys longer than one code point that start with `first` and are in use: the tailoring's,
/// then the root's contractions unless the tailoring suppresses them.
fn keysFrom(t: ?*const tl.Tailoring, first: u21) KeysFrom {
    return .{
        .t = t,
        .own = if (t) |tt| tailoredWith(tt, first) else .{ .items = &.{} },
        .root = if (rootEntry(first) & 1 != 0 and !suppressed(t, first)) rootContractions(first) else .{ .items = &.{} },
    };
}

const KeysFrom = struct {
    t: ?*const tl.Tailoring,
    own: EntryIter(tl.Entry),
    root: EntryIter(rt.Contraction),

    fn next(self: *KeysFrom) ?[]const u21 {
        while (self.own.next()) |e| {
            if (e.key_len > 1) return self.t.?.cps[e.key_off..][0..e.key_len];
        }
        const c = self.root.next() orelse return null; // root contractions are never one code point
        return rt.contraction_cps[c.key_off..][0..c.key_len];
    }
};

/// The Latin table of `t` (null: the root's), or null when it would be the root's.
fn buildLatin(comptime t: ?*const tl.Tailoring) ?LatinTable {
    comptime {
        @setEvalBranchQuota(50_000_000);
        var b: LatinBuilder = .{ .t = t, .own = t != null };
        var map: [latin_limit]LatinEntry = undefined;
        if (t) |tt| {
            // the characters whose entry can differ from the root's: a code point of their
            // decomposition stands in a key of the tailoring, or starts a suppressed contraction
            var touched: [latin_limit]bool = @splat(false);
            var marks: [64]u21 = undefined;
            var n_marks: usize = 0;
            const Note = struct {
                fn note(c: u21, tch: *[latin_limit]bool, ms: *[64]u21, nm: *usize) void {
                    if (c < latin_limit) {
                        tch[c] = true;
                    } else if (std.mem.findScalar(u21, &latin_nfd.mark, c) != null and std.mem.findScalar(u21, ms[0..nm.*], c) == null) {
                        ms[nm.*] = c;
                        nm.* += 1;
                    }
                }
            };
            for (tt.entries) |e| for (tt.cps[e.key_off..][0..e.key_len]) |c| Note.note(c, &touched, &marks, &n_marks);
            for (tt.suppressed) |c| Note.note(c, &touched, &marks, &n_marks);
            var any = false;
            for (0..latin_limit) |cp| {
                const m = latin_nfd.mark[cp];
                const hit = touched[cp] or (m != 0 and (touched[latin_nfd.first[cp]] or std.mem.findScalar(u21, marks[0..n_marks], m) != null));
                map[cp] = if (hit) b.entry(cp) else latin_root.map[cp];
                any = any or hit;
            }
            if (!any) return null;
        } else {
            for (0..latin_limit) |cp| map[cp] = b.entry(cp);
        }
        const ces = b.ces[0..b.n_ces].*;
        const conts = b.conts[0..b.n_conts].*;
        // the primary words and the head suffixes, from the finished map: an entry the table
        // shares with the root's points into the root's pool and contraction list
        var prim: [latin_limit]u32 = undefined;
        var head_next: u128 = 0;
        for (map, &prim) |e, *w| {
            const pool: []const Ce = if (e.own or t == null) &ces else latin_root.ces;
            const cl: []const LatinCont = if (e.own or t == null) &conts else latin_root.conts;
            w.* = primWord(e, pool, cl);
            if (e.kind == .head) for (cl[e.off..][0..e.len]) |c| {
                if (c.len > 0 and c.suffix[0] < 0x80) head_next |= @as(u128, 1) << @intCast(c.suffix[0]);
            };
        }
        for (0..10) |d| prim['0' + d] |= prim_digit;
        return .{ .map = map, .ces = &ces, .conts = &conts, .prim = prim, .head_next = head_next };
    }
}

// The primary word of a Latin character (`LatinTable.prim`): after ICU's `CollationFastLatin`
// `primaries[]` (collationfastlatin.cpp, ICU 76, Unicode License v3), which `compareUTF8` reads
// first and leaves only when it is 0. Here the word is the primary weight of the character's one
// element that has one, `<< 8`, and flags in the low byte; a flag set under the collator's options
// (`LatinCtx.prim_mask`) sends the character to the table's entry (`LatinIter.load`). ICU's own
// weights are two-byte mini primaries; these stay the module's 24-bit ones, so the word is the
// weight itself and nothing past the primary level needs a second table.

/// The character has no single primary weight: none (completely ignorable), several (an expansion
/// such as "ß"), or the entry bails out.
const prim_multi: u32 = 1 << 0;
/// Its primary is variable under some `max_variable` (under `alternate = .shifted` it may be ignorable).
const prim_variable: u32 = 1 << 1;
/// An ASCII digit (under `numeric` it starts a number).
const prim_digit: u32 = 1 << 2;
/// A contraction may start here: the weight is the character's alone, taken when what follows
/// starts none of its keys (`LatinTable.head_next`).
const prim_head: u32 = 1 << 3;
/// Set in every word: a mask with it sends every character to the table's entries (a `[reorder]`
/// that `TableFacts.latin_raw` does not allow to leave out).
const prim_any: u32 = 1 << 4;

fn primWord(e: LatinEntry, pool: []const Ce, conts: []const LatinCont) u32 {
    const ces: []const Ce = switch (e.kind) {
        .bail => return prim_any | prim_multi,
        .ces => pool[e.off..][0..e.len],
        // the head alone: the last candidate, the empty suffix
        .head => blk: {
            const c = conts[e.off..][0..e.len][e.len - 1];
            if (c.len != 0) @compileError("a head's last candidate is not the head alone");
            break :blk pool[c.ce_off..][0..c.ce_len];
        },
    };
    var p: u32 = 0;
    var variable = false;
    for (ces) |ce| {
        if (ceP(ce) == 0) continue;
        if (p != 0) return prim_any | prim_multi;
        p = ceP(ce);
        for ([_]MaxVariable{ .space, .punct, .symbol, .currency }) |mv| variable = variable or isVariable(ce, variableTop(mv));
    }
    if (p == 0) return prim_any | prim_multi;
    return (p << 8) | prim_any | (if (variable) prim_variable else 0) | (if (e.kind == .head) prim_head else 0);
}

const latin_root: LatinTable = buildLatin(null).?;

/// What a comparison or a sort key on the fast path needs of the collator's options.
const LatinCtx = struct {
    moves: []const tl.Reorder,
    shifted: bool,
    var_top: u32,
    numeric: bool,
    /// For the case and tertiary levels, after `addCase` (most comparisons end at the primary one).
    case_first: CaseFirst = .off,
    upper_first: bool = false,
    case_primary: bool = false,
    /// The flags of a primary word (`LatinTable.prim`) that send its character to the table's
    /// entry under these options, `prim_head` aside (`LatinIter.primaryStep`).
    prim_mask: u32,

    /// `c` has no `reorder` of its own (the fast path leaves that to the full path). Inline, as
    /// every helper `compare` calls with the collator: a call that passed it on copied it.
    inline fn init(c: *const Collator) LatinCtx {
        var x: LatinCtx = .{
            .moves = if (c.tailoring) |t| t.reorder else &.{},
            .shifted = c.shifted(),
            .var_top = variableTop(c.options.max_variable),
            .numeric = c.options.numeric,
            .prim_mask = 0,
        };
        x.setMoves(x.moves);
        return x;
    }

    /// The primary weights moved by `moves` (none: as they are), and the mask that goes with it:
    /// the primary words hold unmoved weights.
    fn setMoves(self: *LatinCtx, moves: []const tl.Reorder) void {
        self.moves = moves;
        self.prim_mask = prim_multi | prim_head |
            (if (self.shifted) prim_variable else 0) |
            (if (self.numeric) prim_digit else 0) |
            (if (moves.len != 0) prim_any else 0);
    }

    inline fn addCase(self: *LatinCtx, c: *const Collator) void {
        self.case_first = if (c.options.case_level) .off else c.caseFirst();
        self.upper_first = c.caseFirst() == .upper;
        self.case_primary = c.options.strength == .primary;
    }

    /// `Iter.weight` for an element that is not variable and follows no variable one.
    fn weight(self: *const LatinCtx, comptime level: Level, ce: Ce) u32 {
        return switch (level) {
            .primary => if (self.moves.len == 0) ceP(ce) else reordered(self.moves, ce),
            .secondary => ceS(ce),
            .case => caseWeightOf(self.case_primary, self.upper_first, ce),
            .tertiary => cased(self.case_first, ce),
            .quaternary => if (ce == 0) 0 else 0xFFFFFF,
        };
    }
};

/// `nextWeight`'s answer when the full path must decide (no weight has all bits set).
const latin_bail: u32 = std.math.maxInt(u32);
/// `nextCe`'s end of the string and its answer when the full path must decide: no element has
/// case bits 3, so both are above every element.
const latin_end: Ce = std.math.maxInt(Ce) - 1;
const latin_bail_ce: Ce = std.math.maxInt(Ce);

/// The elements of a string on the fast path, one character (or contraction) at a time.
const LatinIter = struct {
    tbl: *const LatinTable,
    s: []const u8,
    pos: usize,
    /// Elements of the last character not returned yet.
    ces: []const Ce = &.{},

    /// The weight of the next element at `level` that is not zero there; 0 at the end,
    /// `latin_bail` where the full path must decide.
    inline fn nextWeight(self: *LatinIter, x: *const LatinCtx, comptime level: Level) u32 {
        while (true) {
            if (level == .primary and self.ces.len == 0 and self.pos < self.s.len) {
                if (self.primaryStep(x)) |w| return w;
            }
            const ce = self.nextCe(x);
            if (ce >= latin_end) return if (ce == latin_end) 0 else latin_bail;
            const w = x.weight(level, ce);
            if (w != 0) return w;
        }
    }

    /// The next element; `latin_end` at the end, `latin_bail_ce` where the full path must decide.
    inline fn nextCe(self: *LatinIter, x: *const LatinCtx) Ce {
        while (self.ces.len == 0) {
            if (self.pos >= self.s.len) return latin_end;
            if (!self.load(x)) return latin_bail_ce;
        }
        const ce = self.ces[0];
        self.ces = self.ces[1..];
        // a variable element changes the weights of what follows it (no character of the table
        // starts with an element whose weight depends on one before it: `firstPrimary`)
        if (x.shifted and isVariable(ce, x.var_top)) return latin_bail_ce;
        return ce;
    }

    /// The primary weight of the character at `pos` from its primary word, when one word tells
    /// it (`LatinTable.prim`); null sends the character to `load`, which decides as before. The
    /// conditions are `load`'s: a byte after the character that may be a mark of it goes to
    /// `load` (which bails out), and so does a head that what follows may continue. `ces` is
    /// empty and `pos` inside the string.
    inline fn primaryStep(self: *LatinIter, x: *const LatinCtx) ?u32 {
        if (builtin.is_test and test_hooks.no_prim_words) return null;
        const s = self.s;
        const b0 = s[self.pos];
        var cp: u21 = b0;
        var q = self.pos + 1;
        if (b0 >= 0x80) {
            if (b0 -% 0xC2 > 0xC5 - 0xC2 or q >= s.len) return null;
            const b1 = s[q];
            if (b1 & 0xC0 != 0x80) return null;
            cp = (@as(u21, b0 & 0x1F) << 6) | (b1 & 0x3F);
            q += 1;
        }
        const w = self.tbl.prim[cp];
        const f = w & x.prim_mask;
        if (q < s.len) {
            const nb = s[q];
            if (nb >= 0x80) {
                // a mark, or a character of the table that a head's key may take
                if (f != 0 or nb -% 0xC2 > 0xC5 - 0xC2) return null;
            } else if (f != 0 and (f != prim_head or (self.tbl.head_next >> @intCast(nb)) & 1 != 0)) return null;
        } else if (f & ~prim_head != 0) return null;
        self.pos = q;
        if (builtin.is_test) test_hooks.prim_steps += 1;
        return w >> 8;
    }

    /// Load the elements of the character (or contraction) at `pos`; false where the full path
    /// must decide.
    inline fn load(self: *LatinIter, x: *const LatinCtx) bool {
        const s = self.s;
        var p = self.pos;
        const cp = latinDecode(s, &p) orelse return false;
        if (x.numeric and cp -% '0' < 10) return false;
        const e = self.tbl.map[cp];
        switch (e.kind) {
            .bail => return false,
            .ces => {
                self.ces = self.tbl.pool(e)[e.off..][0..e.len];
            },
            .head => {
                const m = matchHead(self.tbl, s, e, p) orelse return false;
                self.ces = m.ces;
                p = m.end;
            },
        }
        // what follows may be a mark of this character: only a Latin character or ASCII may
        if (p < s.len) {
            const b = s[p];
            if (b >= 0x80 and (b < 0xC2 or b > 0xC5)) return false;
        }
        self.pos = p;
        return true;
    }
};

/// The elements of a head's longest key and where it ends.
const HeadMatch = struct { ces: []const Ce, end: usize };

/// The longest key of head `e` (in `tbl`) that the characters at `s[p..]` continue; null where
/// the full path must decide. Not inline: `load` is, and most characters are no head. Takes no
/// iterator, so the callers' stay in registers.
noinline fn matchHead(tbl: *const LatinTable, s: []const u8, e: LatinEntry, p: usize) ?HeadMatch {
    for (tbl.contsOf(e)) |c| {
        var q = p;
        const matched = for (c.suffix[0..c.len]) |want| {
            if (q >= s.len) break false;
            const z = latinDecode(s, &q) orelse return null;
            const zb = latin_nfd.first[z];
            // a decomposed character whose letter continues the key: the key takes the
            // letter and leaves its mark
            if (zb != z) {
                if (zb == want) return null;
                break false;
            }
            if (z != want) break false;
        } else true;
        if (matched) return .{ .ces = tbl.pool(e)[c.ce_off..][0..c.ce_len], .end = q };
    }
    return null; // not reached: the last candidate, the head alone, always matches
}

/// One level of `Collator.latinCompare`.
fn latinLevel(tbl: *const LatinTable, x: *const LatinCtx, comptime level: Level, a: []const u8, b: []const u8, from: usize) ?std.math.Order {
    var ia: LatinIter = .{ .tbl = tbl, .s = a, .pos = from };
    var ib: LatinIter = .{ .tbl = tbl, .s = b, .pos = from };
    while (true) {
        const wa = ia.nextWeight(x, level);
        const wb = ib.nextWeight(x, level);
        if (wa == latin_bail or wb == latin_bail) return null;
        if (wa != wb) return std.math.order(wa, wb);
        if (wa == 0) return .eq;
    }
}

/// For the module's tests only: the fast path for Latin text against the full path.
pub const test_hooks = if (builtin.is_test) struct {
    /// Turns the fast path off in `compare` and `sortKey`.
    pub var no_fast_latin = false;
    /// Turns the single walk of the full path's sort keys off: a walk per level.
    pub var no_one_walk = false;
    /// Turns the primary words off: every character goes to the Latin table's entries.
    pub var no_prim_words = false;
    /// Characters whose primary weight came from their primary word.
    pub var prim_steps: usize = 0;
    /// Turns `Iter.alone` off: every character goes through the NFD queue and the lookups.
    pub var no_alone = false;
    /// Characters whose elements `Iter.alone` loaded.
    pub var alone_steps: usize = 0;
    /// Calls of `Iter.nextSecondary`: the work of `Backwards`.
    pub var secondary_steps: usize = 0;

    /// What the fast path answers in `compare` (after the shared prefix), null where it leaves
    /// the comparison to the full path.
    pub fn latinCompare(c: Collator, a: []const u8, b: []const u8) ?std.math.Order {
        const same = commonPrefix(a, b) orelse return .eq;
        const facts = tableFacts(c.tailoring);
        return c.latinCompare(facts, a, b, c.safeCut(facts, a, b, same));
    }

    /// How many characters of `s` the primary level of `compare` weighs by their primary words
    /// (`LatinIter.primaryStep`); null where the fast path leaves `s` to the full path.
    pub fn primaryWords(c: Collator, s: []const u8) ?usize {
        const facts = tableFacts(c.tailoring) orelse return null;
        var x: LatinCtx = .init(&c);
        if (facts.latin_raw) x.setMoves(&.{});
        const was = prim_steps;
        prim_steps = 0;
        defer prim_steps = was;
        var it: LatinIter = .{ .tbl = facts.latin, .s = s, .pos = 0 };
        while (true) {
            const w = it.nextWeight(&x, .primary);
            if (w == latin_bail) return null;
            if (w == 0) return prim_steps;
        }
    }

    /// `compare` on the full path.
    pub fn compareFull(c: Collator, a: []const u8, b: []const u8) std.math.Order {
        const was = no_fast_latin;
        no_fast_latin = true;
        defer no_fast_latin = was;
        return c.compare(a, b);
    }

    /// `sortKey` on the full path.
    pub fn sortKeyFull(c: Collator, gpa: std.mem.Allocator, s: []const u8) error{OutOfMemory}![]u8 {
        const was = no_fast_latin;
        no_fast_latin = true;
        defer no_fast_latin = was;
        return c.sortKeyAlloc(gpa, s);
    }

    /// `sortKey` on the full path, walking the string once per level.
    pub fn sortKeyPerLevel(c: Collator, gpa: std.mem.Allocator, s: []const u8) error{OutOfMemory}![]u8 {
        const was = .{ no_fast_latin, no_one_walk };
        no_fast_latin = true;
        no_one_walk = true;
        defer no_fast_latin = was[0];
        defer no_one_walk = was[1];
        return c.sortKeyAlloc(gpa, s);
    }
} else struct {};

/// The Latin character at `s[p.*..]` (advancing `p`), null for anything else (ill-formed too).
fn latinDecode(s: []const u8, p: *usize) ?u21 {
    const b0 = s[p.*];
    if (b0 < 0x80) {
        p.* += 1;
        return b0;
    }
    if (b0 < 0xC2 or b0 > 0xC5 or p.* + 1 >= s.len) return null;
    const b1 = s[p.* + 1];
    if (b1 & 0xC0 != 0x80) return null;
    p.* += 2;
    return (@as(u21, b0 & 0x1F) << 6) | (b1 & 0x3F);
}

// ── tests of the private tables ─────────────────────────────────────────────

/// Every generated table: the default collations and the variants.
const tables = tl.all ++ tl.variants;

test "data bounds the code relies on: decomposition length, combining classes, weights" {
    var d: [8]u21 = undefined;
    var cp: u21 = 0;
    while (cp <= 0x10FFFF) : (cp += 1) {
        // a canonical decomposition has at most 4 code points (UAX #15; Hangul 3)
        const n = decompose(cp, &d);
        try std.testing.expect(n >= 1 and n <= 4);
    }
    // nothing below U+0300 has a combining class; U+0080..BF have no canonical decomposition
    cp = 0;
    while (cp < 0x300) : (cp += 1) try std.testing.expectEqual(@as(u8, 0), unitext.combiningClass(cp));
    cp = 0x80;
    while (cp < 0xC0) : (cp += 1) {
        if (unitext.decomposition(cp)) |dc| try std.testing.expect(dc.tag != null);
    }
    // no weight sits on the bounds of the variable range; secondary weights fit their 22 bits and
    // are never 1 (`nextSecondary`'s merge separator); tertiary weights leave the top two bits of
    // a 16-bit key weight to the case rank (`cased`)
    for (rt.ces) |v| {
        const ce = fromRoot(v);
        try std.testing.expect(widenS((v >> 6) & 0x1FF) <= 0x3FFFFF);
        try std.testing.expect(ceS(ce) != 1 and ceT(ce) < 1 << 14);
        try std.testing.expect(ceP(ce) != var_lo and ceP(ce) != var_hi);
    }
    for (&tables) |*t| for (t.ces) |ce| {
        try std.testing.expect(ceS(ce) != 1 and ceT(ce) < 1 << 14);
        try std.testing.expect(ceP(ce) != var_lo and ceP(ce) != var_hi);
    };
}

test "data bounds the code relies on: a key that starts with a mark is made of marks, or is two code points long" {
    // so a key that starts at a non-first element of a canonical segment is loaded with that
    // segment; or, two code points long (Burmese U+1037 U+1038, a dot below and a visarga), it
    // needs the next segment only when its mark ends the segment, and `Queue.compact` then moves
    // nothing but the key's first code point, which `refill` has read already
    for (rt.contractions) |c| {
        const key = rt.contraction_cps[c.key_off..][0..c.key_len];
        if (ccc(key[0]) != 0) for (key) |k| try std.testing.expect(ccc(k) != 0);
    }
    var mixed: usize = 0;
    for (&tables) |*t| for (t.entries) |e| {
        const key = t.cps[e.key_off..][0..e.key_len];
        if (ccc(key[0]) == 0) continue;
        const marks = for (key) |k| {
            if (ccc(k) == 0) break false;
        } else true;
        if (!marks) {
            try std.testing.expectEqual(@as(usize, 2), key.len);
            mixed += 1;
        }
    };
    try std.testing.expectEqual(@as(usize, 1), mixed);
}

test "data bounds the code relies on: every table entry fits its lists, the key and the element buffers" {
    const it: Iter = undefined;
    const max_key = 16; // `Iter.refill`'s key buffer; `Queue.fill` needs room for it too
    for (rt.contractions) |c| {
        try std.testing.expect(c.key_len >= 2 and c.key_len <= max_key);
        try std.testing.expect(@as(usize, c.key_off) + c.key_len <= rt.contraction_cps.len);
        try std.testing.expect(c.ce_len <= it.ces.len and @as(usize, c.ce_off) + c.ce_len <= rt.ces.len);
    }
    var cp: u21 = 0;
    while (cp <= 0x10FFFF) : (cp += 1) {
        const e = rootEntry(cp);
        const len = (e >> 1) & 0x1F;
        try std.testing.expect(len <= it.ces.len and (e >> 8) + len <= rt.ces.len);
    }
    for (&tables) |*t| for (t.entries) |e| {
        try std.testing.expect(e.key_len >= 1 and e.key_len <= max_key);
        try std.testing.expect(@as(usize, e.key_off) + e.key_len <= t.cps.len);
        try std.testing.expect(e.ce_len <= it.ces.len and @as(usize, e.ce_off) + e.ce_len <= t.ces.len);
    };
}

test "data bounds the code relies on: digits and the primaries of numbers" {
    // every digit has one root element of its own value and stands in no key but, in
    // en-US-POSIX, alone: so a number never takes the start of a contraction
    var digits: usize = 0;
    var cp: u21 = 0;
    while (cp <= 0x10FFFF) : (cp += 1) {
        const d = digitOf(cp) orelse {
            if (unitext.decimalValue(cp) != null) try std.testing.expectEqual(@as(u32, 0), rootEntry(cp));
            continue;
        };
        digits += 1;
        const e = rootEntry(cp);
        try std.testing.expectEqual(@as(u32, 1 << 1), e & 0xFF);
        try std.testing.expectEqual(zero_primary + d, rt.ces[e >> 8] >> 15);
    }
    try std.testing.expectEqual(@as(usize, 760), digits); // Nd of Unicode 16
    for (rt.contraction_cps) |k| try std.testing.expect(digitOf(k) == null);
    for (&tables) |*t| for (t.entries) |e| {
        if (e.key_len > 1) for (t.cps[e.key_off..][0..e.key_len]) |k| try std.testing.expect(digitOf(k) == null);
    };
    // no other element uses the primaries of the numbers
    for (rt.ces) |v| try std.testing.expect(ceP(fromRoot(v)) <= number_base or ceP(fromRoot(v)) > number_base + max_digits);
    for (&tables) |*t| for (t.ces) |ce| try std.testing.expect(ceP(ce) <= number_base or ceP(ce) > number_base + max_digits);
    // the numbers lie after the last currency sign, so `max_variable = .currency` ends before them,
    // and their first primary moves with the digit group, which starts at "0"
    try std.testing.expectEqual(zero_primary - 1, @as(u32, rt.groups[3].hi));
    try std.testing.expectEqual(zero_primary, @as(u32, rt.groups[4].lo));
    try std.testing.expectEqual(number_base, widen(rt.groups[3].hi));
    // a full group fits 24 bits, and a number of 254 digits the element buffer
    try std.testing.expect(group_base + 9_999_999 <= 0xFFFFFF);
    try std.testing.expect(1 + (max_digits + group_digits - 1) / group_digits <= 40);
}

test "decode: utf8Step's answer for every lead byte and second byte, and third bytes at the bounds" {
    const thirds = [_]u8{ 0x00, 0x41, 0x7F, 0x80, 0x9F, 0xA0, 0xBF, 0xC0, 0xE0, 0xFF };
    var buf: [4]u8 = undefined;
    for (0..256) |x0| for (0..256) |x1| for (thirds) |x2| for (1..4) |len| {
        buf = .{ @intCast(x0), @intCast(x1), x2, 0x80 };
        // and one byte past the string's end
        const s = buf[0..len];
        var p: usize = 0;
        const got = decode(s, &p);
        var q: usize = 0;
        const want = decodeSlow(s, &q);
        if (got != want or p != q) {
            std.debug.print("{x}: decode {x} len {d}, utf8Step {x} len {d}\n", .{ s, got, p, want, q });
            return error.TestUnexpectedResult;
        }
    };
}

test "commonPrefix: std.mem.findDiff's answer, the difference at every place of the chunks" {
    var a: [70]u8 = undefined;
    var b: [70]u8 = undefined;
    for (&a, 0..) |*x, i| x.* = @intCast('a' + i % 26);
    for (0..a.len + 1) |la| for (0..a.len + 1) |lb| {
        @memcpy(b[0..lb], a[0..lb]);
        try std.testing.expectEqual(std.mem.findDiff(u8, a[0..la], b[0..lb]), commonPrefix(a[0..la], b[0..lb]));
        if (lb > 0) {
            b[lb - 1] ^= 0x20;
            try std.testing.expectEqual(std.mem.findDiff(u8, a[0..la], b[0..lb]), commonPrefix(a[0..la], b[0..lb]));
            b[@min(lb - 1, lb / 3)] ^= 0x40;
            try std.testing.expectEqual(std.mem.findDiff(u8, a[0..la], b[0..lb]), commonPrefix(a[0..la], b[0..lb]));
        }
    };
}

test "derived tables: every non-first code point of a key is unsafe, the ASCII shortcut is the lookup's answer" {
    const T = struct {
        fn check(t: ?*const tl.Tailoring) !void {
            const f = tableFacts(t).?;
            for (rt.contractions) |c| {
                for (rt.contraction_cps[c.key_off..][1..c.key_len]) |k| try std.testing.expect(f.unsafe(k));
            }
            if (t) |tt| for (tt.entries) |e| {
                for (tt.cps[e.key_off..][1..e.key_len]) |k| try std.testing.expect(f.unsafe(k));
            };
            for (0..0x80) |cp| {
                const simple = (f.simple_ascii >> @intCast(cp)) & 1 != 0;
                const key = [1]u21{@intCast(cp)};
                const m = lookup(t, &key);
                const plain = longestKeyFrom(t, @intCast(cp)) == 1 and m != null and m.? == .root and m.?.root.len == 1;
                // the shortcut only where the lookups give one root element and look no further;
                // in the root exactly there (a tailoring may leave out more: cost only)
                if (simple) try std.testing.expect(plain);
                if (t == null) try std.testing.expectEqual(plain, simple);
                if (simple) try std.testing.expectEqual(fromRoot(rt.ces[m.?.root.off]), ascii_ces[cp]);
            }
        }
    };
    try T.check(null);
    for (&tl.all) |*t| try T.check(t);
    for (&tl.variants) |*t| try T.check(t);
    try std.testing.expect(!tableFacts(null).?.unsafe('a'));
    try std.testing.expect(tableFacts(find("cs")).?.unsafe('h'));
    // a copy is not one of the module's tables
    var copy = tl.all[0];
    _ = &copy;
    try std.testing.expect(tableFacts(&copy) == null);
}

test "derived tables: the NFD bits are decompose's and ccc's, keys are in the order the searches need, first_cps has every key's first code point" {
    var cp: u21 = 0;
    var d: [8]u21 = undefined;
    while (cp < nfd_limit) : (cp += 1) {
        const n = decompose(cp, &d);
        try std.testing.expectEqual(n == 1 and d[0] == cp and ccc(cp) == 0, plainCp(cp));
        try std.testing.expectEqual(ccc(d[0]) == 0, startsSegment(cp));
    }
    cp = cjk_lo;
    while (cp <= cjk_hi) : (cp += 1) {
        const n = decompose(cp, &d);
        try std.testing.expect(n == 1 and d[0] == cp and ccc(cp) == 0);
        try std.testing.expect(plainCp(cp) and startsSegment(cp));
    }
    // past both: the queue decides
    for ([_]u21{ nfd_limit, cjk_lo - 1, cjk_hi + 1, 0xAC00, 0xFFFD, 0x10FFFF }) |x| {
        try std.testing.expect(!plainCp(x) and !startsSegment(x));
    }
    try std.testing.expect(keyOrderHolds(&rt.contraction_cps, &rt.contractions));
    // a root entry's contraction bit is set exactly where root keys start (`Iter.aloneHead`
    // reads the first of the run), and `root_heads` finds `runOf`'s run
    cp = 0;
    while (cp <= 0x10FFFF) : (cp += 1) {
        const run = rootContractions(cp).items;
        try std.testing.expectEqual(rootEntry(cp) & 1 != 0, run.len != 0);
        const want = runOf(rt.Contraction, &rt.contractions, &rt.contraction_cps, cp);
        try std.testing.expectEqual(want.len, run.len);
        if (run.len != 0) try std.testing.expectEqual(want.ptr, run.ptr);
    }
    for ([_][]const tl.Tailoring{ &tl.all, &tl.variants }) |list| for (list) |*t| {
        try std.testing.expect(keyOrderHolds(t.cps, t.entries));
        const f = tableFacts(t).?;
        for (t.entries) |e| {
            const c = t.cps[e.key_off];
            if (plainCp(c)) try std.testing.expect((f.first_cps[(c >> 6) & 3] >> @intCast(c & 63)) & 1 != 0);
        }
    };
    try std.testing.expectEqualSlices(u64, &@as([4]u64, @splat(0)), &tableFacts(null).?.first_cps);
    // ar's presentation forms (U+FB50 …) set no bit: its letters stay with `Iter.alone`
    const ar = tableFacts(find("ar")).?;
    try std.testing.expect((ar.first_cps[0] >> 0x28) & 1 == 0);
    // the binary search finds every key of every run, and nothing that is not one
    for (rt.contractions) |c| {
        const key = rt.contraction_cps[c.key_off..][0..c.key_len];
        const got = findKey(rt.Contraction, rootContractions(key[0]).items, &rt.contraction_cps, key).?;
        try std.testing.expectEqual(c, got);
        var other: [16]u21 = undefined;
        @memcpy(other[0..key.len], key);
        other[key.len - 1] +%= 1;
        if (findKey(rt.Contraction, rootContractions(key[0]).items, &rt.contraction_cps, other[0..key.len])) |hit| {
            try std.testing.expectEqualSlices(u21, other[0..key.len], rt.contraction_cps[hit.key_off..][0..hit.key_len]);
        }
        try std.testing.expect(findKey(rt.Contraction, rootContractions(key[0]).items, &rt.contraction_cps, key[0..1]) == null);
    }
    for (&tables) |*t| for (t.entries) |e| {
        const key = t.cps[e.key_off..][0..e.key_len];
        try std.testing.expectEqual(e, findTailored(t, key).?);
    };
}

test "derived tables: a character Iter.alone loads gives the queue's elements, before a starter, a mark or nothing" {
    const T = struct {
        fn check(c: *const Collator, s: []const u8) !void {
            var with: [80]Ce = undefined;
            var without: [80]Ce = undefined;
            const a = fullCes(c, s, &with);
            test_hooks.no_alone = true;
            defer test_hooks.no_alone = false;
            const b = fullCes(c, s, &without);
            if (!std.mem.eql(Ce, a, b)) {
                std.debug.print("{s} \"{f}\": alone {any}, queue {any}\n", .{ c.locale(), std.unicode.fmtUtf8(s), a, b });
                return error.TestUnexpectedResult;
            }
        }
    };
    // the root and tables with keys of their own (th: SARA AM; sr: suppressed contractions), and
    // the root and ar under `numeric` (ASCII and Arabic-Indic digits)
    const Case = struct { t: ?*const tl.Tailoring, numeric: bool = false };
    const cases = [_]Case{
        .{ .t = null },                        .{ .t = find("th") }, .{ .t = find("ru") }, .{ .t = find("ar") },
        .{ .t = find("el") },                  .{ .t = find("cs") }, .{ .t = find("sr") }, .{ .t = null, .numeric = true },
        .{ .t = find("ar"), .numeric = true },
    };
    const followers = [_][]const u8{ "", "x", "\u{301}", "\u{E48}", "\u{E01}", "\u{4E00}", "\u{AC00}", "\xff", "1", "\u{301}a", "\u{E48}\u{E48}", "\u{301}\u{3042}", "\u{302A}", "\u{E01}\u{E48}" };
    for (cases) |k| {
        const c: Collator = .{ .tailoring = k.t, .options = .{ .numeric = k.numeric } };
        var cp: u21 = 0;
        while (cp < nfd_limit + 0x80) : (cp += 1) {
            if (cp >= 0xD800 and cp < 0xE000) continue;
            var buf: [16]u8 = undefined;
            const n = std.unicode.utf8Encode(cp, &buf) catch unreachable;
            for (followers) |fw| {
                @memcpy(buf[n..][0..fw.len], fw);
                try T.check(&c, buf[0 .. n + fw.len]);
            }
        }
        cp = cjk_lo - 2;
        while (cp <= cjk_hi + 2) : (cp += 97) {
            var buf: [8]u8 = undefined;
            const n = std.unicode.utf8Encode(cp, &buf) catch unreachable;
            try T.check(&c, buf[0..n]);
        }
    }
    // every table, a few characters each: its keys' first code points among them (the module's
    // own tables: a copy gets no shortcut)
    for ([_][]const tl.Tailoring{ &tl.all, &tl.variants }) |list| for (list) |*t| {
        const c: Collator = .{ .tailoring = t };
        for (t.entries) |e| {
            var buf: [16]u8 = undefined;
            const n = std.unicode.utf8Encode(t.cps[e.key_off], &buf) catch continue;
            try T.check(&c, buf[0..n]);
            buf[n] = 'a';
            try T.check(&c, buf[0 .. n + 1]);
        }
        try T.check(&c, "\u{430}\u{3B1}\u{627}\u{E01}\u{4E00}a");
    };
}

/// The elements `Iter` loads for `s`.
fn fullCes(c: *const Collator, s: []const u8, out: []Ce) []const Ce {
    var it: Iter = .init(c, s);
    var n: usize = 0;
    while (it.nextCe()) |ce| : (n += 1) out[n] = ce;
    return out[0..n];
}

test "Backwards: with every place kept already, the way to a chunk is walked whole" {
    // what a segment of more than 2^23 weights comes to; the places are all the segment's start here
    var s: [2000]u8 = undefined;
    for (0..1000) |i| s[2 * i ..][0..2].* = if (i % 3 == 1) "\u{E9}".* else "eo".*;
    var all: [2000]u32 = undefined;
    var it: Iter = .init(&Collator.root, &s);
    var n: usize = 0;
    while (it.nextSecondary()) |w| : (n += 1) all[n] = w;
    try std.testing.expect(n > 4 * Backwards.chunk);
    var b: Backwards = undefined;
    b.start(&Collator.root, &s);
    for (b.marks[1..]) |*m| m.* = b.marks[0];
    b.n_marks = Backwards.max_marks;
    while (b.next()) |w| {
        n -= 1;
        try std.testing.expectEqual(all[n], w);
        try std.testing.expectEqual(@as(usize, Backwards.max_marks), b.n_marks);
    }
    try std.testing.expectEqual(@as(usize, 0), n);
}

/// The elements `LatinIter` loads for `s`, null where it bails out.
fn latinCes(tbl: *const LatinTable, s: []const u8, out: []Ce) ?[]const Ce {
    const x: LatinCtx = .init(&Collator.root);
    var it: LatinIter = .{ .tbl = tbl, .s = s, .pos = 0 };
    var n: usize = 0;
    while (true) {
        if (it.ces.len == 0) {
            if (it.pos >= s.len) return out[0..n];
            if (!it.load(&x)) return null;
            continue;
        }
        out[n] = it.ces[0];
        it.ces = it.ces[1..];
        n += 1;
    }
}

test "derived tables: a Latin table's elements are Iter's, alone and before or after any Latin character" {
    var buf: [16]u8 = undefined;
    var fa: [64]Ce = undefined;
    var la: [64]Ce = undefined;
    const T = struct {
        /// `s` gives Iter's elements on the fast path, or bails out; returns whether it answered.
        fn check(c: *const Collator, tbl: *const LatinTable, s: []const u8, f: []Ce, l: []Ce) !bool {
            const got = latinCes(tbl, s, l) orelse return false;
            const want = fullCes(c, s, f);
            if (!std.mem.eql(Ce, want, got)) {
                std.debug.print("{s} {x}: {any} on the fast path, {any} on the full path\n", .{ c.locale(), s, got, want });
                return error.TestUnexpectedResult;
            }
            return true;
        }
        fn enc(cps: []const u21, out: []u8) []const u8 {
            var n: usize = 0;
            for (cps) |cp| n += std.unicode.utf8Encode(cp, out[n..]) catch unreachable;
            return out[0..n];
        }
    };
    var own_tables: usize = 0;
    for (0..1 + tl.all.len + tl.variants.len) |i| {
        // the module's own tables (`tableFacts` knows them by address)
        const t: ?*const tl.Tailoring = if (i == 0) null else if (i <= tl.all.len) &tl.all[i - 1] else &tl.variants[i - 1 - tl.all.len];
        const c: Collator = .{ .tailoring = t };
        const tbl = tableFacts(t).?.latin;
        if (t != null and tbl == &latin_root) continue;
        own_tables += 1;
        var answered: usize = 0;
        for (0..latin_limit) |x| {
            const own = t == null or tbl.map[x] != latin_root.map[x];
            // alone, and before or after every Latin character (all pairs in the root, pairs with
            // an entry of its own in a tailoring)
            if (try T.check(&c, tbl, T.enc(&.{@intCast(x)}, &buf), &fa, &la)) answered += 1;
            for (0..latin_limit) |y| {
                if (!own and tbl.map[y] == latin_root.map[y]) continue;
                _ = try T.check(&c, tbl, T.enc(&.{ @intCast(x), @intCast(y) }, &buf), &fa, &la);
            }
            // a head's keys, each cut short, and followed by every Latin character
            if (tbl.map[x].kind == .head) for (tbl.contsOf(tbl.map[x])) |k| {
                for (0..k.len + 1) |cut| for (0..latin_limit) |y| {
                    var cps: [1 + LatinCont.max_suffix + 1]u21 = undefined;
                    cps[0] = @intCast(x);
                    @memcpy(cps[1..][0..cut], k.suffix[0..cut]);
                    cps[1 + cut] = @intCast(y);
                    _ = try T.check(&c, tbl, T.enc(cps[0 .. cut + 2], &buf), &fa, &la);
                };
            };
        }
        // every ASCII letter takes the fast path
        try std.testing.expect(answered >= 52);
        // the first element of an entry that is not completely ignorable has a primary weight, so
        // no element whose weight depends on a variable element before a cut starts a character
        // (`alternate = .shifted`; the builder leaves such characters to the full path)
        for (0..latin_limit) |x| {
            const e = tbl.map[x];
            switch (e.kind) {
                .bail => {},
                .ces => try std.testing.expect(firstPrimary(tbl.pool(e)[e.off..][0..e.len])),
                .head => for (tbl.contsOf(e)) |k| try std.testing.expect(firstPrimary(tbl.pool(e)[k.ce_off..][0..k.ce_len])),
            }
        }
        // the ASCII shortcut of the full path and the table agree
        for (0..0x80) |x| if ((tableFacts(t).?.simple_ascii >> @intCast(x)) & 1 != 0) {
            const e = tbl.map[x];
            try std.testing.expect(e.kind == .ces and e.len == 1);
            try std.testing.expectEqual(ascii_ces[x], tbl.pool(e)[e.off]);
        };
    }
    // the tailorings of Latin letters have tables of their own, the others share the root's
    try std.testing.expect(tableFacts(find("cs")).?.latin != &latin_root);
    try std.testing.expect(tableFacts(find("da")).?.latin != &latin_root);
    try std.testing.expect(tableFacts(find("el")).?.latin == &latin_root);
    try std.testing.expect(own_tables > 20);
    // the root's heads: "l" and "L" (with U+00B7)
    try std.testing.expect(latin_root.map['l'].kind == .head and latin_root.map['a'].kind == .ces);
}

test "derived tables: a primary word is its entry's one primary weight, the flags and the head suffixes are the entries'" {
    var raw_tables: usize = 0;
    var not_kept: usize = 0;
    for (0..1 + tl.all.len + tl.variants.len) |i| {
        const t: ?*const tl.Tailoring = if (i == 0) null else if (i <= tl.all.len) &tl.all[i - 1] else &tl.variants[i - 1 - tl.all.len];
        const facts = tableFacts(t).?;
        const tbl = facts.latin;
        var head_next: u128 = 0;
        for (0..latin_limit) |cp| {
            const e = tbl.map[cp];
            const w = tbl.prim[cp];
            try std.testing.expect(w & prim_any != 0);
            try std.testing.expectEqual(cp >= '0' and cp <= '9', w & prim_digit != 0);
            try std.testing.expectEqual(e.kind == .head, w & prim_head != 0);
            const ces: []const Ce = switch (e.kind) {
                .bail => {
                    try std.testing.expect(w & prim_multi != 0);
                    continue;
                },
                .ces => tbl.pool(e)[e.off..][0..e.len],
                .head => blk: {
                    const cs = tbl.contsOf(e);
                    for (cs) |c| {
                        if (c.len > 0 and c.suffix[0] < 0x80) head_next |= @as(u128, 1) << @intCast(c.suffix[0]);
                    }
                    try std.testing.expectEqual(@as(u8, 0), cs[cs.len - 1].len);
                    break :blk tbl.pool(e)[cs[cs.len - 1].ce_off..][0..cs[cs.len - 1].ce_len];
                },
            };
            var n: usize = 0;
            var p: u32 = 0;
            var variable = false;
            for (ces) |ce| if (ceP(ce) != 0) {
                n += 1;
                p = ceP(ce);
                variable = isVariable(ce, variableTop(.currency)) or isVariable(ce, variableTop(.symbol)) or
                    isVariable(ce, variableTop(.punct)) or isVariable(ce, variableTop(.space));
            };
            try std.testing.expectEqual(n != 1, w & prim_multi != 0);
            if (n == 1) {
                try std.testing.expectEqual(p, w >> 8);
                try std.testing.expectEqual(variable, w & prim_variable != 0);
            }
        }
        try std.testing.expectEqual(head_next, tbl.head_next);
        // the `[reorder]` keeps the order of the elements the table may yield: sorted by their
        // moved weights here (`rawOrderKept` sorts by the unmoved ones), the unmoved ones rise too
        const moves = if (t) |tt| tt.reorder else &.{};
        if (moves.len > 0) {
            raw_tables += 1;
            var list: std.ArrayList(Ce) = .empty;
            defer list.deinit(std.testing.allocator);
            for ([_][]const Ce{ tbl.ces, latin_root.ces }) |pool| for (pool) |ce| {
                if (ceP(ce) != 0) try list.append(std.testing.allocator, ce);
            };
            const ByMoved = struct {
                fn less(m: []const tl.Reorder, x: Ce, y: Ce) bool {
                    return reordered(m, x) < reordered(m, y);
                }
            };
            std.mem.sort(Ce, list.items, moves, ByMoved.less);
            var kept = true;
            for (list.items[0 .. list.items.len - 1], list.items[1..]) |x, y| {
                if (std.math.order(reordered(moves, x), reordered(moves, y)) != std.math.order(ceP(x), ceP(y))) kept = false;
            }
            try std.testing.expectEqual(kept, facts.latin_raw);
            if (!kept) not_kept += 1;
        } else try std.testing.expect(facts.latin_raw);
    }
    try std.testing.expect(raw_tables > 40);
    // of CLDR 46's `[reorder]`s only Greek's moves a character of the table: U+00B5 (micro sign)
    // is a Greek letter, which Greek puts before the Latin ones
    try std.testing.expectEqual(@as(usize, 1), not_kept);
    try std.testing.expect(!tableFacts(find("el")).?.latin_raw);
    try std.testing.expect(tableFacts(find("ru")).?.latin_raw);
    // a few words by hand: "a" one weight, "ß" two, U+00AD none, "-" variable, "l" a head
    try std.testing.expect(latin_root.prim['a'] & ~(prim_any) == latin_root.prim['a'] & ~@as(u32, 0xFF));
    try std.testing.expect(latin_root.prim[0xDF] & prim_multi != 0);
    try std.testing.expect(latin_root.prim[0xAD] & prim_multi != 0);
    try std.testing.expect(latin_root.prim['-'] & prim_variable != 0);
    try std.testing.expect(latin_root.prim['l'] & prim_head != 0);
    try std.testing.expect(tableFacts(find("cs")).?.latin.head_next >> 'h' & 1 != 0);
}

test "data bounds the code relies on: the shape of locale names" {
    const check = struct {
        fn name(n: []const u8) !void {
            var it = std.mem.splitScalar(u8, n, '-');
            const first = it.next().?;
            // a first subtag is a 2 or 3 letter language, so the 4 and 5+ letter rules never apply to it
            try std.testing.expect(first.len == 2 or first.len == 3);
            while (it.next()) |sub| try std.testing.expect(sub.len != 3);
        }
    };
    for (&tables) |*t| try check.name(t.name);
    for (tl.unsupported) |u| try check.name(u);
    for (tl.parents) |p| {
        try check.name(p[0]);
        try check.name(p[1]);
    }
}

test {
    _ = @import("unit_test.zig");
    _ = @import("boundary_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("settings_test.zig");
    _ = @import("latin_test.zig");
    _ = @import("full_test.zig");
}

test "Reorder.init: every group lands where ICU's makeReorderRanges puts it" {
    // random lists of group codes and Zzzz; the expected place of each group is computed group by
    // group (specials not named, the names before Zzzz, the rest in root order, the names after
    // Zzzz), then each group's first and last primary must map there through the merged moves
    var prng: std.Random.DefaultPrng = .init(0xC011A7E);
    const r = prng.random();
    const n_groups = rt.groups.len;
    var tested: usize = 0;
    for (0..4000) |_| {
        var codes: [6][]const u8 = undefined;
        const n = r.intRangeAtMost(usize, 1, codes.len);
        for (codes[0..n]) |*c| c.* = if (r.uintLessThan(u8, 6) == 0) "Zzzz" else rt.group_codes[r.uintLessThan(usize, rt.group_codes.len)].code;
        const ro = Reorder.init(codes[0..n]) catch continue;
        tested += 1;
        var named: [n_groups]bool = @splat(false);
        var order: [n_groups]u8 = undefined;
        var k: usize = 0;
        for (0..2) |pass| {
            var after_zzzz = false;
            for (codes[0..n]) |c| {
                if (std.ascii.eqlIgnoreCase(c, "zzzz")) {
                    after_zzzz = true;
                    continue;
                }
                const g = Reorder.groupOf(c).?;
                named[g] = true;
                if (after_zzzz == (pass == 1)) {
                    if (pass == 0) {
                        order[k] = g;
                        k += 1;
                    }
                }
            }
            if (pass == 0) {
                // the specials not named go first: shift the named ones up
                var specials: [special_groups]u8 = undefined;
                var ns: usize = 0;
                for (0..special_groups) |g| if (!named[g]) {
                    specials[ns] = @intCast(g);
                    ns += 1;
                };
                std.mem.copyBackwards(u8, order[ns .. ns + k], order[0..k]);
                @memcpy(order[0..ns], specials[0..ns]);
                k += ns;
                for (special_groups..n_groups) |g| if (!named[g]) {
                    order[k] = @intCast(g);
                    k += 1;
                };
            } else {
                var after = false;
                for (codes[0..n]) |c| {
                    if (std.ascii.eqlIgnoreCase(c, "zzzz")) {
                        after = true;
                    } else if (after) {
                        order[k] = Reorder.groupOf(c).?;
                        k += 1;
                    }
                }
            }
        }
        try std.testing.expectEqual(n_groups, k);
        var at: u32 = rt.groups[0].lo;
        for (order[0..k]) |g| {
            const grp = rt.groups[g];
            for ([_]u16{ grp.lo, grp.hi }) |p| {
                var mapped: u32 = p;
                for (ro.slice()) |m| if (p >= m.lo and p <= m.hi) {
                    mapped = @as(u32, p) - m.lo + m.to;
                    break;
                };
                try std.testing.expectEqual(at + (p - grp.lo), mapped);
            }
            at += @as(u32, grp.hi) - grp.lo + 1;
        }
    }
    try std.testing.expect(tested > 1000);
}

test "Reorder.init: the most codes, scattered over the groups, fit max_moves" {
    // one code of each group that has any (the unassigned code points have none), in root order
    var by_group: [rt.groups.len]?[]const u8 = @splat(null);
    for (rt.group_codes) |gc| by_group[gc.group] = gc.code;
    var named: [rt.groups.len][]const u8 = undefined;
    var n: usize = 0;
    for (by_group) |c| if (c) |code| {
        named[n] = code;
        n += 1;
    };
    try std.testing.expect(n > 2 * Reorder.max_codes);
    var prng: std.Random.DefaultPrng = .init(0x3A7E5);
    const r = prng.random();
    var most: usize = 0;
    for (0..4000) |round| {
        var codes: [Reorder.max_codes][]const u8 = undefined;
        // every other group in reverse first: each of them, and each run between them, moves alone
        for (&codes, 0..) |*c, i| {
            if (round > 0) std.mem.swap([]const u8, &named[i], &named[r.intRangeLessThan(usize, i, n)]);
            c.* = if (round == 0) named[n - 1 - 2 * i] else named[i];
        }
        if (round % 3 == 1) codes[r.uintLessThan(usize, codes.len)] = "Zzzz";
        most = @max(most, (try Reorder.init(&codes)).len);
    }
    try std.testing.expect(most > 2 * Reorder.max_codes - 4 and most <= Reorder.max_moves);
}
