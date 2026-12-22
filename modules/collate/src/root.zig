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

    fn slice(self: *const Reorder) []const tl.Reorder {
        return self.moves[0..self.len];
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
    pub fn compare(self: Collator, a: []const u8, b: []const u8) std.math.Order {
        // ICU's `RuleBasedCollator::doCompare` (rulebasedcollator.cpp, Unicode License v3): the bytes both
        // strings share are skipped, backed off to a place where the rest of each string collates
        // on its own (`safeCut`); where that cannot be told in advance, the whole strings decide
        const same = commonPrefix(a, b) orelse return .eq;
        const cut = self.safeCut(a, b, same);
        if (cut > 0) if (self.compareFrom(a, b, cut)) |o| return o;
        return self.compareFrom(a, b, 0).?;
    }

    /// `compare` over `a[from..]` and `b[from..]`, the bytes before `from` being equal and `from`
    /// a cut `safeCut` accepts; null when a string's rest might collate otherwise on its own than
    /// after the prefix (`Iter.unsure`). Backwards secondaries and the identical level take the
    /// whole strings: what precedes a cut counts there (ICU's `ucol_strcoll` compares only the
    /// rest, the module doc's "pa-u-kb" difference).
    fn compareFrom(self: *const Collator, a: []const u8, b: []const u8, from: usize) ?std.math.Order {
        const ls = self.levels();
        for (ls.items[0..ls.len]) |level| {
            if (level == .secondary and self.backwards()) {
                var ba: Backwards = .{ .c = self, .s = a };
                var bb: Backwards = .{ .c = self, .s = b };
                while (true) {
                    const wa = ba.next();
                    const wb = bb.next();
                    if (wa == null and wb == null) break;
                    if (wa == null) return .lt;
                    if (wb == null) return .gt;
                    if (wa.? != wb.?) return std.math.order(wa.?, wb.?);
                }
                continue;
            }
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
            if (o != .eq) return o;
        }
        if (self.options.strength == .identical) return compareNfd(a, b);
        return .eq;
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
    fn safeCut(self: *const Collator, a: []const u8, b: []const u8, same: usize) usize {
        const facts = tableFacts(self.tailoring) orelse return 0;
        var k = same;
        while (k > 0 and !(self.safeAt(facts, a, k) and self.safeAt(facts, b, k))) k -= 1;
        return k;
    }

    fn safeAt(self: *const Collator, facts: *const TableFacts, s: []const u8, k: usize) bool {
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
        if (self.options.numeric and digitOf(c0) != null) return false;
        return !facts.unsafe(c0);
    }

    /// `compare(a, b) == .eq` at this collator's strength.
    pub fn equal(self: Collator, a: []const u8, b: []const u8) bool {
        return self.compare(a, b) == .eq;
    }

    /// For `std.mem.sort` with the collator as context.
    pub fn lessThan(self: Collator, a: []const u8, b: []const u8) bool {
        return self.compare(a, b) == .lt;
    }

    /// A byte string whose `std.mem.order` is `compare`'s order (ICU `ucol_getSortKey`, in
    /// its own format: keys from different versions of this module do not compare).
    pub fn sortKey(self: Collator, w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
        const ls = self.levels();
        for (ls.items[0..ls.len], 0..) |level, k| {
            if (k > 0) try w.splatByteAll(0, levelWidth(ls.items[k - 1]));
            if (level == .secondary and self.backwards()) {
                var bw: Backwards = .{ .c = &self, .s = s };
                while (bw.next()) |wt| try writeWeight(w, wt, levelWidth(level));
                continue;
            }
            var it: Iter = .init(&self, s);
            while (it.nextWeight(level)) |wt| try writeWeight(w, wt, levelWidth(level));
        }
        if (self.options.strength == .identical) {
            try w.splatByteAll(0, levelWidth(ls.items[ls.len - 1]));
            var n: Nfd = .{ .s = s };
            while (n.next()) |cp| try writeWeight(w, identicalWeight(cp), 3);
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
    fn caseFirst(self: Collator) CaseFirst {
        if (self.options.case_first) |cf| return cf;
        return if (self.tailoring) |t| t.case_first else .off;
    }

    /// Whether secondary weights compare from the end: the options', else the locale's.
    fn backwards(self: Collator) bool {
        if (self.options.backwards) |b| return b;
        return if (self.tailoring) |t| t.backwards else false;
    }

    /// Whether variable elements are ignorable: the options', else the locale's.
    fn shifted(self: Collator) bool {
        if (self.options.alternate) |a| return a == .shifted;
        return if (self.tailoring) |t| t.shifted else false;
    }

    /// The levels compared, in order (ICU: the case level after the secondary one).
    fn levels(self: Collator) Levels {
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

fn writeWeight(w: *std.Io.Writer, v: u32, width: usize) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    try w.writeAll(b[4 - width ..]);
}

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

/// The next scalar at `s[pos.*..]`; an ill-formed maximal subpart is U+FFFD.
fn decode(s: []const u8, pos: *usize) u21 {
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
    var it = rootContractions(key[0]);
    while (it.next()) |c| {
        if (std.mem.eql(u21, rt.contraction_cps[c.key_off..][0..c.key_len], key))
            return .{ .root = .{ .off = c.ce_off, .len = c.ce_len } };
    }
    return null;
}

/// Whether the tailoring suppresses the root contractions that start with `cp`.
fn suppressed(t: ?*const tl.Tailoring, cp: u21) bool {
    const tt = t orelse return false;
    return std.mem.findScalar(u21, tt.suppressed, cp) != null;
}

fn findTailored(t: *const tl.Tailoring, key: []const u21) ?tl.Entry {
    var it = tailoredWith(t, key[0]);
    while (it.next()) |e| {
        if (std.mem.eql(u21, t.cps[e.key_off..][0..e.key_len], key)) return e;
    }
    return null;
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

    fn unsafe(self: *const TableFacts, cp: u21) bool {
        if (cp < 0x80) return (self.unsafe_ascii >> @intCast(cp)) & 1 != 0;
        return sortedHas(self.unsafe_root, cp) or sortedHas(self.unsafe_own, cp);
    }
};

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
    return .{
        .unsafe_ascii = asciiMask(root_unsafe) | asciiMask(own),
        .unsafe_root = root_unsafe,
        .unsafe_own = own,
        .simple_ascii = root_simple_ascii & ~first,
    };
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

fn rootContractions(first: u21) EntryIter(rt.Contraction) {
    return .{ .items = runOf(rt.Contraction, &rt.contractions, &rt.contraction_cps, first) };
}

fn tailoredWith(t: *const tl.Tailoring, first: u21) EntryIter(tl.Entry) {
    return .{ .items = runOf(tl.Entry, t.entries, t.cps, first) };
}

// ── backwards secondaries (`backwards`) ────────────────────────────────────

/// The secondary weights of a string in the order `backwards` compares them (ICU's
/// CollationCompare): each segment between merge separators from its end, the separator after it
/// as weight 1 (below every secondary weight, so a shorter segment sorts first). No allocation: a
/// chunk of a segment is loaded by reading the string again from its start.
const Backwards = struct {
    c: *const Collator,
    s: []const u8,
    /// The current segment: its first weight, and where it ends (null: not found yet), as indexes
    /// into the forward sequence of `Iter.nextSecondary`.
    seg: usize = 0,
    end: ?usize = null,
    /// Whether the segment ends the string (no separator after it).
    last: bool = false,
    /// Weights of the segment not returned yet.
    left: usize = 0,
    buf: [chunk]u32 = undefined,
    buf_lo: usize = 0,
    buf_n: usize = 0,

    const chunk = 64;

    fn next(self: *Backwards) ?u32 {
        if (self.end == null) self.scan();
        if (self.left == 0) {
            if (self.last) return null;
            self.seg = self.end.? + 1;
            self.end = null;
            return 1;
        }
        self.left -= 1;
        const i = self.seg + self.left;
        if (i < self.buf_lo or i >= self.buf_lo + self.buf_n) self.load(i);
        return self.buf[i - self.buf_lo];
    }

    /// Skip to weight `from` of a new forward pass.
    fn forward(self: *Backwards, from: usize) Iter {
        var it: Iter = .init(self.c, self.s);
        for (0..from) |_| _ = it.nextSecondary();
        return it;
    }

    fn scan(self: *Backwards) void {
        var it = self.forward(self.seg);
        var n = self.seg;
        self.last = while (it.nextSecondary()) |w| : (n += 1) {
            if (w == 1) break false;
        } else true;
        self.end = n;
        self.left = n - self.seg;
    }

    /// Load the chunk of the segment that ends at weight `i`.
    fn load(self: *Backwards, i: usize) void {
        self.buf_lo = @max(self.seg, (i + 1) -| chunk);
        var it = self.forward(self.buf_lo);
        self.buf_n = i + 1 - self.buf_lo;
        for (self.buf[0..self.buf_n]) |*w| w.* = it.nextSecondary().?;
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

    fn init(c: *const Collator, s: []const u8) Iter {
        return .initAt(c, s, 0);
    }

    /// The elements of `s[from..]`, `from` being 0 or a cut `Collator.safeCut` accepts. Inline:
    /// the iterator is large, and a call wrote it to a temporary and copied it.
    inline fn initAt(c: *const Collator, s: []const u8, from: usize) Iter {
        const o = &c.options;
        return .{
            .c = c,
            .s = s,
            .pos = from,
            .cut = from > 0,
            .context_unknown = from > 0 and c.shifted(),
            .moves = if (o.reorder) |*r| r.slice() else if (c.tailoring) |t| t.reorder else &.{},
            .case_first = if (o.case_level) .off else c.caseFirst(),
            .upper_first = c.caseFirst() == .upper,
            .case_primary = o.strength == .primary,
            .shifted = c.shifted(),
            .var_top = variableTop(o.max_variable),
            .simple_ascii = if (tableFacts(c.tailoring)) |f| f.simple_ascii else 0,
        };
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
    fn nextWeight(self: *Iter, level: Level) ?u32 {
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
        const counts = if (self.case_primary) ceP(ce) != 0 and ce & 0xFF_FFFF_FFFF != 0 else ceS(ce) != 0;
        if (!counts) return 0;
        const c = ceCase(ce);
        return if (self.upper_first) 3 - c else c + 1;
    }

    /// The next secondary weight that is not zero, 1 for a merge separator (U+FFFE); null at the end.
    fn nextSecondary(self: *Iter) ?u32 {
        while (self.nextCe()) |ce| {
            const w = self.weight(ce, .secondary);
            if (ceP(ce) == merge_separator) return 1;
            if (w != 0) return w;
        }
        return null;
    }

    /// Match the longest key at the queue's head and load its elements.
    fn refill(self: *Iter) bool {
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

/// The longest key (tailored or root) that starts with `first`.
fn longestKeyFrom(t: ?*const tl.Tailoring, first: u21) usize {
    var m: usize = 1;
    if (t) |tt| {
        var it = tailoredWith(tt, first);
        while (it.next()) |e| m = @max(m, e.key_len);
    }
    if (rootEntry(first) & 1 != 0 and !suppressed(t, first)) {
        var it = rootContractions(first);
        while (it.next()) |c| m = @max(m, c.key_len);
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
