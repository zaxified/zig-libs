// SPDX-License-Identifier: MIT

//! collate — language-sensitive string order: the Unicode Collation Algorithm (UTS #10) over
//! the CLDR root collation, with the CLDR tailorings ICU 76 applies, for 96 locales (Czech "ch" after "h",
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
//! A locale is a BCP 47 tag or a POSIX name (`cs`, `cs-CZ`, `cs_CZ.UTF-8`, `nb-NO`); unknown
//! languages sort as root, as in ICU. A tailoring's settings apply as in ICU: `[reorder]` (the
//! locale's scripts before Latin, by ICU's script groups), `[caseFirst upper]` (Danish, Maltese),
//! `[backwards 2]` (French Canadian), `[suppressContractions]` (Serbian, Macedonian …);
//! `case_first` and `backwards` set them for any locale. CLDR tailorings that need rules this
//! module does not apply (Chinese pinyin/stroke, Japanese, Korean Hanja, Thai, Church Slavonic)
//! are refused with `error.UnsupportedLocale` instead of being sorted as root;
//! `unsupportedLocales` lists them.
//!
//! CLDR also tailors aa, bal, dz, sa, ssy, vo and wae, but ICU 76 sorts them as root; so does
//! this module (`not_in_icu`), so that a client agrees with the server. kk-Arab gets the kk order,
//! as in ICU 76.
//!
//! Four places where ICU (and so PostgreSQL) answers differently: ICU's
//! default `normalization = off` does not reorder marks typed out of canonical order (text that
//! is not FCD; PostgreSQL collations with `-u-kk-true` agree with this module), and
//! `ucol_strcoll` with `alternate = shifted` compares what follows an identical prefix without
//! the "after a variable" context, so a mark after "x'U+0001" can count there although ICU's
//! own sort key ignores it; and with `-u-kn` in a tailored locale it can compare from the middle
//! of a number written in digits outside ASCII; with backwards accents it compares what follows
//! an identical prefix alone (pa-u-kb: U+0A3C < U+0A3C U+0A70 there, > in ICU's sort keys). This
//! module follows UTS #10 and ICU's sort keys.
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
    .doc = "Language-sensitive string order: the Unicode Collation Algorithm over the CLDR root collation with the CLDR tailorings ICU 76 applies, for 96 locales (cs, sk, pl, ru, el, he, ar, hi, my, da, fr-CA …); compare, sort keys, strength primary…identical, alternate shifted, numbers by value, script reordering, case first, backwards accents; CLDR 46 = ICU 76",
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

pub const Options = struct {
    strength: Strength = .tertiary,
    alternate: Alternate = .non_ignorable,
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
    /// `shifted`) the alternate handling, `kn` (`true`, `false`; no value is `true`) `numeric`,
    /// `kf` (`upper`, `lower`, `false`) `case_first`, `kb` (`true`, `false`; no value is `true`)
    /// `backwards`. Keywords naming a setting this module does not apply are `UnsupportedLocale`,
    /// never approximated: `co` other than `standard`, `kc`, `kh` other than `false`, `kr`, `kv`
    /// other than `punct`, `vt`. Other
    /// `-u-` keys (`ca`, `nu`, …), `-t-` and `-x-` (`cs-CZ-x-icu`) do not change the order and are
    /// ignored. ICU's `@key=value` form takes only `collation=standard`; a glibc modifier
    /// (`@euro`) is ignored.
    pub fn init(locale_name: []const u8, options: Options) Error!Collator {
        var opts = options;
        try applyKeywords(locale_name, &opts);
        return .{ .tailoring = try resolve(locale_name), .options = opts };
    }

    /// The CLDR locale whose rules apply ("cs"), or "root".
    pub fn locale(self: Collator) []const u8 {
        return if (self.tailoring) |t| t.name else "root";
    }

    pub fn withOptions(self: Collator, options: Options) Collator {
        return .{ .tailoring = self.tailoring, .options = options };
    }

    /// The order of `a` and `b` (ICU `ucol_strcoll`). No allocation.
    pub fn compare(self: Collator, a: []const u8, b: []const u8) std.math.Order {
        const top = self.topLevel();
        var level: u3 = 1;
        while (level <= top) : (level += 1) {
            if (level == 2 and self.backwards()) {
                var ba: Backwards = .{ .c = &self, .s = a };
                var bb: Backwards = .{ .c = &self, .s = b };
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
            var ia: Iter = .init(&self, a);
            var ib: Iter = .init(&self, b);
            while (true) {
                const wa = ia.nextWeight(level);
                const wb = ib.nextWeight(level);
                if (wa == null and wb == null) break;
                if (wa == null) return .lt;
                if (wb == null) return .gt;
                if (wa.? != wb.?) return std.math.order(wa.?, wb.?);
            }
        }
        if (self.options.strength == .identical) return compareNfd(a, b);
        return .eq;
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
        const top = self.topLevel();
        var level: u3 = 1;
        while (level <= top) : (level += 1) {
            if (level > 1) try w.splatByteAll(0, levelWidth(level - 1));
            if (level == 2 and self.backwards()) {
                var bw: Backwards = .{ .c = &self, .s = s };
                while (bw.next()) |wt| try writeWeight(w, wt, levelWidth(level));
                continue;
            }
            var it: Iter = .init(&self, s);
            while (it.nextWeight(level)) |wt| try writeWeight(w, wt, levelWidth(level));
        }
        if (self.options.strength == .identical) {
            try w.splatByteAll(0, levelWidth(top));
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

    fn topLevel(self: Collator) u3 {
        return switch (self.options.strength) {
            .primary => 1,
            .secondary => 2,
            .tertiary => 3,
            .quaternary, .identical => if (self.options.alternate == .shifted) 4 else 3,
        };
    }
};

fn levelWidth(level: u3) usize {
    return switch (level) {
        1, 2, 4 => 3,
        else => 2,
    };
}

fn writeWeight(w: *std.Io.Writer, v: u32, width: usize) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    try w.writeAll(b[4 - width ..]);
}

// ── locale names ────────────────────────────────────────────────────────────

fn resolve(name: []const u8) Error!?*const tl.Tailoring {
    var fb: localeid.Fallback = .init(name, '-', &tl.parents);
    while (fb.next()) |tag| {
        if (find(tag)) |t| return t;
        for (tl.unsupported) |u| if (std.mem.eql(u8, u, tag)) return error.UnsupportedLocale;
    }
    return null;
}

fn find(tag: []const u8) ?*const tl.Tailoring {
    for (&tl.all) |*t| if (std.mem.eql(u8, t.name, tag)) return t;
    return null;
}

/// The collation keywords of `name` (see `Collator.init`) applied to `opts`.
fn applyKeywords(name: []const u8, opts: *Options) Error!void {
    // ICU's `@key=value;…` (and glibc's `@modifier`)
    if (std.mem.findScalar(u8, name, '@')) |at| {
        var kws = std.mem.tokenizeScalar(u8, name[at + 1 ..], ';');
        while (kws.next()) |kw| {
            const eq = std.mem.findScalar(u8, kw, '=') orelse continue; // `@euro`
            if (!std.ascii.eqlIgnoreCase(kw[0..eq], "collation") or
                !std.ascii.eqlIgnoreCase(kw[eq + 1 ..], "standard")) return error.UnsupportedLocale;
        }
    }
    const end = std.mem.findAny(u8, name, ".@") orelse name.len;
    var it = std.mem.tokenizeAny(u8, name[0..end], "-_");
    var in_u = false;
    var key: ?[]const u8 = null; // the open keyword
    var values: usize = 0;
    while (it.next()) |sub| {
        if (sub.len == 1) { // a singleton: `u`, `t`, `x`, …
            if (key) |k| try applyKeyword(k, null, values, opts);
            key = null;
            if (std.ascii.toLower(sub[0]) == 'x') return; // private use: the rest is opaque
            in_u = std.ascii.toLower(sub[0]) == 'u';
            continue;
        }
        if (!in_u) continue;
        if (sub.len == 2) { // a new key
            if (key) |k| try applyKeyword(k, null, values, opts);
            key = sub;
            values = 0;
        } else if (key) |k| { // a value of the open key (an attribute before any key is skipped)
            try applyKeyword(k, sub, values, opts);
            values += 1;
        }
    }
    if (key) |k| try applyKeyword(k, null, values, opts);
}

/// One `-u-` keyword: `value` null closes the key (`values` values were seen; none means `true`).
fn applyKeyword(key: []const u8, value: ?[]const u8, values: usize, opts: *Options) Error!void {
    const eq = std.ascii.eqlIgnoreCase;
    if (value == null) {
        if (values > 0) return;
        // a key without a value means `true`
        if (eq(key, "kn")) opts.numeric = true;
        if (eq(key, "kb")) opts.backwards = true;
        for ([_][]const u8{ "co", "ks", "ka", "kf", "kc", "kh", "kr", "kv", "vt" }) |k|
            if (eq(key, k)) return error.UnsupportedLocale;
        return;
    }
    const v = value.?;
    if (values > 0) { // a second value: only `kr` (refused anyway) and non-collation keys have them
        for ([_][]const u8{ "co", "ks", "ka", "kn", "kf", "kc", "kb", "kh", "kv", "kr", "vt" }) |k|
            if (eq(key, k)) return error.UnsupportedLocale;
        return;
    }
    if (eq(key, "co")) {
        if (!eq(v, "standard")) return error.UnsupportedLocale;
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
    } else if (eq(key, "kc") or eq(key, "kh")) {
        if (!eq(v, "false")) return error.UnsupportedLocale;
    } else if (eq(key, "kv")) {
        if (!eq(v, "punct")) return error.UnsupportedLocale;
    } else if (eq(key, "kr") or eq(key, "vt")) {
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

/// `ce`'s primary weight after the locale's `[reorder]`. The second element of an implicit
/// weight and the digits of a number (no secondary weight) are not a script's and keep theirs.
fn reordered(moves: []const tl.Reorder, ce: Ce) u32 {
    const p = ceP(ce);
    if (ceS(ce) == 0) return p;
    const hi = p >> 8;
    for (moves) |m| if (hi >= m.lo and hi <= m.hi) return ((hi - m.lo + m.to) << 8) | (p & 0xFF);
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

fn isVariable(ce: Ce) bool {
    const p = ceP(ce);
    return p >= var_lo and p <= var_hi;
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
    moves: []const tl.Reorder,
    case_first: CaseFirst,

    fn init(c: *const Collator, s: []const u8) Iter {
        return .{ .c = c, .s = s, .moves = if (c.tailoring) |t| t.reorder else &.{}, .case_first = c.caseFirst() };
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
    fn nextWeight(self: *Iter, level: u3) ?u32 {
        while (self.nextCe()) |ce| {
            const w = self.weight(ce, level);
            if (w != 0) return w;
        }
        return null;
    }

    fn weight(self: *Iter, ce: Ce, level: u3) u32 {
        if (self.c.options.alternate == .non_ignorable) return switch (level) {
            1 => reordered(self.moves, ce),
            2 => ceS(ce),
            3 => cased(self.case_first, ce),
            else => 0,
        };
        // UTS #10 §4, Shifted (Table 11)
        if (ce == 0) return 0;
        if (isVariable(ce)) {
            self.after_variable = true;
            return if (level == 4) ceP(ce) else 0;
        }
        if (ceP(ce) == 0) {
            if (self.after_variable) return 0;
        } else self.after_variable = false;
        return switch (level) {
            1 => reordered(self.moves, ce),
            2 => ceS(ce),
            3 => cased(self.case_first, ce),
            else => 0xFFFFFF,
        };
    }

    /// The next secondary weight that is not zero, 1 for a merge separator (U+FFFE); null at the end.
    fn nextSecondary(self: *Iter) ?u32 {
        while (self.nextCe()) |ce| {
            const w = self.weight(ce, 2);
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
        if (max_len > klen or hasLongerKey(t, key[0..klen])) {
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

/// Whether some key is longer than `key` and starts with its first code point (a cheap
/// filter before the discontiguous scan).
fn hasLongerKey(t: ?*const tl.Tailoring, key: []const u21) bool {
    return longestKeyFrom(t, key[0]) > key.len;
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
    for (&tl.all) |*t| for (t.ces) |ce| {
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
    for (&tl.all) |*t| for (t.entries) |e| {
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
    for (&tl.all) |*t| for (t.entries) |e| {
        if (e.key_len > 1) for (t.cps[e.key_off..][0..e.key_len]) |k| try std.testing.expect(digitOf(k) == null);
    };
    // no other element uses the primaries of the numbers
    for (rt.ces) |v| try std.testing.expect(ceP(fromRoot(v)) <= number_base or ceP(fromRoot(v)) > number_base + max_digits);
    for (&tl.all) |*t| for (t.ces) |ce| try std.testing.expect(ceP(ce) <= number_base or ceP(ce) > number_base + max_digits);
    // a full group fits 24 bits, and a number of 254 digits the element buffer
    try std.testing.expect(group_base + 9_999_999 <= 0xFFFFFF);
    try std.testing.expect(1 + (max_digits + group_digits - 1) / group_digits <= 40);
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
    for (&tl.all) |*t| try check.name(t.name);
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
