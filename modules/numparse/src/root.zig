// SPDX-License-Identifier: MIT
//! numparse — locale-aware grouped-number parsing (thousands + decimal
//! separators) into an exact `decimal`, with strict structural validation.
//!
//! v1 handles the western 3-digit grouping subset for two conventions:
//!   American  `thousands_sep = ','`, `decimal_sep = '.'`  → "1,234.56"
//!   European  `thousands_sep = '.'`, `decimal_sep = ','`  → "1.234,56"
//! The grammar is `[-]?d{1,3}(<thousands>d{3})+(<decimal>d+)?` with STRICT
//! structural validation (1–3 leading digits, then exact 3-digit groups, no
//! trailing junk). At least one thousands group is required, so plain
//! ungrouped numbers ("123", "1.5", "1,5") deliberately return null — those
//! are the caller's `decimal.Decimal.parse` responsibility. The strictness is
//! what prevents false positives on dates ("2025,06,01") or on American input
//! misread under European separators.
//!
//! Parsing normalizes the grouped string and hands it to
//! `decimal.Decimal.parse`.
//!
//! `parse(s, Options)` generalizes this to every CLDR locale (`locale`,
//! `localeNative`); `format(w, d, Options, FormatOptions)` writes a value the
//! way `parse` reads it back (Babel's `format_decimal`).

const std = @import("std");
const localeid = @import("localeid");
const Decimal = @import("decimal").Decimal;
const cldr = @import("cldr_locales.zig");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Locale-aware grouped-number parsing (thousands/decimal separators) into an exact `decimal.Decimal`, and formatting back.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any, // pure logic, no OS calls
    .role = .util,
    .concurrency = .reentrant, // no shared state, no allocation
    .model_after = "ICU NumberFormat parse (western 3-digit grouping subset)",
    .deps = .{ "decimal", "localeid" },
};

/// Parses a number in thousands-grouped format, generalised over both
/// American (`thousands_sep=','`, `decimal_sep='.'`) and European
/// (`thousands_sep='.'`, `decimal_sep=','`) conventions. Accepts:
///   `[-]?d{1,3}(<thousands>d{3})+(<decimal>d+)?`
/// Requires at least one thousands group — plain numbers without grouping
/// (`"123"`, `"1,5"`, `"1.5"`) are the caller's `Decimal.parse` responsibility.
/// Returns null if `s` does not match the pattern for the given separators.
///
/// The strict structural validation (1–3 leading digits, exactly 3 digits
/// per group, no trailing non-numeric characters) is intentional. It
/// prevents false positives on strings like `"2025,06,01"` (date
/// components) or American thousands input misread as a European number.
///
/// Examples:
///   parseGroupedNumber("1,234.56", ',', '.') → 1234.56  (American)
///   parseGroupedNumber("1.234,56", '.', ',') → 1234.56  (European)
///   parseGroupedNumber("-1.234.567,89", '.', ',') → -1234567.89
pub fn parseGroupedNumber(s: []const u8, thousands_sep: u8, decimal_sep: u8) ?Decimal {
    var i: usize = 0;
    if (i < s.len and s[i] == '-') i += 1;
    // 1–3 leading digits before the first thousands group
    const leading_start = i;
    while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
    const leading = i - leading_start;
    if (leading == 0 or leading > 3) return null;
    // At least one '<thousands>ddd' group required
    var groups: usize = 0;
    while (i < s.len and s[i] == thousands_sep) {
        if (s.len < i + 4) return null;
        if (!std.ascii.isDigit(s[i + 1]) or
            !std.ascii.isDigit(s[i + 2]) or
            !std.ascii.isDigit(s[i + 3])) return null;
        i += 4;
        groups += 1;
        // A digit immediately after the group means >3 digits between separators → invalid.
        // Redundant with the decimal-part check below, which refuses that digit
        // too (mutation 2026-10-23: equivalent); kept because it states the grammar.
        if (i < s.len and std.ascii.isDigit(s[i])) return null;
    }
    if (groups == 0) return null;
    // Optional decimal part
    if (i < s.len) {
        if (s[i] != decimal_sep) return null;
        i += 1;
        if (i >= s.len or !std.ascii.isDigit(s[i])) return null;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
    }
    if (i != s.len) return null;
    // Strip thousands and rewrite the decimal char to '.' into a stack
    // buffer, then re-parse with the fixed-point decimal parser. The 40-byte
    // buffer holds ≈27 integer digits + dot + 12 fractional; a longer
    // normalized string (more fraction digits, or the very edge of the range
    // with its sign) is refused, not cut -- `parse` takes up to 96 bytes and
    // rounds the fraction instead (review 2026-10-23).
    var buf: [40]u8 = undefined;
    var bi: usize = 0;
    for (s) |c| {
        if (c == thousands_sep) continue;
        if (bi >= buf.len) return null;
        buf[bi] = if (c == decimal_sep) '.' else c;
        bi += 1;
    }
    // Seed returned `?Decimal` (Decimal.parse was optional); the extracted
    // `decimal` module returns an error union, so a malformed/out-of-range
    // normalized string maps back to null.
    return Decimal.parse(buf[0..bi]) catch null;
}

// ---------------------------------------------------------------------------
// parse: one grammar, configurable symbols (2026-10-04)
// ---------------------------------------------------------------------------

/// How digits are grouped left of the decimal separator. The variants are
/// CLDR's decimal-format patterns as Babel reads them: `#,##0` western,
/// `#,##,##0` indian, `#,#0` two (`tok`), `0` none (`en_US_POSIX`).
pub const Grouping = cldr.Grouping;

/// What `parse` accepts. Every separator is a UTF-8 slice, so the space-like
/// separators of CLDR (U+00A0 in cs/ru/pl, U+202F in fr, `’` if set by hand) work.
/// Start from `locale("cs")` etc. and override fields, or fill it in by hand.
pub const Options = struct {
    group_sep: []const u8 = ",",
    decimal_sep: []const u8 = ".",
    grouping: Grouping = .western,
    /// What `format` does with the first group: it groups only when the integer
    /// part has at least this many digits before the first separator. CLDR's
    /// `minimumGroupingDigits`: 2 in pl, es, it, hu … (`1234`, `12 345`), 3 in
    /// ee, 1 elsewhere. `parse` reads either spelling.
    min_grouping: u8 = 1,
    /// Also accept any of ' ', U+00A0, U+202F, U+2009 as the group separator
    /// when `group_sep` is one of them — typed and exported text mixes them
    /// freely. CLDR (and Babel's strict mode) accept only the locale's own.
    /// One number still has to use ONE spelling throughout.
    lenient_spaces: bool = false,
    /// Also accept both `'` (U+0027) and `’` (U+2019) as the group separator
    /// when `group_sep` is one of them. CLDR 49 writes `'` in de_CH, de_LI,
    /// en_CH, it_CH and gsw, which had `’` before, and in fr_CH; keyboards
    /// and older output give either. CLDR's lenient parsing and ICU treat them as equal,
    /// the default here (and Babel's strict mode) accepts only the locale's
    /// own. One number still has to use ONE spelling throughout.
    lenient_apostrophes: bool = false,
    /// Refuse a number without any group separator (`"1234,5"`). The legacy
    /// `parseGroupedNumber` behaves as if this were true.
    require_grouping: bool = false,
    /// A leading `+`.
    allow_plus: bool = true,
    /// A trailing minus: `1,234.56-` (accounting / mainframe exports).
    trailing_minus: bool = false,
    /// Parenthesised negatives: `(1,234.56)` (accounting exports).
    parentheses: bool = false,
    /// Scientific notation on an UNGROUPED number: `1.5E3`, `2,5e-3` (`e` or
    /// `E`; CLDR's `×10^` forms are not read).
    exponent: bool = false,
    /// A trailing ASCII percent sign, optionally after one space-like
    /// character (`12,5 %` in cs/de/fr); the value is divided by 100. Native
    /// percent signs (`٪`) and prefix percent (tr `%12`) are not read. It comes
    /// off before a trailing minus: `5-%` is -0.05, `5%-` is refused.
    percent: bool = false,
    /// Code point of a real digit zero (Unicode `Nd` with nine digits after
    /// it); the ten digits are `zero..zero+9`
    /// (UTF-8 in the input). The default reads ASCII digits. Native digits of a
    /// numbering system (`٠`, `०`, ...) come from `localeNative`. The result is
    /// always built from ASCII digits. Digits of an exponent stay ASCII.
    zero: u21 = '0',
};

/// Folds one name byte for lookup: ASCII case-insensitive, `-` is `_`.
fn fold(c: u8) u8 {
    return if (c == '-') '_' else std.ascii.toLower(c);
}

fn nameOrder(name: []const u8, row_name: []const u8) std.math.Order {
    // `row_name` is stored lowercased-sorted but keeps its CLDR case; fold both.
    const n = @min(name.len, row_name.len);
    for (name[0..n], row_name[0..n]) |a, b| {
        const fa = fold(a);
        const fb = fold(b);
        if (fa != fb) return std.math.order(fa, fb);
    }
    return std.math.order(name.len, row_name.len);
}

fn resolve(name: []const u8) ?*const cldr.Row {
    var fb: localeid.Fallback = .init(name, '_', &localeid.parents.main);
    while (fb.next()) |n| if (findRow(n)) |r| return r;
    return null;
}

fn findRow(name: []const u8) ?*const cldr.Row {
    var lo: usize = 0;
    var hi: usize = cldr.rows.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        switch (nameOrder(name, cldr.rows[mid].name)) {
            .eq => return &cldr.rows[mid],
            .lt => hi = mid,
            .gt => lo = mid + 1,
        }
    }
    return null;
}

/// CLDR number symbols of every locale identifier Babel 2.19 knows (1147;
/// CLDR 49): group and decimal separator and grouping, with Latin digits —
/// the `numbering_system='latn'` reading of Babel's `parse_decimal`. Read off
/// Babel's data by `tools/babel-oracle.py --gen-table` into
/// `src/cldr_locales.zig`. `name` is a locale name, BCP 47 or POSIX (`en`,
/// `pt-BR`, `zh_Hant_TW`, `cs_CZ.UTF-8`), read by `localeid.Fallback` with
/// CLDR's main parentLocales: a name the table lacks falls to its parent or a
/// shorter name (`de-AT-1996` → `de_AT`); null when not even the language is
/// known. No allocation.
pub fn locale(name: []const u8) ?Options {
    const r = resolve(name) orelse return null;
    return .{ .group_sep = r.group, .decimal_sep = r.decimal, .grouping = r.grouping, .min_grouping = r.min_grouping };
}

/// Like `locale`, but with the locale's own default numbering system: its
/// digits (`zero`) and its group/decimal symbols (`ar_EG` → Arabic-Indic digits,
/// `٬` and `٫`). For the 1033 locales whose default is Latin this equals `locale`.
pub fn localeNative(name: []const u8) ?Options {
    const r = resolve(name) orelse return null;
    return .{
        .group_sep = r.native_group,
        .decimal_sep = r.native_decimal,
        .grouping = r.grouping,
        .min_grouping = r.min_grouping,
        .zero = cldr.systems[r.native].zero,
    };
}

const space_likes = [_][]const u8{ " ", "\u{00A0}", "\u{202F}", "\u{2009}" };

const apostrophes = [_][]const u8{ "'", "\u{2019}" };

fn isApostrophe(s: []const u8) bool {
    for (apostrophes) |a| if (std.mem.eql(u8, s, a)) return true;
    return false;
}

fn isSpaceLike(s: []const u8) bool {
    for (space_likes) |sp| if (std.mem.eql(u8, s, sp)) return true;
    return false;
}

/// Parse a localized number into an exact `Decimal`, or null when `s` is not
/// one under `opts` (or is out of `Decimal`'s range). Grammar:
///
///     [sign] int [dec frac] [exp] [percent]      sign = '-' | U+2212 | '+'
///     int  = digits                 (no group separator anywhere), or
///            grouped                (one separator spelling throughout)
///     western grouped = d{1,3} (G d{3})+
///     indian  grouped = d{1,2} (G d{2})* G d{3}
///     two     grouped = d{1,2} (G d{2})+
///     none            = a group separator is refused (digits only)
///
/// plus `(…)` and a trailing `-` when `opts` allows them. A grouped number
/// must not start with `0` (`0.234` under `.` grouping is far more likely an
/// English decimal than 234), the fraction needs at least one digit (`5.` is
/// refused), `int` may be empty only before a fraction (`,5`), and an
/// exponent only follows an ungrouped number. Exact: the digits are handed to
/// `Decimal.parse` (12 fractional digits, half-away-from-zero beyond that).
/// No allocation.
pub fn parse(s: []const u8, opts: Options) ?Decimal {
    if (opts.decimal_sep.len == 0 or opts.group_sep.len == 0) return null;
    if (std.mem.eql(u8, opts.decimal_sep, opts.group_sep)) return null;

    var body = s;
    var negative = false;
    if (opts.parentheses and body.len >= 2 and body[0] == '(' and body[body.len - 1] == ')') {
        body = body[1 .. body.len - 1];
        negative = true;
    }

    // Percent comes off the end first: `12,5 %`.
    var percent = false;
    if (opts.percent and body.len > 0 and body[body.len - 1] == '%') {
        percent = true;
        body = body[0 .. body.len - 1];
        for (space_likes) |sp| {
            if (std.mem.endsWith(u8, body, sp)) {
                body = body[0 .. body.len - sp.len];
                break;
            }
        }
    }

    if (opts.trailing_minus and !negative and body.len > 0 and body[body.len - 1] == '-') {
        body = body[0 .. body.len - 1];
        negative = true;
    }

    var i: usize = 0;
    if (std.mem.startsWith(u8, body, "-")) {
        if (negative) return null; // `(-1)`, `-1-`
        negative = true;
        i = 1;
    } else if (std.mem.startsWith(u8, body, "\u{2212}")) {
        if (negative) return null;
        negative = true;
        i = 3;
    } else if (opts.allow_plus and std.mem.startsWith(u8, body, "+")) {
        if (negative) return null;
        i = 1;
    }

    // Normalized output: sign, digits, '.', digits, optional 'e'+exponent.
    var buf: [max_digits]u8 = undefined;
    var n: usize = 0;
    const put = struct {
        fn f(b: *[max_digits]u8, len: *usize, c: u8) bool {
            if (len.* >= b.len) return false;
            b[len.*] = c;
            len.* += 1;
            return true;
        }
    }.f;
    if (negative and !put(&buf, &n, '-')) return null;

    // Integer part: a run of digits, then group separators decide the shape.
    const first_start = n;
    const first_len = scanDigits(body, &i, opts.zero, &buf, &n) orelse return null;
    const first_zero = first_len > 0 and buf[first_start] == '0';

    var grouped = false;
    if (sepAt(body, i, opts)) |g| {
        // Grouped: the first group's width and the rest follow the pattern.
        if (first_len == 0 or first_zero) return null;
        if (opts.grouping == .none) return null; // the locale does not group
        const max_first: usize = if (opts.grouping == .western) 3 else 2;
        if (first_len > max_first) return null;
        grouped = true;
        var widths_seen: usize = 0;
        while (std.mem.startsWith(u8, body[i..], g)) {
            i += g.len;
            const w = scanDigits(body, &i, opts.zero, &buf, &n) orelse return null;
            widths_seen += 1;
            const last = !std.mem.startsWith(u8, body[i..], g);
            switch (opts.grouping) {
                .western => if (w != 3) return null,
                .two => if (w != 2) return null,
                .none => unreachable,
                .indian => if (last) {
                    if (w != 3) return null;
                } else if (w != 2) return null,
            }
        }
        // A different separator spelling later in the same number stops the
        // loop above and is then refused as trailing input (it is neither the
        // decimal separator nor the end).
    } else if (opts.require_grouping) {
        return null;
    }

    // Fraction.
    var has_frac = false;
    if (std.mem.startsWith(u8, body[i..], opts.decimal_sep)) {
        i += opts.decimal_sep.len;
        if (!put(&buf, &n, '.')) return null;
        const fl = scanDigits(body, &i, opts.zero, &buf, &n) orelse return null;
        if (fl == 0) return null; // `5.`
        has_frac = true;
    }
    // Redundant with Decimal.parse refusing an empty mantissa (mutation
    // 2026-10-04 confirmed), kept because it states the grammar.
    if (first_len == 0 and !has_frac) return null;

    // Exponent (ungrouped only), with the percent folded into it.
    var exp: i64 = 0;
    if (opts.exponent and !grouped and i < body.len and (body[i] == 'e' or body[i] == 'E')) {
        i += 1;
        var exp_neg = false;
        if (i < body.len and (body[i] == '+' or body[i] == '-')) {
            exp_neg = body[i] == '-';
            i += 1;
        }
        const es = i;
        while (i < body.len and std.ascii.isDigit(body[i])) : (i += 1) {
            if (i - es >= 4) return null; // |exp| ≤ 9999, as Decimal.parse
            exp = exp * 10 + (body[i] - '0');
        }
        if (i == es) return null;
        if (exp_neg) exp = -exp;
    }
    if (i != body.len) return null;
    if (percent) exp -= 2;
    if (exp != 0) {
        var eb: [24]u8 = undefined;
        const es = std.mem.print(&eb, "e{d}", .{exp}) catch return null;
        for (es) |c| if (!put(&buf, &n, c)) return null;
    }
    return Decimal.parse(buf[0..n]) catch null;
}

/// A number read off the front of a longer text (`parsePrefix`).
pub const PrefixMatch = struct {
    value: Decimal,
    /// Bytes of the input the number took; the rest starts at `s[len..]`.
    len: usize,
};

/// The longest prefix of `s` that `parse` accepts under `opts`, with its
/// length, or null when no prefix is a number (ICU's `parse` with a
/// `ParsePosition`, `strtod`'s end pointer). Same grammar and result as
/// `parse` on `s[0..len]` -- "1,234.56 USD" gives 1234.56 and 8, "1,23" under
/// western grouping gives 1 and 1. A number never ends where a digit
/// follows: a digit run is never cut, so a run too long for `Decimal` is
/// null, not its first digits. Leading space is not skipped. Bounded:
/// a number holds at most 96 digits, so only the first few hundred bytes
/// of `s` are tried, whatever its length. No allocation.
pub fn parsePrefix(s: []const u8, opts: Options) ?PrefixMatch {
    if (opts.decimal_sep.len == 0 or opts.group_sep.len == 0) return null;
    const digit_bytes: usize = if (opts.zero == '0') 1 else std.unicode.utf8CodepointSequenceLength(opts.zero) catch return null;
    const sep_bytes = @max(@max(opts.group_sep.len, opts.decimal_sep.len), 3);
    // Every digit at most one separator before it, plus sign, parentheses,
    // exponent, percent and a trailing minus.
    const cap = max_digits * (digit_bytes + sep_bytes) + 32;
    var end = @min(s.len, cap);
    while (end > 0) : (end -= 1) {
        // A number ends in a digit (or a byte of a native one), `)`, `%`
        // or a trailing `-`; anything else cannot be the last byte.
        const c = s[end - 1];
        if (!(std.ascii.isDigit(c) or c >= 0x80 or c == ')' or c == '%' or c == '-')) continue;
        if (digitAt(s, end, opts.zero)) continue;
        if (parse(s[0..end], opts)) |v| return .{ .value = v, .len = end };
    }
    return null;
}

const calc = @import("calc.zig");
/// A calculation typed where a number belongs: `12*3,5`.
pub const calculate = calc.calculate;
pub const CalculateError = calc.CalculateError;

/// Longest text `isPartial` judges; longer is not partial.
pub const max_partial = 512;

/// Whether `s` can still become a number `parse` accepts under `opts` by
/// text typed at its end: the empty text, `-`, `1 23` (a group not full
/// yet), `12,` (no fraction digit yet), `1e-`, `(1` and `12,5 ` before a
/// percent when `opts` allows them. A field taking typed numbers keeps a
/// keystroke only while its text stays partial (React Aria's
/// `isValidPartialNumber`). `1x`, `0 1` (a grouped number starting with 0)
/// and `1 2345` are not. A field whose minimum is not negative refuses a
/// leading minus itself: `opts` knows no range.
///
/// Decided by `parse` itself on `s` plus each short completion (up to
/// three digits of the numbering system, then `)` or `%)`; with
/// `require_grouping` also a first group separator and its digits), so a
/// true always names a number `parse` accepts. `s` is whole characters: a
/// multi-byte separator cut in the middle is not partial. `s` longer than
/// `max_partial` gives false. No allocation.
pub fn isPartial(s: []const u8, opts: Options) bool {
    if (s.len == 0) return true;
    if (s.len > max_partial) return false;
    var one: [4]u8 = undefined;
    const ol = std.unicode.utf8Encode(@as(u21, opts.zero) + 1, &one) catch return false;
    var buf: [2 * max_partial]u8 = undefined;
    @memcpy(buf[0..s.len], s);
    if (completes(&buf, s.len, one[0..ol], opts)) return true;
    if (!opts.require_grouping) return false;
    // `1`, `-`, `(12`: no group separator yet, and only one can make it a number
    for (0..2) |first| {
        var n = s.len;
        if (n + ol + opts.group_sep.len + completion_bytes > buf.len) return false;
        if (first == 1) {
            @memcpy(buf[n..][0..ol], one[0..ol]);
            n += ol;
        }
        @memcpy(buf[n..][0..opts.group_sep.len], opts.group_sep);
        if (completes(&buf, n + opts.group_sep.len, one[0..ol], opts)) return true;
    }
    return false;
}

/// The most bytes `completes` appends: three digits and `%)`.
const completion_bytes = 3 * 4 + 2;

/// `buf[0..len]` followed by up to three of the digit `one`, then nothing,
/// `)` or a percent, is a number.
fn completes(buf: []u8, len: usize, one: []const u8, opts: Options) bool {
    for (0..4) |digits| {
        var n = len;
        for (0..digits) |_| {
            @memcpy(buf[n..][0..one.len], one);
            n += one.len;
        }
        for ([_][]const u8{ "", ")", "%", "%)" }) |t| {
            if (t.len > 0 and t[0] == '%' and digits > 0) continue;
            @memcpy(buf[n..][0..t.len], t);
            if (parse(buf[0 .. n + t.len], opts) != null) return true;
        }
    }
    return false;
}

/// Whether a digit of the numbering system `zero` starts at `s[i]`.
fn digitAt(s: []const u8, i: usize, zero: u21) bool {
    if (i >= s.len) return false;
    if (zero == '0') return std.ascii.isDigit(s[i]);
    const w = std.unicode.utf8ByteSequenceLength(s[i]) catch return false;
    if (i + w > s.len) return false;
    const cp = std.unicode.utf8Decode(s[i..][0..w]) catch return false;
    return cp >= zero and cp <= @as(u21, zero) + 9;
}

/// The longest digit run `parse` buffers (sign, point and exponent share it).
const max_digits = 96;

/// Appends the run of digits at `body[i.*..]` to `buf` as ASCII and advances
/// `i`. A digit is `'0'..'9'` when `zero == '0'`, else the UTF-8 encoded code
/// points `zero..zero+9`. Returns the digit count, or null when `buf` is full.
fn scanDigits(body: []const u8, i: *usize, zero: u21, buf: *[max_digits]u8, n: *usize) ?usize {
    var count: usize = 0;
    while (i.* < body.len) {
        var d: u8 = undefined;
        var w: usize = 1;
        if (zero == '0') {
            if (!std.ascii.isDigit(body[i.*])) break;
            d = body[i.*];
        } else {
            w = std.unicode.utf8ByteSequenceLength(body[i.*]) catch break;
            if (i.* + w > body.len) break;
            const cp = std.unicode.utf8Decode(body[i.*..][0..w]) catch break;
            // `zero + 10` admitted by mistake would still be refused: it maps to
            // ':', which `Decimal.parse` rejects (mutation 2026-10-23: equivalent).
            if (cp < zero or cp > @as(u21, zero) + 9) break;
            d = '0' + @as(u8, @intCast(cp - zero));
        }
        if (n.* >= buf.len) return null;
        buf[n.*] = d;
        n.* += 1;
        i.* += w;
        count += 1;
    }
    return count;
}

/// The group separator spelling that starts at `body[i]`, if any: the
/// configured one, or (with `lenient_spaces`) any space-like one when the
/// configured separator is space-like itself, or (with `lenient_apostrophes`)
/// either apostrophe when it is one, never the decimal separator.
fn sepAt(body: []const u8, i: usize, opts: Options) ?[]const u8 {
    const rest = body[i..];
    if (std.mem.startsWith(u8, rest, opts.group_sep)) return opts.group_sep;
    if (opts.lenient_spaces and isSpaceLike(opts.group_sep)) {
        for (space_likes) |sp| if (std.mem.startsWith(u8, rest, sp)) return sp;
    }
    if (opts.lenient_apostrophes and isApostrophe(opts.group_sep)) {
        for (apostrophes) |a| {
            if (std.mem.startsWith(u8, rest, a) and !std.mem.eql(u8, a, opts.decimal_sep)) return a;
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// format: the inverse of parse (2026-12-16)
// ---------------------------------------------------------------------------

/// Rounding of `format`, re-exported from `decimal`.
pub const RoundingMode = @import("decimal").RoundingMode;

/// How `format` writes a number; the symbols come from `Options`.
pub const FormatOptions = struct {
    /// Fraction digits always written (`2` → `7,00`).
    min_frac: u8 = 0,
    /// Fraction digits at most; the value is rounded to them and trailing
    /// zeros beyond `min_frac` are dropped. CLDR's default decimal pattern
    /// (`#,##0.###`) has 3; `en_US_POSIX` (`0.######`) has 6. Raised to
    /// `min_frac` when smaller.
    max_frac: u8 = 3,
    /// Write group separators (Babel's `group_separator`). Ignored under
    /// `Grouping.none`.
    group: bool = true,
    /// Overrides `Options.min_grouping`, the locale's own minimum (pl, es, it:
    /// `1234` but `12 345`). 1 groups every number, as Babel does; null keeps
    /// the locale's.
    min_grouping: ?u8 = null,
    /// Babel and ICU round half-even; invoices usually want `.half_up`
    /// (`decimal`'s half away from zero).
    rounding: RoundingMode = .half_even,
};

/// Write `d` the way `parse` reads it back under `opts`: Babel's
/// `format_decimal(d, locale, format=<pattern>)` with the pattern's fraction
/// digits from `f` (`12 345,5` under `locale("cs")`), and CLDR's minimum for
/// the first group, which Babel ignores and ICU applies (`1234` under `pl`). Digits are `opts.zero`
/// (native with `localeNative`), the separators `opts.group_sep` and
/// `opts.decimal_sep`, grouping `opts.grouping`. The minus is ASCII `-`, like
/// Babel (CLDR's own minus symbol, U+2212 in sv/fi/nb, is not used). A value
/// that rounds to zero is written without a sign (Babel writes `-0`). Every
/// result is read back by `parse(…, opts)` to the rounded value as long as the
/// separators are distinct and non-empty and `opts.zero` is a real digit zero
/// (one that is not a code point writes ASCII digits). No allocation.
pub fn format(w: *std.Io.Writer, d: Decimal, opts: Options, f: FormatOptions) std.Io.Writer.Error!void {
    const max_frac: u32 = @max(f.max_frac, f.min_frac);
    // sign + 27 integer digits + '.' + 255 fraction digits
    var buf: [1 + 27 + 1 + 255]u8 = undefined;
    const text = d.toStringFixed(&buf, max_frac, f.rounding) catch unreachable;
    var int_part = text;
    var frac: []const u8 = "";
    if (std.mem.findScalar(u8, text, '.')) |dot| {
        int_part = text[0..dot];
        frac = text[dot + 1 ..];
    }
    // toStringFixed writes no negative zero, so a '-' means a non-zero value.
    if (int_part.len > 0 and int_part[0] == '-') {
        try w.writeByte('-');
        int_part = int_part[1..];
    }
    var keep = frac.len;
    while (keep > f.min_frac and frac[keep - 1] == '0') keep -= 1;
    frac = frac[0..keep];

    const n = int_part.len;
    const grouped = f.group and opts.grouping != .none and n >= firstGroupWidth(opts.grouping) + @max(f.min_grouping orelse opts.min_grouping, 1);
    for (int_part, 0..) |c, i| {
        if (grouped and i > 0 and isGroupBoundary(opts.grouping, n - i)) try w.writeAll(opts.group_sep);
        try writeDigit(w, c, opts.zero);
    }
    if (frac.len > 0) {
        try w.writeAll(opts.decimal_sep);
        for (frac) |c| try writeDigit(w, c, opts.zero);
    }
}

/// Digits right of the first (lowest) group boundary.
fn firstGroupWidth(g: Grouping) usize {
    return switch (g) {
        .western, .indian, .none => 3,
        .two => 2,
    };
}

/// Whether a group separator goes before the digit that has `right` digits
/// after it in the integer part.
fn isGroupBoundary(g: Grouping, right: usize) bool {
    return switch (g) {
        .western => right % 3 == 0,
        .two => right % 2 == 0,
        .indian => right == 3 or (right > 3 and (right - 3) % 2 == 0),
        .none => false,
    };
}

/// One digit of the numbering system `zero`; ASCII when `zero + digit` is not
/// a code point UTF-8 can carry (a surrogate, past U+10FFFF), so a bad
/// `Options.zero` cannot make `format` fail.
fn writeDigit(w: *std.Io.Writer, c: u8, zero: u21) std.Io.Writer.Error!void {
    if (zero == '0') return w.writeByte(c);
    const cp: u32 = @as(u32, zero) + (c - '0');
    var b: [4]u8 = undefined;
    const len = if (cp <= 0x10FFFF) std.unicode.utf8Encode(@intCast(cp), &b) catch 0 else 0;
    if (len == 0) return w.writeByte(c);
    try w.writeAll(b[0..len]);
}

// ---------------------------------------------------------------------------
// Tests — `Decimal.parse` returns an error union, so results are unwrapped
// with `try Decimal.parse(...)`.
// ---------------------------------------------------------------------------

const testing = std.testing;

test "parsePrefix: the longest accepted prefix and its length" {
    const en = locale("en").?;
    const p1 = parsePrefix("1,234.56 USD", en).?;
    try testing.expectEqual((try Decimal.parse("1234.56")).raw, p1.value.raw);
    try testing.expectEqual(@as(usize, 8), p1.len);
    // A broken group backs off to the last shape that holds.
    const p2 = parsePrefix("1,23", en).?;
    try testing.expectEqual((try Decimal.parse("1")).raw, p2.value.raw);
    try testing.expectEqual(@as(usize, 1), p2.len);
    const p3 = parsePrefix("1,234,5x", en).?;
    try testing.expectEqual((try Decimal.parse("1234")).raw, p3.value.raw);
    try testing.expectEqual(@as(usize, 5), p3.len);
    // `5.` is refused by `parse`, so the prefix is `5`.
    try testing.expectEqual(@as(usize, 1), parsePrefix("5. Next", en).?.len);
    // The whole string when it is a number.
    try testing.expectEqual(@as(usize, 9), parsePrefix("-1,234.56", en).?.len);
    // No number at the front: null, also for leading space.
    try testing.expect(parsePrefix("USD 5", en) == null);
    try testing.expect(parsePrefix(" 5", en) == null);
    try testing.expect(parsePrefix("", en) == null);
    // Native digits, multi-byte separators: cs with U+00A0, ar_EG native.
    const cs = locale("cs").?;
    const p4 = parsePrefix("1\u{00A0}234,5 Kč", cs).?;
    try testing.expectEqual((try Decimal.parse("1234.5")).raw, p4.value.raw);
    try testing.expectEqual(@as(usize, "1\u{00A0}234,5".len), p4.len);
    const ar = localeNative("ar_EG").?;
    const p5 = parsePrefix("\u{0661}\u{066C}\u{0662}\u{0663}\u{0664} ج.م", ar).?;
    try testing.expectEqual((try Decimal.parse("1234")).raw, p5.value.raw);
    try testing.expectEqual(@as(usize, "\u{0661}\u{066C}\u{0662}\u{0663}\u{0664}".len), p5.len);
    // Suffix forms when enabled: percent, trailing minus, parentheses.
    var acc = en;
    acc.percent = true;
    acc.trailing_minus = true;
    acc.parentheses = true;
    const p6 = parsePrefix("12.5% off", acc).?;
    try testing.expectEqual((try Decimal.parse("0.125")).raw, p6.value.raw);
    try testing.expectEqual(@as(usize, 5), p6.len);
    try testing.expectEqual(@as(usize, 7), parsePrefix("(1,234) due", acc).?.len);
    try testing.expectEqual(@as(usize, 6), parsePrefix("1,234- due", acc).?.len);
}

test "parsePrefix agrees with parse on every prefix, and a long input stays bounded" {
    const en = locale("en").?;
    var prng = std.Random.DefaultPrng.init(0x5eed_2026_1105);
    const r = prng.random();
    const alphabet = "0123456789,.-+()%eE x";
    var buf: [24]u8 = undefined;
    for (0..20_000) |_| {
        const n = r.uintLessThan(usize, buf.len + 1);
        for (buf[0..n]) |*b| b.* = alphabet[r.uintLessThan(usize, alphabet.len)];
        const t = buf[0..n];
        var o = en;
        o.percent = r.boolean();
        o.trailing_minus = r.boolean();
        o.parentheses = r.boolean();
        o.exponent = r.boolean();
        // Model: the longest end where `parse` accepts.
        var want: ?usize = null;
        var e = n;
        while (e > 0) : (e -= 1) if ((e == n or !std.ascii.isDigit(t[e])) and parse(t[0..e], o) != null) {
            want = e;
            break;
        };
        const got = parsePrefix(t, o);
        try testing.expectEqual(want, if (got) |g| g.len else null);
        if (got) |g| try testing.expectEqual(parse(t[0..g.len], o).?.raw, g.value.raw);
    }
    // A digit run is never cut: 1 MiB of digits is no number (too long for
    // `Decimal`), not its first 26 digits; nor is "1,2345" a 1,234.
    const big = try testing.allocator.alloc(u8, 1 << 20);
    defer testing.allocator.free(big);
    @memset(big, '7');
    try testing.expect(parsePrefix(big, en) == null);
    try testing.expectEqual(@as(usize, 1), parsePrefix("1,2345", en).?.len);
    try testing.expect(parsePrefix("123456789012345678901234567890123", en) == null);
}

test "parsePrefix: native digits never cut, hostile bytes never panic, agrees with parse" {
    const ar = localeNative("ar_EG").?;
    // A native digit run is not cut, even at the first or the last digit of
    // the system (U+0660, U+0669).
    try testing.expectEqual(@as(usize, 6), parsePrefix("\u{0661}\u{0660}\u{0660} x", ar).?.len);
    try testing.expectEqual(@as(usize, 4), parsePrefix("\u{0661}\u{0660} x", ar).?.len);
    try testing.expectEqual(@as(usize, 4), parsePrefix("\u{0661}\u{0669}", ar).?.len);
    try testing.expectEqual(@as(usize, 2), parsePrefix("\u{0661}\u{066C}\u{0662}\u{0663}\u{0664}\u{0669}", ar).?.len);
    try testing.expectEqual(@as(usize, 2), parsePrefix("\u{0661}\u{066C}\u{0662}\u{0663}\u{0664}\u{0660}", ar).?.len);
    // An ASCII digit is not a digit of this system: the number ends before it.
    try testing.expectEqual(@as(usize, 2), parsePrefix("\u{0661}5", ar).?.len);
    // A truncated multi-byte sequence right after the number.
    try testing.expectEqual(@as(usize, 2), parsePrefix("\u{0661}\xd9", ar).?.len);
    try testing.expectEqual(@as(usize, 2), parsePrefix("\u{0661}\xd9A", ar).?.len);

    // The longest numbers `parse` takes are long fractions (rounded past 12
    // digits): the whole of one, in two-byte digits, is far past the first
    // hundred bytes and must still be found.
    {
        var text: [3 + 90 * 2 + 2]u8 = undefined;
        var longest: usize = 0;
        for (1..90) |frac| {
            var n: usize = 0;
            for (0..frac + 1) |k| {
                const piece: []const u8 = if (k == 1) "\u{066B}" else "\u{0660}";
                @memcpy(text[n..][0..piece.len], piece);
                n += piece.len;
            }
            @memcpy(text[n..][0..2], " x");
            const want = parse(text[0..n], ar);
            const got = parsePrefix(text[0 .. n + 2], ar);
            if (want != null) {
                try testing.expectEqual(n, got.?.len);
                longest = n;
            }
        }
        try testing.expect(longest >= 120); // the longest takes 122 bytes today
    }
    var prng = std.Random.DefaultPrng.init(0x7a11_2026_1105);
    const r = prng.random();
    const pieces = [_][]const u8{ "\u{0660}", "\u{0661}", "\u{0669}", "\u{066C}", "\u{066B}", "\u{00A0}", "5", "-", "\xd9", "\xd9\xa1", "\xe2", "\u{2212}", "%", "(", ")", "e" };
    var buf: [48]u8 = undefined;
    for (0..20_000) |_| {
        var n: usize = 0;
        const k = r.uintLessThan(usize, 9);
        for (0..k) |_| {
            const pc = pieces[r.uintLessThan(usize, pieces.len)];
            if (n + pc.len > buf.len) break;
            @memcpy(buf[n..][0..pc.len], pc);
            n += pc.len;
        }
        const t = buf[0..n];
        var o = ar;
        o.percent = r.boolean();
        o.trailing_minus = r.boolean();
        o.parentheses = r.boolean();
        o.exponent = r.boolean();
        var want: ?usize = null;
        var e = n;
        while (e > 0) : (e -= 1) {
            if (e < n and e + 2 <= n and t[e] == 0xd9 and t[e + 1] >= 0xa0 and t[e + 1] <= 0xa9) continue; // a native digit follows
            if (parse(t[0..e], o) != null) {
                want = e;
                break;
            }
        }
        const got = parsePrefix(t, o);
        try testing.expectEqual(want, if (got) |g| g.len else null);
        if (got) |g| try testing.expectEqual(parse(t[0..g.len], o).?.raw, g.value.raw);
    }
}

test "parsePrefix, delta audit: U+066A is no digit, bad lead bytes, a zero at a continuation byte, unusable zeros" {
    const ar = localeNative("ar_EG").?;
    // U+066A (ARABIC PERCENT SIGN) is the code point right after the last
    // Arabic-Indic digit (U+0669): not a digit, so the number ends before it.
    try testing.expectEqual(@as(usize, 2), parsePrefix("\u{0661}\u{066A}", ar).?.len);
    // Not even the start of a sequence after the number (0xff: no such lead
    // byte; 0x80: a continuation byte): no digit starts there.
    try testing.expectEqual(@as(usize, 2), parsePrefix("\u{0661}\xff", ar).?.len);
    try testing.expectEqual(@as(usize, 2), parsePrefix("\u{0661}\x80", ar).?.len);
    // A system whose zero ends in byte 0x80 (Myanmar U+1040 = E1 81 80): a
    // number may end in that byte.
    var my = locale("en").?;
    my.zero = 0x1040;
    const m = parsePrefix("\u{1041}\u{1040} x", my).?;
    try testing.expectEqual(@as(usize, 6), m.len);
    try testing.expectEqual((try Decimal.parse("10")).raw, m.value.raw);
    // A zero past U+10FFFF is no numbering system: nothing matches, null.
    var bad = locale("en").?;
    bad.zero = 0x1FFFFF;
    try testing.expect(parsePrefix("5", bad) == null);
    try testing.expect(parsePrefix("\u{1F600}", bad) == null);
}

test "parsePrefix, delta audit: the byte cap never cuts a long number, and the work is bounded" {
    var buf: [2048]u8 = undefined;
    // `Decimal` takes ~60 digits at most (20 integer digits leave 40 for the
    // fraction), but the separators have no length limit: a 100-byte group
    // separator, six of them, is ~660 bytes, past 96 * (1 + 3) + 32 and 96 + 32.
    {
        const sep: [100]u8 = @splat('_');
        var o = locale("en").?;
        o.group_sep = &sep;
        var n: usize = 0;
        @memcpy(buf[n..][0..2], "12");
        n += 2;
        for (0..6) |_| {
            @memcpy(buf[n..][0..sep.len], &sep);
            n += sep.len;
            @memcpy(buf[n..][0..3], "345");
            n += 3;
        }
        buf[n] = '.';
        n += 1;
        @memset(buf[n..][0..40], '7');
        n += 40;
        try testing.expect(n > 96 * 4 + 32);
        try testing.expect(parse(buf[0..n], o) != null);
        @memcpy(buf[n..][0..2], " x");
        try testing.expectEqual(n, parsePrefix(buf[0 .. n + 2], o).?.len);
    }
    // The work is bounded by the cap, not by the input: 256 KiB of `)` after
    // a digit takes the same few hundred tries as 1 KiB.
    {
        const big = try testing.allocator.alloc(u8, 1 << 18);
        defer testing.allocator.free(big);
        @memset(big, ')');
        big[0] = '1';
        var o = locale("en").?;
        o.parentheses = true;
        try testing.expectEqual(@as(usize, 1), parsePrefix(big, o).?.len);
    }
}

test "isPartial: what can still become a number by typing at the end" {
    const cs: Options = .{ .group_sep = "\u{00A0}", .decimal_sep = ",", .lenient_spaces = true };
    for ([_][]const u8{ "", "-", "\u{2212}", "+", "1", "12", "1 2", "1 23", "1 234", "1 234,", "1 234,5", ",", ",5", "1\u{00A0}23", "12 345 6" }) |s| {
        if (!isPartial(s, cs)) {
            std.debug.print("expected partial: \"{s}\"\n", .{s});
            return error.TestExpectedPartial;
        }
    }
    // a letter, a grouped number starting with 0, a first group of four, two
    // decimal separators, two signs, a point under a comma locale, a group
    // separator after the fraction
    for ([_][]const u8{ "1x", "1acd", "x", "0 1", "1234 5", "1,2,", "--", "-+", "1.", "1,5 2", "1 2345", "1 23 4", " 1" }) |s| {
        if (isPartial(s, cs)) {
            std.debug.print("expected not partial: \"{s}\"\n", .{s});
            return error.TestExpectedNotPartial;
        }
    }
    // the optional parts only when allowed
    try std.testing.expect(!isPartial("(", cs));
    try std.testing.expect(!isPartial("1e", cs));
    try std.testing.expect(!isPartial("12,5 ", cs));
    var acc = cs;
    acc.parentheses = true;
    acc.percent = true;
    acc.trailing_minus = true;
    for ([_][]const u8{ "(", "(1", "(1 23", "(1 234,5", "12,5 ", "12,5 %", "(12 %", "5-" }) |s| try std.testing.expect(isPartial(s, acc));
    var e: Options = .{};
    e.exponent = true;
    for ([_][]const u8{ "1e", "1e-", "1.5E+", "1.5e3" }) |s| try std.testing.expect(isPartial(s, e));
    try std.testing.expect(!isPartial("1,234e", e)); // an exponent only after an ungrouped number
    // western and Indian groups not full yet
    try std.testing.expect(isPartial("1,2", .{}));
    try std.testing.expect(isPartial("1,00,0", .{ .grouping = .indian }));
    try std.testing.expect(!isPartial("1,000,0000", .{}));
    // native digits complete with the system's own digits
    const ar = localeNative("ar_EG").?;
    try std.testing.expect(isPartial("\u{0661}\u{066C}\u{0662}", ar));
    try std.testing.expect(!isPartial("1x", ar));
    // as React Spectrum's NumberParser: fr-FR "1.000" is no number
    try std.testing.expect(!isPartial("1.000", locale("fr_FR").?));
    // too long
    var long: [max_partial + 1]u8 = @splat('1');
    try std.testing.expect(!isPartial(&long, .{}));
    try std.testing.expect(isPartial(long[0..20], .{}));
}

test "isPartial: every prefix of an accepted number is partial" {
    const cases = [_]struct { s: []const u8, o: Options }{
        .{ .s = "-1\u{00A0}234\u{00A0}567,891", .o = locale("cs").? },
        .{ .s = "1,234,567.25", .o = .{} },
        .{ .s = "(12,34,567.5)", .o = .{ .grouping = .indian, .parentheses = true } },
        .{ .s = "12,5 %", .o = .{ .group_sep = ".", .decimal_sep = ",", .percent = true } },
        .{ .s = "-1.5e-12", .o = .{ .exponent = true } },
        .{ .s = "1\u{202F}234,5", .o = locale("fr").? },
        .{ .s = "\u{0661}\u{066C}\u{0662}\u{0663}\u{0664}\u{066B}\u{0665}", .o = localeNative("ar_EG").? },
    };
    for (cases) |c| {
        try std.testing.expect(parse(c.s, c.o) != null);
        var i: usize = 0;
        while (i <= c.s.len) : (i += 1) {
            // whole characters only: typing adds a code point at a time
            if (i < c.s.len and c.s[i] & 0xC0 == 0x80) continue;
            if (!isPartial(c.s[0..i], c.o)) {
                std.debug.print("prefix \"{s}\" of \"{s}\" not partial\n", .{ c.s[0..i], c.s });
                return error.TestExpectedPartial;
            }
        }
    }
}

test "isPartial: with require_grouping a number not grouped yet is partial, one that cannot be grouped is not" {
    const g: Options = .{ .require_grouping = true, .parentheses = true, .percent = true };
    for ([_][]const u8{ "", "-", "1", "12", "123", "-1", "1,", "1,2", "1,234", "1,234.", "(", "(1", "(12,345", "1,234 " }) |s| {
        if (!isPartial(s, g)) {
            std.debug.print("expected partial: \"{s}\"\n", .{s});
            return error.TestExpectedPartial;
        }
    }
    // a first group of four, one starting with 0, a fraction before any group
    for ([_][]const u8{ "1234", "0", "01", "1.", ".5", "1%", "1,2345" }) |s| {
        if (isPartial(s, g)) {
            std.debug.print("expected not partial: \"{s}\"\n", .{s});
            return error.TestExpectedNotPartial;
        }
    }
    try testing.expect(isPartial("12", .{ .require_grouping = true, .grouping = .indian }));
    try testing.expect(!isPartial("123", .{ .require_grouping = true, .grouping = .indian }));
    try testing.expect(isPartial("12", .{ .require_grouping = true, .grouping = .two }));
    // no grouping at all and grouping required: nothing is a number
    try testing.expect(!isPartial("1", .{ .require_grouping = true, .grouping = .none }));
    // a separator too long for any completion is refused, not written past the buffer
    const long: [2 * max_partial]u8 = @splat('x');
    try testing.expect(!isPartial("1", .{ .require_grouping = true, .group_sep = &long }));
}

test "isPartial: over every text of up to five characters, each prefix of a number is partial" {
    // the grammar's own characters, whatever the options allow
    const chars = "10,.-()%e";
    const settings = [_]Options{
        .{},
        .{ .require_grouping = true },
        .{ .grouping = .two },
        .{ .grouping = .indian, .require_grouping = true },
        .{ .grouping = .none, .exponent = true, .allow_plus = false },
        .{ .trailing_minus = true },
        .{ .parentheses = true, .percent = true, .trailing_minus = true, .exponent = true },
    };
    for (settings) |o| {
        var numbers: usize = 0;
        for (1..6) |len| {
            var total: usize = 1;
            for (0..len) |_| total *= chars.len;
            for (0..total) |code| {
                var t: [5]u8 = undefined;
                var c = code;
                for (t[0..len]) |*x| {
                    x.* = chars[c % chars.len];
                    c /= chars.len;
                }
                if (parse(t[0..len], o) == null) continue;
                numbers += 1;
                for (0..len + 1) |k| if (!isPartial(t[0..k], o)) {
                    std.debug.print("prefix \"{s}\" of \"{s}\" not partial\n", .{ t[0..k], t[0..len] });
                    return error.TestExpectedPartial;
                };
            }
        }
        try testing.expect(numbers > 0);
    }
}

test "isPartial: the length cap, and group separators of every length never write past the buffer" {
    // the cap counts bytes of `s`: 512 are judged, 513 are not (a separator long enough
    // that "1<sep>111" is a number makes both texts reachable)
    var sep: [max_partial + 1]u8 = @splat('x');
    var text: [max_partial + 1 + 1 + 3]u8 = undefined;
    for ([_]usize{ max_partial - 1, max_partial }) |n| {
        const o: Options = .{ .group_sep = sep[0..n] };
        text[0] = '1';
        @memcpy(text[1..][0..n], sep[0..n]);
        @memcpy(text[1 + n ..][0..3], "111");
        try std.testing.expect(parse(text[0 .. 1 + n + 3], o) != null);
        try std.testing.expectEqual(n == max_partial - 1, isPartial(text[0 .. 1 + n], o));
    }
    // a separator of any length: no write past the buffer (the answer for a very long one is false)
    const wide: Options = .{ .require_grouping = true, .zero = 0x1D7CE };
    const big: [2 * max_partial + 40]u8 = @splat('x');
    for (900..1040) |n| {
        var o = wide;
        o.group_sep = big[0..n];
        _ = isPartial("1", o);
        o.zero = '0';
        _ = isPartial("1", o);
        _ = isPartial("\u{1D7CF}", o);
    }
    // a parenthesis around a number followed by a blank and a percent sign
    var acc: Options = .{ .group_sep = ".", .decimal_sep = ",", .parentheses = true, .percent = true };
    try std.testing.expect(isPartial("(12 ", acc));
    try std.testing.expect(isPartial("(12,5 ", acc));
    acc.percent = false;
    try std.testing.expect(!isPartial("(12 ", acc));
}

test "parseGroupedNumber: American format" {
    try testing.expectEqual((try Decimal.parse("1234.56")).raw, parseGroupedNumber("1,234.56", ',', '.').?.raw);
    try testing.expectEqual((try Decimal.parse("-1234567")).raw, parseGroupedNumber("-1,234,567", ',', '.').?.raw);
    try testing.expectEqual((try Decimal.parse("1000")).raw, parseGroupedNumber("1,000", ',', '.').?.raw);
    try testing.expect(parseGroupedNumber("123", ',', '.') == null);
    try testing.expect(parseGroupedNumber("1,5", ',', '.') == null);
    try testing.expect(parseGroupedNumber("1,2345", ',', '.') == null);
}

test "parseGroupedNumber: more than 3 leading digits before the first group is rejected" {
    // "1234,567" has 4 leading digits before the separator — the grammar
    // requires 1-3, even though "567" is itself a well-formed 3-digit group.
    try testing.expect(parseGroupedNumber("1234,567", ',', '.') == null);
}

test "parseGroupedNumber: trailing decimal separator with no digits after it is rejected" {
    try testing.expect(parseGroupedNumber("1,234.", ',', '.') == null);
}

test "parseGroupedNumber: European format" {
    try testing.expectEqual((try Decimal.parse("1234.56")).raw, parseGroupedNumber("1.234,56", '.', ',').?.raw);
    try testing.expectEqual((try Decimal.parse("-1234567.89")).raw, parseGroupedNumber("-1.234.567,89", '.', ',').?.raw);
    try testing.expectEqual((try Decimal.parse("1234")).raw, parseGroupedNumber("1.234", '.', ',').?.raw);
    try testing.expect(parseGroupedNumber("1.5", '.', ',') == null);
    try testing.expect(parseGroupedNumber("1.234.5", '.', ',') == null);
    try testing.expect(parseGroupedNumber("1,234.56", '.', ',') == null);
}

// ── parse (2026-10-04) ──────────────────────────────────────────────────────

fn dec(s: []const u8) Decimal {
    return Decimal.parse(s) catch unreachable;
}

fn expectParse(want: ?[]const u8, s: []const u8, opts: Options) !void {
    const got = parse(s, opts);
    if (want) |w| {
        if (got == null) {
            std.debug.print("refused {s}, want {s}\n", .{ s, w });
            return error.TestUnexpectedResult;
        }
        try testing.expectEqual(dec(w).raw, got.?.raw);
    } else if (got) |g| {
        std.debug.print("accepted {s} as raw {d}, want refusal\n", .{ s, g.raw });
        return error.TestUnexpectedResult;
    }
}

test "parse: differential against Babel's strict parse_decimal over CLDR locales" {
    // `tools/babel-oracle.py` wrote this file from Babel's own formatting of
    // random values plus systematic corruptions, each with Babel's verdict.
    const golden = @embedFile("testdata/babel_golden.txt");
    var lines = std.mem.splitScalar(u8, golden, '\n');
    var cases: usize = 0;
    var accepted: usize = 0;
    var native_cases: usize = 0;
    var locales_seen: usize = 0; // runs of equal names; the file is grouped by locale
    var last_name: []const u8 = "";
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const full = f.next().?;
        const input = f.next().?;
        const want = f.next().?;
        // `name:native` lines are read with the locale's own numbering system.
        const native = std.mem.endsWith(u8, full, ":native");
        const name = if (native) full[0 .. full.len - ":native".len] else full;
        const opts = (if (native) localeNative(name) else locale(name)) orelse return error.UnknownLocaleInGolden;
        if (native) native_cases += 1;
        locales_seen += @intFromBool(!std.mem.eql(u8, name, last_name));
        last_name = name;
        try expectParse(if (std.mem.eql(u8, want, "-")) null else want, input, opts);
        cases += 1;
        if (!std.mem.eql(u8, want, "-")) accepted += 1;
    }
    // The file was generated with both outcomes in bulk; a truncated or empty
    // file must not pass as "no disagreement".
    try testing.expect(cases > 5000);
    try testing.expect(accepted > 1000);
    // The extended part: >= 40 locales in latn, native-digit lines among them.
    try testing.expect(locales_seen >= 40);
    try testing.expect(native_cases > 100);
}

fn formatted(buf: []u8, d: Decimal, opts: Options, f: FormatOptions) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try format(&w, d, opts, f);
    return w.buffered();
}

test "format: differential against Babel's format_decimal, and parse reads every result back" {
    // `tools/babel-oracle.py --format-golden`: `locale<TAB>value<TAB>min,max,group<TAB>text`.
    const golden = @embedFile("testdata/babel_format_golden.txt");
    var lines = std.mem.splitScalar(u8, golden, '\n');
    var cases: usize = 0;
    var native_cases: usize = 0;
    var round_trips: usize = 0;
    var overflows: usize = 0;
    var buf: [1024]u8 = undefined;
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var cols = std.mem.splitScalar(u8, line, '\t');
        const full = cols.next().?;
        const value = try Decimal.parse(cols.next().?);
        var set = std.mem.splitScalar(u8, cols.next().?, ',');
        const f: FormatOptions = .{
            .min_frac = try std.fmt.parseInt(u8, set.next().?, 10),
            .max_frac = try std.fmt.parseInt(u8, set.next().?, 10),
            .group = std.mem.eql(u8, set.next().?, "1"),
            .min_grouping = 1, // Babel ignores CLDR's minimumGroupingDigits
        };
        const want = cols.next().?;
        const native = std.mem.endsWith(u8, full, ":native");
        const name = if (native) full[0 .. full.len - ":native".len] else full;
        const opts = (if (native) localeNative(name) else locale(name)) orelse return error.UnknownLocaleInGolden;
        native_cases += @intFromBool(native);
        const got = try formatted(&buf, value, opts, f);
        if (!std.mem.eql(u8, got, want)) {
            std.debug.print("format({s}, {f}, {d}..{d} group={}) = '{s}', Babel '{s}'\n", .{ full, value, f.min_frac, f.max_frac, f.group, got, want });
            return error.TestUnexpectedResult;
        }
        cases += 1;
        // The rounded value is what parse must give back (null past the range).
        const rounded = value.rescale(f.max_frac, .half_even) catch {
            // only the largest Decimal rounds past the range
            try testing.expectEqual(std.math.maxInt(i128), value.raw);
            overflows += 1;
            continue;
        };
        const back = parse(got, opts) orelse {
            std.debug.print("parse('{s}', {s}) = null after format\n", .{ got, full });
            return error.TestUnexpectedResult;
        };
        try testing.expect(back.eql(rounded));
        round_trips += 1;
    }
    try testing.expect(cases > 10000);
    try testing.expect(native_cases > 2000);
    try testing.expectEqual(cases, round_trips + overflows);
    try testing.expect(overflows < 400);
}

test "minimumGroupingDigits: CLDR's value by the locale's parents, the same with native digits" {
    // values from CLDR 49 common/main; es_419 and pt_AO set theirs back to 1
    const Case = struct { []const u8, u8 };
    for ([_]Case{
        .{ "en", 1 },    .{ "cs", 1 },    .{ "de_AT", 1 }, .{ "pl", 2 },    .{ "pl_PL", 2 }, .{ "es", 2 },    .{ "es_ES", 2 }, .{ "es_419", 1 },
        .{ "es_MX", 1 }, .{ "pt", 1 },    .{ "pt_PT", 2 }, .{ "pt_MZ", 2 }, .{ "pt_AO", 1 }, .{ "it", 2 },    .{ "it-CH", 2 }, .{ "hu", 2 },
        .{ "ru", 1 },    .{ "ru_UA", 2 }, .{ "ee", 3 },    .{ "ar_EG", 1 }, .{ "hy", 2 },    .{ "hy_AM", 2 },
    }) |c| {
        try testing.expectEqual(c[1], locale(c[0]).?.min_grouping);
        try testing.expectEqual(c[1], localeNative(c[0]).?.min_grouping);
    }
    var n: usize = 0;
    for (cldr.rows) |r| n += @intFromBool(r.min_grouping != 1);
    try testing.expectEqual(@as(usize, 52), n);
    var buf: [32]u8 = undefined;
    const ee = locale("ee").?;
    try testing.expectEqualStrings("12345", try formatted(&buf, try Decimal.fromInt(12345), ee, .{}));
    try testing.expectEqualStrings("123,456", try formatted(&buf, try Decimal.fromInt(123456), ee, .{}));
    // either spelling reads back
    const pl = locale("pl").?;
    try testing.expectEqual((try Decimal.fromInt(1234)).raw, parse("1234", pl).?.raw);
    try testing.expectEqual((try Decimal.fromInt(1234)).raw, parse("1\u{A0}234", pl).?.raw);
}

test "format: CLDR fraction digits, rounding, grouping kinds and minimumGroupingDigits" {
    var buf: [256]u8 = undefined;
    const cs = locale("cs").?;
    const d = try Decimal.parse("12345.505");
    try testing.expectEqualStrings("12\u{A0}345,505", try formatted(&buf, d, cs, .{}));
    try testing.expectEqualStrings("12\u{A0}345,50", try formatted(&buf, d, cs, .{ .min_frac = 2, .max_frac = 2 }));
    try testing.expectEqualStrings("12\u{A0}345,51", try formatted(&buf, d, cs, .{ .min_frac = 2, .max_frac = 2, .rounding = .half_up }));
    try testing.expectEqualStrings("12345,51", try formatted(&buf, d, cs, .{ .min_frac = 2, .max_frac = 2, .rounding = .half_up, .group = false }));
    // max_frac below min_frac is raised to it
    try testing.expectEqualStrings("7,000", try formatted(&buf, try Decimal.fromInt(7), cs, .{ .min_frac = 3, .max_frac = 1 }));
    // no negative zero; a negative value keeps its ASCII minus
    try testing.expectEqualStrings("0", try formatted(&buf, try Decimal.parse("-0.0004"), cs, .{}));
    try testing.expectEqualStrings("-0,001", try formatted(&buf, try Decimal.parse("-0.0005"), cs, .{ .rounding = .half_up }));
    // minimumGroupingDigits: the locale's own, 2 leaves four-digit numbers alone
    const pl = locale("pl").?;
    try testing.expectEqualStrings("1234", try formatted(&buf, try Decimal.fromInt(1234), pl, .{}));
    try testing.expectEqualStrings("-1234,5", try formatted(&buf, try Decimal.parse("-1234.5"), pl, .{}));
    try testing.expectEqualStrings("12\u{A0}345", try formatted(&buf, try Decimal.fromInt(12345), pl, .{}));
    try testing.expectEqualStrings("1\u{A0}234\u{A0}567", try formatted(&buf, try Decimal.fromInt(1234567), pl, .{}));
    // the caller's wins over it, in both directions
    try testing.expectEqualStrings("1\u{A0}234", try formatted(&buf, try Decimal.fromInt(1234), pl, .{ .min_grouping = 1 }));
    try testing.expectEqualStrings("1\u{A0}234", try formatted(&buf, try Decimal.fromInt(1234), pl, .{ .min_grouping = 0 }));
    try testing.expectEqualStrings("12345", try formatted(&buf, try Decimal.fromInt(12345), pl, .{ .min_grouping = 3 }));
    // grouping kinds
    try testing.expectEqualStrings("1,23,45,678", try formatted(&buf, try Decimal.fromInt(12345678), locale("en_IN").?, .{}));
    try testing.expectEqualStrings("-1,234", try formatted(&buf, try Decimal.fromInt(-1234), locale("en_IN").?, .{}));
    try testing.expectEqualStrings("123", try formatted(&buf, try Decimal.fromInt(123), locale("en_IN").?, .{}));
    try testing.expectEqualStrings("1\u{A0}23", try formatted(&buf, try Decimal.fromInt(123), locale("tok").?, .{}));
    try testing.expectEqualStrings("1234567", try formatted(&buf, try Decimal.fromInt(1234567), locale("en_US_POSIX").?, .{}));
    // native digits and symbols
    try testing.expectEqualStrings("١٬٢٣٤٫٥", try formatted(&buf, try Decimal.parse("1234.5"), localeNative("ar_EG").?, .{}));
}

test "format is total on any Options and every value, and too small a buffer is WriteFailed" {
    var buf: [2048]u8 = undefined; // 4-byte digits: 27 + 255 of them, separators

    const extremes = [_]Decimal{ .{ .raw = std.math.maxInt(i128) }, .{ .raw = std.math.minInt(i128) }, .{ .raw = 0 }, .{ .raw = -1 }, .{ .raw = 1 } };
    const zeros = [_]u21{ '0', 0x660, 0x1E950, 0xD800, 0x10FFFF, std.math.maxInt(u21) };
    for (extremes) |d| for (zeros) |z| for ([_]Grouping{ .western, .indian, .two, .none }) |g| {
        const opts: Options = .{ .group_sep = "\u{202F}", .decimal_sep = ",", .grouping = g, .zero = z };
        const f: FormatOptions = .{ .min_frac = 255, .max_frac = 255, .min_grouping = 255 };
        _ = try formatted(&buf, d, opts, f);
        _ = try formatted(&buf, d, opts, .{ .min_grouping = 0 });
        // an unusable zero writes ASCII digits
        if (z >= 0xD800 and z != 0x1E950) {
            const t = try formatted(&buf, try Decimal.fromInt(5), opts, .{});
            try testing.expectEqualStrings("5", t);
        }
    };
    var small: [3]u8 = undefined;
    var w: std.Io.Writer = .fixed(&small);
    try testing.expectError(error.WriteFailed, format(&w, try Decimal.fromInt(1234), locale("cs").?, .{}));
}

test "format: a digit is written natively up to and including U+10FFFF and U+D7FF, and ASCII where the numbering system leaves the code points" {
    var buf: [64]u8 = undefined;
    var o = locale("en").?;
    // 0x10FFF6 + 9 = U+10FFFF, the last code point: UTF-8 F4 8F BF BF.
    o.zero = 0x10FFF6;
    try testing.expectEqualStrings("\u{10FFFF}", try formatted(&buf, try Decimal.fromInt(9), o, .{}));
    // 0x10FFF7 + 9 = 0x110000: not a code point, so that digit is written as ASCII; the digit below it is still native.
    o.zero = 0x10FFF7;
    try testing.expectEqualStrings("9", try formatted(&buf, try Decimal.fromInt(9), o, .{}));
    try testing.expectEqualStrings("\u{10FFF7}", try formatted(&buf, try Decimal.fromInt(0), o, .{}));
    // 0xD7FF is the last code point before the surrogates; +1 is U+D800.
    o.zero = 0xD7FF;
    try testing.expectEqualStrings("\u{D7FF}", try formatted(&buf, try Decimal.fromInt(0), o, .{}));
    try testing.expectEqualStrings("1", try formatted(&buf, try Decimal.fromInt(1), o, .{}));
}

test "locale: CLDR table lookup" {
    // The 25 original rows keep their Options.
    const de = locale("de").?;
    try testing.expectEqualStrings(".", de.group_sep);
    try testing.expectEqualStrings(",", de.decimal_sep);
    try testing.expectEqual(Grouping.western, de.grouping);
    try testing.expectEqualStrings("\u{202F}", locale("fr").?.group_sep);
    try testing.expectEqualStrings("'", locale("de_CH").?.group_sep);
    try testing.expectEqual(Grouping.indian, locale("en_IN").?.grouping);
    // Case-insensitive, `-` and `_` alike.
    try testing.expectEqualStrings(locale("zh_Hant_TW").?.group_sep, locale("ZH-hant-tw").?.group_sep);
    try testing.expect(locale("pt-br") != null);
    try testing.expect(locale("EN_us_posix") != null);
    // A real name plus junk subtags falls back to the shorter name (localeid).
    for ([_][]const u8{ "en_U", "en_USS" }) |n| try testing.expectEqualStrings(locale("en").?.group_sep, locale(n).?.group_sep);
    // Unknown, empty, a prefix of a real name, junk in the language subtag.
    for ([_][]const u8{ "", "xx", "e", "english", "en US", "zz_ZZ" }) |n| {
        try testing.expect(locale(n) == null);
        try testing.expect(localeNative(n) == null);
    }
    // Every row is found by its own name (sorted for the binary search) and
    // the table is strictly ordered.
    var prev: []const u8 = "";
    for (cldr.rows) |r| {
        try testing.expect(locale(r.name) != null);
        try testing.expect(nameOrder(prev, r.name) == .lt);
        prev = r.name;
    }
    try testing.expect(cldr.rows.len > 1000);
    // Native digits: ar_EG reads Arabic-Indic, a Latin locale keeps ASCII.
    try testing.expectEqual(@as(u21, 0x660), localeNative("ar_EG").?.zero);
    try testing.expectEqualStrings("\u{66C}", localeNative("ar_EG").?.group_sep);
    try testing.expectEqualStrings("\u{66B}", localeNative("ar_EG").?.decimal_sep);
    try testing.expectEqualStrings(",", locale("ar_EG").?.group_sep);
    try testing.expectEqual(@as(u21, '0'), locale("ar_EG").?.zero);
    try testing.expectEqual(@as(u21, '0'), localeNative("de").?.zero);
    // Grouping kinds present in CLDR 49 / Babel 2.19: 1088 / 56 / 2 / 1.
    var counts = [_]usize{ 0, 0, 0, 0 };
    for (cldr.rows) |r| counts[@backingInt(r.grouping)] += 1;
    try testing.expectEqual([_]usize{ 1088, 56, 2, 1 }, counts);
}

test "parse: native digits (ungrouped agree with Babel; grouped are ours alone)" {
    // Ungrouped native digits: also in the golden file, spelled out here.
    try expectParse("123.5", "\u{0661}\u{0662}\u{0663}\u{066B}\u{0665}", localeNative("ar_EG").?);
    // Grouped: Babel's strict mode refuses these (it re-formats with Latin
    // digits), so the expectations are hand-checked against the CLDR pattern.
    const ar = localeNative("ar_EG").?; // ٬ group, ٫ decimal, Arabic-Indic
    try expectParse("1234.5", "\u{0661}\u{066C}\u{0662}\u{0663}\u{0664}\u{066B}\u{0665}", ar);
    try expectParse("-1234567", "-\u{0661}\u{066C}\u{0662}\u{0663}\u{0664}\u{066C}\u{0665}\u{0666}\u{0667}", ar);
    try expectParse(null, "\u{0661}\u{066C}\u{0662}\u{0663}", ar); // group of two
    try expectParse(null, "1\u{066C}234", ar); // ASCII digits are not ar_EG's native ones
    try expectParse(null, "\u{0661}\u{0662}\u{0663}3", ar); // mixed digits
    // The digit range ends at zero+9: U+066A (percent sign) is no digit.
    try expectParse(null, "\u{0661}\u{066A}", ar);
    try expectParse(null, "\u{0661}\xD9", ar); // truncated sequence
    try expectParse(null, "\u{0661}\xFF\xFF", ar); // invalid UTF-8
    // Overlong forms, a surrogate, a lone continuation byte, a cut astral
    // sequence: each ends the digit run, never decodes to a digit (review 2026-10-23).
    for ([_][]const u8{ "\xC0\xA0", "\xE0\x80\xB1", "\xED\xA0\x80", "\x80", "\xF0\x9E\xA5" }) |bad| {
        var b: [16]u8 = undefined;
        const s = try std.mem.print(&b, "\u{0661}{s}", .{bad});
        try expectParse(null, s, ar);
    }
    // Devanagari with Indian grouping (ne: `,` group): 12,34,567.
    const ne = localeNative("ne").?;
    try testing.expectEqual(@as(u21, 0x966), ne.zero);
    try expectParse("1234567", "\u{0967}\u{0968},\u{0969}\u{096A},\u{096B}\u{096C}\u{096D}", ne);
    try expectParse(null, "\u{0967},\u{0968}\u{0969}\u{096A}\u{096B}", ne);
    // Extended Arabic-Indic (fa) and an astral zero (Adlam, U+1E950).
    const fa = localeNative("fa").?;
    try testing.expectEqual(@as(u21, 0x6F0), fa.zero);
    try expectParse("1234.5", "\u{06F1}\u{066C}\u{06F2}\u{06F3}\u{06F4}\u{066B}\u{06F5}", fa);
    const adlm = Options{ .zero = 0x1E950 };
    try expectParse("90.5", "\u{1E959}\u{1E950}.\u{1E955}", adlm);
    try expectParse(null, "\u{1E95A}", adlm);
    // Every system's ten digits map to 0..9, in order.
    for (cldr.systems) |sy| {
        var txt: [40]u8 = undefined;
        var len: usize = 0;
        for (1..10) |k| len += std.unicode.utf8Encode(@intCast(sy.zero + k), txt[len..]) catch unreachable;
        try expectParse("123456789", txt[0..len], .{ .zero = sy.zero });
        // zero+10 is not a digit.
        const past = std.unicode.utf8Encode(@intCast(sy.zero + 10), txt[len..]) catch unreachable;
        try expectParse(null, txt[0 .. len + past], .{ .zero = sy.zero });
    }
}

test "parse: groups of two (.two) and no grouping (.none)" {
    // tok: nbsp group, `,` decimal, pattern `#,#0.###`: d{1,2} (G d{2})+.
    const tok = locale("tok").?;
    try testing.expectEqual(Grouping.two, tok.grouping);
    try expectParse("1234", "12\u{00A0}34", tok);
    try expectParse("123", "1\u{00A0}23", tok);
    try expectParse("1234567.5", "1\u{00A0}23\u{00A0}45\u{00A0}67,5", tok);
    try expectParse(null, "123\u{00A0}45", tok); // first group at most two
    try expectParse(null, "12\u{00A0}345", tok); // later groups exactly two
    try expectParse(null, "12\u{00A0}3", tok);
    try expectParse(null, "12\u{00A0}34\u{00A0}5", tok);
    try expectParse(null, "0\u{00A0}12", tok); // leading-zero group
    try expectParse("12345", "12345", tok); // ungrouped is fine
    // en_US_POSIX: no grouping; digits and decimal only.
    const posix = locale("en_US_POSIX").?;
    try testing.expectEqual(Grouping.none, posix.grouping);
    try expectParse("1234.5", "1234.5", posix);
    try expectParse("0.25", "0.25", posix);
    try expectParse(null, "1,234", posix);
    try expectParse(null, "1,234.5", posix);
    try expectParse(null, "12,34", posix);
    try expectParse(null, ",234", posix);
    try expectParse(null, "1,", posix);
    // Also with a hand-built Options.
    try expectParse(null, "1;234", .{ .group_sep = ";", .grouping = .none });
    try expectParse("1234", "1234", .{ .group_sep = ";", .grouping = .none });
}

test "parse: CLDR space-like and apostrophe separators" {
    // cs groups with U+00A0, fr with U+202F, de_CH with U+0027 (CLDR 49).
    try expectParse("1234567.89", "1\u{00A0}234\u{00A0}567,89", locale("cs").?);
    try expectParse("1234.5", "1\u{202F}234,5", locale("fr").?);
    try expectParse("1234.5", "1'234.5", locale("de_CH").?);
    // Strict CLDR: a plain space is not cs's separator ...
    try expectParse(null, "1 234,5", locale("cs").?);
    // ... unless lenient_spaces, and then still one spelling per number.
    var cs = locale("cs").?;
    cs.lenient_spaces = true;
    try expectParse("1234567", "1 234 567", cs);
    try expectParse("1234567", "1\u{202F}234\u{202F}567", cs);
    try expectParse(null, "1 234\u{00A0}567", cs);
    // lenient_spaces never widens a non-space separator.
    var de = locale("de").?;
    de.lenient_spaces = true;
    try expectParse(null, "1 234,5", de);
}

test "parse: lenient_apostrophes reads either apostrophe, one per number" {
    const names = [_][]const u8{ "de_CH", "de_LI", "en_CH", "fr_CH", "it_CH", "gsw", "gsw_CH", "gsw_FR", "gsw_LI" };
    for (names) |name| {
        var o = locale(name).?;
        try testing.expectEqualStrings("'", o.group_sep);
        const point = o.decimal_sep;
        var buf: [64]u8 = undefined;
        const typed = try std.mem.print(&buf, "1\u{2019}234\u{2019}567{s}5", .{point});
        // The default is the locale's own spelling only.
        try testing.expect(parse(typed, o) == null);
        o.lenient_apostrophes = true;
        try expectParse("1234567.5", typed, o);
        try expectParse("1234567", "1'234'567", o);
        try expectParse(null, "1'234\u{2019}567", o);
        try expectParse(null, "1\u{2019}234'567", o);
    }
    // The other way round: a separator set to U+2019 by hand reads U+0027.
    var old: Options = .{ .group_sep = "\u{2019}" };
    try expectParse(null, "1'234", old);
    old.lenient_apostrophes = true;
    try expectParse("1234", "1'234", old);
    try expectParse("1234", "1\u{2019}234", old);
    // A locale with another separator is not widened.
    var en = locale("en").?;
    en.lenient_apostrophes = true;
    try expectParse(null, "1'234", en);
    try expectParse(null, "1\u{2019}234", en);
    // lenient_spaces and lenient_apostrophes do not widen each other.
    var ch = locale("de_CH").?;
    ch.lenient_spaces = true;
    ch.lenient_apostrophes = true;
    try expectParse(null, "1 234", ch);
    // The other apostrophe as the decimal separator stays the decimal separator.
    const odd: Options = .{ .group_sep = "'", .decimal_sep = "\u{2019}", .lenient_apostrophes = true };
    try expectParse("1.5", "1\u{2019}5", odd);
    // parsePrefix and isPartial take the same spellings.
    ch = locale("de_CH").?;
    try testing.expectEqual(@as(usize, 1), parsePrefix("1\u{2019}234 CHF", ch).?.len);
    try testing.expect(!isPartial("1\u{2019}2", ch));
    ch.lenient_apostrophes = true;
    const m = parsePrefix("1\u{2019}234 CHF", ch).?;
    try testing.expectEqual(@as(usize, 7), m.len);
    try testing.expectEqual((try Decimal.fromInt(1234)).raw, m.value.raw);
    try testing.expect(isPartial("1\u{2019}2", ch));
}

test "parse: Indian grouping" {
    const in_ = locale("en_IN").?;
    // 1,23,45,678 = one crore twenty-three lakh forty-five thousand six
    // hundred seventy-eight.
    try expectParse("12345678", "1,23,45,678", in_);
    try expectParse("1234567.5", "12,34,567.5", in_);
    try expectParse("1234", "1,234", in_);
    try expectParse(null, "123,456", in_); // western shape: lakh group missing
    try expectParse(null, "1,234,567", in_);
    try expectParse(null, "1,23,4567", in_);
    try expectParse(null, "123,45,678", in_); // first group at most two
}

test "parse: signs, accounting negatives, percent and exponent" {
    var o: Options = .{};
    try expectParse("1234.5", "+1,234.5", o);
    try expectParse("-1234.5", "\u{2212}1,234.5", o); // U+2212 MINUS SIGN (sv, fi in CLDR)
    o.allow_plus = false;
    try expectParse(null, "+1,234.5", o);

    o = .{ .parentheses = true, .trailing_minus = true };
    try expectParse("-1234.56", "(1,234.56)", o);
    try expectParse("-1234.56", "1,234.56-", o);
    try expectParse(null, "(-1,234.56)", o); // two signs
    try expectParse(null, "(1,234.56)-", o);
    try expectParse(null, "(1,234.56", o);
    // Inside parentheses a trailing minus is a second sign, not a strip.
    try expectParse(null, "(1,234.56-)", o);
    try expectParse(null, "(1,234.56)", .{}); // off by default
    try expectParse(null, "1,234.56-", .{});

    var cs = locale("cs").?;
    cs.percent = true;
    try expectParse("0.125", "12,5\u{00A0}%", cs); // CLDR cs percent pattern "#,##0 %"
    try expectParse("0.125", "12,5%", cs);
    try expectParse("12.34567", "1\u{00A0}234,567\u{00A0}%", cs);
    try expectParse(null, "12,5 %", locale("cs").?); // percent off
    // ONE space-like character before the sign, not a run of them
    // (mutation 2026-10-23: stripping every one survived).
    try expectParse(null, "12,5\u{00A0}\u{00A0}%", cs);
    try expectParse(null, "12,5\u{00A0} %", cs); // NBSP then space: the strip order

    o = .{ .exponent = true };
    try expectParse("1500", "1.5E3", o);
    try expectParse("0.0025", "2.5e-3", o);
    try expectParse(null, "1,234.5E3", o); // exponent only on ungrouped numbers (Babel agrees)
    try expectParse(null, "1.5E", o);
    try expectParse(null, "1.5E12345", o);
    // An exponent long enough to overflow i64 is refused by the digit cap,
    // not accumulated (mutation 2026-10-04: without the cap this panicked).
    try expectParse(null, "1E" ++ strRepeat("9", 25), o);
    // The cap counts digits, leading zeros included: four are read, a fifth
    // is refused (mutation 2026-10-23: a cap of five survived).
    try expectParse("1500", "1.5E0003", o);
    try expectParse(null, "1.5E00003", o);
    try expectParse(null, "1.5E3", .{}); // off by default
    o.percent = true;
    try expectParse("15", "1.5E3%", o); // the percent folds into the exponent

    // Nothing left after the strips is not a number (review 2026-10-23).
    const all: Options = .{ .parentheses = true, .trailing_minus = true, .percent = true };
    for ([_][]const u8{ "()", "(%)", "%", " %", "-%", "-", "(-)", "()-" }) |s| try expectParse(null, s, all);
    // Percent comes off before the trailing minus: the order is the grammar.
    try expectParse("-0.05", "5-%", all);
    try expectParse(null, "5%-", all);
}

test "parse: shape refusals" {
    const o: Options = .{};
    for ([_][]const u8{
        "",       "-",        "+",         ",",      ".",        "5.",       "1,234.",
        "0,234",  "01,234",   "1,23",      "1,2345", "1234,567", "1,234,56", "1,,234",
        "1,234 ", " 1,234",   "1,234.5.6", "abc",    "1,234x",   "--1",      "1,234,",
        ",234",   "\u{2212}",
    }) |s| try expectParse(null, s, o);
    // Separators that cannot work are refused up front.
    try expectParse(null, "1", .{ .group_sep = ".", .decimal_sep = "." });
    try expectParse(null, "1", .{ .group_sep = "" });
    // Ungrouped numbers are fine unless grouping is required.
    try expectParse("1234.5", "1234.5", o);
    try expectParse("0.5", ".5", o);
    try expectParse("123", "0123", o);
    try expectParse(null, "1234.5", .{ .require_grouping = true });
}

test "parse: exact past f64, and out of range is null" {
    // 17 significant digits: f64 cannot hold 12345678901234567.25 exactly.
    try expectParse("12345678901234567.25", "12,345,678,901,234,567.25", .{});
    // Beyond Decimal's ≈1.7e26 range.
    try expectParse(null, "999,999,999,999,999,999,999,999,999", .{});
    // A normalized form longer than the internal buffer is refused, not cut.
    try expectParse(null, "1" ++ strRepeat("0", 120), .{});
}

test "parse agrees with parseGroupedNumber where both apply" {
    // require_grouping + no plus = the legacy grammar, except that `parse`
    // refuses a grouped number starting with 0 (see its doc comment).
    const opts_us: Options = .{ .require_grouping = true, .allow_plus = false };
    const opts_eu: Options = .{ .group_sep = ".", .decimal_sep = ",", .require_grouping = true, .allow_plus = false };
    var prng = std.Random.DefaultPrng.init(0x6e70);
    const r = prng.random();
    const alphabet = "0123456789,.-";
    var buf: [16]u8 = undefined;
    var compared: usize = 0;
    for (0..20_000) |_| {
        const len = r.intRangeAtMost(usize, 1, buf.len);
        for (buf[0..len]) |*c| c.* = alphabet[r.uintLessThan(usize, alphabet.len)];
        const s = buf[0..len];
        const lead = if (s[0] == '-') s[1..] else s;
        if (lead.len > 0 and lead[0] == '0') continue; // the documented divergence
        const a = parseGroupedNumber(s, ',', '.');
        const b = parse(s, opts_us);
        try testing.expectEqual(a == null, b == null);
        if (a) |x| try testing.expectEqual(x.raw, b.?.raw);
        const c = parseGroupedNumber(s, '.', ',');
        const d = parse(s, opts_eu);
        try testing.expectEqual(c == null, d == null);
        if (c) |x| try testing.expectEqual(x.raw, d.?.raw);
        compared += 1;
    }
    try testing.expect(compared > 15_000);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    const rep_result = comptime blk: {
        @setEvalBranchQuota(n * (s.len + 4) + 1000);
        var buf: [s.len * n:0]u8 = undefined;
        for (0..n) |i| @memcpy(buf[i * s.len ..][0..s.len], s);
        const rep_final = buf;
        break :blk rep_final;
    };
    return &rep_result;
}

// ---------------------------------------------------------------------------
// No-panic sweep pins (wave GI, 2026-10-29). The sweep found no defect in this
// module; these tests pin the reasons the entry points are total.
// ---------------------------------------------------------------------------

test "parse/parseGroupedNumber/locale are total on empty, huge and hostile input, any Options (sweep NP-1)" {
    const gpa = testing.allocator;
    const mib = 1 << 20;
    const nines = try gpa.alloc(u8, mib);
    defer gpa.free(nines);
    @memset(nines, '9');
    const grouped = try gpa.alloc(u8, mib / 5 * 5);
    defer gpa.free(grouped);
    for (0..grouped.len / 5) |k| @memcpy(grouped[k * 5 ..][0..5], "1,234");
    const commas = try gpa.alloc(u8, mib);
    defer gpa.free(commas);
    @memset(commas, ',');
    const arabic = try gpa.alloc(u8, mib / 2 * 2);
    defer gpa.free(arabic);
    for (0..arabic.len / 2) |k| @memcpy(arabic[k * 2 ..][0..2], "\u{660}");
    const parens = try gpa.alloc(u8, mib);
    defer gpa.free(parens);
    @memset(parens, '(');
    const spaces = try gpa.alloc(u8, mib);
    defer gpa.free(spaces);
    @memset(spaces, ' ');
    const noise = try gpa.alloc(u8, mib);
    defer gpa.free(noise);
    var prng = std.Random.DefaultPrng.init(0x4e50);
    prng.random().bytes(noise);

    const small = [_][]const u8{
        "",         "-",                "+",          "(",        ")",             "()",      "%",              " %",      "-%",
        "(-1)",     "1-",               "1-%",        "5%-",      "e",             "1e",      "1e+",            "1e99999", "1e-99999",
        "9e9999",   "9e9999%",          "0e-9999%",   "1e-9999%", ",5",            ".5",      "5.",             "1,",      "1,,2",
        "1,234,",   "1,234.",           "1\u{A0}234", "\u{2212}", "\u{2212}1,234", "\u{660}", "\u{660}\u{661}", "\xff",    "\xd9",
        "\xd9\xa0", "\xf4\x90\x80\x80", "1,2,3",
    };
    const long = [_][]const u8{ nines, grouped, commas, arabic, parens, spaces, noise };

    const zeros = [_]u21{ '0', 0x660, 0x10FFFF, 0x1FFFFF, 0xD800, 0, 9, 0x1FFFF0 };
    const seps = [_][]const u8{ ",", ".", " ", "\u{A0}", "-", "(", "%", "e", "0", "\u{660}", "\xff", "ab" };
    for (zeros) |z| for (seps) |g| for (seps) |d| {
        var o: Options = .{ .group_sep = g, .decimal_sep = d, .zero = z, .lenient_spaces = true, .require_grouping = false, .trailing_minus = true, .parentheses = true, .exponent = true, .percent = true };
        for (std.enums.values(Grouping)) |gr| {
            o.grouping = gr;
            for (small) |s| _ = parse(s, o);
            if (z == '0' or z == 0x660) {
                for (long) |s| _ = parse(s, o);
            }
        }
    };
    // a megabyte of anything is refused (the 96-byte normalized buffer / the grammar), not scanned twice
    try testing.expect(parse(nines, .{}) == null);
    try testing.expect(parse(grouped, .{}) == null);
    try testing.expect(parse(arabic, localeNative("ar_EG").?) == null);
    for (small) |s| _ = parseGroupedNumber(s, ',', '.');
    for (long) |s| {
        try testing.expect(parseGroupedNumber(s, ',', '.') == null);
        try testing.expect(parseGroupedNumber(s, '.', ',') == null);
        try testing.expect(locale(s) == null);
        try testing.expect(localeNative(s) == null);
    }
    // separator bytes that are digits, equal, or non-ASCII are the caller's odd choice, not a crash
    for ([_]u8{ '0', '5', ',', '.', '-', 0xff, 0 }) |t| for ([_]u8{ '0', '5', ',', '.', '-', 0xff, 0 }) |d| {
        for (small) |s| _ = parseGroupedNumber(s, t, d);
    };
    // `Options.zero` so large that `zero + 9` would overflow a u21 never gets that far: a code point
    // is at most 0x10FFFF, so `cp < zero` already ended the scan
    try testing.expect(parse("\u{10FFFF}", .{ .zero = std.math.maxInt(u21) }) == null);
    try testing.expect(parse("1", .{ .zero = std.math.maxInt(u21) }) == null);
}

test "locale tables: every row names a numbering system that exists (sweep NP-2)" {
    for (cldr.rows) |r| {
        try testing.expect(r.native < cldr.systems.len);
        try testing.expect(r.group.len != 0 and r.decimal.len != 0 and r.native_group.len != 0 and r.native_decimal.len != 0);
        const o = localeNative(r.name).?;
        try testing.expectEqual(cldr.systems[r.native].zero, o.zero);
    }
}

test {
    _ = calc;
}

test "locale: POSIX names, extensions and unknown regions fall back like datefmt's" {
    const cs = locale("cs").?;
    const posix = locale("cs_CZ.UTF-8@euro").?;
    try std.testing.expectEqualStrings(cs.group_sep, posix.group_sep);
    try std.testing.expectEqualStrings(cs.decimal_sep, posix.decimal_sep);
    const de_at = locale("de_AT").?;
    const variant = locale("de-AT-1996-u-nu-latn").?;
    try std.testing.expectEqualStrings(de_at.group_sep, variant.group_sep);
    // en_XX is not a CLDR locale: the shorter name answers
    try std.testing.expectEqualStrings(locale("en").?.group_sep, locale("en-XX").?.group_sep);
    try std.testing.expectEqual(@as(?Options, null), locale("qq_ZZ"));
    try std.testing.expectEqual(@as(?Options, null), locale(".UTF-8"));
}

test "locale: CLDR parentLocales decide before a shorter name (mutation 2026-12-21)" {
    const t = std.testing;
    // es_JP is not in the table; its CLDR parent is es_419 (`,` groups), not es (`.` groups)
    try t.expectEqualStrings(locale("es_419").?.group_sep, locale("es-JP").?.group_sep);
    try t.expectEqualStrings(locale("es_419").?.decimal_sep, locale("es-JP").?.decimal_sep);
    try t.expectEqualStrings(localeNative("es_419").?.group_sep, localeNative("es-JP").?.group_sep);
    // pt_FR → pt_PT (a no-break space groups), not pt
    try t.expectEqualStrings(locale("pt_PT").?.group_sep, locale("pt_FR").?.group_sep);
    // ht has its own row since CLDR 49 (U+00A0 groups, fr_HT: U+202F): a row
    // comes before the parent
    try t.expectEqualStrings("\u{A0}", locale("ht").?.group_sep);
    try t.expectEqualStrings("\u{202F}", locale("fr_HT").?.group_sep);
    try t.expectEqualStrings("\u{A0}", localeNative("ht_HT").?.group_sep);
    // ky_Arab ends at root, so it does not take ky's data
    try t.expectEqual(@as(?Options, null), locale("ky_Arab"));
    try t.expectEqual(@as(?Options, null), localeNative("ky-Arab"));
    // localeNative reads POSIX names like locale
    try t.expectEqualStrings(localeNative("cs").?.group_sep, localeNative("cs_CZ.UTF-8").?.group_sep);
}
