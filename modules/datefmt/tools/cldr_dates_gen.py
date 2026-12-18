#!/usr/bin/env python3
"""CLDR date data and goldens for datefmt's locale formats, from Babel (BSD-3-Clause).

Babel is used as a black box through its public API only:

    modules/datefmt/tools/cldr_dates_gen.py --gen-table   write src/cldr_dates.zig
    modules/datefmt/tools/cldr_dates_gen.py --check-table exit 1 when src/cldr_dates.zig is stale
    modules/datefmt/tools/cldr_dates_gen.py --golden      write src/testdata/babel_dates_golden.txt

The table holds, for every locale identifier Babel knows, the Gregorian
`dateFormats` patterns (short, medium, long, full), month names (format and
stand-alone, wide and abbreviated), weekday names (format wide and
abbreviated, stand-alone wide), the abbreviated era names, the
`timeFormats` patterns (short, medium) with the abbreviated AM/PM names and
the `dateTimeFormats` glue (short, medium: `{1} {0}`, date first), and the week
data of the locale's region (CLDR `weekData`: first day, minimal days of
week 1, weekend). Week data belongs to a region: a locale without one takes
its likely region (`cs` -> `cs_Latn_CZ` -> CZ, CLDR `likelySubtags`), which
Babel's own `Locale('cs').min_week_days` does not do (it answers 001's 1). Name sets and
patterns are shared between locales (most locales inherit them). A case-fold
map covers every letter of every name, so `parseLocale` can match names
without a Unicode case table.

A locale whose time pattern has `B` (flexible day period: 中午, 晚上; zh_Hant
and zh_Hant_TW) also gets its CLDR `dayPeriods` rules as a list of spans of the
day with their names (`flex_sets`); no other locale's rules are kept.

The golden has these parts:
  `F<TAB>locale<TAB>style<TAB>yyyy-mm-dd<TAB>text`  babel.dates.format_date
  `T<TAB>locale<TAB>style<TAB>hh:mm:ss<TAB>text`  babel.dates.format_time
  `D<TAB>locale<TAB>style<TAB>yyyy-mm-ddThh:mm:ss<TAB>text`  babel.dates.format_datetime
  `W<TAB>locale<TAB>yyyy-mm-dd<TAB>week<TAB>week year`  format_date "w" / "Y"
  `P<TAB>locale<TAB>style<TAB>text<TAB>yyyy-mm-dd|-` babel.dates.parse_date on
      its own short and medium output and on an ISO date (numbers only: Babel
      reads no month names). Cases where Babel swaps day and month (a month
      above 12) are not generated: datefmt refuses them.
"""
import datetime
import os
import pickle
import random
import re
import sys

import babel
from babel import Locale, localedata
from babel.core import get_global
from babel.dates import format_date, format_datetime, format_time, parse_date

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE_PATH = os.path.join(HERE, "..", "src", "cldr_dates.zig")
GOLDEN_PATH = os.path.join(HERE, "..", "src", "testdata", "babel_dates_golden.txt")
STYLES = ("short", "medium", "long", "full")
# CLDR pattern fields datefmt implements; the generator refuses anything else.
# Exactly the fields `writeField` in src/locale.zig implements: `formatLocale` turns an
# UnsupportedField into `unreachable`, so a table pattern outside this set must stop the
# generator. Not `c` (numeric local weekday: needs the first day of the week) nor `ccc`
# (the tables keep no abbreviated stand-alone weekdays).
FIELDS = {"G", "GG", "GGG", "y", "yy", "yyyy", "M", "MM", "MMM", "MMMM", "L", "LL", "LLL",
          "LLLL", "d", "dd", "E", "EE", "EEE", "EEEE", "cccc"}
# Time pattern fields (`writeField` too): hour 0-23 and 1-12, minute, second,
# AM/PM, flexible day period (only with the locale's rules, see `flex_data`).
TIME_FIELDS = {"H", "HH", "h", "hh", "m", "mm", "s", "ss", "a", "B"}
FIELD_RE = re.compile(r"'(?:[^']|'')*'|''|([A-Za-z])\1*")


def zig_str(s):
    out = []
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0x20 <= o < 0x7F:
            out.append(ch)
        else:
            out.append("\\u{%X}" % o)
    return '"' + "".join(out) + '"'


def check_pattern(name, p, fields=FIELDS):
    for m in FIELD_RE.finditer(p):
        if m.group(1) and m.group(0) not in fields:
            raise SystemExit(f"{name}: unsupported field {m.group(0)!r} in {p!r}")


def flex_data(name):
    """The day as spans `(from, to, name)` in seconds, `to` excluded, for a
    locale whose short or medium time pattern has `B`; None for the rest. CLDR
    `dayPeriodRules` with the abbreviated format names `B` writes. An `at` rule
    (midnight) is the one second Babel gives it and comes before the span it
    lies in: the first span that holds a time names it."""
    loc = Locale.parse(name)
    if not any("B" in time_pattern_fields(loc.time_formats[s].pattern) for s in ("short", "medium")):
        return None
    names = loc.day_periods["format"]["abbreviated"]
    points, spans = [], []
    for period, rules in loc.day_period_rules[None].items():
        for rule in rules:
            if "at" in rule:
                points.append((rule["at"], rule["at"] + 1, names[period]))
            elif rule["from"] < rule["before"]:
                spans.append((rule["from"], rule["before"], names[period]))
            else:  # across midnight
                spans.append((rule["from"], 86400, names[period]))
                if rule["before"]:
                    spans.append((0, rule["before"], names[period]))
    spans.sort()
    # the spans cover the day without a gap, and none holds one clock hour twice
    if [x[0] for x in spans] != [0] + [x[1] for x in spans[:-1]] or spans[-1][1] != 86400:
        raise SystemExit(f"{name}: day periods do not cover the day: {spans!r}")
    if any(x[1] - x[0] > 43200 for x in spans):
        raise SystemExit(f"{name}: a day period longer than 12 hours: {spans!r}")
    return tuple(sorted(points) + spans)


def time_data(name):
    """Short and medium time patterns, the glue of date and time (short,
    medium), and the abbreviated AM and PM names."""
    loc = Locale.parse(name)
    times = [loc.time_formats[s].pattern for s in ("short", "medium")]
    for p in times:
        check_pattern(name, p, TIME_FIELDS)
    glues = [loc.datetime_formats[s] for s in ("short", "medium")]
    for g in glues:
        check_pattern(name, g, set())
        if g.count("{0}") != 1 or g.count("{1}") != 1:
            raise SystemExit(f"{name}: glue {g!r}")
    ab = loc.day_periods["format"]["abbreviated"]
    periods = (ab["am"], ab["pm"])
    if not periods[0] or not periods[1] or periods[0] == periods[1]:
        raise SystemExit(f"{name}: AM/PM {periods!r}")
    return times, glues, periods


def locale_data(name):
    loc = Locale.parse(name)
    pats = [loc.date_formats[s].pattern for s in STYLES]
    for p in pats:
        check_pattern(name, p)
    months = []
    for ctx, width in (("format", "wide"), ("format", "abbreviated"),
                       ("stand-alone", "wide"), ("stand-alone", "abbreviated")):
        names = tuple(loc.months[ctx][width][m] for m in range(1, 13))
        months.append(names)
    days = []
    for ctx, width in (("format", "wide"), ("format", "abbreviated"), ("stand-alone", "wide")):
        days.append(tuple(loc.days[ctx][width][d] for d in range(7)))
    eras = (loc.eras["abbreviated"][1], loc.eras["abbreviated"][0])
    for s in [x for t in months + days for x in t] + list(eras):
        # Names may hold digits: `12月` (ja, zh, ko), `1-р сар` (mn), root's
        # `M01`, even all digits (`12`, dz). parseLocale tries names before
        # numbers and skips the all-digit ones.
        if not s:
            raise SystemExit(f"{name}: empty name")
    return pats, months, days, eras


def own_data(name):
    """A locale's own data file, nothing inherited. Read directly:
    `localedata.load(name, merge_inherited=False)` would leave the unmerged
    dict in Babel's cache for every later `Locale(name)`."""
    with open(os.path.join(localedata._dirname, f"{name}.dat"), "rb") as f:
        return pickle.load(f)


def week_by_region():
    """Region -> (first day, min days, weekend start, weekend end), ISO
    numbers (1 = Monday). CLDR keeps week data per region; Babel writes a
    region's own values into its locales' files only and lets the rest
    inherit, from the parent locale (`pt_GW` gets `pt_PT`'s Sunday) or from
    root. So the map is built from each file's own data (no inheritance),
    a key it lacks taken from root's (region 001)."""
    keys = ("first_day", "min_days", "weekend_start", "weekend_end")
    root = dict(own_data("root")["week_data"])
    out = {}
    for n in localedata.locale_identifiers():
        loc = Locale.parse(n)
        if not loc.territory:
            continue
        own = own_data(n).get("week_data", {})
        v = {**root, **dict(own)}
        w = (v["first_day"] + 1, v["min_days"], v["weekend_start"] + 1, v["weekend_end"] + 1)
        if out.setdefault(loc.territory, w) != w:
            raise SystemExit(f"{n}: week data differs within region {loc.territory}")
    out["001"] = (root["first_day"] + 1, root["min_days"], root["weekend_start"] + 1, root["weekend_end"] + 1)
    assert set(keys) <= set(root)
    return out


def week_data(name, regions):
    loc = Locale.parse(name)
    region = loc.territory
    if not region:
        likely = get_global("likely_subtags")
        full = (likely.get(f"{loc.language}_{loc.script}") if loc.script else None) or likely.get(loc.language)
        # `cs_Latn_CZ`: the region is the last subtag (two letters or three digits)
        last = full.split("_")[-1] if full else ""
        region = last if (len(last) == 2 and last.isupper()) or (len(last) == 3 and last.isdigit()) else None
    return regions.get(region or "001", regions["001"])


def fold_pairs(strings):
    """Code point → its single-code-point casefold, for every letter in
    `strings` and the uppercase of each."""
    pairs = {}
    for s in strings:
        for c in s:
            for x in {c, c.upper(), c.lower()}:
                if len(x) != 1:
                    continue
                f = x.casefold()
                if len(f) == 1 and f != x:
                    pairs[ord(x)] = ord(f)
    return sorted(pairs.items())


def gen_table_text():
    names = sorted(localedata.locale_identifiers(), key=lambda n: n.lower())
    pat_ix, month_ix, day_ix, time_ix, glue_ix, flex_ix = {}, {}, {}, {}, {}, {}
    pat_list, month_list, day_list, time_list, glue_list, flex_list = [], [], [], [], [], []
    rows = []
    every = []
    regions = week_by_region()

    def intern(table, lst, key):
        if key not in table:
            table[key] = len(lst)
            lst.append(key)
        return table[key]

    for n in names:
        pats, months, days, eras = locale_data(n)
        times, glues, periods = time_data(n)
        flex = flex_data(n)
        rows.append((n, [intern(pat_ix, pat_list, p) for p in pats],
                     [intern(month_ix, month_list, m) for m in months],
                     [intern(day_ix, day_list, d) for d in days], eras, week_data(n, regions),
                     [intern(time_ix, time_list, t) for t in times],
                     [intern(glue_ix, glue_list, g) for g in glues], periods,
                     None if flex is None else intern(flex_ix, flex_list, flex)))
        every.extend(pats)
        every.extend(x for t in months + days for x in t)
        every.extend(eras)
        every.extend(periods)
        every.extend(x[2] for x in flex or ())
    assert max(len(pat_list), len(month_list), len(day_list), len(time_list), len(glue_list)) < 65536

    o = []
    o.append("// SPDX-License-Identifier: MIT AND Unicode-3.0")
    o.append("// GENERATED by tools/cldr_dates_gen.py --gen-table; do not edit.")
    o.append(f"// Source: Babel {babel.__version__} (CLDR data as Babel ships it); case folds from")
    o.append("// Python's str.casefold. Data derived from Unicode CLDR (Unicode-3.0 licence) via")
    o.append("// Babel (BSD-3-Clause); see ../NOTICE.")
    o.append("")
    o.append("/// One locale: indices into `patterns`, `month_sets` and `day_sets`.")
    o.append("pub const Row = struct {")
    o.append("    name: []const u8,")
    o.append("    /// short, medium, long, full")
    o.append("    patterns: [4]u16,")
    o.append("    /// format wide, format abbreviated, stand-alone wide, stand-alone abbreviated")
    o.append("    months: [4]u16,")
    o.append("    /// format wide, format abbreviated, stand-alone wide (Monday first)")
    o.append("    days: [3]u16,")
    o.append("    /// abbreviated era names: AD (CE), BC (BCE)")
    o.append("    era_ad: []const u8,")
    o.append("    era_bc: []const u8,")
    o.append("    /// week data of the locale's (likely) region: first day (ISO, 1 = Monday),")
    o.append("    /// minimal days of the year's week 1, weekend start and end (ISO)")
    o.append("    week: [4]u8,")
    o.append("    /// time patterns short, medium (indices into `time_patterns`)")
    o.append("    times: [2]u16,")
    o.append("    /// date-time glue short, medium (indices into `glues`): `{1}` the date, `{0}` the time")
    o.append("    glues: [2]u16,")
    o.append("    /// abbreviated AM and PM names")
    o.append("    am: []const u8,")
    o.append("    pm: []const u8,")
    o.append("    /// index into `flex_sets` when a time pattern has `B`")
    o.append("    flex: ?u8 = null,")
    o.append("};")
    o.append("")
    o.append("/// A CLDR day period: the seconds of the day `from..to` (`to` excluded).")
    o.append("pub const DayPeriod = struct { from: u32, to: u32, name: []const u8 };")
    o.append("")
    o.append("pub const patterns = [_][]const u8{")
    for p in pat_list:
        o.append(f"    {zig_str(p)},")
    o.append("};")
    o.append("")
    o.append("pub const time_patterns = [_][]const u8{")
    for p in time_list:
        o.append(f"    {zig_str(p)},")
    o.append("};")
    o.append("")
    o.append("pub const glues = [_][]const u8{")
    for g in glue_list:
        o.append(f"    {zig_str(g)},")
    o.append("};")
    o.append("")
    o.append("/// The first entry that holds a time names it (midnight before the span it lies in).")
    o.append("pub const flex_sets = [_][]const DayPeriod{")
    for fx in flex_list:
        o.append("    &.{")
        for (a, b, nm) in fx:
            o.append(f"        .{{ .from = {a}, .to = {b}, .name = {zig_str(nm)} }},")
        o.append("    },")
    o.append("};")
    o.append("")
    o.append("pub const month_sets = [_][12][]const u8{")
    for m in month_list:
        o.append("    .{ " + ", ".join(zig_str(x) for x in m) + " },")
    o.append("};")
    o.append("")
    o.append("pub const day_sets = [_][7][]const u8{")
    for d in day_list:
        o.append("    .{ " + ", ".join(zig_str(x) for x in d) + " },")
    o.append("};")
    o.append("")
    o.append("/// Sorted by name, ASCII case-insensitively.")
    o.append("pub const rows = [_]Row{")
    for (n, p, m, d, e, w, t, g, ap, fx) in rows:
        o.append(f"    .{{ .name = {zig_str(n)}, .patterns = .{{ {p[0]}, {p[1]}, {p[2]}, {p[3]} }}, "
                 f".months = .{{ {m[0]}, {m[1]}, {m[2]}, {m[3]} }}, .days = .{{ {d[0]}, {d[1]}, {d[2]} }}, "
                 f".era_ad = {zig_str(e[0])}, .era_bc = {zig_str(e[1])}, .week = .{{ {w[0]}, {w[1]}, {w[2]}, {w[3]} }}, "
                 f".times = .{{ {t[0]}, {t[1]} }}, .glues = .{{ {g[0]}, {g[1]} }}, .am = {zig_str(ap[0])}, .pm = {zig_str(ap[1])}" + ("" if fx is None else f", .flex = {fx}") + " },")
    o.append("};")
    o.append("")
    o.append("/// Code point → casefold, sorted by the first; covers every letter of every")
    o.append("/// name and pattern above, in either case.")
    o.append("pub const folds = [_][2]u21{")
    pairs = fold_pairs(every)
    for pr in pairs:  # one per line: zig fmt aligns columns of a packed row
        o.append("    .{ 0x%X, 0x%X }," % pr)
    o.append("};")
    o.append("")
    return "\n".join(o)


# Locales the golden checks every date on (the rest: one date each).
SAMPLE = ["cs", "sk", "de", "de_CH", "en", "en_GB", "en_IN", "fr", "es", "it", "pl", "ru", "uk",
          "hu", "fi", "sv", "nb", "da", "nl", "pt_BR", "ja", "zh", "zh_Hant", "ko", "ar_EG", "fa",
          "he", "th", "tr", "el", "vi", "hi", "bn", "lt", "lv", "et", "ro", "bg", "hr", "sr",
          "sr_Latn", "ka", "hy", "mn", "en_US_POSIX"]


def golden():
    rng = random.Random(20261216)
    names = sorted(localedata.locale_identifiers(), key=lambda n: n.lower())
    out = ["# datefmt locale golden: babel.dates format_date / parse_date, Babel "
           + babel.__version__ + "; generated by tools/cldr_dates_gen.py --golden"]
    # every month once, every weekday, single- and two-digit days, years
    # below 1000 and a leap day
    fixed = [datetime.date(2026, m, d) for m, d in
             ((1, 2), (2, 14), (3, 9), (4, 30), (5, 1), (6, 15), (7, 4), (8, 31), (9, 7),
              (10, 10), (11, 11), (12, 25))]
    fixed += [datetime.date(2024, 2, 29), datetime.date(1999, 12, 31), datetime.date(905, 6, 3),
              datetime.date(1, 1, 1), datetime.date(9999, 12, 31)]
    for n in names:
        dates = fixed if n in SAMPLE else [rng.choice(fixed)]
        for d in dates:
            for s in STYLES:
                out.append(f"F\t{n}\t{s}\t{d.isoformat()}\t{format_date(d, s, locale=n)}")
    for n in SAMPLE:
        for d in fixed[:12] + [datetime.date(2024, 2, 29)]:
            for s in ("short", "medium"):
                text = format_date(d, s, locale=n)
                if len(re.findall(r"\d+", text)) != 3:  # a month name: Babel reads numbers only
                    continue
                try:
                    got = parse_date(text, locale=n, format=s).isoformat()
                except Exception:
                    got = "-"
                out.append(f"P\t{n}\t{s}\t{text}\t{got}")
        out.append(f"P\t{n}\tshort\t2026-03-09\t{parse_date('2026-03-09', locale=n, format='short').isoformat()}")
    # `W<TAB>locale<TAB>yyyy-mm-dd<TAB>w<TAB>Y`: week of year and week year,
    # Babel format_date "w" / "Y", around every new year 2019..2028. One
    # locale per kind of week data (first day, min days), only locales with a
    # region whose Babel data is the region's own (Babel lets `pt_GW` inherit
    # `pt_PT`'s week).
    regions = week_by_region()
    seen = set()
    for n in names:
        loc = Locale.parse(n)
        if not loc.territory:
            continue
        w = (loc.first_week_day + 1, loc.min_week_days)
        if w != regions[loc.territory][:2] or (w in seen and n not in ("cs_CZ", "en_US", "en_GB")):
            continue
        seen.add(w)
        for y in range(2019, 2029):
            for k in range(-9, 9):
                d = datetime.date(y, 1, 1) + datetime.timedelta(days=k)
                out.append(f"W\t{n}\t{d.isoformat()}\t{format_date(d, 'w', locale=n)}\t{format_date(d, 'Y', locale=n)}")
    # `T<TAB>locale<TAB>style<TAB>hh:mm:ss<TAB>text` and
    # `D<TAB>locale<TAB>style<TAB>yyyy-mm-ddThh:mm:ss<TAB>text`: one locale per
    # kind of time data (patterns, AM/PM, glue), SAMPLE always; a locale whose
    # pattern has `B` at every hour, on the hour and past it.
    times = [datetime.time(h, m, sec) for h, m, sec in
             ((0, 0, 0), (0, 5, 9), (9, 5, 7), (11, 59, 59), (12, 0, 0), (12, 30, 1), (13, 45, 30), (23, 59, 59))]
    seen = set()
    for n in names:
        key = tuple(time_data(n)[0]) + tuple(time_data(n)[1]) + time_data(n)[2]
        if key in seen and n not in SAMPLE:
            continue
        seen.add(key)
        hours = [datetime.time(h, m, x) for h in range(24) for m, x in ((0, 0), (0, 1), (59, 59))] if flex_data(n) else []
        for t in times + hours:
            for s in ("short", "medium"):
                out.append(f"T\t{n}\t{s}\t{t.isoformat()}\t{format_time(t, s, locale=n)}")
        for d, t in ((datetime.date(2026, 12, 17), times[6]), (datetime.date(2024, 2, 29), times[1])):
            dt = datetime.datetime.combine(d, t)
            for s in ("short", "medium"):
                out.append(f"D\t{n}\t{s}\t{dt.isoformat()}\t{format_datetime(dt, s, locale=n)}")
    return "\n".join(out) + "\n"


def time_pattern_fields(p):
    return {m.group(1) for m in FIELD_RE.finditer(p) if m.group(1)}


if __name__ == "__main__":
    if "--gen-table" in sys.argv:
        with open(TABLE_PATH, "w", encoding="utf-8") as f:
            f.write(gen_table_text())
        print(f"wrote {TABLE_PATH}", file=sys.stderr)
    elif "--check-table" in sys.argv:
        with open(TABLE_PATH, encoding="utf-8") as f:
            same = f.read() == gen_table_text()
        print("table up to date" if same else "table STALE: run --gen-table", file=sys.stderr)
        sys.exit(0 if same else 1)
    elif "--golden" in sys.argv:
        with open(GOLDEN_PATH, "w", encoding="utf-8") as f:
            f.write(golden())
        print(f"wrote {GOLDEN_PATH}", file=sys.stderr)
    else:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
