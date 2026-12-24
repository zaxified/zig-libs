# datefmt — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BEHAVIOURAL (fix):** month and weekday names were wrong in 735 of the 869 locales ICU has: a stand-alone or abbreviated name that CLDR takes from the same locale's format or wide names came out as the root locale's (`M01`, `Mon`). cs `monthName(12, .abbreviated, .standalone)` was `M12`, now `pro`; ar `.format, .abbreviated` was `M01`, now `يناير`; fr_TN's stand-alone month was `M01`, now `janvier`. `formatLocale` changes in 104 locales whose patterns write such a name (apc medium `2026 M05 1`, now `2026 أيار 1`); `parseLocale` no longer reads `M01` or English weekday names there. Cause: the generator read all locales through one Babel cache, into which the first resolved alias of a shared dict is written. All 656 name sets of 82 languages now equal ICU 76.1's (`src/testdata/icu_name_sets_golden.txt`, `tools/icu_names_oracle.sh --sets`).
- **2026-12-23** — **BEHAVIOURAL (fix):** `dayName(d, .abbreviated, .standalone)` gives the abbreviated stand-alone name (cs `so`); it gave the wide one.
- **2026-12-23** — **BEHAVIOURAL:** `parseLocale` (and `parseDateTimeLocale`, `isPartialLocale`, `isPartialDateTimeLocale`) refuses punctuation before the first number or name: `– 31.1.2026`, `- 31.1.2026`, `..31.1.2026` and `-31.1.2026` are `InvalidFormat`, as ICU reads them (its lenient `-31` is a negative day). The non-ASCII ones were read since 2026-12-21 only; the ASCII ones were read since the parser was written. Spaces and bidi marks before the date, punctuation a pattern of the locale begins with (dz) and punctuation between or after the fields (`31.1.2026 –`) read as before.
- **2026-12-21** — **BEHAVIOURAL (small):** `parseLocale` and its date-time, time and partial variants read more input, as ICU does (frozen oracle: all 7435 name texts agree): stand-alone abbreviated weekday names (de `Di`, cy `Gwe`; `cldr_dates.zig` regenerated, `Row.days` is now `[4]u16`); any Unicode punctuation or space between fields (am `ማክሰ፣ ጃን 6 2026`); in tr and az `I`, `İ` and `ı` match `i` in names; canonically equivalent letters match (decomposed Greek capitals). Inputs that were refused and now read: the above; nothing that read before reads differently.
- **2026-12-21** — NO CONSUMER-VISIBLE CHANGE: an ICU oracle for month and weekday name parsing (`tools/icu_names_oracle.sh`, frozen table `src/testdata/icu_names_golden.txt`, replay `src/names_oracle_test.zig`); 63 of 7435 texts disagree, in four gaps recorded in the SPEC backlog (stand-alone abbreviated weekdays, am separator, Turkic capital I, decomposed Greek capitals).
- **2026-12-21** — **BEHAVIOURAL (small) + DEPENDENCY:** `localeDates` reads the name through the new `localeid` module: CLDR 46 main parentLocales now apply to a name the table lacks (it falls to its parent, e.g. `en_IN_x` → `en_IN`, an unknown `es` region variant → `es_419`; a parent `root` such as `az_Arab`'s ends the search instead of falling to Latin-script `az`), and a `-u-`/`-x-` extension is cut before the search. Names the table has answer as before.
- **2026-12-21** — **BEHAVIOURAL (small) + DEPENDENCY:** `datefmt` now depends on `unitext`. Locale names are matched case-insensitively through `unitext.foldCp` (CaseFolding.txt C+S) instead of a private fold table generated from Python's `str.casefold` (390 pairs, removed from `src/cldr_dates.zig` and from `tools/cldr_dates_gen.py`). Every pair of the old table gives the same fold (checked before removal); the difference is in input letters the table did not list, e.g. U+212A KELVIN SIGN now matches `k`, as it does everywhere else in zig-libs.
- **2026-12-18** — **BEHAVIOURAL (fix):** `parseLocale` (and `parseDateTimeLocale`, `isPartialLocale`, `isPartialDateTimeLocale`) with the month given as a name takes a number of three or four digits for the year when the name stands between the numbers (or the locale writes that order), and orders two short numbers by a pattern that writes the name (`opts.style`'s own or the long one). Under the default `.short`, 48 locales (sv, af, fa, kk, lv, my, ug …) refused their own long date (`29 januari 2024`) with `InvalidDate`, and read two short numbers the wrong way round (sv `29 januari 24` was 2029-01-24, now 2024-01-29). New accepted input: `2026 Dec 5` in every locale. All-number dates are unchanged.
- **2026-12-18** — **Internal (no API change):** `isPartialLocale` and `isPartialTimeLocale` try 11 and 6 endings instead of 38 and 35 (the rest ended no text of their own). Same answers, except that a day period name followed by a `:` is now partial (zh_Hant `晚上:`, which `晚上: 8` completes).
- **2026-12-17** — **NEW (additive API):** time of day in the locale: `TimeStyle`, `HourCycle`, `LocaleDates.timePattern`, `dateTimeGlue`, `dayPeriodName`, `flexDayPeriodName` (zh_Hant and zh_Hant_TW `晚上8:05`), `hourCycle`; `formatTimeLocale`, `formatDateTimeLocale`, `parseTimeLocale`, `parseDateTimeLocale` (ISO and PostgreSQL `timestamptz` text with its offset; not ` BC`, `infinity`, years past 9999 or offsets with seconds), `isPartialTimeLocale`, `isPartialDateTimeLocale`. `formatPattern` writes `H` `HH` `h` `hh` `m` `mm` `s` `ss` `a` `B`. Generated table rows gain `times`, `glues`, `am`, `pm`, `flex` (CLDR `timeFormats`, `dateTimeFormats`, `dayPeriods`); Babel golden gains 3872 time and 932 date-time lines. Requested by a consumer building time fields. Existing functions unchanged.
- **2026-12-17** — **NEW (additive API):** `isPartialLocale(text, loc, opts)` and `max_partial_locale` (whether typed text can still become a date `parseLocale` reads: a date field's keystroke check); `LocaleDates.firstWeekday`, `minWeekDays`, `weekend` (CLDR `weekData` of the locale's region, a locale without one through `likelySubtags`: cs Monday/4, en Sunday/1); `weekOfYear(parts, first, min_days)` (CLDR `w`/`Y`, `isoWeek` is `.mon`/4). Generated table rows gain `week`; Babel golden gains 1620 week-of-year lines. Requested by a consumer building a drop-down calendar. Existing functions unchanged.
- **2026-12-16** — **NEW (additive API):** CLDR locale date formats (`src/locale.zig`): `localeDates(name)` → `LocaleDates` (`pattern`, `monthName`, `dayName`, `eraName`) for all 1066 Babel 2.17 locales, `formatLocale(w, date, loc, .short/.medium/.long/.full)` (Babel `format_date`), `formatPattern` for a CLDR pattern, and `parseLocale(text, loc, ParseLocaleOptions)` reading the locale's numeric order, month and weekday names (case-folded, format and stand-alone), ISO dates, two-digit years and a default year. Table `src/cldr_dates.zig` generated by `tools/cldr_dates_gen.py` (NOTICE: Unicode-3.0); checked against Babel on 7 144 format and 838 parse lines, and every style of every locale reads back. Requested by a consumer that formatted Czech dates by hand. Existing functions unchanged.
- **2026-12-05** — **Perf (no API change):** `parseImfFixdate` (and `parseHttpDate`'s strict path) is back at its 2026-11-17 speed (31 ns to 16 ns per date): the lenient flag and the day-name table of the 2026-11-21 shared helper are `comptime` now; `parseTokens` is instantiated per `ParseOptions` combination and no longer resolves the weekday name unless `strict` (A/B in SPEC § Performance).
- **2026-11-21** — **NEW (additive API):** `parseHttpDateLenient` (weekday not checked, `:60` kept as `second == 60`; the `http` module's conditional headers now use it instead of a copy); `ParseOptions` with `parseOpts`/`parsePrefixOpts`/`Layout.parseOpts`/`Layout.parsePrefixOpts` (`flexible_width`: a fixed-width numeric field reads 1..width digits when no digit follows; `strict`: whole input, 12-hour range, real weekday); the strftime syntax `parseStrftime`, `formatStrftime`, `Layout.compileStrftime` (unsupported directives are `InvalidFormatString`); `Weekday`, `Month`, `WeekdaySet`, `Week` and `addTimeOfDay`. `parse` and every existing function behave as before.
- **2026-11-17** — **NEW:** `parseIsoDuration`/`formatIsoDuration` (ISO 8601 `PT1H30M`, `P1DT2H`, `-P2W`; nanoseconds; fixed units only, years and months refused), `parseIsoDurationUnits`/`formatIsoDurationUnits` (comptime units per second) and `max_iso_duration_len`, moved out of dataframe (duplicate-code pass 2026-11-08). Overflow and garbage are `error.InvalidDuration`.
- **2026-11-15** — **NEW:** `parseDurationExt(s, .{ .days, .weeks })` and `DurationExtOptions`: `parseDuration` plus opt-in `d` (24 h) and `w` (7 d) units, overflow is `error.InvalidDuration` (consumer request 2026-11-15). `parseDuration` is unchanged.
- **2026-11-05** — **Fix (delta audit D F4):** a zero `FFF` fraction written without its separator, followed by a literal that starts with the other separator (`hh:mm:ss.FFF, UTC`, `ss.FFF,x`), parses again; the other separator counts as a lost fraction only when a digit follows it.
- **2026-11-05** — **Fixed (same day as the token):** `ss.FFF` read `05,5` as a zero fraction with `,5` left over, dropping the digits silently; the other separator is now `InvalidFormat` (delta audit C).
- **2026-11-05** — **CONSUMER-VISIBLE (new tokens, additive API):** `DDDD` (day of year), `ZZZ` (offset `±HHMM`), `FFF`/`FFFFFF`/`FFFFFFFFF` (trimmed fraction; a zero fraction drops the `.`/`,` in front). A format string that used these runs changes meaning: `DDDD` was `DD` twice, `ZZZ` was `ZZ` plus a literal `Z`; `firstInvalidFormatChar` already flagged a bare `F` as a typo. New: `parseHttpDate` (RFC 9110 fixdate, RFC 850, asctime), `parsePrefix`/`Layout.parsePrefix` with `PrefixMatch`, `Layout.formatBuf`/`maxLen`, `truncateNs`/`roundNs`, `dayOfYear`, `quarter`. Grade probe parity row against chrono and Go `time`; open rows with the reason in SPEC Backlog.
- **2026-10-29** — **Fix (no-panic sweep):** `isoWeek` (and `format` with `GGGG`/`W`/`WW`) no longer traps on a year at the i32 edge combined with an out-of-range month/day; `isoWeekday` accepts every i64 epoch day (`epoch_day + 3` overflowed within 3 of `maxInt(i64)`); `diffInYears` saturates at the i32 range like `diffInMonths` (was an overflow trap, UB in ReleaseFast). Parsers and formatters were clean.
- **2026-10-25** — **Fix (consumer-visible for dates before 0000-03-01 and at the integer edges):** the civil core was one day off for every date before 0000-03-01 (Hinnant's truncating-division era adjustment applied under `@divFloor`; `0000-01-01` round-tripped to `0000-01-02`), which reached `partsToUnix`/`unixToParts`, `addDays`, `isoWeek`, weekday tokens and `toUtc`. Fixed; also `addYears`/`addMonths`/`addDays`/`diffInMonths`/`epochDayToYmd` saturate instead of trapping at the integer edges, an out-of-month day (`{3, 0}`) extrapolates instead of trapping, `nthWeekdayOfMonth` returns null for |n| > 5. **Behaviour change:** `endOfDay`/`endOfMonth`/`endOfYear` now carry `.nanosecond = 999_999_999` (was 0, which put the end before a fractional input). Grade 1: model fuzz against the Fliegel–Van Flandern JDN formula (`DATEFMT_FUZZ`), fresh audit, the field measured (`tools/rust_fast_bench`: httpdate, humantime, chrono, jiff), grammar lead pinned in `src/lead_test.zig`.


- **2026-10-19** — **Fix:** `unixToParts` (and so `unixNsToParts`, `toUtc`) no longer traps/UB on extreme `i64` instants: the seconds-of-day product `day * 86400` overflowed for `minInt(i64)`, and the year `@intCast` to `i32` overflowed for any instant beyond ~±6.7e16 s; the year now saturates at the `i32` range. In-range results are unchanged (S7 audit).

- **2026-10-11** — Scope core → parity (chrono 0.4, Go `time`). New: `parseRfc2822`/`bufRfc2822`/
  `formatRfc2822` (RFC 5322 `Date:`: obsolete zones, two/three-digit years per §4.3, CFWS and nested
  comments, weekday checked, trailing text refused); `parseDuration`/`bufDuration`/`formatDuration`
  (Go's duration text, bit-exact with Go 1.26 incl. its f64 fraction scaling; a sum past 2^64 is an
  error where Go wraps to 0); `partsToUnixNs`/`unixNsToParts` (i64 ns, Go's `UnixNano` range);
  `toUtc` (applies `off_min`). Evidence: `tools/go_time_oracle` (Go) and `tools/mail_date_oracle.py`
  (Python `email.utils`) write `src/go_time_vectors.zig`/`src/mail_date_vectors.zig`, replayed by
  `src/go_oracle_test.zig`; `zig build interop-datefmt [-- --check]` re-takes them.

- **2026-10-11** — Canned formats: `bufRfc3339`/`formatRfc3339`/`parseRfc3339` (RFC 3339; 0..9
  fraction digits; offset from/into `off_min`) and `bufImfFixdate`/`formatImfFixdate`/`parseImfFixdate`
  (the RFC 9110 HTTP date). The `buf*` forms write into a fixed-size array without allocating. Unlike
  `format`, all of them validate their fields (year 0..9999). Bench vs Go `time`: 0.06–0.91× (P2).
  Canned rows are paired with Go's canned RFC 3339 path; the token engine is now paired with a layout
  Go does not special-case (`fmt_rfc3339_tokens`).

- **2026-10-10** — Speed: `format` and `parse` 7–18× faster on short formats (bench vs Go `time`:
  0.23–18.95× → 0.29–1.83×; P3). The tokenizer looks tokens up by first character instead of scanning
  the token table at every position, and the token array is no longer memset on every call. `format`
  renders into a bounded stack buffer and allocates the result once. New `Layout` (`Layout.compile`,
  works at comptime) tokenizes a format once for repeated `format`/`parse`, measured 0.40–0.90× Go.
  ⚠ `format` now reports an allocation failure as `error.OutOfMemory`. Before, the growing writer
  surfaced it as `error.WriteFailed`.

- **2026-10-10** — Comparative benchmark `tools/bench.zig` (`zig build bench-datefmt`): **0.23–18.95× Go time** — over 2×, P4. Card stays `not measured` with the numbers in *Backlog* until the module is sped up (owner 2026-10-10: a consumed module must grade 3 or better). Tooling only, no code change.

- **2026-10-04** — Fix: `parse` read every numeric field with `std.fmt.parseInt`, which also
  accepts a leading `+`/`-` and `_` separators: `+1/05/2024` with `MM/DD/YYYY` parsed as January,
  and a `ZZ` offset of `+-1:30` passed the hour range check as a negative hour. Numeric fields are
  now ASCII digits only (`InvalidDate`/`InvalidTime` as before for a bad field).
- **2026-10-04** — Fix: `parseIsoDate` ("strict canonical `YYYY-MM-DD`") accepted any day up to
  31 in any month — `2023-02-30`, `2024-04-31` — which later `ymdToEpochDay` calls rolled into the
  next month; the day is now checked against the month's length (leap years included), and a sign in
  any field is refused. Inputs that named no real date are now `InvalidDate`.
- **2026-10-04** — **Tests:** mutation run (51 schemata mutants, 49 killed, 2 equivalent). New
  tests for both fixes and for the documented token edges (YY pivot, 1-2 digit fields, hour 24,
  12 AM/PM, `e`, `ZZ` range, literals, `[*]`), 12-hour formatting at noon, `MAX_TOKENS`,
  `nthWeekdayOfMonth` past the month end, and `parseIsoDate`/`parseXsdDateTime` shape.

- **2026-09-30** — Fractional seconds: `DateParts.nanosecond` (default 0), `SSS`/`SSSSSS`/`SSSSSSSSS`
  tokens in `parse`/`format`, new `parseXsdDateTimeNs` (keeps the fraction, any digit count, truncates
  beyond 9); `parseXsdDateTime` unchanged (whole seconds). ISO week date: `isoWeek`, `isoWeeksInYear`,
  `isoWeekDateToEpochDay`, tokens `GGGG`/`WW`/`W` (parse resolves the date from the week date).
  Scope raised mvp to core. ⚠ A bare `SSS`/`GGGG`/`W` outside `[...]` used to be copied as literal
  text; it is now a token. Such a format was already reported as a typo by `firstInvalidFormatChar`
  (bare letters outside the vocabulary), so a validated format cannot change meaning; an
  unvalidated one that relied on the literal must bracket it (`[W]`).
- **2026-07-18** — Security audit: no findings. Modeled on libc `strftime`/`strptime`
  (design reference, not a test anchor).
- **2026-07-09** — New module: Civil calendar + token-based date/time parse/format +
  calendar arithmetic, correct before 1970.
