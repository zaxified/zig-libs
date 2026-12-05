# datefmt — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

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
