# `xlsx` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — BEHAVIOURAL: `max_ratio` and `max_held_ratio` are compared to the byte; a part up to one ratio step
  over them was read before.
- **2026-12-23** — BEHAVIOURAL: `cellName` and `columnName` panic on a cell outside the sheet, in every build mode; in
  the optimized ones they had no defined result there.
- **2026-12-23** — ADDITIVE: a reader (`Reader`, `SheetReader`): the sheets of a workbook with their visibility, rows
  one after another with typed cells, number formats, formulas and dates in both systems, merged cells, links and the
  filter; Transitional and Strict files; limits and diagnostics for files from strangers. `Reader` and all types it
  needs are new names; `DateSystem`, `TimeUnit`, `timeFromSerial` and `dateTimeFromSerial` turn stored numbers into days.
- **2026-12-23** — BREAKING: `Value` has a new member `err`, a cell's error value (`#N/A`), written and read. An
  exhaustive `switch` over a `Value` needs an arm for it. `RowError` has a new member `BadErrorValue`: an error value
  starts with `#`, has 2 to 255 bytes, no control character and no space at its end.
- **2026-12-23** — FIXED, from the review before the first release: a link address with a lone `%` or a second `#` made a
  package Excel wants to repair; a date-time in the last microseconds of a day moved to the next one; a column narrower
  than 1/256 of a character was hidden; a sheet called `True` was not quoted in a formula. BEHAVIOURAL: `24:00` on
  9999-12-31 is `DateOutOfRange`, a `float` Excel cannot hold becomes text and is counted, a literal `_xHHHH_` in a sheet
  name, formula or format code is refused, `Sheet.autofilter` after `finish` is `error.SheetClosed`, and `max_formula`
  counts UTF-16 units, not bytes.
- **2026-12-23** — `Style.strike`: struck-through cells.
- **2026-12-23** — New module: an XLSX writer that streams rows: typed cells, styles, widths, frozen panes, autofilter,
  outline levels, formulas with a cached value, hyperlinks, several sheets.
