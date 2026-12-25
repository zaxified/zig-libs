# `xlsx` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — ADDITIVE: `SheetOptions.zip64` for a sheet whose XML may pass 4 GiB; off, the file is the same to
  the byte.
- **2026-12-25** — **BREAKING:** `Limit` has the new member `max_shared_formula_bytes`; an exhaustive `switch` needs it.
  ADDITIVE: `ReadOptions.shift_shared_formulas` (off) gives each cell of a shared formula its text, moved as a
  spreadsheet moves it, within `max_shared_formula_bytes` (256 MiB; 64 MiB in `upload`). A cell in front of
  `:Name!` is a cell and moves; any number a shared formula has costs the same.
- **2026-12-25** — ADDITIVE: `SheetReader.columnHidden`, the columns `<cols>` hides, as `Row.hidden` does for rows.
  Only a `<cols>` in front of the rows counts.
- **2026-12-23** — FIXED, from the independent review of the reader. A small file whose relationship ids collide in a hash
  map took minutes to open (790 KB: 87 s, now 0.2 s: the worst case is n log n for any ids). The place of an error could
  be a row `cellName` panics on; `Diagnostics` has the column too, and both are null when a sheet has no such place.
  Under a format of a day alone, rounding the time moved the day.
- **2026-12-23** — BEHAVIOURAL: the reader refuses what programs read differently: a part that is in the archive twice
  when it is opened (`error.DuplicatePart`, new), a cell that names another row than its row, a second `<sheetData>`,
  a part shorter than it says. An `inlineStr` with only a `<v>` is its text with `misfit`; it was `.empty`. ISO 8601 times
  that are rounded up to midnight are carried into the next day. `max_rows` and `max_columns` above the format's are the
  format's. Defaults: `max_part_bytes` 2 GiB (was 8), `max_ratio` 250 (was 1100): the worst file costs some 40 s, not
  minutes; raise them for an honest sheet that is larger.
- **2026-12-23** — ADDITIVE: `ReadOptions.upload`, limits for files from strangers; `Reader.active_sheet`;
  `SheetInfo.missing`, the sheet's part is not in the file.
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
