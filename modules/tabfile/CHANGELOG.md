# `tabfile` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — Fix, BEHAVIOURAL: a cancel of the calling task is no longer lost. `copy` and `Source` still report the stopped read or write as `ReadFailed` / `WriteFailed`, and the request now stays pending (`io.recancel`): the next cancelation point gives `error.Canceled`. A canceled `copy` empties `output`. Not in a release before this.
- **2026-12-25** — BEHAVIOURAL: a record over several lines with a filled field beyond the table's width marks a field
  that holds a line break and the delimiter `unclosed_quote`, as a short record does. One exactly as wide as the table is
  read as a text, by decision (`SPEC.md`).
- **2026-12-25** — BEHAVIOURAL: a header one field short of the records under it gets an empty caption: in front (a
  column of row names), or at the end when every record ends in an empty field. Without names or `header`, such a line
  of texts over a record with values is now the header (`guess`); it was a row of data.
- **2026-12-25** — ADDITIVE: `Options.max_header_row`: a `header` row given beyond the sample of a text file is read on
  to, up to that line. The default, 0, is the old `error.NoSuchRow`.
- **2026-12-25** — ADDITIVE: `Source.columnHidden`, the hidden columns of a workbook's table (`Row.hidden` is the same
  for rows). Nothing is left out because of it.
- **2026-12-24** — **Fix:** a title alone in its line (`Price list;;;`, a merged cell as LibreOffice exports it) is no
  longer taken for the header of a text. A header found under such lines is a `guess`.
  A row of empty quoted texts (`"","",""`) under a title does not end the titles.
- **2026-12-24** — **Fix:** `max_columns = maxInt(u32)` panicked, and a large one allocated that many field slices. A
  text wider than `max_columns` is now `LimitExceeded` at `open` also when it has no header.
- **2026-12-23** — **NEW:** a CSV or XLSX file read as rows of typed cells: a private UTF-8 copy of a text, delimiter,
  table start and header recognised, hidden and totals rows marked. A guess says how sure it is.
