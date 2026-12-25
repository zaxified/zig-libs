# `tabfile` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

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
