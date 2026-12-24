# tabfile

**A CSV or XLSX file read as rows of typed cells.** What an import of other people's files needs before it looks at a
value: a private copy, the code page, the delimiter, where the table starts, which row is its header, and what in it is
hidden or a total.

- **Model after:** the Text/CSV and Excel connectors of Power Query; the sniffers of DuckDB and Python's `csv`.
  **Platform:** any. **Role:** codec. **Concurrency:** one thread for a source.
  **Deps:** `csvstream`, `xlsx`, `encoding`, `unitext`.
- **Status: in development** (a new module; its first consumer is a business application).

## Use

```zig
const tabfile = @import("tabfile");

const copy = try tabfile.copy(io, chosen, private, .{});       // two open std.Io.File, both yours
const t = try tabfile.Source.open(gpa, io, private, .{ .known_names = &.{ "Code", "Name" } });
defer t.deinit();
t.layout          // delimiter, header row, column names, how sure each guess is
t.sheets()        // of a workbook
while (try t.next()) |row| { ... }   // row.cells[i] is column i
try t.rewind();                      // from the first row again
```

- **The copy.** A text becomes UTF-8, piece by piece: a byte-order mark, UTF-16 without one, UTF-8 valid over the whole
  file, else windows-1250 (bytes 0x80-0x9F), ISO 8859-2 or `default_page`. `CopyOptions.encoding` overrides. Lines keep
  their numbers, and carriage-return line ends become line feeds. Lost characters are counted with the first line. A
  workbook is copied byte for byte. A failed copy leaves the output empty.
- **Text.** `sep=X`, the delimiter (one that splits a row into your `known_names` wins; your order of `delimiters`
  wins a tie: put `;` first where the decimal mark is a comma), titles above the table, a short footer, the header (by
  `known_names`, else a first row without values), quoted line breaks.
- **Workbooks.** The table may start anywhere; `row.at` is the sheet's row. Numbers keep their digits and number format;
  a day stored with a time is a `datetime`; error cells, formulas without a value and values that are not what the cell
  says are `bad`. A header may miss one caption; a day in it is its ISO date. 1904 workbooks are dated right.
  `merged_ranges` counts the merged ranges after the last row.
- **Rows are only marked.** `place` (above, header, data), `hidden`, `total` (a `SUM`/`SUBTOTAL` over other rows and
  none of its own, or a row that starts with one of `total_captions`), `outside` (cells left of the table, and above it
  cells too far right). Rows with nothing in them are passed over. `blank_rows` counts those the file writes out (`;;`,
  an empty row present in a sheet), not empty lines of a text or rows a sheet leaves out.
- **Errors** are told apart (`NotATable`, `OldWorkbook`, `BinaryWorkbook`, `PasswordProtected`, `Damaged`,
  `LimitExceeded`), with row and column in `diagnostics`. A damaged workbook may show only at its end: commit nothing
  before `next` has given null.

## Not provided

`.xls`, `.xlsb`, `.ods`, fixed-width text, delimiters of several bytes, locale reading of numbers and days in texts,
hidden columns, writing.

## Verify

```
scripts/modtest tabfile
TABFILE_FUZZ=100000 scripts/modtest tabfile
```

Provenance: original work of the zig-libs authors (MIT). No code was ported; the sniffers named above were read about in
their documentation only.
