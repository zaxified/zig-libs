# xlsx

**XLSX workbooks written and read row by row.** Writing: typed cells (text, exact decimal numbers, booleans, dates and
times, links, errors), shared styles (bold, struck through) and number formats, column widths, frozen panes, autofilter,
outline levels, indent, formulas with their computed value, several sheets. Reading: the sheets of any workbook, each
cell with its value, number format and formula, dates told from numbers, in memory that does not grow with the rows,
and with limits for files from strangers.

- **Model after:** [XlsxWriter](https://github.com/jmcnamara/XlsxWriter) (its constant-memory mode), excelize's stream
  writer; for reading [calamine](https://github.com/tafia/calamine). **Platform:** any. **Role:** codec.
  **Concurrency:** reentrant. **Deps:** zipstream, xml, datefmt, csvsafe, unitext.
- **Status: in development** (a new module).

## Write

```zig
const xlsx = @import("xlsx");

var wb = try xlsx.Writer.init(gpa, out, .{}); // out: *std.Io.Writer, yours to flush and close
defer wb.deinit();
const money = try wb.style(.{ .format = .{ .code = "#,##0.00\" Kč\"" } });

const sheet = try wb.addSheet("Invoices", .{ // one open at a time
    .columns = &.{ .{ .width_px = 90 }, .{ .width_px = 160 } },
    .frozen_rows = 1,
});
try sheet.row(&.{ .{ .value = .{ .text = "Number" } }, .{ .value = .{ .text = "Amount" } } }, .{});
try sheet.row(&.{ .{ .value = .{ .text = "2026-1" } }, .{ .value = .{ .number = "1234.50" }, .style = money } }, .{});
try sheet.row(&.{ .{}, .{ .value = .{ .number = "1234.50" }, .style = money, .formula = "SUBTOTAL(9,B2:B2)" } }, .{});
try sheet.autofilter(.{ .first_row = 0, .last_row = 1, .first_col = 0, .last_col = 1 });
const report = try sheet.finish(); // rows, texts cut, numbers written as text, links dropped
try wb.finish();
```

## Read

```zig
const source = try xlsx.FileSource.init(io, file); // or MemorySource{ .bytes = … }, or your own; it outlives the reader
var diag: xlsx.Diagnostics = .{};
var book = try xlsx.Reader.init(gpa, source.source(), .{ .diagnostics = &diag });
defer book.deinit();

for (book.sheets) |s| std.log.info("{s} {t} {t}", .{ s.name, s.visibility, s.kind });
const sheet = try book.openSheet(book.findSheet("Invoices") orelse return error.NoInvoices);
defer sheet.close();
while (try sheet.next()) |row| { // valid until the next `next`; copy what you keep
    for (row.cells) |c| { // only the cells that are there: look at `c.col`
        if (c.misfit) { // first: its value is a `.text` or a `.float` like others
            try complain(row.index, c.col, c.raw);
            continue;
        }
        switch (c.value) {
            .text => |t| try name(row.index, c.col, t),
            .float => |n| try number(row.index, c.col, n), // `c.raw` has the digits as the file has them
            .date => |d| try day(row.index, c.col, d),
            else => {},
        }
    }
}
for (sheet.extras.merged) |range| try merge(range); // merged cells, links and the filter follow the rows
```

An import and an export together: [example/main.zig](example/main.zig).

- **Memory** is the shared strings, the styles, the names and the largest row; a sheet is never held whole. A thousand
  rows or a million take the same, some 250 KiB when the texts are not shared.
- **`next` gives null only at a sound end.** Until then a cut or changed file may still turn out to be one (the
  checksum comes last), so do not commit an import before it. **Merged cells, links and the filter are complete only
  then:** the file has them behind the rows. A preview of the first rows does not know them.
- **`openSheet` is where the time goes before the first row:** the first call reads all shared strings of the workbook.
- **Which sheet:** `active_sheet` is the one in front when the workbook was saved. One whose part is not in the file says
  `missing`.
- **To cancel**, stop calling `next` and `close` the sheet, at any row. Inside a call only the source can stop: make its
  read fail. A cancelation of the `Io` task (`error.Canceled`) that meets a read arrives as `error.ReadFailed`, and
  std tells it once: whoever canceled has to remember it, or the import looks like a broken disk.
- **A day is a number with a format that shows one.** `ReadCell.number` always has the number. What a format cannot
  show as a day (0 and 60 of the 1900 system, a negative one, one past 9999) is `.float` with `misfit`; a day and
  a half under a duration format is `.float` too, without `misfit`: read `number`. **A time without a day** (0 up to 1 in
  the 1900 system) under a format of a day and a time is `.time`, not marked: a column of timestamps with a 0 in it has a
  `.time` at 00:00 there, while `shows` still says `.datetime`.
- **`.date` has no time.** Under a format that shows only a day a time in the number is left out, unmarked; it is in
  `number`. The day is the one it is in, also a second before midnight. Other times are rounded (`time_unit`, a
  millisecond) and carried into the day.
- **`misfit`** marks what is not what the cell says it is: a text where a number, a boolean or a day is declared. A
  style the file does not have is not marked: the cell is read without one, so a day under it is a plain number.
- **Formulas** are not computed: `value` is what the program that saved the file saw. A shared formula is a number and
  the text in its first cell; `ReadOptions.shift_shared_formulas` gives every cell that shares it the text moved to its
  place (`#REF!` off the sheet), within `max_shared_formula_bytes`. A cell with a formula and no value is `.empty`:
  the file was never recalculated.
- **A sheet whose XML may pass 4 GiB** needs `SheetOptions.zip64` when it is added; else `Sheet.finish` answers
  `ZipWriteTooLarge` after the whole sheet was written.
- **Rows and cells without a place** follow the one before. Cells come by column, rows as the file has them.
- **Hidden** sheets, rows and columns are read like others, and say so: `SheetInfo.visibility`, `Row.hidden`,
  `SheetReader.columnHidden`.
- **Errors tell a file that is something else** (`NotZip`, `XlsFile`, `XlsbFile`, `Encrypted`, `NotAWorkbook`) from a
  damaged one (`DamagedZip`, `ChecksumMismatch`, `MalformedPart`) and from one over a limit (`LimitExceeded`).
  `Diagnostics` has the part, the byte, the row and the column (`cellName` takes them) and the limit.
- **A file that two programs would read differently is refused:** a part that is in the archive twice (`DuplicatePart`),
  a cell whose own reference names another row than its row does, rows in two places (`MalformedPart`).
- **Limits** are fields of `ReadOptions`, all with a default; `Diagnostics.limit` names the one that was exceeded. The
  defaults are what an honest large book needs: 2 GiB of XML in a sheet and 512 MiB of shared strings. **What a hostile
  file can still cost** is time: up to 19 s for each GiB (one row repeated), so some 40 s for a sheet, in a file of 8 MB or
  more. **For uploads start from `ReadOptions.upload`** (512 MiB, some 10 s, and 64 MiB of strings; `var o: xlsx.ReadOptions =
  .upload; o.diagnostics = &diag;`). **For an honest sheet over 2 GiB** raise `max_part_bytes`, and `max_ratio` when it says
  so: a part over 64 MiB may be 250 times as large as in the file.
- **Threads:** each open sheet may be read by its own thread, when the allocator and the source allow it. The rest is
  for one thread at a time.
- **Links and texts are the file's.** Check an address before opening it, and a text before it goes into a CSV or a page.

## What to know when writing

- **Text is never a formula.** `=1+1` stays text; a text that would be a formula if typed is marked as typed after an
  apostrophe (`quotePrefix`). A formula is written only from `Cell.formula`. Saving such a workbook as CSV from a
  spreadsheet loses the mark: that file is not guarded.
- **Numbers keep their digits.** A `number` is your digit string. Over 15 significant digits (what Excel keeps), out of
  Excel's range, or `NaN`/`Infinity`, it becomes a text cell and is counted in the report. A `float` out of that range too.
- **Dates** run from 1900-01-01 to 9999-12-31; others are `error.DateOutOfRange`, for you to write as text. `24:00` in a date-time is
  midnight of the next day. There is no
  time zone: write the wall clock you want shown.
- **A date, time or date-time cell** whose style has no format of its own gets the built-in one (14, 21, 22), which the
  reader's locale shows its way.
- **Formulas** use the file's syntax: English names, `,` between arguments, no leading `=`. `value` is what is shown
  until a recalculation, so it must be right. A formula without a value marks the workbook to be recalculated when
  opened.
- **A refused row** (`RowError`) writes nothing; you may write it again differently. After a failed write to `out` the
  writer is `error.Broken`.
- **A link's address** gets the percent-encoding it needs to be a valid URI; existing escapes stay. Whether it is safe to
  open (`javascript:`, `file:`) is for you to check, for example with `safelink`.
- **A literal `_xHHHH_`** (four hexadecimal digits) is kept in a cell's text, and refused in a sheet name, a formula or a
  format code, where readers may disagree about it. `sheetName` makes a valid name from any title.
- **Limits:** 1 048 576 rows, 16 384 columns, 32 767 UTF-16 units per cell (longer is cut and counted), 65 530 links a
  sheet (more are plain text), 65 490 cell formats. A sheet of more than 4 GiB of XML is refused.
- **Widths** are fixed when the sheet is added, in pixels at 96 dpi.
- The same calls give the same bytes.

## Not provided

Writing: shared strings, charts, images, merged cells, data validation, conditional formatting, protection, print
setup, Excel tables, document properties, themes. Reading: comments, tables, defined names, charts, pictures, column
widths, colours and other looks; evaluating anything. `.xls`, `.xlsb`, `.ods`,
encryption. See [SPEC.md](SPEC.md).

## Verify

```
scripts/modtest xlsx
python3 modules/xlsx/tools/check.py    # LibreOffice and xmllint read the example's workbook
python3 modules/xlsx/tools/compare.py  # the reader against calamine and openpyxl, 107 workbooks (needs cargo, a venv)
zig build bench-xlsx                   # time and memory; reading against calamine (needs cargo)
zig build install-dump-xlsx            # zig-out/dump/xlsx-dump FILE: what the reader sees
```

Provenance: written for zig-libs after ECMA-376's SpreadsheetML as XlsxWriter writes it; escaping rules and expected
test XML are XlsxWriter's (BSD-2-Clause). The reader follows calamine (MIT), twenty of whose test workbooks are in
`src/testdata/books`. See [NOTICE](NOTICE).
