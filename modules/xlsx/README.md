# xlsx

**XLSX workbooks written row by row.** Typed cells (text, exact decimal numbers, booleans, dates and times, links),
shared styles (bold, struck through) and number formats, column widths, frozen panes, autofilter, outline levels, indent, formulas with their
computed value, several sheets.

- **Model after:** [XlsxWriter](https://github.com/jmcnamara/XlsxWriter) (its constant-memory mode), excelize's stream
  writer. **Platform:** any. **Role:** codec (writer). **Concurrency:** reentrant.
  **Deps:** zipstream, datefmt, csvsafe, unitext.
- **Status: in development** (a new module).

## Use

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

## What to know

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

Reading; shared strings; charts, images, merged cells, data validation, conditional formatting, protection, print
setup, Excel tables, document properties, themes; `.xls`, `.ods`, encryption. See [SPEC.md](SPEC.md).

## Verify

```
scripts/modtest xlsx
python3 modules/xlsx/tools/check.py    # LibreOffice and xmllint read the example's workbook
zig build bench-xlsx                   # 100 000 rows x 20 columns: time, memory, size
```

Provenance: written for zig-libs after ECMA-376's SpreadsheetML as XlsxWriter writes it; escaping rules and expected
test XML are XlsxWriter's (BSD-2-Clause). See [NOTICE](NOTICE).
