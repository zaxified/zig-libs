// SPDX-License-Identifier: MIT

//! XLSX workbooks (Office Open XML spreadsheets), written row by row:
//!
//!     var wb = try xlsx.Writer.init(gpa, out, .{});
//!     defer wb.deinit();
//!     const bold = try wb.style(.{ .bold = true });
//!     const sheet = try wb.addSheet("Invoices", .{ .frozen_rows = 1 });
//!     try sheet.row(&.{.{ .value = .{ .text = "Number" }, .style = bold }}, .{});
//!     try sheet.row(&.{.{ .value = .{ .number = "1234.50" } }}, .{});
//!     _ = try sheet.finish();
//!     try wb.finish();
//!
//! Memory does not grow with the number of rows, and the same calls give the
//! same bytes. Text is never read as a formula. Reading is not implemented.

const writer = @import("writer.zig");
const cell = @import("cell.zig");
const styles = @import("styles.zig");

pub const meta = .{
    .doc = "XLSX workbooks written row by row: typed cells, shared styles, column widths, frozen panes, autofilter, outline levels, formulas with a cached value, links; bounded memory, reproducible bytes",
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "XlsxWriter (its constant-memory mode), excelize's stream writer",
    .deps = .{ "zipstream", "datefmt", "csvsafe", "unitext" },
};

pub const Writer = writer.Writer;
pub const Sheet = writer.Sheet;
pub const Cell = writer.Cell;
pub const Options = writer.Options;
pub const Column = writer.Column;
pub const SheetOptions = writer.SheetOptions;
pub const RowOptions = writer.RowOptions;
pub const RowError = writer.RowError;
pub const SheetReport = writer.SheetReport;

pub const Value = cell.Value;
pub const Date = cell.Date;
pub const Time = cell.Time;
pub const DateTime = cell.DateTime;
pub const Link = cell.Link;
pub const Range = cell.Range;
pub const DateError = cell.DateError;

pub const Style = styles.Style;
pub const StyleId = styles.StyleId;
pub const NumberFormat = styles.NumberFormat;

pub const serialFromDate = cell.serialFromDate;
pub const dateFromSerial = cell.dateFromSerial;
pub const cellName = cell.cellName;
pub const cell_name_len = cell.cell_name_len;
pub const sheetName = cell.sheetName;
pub const sheet_name_len = cell.sheet_name_len;
pub const validSheetName = cell.validSheetName;

pub const max_rows = cell.max_rows;
pub const max_columns = cell.max_columns;
pub const max_cell_units = @import("text.zig").max_cell_units;
pub const max_links = cell.max_links;
pub const max_url = cell.max_url;

test {
    _ = writer;
    _ = cell;
    _ = styles;
    _ = @import("text.zig");
    _ = @import("writer_test.zig");
    _ = @import("fuzz_test.zig");
}
