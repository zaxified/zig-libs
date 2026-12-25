// SPDX-License-Identifier: MIT

//! XLSX workbooks (Office Open XML spreadsheets), written and read row by row.
//! Writing:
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
//! same bytes. Text is never read as a formula. Reading:
//!
//!     var source: xlsx.FileSource = try .init(io, file);
//!     var book = try xlsx.Reader.init(gpa, source.source(), .{});
//!     defer book.deinit();
//!     const sheet = try book.openSheet(book.findSheet("Invoices") orelse return error.NoInvoices);
//!     defer sheet.close();
//!     while (try sheet.next()) |row| for (row.cells) |c| use(row.index, c.col, c.value);
//!
//! Memory is that of the shared strings and of the largest row.

const zipstream = @import("zipstream");
const writer = @import("writer.zig");
const reader = @import("reader.zig");
const part = @import("part.zig");
const numfmt = @import("numfmt.zig");
const cell = @import("cell.zig");
const styles = @import("styles.zig");

pub const meta = .{
    .doc = "XLSX workbooks written and read row by row in bounded memory: typed cells, shared styles, dates, formulas with a cached value, links, several sheets; writes column widths, frozen panes, autofilter and outline levels with reproducible bytes; reads files of any origin, hostile ones within limits",
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "XlsxWriter (its constant-memory mode), excelize's stream writer; calamine for reading",
    .deps = .{ "zipstream", "xml", "datefmt", "csvsafe", "unitext" },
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

pub const Reader = reader.Reader;
pub const SheetReader = reader.SheetReader;
pub const ReadOptions = part.Options;
pub const ReadError = part.Error;
pub const Diagnostics = part.Diagnostics;
pub const Limit = part.Limit;
pub const SheetInfo = reader.SheetInfo;
pub const Visibility = reader.Visibility;
pub const SheetKind = reader.SheetKind;
pub const Row = reader.Row;
pub const ReadCell = reader.ReadCell;
pub const Formula = reader.Formula;
pub const Extras = reader.Extras;
pub const ReadLink = reader.ReadLink;
pub const Shows = numfmt.Shows;
/// What a workbook is read from: a file, memory, anything that reads at an offset.
pub const Source = zipstream.Source;
pub const FileSource = zipstream.FileSource;
pub const MemorySource = zipstream.MemorySource;

pub const Value = cell.Value;
pub const Date = cell.Date;
pub const Time = cell.Time;
pub const DateTime = cell.DateTime;
pub const Link = cell.Link;
pub const Range = cell.Range;
pub const DateError = cell.DateError;
pub const DateSystem = cell.DateSystem;
pub const TimeUnit = cell.TimeUnit;

pub const Style = styles.Style;
pub const StyleId = styles.StyleId;
pub const NumberFormat = styles.NumberFormat;

pub const serialFromDate = cell.serialFromDate;
pub const dateFromSerial = cell.dateFromSerial;
pub const dateTimeFromSerial = cell.dateTimeFromSerial;
pub const timeFromSerial = cell.timeFromSerial;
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
    _ = reader;
    _ = part;
    _ = numfmt;
    _ = @import("container.zig");
    _ = @import("text.zig");
    _ = @import("formula.zig");
    _ = @import("reader_test.zig");
    _ = @import("foreign_test.zig");
    _ = @import("writer_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("fuzz_read_test.zig");
}
