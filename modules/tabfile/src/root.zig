// SPDX-License-Identifier: MIT

//! A table file, CSV or XLSX, read as rows of typed cells: what an import of
//! other people's files needs before it can look at a value.
//!
//!     // 1. A private copy: text becomes UTF-8, a workbook stays as it is.
//!     const copy = try tabfile.copy(io, chosen, private, .{});
//!     // 2. Recognise the table and read it.
//!     const t = try tabfile.Source.open(gpa, io, private, .{ .known_names = &.{ "Code", "Name" } });
//!     defer t.deinit();
//!     for (t.layout.names) |name| ...;          // the header
//!     while (try t.next()) |row| ...;           // row.cells[i] is column i
//!     try t.rewind();                           // and again
//!
//! Both files are the caller's: the module chooses no path and no temporary
//! directory. Rows are only marked (hidden, total, above the header); which of
//! them to take is the caller's question.
//!
//! Every guess (encoding, delimiter, header) can be overridden, and `Layout`
//! says what was guessed and how sure it is.

const std = @import("std");
const xlsx = @import("xlsx");

const copy_mod = @import("copy.zig");
const source_mod = @import("source.zig");

pub const meta = .{
    .doc = "A CSV or XLSX file read as rows of typed cells: a private UTF-8 copy of a text in UTF-8, UTF-16, UTF-32 or a listed code page, delimiter and header recognised, hidden and totals rows marked, bounded memory",
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .codec,
    .concurrency = .single_owner,
    .model_after = "Power Query's Text/CSV and Excel connectors, the DuckDB and Python csv sniffers",
    .deps = .{ "csvstream", "xlsx", "encoding", "unitext" },
};

pub const Error = error{
    /// Neither a text nor a workbook: a picture, a program, a document.
    NotATable,
    /// An `.xls` workbook of Excel 97-2003 or older.
    OldWorkbook,
    /// An `.xlsb` workbook.
    BinaryWorkbook,
    /// A workbook that needs a password.
    PasswordProtected,
    /// A workbook that is cut or does not agree with itself.
    Damaged,
    /// `Diagnostics.limit` says which.
    LimitExceeded,
    /// `Options.sheet` names no sheet.
    NoSuchSheet,
    /// The header row given in `Options.header` has no cells.
    NoSuchRow,
    /// A quote or a delimiter the reader cannot work with.
    InvalidDialect,
    ReadFailed,
    WriteFailed,
} || std.mem.Allocator.Error;

pub const Limit = enum {
    /// `CopyOptions.max_bytes`.
    file_size,
    /// `Options.max_record_bytes`: one record of a text file. Also a header
    /// that does not end in the first 64 KiB of one.
    record_size,
    /// `Options.max_columns`.
    columns,
    /// One of the limits of `Options.workbook`.
    workbook,
};

/// Where and why the last operation failed.
pub const Diagnostics = struct {
    limit: ?Limit = null,
    /// 1-based: a physical line of a text file, a row of a sheet.
    row: ?u32 = null,
    /// 0-based, of the sheet or of the record.
    column: ?u32 = null,
};

/// How sure a guess is.
pub const Confidence = enum {
    /// The caller or the file said it (`sep=`, a byte-order mark).
    given,
    /// Nothing else fits, or the caller's names were found.
    certain,
    likely,
    /// A choice between equals: show it where it can be changed.
    guess,
};

/// A cell's value. Slices are valid until the next call of `Source.next`,
/// `rewind` or `deinit`.
pub const Value = union(enum) {
    empty,
    /// Every filled field of a text file; a text of a workbook. UTF-8 (a text
    /// file only as far as its private copy is: see `copy`).
    text: []const u8,
    /// Workbooks only.
    number: Number,
    boolean: bool,
    date: xlsx.Date,
    time: xlsx.Time,
    /// Also a cell formatted as a day that stores a time of day with it.
    datetime: xlsx.DateTime,
    /// A cell an import should show as faulty instead of reading it.
    bad: Bad,

    pub const Number = struct {
        value: f64,
        /// The digits as the file has them.
        raw: []const u8,
        /// The number format's code (`General`, `00000`, `0 %`), "" for a
        /// built-in format that differs from language to language.
        format: []const u8,
    };

    pub const Bad = struct {
        why: Why,
        raw: []const u8,

        pub const Why = enum {
            /// `#N/A`, `#REF!` and the like.
            cell_error,
            /// Not what the cell says it is.
            misfit,
            /// A formula the file holds no value for.
            not_calculated,
            /// A quote of a text file that was never closed, or that closed
            /// only lines further down. After one that never closed, the later
            /// lines of the field it began come back as rows of their own, and
            /// nothing marks them. One that closed further down is seen when
            /// the record is then not as wide as the table; a record of just
            /// its width is read as a text with line breaks.
            unclosed_quote,
        };
    };
};

pub const Row = struct {
    /// 1-based: the row of the sheet, or the first physical line of the record.
    at: u32,
    place: Place,
    /// `cells[i]` is column i of the table: at least `Layout.columns` of them,
    /// more when the row reaches further.
    cells: []const Value,
    /// Hidden by hand or by a filter.
    hidden: bool = false,
    /// A row of sums, which an import most likely leaves out.
    total: ?Total = null,
    /// Filled cells left of the table's first column, not in `cells`; in a row
    /// above the table also cells `max_columns` or more right of it.
    outside: u32 = 0,

    pub const Place = enum { above, header, data };
    pub const Total = enum {
        /// A `SUM` or `SUBTOTAL` formula over cells of other rows and none of
        /// its own. A balance that leaves out its own row (`SUM(B$2:B3)` in row
        /// 4) looks like one too.
        formula,
        /// It starts with one of `Options.total_captions` and is not full.
        caption,
    };
};

/// What was recognised.
pub const Layout = struct {
    format: Format,
    /// Null for a workbook and for a text of one column.
    delimiter: ?u8 = null,
    delimiter_sure: Confidence = .certain,
    quote: u8 = '"',
    /// The first line was `sep=X`; it is not a row.
    sep_line: bool = false,
    /// 1-based; null when the table has no header.
    header_row: ?u32 = null,
    header_sure: Confidence = .guess,
    /// The header's row, or the first row of data; null when nothing is filled.
    table_row: ?u32 = null,
    /// 0-based column of the sheet that is column 0; 0 for a text file.
    first_column: u32 = 0,
    columns: u32 = 0,
    /// The header's texts, `columns` of them, "" where a column has none; a
    /// day of a workbook as `YYYY-MM-DD`, with a time `YYYY-MM-DD hh:mm:ss`.
    /// Empty without a header. Valid until `deinit`.
    names: []const []const u8 = &.{},

    pub const Format = enum { text, workbook };
};

pub const Header = union(enum) {
    auto,
    none,
    /// 1-based, as `Row.at`.
    row: u32,
};

pub const Options = struct {
    /// Text files: null to recognise, 0 for one column.
    delimiter: ?u8 = null,
    /// The candidates, the preferred first: it wins a tie. Where the decimal
    /// mark is a comma, `;` belongs before `,`. One that splits a record into
    /// two of `known_names` wins over the others.
    delimiters: []const u8 = ";\t,|",
    quote: u8 = '"',
    header: Header = .auto,
    /// Text files: how far a `header` row given beyond the sample (the first
    /// 200 records, at most 64 KiB) is read on to, as a line number; 0 for not
    /// at all, which is `error.NoSuchRow`. The delimiter is still the sample's:
    /// set `delimiter` where the lines above the table are not of its shape.
    /// A workbook's header is found wherever it is.
    max_header_row: u32 = 0,
    /// Captions and names of the columns the caller expects, compared without
    /// case; two of them in one row make it the header. Must outlive the source.
    known_names: []const []const u8 = &.{},
    /// What a row of totals starts with. Must outlive the source.
    total_captions: []const []const u8 = &.{"Total"},
    /// Workbooks: an index into `Source.sheets()`; null for the active sheet if
    /// it is visible, else the first visible worksheet.
    sheet: ?usize = null,
    max_columns: u32 = 512,
    max_record_bytes: usize = 1 << 20,
    /// Lines one quoted field may span before its quote is taken for stray.
    max_quoted_lines: usize = 64,
    /// The limits of the workbook reader; its `diagnostics` is not used.
    workbook: xlsx.ReadOptions = .upload,
    diagnostics: ?*Diagnostics = null,
};

pub const Source = source_mod.Source;

pub const copy = copy_mod.copy;
pub const Copy = copy_mod.Copy;
pub const CopyOptions = copy_mod.Options;
/// `.{ .encoding = .windows_1250 }`, `.{ .utf16 = .le }`, ...
pub const Encoding = copy_mod.Encoding;

test {
    _ = copy_mod;
    _ = source_mod;
    _ = @import("detect.zig");
    _ = @import("tests.zig");
    _ = @import("fuzz_test.zig");
}
