// SPDX-License-Identifier: MIT
// The parts of the package and the order of the elements follow XlsxWriter
// (BSD-2-Clause, commit 6cb4444f8b38c2fe0a8b7668bb7e94d8f57113b3), the streamed
// sheet excelize (BSD-3-Clause) as a design; see ../NOTICE.

//! The writer: sheets are streamed into the archive row by row, the parts that
//! depend on what was met (workbook, styles) follow them.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const zipstream = @import("zipstream");
const csvsafe = @import("csvsafe");
const unitext = @import("unitext");
const cell = @import("cell.zig");
const text = @import("text.zig");
const styles = @import("styles.zig");

const Value = cell.Value;
const Range = cell.Range;
const StyleId = styles.StyleId;

/// One cell of a row.
pub const Cell = struct {
    /// With a `formula` this is the value the formula has: it is shown until
    /// something recalculates.
    value: Value = .empty,
    style: StyleId = .default,
    /// A formula without the leading `=`, in the file's syntax (English
    /// function names, `,` between arguments), at most 8192 characters. A literal
    /// `_xHHHH_` in it is refused. It comes from the program,
    /// never from data: nothing in this module turns a value into one.
    formula: ?[]const u8 = null,
};

pub const Options = struct {
    /// Deflate effort.
    level: std.compress.flate.Compress.Options = .default,
};

pub const Column = struct {
    /// Width in pixels at 96 dpi; null leaves the default.
    width_px: ?f32 = null,
};

pub const SheetOptions = struct {
    /// From column A. Fixed here because widths precede the rows in the file.
    columns: []const Column = &.{},
    frozen_rows: u32 = 0,
    frozen_columns: u32 = 0,
    /// The deepest `RowOptions.outline` the sheet will have, 0 to 7.
    max_outline: u3 = 0,
    /// A group's own line stands above its rows rather than below.
    summary_above: bool = false,
    /// The sheet's XML may pass 4 GiB (XlsxWriter's `use_zip64`): write its
    /// entry with zip64 records, which must be said before the first row. Off,
    /// such a sheet is `error.ZipWriteTooLarge` at `Sheet.finish`. It changes
    /// the file by a few dozen bytes, so it is not the default.
    zip64: bool = false,
};

pub const RowOptions = struct {
    outline: u3 = 0,
};

pub const SheetReport = struct {
    rows: u32 = 0,
    /// Texts longer than a cell takes, cut.
    cut_texts: u64 = 0,
    /// Numbers written as text: too many digits, or outside what Excel holds.
    numbers_as_text: u64 = 0,
    /// Links written as plain text: too long an address, or too many.
    links_dropped: u64 = 0,
};

pub const RowError = error{
    TooManyRows,
    TooManyColumns,
    BadOutline,
    InvalidUtf8,
    InvalidNumber,
    NotFinite,
    InvalidDate,
    DateOutOfRange,
    BadFormula,
    BadUrl,
    BadErrorValue,
    BadStyle,
};

const xml_head = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
const ns_main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const ns_r = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const ns_rels = "http://schemas.openxmlformats.org/package/2006/relationships";
const ns_types = "http://schemas.openxmlformats.org/package/2006/content-types";

const Link = struct {
    row: u32,
    col: u32,
    url: []const u8,
};

const SheetEntry = struct {
    name: []const u8,
    filter: ?Range = null,
};

pub const Writer = struct {
    gpa: Allocator,
    options: Options,
    zip: zipstream.ArchiveWriter,
    styles: styles.Styles,
    sheets: std.ArrayList(SheetEntry) = .empty,
    /// The open sheet.
    current: Sheet = undefined,
    open: bool = false,
    finished: bool = false,
    /// A write failed half way: the archive is of no use.
    broken: bool = false,
    /// A formula without a cached value asks for recalculation on load.
    uncached_formula: bool = false,

    /// `out` receives the file and stays the caller's to flush and close. The
    /// writer must not be moved between `addSheet` and `Sheet.finish`.
    pub fn init(gpa: Allocator, out: *Io.Writer, options: Options) !Writer {
        return .{
            .gpa = gpa,
            .options = options,
            .zip = .init(gpa, out),
            .styles = try .init(gpa),
        };
    }

    pub fn deinit(wb: *Writer) void {
        if (wb.open) wb.current.release();
        for (wb.sheets.items) |s| wb.gpa.free(s.name);
        wb.sheets.deinit(wb.gpa);
        wb.styles.deinit(wb.gpa);
        wb.zip.deinit();
        wb.* = undefined;
    }

    /// Equal styles give equal handles. A handle belongs to this writer.
    pub fn style(wb: *Writer, s: styles.Style) styles.Error!StyleId {
        return wb.styles.add(wb.gpa, s);
    }

    fn usable(wb: *const Writer) error{ Finished, Broken }!void {
        if (wb.finished) return error.Finished;
        if (wb.broken) return error.Broken;
    }

    /// Start the next sheet; one is open at a time. `name` must pass
    /// `validSheetName` and differ from the others in more than case.
    pub fn addSheet(wb: *Writer, name: []const u8, o: SheetOptions) !*Sheet {
        try wb.usable();
        if (wb.open) return error.SheetOpen;
        if (!cell.validSheetName(name)) return error.BadSheetName;
        for (wb.sheets.items) |s| if (sameName(s.name, name)) return error.BadSheetName;
        if (o.columns.len > cell.max_columns or o.frozen_columns >= cell.max_columns)
            return error.TooManyColumns;
        if (o.frozen_rows >= cell.max_rows) return error.TooManyRows;

        const owned = try wb.gpa.dupe(u8, name);
        wb.sheets.append(wb.gpa, .{ .name = owned }) catch |e| {
            wb.gpa.free(owned);
            return e;
        };
        errdefer wb.broken = true;
        var path: [48]u8 = undefined;
        const part = try std.mem.print(&path, "xl/worksheets/sheet{d}.xml", .{wb.sheets.items.len});
        const out = try wb.zip.beginEntry(part, .{ .level = wb.options.level, .force_zip64 = o.zip64 });
        wb.current = .{
            .wb = wb,
            .out = out,
            .max_outline = o.max_outline,
            .scratch = .init(wb.gpa),
            .links = .empty,
            .urls = .init(wb.gpa),
        };
        wb.open = true;
        errdefer {
            wb.current.release();
            wb.open = false;
        }
        try writeHead(&wb.current.scratch.writer, o);
        try wb.current.flushScratch();
        return &wb.current;
    }

    /// Write the rest of the package. A workbook needs at least one sheet.
    pub fn finish(wb: *Writer) !void {
        try wb.usable();
        if (wb.open) return error.SheetOpen;
        if (wb.sheets.items.len == 0) return error.NoSheet;
        errdefer wb.broken = true;
        var part: Io.Writer.Allocating = .init(wb.gpa);
        defer part.deinit();
        const w = &part.writer;

        try w.writeAll(xml_head ++ "<workbook xmlns=\"" ++ ns_main ++ "\" xmlns:r=\"" ++ ns_r ++
            "\"><bookViews><workbookView/></bookViews><sheets>");
        for (wb.sheets.items, 1..) |s, n| {
            try w.writeAll("<sheet name=\"");
            try text.writeXml(w, s.name);
            try w.print("\" sheetId=\"{d}\" r:id=\"rId{d}\"/>", .{ n, n });
        }
        try w.writeAll("</sheets>");
        try writeDefinedNames(w, wb.sheets.items);
        if (wb.uncached_formula) try w.writeAll("<calcPr fullCalcOnLoad=\"1\"/>");
        try w.writeAll("</workbook>");
        try wb.addPart("xl/workbook.xml", &part);

        try w.writeAll(xml_head ++ "<Relationships xmlns=\"" ++ ns_rels ++ "\">");
        for (1..wb.sheets.items.len + 1) |n| {
            try w.print("<Relationship Id=\"rId{d}\" Type=\"" ++ ns_r ++
                "/worksheet\" Target=\"worksheets/sheet{d}.xml\"/>", .{ n, n });
        }
        try w.print("<Relationship Id=\"rId{d}\" Type=\"" ++ ns_r ++ "/styles\" Target=\"styles.xml\"/>" ++
            "</Relationships>", .{wb.sheets.items.len + 1});
        try wb.addPart("xl/_rels/workbook.xml.rels", &part);

        try w.writeAll(xml_head);
        try wb.styles.write(w);
        try wb.addPart("xl/styles.xml", &part);

        try w.writeAll(xml_head ++ "<Relationships xmlns=\"" ++ ns_rels ++ "\"><Relationship Id=\"rId1\" Type=\"" ++
            ns_r ++ "/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>");
        try wb.addPart("_rels/.rels", &part);

        try w.writeAll(xml_head ++ "<Types xmlns=\"" ++ ns_types ++ "\">" ++
            "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>" ++
            "<Default Extension=\"xml\" ContentType=\"application/xml\"/>" ++
            "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>" ++
            "<Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>");
        for (1..wb.sheets.items.len + 1) |n| {
            try w.print("<Override PartName=\"/xl/worksheets/sheet{d}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>", .{n});
        }
        try w.writeAll("</Types>");
        try wb.addPart("[Content_Types].xml", &part);

        try wb.zip.finish();
        wb.finished = true;
    }

    fn addPart(wb: *Writer, name: []const u8, part: *Io.Writer.Allocating) !void {
        try wb.zip.addEntry(name, part.written(), .{ .level = wb.options.level });
        part.clearRetainingCapacity();
    }
};

/// Excel compares sheet names without case, beyond ASCII too.
fn sameName(a: []const u8, b: []const u8) bool {
    var x = (std.unicode.Utf8View.init(a) catch unreachable).iterator();
    var y = (std.unicode.Utf8View.init(b) catch unreachable).iterator();
    while (true) {
        const c = x.nextCodepoint() orelse return y.nextCodepoint() == null;
        const d = y.nextCodepoint() orelse return false;
        if (unitext.toLowerCp(c) != unitext.toLowerCp(d)) return false;
    }
}

/// Whether a sheet name may stand in a reference without quotes. Quoting is
/// always allowed, so only the plainest names go without.
fn bareName(name: []const u8) bool {
    for (name) |c| if (!std.ascii.isAlphabetic(c)) return false;
    // R and C name a row and a column in the other notation, TRUE and FALSE are values.
    for ([_][]const u8{ "r", "c", "rc", "true", "false" }) |taken|
        if (std.ascii.eqlIgnoreCase(name, taken)) return false;
    return true;
}

/// The hidden names an autofilter needs besides its element.
fn writeDefinedNames(w: *Io.Writer, sheets: []const SheetEntry) Io.Writer.Error!void {
    var any = false;
    for (sheets, 0..) |s, i| {
        const r = s.filter orelse continue;
        if (!any) try w.writeAll("<definedNames>");
        any = true;
        try w.print("<definedName name=\"_xlnm._FilterDatabase\" localSheetId=\"{d}\" hidden=\"1\">", .{i});
        if (bareName(s.name)) {
            try w.writeAll(s.name);
        } else {
            try w.writeByte('\'');
            var parts = std.mem.splitScalar(u8, s.name, '\'');
            var first = true;
            while (parts.next()) |p| {
                if (!first) try w.writeAll("''");
                first = false;
                try text.writeXml(w, p);
            }
            try w.writeByte('\'');
        }
        var a: [3]u8 = undefined;
        var b: [3]u8 = undefined;
        try w.print("!${s}${d}:${s}${d}</definedName>", .{
            cell.columnName(&a, r.first_col), r.first_row + 1,
            cell.columnName(&b, r.last_col),  r.last_row + 1,
        });
    }
    if (any) try w.writeAll("</definedNames>");
}

/// Everything of a sheet that stands before its rows.
fn writeHead(w: *Io.Writer, o: SheetOptions) Io.Writer.Error!void {
    try w.writeAll(xml_head ++ "<worksheet xmlns=\"" ++ ns_main ++ "\" xmlns:r=\"" ++ ns_r ++ "\">");
    if (o.summary_above) try w.writeAll("<sheetPr><outlinePr summaryBelow=\"0\"/></sheetPr>");

    try w.writeAll("<sheetViews><sheetView workbookViewId=\"0\"");
    if (o.frozen_rows == 0 and o.frozen_columns == 0) {
        try w.writeAll("/>");
    } else {
        try w.writeAll("><pane");
        if (o.frozen_columns != 0) try w.print(" xSplit=\"{d}\"", .{o.frozen_columns});
        if (o.frozen_rows != 0) try w.print(" ySplit=\"{d}\"", .{o.frozen_rows});
        var buf: [cell.cell_name_len]u8 = undefined;
        const pane = if (o.frozen_rows == 0) "topRight" else if (o.frozen_columns == 0) "bottomLeft" else "bottomRight";
        try w.print(" topLeftCell=\"{s}\" activePane=\"{s}\" state=\"frozen\"/>", .{
            cell.cellName(&buf, o.frozen_rows, o.frozen_columns), pane,
        });
        if (o.frozen_rows != 0 and o.frozen_columns != 0)
            try w.writeAll("<selection pane=\"topRight\"/><selection pane=\"bottomLeft\"/>");
        try w.print("<selection pane=\"{s}\"/></sheetView>", .{pane});
    }
    try w.writeAll("</sheetViews><sheetFormatPr defaultRowHeight=\"15\"");
    if (o.max_outline != 0) try w.print(" outlineLevelRow=\"{d}\"", .{o.max_outline});
    try w.writeAll("/>");

    var any = false;
    for (o.columns, 1..) |c, n| {
        const px = c.width_px orelse continue;
        // The negated test drops NaN too.
        if (!(px > 0)) continue;
        if (!any) try w.writeAll("<cols>");
        any = true;
        // Characters of the default font, whose digit is 7 px wide, in steps of
        // 1/256; at least one, because a width of 0 hides the column.
        const width = @min(255.0, @max(1.0, @floor(@as(f64, px) * 256.0 / 7.0)) / 256.0);
        try w.print("<col min=\"{d}\" max=\"{d}\" width=\"{d}\" customWidth=\"1\"/>", .{ n, n, width });
    }
    if (any) try w.writeAll("</cols>");
    try w.writeAll("<sheetData>");
}

/// A number as XML Schema's double; `v` is finite.
fn writeFloat(w: *Io.Writer, v: f64) Io.Writer.Error!void {
    const a = @abs(v);
    if (a != 0 and (a >= 1e21 or a < 1e-7)) return w.print("{e}", .{v});
    return w.print("{d}", .{v});
}

/// Whether byte `i` of an address is percent-encoded. `fragment`: a `#` stands
/// before it, and a URI has one at most.
fn needsEncoding(url: []const u8, i: usize, fragment: bool) bool {
    return switch (url[i]) {
        '%' => url.len - i < 3 or !std.ascii.isHex(url[i + 1]) or !std.ascii.isHex(url[i + 2]),
        '#' => fragment,
        ' ', '"', '<', '>', '[', ']', '^', '`', '{', '|', '}', '\\' => true,
        else => false,
    };
}

/// An address as a relationship target: what a URL cannot hold is
/// percent-encoded, existing escapes stay.
fn writeUrl(w: *Io.Writer, url: []const u8) Io.Writer.Error!void {
    var fragment = false;
    for (url, 0..) |c, i| {
        if (needsEncoding(url, i, fragment)) {
            try w.print("%{X:0>2}", .{c});
        } else try text.writeXml(w, url[i..][0..1]);
        if (c == '#') fragment = true;
    }
}

fn urlLength(url: []const u8) usize {
    var n = url.len;
    var fragment = false;
    for (url, 0..) |c, i| {
        if (needsEncoding(url, i, fragment)) n += 2;
        if (c == '#') fragment = true;
    }
    return n;
}

pub const Sheet = struct {
    wb: *Writer,
    out: *Io.Writer,
    max_outline: u3,
    /// The row being built; reused, so it is as large as the largest row.
    scratch: Io.Writer.Allocating,
    links: std.ArrayList(Link),
    urls: std.heap.ArenaAllocator,
    filter: ?Range = null,
    report: SheetReport = .{},

    fn release(s: *Sheet) void {
        s.scratch.deinit();
        s.links.deinit(s.wb.gpa);
        s.urls.deinit();
    }

    fn flushScratch(s: *Sheet) Io.Writer.Error!void {
        try s.out.writeAll(s.scratch.written());
        s.scratch.clearRetainingCapacity();
    }

    fn check(s: *const Sheet, c: Cell) RowError!void {
        if (@backingInt(c.style) >= s.wb.styles.asked.count()) return error.BadStyle;
        if (c.formula) |f| {
            if (f.len == 0 or f[0] == '=' or !text.isPlain(f) or text.hasEscape(f)) return error.BadFormula;
            if (text.utf16Units(f) > cell.max_formula) return error.BadFormula;
            if (c.value == .link) return error.BadFormula;
        }
        switch (c.value) {
            .empty, .boolean => {},
            .text => |t| if (!std.unicode.utf8ValidateSlice(t)) return error.InvalidUtf8,
            .number => |n| _ = try cell.classifyNumber(n),
            .float => |v| if (!std.math.isFinite(v)) return error.NotFinite,
            .date => |d| _ = try cell.serialFromDate(d),
            .time => |t| _ = try cell.fractionFromTime(t),
            .datetime => |d| _ = try cell.serialFromDateTime(d),
            .link => |l| {
                if (!std.unicode.utf8ValidateSlice(l.text)) return error.InvalidUtf8;
                if (!text.isPlain(l.url)) return error.BadUrl;
            },
            .err => |e| if (e.len < 2 or e[0] != '#' or e[e.len - 1] == ' ' or e.len > 255 or !text.isPlain(e)) return error.BadErrorValue,
        }
    }

    /// Add the next row, cells from column A. A refused row (`RowError`) writes
    /// nothing and leaves the sheet as it was. Any other error, `TooManyStyles`
    /// for one cell format too many among them, leaves the writer `Broken`.
    pub fn row(s: *Sheet, cells: []const Cell, o: RowOptions) !void {
        try s.wb.usable();
        if (!s.wb.open) return error.SheetClosed;
        if (s.report.rows >= cell.max_rows) return error.TooManyRows;
        if (cells.len > cell.max_columns) return error.TooManyColumns;
        if (o.outline > s.max_outline) return error.BadOutline;
        for (cells) |c| try s.check(c);

        errdefer s.wb.broken = true;
        const w = &s.scratch.writer;
        const r = s.report.rows;
        try w.print("<row r=\"{d}\"", .{r + 1});
        if (o.outline != 0) try w.print(" outlineLevel=\"{d}\"", .{o.outline});
        try w.writeByte('>');
        for (cells, 0..) |c, col| try s.writeCell(c, r, @intCast(col));
        try w.writeAll("</row>");
        try s.flushScratch();
        s.report.rows += 1;
    }

    fn open(s: *Sheet, ref: []const u8, xf: u16, kind: []const u8) Io.Writer.Error!void {
        const w = &s.scratch.writer;
        try w.print("<c r=\"{s}\"", .{ref});
        if (xf != 0) try w.print(" s=\"{d}\"", .{xf});
        if (kind.len != 0) try w.print(" t=\"{s}\"", .{kind});
    }

    fn writeFormula(s: *Sheet, formula: ?[]const u8) Io.Writer.Error!void {
        const f = formula orelse return;
        const w = &s.scratch.writer;
        try w.writeAll("<f>");
        try text.writeXml(w, f);
        try w.writeAll("</f>");
    }

    /// A text cell, or a formula's text value.
    fn writeText(s: *Sheet, c: Cell, ref: []const u8, value: []const u8, link: bool) !void {
        const gpa = s.wb.gpa;
        const w = &s.scratch.writer;
        const t = text.clip(value, text.max_cell_units);
        if (t.len != value.len) s.report.cut_texts += 1;
        const xf = try s.wb.styles.resolve(gpa, c.style, .{
            .link = link,
            .wrap = std.mem.findScalar(u8, t, '\n') != null,
            .quote = !link and c.formula == null and csvsafe.needsGuardSep(t, ','),
        });
        if (c.formula != null) {
            try s.open(ref, xf, "str");
            try w.writeByte('>');
            try s.writeFormula(c.formula);
            try w.writeAll("<v>");
            try text.writeString(w, t);
            try w.writeAll("</v></c>");
            return;
        }
        try s.open(ref, xf, "inlineStr");
        try w.writeAll(if (text.needsPreserve(t)) "><is><t xml:space=\"preserve\">" else "><is><t>");
        try text.writeString(w, t);
        try w.writeAll("</t></is></c>");
    }

    /// A cell whose stored value is a number (or a boolean, or nothing yet).
    fn writeStored(s: *Sheet, c: Cell, ref: []const u8, temporal: styles.Temporal, kind: []const u8, value: ?Stored) !void {
        const xf = try s.wb.styles.resolve(s.wb.gpa, c.style, .{ .temporal = temporal });
        const w = &s.scratch.writer;
        try s.open(ref, xf, kind);
        try w.writeByte('>');
        try s.writeFormula(c.formula);
        if (value) |v| {
            try w.writeAll("<v>");
            switch (v) {
                .digits => |d| try w.writeAll(d),
                .float => |f| try writeFloat(w, f),
                .text => |t| try text.writeXml(w, t),
            }
            try w.writeAll("</v>");
        }
        try w.writeAll("</c>");
    }

    const Stored = union(enum) { digits: []const u8, float: f64, text: []const u8 };

    fn writeCell(s: *Sheet, c: Cell, r: u32, col: u32) !void {
        var buf: [cell.cell_name_len]u8 = undefined;
        const ref = cell.cellName(&buf, r, col);
        switch (c.value) {
            .empty => {
                if (c.formula != null) {
                    s.wb.uncached_formula = true;
                    return s.writeStored(c, ref, .none, "", null);
                }
                const xf = try s.wb.styles.resolve(s.wb.gpa, c.style, .{});
                if (xf == 0) return;
                try s.open(ref, xf, "");
                try s.scratch.writer.writeAll("/>");
            },
            .text => |t| try s.writeText(c, ref, t, false),
            .number => |n| {
                if (cell.classifyNumber(n) catch unreachable == .text) {
                    s.report.numbers_as_text += 1;
                    return s.writeText(c, ref, n, false);
                }
                try s.writeStored(c, ref, .none, "", .{ .digits = n });
            },
            .float => |v| {
                if (!cell.holds(v)) {
                    var digits: [32]u8 = undefined;
                    s.report.numbers_as_text += 1;
                    return s.writeText(c, ref, std.mem.print(&digits, "{e}", .{v}) catch unreachable, false);
                }
                try s.writeStored(c, ref, .none, "", .{ .float = v });
            },
            .boolean => |v| try s.writeStored(c, ref, .none, "b", .{ .digits = if (v) "1" else "0" }),
            .err => |e| try s.writeStored(c, ref, .none, "e", .{ .text = e }),
            .date => |d| {
                const n = cell.serialFromDate(d) catch unreachable;
                try s.writeStored(c, ref, .date, "", .{ .float = @floatFromInt(n) });
            },
            .time => |t| {
                const f = cell.fractionFromTime(t) catch unreachable;
                try s.writeStored(c, ref, .time, "", .{ .float = f });
            },
            .datetime => |d| {
                try s.writeStored(c, ref, .datetime, "", .{ .float = cell.serialFromDateTime(d) catch unreachable });
            },
            .link => |l| {
                const fits = l.url.len != 0 and urlLength(l.url) <= cell.max_url and s.links.items.len < cell.max_links;
                if (fits) {
                    const url = try s.urls.allocator().dupe(u8, l.url);
                    try s.links.append(s.wb.gpa, .{ .row = r, .col = col, .url = url });
                } else s.report.links_dropped += 1;
                try s.writeText(c, ref, l.text, fits);
            },
        }
    }

    /// Filter buttons over `range`, whose first row is the header. It may reach
    /// rows not yet written. One per sheet; a second call replaces it.
    pub fn autofilter(s: *Sheet, range: Range) error{ SheetClosed, TooManyRows, TooManyColumns, BadRange }!void {
        if (!s.wb.open) return error.SheetClosed;
        if (range.last_row >= cell.max_rows) return error.TooManyRows;
        if (range.last_col >= cell.max_columns) return error.TooManyColumns;
        if (range.first_row > range.last_row or range.first_col > range.last_col) return error.BadRange;
        s.filter = range;
    }

    /// Close the sheet and say what was written otherwise than given. The
    /// sheet is gone after this: the next `addSheet` reuses its place.
    pub fn finish(s: *Sheet) !SheetReport {
        const wb = s.wb;
        try wb.usable();
        if (!wb.open) return error.SheetClosed;
        errdefer wb.broken = true;
        const w = &s.scratch.writer;
        try w.writeAll("</sheetData>");
        if (s.filter) |f| {
            var a: [cell.cell_name_len]u8 = undefined;
            var b: [cell.cell_name_len]u8 = undefined;
            try w.print("<autoFilter ref=\"{s}:{s}\"/>", .{
                cell.cellName(&a, f.first_row, f.first_col), cell.cellName(&b, f.last_row, f.last_col),
            });
        }
        if (s.links.items.len != 0) {
            try w.writeAll("<hyperlinks>");
            for (s.links.items, 1..) |l, n| {
                var buf: [cell.cell_name_len]u8 = undefined;
                try w.print("<hyperlink ref=\"{s}\" r:id=\"rId{d}\"/>", .{ cell.cellName(&buf, l.row, l.col), n });
                try s.flushScratch();
            }
            try w.writeAll("</hyperlinks>");
        }
        try w.writeAll("<pageMargins left=\"0.7\" right=\"0.7\" top=\"0.75\" bottom=\"0.75\" header=\"0.3\" footer=\"0.3\"/></worksheet>");
        try s.flushScratch();
        try wb.zip.endEntry();

        if (s.links.items.len != 0) {
            var path: [64]u8 = undefined;
            const part = try std.mem.print(&path, "xl/worksheets/_rels/sheet{d}.xml.rels", .{wb.sheets.items.len});
            const out = try wb.zip.beginEntry(part, .{ .level = wb.options.level });
            s.out = out;
            try w.writeAll(xml_head ++ "<Relationships xmlns=\"" ++ ns_rels ++ "\">");
            for (s.links.items, 1..) |l, n| {
                try w.print("<Relationship Id=\"rId{d}\" Type=\"" ++ ns_r ++ "/hyperlink\" Target=\"", .{n});
                try writeUrl(w, l.url);
                try w.writeAll("\" TargetMode=\"External\"/>");
                try s.flushScratch();
            }
            try w.writeAll("</Relationships>");
            try s.flushScratch();
            try wb.zip.endEntry();
        }

        wb.sheets.items[wb.sheets.items.len - 1].filter = s.filter;
        const report = s.report;
        s.release();
        wb.open = false;
        return report;
    }
};
