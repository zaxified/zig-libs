// SPDX-License-Identifier: MIT

//! The reader's fuzz harnesses, run by the driver in `fuzz_test.zig`.
//!
//! `xlsx-round`: a book of any cells, styles, links and sheets the writer takes,
//! read back and compared with what was given. `xlsx-parts`: a sound archive of
//! parts whose XML is made up, from nearly right to nonsense. `xlsx-zip`: a
//! sound workbook with some of its bytes changed. For the last two the reader
//! may refuse or read; what it gives must keep its promises.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const testkit = @import("testkit");
const xlsx = @import("root.zig");
const cell = @import("cell.zig");
const text = @import("text.zig");
const reader_test = @import("reader_test.zig");
const draw = @import("fuzz_test.zig").draw;
const hit = testkit.fuzz.driver.hit;

fn pick(comptime T: type, src: anytype, list: []const T) T {
    return list[src.index(list.len)];
}

fn chance(src: anytype, one_in: usize) bool {
    return src.index(one_in) == 0;
}

// ── round trip ───────────────────────────────────────────────────────────────

const formats = [_]xlsx.NumberFormat{
    .general,                         .general,                              .general,
    .{ .builtin = 0 },                .{ .builtin = 4 },                     .{ .builtin = 14 },
    .{ .builtin = 21 },               .{ .builtin = 22 },                    .{ .builtin = 46 },
    .{ .code = "#,##0.00\" days\"" }, .{ .code = "yyyy\\-mm\\-dd h:mm:ss" }, .{ .code = "General" },
};

const digits = [_][]const u8{
    "0",                    "-0",       "1",          "-1234.50",          "46023",        "46023.75", "0.1", "60",        "2958466", "999999999999999",
    "12345678901234567890", "1e5",      "2.5E-3",     "0.000000000000001", "1e300",        "1e400",    "NaN", "-Infinity", "007",     "0.30000000000000004",
    "3.14159265358979",     "1.000000", "-0.0000001", "123456.789012345",  "99999.999999", "1e-7",
};

const floats = [_]f64{ 0, -0.0, 1, 0.1, 0.1 + 0.2, 46023.7500001, 1e300, 1.7976931348623157e308, 5e-324, 1e-7, 1e21, -2.5, 60.5, 3e6, 1.0 / 3.0 };

const Given = struct { of: xlsx.Cell, style: xlsx.Style };

fn drawCell(comptime S: type, src: *S, buf: []u8, days: []const xlsx.Date) xlsx.Cell {
    const s = draw(S, src, buf);
    const d = pick(xlsx.Date, src, days);
    const ms = src.index(86_400_000);
    const t: xlsx.Time = if (chance(src, 12)) .{ .hour = 24 } else .{
        .hour = @intCast(ms / 3_600_000),
        .minute = @intCast(ms / 60_000 % 60),
        .second = @intCast(ms / 1000 % 60),
        .microsecond = @intCast(ms % 1000 * 1000),
    };
    return .{ .value = switch (src.index(11)) {
        0 => .empty,
        1, 2 => .{ .text = s },
        3 => .{ .number = pick([]const u8, src, &digits) },
        4 => .{ .float = pick(f64, src, &floats) },
        5 => .{ .boolean = chance(src, 2) },
        6 => .{ .date = d },
        7 => .{ .time = t },
        8 => .{ .datetime = .{ .date = d, .time = t } },
        9 => .{ .link = .{ .url = s, .text = s } },
        else => .{ .err = pick([]const u8, src, &.{ "#N/A", "#DIV/0!", "#<&>", "#é" }) },
    } };
}

pub fn roundTarget(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const days = [_]xlsx.Date{
        .{ .year = 2026, .month = 1, .day = 1 },   .{ .year = 1900, .month = 1, .day = 1 },   .{ .year = 1900, .month = 2, .day = 28 },
        .{ .year = 1900, .month = 3, .day = 1 },   .{ .year = 9999, .month = 12, .day = 31 }, .{ .year = 2024, .month = 2, .day = 29 },
        .{ .year = 1999, .month = 12, .day = 31 }, .{ .year = 1904, .month = 1, .day = 1 },
    };

    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var wb = try xlsx.Writer.init(gpa, &out.writer, .{ .level = .fastest });
    defer wb.deinit();
    var ids: [5]xlsx.StyleId = undefined;
    var given_styles: [5]xlsx.Style = undefined;
    for (&ids, &given_styles) |*id, *style| {
        style.* = .{
            .format = pick(xlsx.NumberFormat, src, &formats),
            .bold = chance(src, 3),
            .strike = chance(src, 5),
            .wrap = pick(?bool, src, &.{ null, true, false }),
            .indent = @intCast(src.index(4) * 80),
            .quote_prefix = pick(?bool, src, &.{ null, null, true, false }),
        };
        id.* = try wb.style(style.*);
    }

    const Sheet = struct { name: []const u8, rows: [][]Given, outline: []u3, filter: ?xlsx.Range, report: xlsx.SheetReport };
    var sheets: std.ArrayList(Sheet) = .empty;
    for (0..1 + src.index(3)) |n| {
        var name_buf: [xlsx.sheet_name_len]u8 = undefined;
        var text_buf: [160]u8 = undefined;
        const title = try arena.print("{d}{s}", .{ n, draw(S, src, &text_buf) });
        var sheet: Sheet = .{ .name = try arena.dupe(u8, xlsx.sheetName(&name_buf, title)), .rows = &.{}, .outline = &.{}, .filter = null, .report = undefined };
        const s = try wb.addSheet(sheet.name, .{ .max_outline = 7, .frozen_rows = @intCast(src.index(2)), .columns = &.{.{ .width_px = 90 }} });
        var rows: std.ArrayList([]Given) = .empty;
        var outline: std.ArrayList(u3) = .empty;
        for (0..src.index(5)) |_| {
            const given = try arena.alloc(Given, src.index(5));
            const cells = try arena.alloc(xlsx.Cell, given.len);
            for (given, cells) |*g, *c| {
                const buf = try arena.alloc(u8, 160);
                const style = src.index(6);
                c.* = drawCell(S, src, buf, &days);
                if (style != 5) c.style = ids[style];
                if (c.value != .link and chance(src, 5)) c.formula = pick([]const u8, src, &.{ "1+1", "A1&\"<é>\"", " A1 ", "IF(A1<2,3,\"_\")" });
                if (chance(src, 60)) {
                    // Longer than what any buffer here holds at once.
                    const long = try arena.alloc(u8, src.index(33_500));
                    @memset(long, 'x');
                    c.value = .{ .text = long };
                    hit("long");
                }
                g.* = .{ .of = c.*, .style = if (style == 5) .{} else given_styles[style] };
            }
            const level: u3 = @intCast(src.index(8));
            if (s.row(cells, .{ .outline = level })) {
                try rows.append(arena, given);
                try outline.append(arena, level);
            } else |e| switch (e) {
                // The last day has no 24:00; not every text is an address.
                error.DateOutOfRange, error.BadUrl => hit("refused"),
                else => return e,
            }
        }
        if (chance(src, 3)) {
            sheet.filter = .{ .first_row = 0, .last_row = @intCast(src.index(1_048_576)), .first_col = 1, .last_col = 1 + @as(u32, @intCast(src.index(16_383))) };
            try s.autofilter(sheet.filter.?);
        }
        sheet.report = try s.finish();
        sheet.rows = rows.items;
        sheet.outline = outline.items;
        try sheets.append(arena, sheet);
    }
    try wb.finish();

    var diag: xlsx.Diagnostics = .{};
    errdefer std.debug.print("{s} at {d}: {?t}\n", .{ diag.part(), diag.offset, diag.xml });
    const source: xlsx.MemorySource = .{ .bytes = out.written() };
    var book = try xlsx.Reader.init(gpa, source.source(), .{ .diagnostics = &diag });
    defer book.deinit();
    try testing.expectEqual(sheets.items.len, book.sheets.len);
    for (sheets.items, book.sheets, 0..) |want, info, i| {
        try testing.expectEqualStrings(want.name, info.name);
        try testing.expectEqual(xlsx.Visibility.visible, info.visibility);
        try testing.expectEqual(@as(?usize, i), book.findSheet(want.name));
        const s = try book.openSheet(i);
        defer s.close();
        errdefer diag = s.diagnostics;
        var links: std.ArrayList(struct { u32, u32, []const u8 }) = .empty;
        var as_text: u64 = 0;
        for (want.rows, want.outline, 0..) |given, level, r| {
            errdefer std.debug.print("sheet {d} row {d}\n", .{ i, r + 1 });
            const row = (try s.next()) orelse return error.MissingRow;
            try testing.expectEqual(r, row.index);
            try testing.expectEqual(level, row.outline);
            try testing.expect(!row.hidden);
            var at: usize = 0;
            for (given, 0..) |g, col| {
                errdefer std.debug.print("column {d}: {t}\n", .{ col + 1, g.of.value });
                const got = if (at < row.cells.len and row.cells[at].col == col) row.cells[at] else {
                    // Only a cell that has nothing is not there.
                    try testing.expect(g.of.value == .empty and g.of.formula == null);
                    continue;
                };
                at += 1;
                try expectCell(arena, g, got, &book, &as_text);
                if (g.of.value == .link and g.of.value.link.url.len != 0)
                    try links.append(arena, .{ @intCast(r), @intCast(col), g.of.value.link.url });
            }
            try testing.expectEqual(row.cells.len, at);
        }
        try testing.expectEqual(@as(?xlsx.Row, null), try s.next());
        try testing.expectEqual(want.report.numbers_as_text, as_text);
        try testing.expectEqual(want.filter, s.extras.filter);
        try testing.expectEqual(@as(u32, 0), s.extras.skipped);
        try testing.expectEqual(links.items.len, s.extras.links.len);
        for (links.items, s.extras.links) |l, got| {
            try testing.expectEqual(xlsx.Range{ .first_row = l[0], .last_row = l[0], .first_col = l[1], .last_col = l[1] }, got.range);
            try testing.expectEqualStrings("", got.location);
            try testing.expectEqualStrings(try unescape(arena, l[2]), try unescape(arena, got.url));
            hit("link");
        }
        hit("sheet");
    }
}

/// Percent escapes undone, what is none left alone.
fn unescape(arena: Allocator, url: []const u8) ![]u8 {
    const out = try arena.alloc(u8, url.len);
    var n: usize = 0;
    var i: usize = 0;
    while (i < url.len) : (n += 1) {
        if (url[i] == '%' and url.len - i >= 3 and std.ascii.isHex(url[i + 1]) and std.ascii.isHex(url[i + 2])) {
            out[n] = std.fmt.parseInt(u8, url[i + 1 ..][0..2], 16) catch unreachable;
            i += 3;
        } else {
            out[n] = url[i];
            i += 1;
        }
    }
    return out[0..n];
}

fn expectCell(arena: Allocator, given: Given, got: xlsx.ReadCell, book: *const xlsx.Reader, as_text: *u64) !void {
    if (given.of.formula) |f| {
        try testing.expectEqualStrings(f, got.formula.?.text);
        hit("formula");
    } else try testing.expectEqual(@as(?xlsx.Formula, null), got.formula);

    const style = book.style(got.style);
    try testing.expectEqual(given.style.bold, style.bold);
    try testing.expectEqual(given.style.strike, style.strike);
    try testing.expectEqual(given.style.indent, style.indent);
    if (given.style.wrap) |wrap| try testing.expectEqual(wrap, style.wrap.?);
    if (given.style.quote_prefix) |quote| try testing.expectEqual(quote, style.quote_prefix.?);
    const none = switch (given.style.format) {
        .general => true,
        .builtin => |n| n == 0,
        .code => false,
    };
    const own: u8 = switch (given.of.value) {
        .date => 14,
        .time => 21,
        .datetime => 22,
        else => 0,
    };
    // A code that says "General" is one of the caller's: no day is shown for it.
    if (none and own != 0) {
        try testing.expectEqual(own, style.format.builtin);
    } else if (none or (given.style.format == .code and std.mem.eql(u8, given.style.format.code, "General"))) {
        try testing.expectEqual(xlsx.NumberFormat.general, style.format);
    } else try testing.expectEqualDeep(given.style.format, style.format);

    const number: f64 = switch (given.of.value) {
        .empty => return testing.expectEqual(xlsx.Value.empty, got.value),
        .text => |t| return expectText(arena, t, got),
        .link => |l| return expectText(arena, l.text, got),
        .boolean => |b| return testing.expectEqual(b, got.value.boolean),
        .err => |e| return testing.expectEqualStrings(e, got.value.err),
        .number, .float => number: {
            const n = switch (given.of.value) {
                .number => |d| try std.fmt.parseFloat(f64, d),
                .float => |f| f,
                else => unreachable,
            };
            if (got.value != .text) break :number n;
            as_text.* += 1;
            hit("number as text");
            try testing.expect(!got.misfit);
            if (given.of.value == .number) return testing.expectEqualStrings(given.of.value.number, got.value.text);
            return testing.expectEqual(n, try std.fmt.parseFloat(f64, got.value.text));
        },
        .date => |d| @floatFromInt(try cell.serialFromDate(d)),
        .time => |t| try cell.fractionFromTime(t),
        .datetime => |d| try cell.serialFromDateTime(d),
    };
    try testing.expectEqual(number, got.number.?);
    if (given.of.value == .number) try testing.expectEqualStrings(given.of.value.number, got.raw);
    if (!none) return hit("own format");
    // Only a day that is none does not fit, and none was written.
    try testing.expect(!got.misfit);
    switch (given.of.value) {
        .number, .float => try testing.expectEqual(number, got.value.float),
        .date => |d| try testing.expectEqual(d, got.value.date),
        .time => |t| try testing.expectEqual(t, got.value.time),
        .datetime => |d| if (d.time.hour == 24) {
            try testing.expectEqual(xlsx.Time{ .hour = 0 }, got.value.datetime.time);
            hit("midnight");
        } else {
            try testing.expectEqual(d, got.value.datetime);
            hit("datetime");
        },
        else => unreachable,
    }
}

fn expectText(arena: Allocator, given: []const u8, got: xlsx.ReadCell) !void {
    const cut = text.clip(given, text.max_cell_units);
    if (cut.len != given.len) hit("cut");
    try testing.expectEqualStrings(try std.mem.replaceOwned(u8, arena, cut, "\r\n", "\n"), got.value.text);
    try testing.expect(!got.misfit);
    if (given.len != 0) hit("text");
}

// ── parts made up ────────────────────────────────────────────────────────────

const main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

/// What may stand in an element, and its attributes with their usual values.
const Element = struct {
    name: []const u8,
    children: []const u8 = "",
    attributes: []const [2][]const u8 = &.{},
    text: []const []const u8 = &.{},
};

const refs = "A1 B1 C1 A2 B7 AA3 XFD1 $C$3";
const ranges = "A1 A1:B2 C3:A1 $B$2:$C$9 A1:XFD1048576";
const elements = [_]Element{
    .{ .name = "worksheet", .children = "sheetPr dimension cols sheetData sheetData sheetData mergeCells hyperlinks autoFilter" },
    .{ .name = "cols", .children = "col col col" },
    .{ .name = "col", .attributes = &.{ .{ "min", "0 1 2 3 16384 99999999999 -1" }, .{ "max", "0 1 3 16384 16385 4294967295 x" }, .{ "hidden", "1 0 true maybe" } } },
    .{ .name = "sheetData", .children = "row row row row" },
    .{ .name = "row", .children = "c c c c c", .attributes = &.{ .{ "r", "1 2 3 3 7 100" }, .{ "hidden", "1 0 true" }, .{ "outlineLevel", "0 1 7 8" } } },
    .{ .name = "c", .children = "v v v f is", .attributes = &.{ .{ "r", refs }, .{ "s", "0 1 2 3 4" }, .{ "t", "s str b n e d inlineStr" } } },
    .{ .name = "v", .text = &.{ "0", "1", "2", "1.5", "46023.75", "-1", "60", "1e300", "true", "#N/A", "2026-01-31T10:20:30", "2026-01-31", "text", " 1 ", "_x0041_", "_xD83D__xDE00_" } },
    .{ .name = "f", .attributes = &.{ .{ "t", "shared array normal" }, .{ "si", "0 1" }, .{ "ref", ranges } }, .text = &.{ "SUM(A1:A2)", "A1&amp;B1", "1" } },
    .{ .name = "is", .children = "t r r rPh" },
    .{ .name = "si", .children = "t r r rPh" },
    .{ .name = "r", .children = "rPr t t" },
    .{ .name = "rPh", .children = "t" },
    .{ .name = "t", .attributes = &.{.{ "xml:space", "preserve default" }}, .text = &.{ "text", " a ", "_x000D_", "_x005F_x0041_", "é", "&lt;&#x1F600;", "<![CDATA[ x ]]>" } },
    .{ .name = "sst", .children = "si si si si" },
    .{ .name = "dimension", .attributes = &.{.{ "ref", ranges }} },
    .{ .name = "autoFilter", .attributes = &.{.{ "ref", ranges }} },
    .{ .name = "mergeCells", .children = "mergeCell mergeCell mergeCell" },
    .{ .name = "mergeCell", .attributes = &.{.{ "ref", ranges }} },
    .{ .name = "hyperlinks", .children = "hyperlink hyperlink" },
    .{ .name = "hyperlink", .attributes = &.{ .{ "ref", ranges }, .{ "r:id", "a b c" }, .{ "location", "S!A1" } } },
    .{ .name = "workbook", .children = "workbookPr sheets sheets" },
    .{ .name = "workbookPr", .attributes = &.{.{ "date1904", "1 0 true false" }} },
    .{ .name = "sheets", .children = "sheet sheet sheet" },
    .{ .name = "sheet", .attributes = &.{ .{ "name", "S One S" }, .{ "r:id", "a a b" }, .{ "state", "visible hidden veryHidden" } } },
    .{ .name = "styleSheet", .children = "numFmts fonts cellXfs cellXfs" },
    .{ .name = "numFmts", .children = "numFmt numFmt" },
    .{ .name = "numFmt", .attributes = &.{ .{ "numFmtId", "164 165 14 0" }, .{ "formatCode", "yyyy h:mm [h]:mm 0.00 General [Red]0 &quot;d&quot;" } } },
    .{ .name = "fonts", .children = "font font" },
    .{ .name = "font", .children = "b strike" },
    .{ .name = "b", .attributes = &.{.{ "val", "0 1" }} },
    .{ .name = "strike" },
    .{ .name = "rPr", .children = "b" },
    .{ .name = "cellXfs", .children = "xf xf xf xf" },
    .{ .name = "xf", .children = "alignment", .attributes = &.{ .{ "numFmtId", "0 14 21 22 46 164 165" }, .{ "fontId", "0 1" }, .{ "quotePrefix", "1" } } },
    .{ .name = "alignment", .attributes = &.{ .{ "wrapText", "1" }, .{ "indent", "1 250" } } },
    .{ .name = "Relationships", .children = "Relationship Relationship Relationship" },
    .{ .name = "Relationship", .attributes = &.{
        .{ "Id", "a b c" },
        .{ "Type", "x/worksheet x/worksheet x/styles x/sharedStrings x/hyperlink x/officeDocument x/chartsheet" },
        .{ "Target", "sheet.xml sheet.xml /sheet.xml styles.xml strings.xml workbook.xml ../sheet.xml missing.xml" },
        .{ "TargetMode", "External Internal" },
    } },
    .{ .name = "sheetPr" },
};

const odd_values = [_][]const u8{ "", " ", "-1", "99999999999999999999", "4294967295", "4294967296", "XFE1", "A1048577", "AAAAAAAAAA1", "A0", "1A", "A", "7", ":", "A1:", "é", "&amp;", "NaN", "0x1", "1.5", "a:b" };
const odd_text = [_][]const u8{ "", " ", "&bad;", "]]>", "<!-- -->", "<?pi?>", "<x/>", "<x:y/>", "&#0;", "\x01", "\xff", "<", "&", "0.", "1e", "1e999", "-", "99999999999999999999999", "24:00", "2026-02-30", "2026-01-01T25:00", "_x", "_xD800_" };

const Maker = struct {
    w: *std.Io.Writer,
    /// One element in how many is not as it should be; 0 is none.
    odd: usize,
    budget: usize = 120,

    fn strange(m: *Maker, src: anytype) bool {
        return m.odd != 0 and chance(src, m.odd);
    }

    fn make(m: *Maker, src: anytype, name: []const u8, depth: usize) anyerror!void {
        if (m.budget == 0) return;
        m.budget -= 1;
        const e = for (&elements) |*e| {
            if (std.mem.eql(u8, e.name, name)) break e;
        } else unreachable;
        const w = m.w;
        try w.print("<{s}", .{name});
        if (depth == 0) try w.writeAll(" xmlns=\"" ++ main_ns ++ "\" xmlns:r=\"" ++ r_ns ++ "\"");
        for (e.attributes) |a| {
            if (chance(src, 4)) continue;
            const value = if (m.strange(src)) pick([]const u8, src, &odd_values) else word(src, a[1]);
            try w.print(" {s}=\"{s}\"", .{ a[0], value });
        }
        if (m.strange(src)) try w.writeAll(pick([]const u8, src, &.{ " r=\"A1\" r=\"A1\"", " x:y=\"\"", " a=b", " xmlns=\"\"", "/", "<" }));
        try w.writeByte('>');
        if (e.text.len != 0) try w.writeAll(pick([]const u8, src, e.text));
        if (e.children.len != 0 and depth < 12) {
            for (0..src.index(6)) |_| {
                if (m.strange(src)) {
                    if (chance(src, 2)) try w.writeAll(pick([]const u8, src, &odd_text)) else try m.make(src, elements[src.index(elements.len)].name, depth + 1);
                } else try m.make(src, word(src, e.children), depth + 1);
            }
        }
        if (m.strange(src)) {
            try w.writeAll(pick([]const u8, src, &.{ "", "</x>", "</", "</c></c>" }));
        } else try w.print("</{s}>", .{name});
    }
};

fn word(src: anytype, list: []const u8) []const u8 {
    var it = std.mem.splitScalar(u8, list, ' ');
    for (0..src.index(1 + std.mem.countScalar(u8, list, ' '))) |_| _ = it.next();
    return it.next().?;
}

const sound_rels = "<Relationships><Relationship Id=\"a\" Type=\"x/worksheet\" Target=\"sheet.xml\"/><Relationship Id=\"b\" Type=\"x/styles\" Target=\"styles.xml\"/>" ++
    "<Relationship Id=\"c\" Type=\"x/sharedStrings\" Target=\"strings.xml\"/><Relationship Id=\"w\" Type=\"x/officeDocument\" Target=\"workbook.xml\"/></Relationships>";
const sound_book = "<workbook xmlns:r=\"" ++ r_ns ++ "\"><sheets><sheet name=\"S\" r:id=\"a\"/></sheets></workbook>";

pub fn partsTarget(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const odd = pick(usize, src, &.{ 0, 0, 200, 40, 10 });
    const specs = [_]struct { []const u8, []const u8, []const u8, usize }{
        .{ "_rels/.rels", "Relationships", sound_rels, 40 },
        .{ "_rels/workbook.xml.rels", "Relationships", sound_rels, 12 },
        .{ "workbook.xml", "workbook", sound_book, 6 },
        .{ "sheet.xml", "worksheet", "", 1 },
        .{ "styles.xml", "styleSheet", "<styleSheet><cellXfs><xf/><xf numFmtId=\"14\"/><xf numFmtId=\"22\"/></cellXfs></styleSheet>", 2 },
        .{ "strings.xml", "sst", "<sst><si><t>a</t></si><si><t>b</t></si><si/></sst>", 2 },
        .{ "_rels/sheet.xml.rels", "Relationships", sound_rels, 4 },
    };
    var made: [specs.len]std.Io.Writer.Allocating = undefined;
    for (&made) |*m| m.* = .init(gpa);
    defer for (&made) |*m| m.deinit();
    var files: [specs.len]reader_test.File = undefined;
    for (specs, &files, &made) |spec, *file, *m| {
        file.* = .{ spec[0], spec[2] };
        if (!chance(src, spec[3])) continue;
        var maker: Maker = .{ .w = &m.writer, .odd = odd };
        try maker.make(src, spec[1], 0);
        file[1] = m.written();
        // Cut anywhere.
        if (odd != 0 and chance(src, 12)) file[1] = file[1][0..src.index(file[1].len + 1)];
    }
    const file = try reader_test.pack(gpa, &files);
    defer gpa.free(file);
    try readAll(gpa, src, file, 64);
}

/// Read all there is, and hold the reader to its word. It may take
/// `bytes_for_each` byte of the file.
fn readAll(gpa: Allocator, src: anytype, file: []const u8, bytes_for_each: usize) !void {
    var options: xlsx.ReadOptions = .{ .time_unit = pick(xlsx.TimeUnit, src, &.{ .second, .millisecond, .microsecond }) };
    options.shift_shared_formulas = chance(src, 2);
    if (chance(src, 6)) options.max_shared_formula_bytes = src.index(200);
    if (chance(src, 6)) {
        options.max_text = src.index(12);
        options.max_row_bytes = src.index(40);
        options.max_columns = @intCast(src.index(5));
        options.max_rows = @intCast(src.index(8));
        options.max_strings = src.index(6);
        options.max_styles = @intCast(src.index(6));
        options.max_merged = src.index(3);
        options.max_links = src.index(3);
    }
    var counting: reader_test.Counting = .{ .child = gpa };
    var diag: xlsx.Diagnostics = .{};
    options.diagnostics = &diag;
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = xlsx.Reader.init(counting.allocator(), source.source(), options) catch |e| return refused(e, &diag, "book refused");
    defer book.deinit();
    for (book.sheets, 0..) |info, i| {
        const s = book.openSheet(i) catch |e| {
            try refused(e, &diag, "sheet refused");
            continue;
        };
        defer s.close();
        try testing.expectEqual(xlsx.SheetKind.worksheet, info.kind);
        for ([_]u32{ 0, 1, 16383, 16384, std.math.maxInt(u32) }) |col| {
            if (s.columnHidden(col)) hit("hidden column");
        }
        var position = s.position();
        // Sometimes leave it before the end, or pass over the rest.
        var left = if (chance(src, 8)) src.index(4) else std.math.maxInt(usize);
        while (left != 0) : (left -= 1) {
            const row = s.next() catch |e| {
                try testing.expectError(e, s.next());
                try refused(e, &s.diagnostics, "rows refused");
                break;
            } orelse {
                try expectExtras(s, options);
                hit("read to the end");
                break;
            };
            hit("row");
            try testing.expect(row.index < options.max_rows);
            try testing.expect(row.cells.len <= options.max_columns);
            for (row.cells, 0..) |c, n| {
                try testing.expect(c.col < options.max_columns);
                if (n != 0) try testing.expect(row.cells[n - 1].col < c.col);
                try expectSound(&book, c, options);
            }
            try testing.expect(s.position() >= position and s.position() <= s.size);
            position = s.position();
        } else if (chance(src, 2)) if (s.finish()) try expectExtras(s, options) else |e| try refused(e, &s.diagnostics, "rows refused");
    }
    // A reader has some 100 KiB of buffers, and up to three small sheets are open.
    try testing.expect(counting.peak < (512 << 10) + bytes_for_each * file.len);
}

fn refused(e: anyerror, diag: *const xlsx.Diagnostics, comptime label: []const u8) !void {
    // The place has a name, whatever the file says.
    var name: [xlsx.cell_name_len]u8 = undefined;
    _ = xlsx.cellName(&name, diag.row orelse 0, diag.column orelse 0);
    switch (e) {
        error.LimitExceeded => {
            try testing.expect(diag.limit != null);
            hit("limit");
        },
        error.MalformedPart => {
            try testing.expect(diag.part().len != 0);
            if (diag.xml != null) hit("not XML") else hit("wrong value");
        },
        // The memory is there and the source does not fail.
        error.OutOfMemory, error.ReadFailed => return e,
        else => {},
    }
    hit(label);
}

fn expectExtras(s: *const xlsx.SheetReader, options: xlsx.ReadOptions) !void {
    try testing.expect(s.extras.merged.len <= options.max_merged);
    try testing.expect(s.extras.links.len <= options.max_links);
    for (s.extras.merged) |r| try expectRange(r);
    for (s.extras.links) |l| {
        try expectRange(l.range);
        try testing.expect(l.url.len != 0 or l.location.len != 0);
        hit("read link");
    }
    if (s.extras.filter) |r| try expectRange(r);
    if (s.extras.merged.len != 0) hit("merged");
}

fn expectRange(r: xlsx.Range) !void {
    try testing.expect(r.first_row <= r.last_row and r.last_row < 1_048_576);
    try testing.expect(r.first_col <= r.last_col and r.last_col < 16_384);
}

fn expectSound(book: *const xlsx.Reader, c: xlsx.ReadCell, options: xlsx.ReadOptions) !void {
    _ = book.style(c.style);
    _ = book.formatCode(c.style);
    if (c.formula) |f| {
        try testing.expect(std.unicode.utf8ValidateSlice(f.text));
        try testing.expect(f.text.len <= options.max_text);
        if (f.range) |r| try expectRange(r);
    }
    if (c.number) |n| try testing.expect(std.math.isFinite(n));
    try testing.expect(std.unicode.utf8ValidateSlice(c.raw));
    if (c.misfit) {
        try testing.expect(c.value == .text or (c.value == .float and c.shows != .number));
        hit("misfit");
    }
    switch (c.value) {
        .text => |t| {
            try testing.expect(std.unicode.utf8ValidateSlice(t));
            try testing.expect(t.len <= options.max_text);
        },
        .number, .link => return error.NeverGiven,
        .float => |f| try testing.expectEqual(c.number.?, f),
        .date => |d| {
            try expectDate(d);
            hit("date");
        },
        .time => |t| try expectTime(t, options.time_unit),
        .datetime => |d| {
            try expectDate(d.date);
            try expectTime(d.time, options.time_unit);
            hit("date with time");
        },
        .err => |e| {
            try testing.expect(e.len != 0);
            hit("error value");
        },
        .empty, .boolean => {},
    }
}

fn expectDate(d: xlsx.Date) !void {
    // A day in ISO 8601 may be before the first one a number names.
    try testing.expect(d.year >= 0 and d.year <= 9999);
    if (d.year >= 1900) _ = try cell.serialFromDate(d);
}

fn expectTime(t: xlsx.Time, unit: xlsx.TimeUnit) !void {
    _ = try cell.fractionFromTime(t);
    switch (unit) {
        .second => try testing.expectEqual(@as(u32, 0), t.microsecond),
        .millisecond => try testing.expectEqual(@as(u32, 0), t.microsecond % 1000),
        .microsecond => {},
    }
}

// ── archives changed ─────────────────────────────────────────────────────────

pub fn zipTarget(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const sound = try reader_test.pack(gpa, &reader_test.all_parts);
    defer gpa.free(sound);
    var file: std.ArrayList(u8) = .empty;
    defer file.deinit(gpa);
    try file.appendSlice(gpa, sound);
    for (0..src.index(4)) |_| {
        const len = file.items.len;
        if (len == 0) break;
        // The directory at the end is where most is decided.
        const at = if (chance(src, 2)) len - 1 - src.index(@min(len, 700)) else src.index(len);
        switch (src.index(6)) {
            0, 1 => file.items[at] = @truncate(src.index(256)),
            2 => file.items[at] ^= @as(u8, 1) << @intCast(src.index(8)),
            3 => {
                const n = @min(pick(usize, src, &.{ 2, 4, 8 }), len - at);
                @memset(file.items[at..][0..n], pick(u8, src, &.{ 0, 0xff, 0x7f, 1 }));
            },
            4 => file.items.len = at,
            else => {
                const from = src.index(len);
                const n = @min(1 + src.index(64), len - from, len - at);
                @memmove(file.items[at..][0..n], file.items[from..][0..n]);
            },
        }
    }
    // Deflate that was changed can become one tag or one text, 1032 bytes of it
    // for each byte of the file, in a buffer that grows by copying.
    try readAll(gpa, src, file.items, 4 * 1032);
}

// `Smith` answers a ranged draw with its minimum outside `--fuzz`, so the
// choices are read from one slice instead.
fn scripted(comptime target: anytype, smith: *testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try target(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

fn fuzzRound(_: void, smith: *testing.Smith) !void {
    try scripted(roundTarget, smith);
}

fn fuzzParts(_: void, smith: *testing.Smith) !void {
    try scripted(partsTarget, smith);
}

fn fuzzZip(_: void, smith: *testing.Smith) !void {
    try scripted(zipTarget, smith);
}

test "fuzz: round trip" {
    try testing.fuzz({}, fuzzRound, .{});
}

test "fuzz: parts" {
    try testing.fuzz({}, fuzzParts, .{});
}

test "fuzz: zip" {
    try testing.fuzz({}, fuzzZip, .{});
}

test "the reader's fuzz harnesses: a fixed set of seeds" {
    for (0..600) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        errdefer std.debug.print("seed {d}\n", .{seed});
        inline for (.{ roundTarget, partsTarget, zipTarget }) |target| {
            var rng: testkit.fuzz.Rng = .{ .r = prng.random() };
            try target(testkit.fuzz.Rng, &rng, testing.allocator);
        }
    }
    testkit.fuzz.driver.resetReach();
}
