// SPDX-License-Identifier: MIT
// Several parts are shortened from the workbooks calamine tests with (MIT,
// commit b42945c9723513867e1242ab371db36a312ea0cf, tests/); see ../NOTICE.

//! Packages made here, good and bad, and what the reader makes of them.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const zipstream = @import("zipstream");
const xlsx = @import("root.zig");

pub const File = struct { []const u8, []const u8 };

/// A zip archive of these files, the caller's to free.
pub fn pack(gpa: Allocator, files: []const File) ![]u8 {
    return packAs(gpa, files, .deflate);
}

fn packAs(gpa: Allocator, files: []const File, method: zipstream.WriteMethod) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zip: zipstream.ArchiveWriter = .init(gpa, &out.writer);
    defer zip.deinit();
    for (files) |f| try zip.addEntry(f[0], f[1], .{ .method = method });
    try zip.finish();
    return out.toOwnedSlice();
}

const main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const rels_ns = "http://schemas.openxmlformats.org/package/2006/relationships";

pub const package_rels: File = .{ "_rels/.rels", "<Relationships xmlns=\"" ++ rels_ns ++ "\"><Relationship Id=\"rId1\" Type=\"" ++ r_ns ++
    "/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>" };
const workbook_rels: File = .{ "xl/_rels/workbook.xml.rels", "<Relationships xmlns=\"" ++ rels_ns ++ "\">" ++
    "<Relationship Id=\"rId1\" Type=\"" ++ r_ns ++ "/worksheet\" Target=\"worksheets/sheet1.xml\"/>" ++
    "<Relationship Id=\"rId2\" Type=\"" ++ r_ns ++ "/sharedStrings\" Target=\"sharedStrings.xml\"/>" ++
    "<Relationship Id=\"rId3\" Type=\"" ++ r_ns ++ "/styles\" Target=\"styles.xml\"/></Relationships>" };
const workbook: File = .{ "xl/workbook.xml", "<workbook xmlns=\"" ++ main_ns ++ "\" xmlns:r=\"" ++ r_ns ++
    "\"><sheets><sheet name=\"S\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>" };
const workbook_1904: File = .{ "xl/workbook.xml", "<workbook xmlns=\"" ++ main_ns ++ "\" xmlns:r=\"" ++ r_ns ++
    "\"><workbookPr date1904=\"true\"/><sheets><sheet name=\"S\" sheetId=\"1\" r:id=\"rId1\"/></sheets>" ++
    "<extLst><ext><x15:workbookPr xmlns:x15=\"urn:x\" chartTrackingRefBase=\"1\"/></ext></extLst></workbook>" };

fn strings(comptime items: []const u8) File {
    return .{ "xl/sharedStrings.xml", "<sst xmlns=\"" ++ main_ns ++ "\">" ++ items ++ "</sst>" };
}

/// Formats 1 to n under these numbers; 164 and on are `codes`.
fn formats(comptime ids: []const u16, comptime codes: []const []const u8) File {
    comptime var xml: []const u8 = "<styleSheet xmlns=\"" ++ main_ns ++ "\"><numFmts>";
    inline for (codes, 164..) |code, id| xml = xml ++ std.fmt.comptimePrint("<numFmt numFmtId=\"{d}\" formatCode=\"{s}\"/>", .{ id, code });
    xml = xml ++ "</numFmts><cellStyleXfs><xf numFmtId=\"14\"/></cellStyleXfs><cellXfs><xf/>";
    inline for (ids) |id| xml = xml ++ std.fmt.comptimePrint("<xf numFmtId=\"{d}\"/>", .{id});
    return .{ "xl/styles.xml", xml ++ "</cellXfs></styleSheet>" };
}

fn sheet(comptime rows: []const u8) File {
    return sheetWith(rows, "");
}

fn sheetWith(comptime rows: []const u8, comptime tail: []const u8) File {
    return .{ "xl/worksheets/sheet1.xml", "<worksheet xmlns=\"" ++ main_ns ++ "\" xmlns:r=\"" ++ r_ns ++
        "\"><dimension ref=\"A1:C9\"/><sheetViews><sheetView/></sheetViews><sheetData>" ++ rows ++ "</sheetData>" ++ tail ++ "</worksheet>" };
}

fn printTime(w: *std.Io.Writer, t: xlsx.Time) !void {
    try w.print("{d:0>2}:{d:0>2}:{d:0>2}", .{ t.hour, t.minute, t.second });
    if (t.microsecond != 0) try w.print(".{d:0>6}", .{t.microsecond});
}

fn printDate(w: *std.Io.Writer, d: xlsx.Date) !void {
    try w.print("{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(d.year)), d.month, d.day });
}

/// One cell as text: `B="x"`, a number bare, `?` behind a misfit, the formula in
/// braces.
pub fn printCell(w: *std.Io.Writer, c: xlsx.ReadCell) !void {
    var buf: [xlsx.cell_name_len]u8 = undefined;
    const name = xlsx.cellName(&buf, 0, c.col);
    try w.print("{s}=", .{name[0 .. name.len - 1]});
    switch (c.value) {
        .empty => try w.writeByte('-'),
        .text => |t| try w.print("\"{s}\"", .{t}),
        .float => |v| try w.print("{d}", .{v}),
        .boolean => |b| try w.print("{}", .{b}),
        .date => |d| try printDate(w, d),
        .time => |t| try printTime(w, t),
        .datetime => |d| {
            try printDate(w, d.date);
            try w.writeByte('T');
            try printTime(w, d.time);
        },
        .err => |e| try w.writeAll(e),
        .number, .link => unreachable,
    }
    if (c.misfit) try w.writeByte('?');
    if (c.formula) |f| {
        try w.print("{{{s}", .{f.text});
        if (f.shared) |n| try w.print("#{d}", .{n});
        if (f.range) |r| try w.print("@{s}", .{xlsx.cellName(&buf, r.last_row, r.last_col)});
        try w.writeByte('}');
    }
}

fn printRow(w: *std.Io.Writer, row: xlsx.Row) !void {
    try w.print("{d}:", .{row.index + 1});
    if (row.hidden) try w.writeAll(" hidden");
    if (row.outline != 0) try w.print(" >{d}", .{row.outline});
    for (row.cells) |c| {
        try w.writeByte(' ');
        try printCell(w, c);
    }
    try w.writeByte('\n');
}

/// The first sheet as text, a line for a row: `3: A="x" C=1.5`.
fn dump(gpa: Allocator, file: []const u8, options: xlsx.ReadOptions) ![]u8 {
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(gpa, source.source(), options);
    defer book.deinit();
    const s = try book.openSheet(0);
    defer s.close();
    errdefer if (options.diagnostics) |d| {
        d.* = s.diagnostics;
    };
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    while (s.next() catch |e| {
        // An error is final.
        try testing.expectError(e, s.next());
        try testing.expectError(e, s.finish());
        try testing.expectEqual(s.size, s.position());
        return e;
    }) |row| {
        printRow(&out.writer, row) catch return error.OutOfMemory;
    }
    try testing.expectEqual(@as(?xlsx.Row, null), try s.next());
    try testing.expectEqual(s.size, s.position());
    return out.toOwnedSlice();
}

fn expectDump(expected: []const u8, files: []const File) !void {
    const gpa = testing.allocator;
    const file = try pack(gpa, files);
    defer gpa.free(file);
    var diag: xlsx.Diagnostics = .{};
    const got = dump(gpa, file, .{ .diagnostics = &diag }) catch |e| {
        std.debug.print("{t} in {s} at {d}: {?t}\n", .{ e, diag.part(), diag.offset, diag.xml });
        return e;
    };
    defer gpa.free(got);
    try testing.expectEqualStrings(expected, got);
}

/// Reading fails with `err`; gives where.
fn expectFail(err: anyerror, files: []const File, options: xlsx.ReadOptions) !xlsx.Diagnostics {
    const gpa = testing.allocator;
    const file = try pack(gpa, files);
    defer gpa.free(file);
    var diag: xlsx.Diagnostics = .{};
    var o = options;
    o.diagnostics = &diag;
    if (dump(gpa, file, o)) |got| {
        defer gpa.free(got);
        std.debug.print("read:\n{s}", .{got});
        return error.TestExpectedError;
    } else |e| try testing.expectEqual(err, e);
    // The place of every error has a name.
    var name: [xlsx.cell_name_len]u8 = undefined;
    _ = xlsx.cellName(&name, diag.row orelse 0, diag.column orelse 0);
    return diag;
}

fn expectLimit(limit: xlsx.Limit, files: []const File, options: xlsx.ReadOptions) !void {
    try testing.expectEqual(limit, (try expectFail(error.LimitExceeded, files, options)).limit.?);
}

/// Values in the first row of a book with these formats.
fn expectCells(expected: []const u8, comptime rows: []const u8, more: []const File) !void {
    var files: [8]File = undefined;
    const base = [_]File{ package_rels, workbook_rels, sheet(rows) };
    @memcpy(files[0..3], &base);
    @memcpy(files[3..][0..more.len], more);
    try expectDump(expected, files[0 .. 3 + more.len]);
}

test "strings: shared, inline, of formulas; runs, reading aids, escapes, white space" {
    try expectCells(
        \\1: A="one" B="" C="two" D="rich text" E="漢字"
        \\2: A="a\nb" B="_x000D_" C="kept" D="  kept  " E="<&>" F="plain, then a run"
        \\3: A="in line" B="" C="x
        \\ y" D="str " E="" F="5"?
        \\
    ,
        \\<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v> 2 </v></c><c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>
        \\<row r="2"><c r="A2" t="s"><v>5</v></c><c r="B2" t="s"><v>6</v></c><c r="C2" t="s"><v>7</v></c><c r="D2" t="s"><v>8</v></c><c r="E2" t="s"><v>9</v></c><c r="F2" t="s"><v>10</v></c></row>
        \\<row r="3"><c r="A3" t="inlineStr"><is><t>in line</t></is><v>9</v></c><c r="B3" t="inlineStr"><is><t/></is></c><c r="C3" t="inlineStr"><is><r><rPr><b/></rPr><t>x</t></r><r><t xml:space="preserve">
        \\ y</t></r></is></c><c r="D3" t="str"><v>str </v></c><c r="E3" t="str"><v></v></c><c r="F3" t="inlineStr"><v>5</v></c></row>
    , &.{
        workbook,
        strings(
            \\<si><t>one</t></si>
            \\<si/>
            \\<si><t>two</t></si><si><r><t>ri</t></r><r><rPr><sz val="9"/></rPr><t xml:space="preserve">ch text</t></r></si>
            \\<si><t>漢字</t><rPh sb="0" eb="2"><t>かんじ</t></rPh><phoneticPr fontId="1"/></si>
            \\<si><t>a\nb</t></si><si><t>_x005F_x000D_</t></si><si><t>
            \\  kept </t></si><si><t xml:space="preserve">  kept  </t></si>
            \\<si><t>&lt;<![CDATA[&]]><!-- no -->&#62;</t></si><si><t>plain</t><r><t xml:space="preserve">, then a run</t></r></si><unknown><si><t>x</t></si></unknown>
        ),
    });
}

test "strings: only a <t> has text, only `xml:space` keeps its ends" {
    try expectCells(
        \\1: A="a" B="a" C="ab" D=" a "
        \\
    ,
        \\<row><c t="inlineStr"><is><t space="preserve"> a </t></is></c><c t="inlineStr"><is><t xml:space="default"> a </t></is></c>
        \\<c t="inlineStr"><is><r><x>no</x><t>a</t></r><x>no</x><t>b</t></is></c><c t="inlineStr"><is><t xml:space="preserve"> a </t></is></c></row>
    , &.{workbook});
}

test "places: rows and cells without a reference, out of order, twice" {
    try expectCells(
        \\1: A=1 B=2 D=4 E=5
        \\2: A=1
        \\7: B=7
        \\8:
        \\20: C=3 D=4
        \\5: hidden >3 A=1
        \\6: A=11 B=2 C=3
        \\7: >7
        \\8: A=2 B=3
        \\
    ,
        \\<row><c><v>1</v></c><c><v>2</v></c><c r="D1"><v>4</v></c><c r=""><v>5</v></c></row>
        \\<row><c><v>1</v></c></row><row r=" 7"><c r="B7"><v>7</v></c></row><row/>
        \\<row><c r="c20"><v>3</v></c><c><v>4</v></c></row>
        \\<row r="5" hidden="1" outlineLevel="3" spans="1:3"><c r="A5"><v>1</v></c></row>
        \\<row><c r="C6"><v>3</v></c><c r="A6"><v>1</v></c><c r="B6"><v>2</v></c><c r="A6"><v>11</v></c></row><other/><row hidden="maybe" outlineLevel="9"/><row><c r="A8"><v>1</v></c><c r="A8"><v>2</v></c><c><v>3</v></c></row>
    , &.{workbook});
}

test "hidden columns: ranges that overlap, run past the sheet, or name nothing" {
    const gpa = testing.allocator;
    const file = try pack(gpa, &.{ package_rels, workbook_rels, workbook, .{
        "xl/worksheets/sheet1.xml",
        "<worksheet xmlns=\"" ++ main_ns ++ "\"><cols>" ++
            "<col min=\"2\" max=\"3\" hidden=\"1\"/><col min=\"3\" max=\"5\" hidden=\"true\"/>" ++
            "<col min=\"8\" max=\"8\" width=\"3\"/><col min=\"9\" max=\"9\" hidden=\"0\"/>" ++
            "<col min=\"10\" hidden=\"1\"/><col max=\"11\" hidden=\"1\"/><col min=\"0\" max=\"12\" hidden=\"1\"/>" ++
            "<col min=\"14\" max=\"13\" hidden=\"1\"/><col min=\"16385\" max=\"16390\" hidden=\"1\"/>" ++
            "<other min=\"15\" max=\"15\" hidden=\"1\"/><col min=\"16000\" max=\"4294967295000\" hidden=\"1\"/>" ++
            "</cols><sheetData><row><c><v>1</v></c><c><v>2</v></c></row></sheetData>" ++
            "<cols><col min=\"1\" max=\"1\" hidden=\"1\"/></cols></worksheet>",
    } });
    defer gpa.free(file);
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(gpa, source.source(), .{});
    defer book.deinit();
    const s = try book.openSheet(0);
    defer s.close();
    // Known before the first row, and the cells of a hidden column are given.
    var got: [20]bool = undefined;
    for (&got, 0..) |*g, col| g.* = s.columnHidden(@intCast(col));
    for (got, 0..) |g, col| try testing.expectEqual(col >= 1 and col <= 4, g);
    try testing.expect(!s.columnHidden(15998));
    try testing.expect(s.columnHidden(15999) and s.columnHidden(16383));
    try testing.expect(!s.columnHidden(16384) and !s.columnHidden(std.math.maxInt(u32)));
    try testing.expectEqual(@as(usize, 2), (try s.next()).?.cells.len);
    try s.finish();
    // What stands behind the rows changes nothing.
    try testing.expect(!s.columnHidden(0));
}

fn expectDumpWith(file: []const u8, options: xlsx.ReadOptions, expected: []const u8) !void {
    const got = try dump(testing.allocator, file, options);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(expected, got);
}

test "shared formulas: moved to each cell when asked" {
    const gpa = testing.allocator;
    const rows = "<row r=\"2\"><c r=\"C2\"><f t=\"shared\" ref=\"C2:D4\" si=\"0\">A2+$B$1</f></c>" ++
        "<c r=\"D2\"><f t=\"shared\" si=\"0\"/></c><c r=\"E2\"><f t=\"shared\" si=\"5\"/></c></row>" ++
        "<row r=\"3\"><c r=\"C3\"><f t=\"shared\" si=\"0\"/><v>7</v></c>" ++
        // Out of order: its first cell comes later.
        "<c r=\"E3\"><f t=\"shared\" si=\"1\"/></c></row>" ++
        "<row r=\"4\"><c r=\"E4\"><f t=\"shared\" ref=\"E4:E5\" si=\"1\">SUM(A1:A3)</f></c></row>" ++
        "<row r=\"5\"><c r=\"E5\"><f t=\"shared\" si=\"1\"/></c><c r=\"F5\"><f t=\"array\" si=\"0\">A1</f></c></row>";
    const files = [_]File{ package_rels, workbook_rels, workbook, sheet(rows) };
    const file = try pack(gpa, &files);
    defer gpa.free(file);
    try expectDumpWith(file, .{},
        \\2: C=-{A2+$B$1#0@D4} D=-{#0} E=-{#5}
        \\3: C=7{#0} E=-{#1}
        \\4: E=-{SUM(A1:A3)#1@E5}
        \\5: E=-{#1} F=-{A1}
        \\
    );
    try expectDumpWith(file, .{ .shift_shared_formulas = true },
        \\2: C=-{A2+$B$1#0@D4} D=-{B2+$B$1#0} E=-{#5}
        \\3: C=7{A3+$B$1#0} E=-{#1}
        \\4: E=-{SUM(A1:A3)#1@E5}
        \\5: E=-{SUM(A2:A4)#1} F=-{A1}
        \\
    );
    // What the long ones cost is bounded.
    const d = try expectFail(error.LimitExceeded, &files, .{ .shift_shared_formulas = true, .max_shared_formula_bytes = 20 });
    try testing.expectEqual(xlsx.Limit.max_shared_formula_bytes, d.limit.?);
    // Off, nothing is kept and nothing is charged.
    const got = try dump(gpa, file, .{ .max_shared_formula_bytes = 0 });
    gpa.free(got);
}

test "shared formulas: any number costs the same, and two do not share" {
    const gpa = testing.allocator;
    const rows = "<row><c><f t=\"shared\" si=\"4294967295\">A1</f></c><c><f t=\"shared\" si=\"7000000\">B9</f></c></row>" ++
        "<row><c><f t=\"shared\" si=\"4294967295\"/></c><c><f t=\"shared\" si=\"7000000\"/></c><c><f t=\"shared\" si=\"2147483647\"/></c></row>";
    const file = try pack(gpa, &.{ package_rels, workbook_rels, workbook, sheet(rows) });
    defer gpa.free(file);
    var counting: Counting = .{ .child = gpa };
    const got = try dump(counting.allocator(), file, .{ .shift_shared_formulas = true, .max_shared_formula_bytes = 2048 });
    defer counting.allocator().free(got);
    try testing.expectEqualStrings("1: A=-{A1#4294967295} B=-{B9#7000000}\n2: A=-{A2#4294967295} B=-{B10#7000000} C=-{#2147483647}\n", got);
    // The reader's own buffers, not a table as long as the largest number.
    try testing.expect(counting.peak < 1 << 20);
}

test "shared formulas: a cell before the one that names its row is moved for that row" {
    const gpa = testing.allocator;
    const rows = "<row r=\"1\"><c r=\"A1\"><f t=\"shared\" si=\"0\">C1</f></c></row>" ++
        "<row><c><f t=\"shared\" si=\"0\"/></c><c r=\"B5\"/></row>";
    const file = try pack(gpa, &.{ package_rels, workbook_rels, workbook, sheet(rows) });
    defer gpa.free(file);
    try expectDumpWith(file, .{ .shift_shared_formulas = true }, "1: A=-{C1#0}\n5: A=-{C5#0} B=-\n");
}

test "a cell that is in another row than its row" {
    const cases = [_]struct { []const u8, u32, u32 }{
        .{ "<row r=\"7\"><c r=\"A7\"/><c r=\"C9\"/></row>", 6, 2 },
        .{ "<row r=\"7\"><c r=\"B2000000\"/></row>", 6, 1 },
        .{ "<row><c r=\"A5\"/><c r=\"B6\"/></row>", 4, 1 },
    };
    inline for (cases) |c| {
        const d = try expectFail(error.MalformedPart, &.{ package_rels, workbook_rels, workbook, sheet(c[0]) }, .{});
        try testing.expectEqual(c[1], d.row.?);
        try testing.expectEqual(c[2], d.column.?);
    }
}

test "the place of an error is one a sheet has, or none" {
    const all: u32 = std.math.maxInt(u32);
    const cases = [_]struct { []const u8, xlsx.Limit, ?u32, ?u32 }{
        .{ "<row r=\"2000000\"/>", .max_rows, null, null },
        .{ "<row r=\"99999999999\"><c r=\"A1\"/></row>", .max_rows, null, null },
        .{ "<row><c/><c r=\"C2000000\"/></row>", .max_rows, null, 2 },
        .{ "<row r=\"1048576\"/><row/>", .max_rows, null, null },
        .{ "<row r=\"1048576\"/><row><c/></row>", .max_rows, null, null },
        .{ "<row r=\"1048576\"/><row><c r=\"A1048577\"/></row>", .max_rows, null, 0 },
        .{ "<row r=\"4\"><c r=\"XFE4\"/></row>", .max_columns, 3, null },
        .{ "<row r=\"4\"><c r=\"ZZZZZZZZ4\"/></row>", .max_columns, 3, null },
        .{ "<row r=\"4\"><c r=\"XFD4\"/><c/></row>", .max_columns, 3, null },
        .{ "<row r=\"4\"><c r=\"B4\"><v>" ++ @as([]const u8, &@as([70]u8, @splat('1'))) ++ "</v></c></row>", .max_text, 3, 1 },
        .{ "<row r=\"4\"><c r=\"B4\">" ++ comptime nested(300) ++ "</c></row>", .xml, 3, 1 },
        // Between two cells it is neither's.
        .{ "<row r=\"4\"><c r=\"B4\"/>" ++ comptime nested(300) ++ "</row>", .xml, 3, null },
    };
    // Limits past those of the format are the format's.
    inline for (cases) |c| for ([_]xlsx.ReadOptions{ .{ .max_text = 64 }, .{ .max_text = 64, .max_rows = all, .max_columns = all } }) |o| {
        errdefer std.debug.print("{s}\n", .{c[0][0..@min(80, c[0].len)]});
        const d = try expectFail(error.LimitExceeded, &.{ package_rels, workbook_rels, workbook, sheet(c[0]) }, o);
        try testing.expectEqual(c[1], d.limit.?);
        try testing.expectEqual(c[2], d.row);
        try testing.expectEqual(c[3], d.column);
    };
    // After a row out of the way the next may be on the sheet again.
    try expectCells("1048576:\n1: A=-\n", "<row r=\"1048576\"/><row><c r=\"A1\"/></row>", &.{workbook});
}

test "a part that is in the archive twice" {
    const gpa = testing.allocator;
    const files = [_]File{
        package_rels,                                workbook_rels,                                             workbook,                                  sheet("<row><c><v>1</v></c></row>"),
        .{ "xl/calcChain.xml", "<a/>" },             .{ "xl/calcChain.xmk", "<b/>" },                           .{ "xl/worksheets/sheet2.xml", "<old/>" }, strings(""),
        .{ "xl/sharedStringz.xml", "not even XML" }, .{ "XL/worksheets/sheet3.xml", "<another in its case/>" },
    };
    const file = try pack(gpa, &files);
    defer gpa.free(file);
    const rename = struct {
        /// As if it had been written so: the archives' writer refuses it.
        fn rename(bytes: []u8, from: []const u8, to: []const u8) void {
            while (std.mem.find(u8, bytes, from)) |i| @memcpy(bytes[i..][0..to.len], to);
        }
    }.rename;
    // One nobody opens is nobody's trouble.
    rename(file, "calcChain.xmk", "calcChain.xml");
    gpa.free(try dump(gpa, file, .{}));
    const cases = [_]struct { []const u8, []const u8, []const u8 }{
        .{ "xl/sharedStringz.xml", "xl/sharedStrings.xml", "xl/sharedStrings.xml" },
        .{ "xl/worksheets/sheet2.xml", "xl/worksheets/sheet1.xml", "xl/worksheets/sheet1.xml" },
        .{ "XL/worksheets/sheet3.xml", "XL/worksheets/sheet1.xml", "xl/worksheets/sheet1.xml" },
    };
    for (cases) |c| {
        const twice = try gpa.dupe(u8, file);
        defer gpa.free(twice);
        rename(twice, c[0], c[1]);
        var diag: xlsx.Diagnostics = .{};
        try testing.expectError(error.DuplicatePart, dump(gpa, twice, .{ .diagnostics = &diag }));
        try testing.expectEqualStrings(c[2], diag.part());
        // Its sheet is not missing.
        const source: xlsx.MemorySource = .{ .bytes = twice };
        var book = try xlsx.Reader.init(gpa, source.source(), .{});
        defer book.deinit();
        try testing.expect(!book.sheets[0].missing);
    }
}

test "of several relationships of a kind or an id" {
    const rels = "<Relationships><Relationship Id=\"a\" Type=\"x/worksheet\" Target=\"no.xml\"/>";
    const two = "<Relationship Id=\"z\" Type=\"x/sharedStrings\" Target=\"out.xml\" TargetMode=\"External\"/>" ++
        "<Relationship Id=\"y\" Type=\"x/sharedStrings\" Target=\"sharedStrings.xml\"/><Relationship Id=\"b\" Type=\"x/sharedStrings\" Target=\"no.xml\"/>" ++
        "<Relationship Id=\"x\" Type=\"x/styles\" Target=\"styles.xml\"/><Relationship Id=\"c\" Type=\"x/styles\" Target=\"no.xml\"/>";
    try expectDump("1: A=\"right\" B=1900-01-07\n", &.{
        .{ "_rels/.rels", "<Relationships><Relationship Id=\"r\" Type=\"x/officeDocument\" Target=\"xl/workbook.xml\"/><Relationship Id=\"a\" Type=\"x/officeDocument\" Target=\"no.xml\"/></Relationships>" },
        .{ "xl/_rels/workbook.xml.rels", rels ++ two ++ "<Relationship Id=\"a\" Type=\"x/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>" },
        .{ "xl/workbook.xml", "<workbook xmlns:r=\"" ++ r_ns ++ "\"><sheets><sheet name=\"S\" r:id=\"a\"/></sheets></workbook>" },
        sheet("<row><c t=\"s\"><v>0</v></c><c s=\"1\"><v>7</v></c></row>"),
        strings("<si><t>right</t></si>"),
        .{ "xl/no.xml", "<nothing/>" },
        .{ "no.xml", "<nothing/>" },
        // The same number twice as well.
        .{ "xl/styles.xml", "<styleSheet><numFmts><numFmt numFmtId=\"164\" formatCode=\"0.0\"/><numFmt numFmtId=\"164\" formatCode=\"yyyy\"/></numFmts><cellXfs><xf/><xf numFmtId=\"164\"/></cellXfs></styleSheet>" },
    });
}

test "the sheet in front" {
    const gpa = testing.allocator;
    const two = "<sheets><sheet name=\"A\" r:id=\"rId1\"/><sheet name=\"B\" r:id=\"rId1\"/></sheets>";
    inline for (.{
        .{ "", 0 },
        .{ "<bookViews><other activeTab=\"0\"/><workbookView activeTab=\"1\"/><workbookView activeTab=\"0\"/></bookViews>", 1 },
        .{ "<bookViews><workbookView/><workbookView activeTab=\"1\"/></bookViews>", 0 },
        .{ "<bookViews><workbookView activeTab=\"2\"/></bookViews>", 0 },
        .{ "<bookViews><workbookView activeTab=\"-1\"/></bookViews>", 0 },
    }) |c| for ([_]File{
        .{ "xl/workbook.xml", "<workbook xmlns:r=\"" ++ r_ns ++ "\">" ++ c[0] ++ two ++ "</workbook>" },
        .{ "xl/workbook.xml", "<workbook xmlns:r=\"" ++ r_ns ++ "\">" ++ two ++ c[0] ++ "</workbook>" },
    }) |book_part| {
        const file = try pack(gpa, &.{ package_rels, workbook_rels, book_part, sheet("") });
        defer gpa.free(file);
        const source: xlsx.MemorySource = .{ .bytes = file };
        var book = try xlsx.Reader.init(gpa, source.source(), .{});
        defer book.deinit();
        try testing.expectEqual(@as(usize, c[1]), book.active_sheet);
        // Two sheets of one part.
        for (book.sheets) |s| try testing.expect(!s.missing);
    };
}

test "values: numbers, booleans, errors, days in ISO 8601, and what fits no type" {
    try expectCells(
        \\1: A=0.1 B=-3000 C=- D=- E="abc"? F="1e999"? G=12
        \\2: A=true B=false C=true D="2"? E=- F=#N/A G=#WHAT?
        \\3: A=2026-01-31 B=2026-01-31T10:20:30.500000 C=10:20:30 D="2026-02-31"? E=2026-01-31 F=10:20:30
        \\4: A="7"? B=5{1+B1<2} C=-{SUM(A1:A2)#0@C6} D=-{#0} E=3{TRANSPOSE(A1)@F4} F=- G=-{A1}
        \\5: A=10:20:30 B=2026-01-31 C=2026-02-01T00:00:00
        \\
    ,
        \\<row><c><v>0.1</v></c><c t="n"><v>-3.0E3</v></c><c><v/></c><c/><c><v>abc</v></c><c t="n"><v>1e999</v></c><c><v>
        \\ 12 <!-- twelve --></v><extLst/></c></row>
        \\<row><c t="b"><v>1</v></c><c t="b"><v>false</v></c><c t="b"><v>TRUE</v></c><c t="b"><v>2</v></c><c t="b"><v/></c><c t="e"><v>#N/A</v></c><c t="e"><v>#WHAT?</v></c></row>
        \\<row><c t="d"><v>2026-01-31</v></c><c t="d"><v>2026-01-31T10:20:30.5</v></c><c t="d"><v>10:20:30</v></c><c t="d"><v>2026-02-31</v></c><c t="d" s="1"><v>2026-01-31T00:00:00</v></c><c t="d" s="2"><v>1899-12-30T10:20:30</v></c></row>
        \\<row><c t="zz"><v>7</v></c><c><f>1+B1&lt;2</f><v>5</v></c><c><f t="shared" ref="C4:C6" si="0">SUM(A1:A2)</f></c><c><f t="shared" si="0"/></c><c><f t="array" ref="E4:F4">TRANSPOSE(A1)</f><v>3</v></c><c/><c><f t="normal" si="3">A1</f></c></row>
        \\<row><c t="d" s="3"><v>1899-12-30T10:20:30</v></c><c t="d" s="1"><v>2026-01-31T23:59:59.9999</v></c><c t="d"><v>2026-01-31T23:59:59.9999</v></c></row>
    , &.{ workbook, formats(&.{ 14, 21, 46 }, &.{}) });
}

const days =
    \\<row><c s="1"><v>46023.75</v></c><c s="2"><v>46023.75</v></c><c s="3"><v>46023.75</v></c><c s="4"><v>1.5</v></c><c s="4"><v>0.75</v></c><c s="5"><v>46023.75</v></c><c s="6"><v>46023.75</v></c><c s="99"><v>7</v></c></row>
    \\<row><c s="1"><v>1</v></c><c s="1"><v>59</v></c><c s="1"><v>60</v></c><c s="1"><v>61</v></c><c s="1"><v>0</v></c><c s="3"><v>0.5</v></c><c s="1"><v>-1</v></c><c s="1"><v>2958466</v></c></row>
;

test "days: the number format tells, in both systems; numbers that name none" {
    const styles = formats(&.{ 14, 164, 22, 46, 2, 165 }, &.{ "[$-409]h:mm\\ AM/PM;@", "#,##0\\ &quot;days&quot;" });
    try expectCells(
        \\1: A=2026-01-01 B=18:00:00 C=2026-01-01T18:00:00 D=1.5 E=18:00:00 F=46023.75 G=46023.75 H=7
        \\2: A=1900-01-01 B=1900-02-28 C=60? D=1900-03-01 E=0? F=12:00:00 G=-1? H=2958466?
        \\
    , days, &.{ workbook, styles });
    try expectCells(
        \\1: A=2030-01-02 B=18:00:00 C=2030-01-02T18:00:00 D=1.5 E=18:00:00 F=46023.75 G=46023.75 H=7
        \\2: A=1904-01-02 B=1904-02-29 C=1904-03-01 D=1904-03-02 E=1904-01-01 F=1904-01-01T12:00:00 G=-1? H=2958466?
        \\
    , days, &.{ workbook_1904, styles });
}

test "a day keeps its number and what the file wrote" {
    const gpa = testing.allocator;
    const file = try pack(gpa, &.{ package_rels, workbook_rels, workbook, sheet("<row><c s=\"1\"><v>46023.7500</v></c><c t=\"str\"><v>x</v></c><c t=\"s\"><v>0</v></c></row>"), formats(&.{14}, &.{}), strings("<si><t>y</t></si>") });
    defer gpa.free(file);
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(gpa, source.source(), .{});
    defer book.deinit();
    const s = try book.openSheet(0);
    defer s.close();
    try testing.expectEqual(xlsx.Range{ .first_row = 0, .last_row = 8, .first_col = 0, .last_col = 2 }, s.dimension.?);
    const row = (try s.next()).?;
    const c = row.cells[0];
    try testing.expectEqual(46023.75, c.number.?);
    try testing.expectEqualStrings("46023.7500", c.raw);
    try testing.expectEqual(xlsx.Shows.date, c.shows);
    try testing.expectEqualStrings("mm-dd-yy", book.formatCode(c.style).?);
    try testing.expectEqual(@as(?f64, null), row.cells[1].number);
    try testing.expectEqualStrings("General", book.formatCode(row.cells[1].style).?);
    // The number of a shared string says nothing.
    try testing.expectEqualStrings("y", row.cells[2].value.text);
    try testing.expectEqualStrings("", row.cells[2].raw);
    try testing.expect(s.position() < s.size);
}

test "the sheets of a book: names, visibility, kinds; Strict names and prefixes; places of parts" {
    const gpa = testing.allocator;
    const strict = "http://purl.oclc.org/ooxml/officeDocument/relationships";
    const file = try pack(gpa, &.{
        .{ "_RELS/.rels", "<p:Relationships xmlns:p=\"" ++ rels_ns ++ "\"><p:Relationship Id=\"a\" Type=\"" ++ strict ++ "/officeDocument\" Target=\"/book/main.xml\"/></p:Relationships>" },
        .{ "book/_rels/main.xml.rels", "<Relationships xmlns=\"" ++ rels_ns ++ "\">" ++
            "<Relationship Id=\"a\" Type=\"" ++ strict ++ "/worksheet\" Target=\"/sheets/One.xml\"/>" ++
            "<Relationship Id=\"b\" Type=\"" ++ strict ++ "/worksheet\" Target=\"./x/../two.xml\"/>" ++
            "<Relationship Id=\"c\" Type=\"" ++ strict ++ "/chartsheet\" Target=\"c.xml\"/>" ++
            "<Relationship Id=\"m\" Type=\"http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet\" Target=\"m.xml\"/>" ++
            "<Relationship Id=\"x\" Type=\"" ++ strict ++ "/worksheet\" Target=\"file:///x\" TargetMode=\"External\"/>" ++
            "<Relationship Id=\"y\" Type=\"" ++ strict ++ "/worksheet\" Target=\"missing.xml\"/></Relationships>" },
        .{ "book/main.xml", "<m:workbook xmlns:m=\"http://purl.oclc.org/ooxml/spreadsheetml/main\" xmlns:q=\"" ++ strict ++ "\"><m:sheets>" ++
            "<m:sheet name=\"A &amp; B\" q:id=\"a\"/><m:sheet name=\"two\" state=\"hidden\" q:id=\"b\"/><m:sheet name=\"TWO\" state=\"veryHidden\" q:id=\"c\"/>" ++
            "<m:sheet name=\"macro\" state=\"visible\" q:id=\"m\"/><m:sheet name=\"out\" q:id=\"x\"/><m:sheet name=\"lost\" q:id=\"none\"/>" ++
            "<m:sheet name=\"gone\" q:id=\"y\"/><sheet name=\"not one\"/></m:sheets></m:workbook>" },
        .{ "_sheets/one.xml", "<w:worksheet xmlns:w=\"http://purl.oclc.org/ooxml/spreadsheetml/main\"><w:sheetData><w:row><w:c><w:v>1</w:v></w:c><c><v>2</v></c></w:row></w:sheetData></w:worksheet>" },
        .{ "book/two.xml", "<worksheet><sheetData><row><c><v>2</v></c></row></sheetData></worksheet>" },
    });
    defer gpa.free(file);
    // A name no writer of ours would write, but some do.
    while (std.mem.find(u8, file, "_sheets/one")) |i| @memcpy(file[i..][0..8], "/sheets\\");
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(gpa, source.source(), .{});
    defer book.deinit();
    const V = xlsx.Visibility;
    const K = xlsx.SheetKind;
    const want = [_]struct { []const u8, V, K, []const u8, bool }{
        .{ "A & B", .visible, .worksheet, "sheets/One.xml", false },
        .{ "two", .hidden, .worksheet, "book/two.xml", false },
        .{ "TWO", .very_hidden, .chart, "book/c.xml", true },
        .{ "macro", .visible, .macro, "book/m.xml", true },
        .{ "out", .visible, .worksheet, "", true },
        .{ "lost", .visible, .other, "", true },
        .{ "gone", .visible, .worksheet, "book/missing.xml", true },
    };
    try testing.expectEqual(want.len, book.sheets.len);
    for (want, book.sheets) |w, s| {
        try testing.expectEqualStrings(w[0], s.name);
        try testing.expectEqual(w[1], s.visibility);
        try testing.expectEqual(w[2], s.kind);
        try testing.expectEqualStrings(w[3], s.part);
        try testing.expectEqual(w[4], s.missing);
    }
    try testing.expectEqual(@as(?usize, 1), book.findSheet("two"));
    try testing.expectEqual(@as(?usize, null), book.findSheet("tw"));

    // Two at once, and one of them twice.
    var open: [3]*xlsx.SheetReader = undefined;
    for (&open, [_]usize{ 0, 1, 0 }) |*s, i| s.* = try book.openSheet(i);
    defer for (open) |s| s.close();
    for ([_]usize{ 2, 0, 1 }, [_]f64{ 1, 1, 2 }) |i, v| {
        const row = (try open[i].next()).?;
        try testing.expectEqual(@as(usize, 1), row.cells.len);
        try testing.expectEqual(v, row.cells[0].number.?);
    }
    for (open) |s| try testing.expectEqual(@as(?xlsx.Row, null), try s.next());

    for ([_]anyerror{ error.NotAWorksheet, error.NotAWorksheet, error.MissingPart, error.MissingPart, error.MissingPart, error.NoSuchSheet }, 2..) |e, i|
        try testing.expectError(e, book.openSheet(i));
}

test "merged cells, links and the filter stand behind the rows" {
    const gpa = testing.allocator;
    const tail =
        \\<autoFilter ref="A1:B9"><filterColumn colId="0"/></autoFilter>
        \\<mergeCells count="3"><other ref="A7:B7"/><mergeCell ref="A1:B2"/><mergeCell ref="#REF!"/><mergeCell ref="C3:C1"/></mergeCells>
        \\<hyperlinks><hyperlink ref="A1" r:id="l1" location="top"/><hyperlink ref="A2:B2" location="S!A1" display="x"/><other ref="A8" location="x"/><hyperlink ref="A3" r:id="l9"/><hyperlink ref="A4" id="l1" r:location="x"/><hyperlink/></hyperlinks><pageMargins/>
    ;
    const files = [_]File{
        package_rels,
        workbook_rels,
        workbook,
        sheetWith("<row><c><v>1</v></c></row><row/><row/>", tail),
        .{ "xl/worksheets/_rels/sheet1.xml.rels", "<Relationships xmlns=\"" ++ rels_ns ++ "\"><Relationship Id=\"z\" Type=\"x/drawing\" Target=\"z.xml\"/><Relationship Id=\"l1\" Type=\"" ++ r_ns ++
            "/hyperlink\" Target=\"https://example.com/?a=1&amp;b=2\" TargetMode=\"External\"/><Relationship Id=\"a\" Type=\"x/drawing\" Target=\"a.xml\"/></Relationships>" },
    };
    const file = try pack(gpa, &files);
    defer gpa.free(file);
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(gpa, source.source(), .{});
    defer book.deinit();
    // By reading all rows, some, or none.
    for (0..4) |rows| {
        const s = try book.openSheet(0);
        defer s.close();
        for (0..rows) |_| _ = (try s.next()).?;
        try testing.expectEqual(@as(usize, 0), s.extras.merged.len);
        try s.finish();
        try s.finish();
        try testing.expectEqual(@as(?xlsx.Row, null), try s.next());
        const x = s.extras;
        try testing.expectEqualSlices(xlsx.Range, &.{
            .{ .first_row = 0, .last_row = 1, .first_col = 0, .last_col = 1 },
            .{ .first_row = 0, .last_row = 2, .first_col = 2, .last_col = 2 },
        }, x.merged);
        try testing.expectEqual(xlsx.Range{ .first_row = 0, .last_row = 8, .first_col = 0, .last_col = 1 }, x.filter.?);
        try testing.expectEqual(@as(usize, 2), x.links.len);
        try testing.expectEqualStrings("https://example.com/?a=1&b=2", x.links[0].url);
        try testing.expectEqualStrings("top", x.links[0].location);
        try testing.expectEqualStrings("", x.links[1].url);
        try testing.expectEqualStrings("S!A1", x.links[1].location);
        // A merged range, a link without cells, one without an address, one with a lost one.
        try testing.expectEqual(@as(u32, 4), x.skipped);
    }
    // With no address to look up.
    const no_links = try pack(gpa, &.{ package_rels, workbook_rels, workbook, sheetWith("", "<autoFilter ref=\"#REF!\"/><hyperlinks><hyperlink ref=\"A1\"/></hyperlinks>") });
    defer gpa.free(no_links);
    const other: xlsx.MemorySource = .{ .bytes = no_links };
    var other_book = try xlsx.Reader.init(gpa, other.source(), .{});
    defer other_book.deinit();
    const s = try other_book.openSheet(0);
    defer s.close();
    try s.finish();
    try testing.expectEqual(@as(usize, 0), s.extras.links.len);
    try testing.expectEqual(@as(?xlsx.Range, null), s.extras.filter);
    try testing.expectEqual(@as(u32, 2), s.extras.skipped);

    try expectLimit(.max_merged, &files, .{ .max_merged = 1 });
    try expectLimit(.max_links, &files, .{ .max_links = 1 });
    try expectLimit(.max_link_bytes, &files, .{ .max_link_bytes = 40 });
}

test "a sheet without rows, and one that is something else" {
    for ([_][]const u8{ "<worksheet><sheetData/></worksheet>", "<worksheet/>", "<worksheet><cols/></worksheet>" }) |part|
        try expectDump("", &.{ package_rels, workbook_rels, workbook, .{ "xl/worksheets/sheet1.xml", part } });
    _ = try expectFail(error.NotAWorksheet, &.{ package_rels, workbook_rels, workbook, .{ "xl/worksheets/sheet1.xml", "<chartsheet/>" } }, .{});
}

fn expectOpenError(err: anyerror, bytes: []const u8) !void {
    const source: xlsx.MemorySource = .{ .bytes = bytes };
    try testing.expectError(err, xlsx.Reader.init(testing.allocator, source.source(), .{}));
}

test "files that are no workbook say what they are" {
    try expectOpenError(error.NotZip, "");
    try expectOpenError(error.NotZip, "a;b\n1;2\n");
    try expectOpenError(error.DamagedZip, "PK\x03\x04 and then nothing");
    try expectOpenError(error.XlsFile, "\x09\x08\x10\x00\x00\x06\x05\x00");
    try expectOpenError(error.Encrypted, &@import("container.zig").oleFile("EncryptedPackage"));
    try expectOpenError(error.XlsFile, &@import("container.zig").oleFile("Workbook"));
    _ = try expectFail(error.NotAWorkbook, &.{.{ "mimetype", "application/vnd.oasis.opendocument.spreadsheet" }}, .{});
    _ = try expectFail(error.NotAWorkbook, &.{.{ "_rels/.rels", "<Relationships/>" }}, .{});
    const target = "<Relationships><Relationship Id=\"a\" Type=\"x/officeDocument\" Target=\"";
    _ = try expectFail(error.NotAWorkbook, &.{ .{ "_rels/.rels", target ++ "word/document.xml\"/></Relationships>" }, .{ "word/document.xml", "<document/>" } }, .{});
    _ = try expectFail(error.NotAWorkbook, &.{ .{ "_rels/.rels", "<Relationships><Relationship Id=\"a\" Type=\"x/officeDocument\" TargetMode=\"External\" Target=\"xl/workbook.xml\"/></Relationships>" }, workbook }, .{});
    _ = try expectFail(error.XlsbFile, &.{ .{ "_rels/.rels", target ++ "xl/workbook.bin\"/></Relationships>" }, .{ "xl/workbook.bin", "\x83\x01" } }, .{});
    const d = try expectFail(error.MissingPart, &.{package_rels}, .{});
    try testing.expectEqualStrings("xl/workbook.xml", d.part());
}

test "malformed parts: which one, where, and what for" {
    const good = [_]File{ package_rels, workbook_rels, workbook };
    const bad_sheets = [_][]const u8{
        "<row><c r=\"A0\"/></row>",           "<row><c r=\"7\"/></row>",            "<row><c r=\"A\"><v/></c><c r=\"A1:B1\"/></row>",
        "<row r=\"0\"/>",                     "<row r=\"x\"/>",                     "<row r=\"-1\"/>",
        "<row><c t=\"s\"><v>1</v></c></row>", "<row><c t=\"s\"><v>x</v></c></row>", "<row><c t=\"s\"><v>99999999999999999999999</v></c></row>",
        "<row><c></row>",                     "<row>&nbsp;</row>",                  "<row></sheetData>",
    };
    inline for (bad_sheets) |rows| {
        errdefer std.debug.print("{s}\n", .{rows});
        const d = try expectFail(error.MalformedPart, &(good ++ [_]File{ sheet("<row r=\"3\"/>" ++ rows), strings("<si/>") }), .{});
        try testing.expectEqualStrings("xl/worksheets/sheet1.xml", d.part());
        try testing.expect(d.offset > std.mem.find(u8, sheet("")[1], "</sheetData>").?);
        try testing.expectEqual(@as(?u32, 3), d.row);
    }
    var d = try expectFail(error.MalformedPart, &(good ++ [_]File{ sheet(""), .{ "xl/sharedStrings.xml", "<sst><si></sst>" } }), .{});
    try testing.expectEqualStrings("xl/sharedStrings.xml", d.part());
    try testing.expectEqual(error.MismatchedTag, d.xml.?);
    d = try expectFail(error.MalformedPart, &(good ++ [_]File{ sheet(""), .{ "xl/styles.xml", "" } }), .{});
    try testing.expectEqualStrings("xl/styles.xml", d.part());
    d = try expectFail(error.MalformedPart, &(good ++ [_]File{sheet("<row r=\"7\"><c r=\"0\"/></row>")}), .{});
    try testing.expectEqual(@as(?u32, 6), d.row);
    d = try expectFail(error.MalformedPart, &(good ++ [_]File{.{ "xl/worksheets/sheet1.xml", "<worksheet><sheetData><row/></sheetData></worksheet><more/>" }}), .{});
    try testing.expectEqual(error.MultipleRootElements, d.xml.?);
    // The rows are good, but not what follows them.
    d = try expectFail(error.MalformedPart, &(good ++ [_]File{sheetWith("<row/>", "<a></b>")}), .{});
    try testing.expectEqual(@as(?u32, null), d.row);
    // Rows a second time, which other programs may take instead.
    d = try expectFail(error.MalformedPart, &(good ++ [_]File{sheetWith("<row/>", "<sheetData/>")}), .{});
    try testing.expectEqual(@as(?u32, null), d.row);
    // A namespace no program has.
    const uri: [300]u8 = @splat('u');
    d = try expectFail(error.MalformedPart, &(good ++ [_]File{.{ "xl/worksheets/sheet1.xml", "<worksheet xmlns=\"" ++ uri ++ "\"/>" }}), .{});
    try testing.expectEqualStrings("xl/worksheets/sheet1.xml", d.part());
    _ = try expectFail(error.UnsupportedEncoding, &(good ++ [_]File{.{ "xl/worksheets/sheet1.xml", "\xff\xfe<\x00a\x00/\x00>\x00" }}), .{});
    d = try expectFail(error.LimitExceeded, &(good ++ [_]File{sheet(nested(300))}), .{});
    try testing.expectEqual(xlsx.Limit.xml, d.limit.?);
}

test "a tag without an end is held up to its limit, not up to the end of the part" {
    const gpa = testing.allocator;
    const part = try gpa.alloc(u8, 40 << 20);
    defer gpa.free(part);
    @memset(part, 'a');
    part[0] = '<';
    const file = try pack(gpa, &.{ package_rels, workbook_rels, workbook, .{ "xl/worksheets/sheet1.xml", part } });
    defer gpa.free(file);
    var counting: Counting = .{ .child = gpa };
    var diag: xlsx.Diagnostics = .{};
    try testing.expectError(error.LimitExceeded, dump(counting.allocator(), file, .{ .diagnostics = &diag }));
    try testing.expectEqual(xlsx.Limit.xml, diag.limit.?);
    try testing.expect(counting.peak > 2 << 20);
    try testing.expect(counting.peak < 6 << 20);
}

fn nested(comptime n: usize) []const u8 {
    const all: [n][3]u8 = @splat("<a>".*);
    return @ptrCast(&all);
}

test "limits" {
    const text40 = "<si><t>0123456789012345678901234567890123456789</t></si>";
    const files = [_]File{
        package_rels,
        workbook_rels,
        workbook,
        strings(text40 ++ text40),
        formats(&.{ 164, 165 }, &.{ "0.0", "0.00" }),
        sheet(
            \\<row r="1"><c r="A1" t="inlineStr"><is><t>01234567890123456789</t></is></c><c r="B1" t="str"><f>01234567890123456789</f><v>0123456789</v></c></row><row r="9"><c r="D9"/></row>
        ),
    };
    const gpa = testing.allocator;
    const file = try pack(gpa, &files);
    defer gpa.free(file);
    // Exactly enough of everything.
    const enough: xlsx.ReadOptions = .{
        .max_parts = 6,
        .max_sheets = 1,
        .max_styles = 3,
        .max_strings = 2,
        .max_string_bytes = 96,
        .max_rows = 9,
        .max_columns = 4,
        .max_text = 40,
        .max_row_bytes = 50,
        .max_merged = 0,
        .max_links = 0,
        .max_link_bytes = 0,
    };
    gpa.free(try dump(gpa, file, enough));
    gpa.free(try dump(gpa, file, .upload));
    const L = xlsx.Limit;
    inline for (.{ L.max_parts, L.max_styles, L.max_strings, L.max_string_bytes, L.max_rows, L.max_columns, L.max_text, L.max_row_bytes }) |limit| {
        errdefer std.debug.print("{t}\n", .{limit});
        var o = enough;
        @field(o, @tagName(limit)) -= 1;
        try expectLimit(limit, &files, o);
    }
    try expectLimit(.max_sheets, &files, .{ .max_sheets = 0 });
    try expectLimit(.max_workbook_bytes, &files, .{ .max_workbook_bytes = 20 });
    try expectLimit(.max_part_bytes, &files, .{ .max_part_bytes = 200 });
    try expectLimit(.max_styles, &.{ package_rels, workbook_rels, workbook, sheet(""), .{ "xl/styles.xml", "<styleSheet><fonts><font/><font/></fonts></styleSheet>" } }, .{ .max_styles = 1 });
    try expectLimit(.max_styles, &.{ package_rels, workbook_rels, workbook, sheet(""), .{ "xl/styles.xml", "<styleSheet><numFmts><numFmt numFmtId=\"1\" formatCode=\"\"/><numFmt numFmtId=\"2\" formatCode=\"\"/></numFmts></styleSheet>" } }, .{ .max_styles = 1 });
    // More than a cell can name.
    const xfs: [65_537]["<xf/>".len]u8 = @splat("<xf/>".*);
    try expectLimit(.max_styles, &.{ package_rels, workbook_rels, workbook, sheet(""), .{ "xl/styles.xml", "<styleSheet><cellXfs>" ++ @as([]const u8, @ptrCast(&xfs)) ++ "</cellXfs></styleSheet>" } }, .{ .max_styles = 100_000 });
    // Runs of text count together, and what a row had is forgotten by the next.
    const runs = "<r><t>01234</t></r><r><t>56789</t></r>";
    const in_cell = sheet("<row><c t=\"inlineStr\"><is>" ++ runs ++ "</is></c></row>");
    for ([_][2]File{ .{ in_cell, strings("") }, .{ sheet(""), strings("<si>" ++ runs ++ "</si>") } }) |two| {
        const package = try pack(gpa, &.{ package_rels, workbook_rels, workbook, two[0], two[1] });
        defer gpa.free(package);
        gpa.free(try dump(gpa, package, .{ .max_text = 10 }));
        var diag: xlsx.Diagnostics = .{};
        try testing.expectError(error.LimitExceeded, dump(gpa, package, .{ .max_text = 9, .diagnostics = &diag }));
        try testing.expectEqual(L.max_text, diag.limit.?);
    }
    const long = "<c t=\"inlineStr\"><is><t>" ++ @as([]const u8, &@as([3000]u8, @splat('x'))) ++ "</t></is></c>";
    const four = long ++ long ++ long ++ long;
    const two_rows: [4]File = .{ package_rels, workbook_rels, workbook, sheet("<row>" ++ four ++ "</row><row>" ++ four ++ "</row>") };
    const long_file = try pack(gpa, &two_rows);
    defer gpa.free(long_file);
    gpa.free(try dump(gpa, long_file, .{ .max_row_bytes = 12_000 }));
    // One row alone: what it left in the buffer it has outgrown counts too.
    try expectLimit(.max_row_bytes, &.{ package_rels, workbook_rels, workbook, sheet("<row>" ++ four ++ "</row>") }, .{ .max_row_bytes = 11_999 });
    // The size of the largest part is enough.
    gpa.free(try dump(gpa, long_file, .{ .max_part_bytes = two_rows[3][1].len }));
    try expectLimit(.max_part_bytes, &two_rows, .{ .max_part_bytes = two_rows[3][1].len - 1 });
    // Opening a sheet again counts nothing twice.
    {
        const source: xlsx.MemorySource = .{ .bytes = file };
        var book = try xlsx.Reader.init(gpa, source.source(), enough);
        defer book.deinit();
        for (0..2) |_| (try book.openSheet(0)).close();
    }
    // Empty ones cost memory too.
    try expectLimit(.max_string_bytes, &.{ package_rels, workbook_rels, workbook, sheet(""), strings("<si/><si/><si/>") }, .{ .max_string_bytes = 23 });
    // Each sheet keeps the name of its part, and may share a long one.
    const sheets: [50]["<sheet name=\"S\" r:id=\"rId1\"/>".len]u8 = @splat("<sheet name=\"S\" r:id=\"rId1\"/>".*);
    const many: [3]File = .{ package_rels, workbook_rels, .{ "xl/workbook.xml", "<workbook xmlns:r=\"" ++ r_ns ++ "\"><sheets>" ++ @as([]const u8, @ptrCast(&sheets)) ++ "</sheets></workbook>" } };
    try expectLimit(.max_workbook_bytes, &many, .{ .max_workbook_bytes = 1000 });
    // Many relationships that say nothing.
    try expectLimit(.max_workbook_bytes, &.{ .{ "_rels/.rels", "<Relationships><Relationship Id=\"\" Type=\"\" Target=\"\"/><Relationship Id=\"\" Type=\"\" Target=\"\"/></Relationships>" }, sheet("") }, .{ .max_workbook_bytes = 127 });
    _ = try expectFail(error.NotAWorkbook, &.{ .{ "_rels/.rels", "<Relationships><Relationship Id=\"\" Type=\"\" Target=\"\"/><Relationship Id=\"\" Type=\"\" Target=\"\"/></Relationships>" }, sheet("") }, .{ .max_workbook_bytes = 128 });
    // Many cells in one place are too many as well.
    try expectLimit(.max_columns, &.{ package_rels, workbook_rels, workbook, sheet("<row><c r=\"A1\"/><c r=\"A1\"/><c r=\"A1\"/></row>") }, .{ .max_columns = 2 });
    // The largest there are, and one more.
    try expectDump("1048576: XFD=-\n", &.{ package_rels, workbook_rels, workbook, sheet("<row r=\"1048576\"><c r=\"XFD1048576\"/></row>") });
    try expectLimit(.max_rows, &.{ package_rels, workbook_rels, workbook, sheet("<row r=\"1048577\"/>") }, .{});
    try expectLimit(.max_rows, &.{ package_rels, workbook_rels, workbook, sheet("<row r=\"99999999999\"/>") }, .{});
    try expectLimit(.max_rows, &.{ package_rels, workbook_rels, workbook, sheet("<row r=\"1048576\"/><row/>") }, .{});
    try expectLimit(.max_columns, &.{ package_rels, workbook_rels, workbook, sheet("<row><c r=\"XFE1\"/></row>") }, .{});
    try expectLimit(.max_columns, &.{ package_rels, workbook_rels, workbook, sheet("<row><c r=\"XFD1\"/><c/></row>") }, .{});
}

test "a part that is not what was written" {
    const gpa = testing.allocator;
    const rows = "<row><c><v>1234567</v></c></row>";
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zip: zipstream.ArchiveWriter = .init(gpa, &out.writer);
    defer zip.deinit();
    for ([_]File{ package_rels, workbook_rels, workbook, sheet(rows) }) |f| try zip.addEntry(f[0], f[1], .{ .method = .store });
    try zip.finish();
    const at = std.mem.find(u8, out.written(), "1234567").?;
    out.written()[at] = '9';
    var diag: xlsx.Diagnostics = .{};
    try testing.expectError(error.ChecksumMismatch, dump(gpa, out.written(), .{ .diagnostics = &diag }));
    try testing.expectEqualStrings("xl/worksheets/sheet1.xml", diag.part());

    // Flags that say the entries are encrypted.
    const locked = try pack(gpa, &.{ package_rels, workbook_rels, workbook, sheet(rows) });
    defer gpa.free(locked);
    var from: usize = 0;
    while (std.mem.findPos(u8, locked, from, "PK\x01\x02")) |i| : (from = i + 4) locked[i + 8] |= 1;
    try testing.expectError(error.Encrypted, dump(gpa, locked, .{}));

    // A part of a few bytes that says it holds 65 MiB.
    for ([_]struct { []const u8, xlsx.Limit }{ .{ "xl/sharedStrings.xml", .max_held_ratio }, .{ "xl/worksheets/sheet1.xml", .max_ratio } }) |c| {
        const bomb = try pack(gpa, &.{ package_rels, workbook_rels, workbook, strings(""), sheet(rows) });
        defer gpa.free(bomb);
        from = 0;
        while (std.mem.findPos(u8, bomb, from, "PK\x01\x02")) |i| : (from = i + 4) {
            if (std.mem.startsWith(u8, bomb[i + 46 ..], c[0])) std.mem.writeInt(u32, bomb[i + 24 ..][0..4], 65 << 20, .little);
        }
        try testing.expectError(error.LimitExceeded, dump(gpa, bomb, .{ .diagnostics = &diag }));
        try testing.expectEqual(c[1], diag.limit.?);
        try testing.expectEqualStrings(c[0], diag.part());
    }

    // A part that says it is a byte longer than it is, the checksum right.
    const short = try pack(gpa, &.{ package_rels, workbook_rels, workbook, sheet(rows) });
    defer gpa.free(short);
    from = 0;
    while (std.mem.findPos(u8, short, from, "PK\x01\x02")) |i| : (from = i + 4) {
        if (std.mem.startsWith(u8, short[i + 46 ..], "xl/worksheets/sheet1.xml"))
            std.mem.writeInt(u32, short[i + 24 ..][0..4], @intCast(sheet(rows)[1].len + 1), .little);
    }
    try testing.expectError(error.DamagedZip, dump(gpa, short, .{ .diagnostics = &diag }));
    try testing.expectEqualStrings("xl/worksheets/sheet1.xml", diag.part());
    try testing.expectEqual(sheet(rows)[1].len, diag.offset);

    // Deflate data that is none.
    const file = try pack(gpa, &.{ package_rels, workbook_rels, workbook, sheet(rows) });
    defer gpa.free(file);
    const name = std.mem.find(u8, file, "xl/worksheets/sheet1.xml").?;
    @memset(file[name + "xl/worksheets/sheet1.xml".len ..][0..8], 0xff);
    try testing.expectError(error.DamagedZip, dump(gpa, file, .{}));
}

test "a source that fails is told from a damaged file" {
    const gpa = testing.allocator;
    const Failing = struct {
        bytes: []const u8,
        good: *usize,
        fn readAt(context: *const anyopaque, offset: u64, buf: []u8) error{ReadFailed}!usize {
            const f: *const @This() = @ptrCast(@alignCast(context));
            if (f.good.* == 0) return error.ReadFailed;
            f.good.* -= 1;
            const m: xlsx.MemorySource = .{ .bytes = f.bytes };
            return m.source().readAt(offset, buf);
        }
    };
    for ([_]zipstream.WriteMethod{ .deflate, .store }) |method| {
        const file = try packAs(gpa, &.{ package_rels, workbook_rels, workbook, sheet("<row><c><v>1</v></c></row>") }, method);
        defer gpa.free(file);
        var failed: usize = 0;
        for (0..100) |n| {
            var good = n;
            const f: Failing = .{ .bytes = file, .good = &good };
            const source: xlsx.Source = .{ .context = &f, .read_at = Failing.readAt, .size = file.len };
            var book = xlsx.Reader.init(gpa, source, .{}) catch |e| {
                // `zipstream` calls a directory it cannot read a bad one.
                try testing.expect(e == error.ReadFailed or e == error.DamagedZip);
                failed += 1;
                continue;
            };
            defer book.deinit();
            const s = book.openSheet(0) catch |e| {
                try testing.expectEqual(error.ReadFailed, e);
                failed += 1;
                continue;
            };
            defer s.close();
            s.finish() catch |e| {
                try testing.expectEqual(error.ReadFailed, e);
                failed += 1;
                continue;
            };
            break;
        } else return error.TestUnexpectedResult;
        try testing.expect(failed > 5);
    }
}

test "what a row gives stays in place while the row grows" {
    const gpa = testing.allocator;
    var xml: std.Io.Writer.Allocating = .init(gpa);
    defer xml.deinit();
    try xml.writer.writeAll("<worksheet><sheetData>");
    for (0..3) |_| {
        try xml.writer.writeAll("<row>");
        for (0..200) |i| {
            try xml.writer.writeAll("<c t=\"inlineStr\"><is><t>");
            try xml.writer.splatByteAll('a' + @as(u8, @intCast(i % 26)), i * 7);
            try xml.writer.writeAll("</t></is></c>");
        }
        try xml.writer.writeAll("</row>");
    }
    try xml.writer.writeAll("</sheetData></worksheet>");
    const file = try pack(gpa, &.{ package_rels, workbook_rels, workbook, .{ "xl/worksheets/sheet1.xml", xml.written() } });
    defer gpa.free(file);
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(gpa, source.source(), .{});
    defer book.deinit();
    const s = try book.openSheet(0);
    defer s.close();
    var rows: usize = 0;
    while (try s.next()) |row| : (rows += 1) {
        try testing.expectEqual(@as(usize, 200), row.cells.len);
        for (row.cells, 0..) |c, i| {
            try testing.expectEqual(i * 7, c.value.text.len);
            for (c.value.text) |ch| try testing.expectEqual('a' + @as(u8, @intCast(i % 26)), ch);
        }
    }
    try testing.expectEqual(@as(usize, 3), rows);

    // A value that moves while it is read, its first run in the old place.
    const a: [3000]u8 = @splat('a');
    const b: [3000]u8 = @splat('b');
    try expectCells("1: A=\"x\" B=\"" ++ a ++ b ++ "\"\n", "<row><c t=\"str\"><v>x</v></c><c t=\"inlineStr\"><is><r><t>" ++ a ++ "</t></r><r><t>" ++ b ++ "</t></r></is></c></row>", &.{workbook});
}

test "what is not known, or not of the part's namespace, is passed over" {
    const rels = "<Relationships xmlns=\"" ++ rels_ns ++ "\" xmlns:o=\"urn:o\">";
    const good_sheet = "<Relationship Id=\"rId1\" Type=\"x/worksheet\" Target=\"worksheets/sheet1.xml\"/>";
    // Something else with the sheet's id.
    try expectDump("1: A=1\n", &.{ package_rels, .{ "xl/_rels/workbook.xml.rels", rels ++ good_sheet ++ "<Other Id=\"rId1\" Type=\"x/worksheet\" Target=\"none.xml\"/></Relationships>" }, workbook, sheet("<row><c><v>1</v></c></row>") });
    // Another attribute with the name of a relationship.
    try expectDump("1: A=1\n", &.{ package_rels, workbook_rels, .{ "xl/workbook.xml", "<workbook xmlns:r=\"" ++ r_ns ++ "\"><sheets><sheet name=\"S\" r:id=\"rId1\" r:other=\"rId3\"/></sheets></workbook>" }, sheet("<row><c><v>1</v></c></row>") });
    // Shared strings that are not in the package, though a part has their name.
    _ = try expectFail(error.MalformedPart, &.{ package_rels, .{ "xl/_rels/workbook.xml.rels", rels ++ good_sheet ++ "<Relationship Id=\"rId2\" Type=\"x/sharedStrings\" Target=\"sharedStrings.xml\" TargetMode=\"External\"/></Relationships>" }, workbook, sheet("<row><c t=\"s\"><v>0</v></c></row>"), strings("<si/>") }, .{});
}

test "a part's name: in any case; a sheet without a part has none" {
    const gpa = testing.allocator;
    const named = struct {
        fn named(comptime part: []const u8, comptime sheet_name: []const u8) File {
            return .{ part, "<workbook xmlns:r=\"" ++ r_ns ++ "\"><sheets><sheet name=\"" ++ sheet_name ++ "\" r:id=\"a\"/></sheets></workbook>" };
        }
    }.named;
    // A sheet that is elsewhere, and an entry without a name.
    const outside: File = .{ "xl/_rels/workbook.xml.rels", "<Relationships><Relationship Id=\"a\" Type=\"x/worksheet\" Target=\"x.xml\" TargetMode=\"External\"/></Relationships>" };
    const nothing: File = .{ "$", "<worksheet/>" };
    const cases = [_][5]File{
        .{ package_rels, outside, nothing, named("xl/workbook.xml", "right"), .{ "xl/other.xml", "" } },
        .{ package_rels, outside, nothing, named("XL/WORKBOOK.xml", "right"), .{ "xl/other.xml", "" } },
    };
    for (&cases) |*files| {
        const file = try pack(gpa, files);
        defer gpa.free(file);
        // The writer of archives refuses an empty name: `$` becomes the comment.
        var from: usize = 0;
        while (std.mem.findPos(u8, file, from, "PK\x01\x02")) |i| : (from = i + 4) {
            if (file[i + 46] != '$') continue;
            std.mem.writeInt(u16, file[i + 28 ..][0..2], 0, .little);
            std.mem.writeInt(u16, file[i + 32 ..][0..2], 1, .little);
        }
        const source: xlsx.MemorySource = .{ .bytes = file };
        var book = try xlsx.Reader.init(gpa, source.source(), .{});
        defer book.deinit();
        try testing.expectEqualStrings("right", book.sheets[0].name);
        try testing.expect(book.sheets[0].missing);
        try testing.expectError(error.MissingPart, book.openSheet(0));
    }
}

test "styles: what a cell format says, and what it leaves open" {
    const gpa = testing.allocator;
    const file = try pack(gpa, &.{
        package_rels, workbook_rels, workbook, sheet("<row><c s=\"0\"/><c s=\"1\"/><c s=\"2\"/><c s=\"3\"/><c s=\"4\"/><c s=\"5\"/></row>"),
        .{
            "xl/styles.xml",
            \\<styleSheet><numFmts><other numFmtId="14" formatCode="0"/><numFmt numFmtId="170" formatCode="0.0"/><numFmt numFmtId="15" formatCode="GENERAL"/></numFmts>
            \\<fonts><font/><font><b/><strike/><other/></font><font><b val="0"/><strike val="false"/></font><font><b val="?"/><i/></font></fonts>
            \\<cellXfs><xf/><xf numFmtId="14" fontId="1" quotePrefix="1"><other wrapText="1"/><alignment wrapText="1" indent="2"/></xf>
            \\<xf numFmtId="164" fontId="2"/><xf numFmtId="170" fontId="3"/><xf numFmtId="15" fontId="9"/><xf><alignment indent="1"/><other indent="3"/></xf></cellXfs></styleSheet>
        },
    });
    defer gpa.free(file);
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(gpa, source.source(), .{});
    defer book.deinit();
    const s = try book.openSheet(0);
    defer s.close();
    const plain: xlsx.Style = .{ .wrap = false, .quote_prefix = false };
    const want = [_]struct { xlsx.Style, xlsx.Shows }{
        .{ plain, .number },
        .{ .{ .format = .{ .builtin = 14 }, .bold = true, .strike = true, .wrap = true, .indent = 2, .quote_prefix = true }, .date },
        .{ plain, .number },
        .{ .{ .format = .{ .code = "0.0" }, .bold = true, .wrap = false, .quote_prefix = false }, .number },
        .{ plain, .number },
        .{ .{ .indent = 1, .wrap = false, .quote_prefix = false }, .number },
    };
    const row = (try s.next()).?;
    for (want, row.cells) |w, c| {
        try testing.expectEqualDeep(w[0], book.style(c.style));
        try testing.expectEqual(w[1], c.shows);
    }
}

pub const all_parts = [_]File{
    package_rels,
    workbook_rels,
    workbook,
    strings("<si><t>a_x0041_</t></si><si><r><t>b</t></r></si>"),
    formats(&.{164}, &.{"yyyy"}),
    sheetWith("<row><c t=\"s\"><v>1</v></c><c s=\"1\"><f>A1</f><v>40000</v></c><c t=\"inlineStr\"><is><t>x</t></is></c></row>", "<mergeCells><mergeCell ref=\"A1:B1\"/></mergeCells><hyperlinks><hyperlink ref=\"A1\" r:id=\"a\"/></hyperlinks>"),
    .{ "xl/worksheets/_rels/sheet1.xml.rels", "<Relationships><Relationship Id=\"a\" Type=\"x/hyperlink\" Target=\"http://x\"/></Relationships>" },
};

test "every allocation may fail" {
    const gpa = testing.allocator;
    const file = try pack(gpa, &all_parts);
    defer gpa.free(file);
    try testing.checkAllAllocationFailures(gpa, struct {
        fn f(a: Allocator, bytes: []const u8) !void {
            a.free(try dump(a, bytes, .{}));
        }
    }.f, .{file});
}

test "a sheet that did not open for want of memory can be opened again" {
    const file = try pack(testing.allocator, &all_parts);
    defer testing.allocator.free(file);
    var failing = testing.FailingAllocator.init(testing.allocator, .{});
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(failing.allocator(), source.source(), .{});
    defer book.deinit();
    var n: usize = 0;
    const s = while (true) : (n += 1) {
        failing.fail_index = failing.alloc_index + n;
        break book.openSheet(0) catch |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            continue;
        };
    };
    defer s.close();
    failing.fail_index = std.math.maxInt(usize);
    try testing.expect(n > 5);
    try testing.expectEqualStrings("b", (try s.next()).?.cells[0].value.text);
}

/// Peak memory of reading a sheet of `rows` rows that the writer made.
fn peakOf(rows: usize) !usize {
    const gpa = testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var wb = try xlsx.Writer.init(gpa, &out.writer, .{ .level = .fastest });
    defer wb.deinit();
    const sheet1 = try wb.addSheet("S", .{});
    var buf: [32]u8 = undefined;
    for (0..rows) |i| {
        const t = try std.mem.print(&buf, "text {d:0>8}", .{i});
        try sheet1.row(&.{ .{ .value = .{ .text = t } }, .{ .value = .{ .float = 46000 + @as(f64, @floatFromInt(i % 1000)) } }, .{ .value = .{ .date = .{ .year = 2026, .month = 1, .day = 2 } } } }, .{});
    }
    _ = try sheet1.finish();
    try wb.finish();

    var counting: Counting = .{ .child = gpa };
    const source: xlsx.MemorySource = .{ .bytes = out.written() };
    var book = try xlsx.Reader.init(counting.allocator(), source.source(), .{});
    defer book.deinit();
    const s = try book.openSheet(0);
    defer s.close();
    var n: usize = 0;
    while (try s.next()) |row| : (n += 1) {
        try testing.expectEqual(n, row.index);
        try testing.expectEqualStrings(try std.mem.print(&buf, "text {d:0>8}", .{n}), row.cells[0].value.text);
        try testing.expectEqual(46000 + @as(f64, @floatFromInt(n % 1000)), row.cells[1].number.?);
    }
    try testing.expectEqual(rows, n);
    return counting.peak;
}

pub const Counting = struct {
    child: Allocator,
    live: usize = 0,
    peak: usize = 0,

    pub fn allocator(c: *Counting) Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn add(c: *Counting, more: usize, less: usize) void {
        c.live = c.live + more - less;
        c.peak = @max(c.peak, c.live);
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawAlloc(len, a, ra) orelse return null;
        c.add(len, 0);
        return p;
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        if (!c.child.rawResize(m, a, len, ra)) return false;
        c.add(len, m.len);
        return true;
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawRemap(m, a, len, ra) orelse return null;
        c.add(len, m.len);
        return p;
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.child.rawFree(m, a, ra);
        c.live -= m.len;
    }
};

test "memory does not depend on the number of rows" {
    const small = try peakOf(1_000);
    const large = try peakOf(200_000);
    // A text that lies across two windows is put together in a small buffer.
    try testing.expect(large <= small + 1024);
    try testing.expect(large < 512 << 10);
}
