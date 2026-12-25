// SPDX-License-Identifier: MIT
// The expected XML of panes, the autofilter's name, hyperlinks and outline
// rows follows the reference files of XlsxWriter (BSD-2-Clause, commit
// 6cb4444f8b38c2fe0a8b7668bb7e94d8f57113b3, xlsxwriter/test/comparison); see
// ../NOTICE.

//! The package read back through `zipstream`, and what it must hold.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const zipstream = @import("zipstream");
const xlsx = @import("root.zig");

/// The bytes of a part of the workbook `file`, the caller's to free.
pub fn readPart(gpa: Allocator, file: []const u8, name: []const u8) ![]u8 {
    const source: zipstream.MemorySource = .{ .bytes = file };
    var archive: zipstream.Archive = undefined;
    try archive.initSource(gpa, source.source(), .{});
    defer archive.deinit();
    const entry = archive.find(name) orelse return error.NoSuchPart;
    const window = try gpa.alloc(u8, std.compress.flate.max_window_len);
    defer gpa.free(window);
    const er = try gpa.create(zipstream.EntryReader);
    defer gpa.destroy(er);
    try er.init(&archive, entry, window);
    defer er.deinit();
    return er.reader().allocRemaining(gpa, .unlimited);
}

const Book = struct {
    out: std.Io.Writer.Allocating,
    wb: xlsx.Writer,

    fn init(b: *Book) !void {
        b.out = .init(testing.allocator);
        errdefer b.out.deinit();
        b.wb = try .init(testing.allocator, &b.out.writer, .{});
    }

    fn deinit(b: *Book) void {
        b.wb.deinit();
        b.out.deinit();
    }

    /// The bytes of a part of the finished file, the caller's to free.
    fn part(b: *Book, name: []const u8) ![]u8 {
        return readPart(testing.allocator, b.out.written(), name);
    }

    fn expectIn(b: *Book, name: []const u8, expected: []const u8) !void {
        const got = try b.part(name);
        defer testing.allocator.free(got);
        if (std.mem.find(u8, got, expected) == null) {
            std.debug.print("\nnot in {s}:\n{s}\ngot:\n{s}\n", .{ name, expected, got });
            return error.TestExpectedEqual;
        }
    }

    fn expectNotIn(b: *Book, name: []const u8, unexpected: []const u8) !void {
        const got = try b.part(name);
        defer testing.allocator.free(got);
        try testing.expect(std.mem.find(u8, got, unexpected) == null);
    }
};

const sheet1 = "xl/worksheets/sheet1.xml";

test "a sheet: every kind of cell" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const bold = try b.wb.style(.{ .bold = true });
    const money = try b.wb.style(.{ .format = .{ .code = "#,##0.00\" Kč\"" } });
    const s = try b.wb.addSheet("Faktury", .{});
    try s.row(&.{
        .{ .value = .{ .text = "Částka" }, .style = bold },
        .{ .value = .empty },
        .{ .value = .empty, .style = money },
        .{ .value = .{ .text = "" } },
    }, .{});
    try s.row(&.{
        .{ .value = .{ .number = "1234.50" }, .style = money },
        .{ .value = .{ .boolean = true } },
        .{ .value = .{ .date = .{ .year = 2026, .month = 1, .day = 1 } } },
        .{ .value = .{ .time = .{ .hour = 6 } } },
        .{ .value = .{ .datetime = .{ .date = .{ .year = 2026, .month = 1, .day = 1 }, .time = .{ .hour = 12 } } } },
        .{ .value = .{ .float = -0.25 } },
        .{ .value = .{ .float = 1e300 } },
    }, .{});
    try s.row(&.{
        .{ .value = .{ .text = "=1+1" } },
        .{ .value = .{ .number = "12345678901234567890" } },
        .{ .value = .{ .number = "NaN" } },
        .{ .value = .{ .text = "a\r\nb" } },
        .{ .value = .{ .text = " x " } },
    }, .{});
    const report = try s.finish();
    try b.wb.finish();

    try testing.expectEqual(@as(u32, 3), report.rows);
    try testing.expectEqual(@as(u64, 2), report.numbers_as_text);
    // NULL writes no cell, the empty text writes one.
    try b.expectIn(sheet1,
        \\<row r="1"><c r="A1" s="1" t="inlineStr"><is><t>Částka</t></is></c><c r="C1" s="2"/><c r="D1" t="inlineStr"><is><t></t></is></c></row>
    );
    try b.expectIn(sheet1,
        \\<row r="2"><c r="A2" s="2"><v>1234.50</v></c><c r="B2" t="b"><v>1</v></c><c r="C2" s="3"><v>46023</v></c><c r="D2" s="4"><v>0.25</v></c><c r="E2" s="5"><v>46023.5</v></c><c r="F2"><v>-0.25</v></c><c r="G2"><v>1e300</v></c></row>
    );
    // A formula in a text stays text, marked as typed after an apostrophe.
    try b.expectIn(sheet1, "<c r=\"A3\" s=\"6\" t=\"inlineStr\"><is><t>=1+1</t></is></c>");
    try b.expectNotIn(sheet1, "<f>");
    try b.expectIn(sheet1, "<c r=\"B3\" t=\"inlineStr\"><is><t>12345678901234567890</t></is></c>");
    try b.expectIn(sheet1, "<c r=\"D3\" s=\"7\" t=\"inlineStr\"><is><t>a\nb</t></is></c>");
    try b.expectIn(sheet1, "<t xml:space=\"preserve\"> x </t>");

    try b.expectIn("xl/styles.xml", "<numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"#,##0.00&quot; Kč&quot;\"/></numFmts>");
    try b.expectIn("xl/styles.xml", "<cellXfs count=\"8\">");
    try b.expectIn("xl/styles.xml", "<xf numFmtId=\"14\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"1\"/>");
    try b.expectIn("xl/styles.xml", "quotePrefix=\"1\"");
    try b.expectIn("xl/styles.xml", "<alignment wrapText=\"1\"/>");
    try b.expectNotIn("xl/workbook.xml", "calcPr");
}

test "a sheet that may pass 4 GiB is written with zip64 records, and only that one" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("Big", .{ .zip64 = true });
    try s.row(&.{.{ .value = .{ .text = "x" } }}, .{});
    _ = try s.finish();
    const t = try b.wb.addSheet("Small", .{});
    try t.row(&.{.{ .value = .{ .text = "y" } }}, .{});
    _ = try t.finish();
    try b.wb.finish();
    const file = b.out.written();
    // The local header asks for version 45 and has the zip64 extra; the
    // second sheet's stays as it was.
    var at: usize = 0;
    var seen: usize = 0;
    while (std.mem.findPos(u8, file, at, "PK\x03\x04")) |i| : (at = i + 4) {
        const name_len = std.mem.readInt(u16, file[i + 26 ..][0..2], .little);
        const name = file[i + 30 ..][0..name_len];
        const version = std.mem.readInt(u16, file[i + 4 ..][0..2], .little);
        if (std.mem.eql(u8, name, sheet1)) {
            try testing.expectEqual(45, version);
            try testing.expectEqual(0xffffffff, std.mem.readInt(u32, file[i + 18 ..][0..4], .little));
            seen += 1;
        } else if (std.mem.eql(u8, name, "xl/worksheets/sheet2.xml")) {
            try testing.expectEqual(20, version);
            seen += 1;
        }
    }
    try testing.expectEqual(2, seen);
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(testing.allocator, source.source(), .{});
    defer book.deinit();
    const r = try book.openSheet(0);
    defer r.close();
    try testing.expectEqualStrings("x", (try r.next()).?.cells[0].value.text);
    try testing.expectEqual(null, try r.next());
}

test "error values" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    try s.row(&.{ .{ .value = .{ .err = "#N/A" } }, .{ .value = .{ .err = "#<" }, .formula = "1/0" } }, .{});
    const long: [256]u8 = @splat('#');
    for ([_][]const u8{ "", "#", "N/A", "#N/A ", "#\n", "#\xff", &long }) |bad|
        try testing.expectError(error.BadErrorValue, s.row(&.{.{ .value = .{ .err = bad } }}, .{}));
    try s.row(&.{.{ .value = .{ .err = long[1..] } }}, .{});
    _ = try s.finish();
    try b.wb.finish();
    try b.expectIn(sheet1, "<row r=\"1\"><c r=\"A1\" t=\"e\"><v>#N/A</v></c><c r=\"B1\" t=\"e\"><f>1/0</f><v>#&lt;</v></c></row><row r=\"2\">");
}

test "frozen panes, widths, autofilter and its name" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("Data", .{
        .columns = &.{ .{ .width_px = 120 }, .{}, .{ .width_px = 5000 } },
        .frozen_rows = 1,
        .frozen_columns = 1,
    });
    try s.row(&.{.{ .value = .{ .text = "h" } }}, .{});
    try s.autofilter(.{ .first_row = 0, .last_row = 50, .first_col = 0, .last_col = 3 });
    try testing.expectError(error.BadRange, s.autofilter(.{ .first_row = 1, .last_row = 0, .first_col = 0, .last_col = 0 }));
    try testing.expectError(error.BadRange, s.autofilter(.{ .first_row = 0, .last_row = 0, .first_col = 1, .last_col = 0 }));
    _ = try s.finish();
    const t = try b.wb.addSheet("It's two", .{ .frozen_columns = 2 });
    try t.autofilter(.{ .first_row = 0, .last_row = 1, .first_col = 26, .last_col = 27 });
    _ = try t.finish();
    const u = try b.wb.addSheet("Rows", .{ .frozen_rows = 2 });
    _ = try u.finish();
    try b.wb.finish();

    try b.expectIn(sheet1, "<pane xSplit=\"1\" ySplit=\"1\" topLeftCell=\"B2\" activePane=\"bottomRight\" state=\"frozen\"/>");
    try b.expectIn("xl/worksheets/sheet2.xml", "<pane xSplit=\"2\" topLeftCell=\"C1\" activePane=\"topRight\" state=\"frozen\"/>");
    try b.expectIn("xl/worksheets/sheet3.xml", "<pane ySplit=\"2\" topLeftCell=\"A3\" activePane=\"bottomLeft\" state=\"frozen\"/>");
    // 120 px in steps of 1/256 of a 7 px digit, and the cap.
    try b.expectIn(sheet1, "<cols><col min=\"1\" max=\"1\" width=\"17.140625\" customWidth=\"1\"/><col min=\"3\" max=\"3\" width=\"255\" customWidth=\"1\"/></cols>");
    try b.expectIn(sheet1, "</sheetData><autoFilter ref=\"A1:D51\"/><pageMargins");
    try b.expectIn("xl/workbook.xml", "<definedNames><definedName name=\"_xlnm._FilterDatabase\" localSheetId=\"0\" hidden=\"1\">Data!$A$1:$D$51</definedName>" ++
        "<definedName name=\"_xlnm._FilterDatabase\" localSheetId=\"1\" hidden=\"1\">'It''s two'!$AA$1:$AB$2</definedName></definedNames>");
    try b.expectIn("xl/workbook.xml", "<sheet name=\"It's two\" sheetId=\"2\" r:id=\"rId2\"/>");
    try b.expectIn("xl/_rels/workbook.xml.rels", "Id=\"rId4\"");
    try b.expectIn("xl/_rels/workbook.xml.rels", "Target=\"styles.xml\"");
    try b.expectIn("[Content_Types].xml", "/xl/worksheets/sheet3.xml");
}

test "the elements of a sheet stand in the order Excel requires" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{
        .columns = &.{.{ .width_px = 10 }},
        .frozen_rows = 1,
        .max_outline = 2,
        .summary_above = true,
    });
    try s.row(&.{.{ .value = .{ .link = .{ .url = "https://example.com/", .text = "x" } } }}, .{});
    try s.autofilter(.{ .first_row = 0, .last_row = 0, .first_col = 0, .last_col = 0 });
    _ = try s.finish();
    try b.wb.finish();

    const got = try b.part(sheet1);
    defer testing.allocator.free(got);
    var at: usize = 0;
    for ([_][]const u8{
        "<worksheet ",  "<sheetPr>",    "<sheetViews>", "<sheetFormatPr ", "<cols>",
        "<sheetData>",  "<row ",        "</sheetData>", "<autoFilter ",    "<hyperlinks>",
        "<pageMargins", "</worksheet>",
    }) |tag| {
        const found = std.mem.findPos(u8, got, at, tag) orelse {
            std.debug.print("{s} missing or out of order in:\n{s}\n", .{ tag, got });
            return error.TestExpectedEqual;
        };
        at = found + tag.len;
    }
}

test "outline levels, indent and formulas with their value" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const deep = try b.wb.style(.{ .indent = 2 });
    const s = try b.wb.addSheet("S", .{ .max_outline = 2, .summary_above = true });
    try s.row(&.{
        .{ .value = .{ .text = "group" } },
        .{ .value = .{ .number = "7" }, .formula = "SUBTOTAL(9,B2:B3)" },
        .{ .value = .{ .text = "a<b" }, .formula = "IF(B2<3,\"a<b\",\"\")" },
        .{ .value = .{ .boolean = false }, .formula = "B2>9" },
    }, .{});
    try s.row(&.{ .{ .value = .{ .text = "child" }, .style = deep }, .{ .value = .{ .number = "3" } } }, .{ .outline = 1 });
    try s.row(&.{ .{ .value = .{ .text = "grandchild" } }, .{ .value = .{ .number = "4" } } }, .{ .outline = 2 });
    try testing.expectError(error.BadOutline, s.row(&.{}, .{ .outline = 3 }));
    _ = try s.finish();
    try b.wb.finish();

    try b.expectIn(sheet1, "<sheetPr><outlinePr summaryBelow=\"0\"/></sheetPr>");
    try b.expectIn(sheet1, "outlineLevelRow=\"2\"");
    try b.expectIn(sheet1, "<c r=\"B1\"><f>SUBTOTAL(9,B2:B3)</f><v>7</v></c>");
    try b.expectIn(sheet1, "<c r=\"C1\" t=\"str\"><f>IF(B2&lt;3,&quot;a&lt;b&quot;,&quot;&quot;)</f><v>a&lt;b</v></c>");
    try b.expectIn(sheet1, "<c r=\"D1\" t=\"b\"><f>B2&gt;9</f><v>0</v></c>");
    try b.expectIn(sheet1, "<row r=\"2\" outlineLevel=\"1\">");
    try b.expectIn(sheet1, "<row r=\"3\" outlineLevel=\"2\">");
    try b.expectIn("xl/styles.xml", "<alignment horizontal=\"left\" indent=\"2\"/>");
    try b.expectNotIn("xl/workbook.xml", "calcPr");
}

test "a formula without a value asks for recalculation" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    try s.row(&.{.{ .formula = "1+1" }}, .{});
    _ = try s.finish();
    try b.wb.finish();
    try b.expectIn(sheet1, "<c r=\"A1\"><f>1+1</f></c>");
    try b.expectIn("xl/workbook.xml", "<calcPr fullCalcOnLoad=\"1\"/></workbook>");
}

test "hyperlinks, their relationships and what does not fit" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    const long: [cell_url_max - 8]u8 = @splat('a');
    var too_long: [long.len + 9]u8 = undefined;
    const bad = try std.mem.print(&too_long, "https://{s}b", .{long});
    try s.row(&.{
        .{ .value = .{ .link = .{ .url = "http://www.perl.org/", .text = "Perl" } } },
        .{ .value = .{ .link = .{ .url = "mailto:a@example.com?subject=a b&x=%20", .text = "mail" } } },
        .{ .value = .{ .link = .{ .url = bad, .text = "long" } } },
        .{ .value = .{ .link = .{ .url = "", .text = "none" } } },
    }, .{});
    try testing.expectError(error.BadUrl, s.row(&.{.{ .value = .{ .link = .{ .url = "a\nb", .text = "" } } }}, .{}));
    const report = try s.finish();
    try b.wb.finish();

    try testing.expectEqual(@as(u64, 2), report.links_dropped);
    try b.expectIn(sheet1, "<hyperlinks><hyperlink ref=\"A1\" r:id=\"rId1\"/><hyperlink ref=\"B1\" r:id=\"rId2\"/></hyperlinks>");
    try b.expectIn("xl/worksheets/_rels/sheet1.xml.rels", "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"http://www.perl.org/\" TargetMode=\"External\"/>");
    try b.expectIn("xl/worksheets/_rels/sheet1.xml.rels", "Target=\"mailto:a@example.com?subject=a%20b&amp;x=%20\"");
    // A dropped link is plain text in the default style.
    try b.expectIn(sheet1, "<c r=\"C1\" t=\"inlineStr\"><is><t>long</t></is></c>");
}
const cell_url_max = xlsx.max_url;

test "a link's address is a valid URI reference: every % is an escape, one # at most" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    // Longer than the limit only once its `%` are written as `%25`.
    const long: [cell_url_max - 9]u8 = @splat('a');
    var grows: [cell_url_max]u8 = undefined;
    const bad = try std.mem.print(&grows, "https://{s}%", .{long});
    for ([_][]const u8{
        "https://x/?d=100%",
        "https://x/?a=%zz&b=%2&c=%41&d=%g1&e=%1g",
        "https://x/#a#b",
        bad,
    }) |url| try s.row(&.{.{ .value = .{ .link = .{ .url = url, .text = "x" } } }}, .{});
    const report = try s.finish();
    try b.wb.finish();
    const rels = "xl/worksheets/_rels/sheet1.xml.rels";
    try b.expectIn(rels, "Target=\"https://x/?d=100%25\"");
    try b.expectIn(rels, "Target=\"https://x/?a=%25zz&amp;b=%252&amp;c=%41&amp;d=%25g1&amp;e=%251g\"");
    try b.expectIn(rels, "Target=\"https://x/#a%23b\"");
    try testing.expectEqual(@as(u64, 1), report.links_dropped);
}

test "a name, formula or format code a reader might unescape is refused" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    try testing.expectError(error.BadSheetName, b.wb.addSheet("a_x0041_", .{}));
    try testing.expectError(error.BadStyle, b.wb.style(.{ .format = .{ .code = "0\"_x0041_\"" } }));
    const s = try b.wb.addSheet("a_x0041", .{});
    try testing.expectError(error.BadFormula, s.row(&.{.{ .formula = "\"_x000d_\"" }}, .{}));
    _ = try s.finish();
}

test "a date-time stays on its day and in the calendar" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    const last: xlsx.Date = .{ .year = 9999, .month = 12, .day = 31 };
    const night: xlsx.Time = .{ .hour = 23, .minute = 59, .second = 59, .microsecond = 999_999 };
    try testing.expectError(error.DateOutOfRange, s.row(&.{
        .{ .value = .{ .datetime = .{ .date = last, .time = .{ .hour = 24 } } } },
    }, .{}));
    try s.row(&.{
        .{ .value = .{ .datetime = .{ .date = last, .time = night } } },
        .{ .value = .{ .datetime = .{ .date = .{ .year = 1900, .month = 2, .day = 28 }, .time = .{ .hour = 24 } } } },
        .{ .value = .{ .datetime = .{ .date = .{ .year = 2026, .month = 1, .day = 1 }, .time = .{ .hour = 24 } } } },
    }, .{});
    _ = try s.finish();
    try b.wb.finish();
    // The double next below 2958466: the sum of the parts rounds up to it.
    try b.expectIn(sheet1, "<v>2958465.9999999995</v>");
    // Day 60 is no day: midnight after 28 February is 1 March.
    try b.expectIn(sheet1, "<v>61</v>");
    try b.expectIn(sheet1, "<v>46024</v>");
}

test "a float Excel cannot hold is text, and counted" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    try s.row(&.{
        .{ .value = .{ .float = 1.7e308 } },
        .{ .value = .{ .float = -5e-324 } },
        .{ .value = .{ .float = 9.99999999999999e307 } },
        .{ .value = .{ .float = 0 } },
        .{ .value = .{ .float = 1e-300 } },
    }, .{});
    const report = try s.finish();
    try b.wb.finish();
    try testing.expectEqual(@as(u64, 2), report.numbers_as_text);
    try b.expectIn(sheet1, "<is><t>1.7e308</t></is>");
    try b.expectIn(sheet1, "<is><t>-5e-324</t></is>");
    try b.expectIn(sheet1, "<c r=\"C1\"><v>9.99999999999999e307</v></c><c r=\"D1\"><v>0</v></c><c r=\"E1\"><v>1e-300</v></c>");
}

test "a narrow column is not hidden, names that are values are quoted" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("True", .{ .columns = &.{ .{ .width_px = 0.01 }, .{ .width_px = 0 }, .{ .width_px = -1 }, .{ .width_px = std.math.nan(f32) } } });
    try s.autofilter(.{ .first_row = 0, .last_row = 0, .first_col = 0, .last_col = 0 });
    _ = try s.finish();
    try testing.expectError(error.SheetClosed, s.autofilter(.{ .first_row = 0, .last_row = 0, .first_col = 0, .last_col = 0 }));
    try b.wb.finish();
    try b.expectIn(sheet1, "<cols><col min=\"1\" max=\"1\" width=\"0.00390625\" customWidth=\"1\"/></cols>");
    try b.expectIn("xl/workbook.xml", ">'True'!$A$1:$A$1<");
}

test "a formula's length is counted in characters" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    // 8192 characters in 12 288 bytes, then one more.
    const wide: [4096][3]u8 = @splat("aé".*);
    const formula: []const u8 = @ptrCast(&wide);
    try s.row(&.{.{ .formula = formula }}, .{});
    try testing.expectError(error.BadFormula, s.row(&.{.{ .formula = formula ++ "a" }}, .{}));
    _ = try s.finish();
}

test "only a plain text is marked as typed after an apostrophe" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    try s.row(&.{ .{ .value = .{ .link = .{ .url = "https://x/", .text = "=1+1" } } }, .{ .formula = "A1", .value = .{ .text = "=1+1" } } }, .{});
    _ = try s.finish();
    try b.wb.finish();
    try b.expectNotIn("xl/styles.xml", "quotePrefix");
}

test "a long text is cut and counted" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const long = try testing.allocator.alloc(u8, xlsx.max_cell_units + 3);
    defer testing.allocator.free(long);
    @memset(long, 'x');
    // A surrogate pair across the limit goes as a whole.
    @memcpy(long[xlsx.max_cell_units - 1 ..], "\u{1F600}");
    const s = try b.wb.addSheet("S", .{});
    try s.row(&.{.{ .value = .{ .text = long } }}, .{});
    const report = try s.finish();
    try b.wb.finish();
    try testing.expectEqual(@as(u64, 1), report.cut_texts);
    // Exactly the units before the pair.
    const got = try b.part(sheet1);
    defer testing.allocator.free(got);
    const from = std.mem.find(u8, got, "<t>").? + "<t>".len;
    try testing.expectEqual(from + xlsx.max_cell_units - 1, std.mem.findPos(u8, got, from, "</t></is></c></row>").?);
}

test "a refused row writes nothing" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    const ok: xlsx.Cell = .{ .value = .{ .text = "first" } };
    const Case = struct { cell: xlsx.Cell, err: anyerror };
    for ([_]Case{
        .{ .cell = .{ .value = .{ .text = "\xff" } }, .err = error.InvalidUtf8 },
        .{ .cell = .{ .value = .{ .number = "1,5" } }, .err = error.InvalidNumber },
        .{ .cell = .{ .value = .{ .float = std.math.nan(f64) } }, .err = error.NotFinite },
        .{ .cell = .{ .value = .{ .date = .{ .year = 1899, .month = 12, .day = 31 } } }, .err = error.DateOutOfRange },
        .{ .cell = .{ .value = .{ .time = .{ .hour = 25 } } }, .err = error.InvalidDate },
        .{ .cell = .{ .formula = "=1" }, .err = error.BadFormula },
        .{ .cell = .{ .formula = "" }, .err = error.BadFormula },
        .{ .cell = .{ .formula = "1", .value = .{ .link = .{ .url = "https://x/", .text = "x" } } }, .err = error.BadFormula },
        .{ .cell = .{ .value = .{ .link = .{ .url = "https://x/", .text = "\xff" } } }, .err = error.InvalidUtf8 },
        .{ .cell = .{ .style = @fromBackingInt(7) }, .err = error.BadStyle },
    }) |c| try testing.expectError(c.err, s.row(&.{ ok, c.cell }, .{}));
    try s.row(&.{ok}, .{});
    const report = try s.finish();
    try b.wb.finish();
    try testing.expectEqual(@as(u32, 1), report.rows);
    try b.expectIn(sheet1, "<sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>first</t></is></c></row></sheetData>");
}

test "limits and the order of calls" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    try testing.expectError(error.NoSheet, b.wb.finish());
    try testing.expectError(error.BadSheetName, b.wb.addSheet("a/b", .{}));
    const columns = try testing.allocator.alloc(xlsx.Column, xlsx.max_columns + 1);
    defer testing.allocator.free(columns);
    @memset(columns, .{});
    try testing.expectError(error.TooManyColumns, b.wb.addSheet("S", .{ .columns = columns }));
    try testing.expectError(error.TooManyColumns, b.wb.addSheet("S", .{ .frozen_columns = xlsx.max_columns }));
    try testing.expectError(error.TooManyRows, b.wb.addSheet("S", .{ .frozen_rows = xlsx.max_rows }));
    const s = try b.wb.addSheet("Účty", .{});
    try testing.expectError(error.SheetOpen, b.wb.addSheet("T", .{}));
    try testing.expectError(error.SheetOpen, b.wb.finish());
    const cells = try testing.allocator.alloc(xlsx.Cell, xlsx.max_columns + 1);
    defer testing.allocator.free(cells);
    @memset(cells, .{});
    try testing.expectError(error.TooManyColumns, s.row(cells, .{}));
    try testing.expectError(error.TooManyRows, s.autofilter(.{ .first_row = 0, .last_row = xlsx.max_rows, .first_col = 0, .last_col = 0 }));
    try testing.expectError(error.TooManyColumns, s.autofilter(.{ .first_row = 0, .last_row = 0, .first_col = 0, .last_col = xlsx.max_columns }));
    // As if the sheet had all the links it may have.
    const a_link: xlsx.Cell = .{ .value = .{ .link = .{ .url = "https://x/", .text = "x" } } };
    try s.links.ensureTotalCapacity(testing.allocator, xlsx.max_links);
    s.links.items.len = xlsx.max_links - 1;
    try s.row(&.{ a_link, a_link }, .{});
    try testing.expectEqual(@as(u64, 1), s.report.links_dropped);
    s.links.items.len = 0;
    s.report.rows = xlsx.max_rows;
    try testing.expectError(error.TooManyRows, s.row(&.{}, .{}));
    _ = try s.finish();
    try testing.expectError(error.SheetClosed, s.row(&.{}, .{}));
    try testing.expectError(error.SheetClosed, s.finish());
    // Excel takes these for one name.
    try testing.expectError(error.BadSheetName, b.wb.addSheet("ÚČTY", .{}));
    // But not these.
    for ([_][]const u8{ "Účt", "Účty2" }) |name| _ = try (try b.wb.addSheet(name, .{})).finish();
    try b.wb.finish();
    try testing.expectError(error.Finished, b.wb.finish());
    try testing.expectError(error.Finished, b.wb.addSheet("T", .{}));
}

test "an abandoned sheet is released" {
    var b: Book = undefined;
    try b.init();
    defer b.deinit();
    const s = try b.wb.addSheet("S", .{});
    try s.row(&.{.{ .value = .{ .link = .{ .url = "https://example.com/", .text = "x" } } }}, .{});
}

test "a failed write leaves the writer broken" {
    var buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&buf);
    var wb = try xlsx.Writer.init(testing.allocator, &out, .{});
    defer wb.deinit();
    const failed = blk: {
        const s = wb.addSheet("S", .{}) catch break :blk true;
        // Rows that do not compress, until the buffer is full.
        var prng = std.Random.DefaultPrng.init(1);
        var t: [1024]u8 = undefined;
        for (0..1000) |_| {
            for (&t) |*c| c.* = 'a' + prng.random().uintLessThan(u8, 26);
            s.row(&.{.{ .value = .{ .text = &t } }}, .{}) catch break :blk true;
        }
        break :blk false;
    };
    try testing.expect(failed);
    try testing.expectError(error.Broken, wb.finish());
}

fn write(gpa: Allocator, out: *std.Io.Writer, rows: u32) !void {
    var wb = try xlsx.Writer.init(gpa, out, .{});
    defer wb.deinit();
    const money = try wb.style(.{ .format = .{ .builtin = 4 } });
    const s = try wb.addSheet("S", .{ .frozen_rows = 1 });
    for (0..rows) |i| {
        var buf: [16]u8 = undefined;
        const n = try std.mem.print(&buf, "{d}.25", .{i});
        try s.row(&.{
            .{ .value = .{ .number = n }, .style = money },
            .{ .value = .{ .text = "Faktura za služby" } },
            .{ .value = .{ .date = .{ .year = 2026, .month = 12, .day = 1 } } },
        }, .{});
    }
    _ = try s.finish();
    try wb.finish();
}

/// Keeps the most bytes that were allocated at one time.
const Peak = struct {
    child: Allocator,
    now: usize = 0,
    most: usize = 0,

    fn allocator(p: *Peak) Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn move(p: *Peak, old: usize, new: usize) void {
        p.now = p.now - old + new;
        p.most = @max(p.most, p.now);
    }

    fn alloc(ctx: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        const got = p.child.rawAlloc(n, a, ra) orelse return null;
        p.move(0, n);
        return got;
    }

    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        if (!p.child.rawResize(m, a, n, ra)) return false;
        p.move(m.len, n);
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        const got = p.child.rawRemap(m, a, n, ra) orelse return null;
        p.move(m.len, n);
        return got;
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        p.child.rawFree(m, a, ra);
        p.move(m.len, 0);
    }
};

test "memory does not grow with the rows" {
    var most: [2]usize = undefined;
    for ([_]u32{ 1_000, 100_000 }, &most) |rows, *m| {
        var peak: Peak = .{ .child = testing.allocator };
        var sink: std.Io.Writer.Discarding = .init(&.{});
        try write(peak.allocator(), &sink.writer, rows);
        m.* = peak.most;
    }
    try testing.expect(most[1] <= most[0] + 4096);
    try testing.expect(most[1] < 2 * 1024 * 1024);
}

test "the same calls give the same bytes" {
    var a: std.Io.Writer.Allocating = .init(testing.allocator);
    defer a.deinit();
    var b: std.Io.Writer.Allocating = .init(testing.allocator);
    defer b.deinit();
    try write(testing.allocator, &a.writer, 100);
    try write(testing.allocator, &b.writer, 100);
    try testing.expectEqualSlices(u8, a.written(), b.written());
}

test "allocation failures leak nothing" {
    const S = struct {
        fn run(gpa: Allocator) !void {
            var sink: std.Io.Writer.Allocating = .init(testing.allocator);
            defer sink.deinit();
            var wb = try xlsx.Writer.init(gpa, &sink.writer, .{});
            defer wb.deinit();
            const bold = try wb.style(.{ .bold = true, .format = .{ .code = "0.0" } });
            const s = try wb.addSheet("S", .{});
            try s.row(&.{.{ .value = .{ .link = .{ .url = "https://example.com/", .text = "x" } }, .style = bold }}, .{});
            try s.autofilter(.{ .first_row = 0, .last_row = 0, .first_col = 0, .last_col = 0 });
            _ = try s.finish();
            try wb.finish();
        }
    };
    // A writer that fails to grow reports `WriteFailed`, not `OutOfMemory`.
    var fail: usize = 0;
    while (true) : (fail += 1) {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail });
        S.run(failing.allocator()) catch |e| {
            try testing.expect(e == error.OutOfMemory or e == error.WriteFailed);
            continue;
        };
        if (!failing.has_induced_failure) break;
    }
}

/// Every call of a small workbook with two sheets, stopping at the first error.
fn small(wb: *xlsx.Writer) !void {
    const bold = try wb.style(.{ .bold = true, .format = .{ .code = "0.0" } });
    const s = try wb.addSheet("A", .{ .frozen_rows = 1, .columns = &.{.{ .width_px = 60 }}, .max_outline = 1 });
    try s.row(&.{
        .{ .value = .{ .link = .{ .url = "https://example.com/a b", .text = "x" } }, .style = bold },
        .{ .value = .{ .number = "1.5" } },
        .{ .value = .{ .text = "a\x01" }, .formula = "1+1" },
    }, .{ .outline = 1 });
    try s.autofilter(.{ .first_row = 0, .last_row = 0, .first_col = 0, .last_col = 2 });
    _ = try s.finish();
    _ = try (try wb.addSheet("B", .{})).finish();
    try wb.finish();
}

test "a destination that fails at any byte is an error, and the writer stays usable only to say so" {
    var whole: std.Io.Writer.Allocating = .init(testing.allocator);
    defer whole.deinit();
    {
        var wb = try xlsx.Writer.init(testing.allocator, &whole.writer, .{});
        defer wb.deinit();
        try small(&wb);
    }
    const len = whole.written().len;
    const buf = try testing.allocator.alloc(u8, len);
    defer testing.allocator.free(buf);
    for (0..len) |n| {
        var out: std.Io.Writer = .fixed(buf[0..n]);
        var wb = try xlsx.Writer.init(testing.allocator, &out, .{});
        defer wb.deinit();
        try testing.expectError(error.WriteFailed, small(&wb));
        try testing.expectError(error.Broken, wb.finish());
        try testing.expectError(error.Broken, wb.addSheet("C", .{}));
    }
}
