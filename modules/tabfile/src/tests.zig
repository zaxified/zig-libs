// SPDX-License-Identifier: MIT

//! Whole files: the copy, the recognition and the rows of both formats.

const std = @import("std");
const testing = std.testing;
const zipstream = @import("zipstream");
const encoding = @import("encoding");
const xlsx = @import("xlsx");
const tabfile = @import("root.zig");

const io = testing.io;
const gpa = testing.allocator;

/// The chosen file and the private copy of it, in a directory of their own.
pub const Files = struct {
    dir: testing.TmpDir,
    input: std.Io.File,
    private: std.Io.File,

    pub fn init() !Files {
        var dir = testing.tmpDir(.{});
        errdefer dir.cleanup();
        const input = try dir.dir.createFile(io, "in", .{ .read = true });
        errdefer input.close(io);
        const private = try dir.dir.createFile(io, "private", .{ .read = true });
        return .{ .dir = dir, .input = input, .private = private };
    }

    pub fn deinit(f: *Files) void {
        f.input.close(io);
        f.private.close(io);
        f.dir.cleanup();
    }

    pub fn put(f: *Files, bytes: []const u8) !void {
        try f.input.writePositionalAll(io, bytes, 0);
        try f.input.setLength(io, bytes.len);
    }

    fn copy(f: *Files, bytes: []const u8, options: tabfile.CopyOptions) !tabfile.Copy {
        try f.put(bytes);
        return tabfile.copy(io, f.input, f.private, options);
    }

    fn open(f: *Files, bytes: []const u8, options: tabfile.Options) !*tabfile.Source {
        _ = try f.copy(bytes, .{});
        return tabfile.Source.open(gpa, io, f.private, options);
    }
};

/// A row as text: `3:a|b` with marks in front of the colon.
fn print(out: *std.Io.Writer, row: tabfile.Row) !void {
    try out.print("{d}", .{row.at});
    switch (row.place) {
        .above => try out.writeAll(" above"),
        .header => try out.writeAll(" header"),
        .data => {},
    }
    if (row.hidden) try out.writeAll(" hidden");
    if (row.total) |t| try out.print(" total({t})", .{t});
    if (row.outside != 0) try out.print(" outside({d})", .{row.outside});
    try out.writeByte(':');
    for (row.cells, 0..) |c, i| {
        if (i != 0) try out.writeByte('|');
        switch (c) {
            .empty => {},
            .text => |t| try out.writeAll(t),
            .number => |n| try out.print("n {s} [{s}]", .{ n.raw, n.format }),
            .boolean => |v| try out.print("{}", .{v}),
            .date => |d| try out.print("d {d}-{d}-{d}", .{ d.year, d.month, d.day }),
            .time => |t| try out.print("t {d}:{d}", .{ t.hour, t.minute }),
            .datetime => |d| try out.print("dt {d}-{d}-{d} {d}:{d}", .{ d.date.year, d.date.month, d.date.day, d.time.hour, d.time.minute }),
            .bad => |b| try out.print("!{t} {s}", .{ b.why, b.raw }),
        }
    }
    try out.writeByte('\n');
}

fn expectRows(source: *tabfile.Source, want: []const u8) !void {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    while (try source.next()) |row| try print(&out.writer, row);
    try testing.expectEqualStrings(want, out.written());
}

const sentence = "Žluťoučký kůň;Šíleně\n1;2\n";

fn expectCopy(f: *Files, bytes: []const u8, want: []const u8) !tabfile.Copy {
    const result = try f.copy(bytes, .{});
    var buf: [256]u8 = undefined;
    const got = buf[0..try f.private.readPositionalAll(io, &buf, 0)];
    try testing.expectEqualStrings(want, got);
    try testing.expectEqual(got.len, result.size);
    return result;
}

test "copy: every encoding of one sentence" {
    var f: Files = try .init();
    defer f.deinit();
    var r = try expectCopy(&f, sentence, sentence);
    try testing.expectEqual(encoding.Encoding.utf8, r.encoding.?.encoding);
    r = try expectCopy(&f, "\xef\xbb\xbf" ++ sentence, sentence);
    try testing.expectEqual(tabfile.Confidence.given, r.encoding_sure);
    _ = try expectCopy(&f, "a;b\n", "a;b\n");

    for ([_]encoding.Utf16Endian{ .le, .be }) |endian| {
        for ([_]bool{ true, false }) |bom| {
            const bytes = try encoding.encodeUtf16(gpa, sentence, endian, bom);
            defer gpa.free(bytes);
            r = try expectCopy(&f, bytes, sentence);
            try testing.expectEqual(endian, r.encoding.?.utf16);
        }
    }
    for ([_]encoding.Encoding{ .windows_1250, .iso_8859_2 }) |page| {
        const bytes = try encoding.encodeFromUtf8(gpa, sentence, page);
        defer gpa.free(bytes);
        r = try expectCopy(&f, bytes, sentence);
        try testing.expectEqual(page, r.encoding.?.encoding);
    }
    // nothing in it says which page: the caller's
    r = try f.copy("\xe8\n", .{ .default_page = .iso_8859_2 });
    try testing.expectEqual(tabfile.Confidence.guess, r.encoding_sure);
    try testing.expectEqual(encoding.Encoding.iso_8859_2, r.encoding.?.encoding);
    // old Mac line ends
    _ = try expectCopy(&f, "a\rb\r", "a\nb\n");
    _ = try expectCopy(&f, "a\r\nb\n", "a\r\nb\n");
}

test "copy: what cannot be decoded is counted, no file of another kind passes" {
    var f: Files = try .init();
    defer f.deinit();
    const r = try f.copy("ok\nbad \xff here\n\xfe\n", .{ .encoding = .{ .encoding = .utf8 } });
    try testing.expectEqual(@as(u64, 2), r.undecodable);
    try testing.expectEqual(@as(?u32, 2), r.undecodable_line);

    var diag: tabfile.Diagnostics = .{};
    try testing.expectError(error.NotATable, f.copy("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x01\x00", .{}));
    // a NUL far down the file
    const late = try gpa.alloc(u8, 200_000);
    defer gpa.free(late);
    for (late, 0..) |*b, i| b.* = if (i % 10 == 9) '\n' else 'a';
    late[150_000] = 0;
    try testing.expectError(error.NotATable, f.copy(late, .{ .diagnostics = &diag }));
    try testing.expectEqual(@as(?u32, 15_001), diag.row);
    try testing.expectError(error.LimitExceeded, f.copy("a;b\n", .{ .max_bytes = 3, .diagnostics = &diag }));
    try testing.expectEqual(tabfile.Limit.file_size, diag.limit.?);
}

test "copy: a character cut at the border of two pieces" {
    var f: Files = try .init();
    defer f.deinit();
    const bytes = try gpa.alloc(u8, 64 * 1024 + 2);
    defer gpa.free(bytes);
    @memset(bytes, 'a');
    @memcpy(bytes[64 * 1024 - 1 ..][0..2], "č");
    const r = try f.copy(bytes, .{});
    try testing.expectEqual(encoding.Encoding.utf8, r.encoding.?.encoding);
    try testing.expectEqual(@as(u64, 0), r.undecodable);
    var got: [4]u8 = undefined;
    _ = try f.private.readPositionalAll(io, &got, 64 * 1024 - 1);
    try testing.expectEqualStrings("č", got[0..2]);
}

test "text: titles, header by the caller's names, quoted line break, totals, rewind" {
    var f: Files = try .init();
    defer f.deinit();
    const s = try f.open("Stock list\n\nCode;Name;Qty\n001;\"bolt\nM6\";2\n;;\n002;\"say \"\"hi\"\"\";3\nTotal;;5\n", .{
        .known_names = &.{ "code", "name" },
    });
    defer s.deinit();
    try testing.expectEqual(@as(?u8, ';'), s.layout.delimiter);
    try testing.expectEqual(@as(?u32, 3), s.layout.header_row);
    try testing.expectEqual(tabfile.Confidence.certain, s.layout.header_sure);
    try testing.expectEqual(@as(usize, 3), s.layout.names.len);
    try testing.expectEqualStrings("Qty", s.layout.names[2]);
    const want =
        "1 above:Stock list||\n3 header:Code|Name|Qty\n4:001|bolt\nM6|2\n7:002|say \"hi\"|3\n8 total(caption):Total||5\n";
    try expectRows(s, want);
    try testing.expectEqual(@as(u64, 1), s.blank_rows);
    try s.rewind();
    try expectRows(s, want);
}

test "text: sep line, header guessed or given or none" {
    var f: Files = try .init();
    defer f.deinit();
    {
        const s = try f.open("sep=,\na;x,b\n1;2,3\n", .{});
        defer s.deinit();
        try testing.expectEqual(@as(?u8, ','), s.layout.delimiter);
        try testing.expectEqual(tabfile.Confidence.given, s.layout.delimiter_sure);
        try testing.expect(s.layout.sep_line);
        try expectRows(s, "2 header:a;x|b\n3:1;2|3\n");
    }
    {
        // values only: no header
        const s = try f.open("1,5;2,5\n3,5;4,5\n", .{});
        defer s.deinit();
        try testing.expectEqual(@as(?u32, null), s.layout.header_row);
        try expectRows(s, "1:1,5|2,5\n2:3,5|4,5\n");
    }
    {
        const s = try f.open("x;y\na;b\nc;d\n", .{ .header = .{ .row = 2 } });
        defer s.deinit();
        try expectRows(s, "1 above:x|y\n2 header:a|b\n3:c|d\n");
    }
    {
        const s = try f.open("x;y\na;b\n", .{ .header = .none, .delimiter = 0 });
        defer s.deinit();
        try expectRows(s, "1:x;y\n2:a;b\n");
    }
    try testing.expectError(error.NoSuchRow, f.open("a;b\n", .{ .header = .{ .row = 9 } }));
    try testing.expectError(error.InvalidDialect, f.open("a;b\n", .{ .delimiter = '"' }));
}

test "text: empty, header only, stray quote, wider and shorter rows" {
    var f: Files = try .init();
    defer f.deinit();
    {
        const s = try f.open("", .{});
        defer s.deinit();
        try testing.expectEqual(@as(?u32, null), s.layout.table_row);
        try expectRows(s, "");
    }
    {
        const s = try f.open("a;b\n", .{});
        defer s.deinit();
        try expectRows(s, "1 header:a|b\n");
    }
    {
        const s = try f.open("a;b\n1;\"2\n3;4;5\n6\n", .{ .delimiter = ';' });
        defer s.deinit();
        try expectRows(s, "1 header:a|b\n2:1|!unclosed_quote 2\n3:3|4|5\n4:6|\n");
    }
}

test "text: limits, with the line and the column" {
    var f: Files = try .init();
    defer f.deinit();
    var diag: tabfile.Diagnostics = .{};
    {
        const bytes = try gpa.alloc(u8, 2 << 20);
        defer gpa.free(bytes);
        @memset(bytes, 'a');
        @memcpy(bytes[0..4], "h;i\n");
        const s = try f.open(bytes, .{ .delimiter = ';' });
        defer s.deinit();
        const first = s.next();
        const failed = if (first) |_| s.next() else |e| e;
        try testing.expectError(error.LimitExceeded, failed);
        try testing.expectEqual(tabfile.Limit.record_size, s.diagnostics.limit.?);
        // final until the start
        try testing.expectError(error.LimitExceeded, s.next());
    }
    var line: [1200]u8 = undefined;
    for (&line, 0..) |*b, i| b.* = if (i % 2 == 0) 'a' else ';';
    try testing.expectError(error.LimitExceeded, f.open(&line, .{ .diagnostics = &diag }));
    try testing.expectEqual(tabfile.Limit.columns, diag.limit.?);
}

// ── workbooks ───────────────────────────────────────────────────────────────

const main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const rels_ns = "http://schemas.openxmlformats.org/package/2006/relationships";

inline fn rel(comptime id: []const u8, comptime kind: []const u8, comptime target: []const u8) []const u8 {
    return "<Relationship Id=\"" ++ id ++ "\" Type=\"" ++ r_ns ++ "/" ++ kind ++ "\" Target=\"" ++ target ++ "\"/>";
}

/// A workbook of one sheet with these rows. Styles: 1 a day, 2 `00000`,
/// 3 a percentage.
pub fn workbook(comptime properties: []const u8, comptime rows: []const u8) ![]u8 {
    const files = [_][2][]const u8{
        .{ "_rels/.rels", "<Relationships xmlns=\"" ++ rels_ns ++ "\">" ++ rel("r1", "officeDocument", "xl/workbook.xml") ++ "</Relationships>" },
        .{ "xl/_rels/workbook.xml.rels", "<Relationships xmlns=\"" ++ rels_ns ++ "\">" ++ rel("r1", "worksheet", "worksheets/sheet1.xml") ++ rel("r2", "styles", "styles.xml") ++ "</Relationships>" },
        .{ "xl/workbook.xml", "<workbook xmlns=\"" ++ main_ns ++ "\" xmlns:r=\"" ++ r_ns ++ "\">" ++ properties ++ "<sheets><sheet name=\"S\" sheetId=\"1\" r:id=\"r1\"/></sheets></workbook>" },
        .{ "xl/styles.xml", "<styleSheet xmlns=\"" ++ main_ns ++ "\"><numFmts><numFmt numFmtId=\"164\" formatCode=\"00000\"/></numFmts>" ++
            "<cellXfs><xf/><xf numFmtId=\"14\"/><xf numFmtId=\"164\"/><xf numFmtId=\"10\"/></cellXfs></styleSheet>" },
        .{ "xl/worksheets/sheet1.xml", "<worksheet xmlns=\"" ++ main_ns ++ "\"><sheetData>" ++ rows ++ "</sheetData><mergeCells><mergeCell ref=\"A1:B1\"/></mergeCells></worksheet>" },
    };
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zip: zipstream.ArchiveWriter = .init(gpa, &out.writer);
    defer zip.deinit();
    for (files) |file| try zip.addEntry(file[0], file[1], .{ .method = .deflate });
    try zip.finish();
    return out.toOwnedSlice();
}

inline fn str(comptime at: []const u8, comptime text: []const u8) []const u8 {
    return "<c r=\"" ++ at ++ "\" t=\"inlineStr\"><is><t>" ++ text ++ "</t></is></c>";
}

test "workbook: table at C5, titles, hidden row, errors, formats, totals" {
    const bytes = try workbook("", "<row r=\"1\">" ++ str("A1", "Price list") ++ "</row>" ++
        "<row r=\"5\">" ++ str("C5", "Code") ++ str("D5", "Day") ++ str("E5", "Sum") ++ "</row>" ++
        "<row r=\"6\">" ++ str("A6", "note") ++ "<c r=\"C6\" s=\"2\"><v>123</v></c><c r=\"D6\" s=\"1\"><v>46023.5</v></c><c r=\"E6\" s=\"3\"><v>0.21</v></c></row>" ++
        "<row r=\"7\" hidden=\"1\"><c r=\"C7\" t=\"e\"><v>#N/A</v></c><c r=\"D7\"><f>1+1</f></c><c r=\"E7\" s=\"1\"><v>60</v></c></row>" ++
        "<row r=\"8\"><c r=\"C8\" t=\"b\"><v>1</v></c><c r=\"D8\" s=\"1\"><v>46023</v></c><c r=\"E8\"><f>SUM(C8:D8)</f><v>5</v></c></row>" ++
        "<row r=\"9\"><c r=\"C9\" s=\"3\"/></row>" ++
        "<row r=\"10\"><c r=\"E10\"><f>SUM(E6:E8)</f><v>7</v></c></row>" ++
        "<row r=\"11\">" ++ str("C11", "total:") ++ "<c r=\"E11\"><v>7</v></c></row>");
    defer gpa.free(bytes);
    var f: Files = try .init();
    defer f.deinit();
    const s = try f.open(bytes, .{});
    defer s.deinit();
    try testing.expectEqual(tabfile.Layout.Format.workbook, s.layout.format);
    try testing.expectEqual(@as(?u32, 5), s.layout.header_row);
    try testing.expectEqual(@as(u32, 2), s.layout.first_column);
    try testing.expectEqual(@as(u32, 3), s.layout.columns);
    try testing.expectEqualStrings("Day", s.layout.names[1]);
    try testing.expectEqualStrings("S", s.sheets()[s.sheet()].name);
    const want = "1 above outside(1):||\n5 header:Code|Day|Sum\n" ++
        "6 outside(1):n 123 [00000]|dt 2026-1-1 12:0|n 0.21 [0.00%]\n" ++
        "7 hidden:!cell_error #N/A|!not_calculated |!misfit 60\n" ++
        "8:true|d 2026-1-1|n 5 [General]\n" ++
        "10 total(formula):||n 7 [General]\n" ++
        "11 total(caption):total:||n 7 [General]\n";
    try expectRows(s, want);
    try testing.expectEqual(@as(usize, 1), s.merged_ranges);
    try testing.expectEqual(@as(u64, 1), s.blank_rows);
    try s.rewind();
    try expectRows(s, want);
}

test "workbook: 1904 days, header by names, no header, header given" {
    const bytes = try workbook("<workbookPr date1904=\"1\"/>", "<row r=\"1\">" ++ str("A1", "x") ++ str("B1", "y") ++ "</row>" ++
        "<row r=\"2\">" ++ str("A2", "Code") ++ str("B2", "Day") ++ "</row>" ++
        "<row r=\"3\">" ++ str("A3", "a") ++ "<c r=\"B3\" s=\"1\"><v>44561</v></c></row>");
    defer gpa.free(bytes);
    var f: Files = try .init();
    defer f.deinit();
    {
        const s = try f.open(bytes, .{ .known_names = &.{ "code", "day" } });
        defer s.deinit();
        try expectRows(s, "1 above:x|y\n2 header:Code|Day\n3:a|d 2026-1-1\n");
    }
    {
        const s = try f.open(bytes, .{ .header = .none });
        defer s.deinit();
        try testing.expectEqual(@as(usize, 0), s.layout.names.len);
        try expectRows(s, "1:x|y\n2:Code|Day\n3:a|d 2026-1-1\n");
    }
    try testing.expectError(error.NoSuchRow, f.open(bytes, .{ .header = .{ .row = 4 } }));
    try testing.expectError(error.NoSuchSheet, f.open(bytes, .{ .sheet = 1 }));
}

test "workbook: the writer's file, a guarded text as it is, the column limit" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    {
        var wb = try xlsx.Writer.init(gpa, &out.writer, .{});
        defer wb.deinit();
        const sheet = try wb.addSheet("Data", .{});
        try sheet.row(&.{ .{ .value = .{ .text = "Name" } }, .{ .value = .{ .text = "Amount" } } }, .{});
        try sheet.row(&.{ .{ .value = .{ .text = "=1+1" } }, .{ .value = .{ .number = "12.50" } } }, .{});
        try sheet.row(&.{ .{ .value = .{ .text = "Sum" } }, .{ .value = .{ .number = "12.5" }, .formula = "SUBTOTAL(9,B2:B2)" } }, .{});
        _ = try sheet.finish();
        try wb.finish();
    }
    var f: Files = try .init();
    defer f.deinit();
    {
        const s = try f.open(out.written(), .{});
        defer s.deinit();
        var rows: usize = 0;
        while (try s.next()) |row| : (rows += 1) switch (rows) {
            1 => {
                try testing.expectEqualStrings("=1+1", row.cells[0].text);
                try testing.expectEqual(@as(f64, 12.5), row.cells[1].number.value);
            },
            2 => try testing.expectEqual(tabfile.Row.Total.formula, row.total.?),
            else => {},
        };
        try testing.expectEqual(@as(usize, 3), rows);
    }
    var diag: tabfile.Diagnostics = .{};
    try testing.expectError(error.LimitExceeded, f.open(out.written(), .{ .max_columns = 1, .diagnostics = &diag }));
    try testing.expectEqual(tabfile.Limit.columns, diag.limit.?);
    try testing.expectError(error.LimitExceeded, f.open(out.written(), .{ .workbook = .{ .max_part_bytes = 16 }, .diagnostics = &diag }));
    try testing.expectEqual(tabfile.Limit.workbook, diag.limit.?);
}

test "workbook: what is refused is told apart" {
    var f: Files = try .init();
    defer f.deinit();
    // a zip that is cut, one with no workbook in it, an Excel 4 file
    try testing.expectError(error.Damaged, f.open("PK\x03\x04 and nothing more", .{}));
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var zip: zipstream.ArchiveWriter = .init(gpa, &out.writer);
    defer zip.deinit();
    try zip.addEntry("readme.txt", "hello", .{});
    try zip.finish();
    try testing.expectError(error.NotATable, f.open(out.written(), .{}));
    try testing.expectError(error.OldWorkbook, f.open("\x09\x04\x06\x00\x00\x00\x10\x00rest", .{}));
}
