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
    return workbookOf(properties, rows);
}

/// `workbook` of rows made at run time.
pub fn workbookOf(comptime properties: []const u8, rows: []const u8) ![]u8 {
    return workbookCols(properties, "", rows);
}

/// `workbookOf` with `before`, what stands in front of the rows (`<cols>`).
fn workbookCols(comptime properties: []const u8, comptime before: []const u8, rows: []const u8) ![]u8 {
    const sheet = try std.mem.concat(gpa, u8, &.{ "<worksheet xmlns=\"" ++ main_ns ++ "\">" ++ before ++ "<sheetData>", rows, "</sheetData><mergeCells><mergeCell ref=\"A1:B1\"/></mergeCells></worksheet>" });
    defer gpa.free(sheet);
    const files = [_][2][]const u8{
        .{ "_rels/.rels", "<Relationships xmlns=\"" ++ rels_ns ++ "\">" ++ rel("r1", "officeDocument", "xl/workbook.xml") ++ "</Relationships>" },
        .{ "xl/_rels/workbook.xml.rels", "<Relationships xmlns=\"" ++ rels_ns ++ "\">" ++ rel("r1", "worksheet", "worksheets/sheet1.xml") ++ rel("r2", "styles", "styles.xml") ++ "</Relationships>" },
        .{ "xl/workbook.xml", "<workbook xmlns=\"" ++ main_ns ++ "\" xmlns:r=\"" ++ r_ns ++ "\">" ++ properties ++ "<sheets><sheet name=\"S\" sheetId=\"1\" r:id=\"r1\"/></sheets></workbook>" },
        .{ "xl/styles.xml", "<styleSheet xmlns=\"" ++ main_ns ++ "\"><numFmts><numFmt numFmtId=\"164\" formatCode=\"00000\"/></numFmts>" ++
            "<cellXfs><xf/><xf numFmtId=\"14\"/><xf numFmtId=\"164\"/><xf numFmtId=\"10\"/></cellXfs></styleSheet>" },
        .{ "xl/worksheets/sheet1.xml", sheet },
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

test "text: a header row beyond the sample is read on to, as far as the caller says" {
    // 250 records above the header: more than the sample takes.
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    try text.appendNTimes(gpa, 'x', 250 * 2);
    for (0..250) |i| text.items[i * 2 + 1] = '\n';
    try text.appendSlice(gpa, "Code;Qty\nbolt;2\nnut;3\n\nx\n");
    var f: Files = try .init();
    defer f.deinit();
    const base: tabfile.Options = .{ .header = .{ .row = 251 }, .delimiter = ';' };
    try testing.expectError(error.NoSuchRow, f.open(text.items, base));
    var options = base;
    options.max_header_row = 250;
    try testing.expectError(error.NoSuchRow, f.open(text.items, options));
    options.max_header_row = 251;
    const s = try f.open(text.items, options);
    defer s.deinit();
    try testing.expectEqual(@as(?u32, 251), s.layout.header_row);
    try testing.expectEqual(tabfile.Confidence.given, s.layout.header_sure);
    try testing.expectEqual(@as(u32, 2), s.layout.columns);
    try testing.expectEqualStrings("Qty", s.layout.names[1]);
    var above: usize = 0;
    var row = (try s.next()).?;
    while (row.place == .above) : (row = (try s.next()).?) above += 1;
    try testing.expectEqual(@as(usize, 250), above);
    try testing.expectEqual(tabfile.Row.Place.header, row.place);
    try expectRows(s, "252:bolt|2\n253:nut|3\n255:x|\n");
    // A blank line, and one the file does not have, are no header.
    options.max_header_row = 1000;
    for ([_]u32{ 254, 300 }) |at| {
        options.header = .{ .row = at };
        try testing.expectError(error.NoSuchRow, f.open(text.items, options));
    }
}

test "text: a header read on to past the first 64 KiB, after `sep=`" {
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    try text.appendSlice(gpa, "sep=|\n");
    for (0..40) |_| {
        try text.appendNTimes(gpa, 'x', 2000);
        try text.append(gpa, '\n');
    }
    try text.appendSlice(gpa, "a|b\n1|2\n");
    var f: Files = try .init();
    defer f.deinit();
    const s = try f.open(text.items, .{ .header = .{ .row = 42 }, .max_header_row = 42 });
    defer s.deinit();
    try testing.expectEqualStrings("b", s.layout.names[1]);
    try testing.expectEqual(@as(?u32, 42), s.layout.table_row);
    // A record on the way that is over the limit says so.
    try testing.expectError(error.LimitExceeded, f.open(text.items, .{ .header = .{ .row = 42 }, .max_header_row = 42, .max_record_bytes = 1000 }));
}

test "text: a header with a caption less than its records" {
    var f: Files = try .init();
    defer f.deinit();
    const cases = [_]struct { text: []const u8, header: ?u32, names: []const []const u8, rows: []const u8 }{
        // row names in front, as R and pandas read such a file
        .{ .text = "Name;Qty\n1;bolt;2\n2;nut;3\n", .header = 1, .names = &.{ "", "Name", "Qty" }, .rows = "1 header:Name|Qty|\n2:1|bolt|2\n3:2|nut|3\n" },
        // a delimiter at the end of every record
        .{ .text = "Name;Qty\nbolt;2;\nnut;3;\n", .header = 1, .names = &.{ "Name", "Qty", "" }, .rows = "1 header:Name|Qty|\n2:bolt|2|\n3:nut|3|\n" },
        // the last field is filled once: it belongs to the front
        .{ .text = "Name;Qty\nbolt;2;\nnut;3;x\n", .header = 1, .names = &.{ "", "Name", "Qty" }, .rows = "1 header:Name|Qty|\n2:bolt|2|\n3:nut|3|x\n" },
        // under a title, and after `sep=`
        .{ .text = "sep=;\nList\nName;Qty\n1;bolt;2\n2;nut;3\n", .header = 3, .names = &.{ "", "Name", "Qty" }, .rows = "2 above:List||\n3 header:Name|Qty|\n4:1|bolt|2\n5:2|nut|3\n" },
    };
    for (cases) |c| {
        errdefer std.debug.print("{s}\n", .{c.text});
        const s = try f.open(c.text, .{ .delimiter = ';' });
        defer s.deinit();
        try testing.expectEqual(c.header, s.layout.header_row);
        try testing.expectEqual(tabfile.Confidence.guess, s.layout.header_sure);
        try testing.expectEqual(c.names.len, s.layout.columns);
        for (c.names, s.layout.names) |want, got| try testing.expectEqualStrings(want, got);
        try expectRows(s, c.rows);
    }
    // Found by the caller's names, or given: the columns line up all the same.
    for ([_]tabfile.Options{
        .{ .known_names = &.{ "name", "qty" } },
        .{ .header = .{ .row = 1 } },
    }) |how| {
        const s = try f.open("Name;Qty\n1;bolt;2\n2;nut;3\n", how);
        defer s.deinit();
        try testing.expectEqual(@as(u32, 3), s.layout.columns);
        try testing.expectEqualStrings("Qty", s.layout.names[2]);
    }
    // Over the limit no caption is added: a row says so, as without one.
    const s = try f.open("Name;Qty\n1;bolt;2\n2;nut;3\n", .{ .header = .{ .row = 1 }, .max_columns = 2 });
    defer s.deinit();
    try testing.expectEqual(@as(u32, 2), s.layout.columns);
    _ = (try s.next()).?;
    try testing.expectError(error.LimitExceeded, s.next());
}

test "text: a line a field short of the table that is no header" {
    var f: Files = try .init();
    defer f.deinit();
    // a value in it, an empty field in it, a header in the full line under it,
    // two fields less, and no value under it
    for ([_][]const u8{
        "Total;2\n1;bolt;2\n2;nut;3\n",
        "Name;\n1;bolt;2\n2;nut;3\n",
        "Owner;Jana\nId;Name;Qty\n1;bolt;2\n2;nut;3\n",
        "Name;Qty\n1;bolt;2;x\n2;nut;3;y\n",
        "City;Country\nr;Brno;CZ\ns;Praha;CZ\n",
    }) |text| {
        errdefer std.debug.print("{s}\n", .{text});
        const s = try f.open(text, .{ .delimiter = ';' });
        defer s.deinit();
        try testing.expect(s.layout.header_row == null or s.layout.header_row.? != 1);
    }
}

test "workbook: hidden columns are read and said to be hidden" {
    const bytes = try workbookCols("", "<cols><col min=\"4\" max=\"4\" hidden=\"1\"/></cols>", "<row r=\"1\">" ++
        str("C1", "Code") ++ str("D1", "Cost") ++ str("E1", "Price") ++ "</row>" ++
        "<row r=\"2\">" ++ str("C2", "a") ++ str("D2", "b") ++ str("E2", "c") ++ "</row>");
    defer gpa.free(bytes);
    var f: Files = try .init();
    defer f.deinit();
    const s = try f.open(bytes, .{});
    defer s.deinit();
    try testing.expectEqual(@as(u32, 2), s.layout.first_column);
    for ([_]bool{ false, true, false, false }, 0..) |want, i| try testing.expectEqual(want, s.columnHidden(i));
    try testing.expect(!s.columnHidden(std.math.maxInt(usize)));
    try expectRows(s, "1 header:Code|Cost|Price\n2:a|b|c\n");
    try testing.expect(s.columnHidden(1));
    try s.rewind();
    try testing.expect(s.columnHidden(1));
}

test "workbook: hidden columns of openpyxl and LibreOffice" {
    for ([_][]const u8{
        @embedFile("testdata/hidden_columns.xlsx"),
        @embedFile("testdata/hidden_columns-libreoffice.xlsx"),
    }) |file| {
        var f: Files = try .init();
        defer f.deinit();
        const s = try f.open(file, .{});
        defer s.deinit();
        try testing.expectEqual(@as(u32, 7), s.layout.columns);
        for ([_]bool{ false, false, true, false, true, true, false }, 0..) |want, i| try testing.expectEqual(want, s.columnHidden(i));
        const header = (try s.next()).?;
        try testing.expectEqualStrings("Cost", header.cells[2].text);
    }
}

test "text: no column is hidden" {
    var f: Files = try .init();
    defer f.deinit();
    const s = try f.open("a;b\n1;2\n", .{});
    defer s.deinit();
    try testing.expect(!s.columnHidden(0) and !s.columnHidden(1));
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

// ── what the reviews of the first version found ─────────────────────────────

fn expectFile(f: *Files, bytes: []const u8, options: tabfile.Options, want: []const u8) !void {
    const s = try f.open(bytes, options);
    defer s.deinit();
    try expectRows(s, want);
}

test "text: a column of decimal commas is one column" {
    var f: Files = try .init();
    defer f.deinit();
    const s = try f.open("Cena\r\n1,50\r\n0,80\r\n2,30\r\n", .{});
    defer s.deinit();
    try testing.expectEqual(@as(?u8, null), s.layout.delimiter);
    try testing.expectEqual(@as(?u32, 1), s.layout.header_row);
    try testing.expectEqual(@as(u32, 1), s.layout.columns);
    try expectRows(s, "1 header:Cena\n2:1,50\n3:0,80\n4:2,30\n");
}

const statement = "Account;123\nOwner;X\nFrom;1.1.2026\nTo;31.1.2026\nDate;Amount;Note\n2.1.2026;5,00;a\n3.1.2026;6,00;b\n";
const statement_rows = "1 above:Account|123|\n2 above:Owner|X|\n3 above:From|1.1.2026|\n4 above:To|31.1.2026|\n" ++
    "5 header:Date|Amount|Note\n6:2.1.2026|5,00|a\n7:3.1.2026|6,00|b\n";

test "text: a preamble longer than the data" {
    var f: Files = try .init();
    defer f.deinit();
    for ([_]tabfile.Options{ .{}, .{ .delimiter = ';' }, .{ .known_names = &.{ "Date", "Amount" } } }) |options| {
        const s = try f.open(statement, options);
        defer s.deinit();
        try testing.expectEqual(@as(?u8, ';'), s.layout.delimiter);
        try testing.expectEqual(@as(?u32, 5), s.layout.header_row);
        try testing.expectEqual(@as(u32, 3), s.layout.columns);
        try expectRows(s, statement_rows);
    }
}

test "text: without a header no line with the table's fields is above it" {
    var f: Files = try .init();
    defer f.deinit();
    try expectFile(&f, "1;a\n2;b;x\n3;c;y\n", .{ .header = .none, .delimiter = ';' }, "1:1|a|\n2:2|b|x\n3:3|c|y\n");
    // one filled field of three is still the first row of the data
    try expectFile(&f, "Novak;;\nDvorak;Jan;123\nSvoboda;Eva;456\n", .{ .header = .none }, "1:Novak||\n2:Dvorak|Jan|123\n3:Svoboda|Eva|456\n");
    try expectFile(&f, "0042;;\nDvorak;Jan;123\nSvoboda;Eva;456\n", .{}, "1:0042||\n2:Dvorak|Jan|123\n3:Svoboda|Eva|456\n");
    // a line of one field is
    try expectFile(&f, "Report\n1;2;3\n4;5;6\n", .{}, "1 above:Report||\n2:1|2|3\n3:4|5|6\n");
    // two cells of a preamble come back as data
    try expectFile(&f, "Id;7\n1;2;3\n4;5;6\n", .{ .header = .none }, "1:Id|7|\n2:1|2|3\n3:4|5|6\n");
}

test "text: a quoted line break in a record that is not as wide as the table" {
    var f: Files = try .init();
    defer f.deinit();
    const o: tabfile.Options = .{ .delimiter = ';' };
    try expectFile(&f, "a;b;c\n1;\"x\ny\"\n2;p;q\n", o, "1 header:a|b|c\n2:1|x\ny|\n4:2|p|q\n");
    // a trailing delimiter in the data row only
    try expectFile(&f, "a;b;c\n1;\"x\ny\";2;\n3;4;5\n", o, "1 header:a|b|c\n2:1|x\ny|2|\n4:3|4|5\n");
    // wider than the table by filled fields: a stray quote too
    try expectFile(&f, "a;b;c\n1;2;\"x\n3;4\";5\n6;7;8\n", o, "1 header:a|b|c\n2:1|2|!unclosed_quote x\n3;4|5\n4:6|7|8\n");
    // as wide as the table: not told apart from a text of two lines
    try expectFile(&f, "a;b;c\n1;\"x;2\n3;y\";4\n5;6;7\n", o, "1 header:a|b|c\n2:1|x;2\n3;y|4\n4:5|6|7\n");
    // a stray quote that closed two lines down took rows with it
    try expectFile(&f, "a;b;c\n1;\"2\n3;4;5\n6\"\n8;9;10\n", o, "1 header:a|b|c\n2:1|!unclosed_quote 2\n3;4;5\n6|\n5:8|9|10\n");
}

test "text: a header longer than the sample is refused, never cut" {
    var f: Files = try .init();
    defer f.deinit();
    const bytes = try gpa.alloc(u8, 70_000);
    defer gpa.free(bytes);
    var diag: tabfile.Diagnostics = .{};
    for ([_][]const u8{ "a;", "\"a\nb\";\"" }) |head| {
        @memset(bytes, 'x');
        @memcpy(bytes[0..head.len], head);
        @memcpy(bytes[bytes.len - 6 ..], "\"\n1;2\n");
        try testing.expectError(error.LimitExceeded, f.open(bytes, .{ .delimiter = ';', .diagnostics = &diag }));
        try testing.expectEqual(tabfile.Limit.record_size, diag.limit.?);
        try testing.expectEqual(@as(?u32, 1), diag.row);
    }
    // the sample ends in the data: the header is whole
    @memset(bytes, 'x');
    @memcpy(bytes[0..6], "a;b\n1;");
    const s = try f.open(bytes, .{ .delimiter = ';' });
    defer s.deinit();
    try testing.expectEqualStrings("b", s.layout.names[1]);
}

test "copy: carriage returns as line ends, whatever decides the encoding" {
    var f: Files = try .init();
    defer f.deinit();
    const want = "a;b\n1;2\n3;4\n";
    const mac = "a;b\r1;2\r3;4\r";
    _ = try expectCopy(&f, "\xef\xbb\xbf" ++ mac, want);
    for ([_]tabfile.Encoding{ .{ .encoding = .windows_1250 }, .{ .encoding = .utf8 } }) |given| {
        const r = try f.copy(mac, .{ .encoding = given });
        try testing.expectEqual(@as(u64, want.len), r.size);
        var buf: [32]u8 = undefined;
        try testing.expectEqualStrings(want, buf[0..try f.private.readPositionalAll(io, &buf, 0)]);
    }
    for ([_]bool{ true, false }) |bom| {
        const bytes = try encoding.encodeUtf16(gpa, mac, .le, bom);
        defer gpa.free(bytes);
        _ = try expectCopy(&f, bytes, want);
    }
    // a line feed inside a quoted field
    _ = try expectCopy(&f, "a;b\r1;\"x\ny\"\r2;3\r", "a;b\n1;\"x\ny\"\n2;3\n");
    _ = try expectCopy(&f, "\"say \"\"a\ny\"\"\";b\r", "\"say \"\"a\ny\"\"\";b\n");
    // a quote that never closes hides nothing
    _ = try expectCopy(&f, "a;\"b\r1;2\r", "a;\"b\n1;2\n");
    // a file of line feeds keeps its carriage returns
    for ([_][]const u8{ "a;\"x\ry\"", "a;b\n1;\"x\ry\"\n", "a;\"x\ry\";b\n", "a\rb\nc\n", "\"a\rq\nb\";c\n", "5\" x;\"\r\"\ny\n" }) |lf| {
        _ = try expectCopy(&f, lf, lf);
    }
    // the line of a NUL in such a file
    var diag: tabfile.Diagnostics = .{};
    try testing.expectError(error.NotATable, f.copy("\xef\xbb\xbfa\rb\rc\x00", .{ .diagnostics = &diag }));
    try testing.expectEqual(@as(?u32, 3), diag.row);
}

test "copy: an error leaves the output empty" {
    var f: Files = try .init();
    defer f.deinit();
    _ = try f.copy("a;b\n", .{});
    const late = try gpa.alloc(u8, 100_000);
    defer gpa.free(late);
    for (late, 0..) |*b, i| b.* = if (i % 10 == 9) '\n' else 'a';
    late[90_000] = 0;
    try testing.expectError(error.NotATable, f.copy(late, .{}));
    try testing.expectEqual(@as(u64, 0), (try f.private.stat(io)).size);
    _ = try f.copy("a;b\n", .{});
    try testing.expectError(error.LimitExceeded, f.copy("a;b\n", .{ .max_bytes = 3 }));
    try testing.expectEqual(@as(u64, 0), (try f.private.stat(io)).size);
}

fn statFails(_: ?*anyopaque, _: std.Io.File) std.Io.File.StatError!std.Io.File.Stat {
    return error.AccessDenied;
}

test "rewind: a failed restart is the answer of next, text and workbook" {
    var f: Files = try .init();
    defer f.deinit();
    {
        const s = try f.open("a;b\n1;2\n", .{});
        defer s.deinit();
        var vtable = io.vtable.*;
        vtable.fileStat = statFails;
        s.io = .{ .userdata = io.userdata, .vtable = &vtable };
        try testing.expectError(error.ReadFailed, s.rewind());
        try testing.expectError(error.ReadFailed, s.next());
        s.io = io;
        try s.rewind();
        try expectRows(s, "1 header:a|b\n2:1|2\n");
    }
    const bytes = try workbook("", "<row r=\"1\">" ++ str("A1", "x") ++ "</row>");
    defer gpa.free(bytes);
    _ = try f.copy(bytes, .{});
    var failing: testing.FailingAllocator = .init(gpa, .{});
    const s = try tabfile.Source.open(failing.allocator(), io, f.private, .{});
    defer s.deinit();
    failing.fail_index = failing.alloc_index;
    try testing.expectError(error.OutOfMemory, s.rewind());
    try testing.expectError(error.OutOfMemory, s.next());
    failing.fail_index = std.math.maxInt(usize);
    try s.rewind();
    try expectRows(s, "1 header:x\n");
}

inline fn num(comptime at: []const u8, comptime v: []const u8) []const u8 {
    return "<c r=\"" ++ at ++ "\"><v>" ++ v ++ "</v></c>";
}

inline fn xrow(comptime at: []const u8, comptime cells: []const u8) []const u8 {
    return "<row r=\"" ++ at ++ "\">" ++ cells ++ "</row>";
}

fn expectBook(f: *Files, comptime rows: []const u8, options: tabfile.Options, header: ?u32, sure: tabfile.Confidence, want: []const u8) !void {
    const bytes = try workbook("", rows);
    defer gpa.free(bytes);
    const s = try f.open(bytes, options);
    defer s.deinit();
    try testing.expectEqual(header, s.layout.header_row);
    try testing.expectEqual(sure, s.layout.header_sure);
    try expectRows(s, want);
}

test "workbook: a header with a caption less than its columns" {
    var f: Files = try .init();
    defer f.deinit();
    // the first column has none
    try expectBook(&f, xrow("1", str("B1", "Qty") ++ str("C1", "Price")) ++
        xrow("2", str("A2", "bolt") ++ num("B2", "1") ++ num("C2", "2")) ++
        xrow("3", str("A3", "nut") ++ num("B3", "3") ++ num("C3", "4")), .{}, 1, .likely, "1 header:|Qty|Price\n2:bolt|n 1 [General]|n 2 [General]\n3:nut|n 3 [General]|n 4 [General]\n");
    // the last one: the table is as wide as its rows
    try expectBook(&f, xrow("1", str("A1", "Name") ++ str("B1", "Qty")) ++
        xrow("2", str("A2", "bolt") ++ num("B2", "1") ++ num("C2", "2")) ++
        xrow("3", str("A3", "nut") ++ num("B3", "3") ++ num("C3", "4")), .{}, 1, .likely, "1 header:Name|Qty|\n2:bolt|n 1 [General]|n 2 [General]\n3:nut|n 3 [General]|n 4 [General]\n");
    // texts only: a guess, and the first such row
    try expectBook(&f, xrow("1", str("A1", "Name") ++ str("C1", "City")) ++
        xrow("2", str("A2", "Ann") ++ str("B2", "x") ++ str("C2", "Brno")) ++
        xrow("3", str("A3", "Bob") ++ str("B3", "y") ++ str("C3", "Praha")), .{}, 1, .guess, "1 header:Name||City\n2:Ann|x|Brno\n3:Bob|y|Praha\n");
    // two cells of texts over the real header are not it
    try expectBook(&f, xrow("1", str("A1", "Owner") ++ str("B1", "Jana")) ++
        xrow("2", str("A2", "Period") ++ str("B2", "January")) ++
        xrow("4", str("A4", "Date") ++ str("B4", "Amount") ++ str("C4", "Note")) ++
        xrow("5", num("A5", "1") ++ num("B5", "2") ++ str("C5", "a")) ++
        xrow("6", num("A6", "3") ++ num("B6", "4") ++ str("C6", "b")), .{}, 4, .likely, "1 above:Owner|Jana|\n2 above:Period|January|\n4 header:Date|Amount|Note\n" ++
        "5:n 1 [General]|n 2 [General]|a\n6:n 3 [General]|n 4 [General]|b\n");
    // a note beside the table does not lie over it
    try expectBook(&f, xrow("1", str("D1", "draft") ++ str("E1", "one")) ++
        xrow("2", str("A2", "a") ++ str("B2", "b") ++ str("C2", "c")) ++
        xrow("3", num("A3", "1") ++ num("B3", "2") ++ num("C3", "3")), .{}, 2, .likely, "1 above:|||draft|one\n2 header:a|b|c\n3:n 1 [General]|n 2 [General]|n 3 [General]\n");
}

test "workbook: without a header a row of two cells is data" {
    var f: Files = try .init();
    defer f.deinit();
    const rows = xrow("1", num("A1", "1") ++ num("B1", "2")) ++
        xrow("2", num("A2", "3") ++ num("B2", "4") ++ num("C2", "5")) ++
        xrow("3", num("A3", "6") ++ num("B3", "7") ++ num("C3", "8"));
    const want = "1:n 1 [General]|n 2 [General]|\n2:n 3 [General]|n 4 [General]|n 5 [General]\n3:n 6 [General]|n 7 [General]|n 8 [General]\n";
    try expectBook(&f, rows, .{ .header = .none }, null, .given, want);
    try expectBook(&f, rows, .{}, null, .likely, want);
    // a title of one cell stays above
    try expectBook(&f, xrow("1", str("A1", "Report")) ++
        xrow("2", num("A2", "1") ++ num("C2", "1")) ++
        xrow("3", num("A3", "1") ++ num("B3", "1") ++ num("C3", "1")), .{}, null, .likely, "1 above:Report||\n2:n 1 [General]||n 1 [General]\n3:n 1 [General]|n 1 [General]|n 1 [General]\n");
}

test "workbook: a cell far right of the titles does not fail the file" {
    var f: Files = try .init();
    defer f.deinit();
    try expectBook(&f, xrow("1", str("Z1", "note")) ++
        xrow("2", str("A2", "a") ++ str("B2", "b")) ++
        xrow("3", num("A3", "1") ++ num("B3", "2")), .{ .max_columns = 4 }, 2, .likely, "1 above outside(1):|\n2 header:a|b\n3:n 1 [General]|n 2 [General]\n");
}

test "workbook: a header that is a day gives the day as the name" {
    var f: Files = try .init();
    defer f.deinit();
    const bytes = try workbook("", xrow("1", str("A1", "Code") ++ str("B1", "Name") ++ "<c r=\"C1\" s=\"1\"><v>46023</v></c><c r=\"D1\" s=\"1\"><v>46023.5</v></c>") ++
        xrow("2", str("A2", "x") ++ str("B2", "y") ++ num("C2", "4") ++ num("D2", "5")));
    defer gpa.free(bytes);
    const s = try f.open(bytes, .{ .known_names = &.{ "code", "name" } });
    defer s.deinit();
    try testing.expectEqualStrings("2026-01-01", s.layout.names[2]);
    try testing.expectEqualStrings("2026-01-01 12:00:00", s.layout.names[3]);
}

// ── exports as programs write them ──────────────────────────────────────────

const Export = struct {
    name: []const u8,
    bytes: []const u8,
    delimiter: ?u8,
    sure: tabfile.Confidence,
    header: ?u32,
    columns: u32,
    /// One letter a row: above, header, data, total.
    places: []const u8,
};

fn expectExport(f: *Files, e: Export) !void {
    errdefer std.debug.print("{s}\n", .{e.name});
    const s = try f.open(e.bytes, .{});
    defer s.deinit();
    try testing.expectEqual(e.delimiter, s.layout.delimiter);
    if (s.layout.format == .text) try testing.expectEqual(e.sure, s.layout.delimiter_sure);
    try testing.expectEqual(e.header, s.layout.header_row);
    try testing.expectEqual(e.columns, s.layout.columns);
    var places: [32]u8 = undefined;
    var n: usize = 0;
    while (try s.next()) |row| : (n += 1) places[n] = if (row.total != null) 't' else switch (row.place) {
        .above => 'a',
        .header => 'h',
        .data => 'd',
    };
    try testing.expectEqualStrings(e.places, places[0..n]);
}

test "exports: Czech, German and US files, a bank statement, a price list, contacts" {
    var f: Files = try .init();
    defer f.deinit();
    const texts = [_]Export{
        .{ .name = "Czech", .bytes = "K\xf3d;N\xe1zev;Cena\r\n001;\x8aroub M6;1,50\r\n002;Matice;0,80\r\n", .delimiter = ';', .sure = .certain, .header = 1, .columns = 3, .places = "hdd" },
        .{ .name = "German", .bytes = "Artikel;Menge;Preis\r\nSchraube;10;0,05\r\nMutter;20;0,02\r\nScheibe;5;1.234,50\r\n", .delimiter = ';', .sure = .certain, .header = 1, .columns = 3, .places = "hddd" },
        .{ .name = "US", .bytes = "Name,Qty,Price\n\"Bolt, M6\",10,\"1,200.50\"\nNut,20,0.02\n", .delimiter = ',', .sure = .certain, .header = 1, .columns = 3, .places = "hdd" },
        .{ .name = "bank", .bytes = "Account;123456789/0100\nOwner;Jana\nPeriod;1.1.2026 - 31.1.2026\n\nDate;Amount;Currency;Note\n2.1.2026;-500,00;CZK;rent\n3.1.2026;1200,00;CZK;pay\n5.1.2026;-20,50;CZK;fee\nClosing balance;679,50\n", .delimiter = ';', .sure = .likely, .header = 5, .columns = 4, .places = "aaahdddd" },
        .{ .name = "price list", .bytes = "Price list 2026\n\nCode\tName\tPrice\nA1\tBolt\t1.50\nA2\tNut\t0.80\nTotal\t\t2.30\n", .delimiter = '\t', .sure = .likely, .header = 3, .columns = 3, .places = "ahddt" },
        .{ .name = "contacts", .bytes = "Name,Email,Phone\n\"Nov\xc3\xa1k, Jan\",jan@example.com,+420 111 222 333\nEva,eva@example.com,\n", .delimiter = ',', .sure = .certain, .header = 1, .columns = 3, .places = "hdd" },
    };
    for (texts) |e| try expectExport(&f, e);

    const bank = try workbook("", xrow("1", str("A1", "Account") ++ str("B1", "123456789/0100")) ++
        xrow("2", str("A2", "Owner") ++ str("B2", "Jana")) ++
        xrow("3", str("A3", "Period") ++ str("B3", "1.1.2026 - 31.1.2026")) ++
        xrow("5", str("A5", "Date") ++ str("B5", "Amount") ++ str("C5", "Currency") ++ str("D5", "Note")) ++
        xrow("6", str("A6", "2.1.2026") ++ num("B6", "-500") ++ str("C6", "CZK") ++ str("D6", "rent")) ++
        xrow("7", str("A7", "3.1.2026") ++ num("B7", "1200") ++ str("C7", "CZK") ++ str("D7", "pay")) ++
        xrow("8", str("A8", "5.1.2026") ++ num("B8", "-20.5") ++ str("C8", "CZK") ++ str("D8", "fee")) ++
        xrow("9", str("A9", "Closing balance") ++ num("B9", "679.5")));
    defer gpa.free(bank);
    try expectExport(&f, .{ .name = "bank.xlsx", .bytes = bank, .delimiter = null, .sure = .certain, .header = 5, .columns = 4, .places = "aaahdddd" });

    const prices = try workbook("", xrow("1", str("A1", "Price list 2026")) ++
        xrow("3", str("A3", "Code") ++ str("B3", "Name") ++ str("C3", "Price") ++ str("D3", "Running")) ++
        xrow("4", str("A4", "A1") ++ str("B4", "Bolt") ++ num("C4", "1.5") ++ "<c r=\"D4\"><f>SUM($C$4:C4)</f><v>1.5</v></c>") ++
        xrow("5", str("A5", "A2") ++ str("B5", "Nut") ++ num("C5", "0.8") ++ "<c r=\"D5\"><f>SUM($C$4:C5)</f><v>2.3</v></c>") ++
        xrow("6", "<c r=\"C6\"><f>SUM(C4:C5)</f><v>2.3</v></c>"));
    defer gpa.free(prices);
    try expectExport(&f, .{ .name = "prices.xlsx", .bytes = prices, .delimiter = null, .sure = .certain, .header = 3, .columns = 4, .places = "ahddt" });

    const contacts = try workbook("", xrow("1", str("A1", "Name") ++ str("B1", "Email") ++ str("C1", "Phone")) ++
        xrow("2", str("A2", "Jan") ++ str("B2", "jan@example.com") ++ str("C2", "+420 111 222 333")) ++
        xrow("3", str("A3", "Eva") ++ str("B3", "eva@example.com")));
    defer gpa.free(contacts);
    try expectExport(&f, .{ .name = "contacts.xlsx", .bytes = contacts, .delimiter = null, .sure = .certain, .header = 1, .columns = 3, .places = "hdd" });
}

test "text: what a single guard of the recognition holds" {
    var f: Files = try .init();
    defer f.deinit();
    // one name in a row does not make it the header
    try expectFile(&f, "From;Date\nDate;Amount\n1;2\n", .{ .delimiter = ';', .known_names = &.{ "date", "amount" } }, "1 above:From|Date\n2 header:Date|Amount\n3:1|2\n");
    // a full record keeps a field with a line break and the delimiter
    try expectFile(&f, "a;b\n1;\"x;\ny\"\n", .{ .delimiter = ';' }, "1 header:a|b\n2:1|x;\ny\n");
    // a short one only the field that has both
    try expectFile(&f, "a;b;c;d\n1;\"x\ny\";\"p;q\"\n2;3;4;5\n", .{ .delimiter = ';' }, "1 header:a|b|c|d\n2:1|x\ny|p;q|\n4:2|3|4|5\n");
}

test "text: a stray quote on the first line of a long file is no cut header" {
    var f: Files = try .init();
    defer f.deinit();
    const bytes = try gpa.alloc(u8, 70_000);
    defer gpa.free(bytes);
    for (bytes, 0..) |*b, i| b.* = "a;b\n"[i % 4];
    @memcpy(bytes[0..4], "\"a;\n");
    const s = try f.open(bytes, .{ .delimiter = ';', .header = .{ .row = 1 } });
    defer s.deinit();
    try testing.expectEqual(@as(?u32, 1), s.layout.header_row);
}

test "copy: what a line-end decision remembers, and a second pass counts once" {
    var f: Files = try .init();
    defer f.deinit();
    // a line feed in an earlier quoted field says nothing about a later one
    _ = try expectCopy(&f, "\"x\ny\";b\r\"c\r", "\"x\ny\";b\n\"c\n");
    // nor does a carriage return
    _ = try expectCopy(&f, "\"a\rb\";\"c", "\"a\rb\";\"c");
    // a quote inside a field opens nothing
    _ = try expectCopy(&f, "x\";y\n\"\r", "x\";y\n\"\r");
    // a line feed behind a quote that never closes counts
    _ = try expectCopy(&f, "b\r\"x\ny", "b\r\"x\ny");
    const r = try f.copy("a\r\xff\rb\r", .{ .encoding = .{ .encoding = .utf8 } });
    try testing.expectEqual(@as(u64, 1), r.undecodable);
    try testing.expectEqual(@as(?u32, 2), r.undecodable_line);
}

test "workbook: which short row is a header" {
    var f: Files = try .init();
    defer f.deinit();
    // a title over a table of two columns of values
    try expectBook(&f, xrow("1", str("A1", "Report")) ++
        xrow("2", num("A2", "1") ++ num("B2", "2")) ++
        xrow("3", num("A3", "3") ++ num("B3", "4")), .{}, null, .likely, "1 above:Report|\n2:n 1 [General]|n 2 [General]\n3:n 3 [General]|n 4 [General]\n");
    // two captions less than the columns
    try expectBook(&f, xrow("1", str("A1", "x") ++ str("B1", "y")) ++
        xrow("2", num("A2", "1") ++ num("B2", "2") ++ num("C2", "3") ++ num("D2", "4")) ++
        xrow("3", num("A3", "1") ++ num("B3", "2") ++ num("C3", "3") ++ num("D3", "4")), .{}, null, .likely, "1:x|y||\n2:n 1 [General]|n 2 [General]|n 3 [General]|n 4 [General]\n3:n 1 [General]|n 2 [General]|n 3 [General]|n 4 [General]\n");
    // a note right of the table, and one left of it
    try expectBook(&f, xrow("1", str("C1", "draft") ++ str("D1", "one")) ++
        xrow("2", num("A2", "1") ++ num("B2", "2") ++ num("C2", "3")) ++
        xrow("3", num("A3", "1") ++ num("B3", "2") ++ num("C3", "3")), .{}, null, .likely, "1:||draft|one\n2:n 1 [General]|n 2 [General]|n 3 [General]|\n3:n 1 [General]|n 2 [General]|n 3 [General]|\n");
    try expectBook(&f, xrow("1", str("A1", "draft") ++ str("B1", "one")) ++
        xrow("2", num("B2", "1") ++ num("C2", "2") ++ num("D2", "3")) ++
        xrow("3", num("B3", "1") ++ num("C3", "2") ++ num("D3", "3")), .{}, null, .likely, "1:draft|one||\n2:|n 1 [General]|n 2 [General]|n 3 [General]\n3:|n 1 [General]|n 2 [General]|n 3 [General]\n");
    // a second line of captions under the short header is passed over
    try expectBook(&f, xrow("1", str("A1", "Name") ++ str("C1", "City")) ++
        xrow("2", str("A2", "given") ++ str("C2", "town")) ++
        xrow("3", str("A3", "Ann") ++ num("B3", "1") ++ str("C3", "Brno")) ++
        xrow("4", str("A4", "Bob") ++ num("B4", "2") ++ str("C4", "Praha")), .{}, 1, .likely, "1 header:Name||City\n2:given||town\n3:Ann|n 1 [General]|Brno\n4:Bob|n 2 [General]|Praha\n");
}

test "workbook: a header as wide as it is, whatever the rows below" {
    var f: Files = try .init();
    defer f.deinit();
    const bytes = try workbook("", xrow("1", str("A1", "a") ++ str("B1", "b")) ++
        xrow("2", num("A2", "1") ++ num("B2", "2") ++ num("C2", "3")) ++
        xrow("3", num("A3", "1") ++ num("B3", "2") ++ num("C3", "3")));
    defer gpa.free(bytes);
    const s = try f.open(bytes, .{ .known_names = &.{ "a", "b" } });
    defer s.deinit();
    try testing.expectEqual(@as(u32, 2), s.layout.columns);
}

// ── the no-panic sweep: every option at its ends ────────────────────────────

test "options: the largest column limit" {
    var f: Files = try .init();
    defer f.deinit();
    const s = try f.open("a;b\n1;2\n", .{ .max_columns = std.math.maxInt(u32) });
    defer s.deinit();
    try expectRows(s, "1 header:a|b\n2:1|2\n");
}

test "options: a table wider than max_columns is refused at open, with or without a header" {
    var f: Files = try .init();
    defer f.deinit();
    for ([_]tabfile.Header{ .none, .auto }) |header| {
        var diag: tabfile.Diagnostics = .{};
        try testing.expectError(error.LimitExceeded, f.open("1;2;3\n4;5;6\n", .{ .header = header, .max_columns = 2, .diagnostics = &diag }));
        try testing.expectEqual(@as(?tabfile.Limit, .columns), diag.limit);
    }
    try testing.expectError(error.LimitExceeded, f.open("a\nb\n", .{ .max_columns = 0 }));
    // nothing to be wide
    const s = try f.open("", .{ .max_columns = 0 });
    defer s.deinit();
    try expectRows(s, "");
}

test "options: the ends of the other limits" {
    var f: Files = try .init();
    defer f.deinit();
    const huge = std.math.maxInt(usize);
    const s = try f.open("a;b\n\"x\ny\";2\n", .{ .max_record_bytes = huge, .max_quoted_lines = huge });
    defer s.deinit();
    try expectRows(s, "1 header:a|b\n2:x\ny|2\n");
    try s.rewind();
    try expectRows(s, "1 header:a|b\n2:x\ny|2\n");

    const none = try f.open("a;b\n\"x\ny\";2\n", .{ .max_record_bytes = 0, .max_quoted_lines = 0 });
    defer none.deinit();
    try testing.expectError(error.LimitExceeded, none.next());

    try testing.expectError(error.NoSuchRow, f.open("a;b\n", .{ .header = .{ .row = 0 } }));
    try testing.expectError(error.NoSuchRow, f.open("a;b\n", .{ .header = .{ .row = std.math.maxInt(u32) } }));
    try testing.expectError(error.InvalidDialect, f.open("a;b\n", .{ .quote = '\n' }));
    for ([_][]const u8{ "", ";\t,|" }) |candidates| {
        const t = try f.open("a\nb\n", .{ .delimiters = candidates, .total_captions = &.{}, .quote = 0 });
        defer t.deinit();
        try expectRows(t, "1 header:a\n2:b\n");
    }

    try testing.expectError(error.LimitExceeded, f.copy("a\n", .{ .max_bytes = 0 }));
    _ = try f.copy("a\n", .{ .max_bytes = std.math.maxInt(u64) });
}

test "options: the ends of the limits of a workbook" {
    var f: Files = try .init();
    defer f.deinit();
    const bytes = try workbook("", xrow("1", str("A1", "a") ++ str("B1", "b")) ++ xrow("2", num("A2", "1") ++ num("B2", "2")));
    defer gpa.free(bytes);
    const s = try f.open(bytes, .{ .max_columns = std.math.maxInt(u32), .max_record_bytes = 0 });
    defer s.deinit();
    try expectRows(s, "1 header:a|b\n2:n 1 [General]|n 2 [General]\n");
    try testing.expectError(error.LimitExceeded, f.open(bytes, .{ .max_columns = 0 }));
    try testing.expectError(error.NoSuchRow, f.open(bytes, .{ .header = .{ .row = std.math.maxInt(u32) } }));
    try testing.expectError(error.NoSuchRow, f.open(bytes, .{ .header = .{ .row = 0 } }));
    try testing.expectError(error.NoSuchSheet, f.open(bytes, .{ .sheet = std.math.maxInt(usize) }));
}

test "copy: every encoding the option names" {
    var f: Files = try .init();
    defer f.deinit();
    for (std.enums.values(encoding.Encoding)) |e| {
        _ = try f.copy("a;b\n1;2\n", .{ .encoding = .{ .encoding = e } });
        _ = try f.copy("a;\xff\n", .{ .default_page = e });
    }
}

test "options: a record wider than the first buffer of fields" {
    var f: Files = try .init();
    defer f.deinit();
    var text: std.Io.Writer.Allocating = .init(gpa);
    defer text.deinit();
    for ([_][]const u8{ "a", "1" }) |cell| {
        for (0..299) |_| try text.writer.print("{s};", .{cell});
        try text.writer.print("{s}\n", .{cell});
    }
    const wide = text.written();
    const s = try f.open(wide, .{ .max_columns = 300 });
    defer s.deinit();
    for (0..2) |_| {
        _ = (try s.next()).?;
        try testing.expectEqual(@as(usize, 300), (try s.next()).?.cells.len);
        try s.rewind();
    }
    try testing.expectError(error.LimitExceeded, f.open(wide, .{ .max_columns = 299 }));
    // a buffer of the limit's size would not fit in memory
    const unlimited = try f.open(wide, .{ .max_columns = std.math.maxInt(u32) });
    defer unlimited.deinit();
    _ = (try unlimited.next()).?;
    try testing.expectEqual(@as(usize, 300), (try unlimited.next()).?.cells.len);
    // wider than the header and than the limit, met in the rows
    text.clearRetainingCapacity();
    try text.writer.writeAll("a;b\n1;2\n");
    for (0..129) |_| try text.writer.writeAll("x;");
    try text.writer.writeAll("x\n");
    const late = try f.open(text.written(), .{ .max_columns = 129 });
    defer late.deinit();
    _ = (try late.next()).?;
    _ = (try late.next()).?;
    try testing.expectError(error.LimitExceeded, late.next());
}

test "text: rows marked away as titles make the header a guess" {
    var f: Files = try .init();
    defer f.deinit();
    // contacts without a header, the first of them with a surname only
    const contacts = "Novak;;\nDvorak;;\nSvoboda;Jan;Praha\nKral;Petr;777 123 456\n";
    // a header that captions its first column only
    const bare_header = "Name;;\nbolt;steel;new\nnut;brass;5\n";
    const titled = "Price list;;\nName;Qty;Note\nbolt;2;a\n";
    for ([_][]const u8{ contacts, bare_header, titled }) |bytes| {
        const s = try f.open(bytes, .{});
        defer s.deinit();
        try testing.expect(s.layout.header_row.? > 1);
        try testing.expectEqual(tabfile.Confidence.guess, s.layout.header_sure);
    }
    // nothing marked away: as sure as before
    const s = try f.open("Name;Qty\nbolt;2\n", .{});
    defer s.deinit();
    try testing.expectEqual(tabfile.Confidence.likely, s.layout.header_sure);
}

test "text: a spacer of empty quoted texts under a title" {
    var f: Files = try .init();
    defer f.deinit();
    // every field quoted, so the empty row is not a blank one
    try expectFile(&f, "\"List\";\"\";\"\"\n\"\";\"\";\"\"\n\"Name\";\"Qty\";\"Note\"\n\"bolt\";\"2\";\"a\"\n", .{}, "1 above:List||\n2 above:||\n3 header:Name|Qty|Note\n4:bolt|2|a\n");
}

test "text: what ends the titles, and how sure a header is" {
    var f: Files = try .init();
    defer f.deinit();
    // only a line as wide as the table is a title or the header under one
    try expectFile(&f, "List;;\nMade today\nName;Qty;Note\nbolt;2;a\n", .{ .delimiter = ';' }, "1 header:List||\n2:Made today||\n3:Name|Qty|Note\n4:bolt|2|a\n");
    try expectFile(&f, "List;;\nName;Qty\nbolt;2;a\nnut;3;b\n", .{ .delimiter = ';' }, "1 header:List||\n2:Name|Qty|\n3:bolt|2|a\n4:nut|3|b\n");
    // texts only under the header
    const s = try f.open("a;b\nc;d\n", .{});
    defer s.deinit();
    try testing.expectEqual(tabfile.Confidence.guess, s.layout.header_sure);
}

test "options: max_columns and the width of a table with and without a header" {
    var f: Files = try .init();
    defer f.deinit();
    var diag: tabfile.Diagnostics = .{};
    // the line of the file, `sep=` counted
    try testing.expectError(error.LimitExceeded, f.open("sep=;\n1;2;3\n", .{ .header = .none, .max_columns = 2, .diagnostics = &diag }));
    try testing.expectEqual(@as(?u32, 2), diag.row);
    // a given header within the limit opens; the wider rows fail where they are
    const s = try f.open("a;b\n1;2;3\n4;5;6\n", .{ .header = .{ .row = 1 }, .max_columns = 2 });
    defer s.deinit();
    _ = (try s.next()).?;
    try testing.expectError(error.LimitExceeded, s.next());
}

fn drain(s: *tabfile.Source) !void {
    while (try s.next()) |_| {}
}

fn openAndRead(failing: std.mem.Allocator, f: *Files, options: tabfile.Options) !void {
    const s = try tabfile.Source.open(failing, io, f.private, options);
    defer s.deinit();
    drain(s) catch |e| {
        // the error is final, and `rewind` leaves a source that can be used
        try testing.expectError(e, s.next());
        s.rewind() catch {};
        drain(s) catch {};
        return e;
    };
    try s.rewind();
    try drain(s);
}

test "options: an allocation that fails at any point" {
    var f: Files = try .init();
    defer f.deinit();
    var text: std.Io.Writer.Allocating = .init(gpa);
    defer text.deinit();
    try text.writer.writeAll("sep=;\nList;;\nName;\"Q\"\"ty\";Note\nbolt;2;\"a\"\"b\"\n");
    // wider than the first buffer of fields
    for (0..100) |_| try text.writer.writeAll("\"x\"\"\";");
    try text.writer.writeAll("x\n");
    const book = try workbook("", xrow("1", str("A1", "a") ++ str("B1", "b")) ++ xrow("2", num("A2", "1") ++ num("B2", "2")));
    defer gpa.free(book);
    for ([_][]const u8{ text.written(), book }) |bytes| {
        _ = try f.copy(bytes, .{});
        for ([_]tabfile.Options{ .{}, .{ .known_names = &.{ "name", "note", "a", "b" } }, .{ .header = .none } }) |options|
            try testing.checkAllAllocationFailures(gpa, openAndRead, .{ &f, options });
    }
}

// ── files LibreOffice wrote (`tools/lo_fixtures.py`) ────────────────────────

test "text: a title alone in its line is above the header" {
    var f: Files = try .init();
    defer f.deinit();
    // one or more, as merged cells are exported
    try expectFile(&f, "List;;\nMade today;;\n;;\nName;Qty;Note\nbolt;2;a\n", .{}, "1 above:List||\n2 above:Made today||\n4 header:Name|Qty|Note\n5:bolt|2|a\n");
    try expectFile(&f, "List;\nName;Qty\nbolt;2\n", .{}, "1 above:List|\n2 header:Name|Qty\n3:bolt|2\n");
    // under it no caption in every column, or values: the first line stays
    try expectFile(&f, "Name;;\nbolt;;x\nnut;2;y\n", .{}, "1 header:Name||\n2:bolt||x\n3:nut|2|y\n");
    try expectFile(&f, "Name;;\nbolt;2;y\n", .{}, "1 header:Name||\n2:bolt|2|y\n");
    // a text that is not at the start is no title
    try expectFile(&f, ";Qty;\nName;Qty;Note\nbolt;2;a\n", .{}, "1 header:|Qty|\n2:Name|Qty|Note\n3:bolt|2|a\n");
    try expectFile(&f, "a;b;\nName;Qty;Note\nbolt;2;a\n", .{}, "1 header:a|b|\n2:Name|Qty|Note\n3:bolt|2|a\n");
}

// ── files LibreOffice wrote (`tools/lo_fixtures.py`) ────────────────────────

test "LibreOffice: a workbook, every cell" {
    var f: Files = try .init();
    defer f.deinit();
    const s = try f.open(@embedFile("testdata/lo.xlsx"), .{ .total_captions = &.{"Celkem"} });
    defer s.deinit();
    try testing.expectEqualStrings("Ceník", s.sheets()[s.sheet()].name);
    try testing.expectEqual(@as(u32, 5), s.layout.columns);
    try expectRows(s, "1 above:Ceník skladu||||\n" ++
        "3 header:Kód|Název|Dodáno|Ks|Cena\n" ++
        "4:00123|Šroub; pozink|d 2026-1-2|n 10 [General]|n 1.5 [General]\n" ++
        "5:A-7|Matice \"M8\"|d 2026-3-31|n 3 [General]|n 0.25 [General]\n" ++
        "6 hidden:A-8|Skrytá položka|d 2025-12-24|n 1 [General]|n 100 [General]\n" ++
        "7:A-9|Žluťoučký kůň|d 2026-2-28|n 20 [General]|n 1.75 [General]\n" ++
        "8 total(formula):Celkem|||n 34 [General]|n 103.5 [General]\n");
    try testing.expectEqual(@as(usize, 1), s.merged_ranges);
}

test "LibreOffice: texts in windows-1250 and UTF-16, every cell" {
    var f: Files = try .init();
    defer f.deinit();
    for ([_][]const u8{ @embedFile("testdata/lo-cp1250.csv"), @embedFile("testdata/lo-utf16.csv") }) |bytes| {
        const s = try f.open(bytes, .{ .total_captions = &.{"Celkem"} });
        defer s.deinit();
        try expectRows(s, "1 above:Ceník skladu||||\n" ++
            "3 header:Kód|Název|Dodáno|Ks|Cena\n" ++
            "4:00123|Šroub; pozink|2026-01-02|10|1.5\n" ++
            "5:A-7|Matice \"M8\"|2026-03-31|3|0.25\n" ++
            "6:A-8|Skrytá položka|2025-12-24|1|100\n" ++
            "7:A-9|Žluťoučký kůň|2026-02-28|20|1.75\n" ++
            "8 total(caption):Celkem|||34|103.5\n");
    }
}

const testkit = @import("testkit");

test "a canceled task: copy and open fail as for a failed file, keep the cancel pending, and leave no part of a copy" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "in.csv", .data = "a;b\n1;2\n" });
    var input = try tmp.dir.openFile(io, "in.csv", .{});
    defer input.close(io);
    var output = try tmp.dir.createFile(io, "out.csv", .{ .read = true });
    defer output.close(io);

    const Body = struct {
        fn copyAt(on: std.Io, in: std.Io.File, out: std.Io.File, want: anyerror) !void {
            try testing.expectError(want, tabfile.copy(on, in, out, .{}));
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            try testing.expectEqual(@as(u64, 0), (try out.stat(io)).size);
        }
        fn openAt(on: std.Io, in: std.Io.File) !void {
            try testing.expectError(error.ReadFailed, tabfile.Source.open(gpa, on, in, .{}));
        }
    };
    const Stat = testkit.cancel.At("fileStat");
    const Read = testkit.cancel.At("fileReadPositional");
    const Write = testkit.cancel.At("fileWritePositional");
    try Stat.arrivesAt(0, false, Body.copyAt, .{ Stat.io(), input, output, @as(anyerror, error.ReadFailed) });
    try Read.arrivesAt(1, false, Body.copyAt, .{ Read.io(), input, output, @as(anyerror, error.ReadFailed) });
    try Write.arrivesAt(0, false, Body.copyAt, .{ Write.io(), input, output, @as(anyerror, error.WriteFailed) });
    // The head, the sample, and the reader of the records.
    try Read.arrivesAt(0, false, Body.openAt, .{ Read.io(), input });
    try Read.arrivesAt(1, false, Body.openAt, .{ Read.io(), input });
    try Stat.arrivesAt(0, false, Body.openAt, .{ Stat.io(), input });
}
