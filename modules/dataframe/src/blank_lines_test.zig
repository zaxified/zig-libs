// SPDX-License-Identifier: MIT
//! `readCsv` and `CsvChunkReader` on empty lines. The default is polars' rule (an empty line after
//! the header is a row of nulls), `skip_blank_lines = true` is pandas'. Every expected text below is
//! polars 2.1.0's / pandas 3.1.0's answer to the same bytes (probe `BL1-probe*.py`, 2026-11-29),
//! written by hand, never copied from this module's output.

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const Slow = @import("s2w9_test.zig").Slow;

const null_text = "<N>";

fn dump(a: std.mem.Allocator, w: *std.Io.Writer, f: df.Frame, header: bool) !void {
    try df.writeCsv(a, w, f, .{ .null_text = null_text, .header = header });
}

fn whole(a: std.mem.Allocator, bytes: []const u8, o: df.CsvReadOptions) ![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(a);
    try dump(a, &aw.writer, try df.readCsv(a, bytes, o), true);
    return aw.written();
}

/// The same bytes through `CsvChunkReader`, `n` rows and `step` bytes at a time, as one text
/// (the header written once, from the first chunk).
fn chunked(a: std.mem.Allocator, bytes: []const u8, o: df.CsvReadOptions, n: usize, step: usize) ![]const u8 {
    var slow: Slow = undefined;
    slow.init(bytes, step);
    var rd = try df.CsvChunkReader.init(testing.allocator, &slow.interface, o, .{});
    defer rd.deinit();
    var aw: std.Io.Writer.Allocating = .init(a);
    var first = true;
    while (true) {
        var ar = std.heap.ArenaAllocator.init(testing.allocator);
        defer ar.deinit();
        const f = (try rd.next(ar.allocator(), n)) orelse break;
        try dump(ar.allocator(), &aw.writer, f, first);
        first = false;
    }
    return aw.written();
}

/// `want` for the whole read and for every way of chunking it.
fn expectRead(bytes: []const u8, o: df.CsvReadOptions, want: []const u8) !void {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expectEqualStrings(want, try whole(a, bytes, o));
    for ([_]usize{ 1, 2, 100 }) |n| for ([_]usize{ 1, 3, 0 }) |step| {
        try testing.expectEqualStrings(want, try chunked(a, bytes, o, n, step));
    };
}

test "blank line after the header is a row of nulls, one column (polars)" {
    try expectRead("a\n1\n\n2\n", .{}, "a\n1\n" ++ null_text ++ "\n2\n");
    try expectRead("a\n1\n2\n\n", .{}, "a\n1\n2\n" ++ null_text ++ "\n");
    try expectRead("a\n1\n2\n\n\n", .{}, "a\n1\n2\n" ++ null_text ++ "\n" ++ null_text ++ "\n");
    try expectRead("a\r\n1\r\n\r\n2\r\n", .{}, "a\n1\n" ++ null_text ++ "\n2\n");
    // The newline that ends the last record is no row.
    try expectRead("a\n1\n2\n", .{}, "a\n1\n2\n");
    try expectRead("a\n1\n2", .{}, "a\n1\n2\n");
}

test "blank line after the header is a row of nulls, several columns (polars)" {
    try expectRead("a,b\n1,2\n\n3,4\n", .{}, "a,b\n1,2\n" ++ null_text ++ "," ++ null_text ++ "\n3,4\n");
    try expectRead("a,b\n1,2\n3,4\n\n", .{}, "a,b\n1,2\n3,4\n" ++ null_text ++ "," ++ null_text ++ "\n");
}

test "a file of a header and one blank line has one null row (polars: String)" {
    try expectRead("a\n\n", .{}, "a\n" ++ null_text ++ "\n");
    try expectRead("a,b\n\n", .{}, "a,b\n" ++ null_text ++ "," ++ null_text ++ "\n");
    try expectRead("b\n\n\n", .{}, "b\n" ++ null_text ++ "\n" ++ null_text ++ "\n");
}

test "empty lines before the header are skipped (polars)" {
    try expectRead("\na,b\n1,2\n", .{}, "a,b\n1,2\n");
    try expectRead("\n\na,b\n1,2\n", .{}, "a,b\n1,2\n");
    try expectRead("\n\r\n#c\na\n1\n", .{ .comment = '#' }, "a\n1\n");
    // `skip_rows` counts the records after them.
    try expectRead("\nx\na,b\n1,2\n", .{ .skip_rows = 1 }, "a,b\n1,2\n");
}

test "without a header a leading empty line is a null row; the width is the first record's (polars)" {
    const n = null_text;
    try expectRead("\n1,2\n3,4\n", .{ .has_header = false }, "column_0,column_1\n" ++ n ++ "," ++ n ++ "\n1,2\n3,4\n");
    try expectRead("\n\n1\n3\n", .{ .has_header = false }, "column_0\n" ++ n ++ "\n" ++ n ++ "\n1\n3\n");
    try expectRead("1,2\n\n3,4\n", .{ .has_header = false }, "column_0,column_1\n1,2\n" ++ n ++ "," ++ n ++ "\n3,4\n");
}

test "an empty header line after skip_rows is an error, as polars; a file of empty lines is empty" {
    try testing.expectError(error.EmptyInput, df.readCsv(testing.allocator, "x\n\na,b\n1,2\n", .{ .skip_rows = 1 }));
    try testing.expectError(error.EmptyInput, df.readCsv(testing.allocator, "\n\n", .{}));
    try testing.expectError(error.EmptyInput, df.readCsv(testing.allocator, "\n\n", .{ .has_header = false }));
    try testing.expectError(error.EmptyInput, df.readCsv(testing.allocator, "", .{ .has_header = false }));
}

test "a blank line inside a quoted field is part of it; a line of blanks is not an empty line" {
    try expectRead("a\n\"x\n\ny\"\n", .{}, "a\n\"x\n\ny\"\n");
    try expectRead("a\nx\n \ny\n", .{}, "a\nx\n \ny\n");
}

test "comment lines are skipped around empty lines (polars)" {
    try expectRead("a\n1\n#c\n\n2\n", .{ .comment = '#' }, "a\n1\n" ++ null_text ++ "\n2\n");
    try expectRead("#c\na\n1\n\n2\n", .{ .comment = '#' }, "a\n1\n" ++ null_text ++ "\n2\n");
}

test "row options count an empty line as a row (polars)" {
    const n = null_text;
    try expectRead("a,b\n1,2\n\n3,4\n5,6\n", .{ .n_rows = 2 }, "a,b\n1,2\n" ++ n ++ "," ++ n ++ "\n");
    try expectRead("a,b\n\n3,4\n5,6\n", .{ .skip_rows_after_header = 1 }, "a,b\n3,4\n5,6\n");
    try expectRead("a\n1\n#x\n\n2\n3\n", .{ .comment = '#', .row_index_name = "i" }, "i,a\n0,1\n1," ++ n ++ "\n2,2\n3,3\n");
}

test "skip_blank_lines drops empty lines everywhere (pandas)" {
    const o: df.CsvReadOptions = .{ .skip_blank_lines = true };
    try expectRead("a\n1\n\n2\n", o, "a\n1\n2\n");
    try expectRead("a\n1\n2\n\n\n", o, "a\n1\n2\n");
    try expectRead("a,b\n1,2\n\r\n3,4\n", o, "a,b\n1,2\n3,4\n");
    try expectRead("\n\na,b\n1,2\n", o, "a,b\n1,2\n");
    try expectRead("\n1,2\n3,4\n", .{ .has_header = false, .skip_blank_lines = true }, "column_0,column_1\n1,2\n3,4\n");
    // No row, no chunk: only the whole read has a header to show.
    var wa = std.heap.ArenaAllocator.init(testing.allocator);
    defer wa.deinit();
    try testing.expectEqualStrings("a\n", try whole(wa.allocator(), "a\n\n", o));
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    // pandas' `skipfooter` does not count them, polars' reading does.
    const text = "a\n1\n#x\n\n2\n3\n";
    try testing.expectEqual(@as(usize, 2), (try df.readCsv(ar.allocator(), text, .{ .comment = '#', .skipfooter = 1, .skip_blank_lines = true })).len);
    try testing.expectEqual(@as(usize, 3), (try df.readCsv(ar.allocator(), text, .{ .comment = '#', .skipfooter = 1 })).len);
}

test "an empty line is a null whatever the column's type or the null markers" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readCsv(a, "a\n1\n\n2\n", .{ .null_values = &.{"zzz"} });
    try testing.expectEqual(@as(usize, 3), f.len);
    try testing.expectEqual(df.ColumnType.int, f.columns[0].type);
    try testing.expect(f.cell(1, "a").? == .null);
    const t = try df.readCsv(a, "a\nx\n\ny\n", .{});
    try testing.expectEqual(df.ColumnType.text, t.columns[0].type);
    try testing.expect(t.cell(1, "a").? == .null);
}

test "writeCsv's output reads back: the null row of a one-column frame is an empty line" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readCsv(a, "a\n1\n\n2\n\n", .{});
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeCsv(a, &aw.writer, f, .{});
    try testing.expectEqualStrings("a\n1\n\n2\n\n", aw.written());
    const back = try df.readCsv(a, aw.written(), .{});
    try testing.expectEqual(@as(usize, 4), back.len);
}

test "mutation 2026-11-29: the chunk reader refuses an empty header line after skip_rows too (bl1 18)" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    for ([_]usize{ 1, 100 }) |n| for ([_]usize{ 1, 0 }) |step| {
        try testing.expectError(error.EmptyInput, chunked(ar.allocator(), "x\n\na,b\n1,2\n", .{ .skip_rows = 1 }, n, step));
    };
}

test "mutation 2026-11-29: with quoting off an empty line is still a row of nulls (bl1 28)" {
    try expectRead("a\n1\n\n2\n", .{ .quote = 0 }, "a\n1\n" ++ null_text ++ "\n2\n");
    try expectRead("a\n1\n\n2\n", .{ .quote = 0, .skip_blank_lines = true }, "a\n1\n2\n");
}

test "mutation 2026-11-29: strptime to a time keeps only the clock of a text with a date (bl1 d2 6)" {
    // polars `str.to_time("%Y-%m-%d %H:%M")` of "2024-05-06 12:00" is 12:00:00.
    const dtfn = @import("dtfn.zig");
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const layout = try dtfn.translateTimeParse(a, "%Y-%m-%d %H:%M");
    const v = try dtfn.strptime(a, .{ .text = "2024-05-06 12:00" }, layout, .time);
    try testing.expectEqual(@as(i64, 12 * 3600 * 1_000_000), v.int);
}
