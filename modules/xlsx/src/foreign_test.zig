// SPDX-License-Identifier: MIT
// The workbooks in testdata/books are test files of calamine (MIT) and books
// made by openpyxl, XlsxWriter and LibreOffice; see ../NOTICE. Beside each is
// what calamine reads from it (`tools/compare.py --fixtures`).

//! Workbooks of other programs, read as calamine reads them.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const xlsx = @import("root.zig");
const parseRef = @import("cell.zig").parseRef;
const formula = @import("formula.zig");

const Book = struct { name: []const u8, file: []const u8, want: []const u8 };

const books = blk: {
    const names = [_][]const u8{
        "strict_iso_paths",   "issues",               "date_1904",                  "date_iso",                  "date_east_asian_explicit",
        "hyperlinks_escaped", "merged_range",         "rph",                        "rich_text_shared_strings",  "has_x000D_",
        "whitespace_trim",    "relative_references",  "case_insensitive_part_name", "nonstandard-xml-ns-prefix", "renamed_workbook_part",
        "encoded_entities",   "column_row_ranges",    "inlineStr_with_value",       "missing_r_attributes",      "openpyxl",
        "xlsxwriter",         "openpyxl-libreoffice", "xlsxwriter-libreoffice",
    };
    var list: [names.len + 1]Book = undefined;
    for (names, list[0..names.len]) |n, *b| b.* = .{
        .name = n,
        .file = @embedFile("testdata/books/" ++ n ++ ".xlsx"),
        .want = @embedFile("testdata/books/" ++ n ++ ".tsv"),
    };
    list[names.len] = .{
        .name = "macro_sheets",
        .file = @embedFile("testdata/books/macro_sheets.xlsm"),
        .want = @embedFile("testdata/books/macro_sheets.tsv"),
    };
    break :blk list;
};

/// The lines of one kind for one sheet, in order.
const Lines = struct {
    it: std.mem.SplitIterator(u8, .scalar),
    kind: []const u8,
    sheet: usize,

    /// The fields after the sheet's number.
    fn next(l: *Lines) !?[4][]const u8 {
        while (l.it.next()) |line| {
            var fields = std.mem.splitScalar(u8, line, '\t');
            if (!std.mem.eql(u8, fields.next().?, l.kind)) continue;
            if (try std.fmt.parseInt(usize, fields.next().?, 10) != l.sheet) continue;
            var out: [4][]const u8 = @splat("");
            for (&out) |*f| f.* = fields.next() orelse break;
            return out;
        }
        return null;
    }
};

/// As the lines have a text.
fn escaped(arena: Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (s) |c| switch (c) {
        '\\' => try out.appendSlice(arena, "\\\\"),
        '\n' => try out.appendSlice(arena, "\\n"),
        '\r' => try out.appendSlice(arena, "\\r"),
        '\t' => try out.appendSlice(arena, "\\t"),
        else => try out.append(arena, c),
    };
    return out.items;
}

fn rangeName(arena: Allocator, r: xlsx.Range) ![]const u8 {
    var a: [xlsx.cell_name_len]u8 = undefined;
    var b: [xlsx.cell_name_len]u8 = undefined;
    return arena.print("{s}:{s}", .{ xlsx.cellName(&a, r.first_row, r.first_col), xlsx.cellName(&b, r.last_row, r.last_col) });
}

/// The cells that name no day, though they say so: the only ones to be marked.
/// calamine makes up a day for them.
const misfits = [_][]const u8{"date_east_asian_explicit 0 B3"};

/// calamine gives every day as a date with a time.
fn expectDay(c: xlsx.ReadCell, full: []const u8) !void {
    var buf: [32]u8 = undefined;
    const date: ?xlsx.Date, const time: ?xlsx.Time = switch (c.value) {
        .date => |d| .{ d, null },
        .time => |t| .{ null, t },
        .datetime => |d| .{ d.date, d.time },
        else => return error.TestUnexpectedResult,
    };
    const day, const clock = std.mem.cutScalar(u8, full, 'T').?;
    if (date) |d| try testing.expectEqualStrings(day, try std.mem.print(&buf, "{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(d.year)), d.month, d.day }));
    if (time) |t| {
        const got = try std.mem.print(&buf, "{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}", .{ t.hour, t.minute, t.second, t.microsecond / 1000 });
        // The text in ISO 8601 has no thousandths.
        try testing.expectEqualStrings(clock, got[0..@min(got.len, clock.len)]);
    }
}

fn expectCell(arena: Allocator, c: xlsx.ReadCell, kind: []const u8, value: []const u8, full: []const u8) !void {
    if (c.misfit) {
        if (kind[0] != 'd') return error.UnexpectedMisfit;
        try testing.expectEqual(c.number.?, c.value.float);
        return testing.expectEqual(try std.fmt.parseInt(u64, value, 16), @as(u64, @bitCast(c.number.?)));
    }
    switch (kind[0]) {
        's' => try testing.expectEqualStrings(value, try escaped(arena, c.value.text)),
        'b' => try testing.expectEqualStrings(value, if (c.value.boolean) "true" else "false"),
        'e' => try testing.expectEqualStrings(value, c.value.err),
        'i' => {
            try testing.expectEqualStrings(value, c.raw);
            const iso = std.mem.cutSuffix(u8, value, "Z") orelse value;
            const has_day = std.mem.containsAtLeastScalar(u8, iso, '-', 1);
            const has_time = std.mem.containsAtLeastScalar(u8, iso, ':', 1);
            if (!has_day) try testing.expect(c.value == .time);
            if (!has_time) try testing.expect(c.value == .date);
            if (has_day and has_time) return expectDay(c, iso);
            try expectDay(c, try arena.print("{s}T{s}", .{ if (has_day) iso else "", if (has_time) iso else "" }));
        },
        'n', 'd', 'D' => {
            try testing.expectEqual(try std.fmt.parseInt(u64, value, 16), @as(u64, @bitCast(c.number.?)));
            switch (kind[0]) {
                'n' => try testing.expectEqual(c.number.?, c.value.float),
                'd' => try expectDay(c, full),
                else => try testing.expectEqual(xlsx.Shows.elapsed, c.shows),
            }
        },
        else => return error.UnknownKind,
    }
}

const Formula = struct { at: []const u8, text: []const u8, shared: bool, array: ?xlsx.Range };

test "books of other programs, as calamine reads them" {
    var cells: usize = 0;
    var marked: usize = 0;
    for (books) |b| {
        errdefer std.debug.print("{s}\n", .{b.name});
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const source: xlsx.MemorySource = .{ .bytes = b.file };
        var book = try xlsx.Reader.init(testing.allocator, source.source(), .{});
        defer book.deinit();
        for (book.sheets, 0..) |info, i| {
            const of = struct {
                fn of(want: []const u8, kind: []const u8, sheet: usize) Lines {
                    return .{ .it = std.mem.splitScalar(u8, want, '\n'), .kind = kind, .sheet = sheet };
                }
            }.of;
            var sheets = of(b.want, "sheet", i);
            const said = (try sheets.next()).?;
            try testing.expectEqualStrings(said[0], try escaped(arena, info.name));
            try testing.expectEqualStrings(said[1], @tagName(info.visibility));
            try testing.expectEqualStrings(said[2], @tagName(info.kind));
            if (info.kind != .worksheet) continue;
            const s = try book.openSheet(i);
            defer s.close();
            var want = of(b.want, "cell", i);
            var formulas: std.ArrayList(Formula) = .empty;
            while (try s.next()) |row| for (row.cells) |c| {
                var buf: [xlsx.cell_name_len]u8 = undefined;
                const at = xlsx.cellName(&buf, row.index, c.col);
                errdefer std.debug.print("sheet {d} cell {s}\n", .{ i, at });
                if (c.formula) |f| try formulas.append(arena, .{ .at = try arena.dupe(u8, at), .text = try escaped(arena, f.text), .shared = f.shared != null, .array = if (f.shared == null) f.range else null });
                if (c.value == .empty) continue;
                const line = (try want.next()).?;
                try testing.expectEqualStrings(line[0], at);
                if (c.misfit) {
                    if (marked == misfits.len) return error.UnexpectedMisfit;
                    try testing.expectEqualStrings(misfits[marked], try arena.print("{s} {d} {s}", .{ b.name, i, at }));
                    marked += 1;
                }
                try expectCell(arena, c, line[1], line[2], line[3]);
                cells += 1;
            };
            try testing.expectEqual(@as(?[4][]const u8, null), try want.next());

            // calamine has the formula of an array in each of its cells, and of
            // a shared one what it becomes there.
            want = of(b.want, "formula", i);
            for (formulas.items) |f| {
                errdefer std.debug.print("formula in {s}\n", .{f.at});
                const line = while (try want.next()) |line| {
                    if (std.mem.eql(u8, line[0], f.at)) break line;
                } else return error.NoSuchFormula;
                if (f.text.len != 0 or !f.shared) try testing.expectEqualStrings(line[1], f.text);
            }

            // And none that is not here.
            want = of(b.want, "formula", i);
            lines: while (try want.next()) |line| {
                errdefer std.debug.print("formula only in calamine: {s} {s}\n", .{ line[0], line[1] });
                const at = parseRef(line[0]).?;
                for (formulas.items) |f| {
                    if (std.mem.eql(u8, f.at, line[0])) continue :lines;
                    const r = f.array orelse continue;
                    if (at.row.? >= r.first_row and at.row.? <= r.last_row and at.col.? >= r.first_col and at.col.? <= r.last_col and
                        std.mem.eql(u8, f.text, line[1])) continue :lines;
                }
                return error.FormulaLost;
            }

            want = of(b.want, "merged", i);
            for (s.extras.merged) |r| try testing.expectEqualStrings((try want.next()).?[0], try rangeName(arena, r));
            try testing.expectEqual(@as(?[4][]const u8, null), try want.next());
            want = of(b.want, "link", i);
            for (s.extras.links) |l| {
                const line = (try want.next()).?;
                try testing.expectEqualStrings(line[0], try rangeName(arena, l.range));
                try testing.expectEqualStrings(line[1], try escaped(arena, l.url));
                try testing.expectEqualStrings(line[2], try escaped(arena, l.location));
            }
            try testing.expectEqual(@as(?[4][]const u8, null), try want.next());
        }
        var beyond: Lines = .{ .it = std.mem.splitScalar(u8, b.want, '\n'), .kind = "sheet", .sheet = book.sheets.len };
        try testing.expectEqual(@as(?[4][]const u8, null), try beyond.next());
    }
    try testing.expectEqual(misfits.len, marked);
    try testing.expect(cells > 1000);
}

// `tools/hidden_columns.py`: C, E to F and everything from H are hidden. Not
// among `books`, as calamine does not say which columns are.
test "hidden columns as openpyxl writes them and LibreOffice saves them again" {
    for ([_][]const u8{
        @embedFile("testdata/hidden_columns.xlsx"),
        @embedFile("testdata/hidden_columns-libreoffice.xlsx"),
    }) |file| {
        const source: xlsx.MemorySource = .{ .bytes = file };
        var book = try xlsx.Reader.init(testing.allocator, source.source(), .{});
        defer book.deinit();
        const sheet = try book.openSheet(0);
        defer sheet.close();
        var col: u32 = 0;
        while (col < 16384) : (col += 1) {
            const want = col == 2 or col == 4 or col == 5 or col >= 7;
            try testing.expectEqual(want, sheet.columnHidden(col));
        }
        const header = (try sheet.next()).?;
        try testing.expectEqual(@as(usize, 7), header.cells.len);
    }
}

// `tools/shared_formulas.py`: random formulas and what openpyxl's `Translator`
// makes of them when they are moved.
test "formulas are moved as openpyxl moves them" {
    var lines = std.mem.splitScalar(u8, @embedFile("testdata/shared_formulas.tsv"), '\n');
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const Sink = struct {
        w: *std.Io.Writer,
        pub fn put(s: @This(), bytes: []const u8) std.Io.Writer.Error!void {
            try s.w.writeAll(bytes);
        }
    };
    var n: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const rows = try std.fmt.parseInt(i64, f.next().?, 10);
        const cols = try std.fmt.parseInt(i64, f.next().?, 10);
        const text = f.next().?;
        const want = f.next().?;
        out.clearRetainingCapacity();
        try formula.shift(text, rows, cols, Sink{ .w = &out.writer });
        errdefer std.debug.print("{s}\n", .{line});
        try testing.expectEqualStrings(want, out.written());
        n += 1;
    }
    try testing.expectEqual(@as(usize, 600), n);
}
