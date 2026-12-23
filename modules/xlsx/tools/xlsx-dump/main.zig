// SPDX-License-Identifier: MIT

//! xlsx-dump — what the reader finds in a workbook, a line for each thing.
//!
//!     zig build install-dump-xlsx            # -> zig-out/dump/xlsx-dump
//!     xlsx-dump FILE                         # sheets, cells, formulas, merged cells, links
//!     xlsx-dump --compare FILE               # numbers as the bits of a double, for tools/compare.py
//!
//! Fields are separated by tabs; `\t`, `\n`, `\r` and `\\` stand for those
//! characters in a text. Exit codes: 0 read to the end, 1 an error, 2 usage.

const std = @import("std");
const xlsx = @import("xlsx");

const Writer = std.Io.Writer;

pub fn main(init: std.process.Init) !u8 {
    const gpa = std.heap.smp_allocator;
    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.skip();
    var path = args.next() orelse return usage();
    const bits = std.mem.eql(u8, path, "--compare");
    if (bits) path = args.next() orelse return usage();
    if (args.next() != null) return usage();

    var buf: [16384]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(init.io, &buf);
    const w = &out.interface;
    const file = try std.Io.Dir.cwd().openFile(init.io, path, .{});
    defer file.close(init.io);
    const source = try xlsx.FileSource.init(init.io, file);
    var diag: xlsx.Diagnostics = .{};
    const good = dump(gpa, w, source.source(), bits, &diag) catch |e| fail: {
        try printError(w, null, e, &diag);
        break :fail false;
    };
    try w.flush();
    return if (good) 0 else 1;
}

fn usage() u8 {
    std.debug.print("usage: xlsx-dump [--compare] FILE\n", .{});
    return 2;
}

fn printError(w: *Writer, sheet: ?usize, e: anyerror, diag: *const xlsx.Diagnostics) !void {
    if (e == error.WriteFailed) return error.WriteFailed;
    try w.writeAll("fail");
    if (sheet) |i| try w.print("\t{d}", .{i});
    try w.print("\t{t}\t{s}\toffset {d}", .{ e, diag.part(), diag.offset });
    if (diag.row) |r| try w.print(" row {d}", .{r + 1});
    if (diag.column) |c| try w.print(" column {d}", .{c + 1});
    if (diag.limit) |l| try w.print(" {t}", .{l});
    if (diag.xml) |x| try w.print(" {t}", .{x});
    try w.writeByte('\n');
}

fn dump(gpa: std.mem.Allocator, w: *Writer, source: xlsx.Source, bits: bool, diag: *xlsx.Diagnostics) !bool {
    var book = try xlsx.Reader.init(gpa, source, .{ .diagnostics = diag });
    defer book.deinit();
    var good = true;
    for (book.sheets, 0..) |info, i| {
        try w.print("sheet\t{d}\t", .{i});
        try writeText(w, info.name);
        try w.print("\t{t}\t{t}\n", .{ info.visibility, info.kind });
        if (info.kind != .worksheet) continue;
        const s = book.openSheet(i) catch |e| {
            try printError(w, i, e, diag);
            good = false;
            continue;
        };
        defer s.close();
        rows(w, s, i, bits) catch |e| {
            try printError(w, i, e, &s.diagnostics);
            good = false;
        };
    }
    return good;
}

fn rows(w: *Writer, s: *xlsx.SheetReader, i: usize, bits: bool) !void {
    var name: [xlsx.cell_name_len]u8 = undefined;
    while (try s.next()) |row| {
        for (row.cells) |c| {
            const at = xlsx.cellName(&name, row.index, c.col);
            if (c.value != .empty) {
                try w.print("cell\t{d}\t{s}\t", .{ i, at });
                try cell(w, c, bits);
                if (c.misfit) try w.writeAll("\tmisfit");
                try w.writeByte('\n');
            }
            if (c.formula) |f| {
                try w.print("formula\t{d}\t{s}\t", .{ i, at });
                try writeText(w, f.text);
                if (f.shared) |n| try w.print("\tshared {d}", .{n});
                if (f.range) |r| if (f.shared == null) {
                    try w.writeAll("\tarray ");
                    try writeRange(w, r);
                };
                try w.writeByte('\n');
            }
        }
    }
    for (s.extras.merged) |r| {
        try w.print("merged\t{d}\t", .{i});
        try writeRange(w, r);
        try w.writeByte('\n');
    }
    for (s.extras.links) |l| {
        try w.print("link\t{d}\t", .{i});
        try writeRange(w, l.range);
        try w.writeByte('\t');
        try writeText(w, l.url);
        try w.writeByte('\t');
        try writeText(w, l.location);
        try w.writeByte('\n');
    }
}

fn cell(w: *Writer, c: xlsx.ReadCell, bits: bool) !void {
    const kind: u8 = switch (c.value) {
        .text => |t| {
            try w.writeAll("s\t");
            return writeText(w, t);
        },
        .boolean => |b| return w.print("b\t{}", .{b}),
        .err => |e| {
            try w.writeAll("e\t");
            return writeText(w, e);
        },
        .empty, .number, .link => unreachable,
        .float, .date, .time, .datetime => switch (c.shows) {
            .number => 'n',
            .elapsed => 'D',
            else => 'd',
        },
    };
    if (c.number) |n| {
        try w.print("{c}\t", .{kind});
        if (bits) try w.print("{x:0>16}", .{@as(u64, @bitCast(n))}) else try w.print("{d}", .{n});
    } else {
        // A day in ISO 8601.
        try w.writeAll("i\t");
        try writeText(w, std.mem.trim(u8, c.raw, " \t\r\n"));
    }
    switch (c.value) {
        .date => |d| {
            try w.writeByte('\t');
            try writeDate(w, d);
        },
        .time => |t| {
            try w.writeByte('\t');
            try writeTime(w, t);
        },
        .datetime => |d| {
            try w.writeByte('\t');
            try writeDate(w, d.date);
            try w.writeByte('T');
            try writeTime(w, d.time);
        },
        else => {},
    }
}

fn writeDate(w: *Writer, d: xlsx.Date) !void {
    try w.print("{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(d.year)), d.month, d.day });
}

fn writeTime(w: *Writer, t: xlsx.Time) !void {
    try w.print("{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}", .{ t.hour, t.minute, t.second, t.microsecond / 1000 });
}

fn writeRange(w: *Writer, r: xlsx.Range) !void {
    var name: [xlsx.cell_name_len]u8 = undefined;
    try w.print("{s}:", .{xlsx.cellName(&name, r.first_row, r.first_col)});
    try w.writeAll(xlsx.cellName(&name, r.last_row, r.last_col));
}

fn writeText(w: *Writer, s: []const u8) !void {
    for (s) |c| switch (c) {
        '\\' => try w.writeAll("\\\\"),
        '\n' => try w.writeAll("\\n"),
        '\r' => try w.writeAll("\\r"),
        '\t' => try w.writeAll("\\t"),
        else => try w.writeByte(c),
    };
}
