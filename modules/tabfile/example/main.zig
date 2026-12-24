// SPDX-License-Identifier: MIT

//! What an import does with a file somebody chose: a private copy, the table
//! recognised, the rows read. Here the file is a text in windows-1250 with a
//! title above the table and a total below it.

const std = @import("std");
const tabfile = @import("tabfile");

// "Ceník" / "Kód;Název;Cena" / two goods / "Celkem", as Excel on a Czech Windows saves it
const chosen = "Cen\xedk\r\nK\xf3d;N\xe1zev;Cena\r\n001;\x8aroub;1,50\r\n002;Matice;0,80\r\nCelkem;;2,30\r\n";

pub fn main(init: std.process.Init) !void {
    var debug: std.heap.DebugAllocator(.{}) = .init;
    defer if (debug.deinit() == .leak) @panic("leak");
    const gpa = debug.allocator();
    const io = init.io;

    // The application's own directory; the module chooses none.
    const cwd = std.Io.Dir.cwd();
    const names = [_][]const u8{ "tabfile-example.in", "tabfile-example.private" };
    try cwd.writeFile(io, .{ .sub_path = names[0], .data = chosen });
    defer for (names) |name| cwd.deleteFile(io, name) catch {};
    const input = try cwd.openFile(io, names[0], .{});
    defer input.close(io);
    const private = try cwd.createFile(io, names[1], .{ .read = true });
    defer private.close(io);

    var buf: [1024]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &out.interface;

    const copy = try tabfile.copy(io, input, private, .{});
    if (copy.encoding.?.encoding != .windows_1250) return error.WrongEncoding;

    const table = try tabfile.Source.open(gpa, io, private, .{
        .known_names = &.{ "Kód", "Název" },
        .total_captions = &.{"Celkem"},
    });
    defer table.deinit();
    for (table.layout.names) |name| try w.print("[{s}] ", .{name});
    try w.writeByte('\n');

    var goods: usize = 0;
    while (try table.next()) |row| {
        if (row.place != .data or row.total != null) continue;
        try w.print("line {d}: {s}, {s}\n", .{ row.at, row.cells[0].text, row.cells[1].text });
        goods += 1;
    }
    try w.flush();
    if (goods != 2) return error.WrongRows;
}
