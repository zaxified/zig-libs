// SPDX-License-Identifier: MIT

//! A workbook as a business application exports it: a list of invoices grouped
//! by customer, with sums that Excel keeps counting, and a second sheet with
//! one cell of every kind. Then an import reads the list back.
//!
//!     example [out.xlsx]
//!
//! With a path the file is written there, without one it is only built in
//! memory. `tools/check.py` asks LibreOffice what it sees in it.

const std = @import("std");
const xlsx = @import("xlsx");

const Invoice = struct { number: []const u8, issued: xlsx.Date, amount: []const u8, web: []const u8 = "" };
const Customer = struct { name: []const u8, sum: []const u8, invoices: []const Invoice };

const customers = [_]Customer{
    .{ .name = "Řezníček & syn, s. r. o.", .sum = "36760.50", .invoices = &.{
        .{ .number = "2026-0001", .issued = .{ .year = 2026, .month = 1, .day = 12 }, .amount = "12400.00", .web = "https://example.com/faktura/1" },
        .{ .number = "2026-0007", .issued = .{ .year = 2026, .month = 2, .day = 28 }, .amount = "24360.50" },
    } },
    .{ .name = "Žlutý kůň a.s.", .sum = "1999.90", .invoices = &.{
        .{ .number = "2026-0003", .issued = .{ .year = 2026, .month = 2, .day = 3 }, .amount = "1999.90" },
    } },
};

pub fn main(init: std.process.Init) !void {
    var debug: std.heap.DebugAllocator(.{}) = .init;
    defer if (debug.deinit() == .leak) @panic("leak");
    const gpa = debug.allocator();

    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.skip();
    const path = args.next();

    var file: std.Io.Writer.Allocating = .init(gpa);
    defer file.deinit();
    try build(gpa, &file.writer);
    if (path) |p| try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = p, .data = file.written() });

    var buf: [1024]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(init.io, &buf);
    try readBack(gpa, file.written(), &out.interface);
    try out.interface.flush();
}

fn build(gpa: std.mem.Allocator, out: *std.Io.Writer) !void {
    var wb = try xlsx.Writer.init(gpa, out, .{});
    defer wb.deinit();
    try invoices(&wb);
    try kinds(&wb);
    try wb.finish();
}

/// What an import does: find the sheet, take the rows it knows, and say which
/// cells are not what they should be. A file on disk is an `xlsx.FileSource`.
fn readBack(gpa: std.mem.Allocator, file: []const u8, out: *std.Io.Writer) !void {
    const source: xlsx.MemorySource = .{ .bytes = file };
    var diag: xlsx.Diagnostics = .{};
    errdefer std.debug.print("in {s} at byte {d}\n", .{ diag.part(), diag.offset });
    var book = try xlsx.Reader.init(gpa, source.source(), .{ .diagnostics = &diag });
    defer book.deinit();

    const sheet = try book.openSheet(book.findSheet("Faktury 2026") orelse return error.NoInvoices);
    defer sheet.close();
    errdefer diag = sheet.diagnostics;
    var sum: f64 = 0;
    while (try sheet.next()) |row| {
        // The invoices are a level below their customer.
        if (row.outline != 1) continue;
        var number: []const u8 = "";
        var issued: ?xlsx.Date = null;
        var amount: f64 = 0;
        // Only the cells that are there, each with its column.
        for (row.cells) |c| {
            // First, for such a cell has a value like any other.
            if (c.misfit) {
                var name: [xlsx.cell_name_len]u8 = undefined;
                try out.print("{s}: not what it says it is: {s}\n", .{ xlsx.cellName(&name, row.index, c.col), c.raw });
                continue;
            }
            switch (c.col) {
                0 => number = if (c.value == .text) c.value.text else "?",
                1 => issued = if (c.value == .date) c.value.date else null,
                2 => amount = c.number orelse 0,
                else => {},
            }
        }
        const day = issued orelse {
            try out.print("row {d}: no date\n", .{row.index + 1});
            continue;
        };
        try out.print("{s}  {d}-{d:0>2}-{d:0>2}  {d:.2}\n", .{ number, @as(u32, @intCast(day.year)), day.month, day.day, amount });
        sum += amount;
    }
    // The links stand behind the rows in the file.
    for (sheet.extras.links) |l| try out.print("link in row {d}: {s}\n", .{ l.range.first_row + 1, l.url });
    try out.print("sum {d:.2}\n", .{sum});
}

fn text(t: []const u8, style: xlsx.StyleId) xlsx.Cell {
    return .{ .value = .{ .text = t }, .style = style };
}

fn invoices(wb: *xlsx.Writer) !void {
    const money: xlsx.NumberFormat = .{ .code = "#,##0.00\" Kč\"" };
    const head = try wb.style(.{ .bold = true });
    const group = try wb.style(.{ .bold = true });
    const under = try wb.style(.{ .indent = 1 });
    const amount = try wb.style(.{ .format = money });
    const sum = try wb.style(.{ .format = money, .bold = true });

    var name: [xlsx.sheet_name_len]u8 = undefined;
    const sheet = try wb.addSheet(xlsx.sheetName(&name, "Faktury 2026"), .{
        .columns = &.{ .{ .width_px = 220 }, .{ .width_px = 100 }, .{ .width_px = 120 } },
        .frozen_rows = 1,
        .max_outline = 1,
        .summary_above = true,
    });
    try sheet.row(&.{ text("Zákazník / číslo", head), text("Vystaveno", head), text("Částka", head) }, .{});

    // Rows are counted from 1 in formulas; the header is row 1.
    var at: u32 = 2;
    var total: [64]u8 = undefined;
    for (customers) |c| {
        var expr: [64]u8 = undefined;
        const subtotal = try std.mem.print(&expr, "SUBTOTAL(9,C{d}:C{d})", .{ at + 1, at + c.invoices.len });
        try sheet.row(&.{ text(c.name, group), .{}, .{ .value = .{ .number = c.sum }, .style = sum, .formula = subtotal } }, .{});
        for (c.invoices) |i| {
            const number: xlsx.Value = if (i.web.len != 0)
                .{ .link = .{ .url = i.web, .text = i.number } }
            else
                .{ .text = i.number };
            try sheet.row(&.{
                .{ .value = number, .style = under },
                .{ .value = .{ .date = i.issued } },
                .{ .value = .{ .number = i.amount }, .style = amount },
            }, .{ .outline = 1 });
        }
        at += @intCast(c.invoices.len + 1);
    }
    // SUBTOTAL skips the SUBTOTALs inside its range, so nothing counts twice.
    const all = try std.mem.print(&total, "SUBTOTAL(9,C2:C{d})", .{at - 1});
    try sheet.row(&.{ text("Celkem", group), .{}, .{ .value = .{ .number = "38760.40" }, .style = sum, .formula = all } }, .{});
    _ = try sheet.finish();
}

fn kinds(wb: *xlsx.Writer) !void {
    const head = try wb.style(.{ .bold = true });
    const percent = try wb.style(.{ .format = .{ .builtin = 10 } });
    const sheet = try wb.addSheet("Druhy buněk", .{
        .columns = &.{ .{ .width_px = 170 }, .{ .width_px = 240 } },
        .frozen_rows = 1,
        .frozen_columns = 1,
    });
    try sheet.row(&.{ text("Co", head), text("Hodnota", head) }, .{});
    const rows = [_]struct { []const u8, xlsx.Cell }{
        .{ "text", text("Příliš žluťoučký kůň", .default) },
        .{ "jako vzorec", text("=1+1", .default) },
        .{ "podtržítka", text("_x0041_ a _x0041_x0042_", .default) },
        .{ "dva řádky", text("první\r\ndruhý", .default) },
        .{ "okraje", text("  mezery  ", .default) },
        .{ "XML", text("<a & \"b\">", .default) },
        .{ "číslo", .{ .value = .{ .number = "-1234567.891" } } },
        .{ "dlouhé číslo", .{ .value = .{ .number = "12345678901234567890" } } },
        .{ "desetinné", .{ .value = .{ .float = 2.5 } } },
        .{ "procenta", .{ .value = .{ .number = "0.215" }, .style = percent } },
        .{ "ano", .{ .value = .{ .boolean = true } } },
        .{ "prázdné", .{} },
        .{ "datum", .{ .value = .{ .date = .{ .year = 1900, .month = 3, .day = 1 } } } },
        .{ "čas", .{ .value = .{ .time = .{ .hour = 13, .minute = 45, .second = 30 } } } },
        .{ "datum a čas", .{ .value = .{ .datetime = .{
            .date = .{ .year = 2026, .month = 12, .day = 23 },
            .time = .{ .hour = 8, .minute = 5 },
        } } } },
        .{ "vzorec bez hodnoty", .{ .formula = "6*7" } },
        .{ "vzorec s textem", .{ .value = .{ .text = "ab" }, .formula = "\"a\"&\"b\"" } },
        .{ "odkaz", .{ .value = .{ .link = .{ .url = "https://example.com/a b?x=1&y=2", .text = "stránka" } } } },
    };
    for (rows) |r| try sheet.row(&.{ text(r[0], .default), r[1] }, .{});

    // A date the file cannot hold is refused; the application writes it as text.
    const founded: xlsx.Date = .{ .year = 1848, .month = 3, .day = 15 };
    const label = text("před rokem 1900", .default);
    sheet.row(&.{ label, .{ .value = .{ .date = founded } } }, .{}) catch |err| switch (err) {
        error.DateOutOfRange => try sheet.row(&.{ label, text("15.03.1848", .default) }, .{}),
        else => return err,
    };
    try sheet.autofilter(.{ .first_row = 0, .last_row = rows.len + 1, .first_col = 0, .last_col = 1 });
    _ = try sheet.finish();
}
