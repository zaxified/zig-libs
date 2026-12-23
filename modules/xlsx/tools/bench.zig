// SPDX-License-Identifier: MIT

//! Time, memory and size of a large export: 100 000 rows of 20 columns (numbers,
//! texts, dates, booleans), written into memory and read back.
//!
//! Then reading against calamine, both sides from a file in memory:
//!
//!   numbers  50 000 rows of 20 numbers
//!   mixed    20 000 rows of 20 columns as above, texts inline (this writer's form)
//!   shared   50 000 rows of 10 texts from a table of 20 000 (Excel's form)
//!
//! `ref` is calamine's cell-by-cell reader (the like for like), `alt` its
//! `worksheet_range`, which most programs call. The count is what was read, cells,
//! text and numbers, and must be equal.
//!
//! `zig build bench-xlsx -- [WORKLOAD]` (always ReleaseFast; needs cargo, whose
//! crates `cargo fetch` in `tools/calamine` gets). `BENCH_ROUNDS`: 3 unless set.
//! `-- make FILE same|near ROWS` only writes a book of rows that are all alike, or
//! alike but for one number: what Deflate makes of it is what `ReadOptions.max_ratio`
//! is about.

const std = @import("std");
const xlsx = @import("xlsx");
const zipstream = @import("zipstream");
const benchkit = @import("benchkit");

const rows = 100_000;
const columns = 20;

/// Keeps the most bytes that were allocated at one time.
const Peak = struct {
    child: std.mem.Allocator,
    now: usize = 0,
    most: usize = 0,

    fn allocator(p: *Peak) std.mem.Allocator {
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

/// Nothing but the row's number tells one row from another, or not even that.
fn writeAlike(gpa: std.mem.Allocator, out: *std.Io.Writer, count: usize, same: bool) !void {
    var wb = try xlsx.Writer.init(gpa, out, .{});
    defer wb.deinit();
    const s = try wb.addSheet("Data", .{});
    for (0..count) |r| {
        const n: xlsx.Cell = .{ .value = .{ .float = if (same) 0 else @floatFromInt(r) } };
        try s.row(&(@as([10]xlsx.Cell, @splat(.{ .value = .{ .float = 0 } })) ++ .{n}), .{});
    }
    _ = try s.finish();
    try wb.finish();
}

/// Every value of the first sheet is looked at.
fn read(gpa: std.mem.Allocator, file: []const u8) !u64 {
    const source: xlsx.MemorySource = .{ .bytes = file };
    var book = try xlsx.Reader.init(gpa, source.source(), .{});
    defer book.deinit();
    const s = try book.openSheet(0);
    defer s.close();
    var count: u64 = 0;
    var sum: f64 = 0;
    while (try s.next()) |row| for (row.cells) |c| {
        if (c.value == .empty) continue;
        count += 1;
        if (c.number) |n| sum += n;
        if (c.value == .text) count += c.value.text.len;
    };
    return count + @as(u64, @intFromFloat(sum));
}

fn writeNumbers(gpa: std.mem.Allocator, out: *std.Io.Writer) !void {
    var wb = try xlsx.Writer.init(gpa, out, .{});
    defer wb.deinit();
    const s = try wb.addSheet("Data", .{});
    var cells: [20]xlsx.Cell = undefined;
    for (0..50_000) |r| {
        for (&cells, 0..) |*c, i| c.* = .{ .value = .{ .float = @as(f64, @floatFromInt((r * 7919 + i * 104_729) % 10_000_000)) / 100 } };
        try s.row(&cells, .{});
    }
    _ = try s.finish();
    try wb.finish();
}

/// A book with a string table, which the writer never makes.
fn writeShared(gpa: std.mem.Allocator, out: *std.Io.Writer) !void {
    const ns = "http://schemas.openxmlformats.org/";
    var zip: zipstream.ArchiveWriter = .init(gpa, out);
    defer zip.deinit();
    try zip.addEntry("_rels/.rels", "<Relationships xmlns=\"" ++ ns ++ "package/2006/relationships\"><Relationship Id=\"a\" Type=\"" ++ ns ++
        "officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>", .{});
    try zip.addEntry("xl/_rels/workbook.xml.rels", "<Relationships xmlns=\"" ++ ns ++ "package/2006/relationships\"><Relationship Id=\"a\" Type=\"" ++ ns ++
        "officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/><Relationship Id=\"b\" Type=\"" ++ ns ++
        "officeDocument/2006/relationships/sharedStrings\" Target=\"sharedStrings.xml\"/></Relationships>", .{});
    try zip.addEntry("xl/workbook.xml", "<workbook xmlns=\"" ++ ns ++ "spreadsheetml/2006/main\" xmlns:r=\"" ++ ns ++
        "officeDocument/2006/relationships\"><sheets><sheet name=\"Data\" sheetId=\"1\" r:id=\"a\"/></sheets></workbook>", .{});
    var part: std.Io.Writer.Allocating = .init(gpa);
    defer part.deinit();
    const w = &part.writer;
    try w.writeAll("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<sst xmlns=\"" ++ ns ++ "spreadsheetml/2006/main\">");
    for (0..20_000) |i| try w.print("<si><t>Zákazník č. {d}, s. r. o.</t></si>", .{i * 7919});
    try w.writeAll("</sst>");
    try zip.addEntry("xl/sharedStrings.xml", part.written(), .{});
    part.clearRetainingCapacity();
    try w.writeAll("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<worksheet xmlns=\"" ++ ns ++ "spreadsheetml/2006/main\"><sheetData>");
    var name: [xlsx.cell_name_len]u8 = undefined;
    for (0..50_000) |r| {
        try w.print("<row r=\"{d}\" spans=\"1:10\">", .{r + 1});
        for (0..10) |c| try w.print("<c r=\"{s}\" t=\"s\"><v>{d}</v></c>", .{ xlsx.cellName(&name, @intCast(r), @intCast(c)), (r * 31 + c * 1009) % 20_000 });
        try w.writeAll("</row>");
    }
    try w.writeAll("</sheetData></worksheet>");
    try zip.addEntry("xl/worksheets/sheet1.xml", part.written(), .{});
    try zip.finish();
}

fn write(gpa: std.mem.Allocator, out: *std.Io.Writer, count: usize) !void {
    var wb = try xlsx.Writer.init(gpa, out, .{});
    defer wb.deinit();
    const money = try wb.style(.{ .format = .{ .builtin = 4 } });
    const s = try wb.addSheet("Data", .{ .frozen_rows = 1 });
    var cells: [columns]xlsx.Cell = undefined;
    var digits: [columns][24]u8 = undefined;
    for (0..count) |r| {
        for (&cells, &digits, 0..) |*c, *d, i| c.* = switch (i % 4) {
            0 => .{ .value = .{ .number = try std.mem.print(d, "{d}.{d:0>2}", .{ r * 7 + i, r % 100 }) }, .style = money },
            1 => .{ .value = .{ .text = "Faktura za služby a materiál" } },
            2 => .{ .value = .{ .date = .{ .year = 2026, .month = @intCast(1 + r % 12), .day = @intCast(1 + r % 28) } } },
            else => .{ .value = .{ .boolean = r % 3 == 0 } },
        };
        try s.row(&cells, .{});
    }
    _ = try s.finish();
    try wb.finish();
}

fn since(io: std.Io, t0: std.Io.Clock.Timestamp) f64 {
    return @as(f64, @floatFromInt(t0.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds)) / std.time.ns_per_ms;
}

const work_dir = ".zig-cache/bench-xlsx";
const calamine = "modules/xlsx/tools/calamine";

const Workload = enum { numbers, mixed, shared };

const Bench = struct {
    op: Workload = undefined,
    files: std.EnumArray(Workload, []const u8) = .initUndefined(),
};

fn once(b: *Bench) u64 {
    return read(std.heap.smp_allocator, b.files.get(b.op)) catch |e| std.debug.panic("{t}", .{e});
}

fn buildCalamine(arena: std.mem.Allocator, io: std.Io) !void {
    std.debug.print("bench-xlsx: building calamine ...\n", .{});
    const res = try std.process.run(arena, io, .{
        .argv = &.{ "cargo", "build", "--release", "--offline", "--locked", "--manifest-path", calamine ++ "/Cargo.toml" },
    });
    if (res.term == .exited and res.term.exited == 0) return;
    std.debug.print("{s}\n", .{res.stderr});
    return error.CargoFailed;
}

pub fn main(init: std.process.Init) !void {
    const gpa = std.heap.smp_allocator;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = (try init.minimal.args.toSlice(arena))[1..];
    var out_buf: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &stdout.interface;

    if (args.len == 4 and std.mem.eql(u8, args[0], "make")) {
        const file = try std.Io.Dir.cwd().createFile(io, args[1], .{});
        defer file.close(io);
        var buf: [65536]u8 = undefined;
        var w = file.writerStreaming(io, &buf);
        try writeAlike(gpa, &w.interface, try std.fmt.parseInt(usize, args[3], 10), std.mem.eql(u8, args[2], "same"));
        return w.interface.flush();
    }

    var file: std.Io.Writer.Allocating = .init(gpa);
    defer file.deinit();
    if (args.len == 0) {
        var best: [2]f64 = @splat(std.math.inf(f64));
        var peak: [2]usize = undefined;
        for (0..3) |_| {
            file.clearRetainingCapacity();
            var p: Peak = .{ .child = gpa };
            var t0 = std.Io.Clock.Timestamp.now(io, .awake);
            try write(p.allocator(), &file.writer, rows);
            best[0] = @min(best[0], since(io, t0));
            peak[0] = p.most;
            p = .{ .child = gpa };
            t0 = std.Io.Clock.Timestamp.now(io, .awake);
            std.mem.doNotOptimizeAway(try read(p.allocator(), file.written()));
            best[1] = @min(best[1], since(io, t0));
            peak[1] = p.most;
        }
        try out.print("{d} rows x {d} columns, file {d} KiB, best of 3\nwrite: {d:.0} ms, peak {d} KiB\nread: {d:.0} ms, peak {d} KiB\n\n", .{
            rows, columns, file.written().len / 1024, best[0], peak[0] / 1024, best[1], peak[1] / 1024,
        });
        try out.flush();
    }

    try buildCalamine(arena, io);
    try std.Io.Dir.cwd().createDirPath(io, work_dir);
    var b: Bench = .{};
    for (std.enums.values(Workload)) |x| {
        file.clearRetainingCapacity();
        switch (x) {
            .numbers => try writeNumbers(gpa, &file.writer),
            .mixed => try write(gpa, &file.writer, 20_000),
            .shared => try writeShared(gpa, &file.writer),
        }
        b.files.set(x, try arena.dupe(u8, file.written()));
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try arena.print(work_dir ++ "/{t}.xlsx", .{x}), .data = file.written() });
    }
    const rounds = if (init.environ_map.get("BENCH_ROUNDS")) |n| try std.fmt.parseInt(usize, n, 10) else 3;
    const sum = try benchkit.drive(io, arena, .{
        .name = "bench-xlsx",
        .exes = &.{calamine ++ "/target/release/calamine-side"},
        .abs = work_dir,
        .filters = args,
        .rounds = rounds,
    }, &b, once, [_]benchkit.Work(Workload){
        .{ .name = "numbers", .op = .numbers, .ref = "numbers", .alt = "numbers_range" },
        .{ .name = "mixed", .op = .mixed, .ref = "mixed", .alt = "mixed_range" },
        .{ .name = "shared", .op = .shared, .ref = "shared", .alt = "shared_range" },
    }, out);
    try out.print("ref {d:.2}-{d:.2}x {s}", .{ sum.best_ref, sum.worst_ref, sum.banner });
    try out.flush();
}
