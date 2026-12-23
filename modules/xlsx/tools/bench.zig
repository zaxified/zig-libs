// SPDX-License-Identifier: MIT

//! Time, memory and size of a large export: 100 000 rows of 20 columns (numbers,
//! texts, dates, booleans), written into a writer that counts and discards.
//!
//! `zig build bench-xlsx` (always ReleaseFast). There is no foreign side here:
//! the numbers say what an application waits for, not a ratio.

const std = @import("std");
const xlsx = @import("xlsx");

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

fn write(gpa: std.mem.Allocator, out: *std.Io.Writer) !void {
    var wb = try xlsx.Writer.init(gpa, out, .{});
    defer wb.deinit();
    const money = try wb.style(.{ .format = .{ .builtin = 4 } });
    const s = try wb.addSheet("Data", .{ .frozen_rows = 1 });
    var cells: [columns]xlsx.Cell = undefined;
    var digits: [columns][24]u8 = undefined;
    for (0..rows) |r| {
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

pub fn main(init: std.process.Init) !void {
    var best: u64 = std.math.maxInt(u64);
    var peak: usize = 0;
    var size: u64 = 0;
    for (0..3) |_| {
        var p: Peak = .{ .child = std.heap.smp_allocator };
        var buf: [4096]u8 = undefined;
        var sink: std.Io.Writer.Discarding = .init(&buf);
        const t0 = std.Io.Clock.awake.now(init.io);
        try write(p.allocator(), &sink.writer);
        const ns = t0.durationTo(std.Io.Clock.awake.now(init.io)).toNanoseconds();
        best = @min(best, @as(u64, @intCast(ns)));
        peak = p.most;
        size = sink.fullCount();
    }
    var out_buf: [256]u8 = undefined;
    var out = std.Io.File.stdout().writer(init.io, &out_buf);
    try out.interface.print("{d} rows x {d} columns: {d} ms (best of 3), peak {d} KiB, file {d} KiB\n", .{
        rows, columns, best / std.time.ns_per_ms, peak / 1024, size / 1024,
    });
    try out.interface.flush();
}
