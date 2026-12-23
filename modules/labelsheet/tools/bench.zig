// SPDX-License-Identifier: MIT

//! Timing of `labelsheet`; no reference is timed (none lays out positions
//! without drawing them). THIS IS A PROGRAM, NOT A TEST:
//! `zig build bench-labelsheet` (ReleaseFast). `sheet` places all 65 labels of
//! the densest built-in sheet (each `place` checks the sheet again); `job`
//! is a run of 10,000 labels.

const std = @import("std");
const bench = @import("benchkit");
const ls = @import("labelsheet");

fn run(sheet: *const ls.Sheet, count: u32) u64 {
    const pages = sheet.pages(count, 3) catch unreachable;
    var sum: f64 = @floatFromInt(pages);
    for (0..count) |n| {
        const p = sheet.place(@intCast(n), .{ .start = 3 }) catch unreachable;
        sum += p.x + p.y;
    }
    return @intFromFloat(sum);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const cyc = bench.Cycles.open();
    defer cyc.close();
    var sheet = ls.find("L7651").?.sheet;
    std.mem.doNotOptimizeAway(&sheet);

    var out_buf: [256]u8 = undefined;
    var out = std.Io.File.stdout().writer(io, &out_buf);
    const w = &out.interface;
    inline for (.{ .{ "sheet", 65 }, .{ "job", 10_000 } }) |job| {
        const r = bench.timeIt(io, cyc, run, .{ &sheet, @as(u32, job[1]) }, true);
        try w.print("{s}: {d:.2} us, {d:.1} ns a label\n", .{ job[0], r.ns / 1000, r.ns / job[1] });
    }
    try w.flush();
}
