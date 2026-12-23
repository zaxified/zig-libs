// SPDX-License-Identifier: MIT

//! Benchmark of `chartscale` against D3 (d3-array 3.2.4, d3-scale 4.0.2) under
//! bun, the program behind the `**Performance:**` line of the card.
//!
//! THIS IS A PROGRAM, NOT A TEST: `zig build bench-chartscale` (ReleaseFast).
//! Needs bun on PATH and D3 installed (the recipe of `d3_vectors.mjs`) in
//! `.zig-cache/bench-chartscale`. Workloads `ticks` and `nice` are the two
//! calls both have, over 256 fixed ranges with two decimals, about ten ticks
//! each, every tick made and compared with the lower end; the count of ticks
//! must agree. `frame` has no D3 counterpart timed: the other calls of one
//! frame (twenty categories of five series: stack, shares, band, date axis).

const std = @import("std");
const bench = @import("benchkit");
const cs = @import("chartscale");
const Decimal = @import("decimal").Decimal;

const work = ".zig-cache/bench-chartscale";
const script = "modules/chartscale/tools/d3_bench.mjs";
const N = 256;

const Ranges = struct { lo: [N]Decimal, hi: [N]Decimal };

fn ranges() Ranges {
    var r: Ranges = undefined;
    var x: u64 = 1;
    const next = struct {
        fn f(s: *u64) u64 {
            s.* = (s.* * 48271) % 2147483647;
            return s.*;
        }
    }.f;
    for (0..N) |i| {
        const cent: i128 = Decimal.scale_factor / 100;
        const lo: i128 = next(&x) % 100000;
        const hi: i128 = lo + next(&x) % 1000000 + 1;
        r.lo[i] = .{ .raw = lo * cent };
        r.hi[i] = .{ .raw = hi * cent };
    }
    return r;
}

fn every(s: cs.Step, lo: Decimal) u64 {
    var n: u64 = 0;
    for (0..s.count) |i| n += @intFromBool(s.at(@intCast(i)).raw >= lo.raw);
    return n;
}

fn onceTicks(r: *const Ranges) u64 {
    var n: u64 = 0;
    for (r.lo, r.hi) |lo, hi| n += every(cs.ticks(lo, hi, 10, .{}), lo);
    return n;
}

fn onceNice(r: *const Ranges) u64 {
    var n: u64 = 0;
    for (r.lo, r.hi) |lo, hi| {
        const a = cs.nice(lo, hi, 10, .{}) catch unreachable;
        n += every(a.step, a.lo);
    }
    return n;
}

fn onceFrame(r: *const Ranges) u64 {
    var parts: [5][2]Decimal = undefined;
    var share: [5]Decimal = undefined;
    var values: [5]?Decimal = undefined;
    var n: u64 = 0;
    const band = cs.Band.init(20, 0, 800, 0.2, 0.1);
    for (0..20) |i| {
        for (&values, 0..) |*v, k| v.* = r.hi[(i * 5 + k) % N];
        cs.stack(&values, &parts) catch unreachable;
        cs.shares(&values, &share, 1) catch unreachable;
        n += @intFromFloat(band.pos(i));
        n +%= @truncate(@as(u128, @bitCast(share[0].raw)));
        n +%= @truncate(@as(u128, @bitCast(parts[4][1].raw)));
    }
    const from: cs.Date = .{ .year = 2025, .month = 1, .day = 1 };
    const to: cs.Date = .{ .year = 2026, .month = 8, .day = 1 };
    const step = cs.dateStep(from, to, 6, .month) catch unreachable;
    var it = cs.dates(from, to, .month) catch unreachable;
    while (it.next()) |d| n += @intFromBool(cs.labelled(d, .month, step) catch unreachable);
    return n;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const data = ranges();
    const cyc = bench.Cycles.open();
    defer cyc.close();
    const abs = try std.Io.Dir.cwd().realPathFileAlloc(io, work, arena);

    var out_buf: [512]u8 = undefined;
    var out = std.Io.File.stdout().writer(io, &out_buf);
    const w = &out.interface;
    var worst: f64 = 0;
    inline for (.{ .{ "ticks", onceTicks }, .{ "nice", onceNice } }) |job| {
        // Alternate the sides for three rounds, keep the best of each.
        var ours: f64 = std.math.inf(f64);
        var d3: f64 = std.math.inf(f64);
        for (0..3) |_| {
            const a = bench.timeIt(io, cyc, job[1], .{&data}, true);
            const b = try bench.foreignArgv(arena, io, "bench-chartscale", &.{ "bun", script, abs, job[0] }, job[0], null);
            if (a.count != b.count) {
                std.debug.print("{s}: ticks differ: {d} ours, {d} D3\n", .{ job[0], a.count, b.count });
                return error.CountsDiffer;
            }
            ours = @min(ours, a.ns);
            d3 = @min(d3, b.ns);
        }
        worst = @max(worst, ours / d3);
        try w.print("{s}: ours {d:.1} us, D3 {d:.1} us, ratio {d:.2}\n", .{ job[0], ours / 1000, d3 / 1000, ours / d3 });
    }
    const f = bench.timeIt(io, cyc, onceFrame, .{&data}, true);
    try w.print("frame: ours {d:.1} us (no D3 side)\nworst ratio {d:.2}\n", .{ f.ns / 1000, worst });
    try w.flush();
}
