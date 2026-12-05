// SPDX-License-Identifier: MIT

//! Comparative benchmark: `finstats`' scalar statistics against empyrical-reloaded
//! 0.5.12 on NumPy (the reference, `tools/py_bench.py`), the program behind the
//! `**Performance:**` line of the maturity card (CONVENTIONS.md §9, kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-finstats` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs the oracle venv of
//! `tools/oracle.py` (`FINSTATS_BENCH_PY` names its python). Run from the
//! repository root.
//!
//! The series: 1,000,000 daily returns (fixed seed, normal, mean 0.0003, sd 0.01),
//! written as raw f64 to `.zig-cache/bench-finstats/returns.f64`; the Python side
//! reads the same bytes. Python times ONLY the library call on a ready NumPy
//! array; ours times only the function call on a ready `[]f64`.
//! One op per workload, same work on both sides:
//!   sharpe     ours `sharpeRatio(xs, 0, 252)`          empyrical `sharpe_ratio`
//!   sortino    `sortinoRatio`                          `sortino_ratio`
//!   max_dd     `maxDrawdown`                           `max_drawdown`
//!   cagr       `cagrPeriods`                           `annual_return`
//!   calmar     `calmarRatio`                           `calmar_ratio`
//!   stability  `stability`                             `stability_of_timeseries`
//!   risk_row   `riskMetrics` (9 metrics, it also        `annual_volatility`, `downside_risk`,
//!              computes ulcer, sharpe, sortino,         `value_at_risk`, `conditional_value_at_risk`,
//!              calmar that empyrical lacks)             `max_drawdown` (5 metrics)
//! `risk_row` is therefore a handicap against us (more work on our side).
//! Count = series length on both sides; value agreement is the oracle tests' job.
//!
//! "Fastest": no compiled (C/Rust/Go) implementation of this metric set was
//! found by name search (2026-11-02); the card says `fastest ?`.

const std = @import("std");
const bench = @import("benchkit");
const fin = @import("finstats");

const bench_name = "bench-finstats";
const work_dir = ".zig-cache/bench-finstats";
const N = 1_000_000;

const Op = enum { sharpe, sortino, max_dd, cagr, calmar, stability, risk_row };

const Ctx = struct {
    op: Op = .sharpe,
    xs: []f64 = &.{},
    arena: std.heap.ArenaAllocator,
};

fn once(c: *Ctx) u64 {
    var sink: f64 = 0;
    switch (c.op) {
        .sharpe => sink = fin.sharpeRatio(c.xs, 0, 252),
        .sortino => sink = fin.sortinoRatio(c.xs, 0, 252),
        .max_dd => sink = fin.maxDrawdown(c.xs),
        .cagr => sink = fin.cagrPeriods(c.xs, 252),
        .calmar => sink = fin.calmarRatio(c.xs, 252),
        .stability => sink = fin.stability(c.xs),
        .risk_row => {
            _ = c.arena.reset(.retain_capacity);
            const r = fin.riskMetrics(c.arena.allocator(), c.xs, .{}) catch @panic("bench-finstats: riskMetrics");
            sink = r.ann_vol;
        },
    }
    std.mem.doNotOptimizeAway(sink);
    return c.xs.len;
}

// ── own rows (2026-12-05): the newer functions, ours only ────────────────────
// No foreign side (no compiled implementation of these was found; empyrical's
// counterparts differ in definition), so no ratio: `bench-finstats -- own`
// prints ns per call and ns per return on the same 1 M series (a second
// seeded series is the benchmark; the rolling rows use its first 100 k).

const own_names = [_][]const u8{
    "volatility",       "downsideDeviation", "skewness",    "excessKurtosis",              "ulcerIndex",
    "ulcerPerformance", "hurstExponent",     "varHistoric", "cvarHistoric",                "conditionalDrawdownAtRisk",
    "ewmaVolatility",   "tradeStats",        "periodStats", "betaAlpha",                   "trackingRisk",
    "informationRatio", "benchmarkStats",    "upCapture",   "rollingVolatility(100k,w60)", "rollingBetaAlpha(100k,w60)",
};

const OwnCtx = struct {
    xs: []const f64,
    bs: []const f64,
    arena: std.heap.ArenaAllocator,
};

fn ownOnce(c: *OwnCtx, w: usize) u64 {
    const a = c.arena.allocator();
    _ = c.arena.reset(.retain_capacity);
    const xs = c.xs;
    const bs = c.bs;
    var sink: f64 = 0;
    var n: u64 = xs.len;
    switch (w) {
        0 => sink = fin.volatility(xs, 252),
        1 => sink = fin.downsideDeviation(xs, 0, 252),
        2 => sink = fin.skewness(xs),
        3 => sink = fin.excessKurtosis(xs),
        4 => sink = fin.ulcerIndex(xs),
        5 => sink = fin.ulcerPerformanceIndex(xs, 0),
        6 => sink = fin.hurstExponent(xs),
        7 => sink = fin.varHistoric(a, xs, 0.95) catch @panic("bench-finstats: varHistoric"),
        8 => sink = fin.cvarHistoric(a, xs, 0.95) catch @panic("bench-finstats: cvarHistoric"),
        9 => sink = fin.conditionalDrawdownAtRisk(a, xs, 0.95) catch @panic("bench-finstats: cdar"),
        10 => sink = (fin.ewmaVolatility(a, xs, 0.94, 252) catch @panic("bench-finstats: ewma"))[xs.len - 1],
        11 => sink = (fin.tradeStats(a, xs) catch @panic("bench-finstats: tradeStats")).win_rate,
        12 => sink = fin.periodStats(xs, 252, 0).sharpe,
        13 => sink = fin.betaAlpha(xs, bs, 0.1, 0.08).beta,
        14 => sink = fin.trackingRisk(xs, bs, 252).tracking_error,
        15 => sink = fin.informationRatio(xs, bs),
        16 => sink = (fin.benchmarkStats(a, xs, bs, 0.1, 0, 252) catch @panic("bench-finstats: benchmarkStats")).up_capture,
        17 => sink = fin.upCapture(a, xs, bs, 252) catch @panic("bench-finstats: upCapture"),
        18 => {
            n = 100_000;
            sink = (fin.rollingVolatility(a, xs[0..n], 60) catch @panic("bench-finstats: rollingVolatility"))[n - 1];
        },
        19 => {
            n = 100_000;
            const r = fin.rollingBetaAlpha(a, xs[0..n], bs[0..n], 60, 252) catch @panic("bench-finstats: rollingBetaAlpha");
            sink = r[r.len - 1].beta;
        },
        else => unreachable,
    }
    std.mem.doNotOptimizeAway(sink);
    return n;
}

fn runOwn(io: std.Io, arena: std.mem.Allocator, xs: []const f64, w: *std.Io.Writer) !void {
    var prng = std.Random.DefaultPrng.init(20261205);
    const rnd = prng.random();
    const bs = try arena.alloc(f64, xs.len);
    for (bs, xs) |*b, x| b.* = 0.5 * x + 0.0001 + 0.005 * (rnd.float(f64) - 0.5);
    var c: OwnCtx = .{ .xs = xs, .bs = bs, .arena = .init(std.heap.page_allocator) };
    const cyc: bench.Cycles = .open();
    defer cyc.close();
    try w.print("{s: <30} {s: >14} {s: >12}\n", .{ "row", "us/op", "ns/return" });
    for (own_names, 0..) |name, i| {
        const row = bench.timeIt(io, cyc, ownOnce, .{ &c, i }, true);
        try w.print("{s: <30} {d: >14.1} {d: >12.3}\n", .{ name, row.ns / 1000.0, row.ns / @as(f64, @floatFromInt(row.count)) });
        try w.flush();
    }
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const exe = try cwd.realPathFileAlloc(io, "modules/finstats/tools/py_bench.sh", arena);
    const args = try init.minimal.args.toSlice(arena);
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 5;

    // The series: Box-Muller from a fixed-seed PRNG.
    var prng = std.Random.DefaultPrng.init(20261102);
    const rnd = prng.random();
    const xs = try arena.alloc(f64, N);
    for (xs) |*x| {
        const u1_ = @max(rnd.float(f64), 1e-300);
        const u2_ = rnd.float(f64);
        x.* = 0.0003 + 0.01 * @sqrt(-2 * @log(u1_)) * @cos(2 * std.math.pi * u2_);
    }
    try dir.writeFile(io, .{ .sub_path = "returns.f64", .data = std.mem.sliceAsBytes(xs) });

    {
        var ob: [1024]u8 = undefined;
        var ow = std.Io.File.stdout().writerStreaming(io, &ob);
        try runOwn(io, arena, xs, &ow.interface);
    }
    if (args.len > 1 and std.mem.eql(u8, args[1], "own")) return 0;
    var ctx: Ctx = .{ .xs = xs, .arena = .init(std.heap.page_allocator) };

    const W = bench.Work(Op);
    const ws = [_]W{
        .{ .name = "sharpe", .op = .sharpe, .ref = "sharpe" },
        .{ .name = "sortino", .op = .sortino, .ref = "sortino" },
        .{ .name = "max_dd", .op = .max_dd, .ref = "max_dd" },
        .{ .name = "cagr", .op = .cagr, .ref = "cagr" },
        .{ .name = "calmar", .op = .calmar, .ref = "calmar" },
        .{ .name = "stability", .op = .stability, .ref = "stability" },
        .{ .name = "risk_row", .op = .risk_row, .ref = "risk_row" },
    };
    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const s = bench.drive(io, arena, .{
        .name = bench_name,
        .exes = &.{exe},
        .abs = abs,
        .filters = if (args.len > 1) args[1..] else &.{},
        .rounds = rounds,
    }, &ctx, once, ws, w) catch |e| switch (e) {
        error.CountMismatch => return 1,
        else => return e,
    };
    try w.print("\nworst ours/empyrical = {d:.2} (best {d:.2})\n{s}", .{ s.worst_ref, s.best_ref, s.banner });
    if (args.len <= 1) try w.print("card: **Performance:** ref {d:.2}–{d:.2}× empyrical-reloaded 0.5.12 on NumPy · fastest ? (measured <today>)\n", .{ s.best_ref, s.worst_ref });
    try w.flush();
    return 0;
}
