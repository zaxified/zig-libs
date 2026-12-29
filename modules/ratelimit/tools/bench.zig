// SPDX-License-Identifier: MIT

//! Comparative benchmark: `ratelimit` against golang.org/x/time v0.15.0 `rate`
//! (the reference), the program behind the `**Performance:**` line of the
//! maturity card (CONVENTIONS.md §9, kept instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-ratelimit` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs go 1.26.0 and
//! golang.org/x/time in the module cache (pinned by `tools/go_bench/go.mod` /
//! `go.sum`, the same version the xrate vector capture pins; `GOPROXY=off`).
//! Run from the repository root.
//!
//! Workloads -- a sequence of 4096 requests (1024 client keys drawn at random,
//! fixed seed, 37 us apart); the clock is injected on both sides (ours
//! `allowAt`, Go's `AllowN(t, 1)`), so neither pays for reading it. One op =
//! the whole sequence. Every pass starts one second after the previous one and
//! buckets refill in far less, so each pass answers identically (count =
//! requests allowed, which must agree or the run fails):
//!   bucket  one bucket (20000/s, burst 50, ~28 % denied): ours `TokenBucket`
//!           `allowAt`, Go one `rate.Limiter`
//!   keyed   per-client limiting (5/s, burst 2): ours `Limiter.allowAt` (hash
//!           map + LRU list + idle sweep + key cap), Go the usual
//!           `map[string]*rate.Limiter` under a `sync.Mutex`, a limiter made on
//!           first sight. x/time/rate has no keyed limiter, key cap, LRU or
//!           idle expiry -- ours does more per call, and the ratio says so.
//! Each side times the same way (double the batch until it takes over 100 ms,
//! best of five); per workload the sides alternate for BENCH_ROUNDS (default 3)
//! rounds, each keeping its best. Ratios are ours/Go by wall time; the verdict
//! is the WORST ratio. Arguments filter workloads.
//!
//! "Fastest in the field": `tools/rust_fast_bench` (governor 0.10.4, GCRA,
//! built as its defaults build it, features `std` + `dashmap`: a direct
//! limiter, and for `keyed` the faster of its two keyed stores, std's HashMap
//! behind a mutex and DashMap, both hashing with SipHash-1-3 under a random
//! key as ours does -- governor keeps every key forever: no cap, no LRU-like
//! eviction, no idle expiry) is timed the same way over the same sequence,
//! with the clock injected through its `Clock` trait. GCRA admits what a
//! token bucket of the same rate and burst admits, so its count must agree
//! too. `BENCH_FAST=0` skips it (needs cargo and the pinned crates in
//! ~/.cargo/registry). The card's fastest figure is ours / the faster of
//! {x/time/rate, governor} per row, worst over the rows.

const std = @import("std");
const bench = @import("benchkit");
const ratelimit = @import("ratelimit");

const bench_name = "bench-ratelimit";
const work_dir = ".zig-cache/bench-ratelimit";
const go_dir = "modules/ratelimit/tools/go_bench";
const ref_short = "Go";
const ref_card = "golang.org/x/time v0.15.0 rate";

const net_base: ?[]const u8 = null;
const info_only = [_][]const u8{};
const names = [_][]const u8{ "bucket", "keyed" };

const fast_rs_manifest = "modules/ratelimit/tools/rust_fast_bench/Cargo.toml";
const fast_rs_exe = "modules/ratelimit/tools/rust_fast_bench/target/release/ratelimit_fast_bench";
const fast_name = "governor";
const fast_card = "governor 0.10.4";
const N = 4096;
const n_keys = 1024;
const bucket_cfg: ratelimit.TokenBucket.Config = .{ .rate_per_s = 20000, .burst = 50 };
const keyed_rate = 5.0;
const keyed_burst = 2;
const t0: u64 = 1_000_000_000_000;

const Data = struct {
    keys: [n_keys][]const u8,
    idx: [N]u16,
    at: [N]u64,
    bucket: ratelimit.TokenBucket,
    limiter: *ratelimit.Limiter,
};

var pass: u64 = 0;

fn once(d_const: *const Data, w: usize) u64 {
    const d: *Data = @constCast(d_const);
    pass += 1;
    const base = t0 + pass * std.time.ns_per_s;
    var n: u64 = 0;
    if (w == 0) {
        for (d.at) |a| {
            if (d.bucket.allowAt(bucket_cfg, base + a).allowed) n += 1;
        }
    } else {
        for (d.idx, d.at) |i, a| {
            if (d.limiter.allowAt(d.keys[i], base + a).allowed) n += 1;
        }
    }
    return n;
}

fn setup(arena: std.mem.Allocator, io: std.Io, dir: std.Io.Dir) !Data {
    var prng = std.Random.DefaultPrng.init(0x7a7e_11);
    const r = prng.random();
    var d: Data = undefined;
    var fk: std.Io.Writer.Allocating = .init(arena);
    for (0..n_keys) |i| {
        d.keys[i] = try arena.print("10.{d}.{d}.{d}", .{ i >> 8, i & 255, (i *% 7) & 255 });
        try fk.writer.print("{s}\n", .{d.keys[i]});
    }
    var fs: std.Io.Writer.Allocating = .init(arena);
    for (0..N) |j| {
        d.idx[j] = r.uintLessThan(u16, n_keys);
        d.at[j] = j * 37_000;
        try fs.writer.print("{d}\t{d}\n", .{ d.idx[j], d.at[j] });
    }
    try dir.writeFile(io, .{ .sub_path = "keys.txt", .data = fk.written() });
    try dir.writeFile(io, .{ .sub_path = "seq.tsv", .data = fs.written() });
    var fc: std.Io.Writer.Allocating = .init(arena);
    try fc.writer.print("{d}\t{d}\t{d}\t{d}\n", .{ bucket_cfg.rate_per_s, bucket_cfg.burst, keyed_rate, keyed_burst });
    try dir.writeFile(io, .{ .sub_path = "cfg.txt", .data = fc.written() });
    d.bucket = .full(bucket_cfg, t0);
    d.limiter = try arena.create(ratelimit.Limiter);
    d.limiter.* = ratelimit.Limiter.init(std.heap.smp_allocator, .{ .rate_per_s = keyed_rate, .burst = keyed_burst, .max_keys = 4096, .key = .forwarded_ip });
    return d;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    var d: Data = try setup(arena, io, dir);

    const exe = try bench.goBuild(arena, io, bench_name, init.environ_map, .{ .exe = "go", .dir = go_dir, .abs = abs });
    const use_fast = if (init.environ_map.get("BENCH_FAST")) |v| !std.mem.eql(u8, v, "0") else true;
    if (use_fast) try rustBuild(arena, io);
    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    try w.print("{s:<22} {s:>11} {s:>11} {s:>8} {s:>8} {s:>7} {s:>7}  count\n", .{ "workload", "ours ns", ref_short ++ " ns", "gross", "net", "spr us", "spr ref" });
    if (use_fast) try w.print("{s:<22} {s:>11} {s:>9}  vs the faster (who)\n", .{ "", fast_name ++ " ns", "ours/best" });
    try w.flush();
    var worst_fast: f64 = 0;
    var worst_fast_row: []const u8 = "";
    var worst_fast_who: []const u8 = "";
    var worst: f64 = 0;
    var best: f64 = std.math.inf(f64);
    var max_spread: f64 = 0;
    var mismatch = false;
    var base_ours: f64 = 0;
    var base_ref: f64 = 0;
    for (names, 0..) |name, wi| {
        if (filters.len > 0) {
            var hit = false;
            for (filters) |f| hit = hit or std.mem.find(u8, name, f) != null;
            if (!hit) continue;
        }
        var ours: bench.Side = .{};
        var go: bench.Side = .{};
        var fast: bench.Side = .{};
        for (0..rounds) |_| {
            go.add(try bench.foreign(arena, io, bench_name, exe, abs, name, null));
            if (use_fast) fast.add(try bench.foreign(arena, io, bench_name, fast_rs_exe, abs, name, null));
            ours.add(bench.timeIt(io, .{ .fd = null }, once, .{ &d, wi }, true));
        }
        const gross = ours.best_ns / go.best_ns;
        // `net_base` (a workload name): the cost of the HTTP stacks both sides
        // carry is that workload; the module's own ratio is what is left over.
        var net: f64 = std.math.nan(f64);
        if (net_base) |nb| {
            if (std.mem.eql(u8, nb, name)) {
                base_ours = ours.best_ns;
                base_ref = go.best_ns;
            } else if (base_ref != 0 and go.best_ns > base_ref) {
                net = (ours.best_ns - base_ours) / (go.best_ns - base_ref);
            }
        }
        const ratio = if (net_base != null and !std.math.isNan(net)) net else gross;
        const info = for (info_only) |n| {
            if (std.mem.eql(u8, n, name)) break true;
        } else false;
        if (!info) {
            worst = @max(worst, ratio);
            best = @min(best, ratio);
        }
        max_spread = @max(max_spread, @max(ours.spread(false), go.spread(false)));
        const same = ours.count == go.count;
        mismatch = mismatch or !same;
        try w.print("{s:<22} {d:>11.0} {d:>11.0} {d:>8.3} {d:>8.3} {d:>6.1}% {d:>6.1}%  {d}{s}\n", .{ name, ours.best_ns, go.best_ns, gross, net, 100 * ours.spread(false), 100 * go.spread(false), ours.count, if (same and !info) "" else if (same) "  (info only, not in the verdict)" else " ≠ " ++ ref_short });
        if (use_fast) {
            max_spread = @max(max_spread, fast.spread(false));
            try w.print("{s:<22} {d:>11.0}", .{ "", fast.best_ns });
            if (fast.count != ours.count) {
                mismatch = true;
                try w.print(" ({s}: {d} != ours {d})", .{ fast_name, fast.count, ours.count });
            }
            const fast_wins = fast.best_ns < go.best_ns;
            const ratio_fast = ours.best_ns / @min(fast.best_ns, go.best_ns);
            const who: []const u8 = if (fast_wins) fast_card else ref_card;
            if (!info and ratio_fast > worst_fast) {
                worst_fast = ratio_fast;
                worst_fast_row = name;
                worst_fast_who = who;
            }
            try w.print(" {d:>9.3}  ({s})\n", .{ ratio_fast, who });
        }
        try w.flush();
    }
    try w.print("rounds: {d}; ratios by wall time{s}; largest spread {d:.1}%{s}\n", .{ rounds, if (net_base != null) " (verdict = net of the " ++ net_base.? ++ " workload)" else "", 100 * max_spread, if (max_spread > 0.05) " (OVER 5 %: noisy run, repeat)" else "" });
    if (mismatch) {
        try w.writeAll(bench_name ++ ": FAILED -- a result count differs from the reference's; the timing means nothing until it agrees\n");
        try w.flush();
        return 1;
    }
    try w.print("\nworst ours/{s} = {d:.2} (best {d:.2})\n", .{ ref_short, worst, best });
    if (use_fast) try w.print("worst vs fastest = {d:.2} (row {s}, {s})\n", .{ worst_fast, worst_fast_row, worst_fast_who });
    if (filters.len == 0) {
        if (use_fast)
            try w.print("card: **Performance:** ref {d:.2}–{d:.2}× {s} · fastest {d:.2}× {s} (measured <today>)\n", .{ best, worst, ref_card, worst_fast, worst_fast_who })
        else
            try w.print("card: **Performance:** ref {d:.2}–{d:.2}× {s} · fastest ? (measured <today>)\n", .{ best, worst, ref_card });
    }
    try w.flush();
    return 0;
}

/// `cargo build --release --offline` of tools/rust_fast_bench.
fn rustBuild(arena: std.mem.Allocator, io: std.Io) !void {
    std.debug.print("{s}: building the Rust side ...\n", .{bench_name});
    const res = std.process.run(arena, io, .{
        .argv = &.{ "cargo", "build", "--release", "--offline", "--quiet", "--manifest-path", fast_rs_manifest },
    }) catch |e| {
        std.debug.print("{s}: could not run cargo ({t}) -- BENCH_FAST=0 skips this side\n", .{ bench_name, e });
        return error.CargoBuildFailed;
    };
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}: cargo build failed:\n{s}\n", .{ bench_name, res.stderr });
        return error.CargoBuildFailed;
    }
}
