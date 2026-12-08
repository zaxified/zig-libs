// SPDX-License-Identifier: MIT

//! Comparative benchmark: `brotli` against dropbox/rust-brotli 9.1.1 (the
//! reference, `tools/foreign_rust`) and google/brotli's C library (the
//! fastest, libbrotlienc / libbrotlidec), the program behind the
//! `**Performance:**` line of the maturity card (CONVENTIONS.md §9, kept
//! instrument kind 3). Until 2026-10-27 google/brotli was both; the owner
//! split the roles: the reference and the fastest are two implementations.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-brotli` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs `cargo` (the
//! crates in `tools/foreign_rust/Cargo.lock`, fetched once) and `zig` on PATH (it
//! builds `tools/c_bench/foreign_bench.c` with `zig cc -O3 -march=native`) and
//! the system google/brotli (`libbrotlienc.so.1`, `libbrotlidec.so.1`,
//! `libbrotlicommon.so.1`, headers in /usr/include/brotli; paths below or
//! `LIBBROTLI_DIR`). Run from the repository root.
//!
//! Payloads (what an HTTP server precompresses or inflates), written into
//! `.zig-cache/bench-brotli/` from fixed seeds: `json` (~128 KiB array of
//! API-style records), `html` (~128 KiB page: shell + repeated table rows and
//! text), `text` (the 152 KB English prose `src/testdata/alice29.txt`),
//! `font` (200 KB of binary data shaped like a TrueType font,
//! `interop_corpus.fontLike` — R12: binary data with sections).
//!
//! Workloads: `c_<effort>_<payload>` compresses the payload (ours: `compressWith`
//! at that effort; theirs: `BrotliEncoderCompress` at the paired quality, lgwin
//! 22), `d_<payload>` decompresses the stream the reference made at quality 9
//! into a preallocated buffer of the payload size + 1 on both sides (ours:
//! `decompressInto`; theirs: `BrotliDecoderDecompress`); `d_<payload>_alloc`
//! is ours allocating its output per call, as `decompress` does for an HTTP
//! client -- printed for information, not in the verdict, since the
//! reference has no such call to pair it with. The reported
//! count is the UNCOMPRESSED bytes covered, so it agrees on both sides.
//!
//! Pairing: `.qN` stands in for google/brotli quality N (`Effort`), so
//! `c_qN_<payload>` is timed against `cN_<payload>` (since 2026-10-15; before,
//! each effort was paired with the quality closest in size, recomputed every
//! run, because the levels had names of their own). The streams are not
//! byte-identical, so the sizes are printed beside the reference's and the
//! quality closest in size is printed too: a level whose closest quality is
//! not its own is a ratio finding, not a pairing to change.
//!
//! Method (`benchkit`): each side doubles its batch until it
//! takes over 100 ms and keeps the best of five; per workload the sides
//! alternate for `BENCH_ROUNDS` (default 3) rounds, each keeping its best; the
//! spread printed is (worst round − best round) / best round per side. Ratios
//! are ours/theirs by user-mode cycles when both sides count them (they do not
//! move with the clock), else by wall time. Before timing anything our decoder
//! must reproduce each payload from the reference's stream. Arguments filter
//! workloads by substring (no card line then).
//!
//! `--sizes` (R19) adds `c_<effort>_json{4k,16k,64k,1m}` rows (prefixes of the
//! json payload and a 1 MiB json; no card line). `--parallel` (R18) is a
//! separate mode with no foreign side: `parallel.compress` wall time with 1..8
//! workers on 5-8 MB inputs (see `parallelRows`).

const std = @import("std");
const bench = @import("benchkit");
const Work = bench.Work(Op);
const brotli = @import("brotli");

const bench_name = "bench-brotli";
const work_dir = ".zig-cache/bench-brotli";
const default_lib_dir = "/usr/lib/x86_64-linux-gnu";
const n_base = 4;
/// The first `n_base` are the card's payloads; the rest are the `--sizes` rows
/// (R19: small inputs and a 1 MiB one), timed only with that flag.
const payload_names = [_][]const u8{ "json", "html", "text", "font", "json4k", "json16k", "json64k", "json1m" };

const n_efforts = @typeInfo(brotli.Effort).@"enum".field_names.len;
const n_qualities = 12;

/// The reference quality closest to `ours` (one size per payload) by the
/// sum of |ln(ours / theirs)| over the payloads.
fn closestQuality(ours: [n_base]usize, theirs: [payload_names.len][n_qualities]usize) u8 {
    var best: u8 = 0;
    var best_d: f64 = std.math.inf(f64);
    for (0..n_qualities) |q| {
        var d: f64 = 0;
        for (ours, theirs[0..n_base]) |o, t| {
            if (t[q] == 0) return error_quality;
            d += @abs(@log(@as(f64, @floatFromInt(o)) / @as(f64, @floatFromInt(t[q]))));
        }
        if (d < best_d) {
            best_d = d;
            best = @intCast(q);
        }
    }
    return best;
}
const error_quality = 0xff;

/// `prep`'s report: "<payload>: N bytes" then "  qQ  SIZE" lines.
fn parseRefSizes(text: []const u8) [payload_names.len][n_qualities]usize {
    var out: [payload_names.len][n_qualities]usize = @splat(@splat(0));
    var cur: ?usize = null;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var it = std.mem.tokenizeScalar(u8, line, ' ');
        const first = it.next() orelse continue;
        if (first[0] == 'q') {
            const q = std.fmt.parseInt(usize, first[1..], 10) catch continue;
            const size = std.fmt.parseInt(usize, it.next() orelse continue, 10) catch continue;
            if (cur) |i| if (q < n_qualities) {
                out[i][q] = size;
            };
        } else {
            cur = null;
            for (payload_names, 0..) |n, i| {
                if (first.len == n.len + 1 and std.mem.startsWith(u8, first, n) and first[n.len] == ':') cur = i;
            }
        }
    }
    return out;
}

const Op = struct { decompress: bool, effort: brotli.Effort, payload: usize, alloc: bool = false };

const Ctx = struct {
    gpa: std.mem.Allocator,
    inputs: [payload_names.len][]u8,
    ref_br: [payload_names.len][]u8,
    /// `decompressInto`'s buffers: the payload size + 1, as the reference's.
    dec_buf: [payload_names.len][]u8 = undefined,
    op: Op = undefined,
};

fn once(x: *Ctx) usize {
    const i = x.op.payload;
    if (x.op.decompress and !x.op.alloc) {
        const out = brotli.decompressInto(x.gpa, x.dec_buf[i], x.ref_br[i], .{}) catch unreachable;
        std.mem.doNotOptimizeAway(out.ptr);
        return out.len;
    }
    if (x.op.decompress) {
        const out = brotli.decompress(x.gpa, x.ref_br[i], .{}) catch unreachable;
        defer x.gpa.free(out);
        std.mem.doNotOptimizeAway(out.ptr);
        return out.len;
    }
    const out = brotli.compressWith(x.gpa, x.inputs[i], .{ .effort = x.op.effort }) catch unreachable;
    defer x.gpa.free(out);
    std.mem.doNotOptimizeAway(out.ptr);
    return x.inputs[i].len;
}

const words = [_][]const u8{ "order", "customer", "invoice", "shipment", "warehouse", "payment", "refund", "account", "status", "pending", "active", "archived", "north", "south", "east", "west", "premium", "standard", "express", "ground" };

/// `cargo build --release --locked --offline` of `tools/foreign_rust`, for
/// the host CPU like our side; with `-Djcc-safe` padded like it, too.
fn buildRust(arena: std.mem.Allocator, io: std.Io, environ: *const std.process.Environ.Map, jcc_safe: bool) ![]const u8 {
    var env = try environ.clone(arena);
    const target_dir = if (jcc_safe) ".zig-cache/foreign_rust-jcc" else ".zig-cache/foreign_rust";
    try env.put("RUSTFLAGS", if (jcc_safe) "-C target-cpu=native -C llvm-args=-x86-branches-within-32B-boundaries" else "-C target-cpu=native");
    std.debug.print("{s}: building the Rust side ...\n", .{bench_name});
    const res = std.process.run(arena, io, .{
        .argv = &.{ "cargo", "build", "--release", "--locked", "--offline", "--quiet", "--manifest-path", "modules/brotli/tools/foreign_rust/Cargo.toml", "--target-dir", target_dir },
        .environ_map = &env,
    }) catch |e| {
        std.debug.print("{s}: could not run cargo ({t}) -- the reference is rust-brotli\n", .{ bench_name, e });
        return error.RustBuildFailed;
    };
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}: cargo build failed:\n{s}\n", .{ bench_name, res.stderr });
        return error.RustBuildFailed;
    }
    return try arena.print("{s}/release/foreign_rust", .{target_dir});
}

fn genJson(arena: std.mem.Allocator, r: std.Random, target: usize) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    const w = &out.writer;
    try w.writeAll("{\"data\":[");
    var i: usize = 0;
    while (out.written().len < target) : (i += 1) {
        if (i > 0) try w.writeAll(",");
        try w.print("{{\"id\":{d},\"uuid\":\"{x:0>8}-{x:0>4}-{x:0>4}-{x:0>4}-{x:0>12}\",\"name\":\"{s} {s} {d}\",\"status\":\"{s}\",\"email\":\"user{d}@example.com\",\"balance\":{d}.{d:0>2},\"tags\":[\"{s}\",\"{s}\"],\"created_at\":\"2026-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:00Z\",\"active\":{s}}}", .{
            1000 + i,                                r.int(u32),                              r.int(u16),                              r.int(u16),                       r.int(u16),                  r.int(u48),
            words[r.uintLessThan(usize, words.len)], words[r.uintLessThan(usize, words.len)], r.uintLessThan(u32, 500),                words[r.uintLessThan(usize, 12)], r.uintLessThan(u32, 100000), r.uintLessThan(u32, 90000),
            r.uintLessThan(u32, 100),                words[r.uintLessThan(usize, words.len)], words[r.uintLessThan(usize, words.len)], 1 + r.uintLessThan(u32, 12),      1 + r.uintLessThan(u32, 28), r.uintLessThan(u32, 24),
            r.uintLessThan(u32, 60),                 if (r.boolean()) "true" else "false",
        });
    }
    try w.print("],\"total\":{d}}}", .{i});
    return out.toOwnedSlice();
}

fn genHtml(arena: std.mem.Allocator, r: std.Random, target: usize) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    const w = &out.writer;
    try w.writeAll("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Orders overview</title>\n<link rel=\"stylesheet\" href=\"/static/app.css\"><script src=\"/static/app.js\" defer></script></head>\n<body class=\"layout\"><header><nav class=\"main-nav\"><ul><li><a href=\"/\">Home</a></li><li><a href=\"/orders\">Orders</a></li><li><a href=\"/customers\">Customers</a></li><li><a href=\"/reports\">Reports</a></li></ul></nav></header>\n<main><h1>Orders overview</h1><table class=\"data-table\"><thead><tr><th>Id</th><th>Customer</th><th>Status</th><th>Total</th><th>Note</th></tr></thead><tbody>\n");
    var i: usize = 0;
    while (out.written().len < target) : (i += 1) {
        try w.print("<tr class=\"row {s}\" data-id=\"{d}\"><td><a href=\"/orders/{d}\">#{d}</a></td><td>{s} {s}</td><td><span class=\"badge badge-{s}\">{s}</span></td><td class=\"num\">{d}.{d:0>2}</td><td>Shipped via {s} from the {s} {s}; see <em>{s}</em> for details.</td></tr>\n", .{
            words[r.uintLessThan(usize, 20)],        10000 + i,                               10000 + i,                               10000 + i,
            words[r.uintLessThan(usize, words.len)], words[r.uintLessThan(usize, words.len)], words[r.uintLessThan(usize, 12)],        words[r.uintLessThan(usize, 12)],
            r.uintLessThan(u32, 90000),              r.uintLessThan(u32, 100),                words[r.uintLessThan(usize, words.len)], words[r.uintLessThan(usize, words.len)],
            words[r.uintLessThan(usize, words.len)], words[r.uintLessThan(usize, words.len)],
        });
    }
    try w.writeAll("</tbody></table></main><footer><p>&copy; 2026 Example Corp. All rights reserved.</p></footer></body></html>\n");
    return out.toOwnedSlice();
}

/// `--parallel` (R18): wall time of `parallel.compress` with 1..8 workers on
/// 5-8 MB inputs, against one pass of `compressWith`. No foreign side. Inputs
/// (fixed seeds): `json` 5.8 MB, `html` 8 MB, `font` 6 MB (the card's payload
/// shapes, longer). Per (input, effort) the thread counts alternate for
/// `BENCH_ROUNDS` (default 5) rounds, one compression each (the work is
/// seconds long, no batching); the line printed per cell is the median, min
/// and max wall time of the rounds, the speed-up over the one-worker parallel
/// run and over `compressWith`, and the output size. Filters are substrings of
/// `<payload>_<effort>`. Run it in a shield without `taskset`: the workers
/// need the cores.
fn parallelRows(init: std.process.Init, filters: []const [:0]const u8) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const gpa = std.heap.smp_allocator;
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 5;
    var prng = std.Random.DefaultPrng.init(0xb207_11b3);
    const r = prng.random();
    const inputs = [_]struct { name: []const u8, data: []u8 }{
        .{ .name = "json", .data = try genJson(arena, r, 5_800_000) },
        .{ .name = "html", .data = try genHtml(arena, r, 8_000_000) },
        .{ .name = "font", .data = try brotli.interop_corpus.fontLike(arena, 6_000_000, 0xf0f7) },
    };
    // `BENCH_JOB_SIZE` (bytes): `ParallelOptions.job_size`; unset = the default (twice the window, so a 5-8 MB input is only two or three jobs and the speed-up stops there).
    const job_size: ?usize = if (init.environ_map.get("BENCH_JOB_SIZE")) |j| try std.fmt.parseInt(usize, j, 10) else null;
    const efforts = [_]brotli.Effort{ .q4, .q6, .q9 };
    const threads = [_]usize{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    try w.print("parallel rows: {d} CPUs online, {d} rounds, job_size {?d}\n", .{ std.Thread.getCpuCount() catch 1, rounds, job_size });
    try w.print("{s:<12} {s:>3} {s:>10} {s:>10} {s:>10} {s:>8} {s:>8} {s:>10}\n", .{ "cell", "thr", "med ms", "min ms", "max ms", "x 1-thr", "x pass", "bytes" });
    for (inputs) |in| for (efforts) |e| {
        const cell = try arena.print("{s}_{s}", .{ in.name, @tagName(e) });
        if (filters.len > 0) {
            var hit = false;
            for (filters) |f| hit = hit or std.mem.find(u8, cell, f) != null;
            if (!hit) continue;
        }
        var wall: [threads.len][]f64 = undefined;
        for (&wall) |*x| x.* = try arena.alloc(f64, rounds);
        var pass = try arena.alloc(f64, rounds);
        var sizes_seen: [threads.len]usize = undefined;
        var pass_size: usize = 0;
        for (0..rounds) |round| {
            const t0 = std.Io.Clock.Timestamp.now(io, .awake);
            const one = try brotli.compressWith(gpa, in.data, .{ .effort = e });
            pass[round] = ns(io, t0);
            pass_size = one.len;
            gpa.free(one);
            for (threads, 0..) |t, k| {
                const t1 = std.Io.Clock.Timestamp.now(io, .awake);
                const out = try brotli.parallel.compress(gpa, io, in.data, .{ .effort = e }, .{ .threads = t, .job_size = job_size });
                wall[k][round] = ns(io, t1);
                if (round == 0 and k == 0) {
                    const back = try brotli.decompress(arena, out, .{});
                    if (!std.mem.eql(u8, back, in.data)) return error.RoundTrip;
                }
                sizes_seen[k] = out.len;
                gpa.free(out);
            }
        }
        const base = median(wall[0]);
        const pass_med = median(pass);
        try w.print("{s:<12} {s:>3} {d:>10.0} {d:>10.0} {d:>10.0} {s:>8} {s:>8} {d:>10}\n", .{ cell, "pass", pass_med / 1e6, std.mem.min(f64, pass) / 1e6, std.mem.max(f64, pass) / 1e6, "-", "1.00", pass_size });
        for (threads, 0..) |t, k| {
            const med = median(wall[k]);
            try w.print("{s:<12} {d:>3} {d:>10.0} {d:>10.0} {d:>10.0} {d:>8.2} {d:>8.2} {d:>10}\n", .{ cell, t, med / 1e6, std.mem.min(f64, wall[k]) / 1e6, std.mem.max(f64, wall[k]) / 1e6, base / med, pass_med / med, sizes_seen[k] });
        }
        try w.flush();
    };
    return 0;
}

fn ns(io: std.Io, start: std.Io.Clock.Timestamp) f64 {
    return @floatFromInt(start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds);
}

fn median(xs: []const f64) f64 {
    var tmp: [64]f64 = undefined;
    const v = tmp[0..xs.len];
    @memcpy(v, xs);
    std.mem.sort(f64, v, {}, std.sort.asc(f64));
    return if (v.len % 2 == 1) v[v.len / 2] else (v[v.len / 2 - 1] + v[v.len / 2]) / 2;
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
    var filter_list: std.ArrayList([:0]const u8) = .empty;
    var sizes = false;
    var parallel_rows = false;
    for (args[1..]) |a| {
        if (std.mem.eql(u8, a, "--sizes")) sizes = true else if (std.mem.eql(u8, a, "--parallel")) parallel_rows = true else try filter_list.append(arena, a);
    }
    const filters = filter_list.items;
    if (parallel_rows) return parallelRows(init, filters);
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    var prng = std.Random.DefaultPrng.init(0xb207_11b3);
    const r = prng.random();
    var ctx: Ctx = undefined;
    ctx.gpa = std.heap.smp_allocator;
    ctx.inputs[0] = try genJson(arena, r, 128 * 1024);
    ctx.inputs[1] = try genHtml(arena, r, 128 * 1024);
    ctx.inputs[2] = try cwd.readFileAlloc(io, "modules/brotli/src/testdata/alice29.txt", arena, .limited(1 << 22));
    ctx.inputs[3] = try brotli.interop_corpus.fontLike(arena, 200_000, 0xf0f7);
    ctx.inputs[4] = ctx.inputs[0][0..4096];
    ctx.inputs[5] = ctx.inputs[0][0..16384];
    ctx.inputs[6] = ctx.inputs[0][0..65536];
    ctx.inputs[7] = try genJson(arena, r, 1 << 20);
    for (payload_names, 0..) |n, i|
        try dir.writeFile(io, .{ .sub_path = try arena.print("{s}.bin", .{n}), .data = ctx.inputs[i] });

    const lib_dir = init.environ_map.get("LIBBROTLI_DIR") orelse default_lib_dir;
    // `zig build bench-brotli -Djcc-safe`: our side is padded against the
    // Intel JCC erratum, so the reference must be too -- a library built
    // from source with the same flag (`tools/c_bench/build_libbrotli.sh`),
    // never the distribution's.
    const jcc_safe = init.environ_map.get("BENCH_JCC_SAFE") != null;
    if (jcc_safe and init.environ_map.get("LIBBROTLI_DIR") == null) {
        std.debug.print("{s}: -Djcc-safe needs LIBBROTLI_DIR = a google/brotli built with the same padding (tools/c_bench/build_libbrotli.sh)\n", .{bench_name});
        return 1;
    }
    const libs = [_][]const u8{
        try arena.print("{s}/libbrotlienc.so.1", .{lib_dir}),
        try arena.print("{s}/libbrotlidec.so.1", .{lib_dir}),
        try arena.print("{s}/libbrotlicommon.so.1", .{lib_dir}),
        // Load what was linked: without it the run took the system library
        // whatever LIBBROTLI_DIR said (2026-10-27).
        try arena.print("-Wl,-rpath,{s}", .{lib_dir}),
    };
    const cc: []const []const u8 = if (jcc_safe) &.{ "zig", "cc", "-mbranches-within-32B-boundaries" } else &.{ "zig", "cc" };
    std.debug.print("{s}: reference library {s}{s}\n", .{ bench_name, lib_dir, if (jcc_safe) " (both sides padded against the JCC erratum)" else "" });
    const exe = try bench.buildForeign(arena, io, bench_name, cc, abs, "modules/brotli/tools/c_bench/foreign_bench.c", &libs);

    // The reference since 2026-10-27 is dropbox/rust-brotli (owner: the
    // reference and the fastest are two implementations, and google/brotli
    // is the fastest -- it stays, as `alt`). Built offline from the pinned
    // `tools/foreign_rust/Cargo.lock`; its crates were read before the first
    // build (no build scripts, no proc macros).
    const rs_exe = try buildRust(arena, io, init.environ_map, jcc_safe);

    // Reference streams (quality 9) and every quality's size, then interop.
    const prep = try std.process.run(arena, io, .{ .argv = &.{ exe, abs, "prep" } });
    if (prep.term != .exited or prep.term.exited != 0) {
        std.debug.print("{s}: foreign prep failed:\n{s}\n", .{ bench_name, prep.stderr });
        return 1;
    }
    std.debug.print("reference compressed sizes (lgwin 22):\n{s}", .{prep.stdout});
    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    try w.writeAll("our compressed sizes:\n");
    const efforts = comptime std.enums.values(brotli.Effort);
    var our_sizes: [n_efforts][n_base]usize = undefined;
    for (payload_names, 0..) |n, i| {
        const rb = try dir.readFileAlloc(io, try arena.print("{s}.ref.br", .{n}), arena, .limited(1 << 24));
        ctx.ref_br[i] = rb;
        ctx.dec_buf[i] = try arena.alloc(u8, ctx.inputs[i].len + 1);
        const back = try brotli.decompress(arena, rb, .{});
        if (!std.mem.eql(u8, back, ctx.inputs[i])) {
            std.debug.print("{s}: FAILED -- our decoder does not reproduce {s} from the reference stream\n", .{ bench_name, n });
            return 1;
        }
        if (i >= n_base) continue;
        try w.print("  {s} ({d} B):", .{ n, ctx.inputs[i].len });
        for (efforts, 0..) |e, k| {
            const c = try brotli.compressWith(arena, ctx.inputs[i], .{ .effort = e });
            const rt = try brotli.decompress(arena, c, .{});
            if (!std.mem.eql(u8, rt, ctx.inputs[i])) return error.RoundTrip;
            try w.print("  {s} {d}", .{ @tagName(e), c.len });
            our_sizes[k][i] = c.len;
        }
        try w.writeAll("\n");
    }
    const ref_sizes = parseRefSizes(prep.stdout);
    try w.writeAll("closest reference quality by size (pairing is by name):");
    for (our_sizes, efforts) |ours, e| {
        const q = closestQuality(ours, ref_sizes);
        if (q == error_quality) {
            std.debug.print("{s}: could not read the reference's sizes from prep\n", .{bench_name});
            return 1;
        }
        try w.print("  {s}->q{d}{s}", .{ @tagName(e), q, if (q == e.quality()) "" else " (!)" });
    }
    try w.writeAll("\n");
    try w.flush();

    var ws: std.ArrayList(Work) = .empty;
    for (payload_names, 0..) |n, i| {
        if (i >= n_base and !sizes) break;
        for (efforts) |effort| {
            const name = try arena.print("c_{s}_{s}", .{ @tagName(effort), n });
            const ref = try arena.print("c{d}_{s}", .{ effort.quality(), n });
            try ws.append(arena, .{ .name = name, .op = .{ .decompress = false, .effort = effort, .payload = i }, .ref = ref, .alt = ref, .ref_exe = 0, .alt_exe = 1 });
        }
        if (i >= n_base) continue; // the size rows are compression only
        const name = try arena.print("d_{s}", .{n});
        try ws.append(arena, .{ .name = name, .op = .{ .decompress = true, .effort = .q6, .payload = i }, .ref = name, .alt = name, .ref_exe = 0, .alt_exe = 1 });
        const aname = try arena.print("d_{s}_alloc", .{n});
        try ws.append(arena, .{ .name = aname, .op = .{ .decompress = true, .effort = .q6, .payload = i, .alloc = true }, .ref = name, .alt = name, .ref_exe = 0, .alt_exe = 1, .info = true });
    }

    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{ rs_exe, exe }, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, ws.items, w);
    try w.print("reference: {s}\nfastest: {s}\nworst ours/rust-brotli = {d:.3} (best {d:.3}), worst ours/fastest = {d:.3}\n", .{
        std.mem.trimEnd(u8, s.banner, "\n"), std.mem.trimEnd(u8, s.alt_banner, "\n"), s.worst_ref, s.best_ref, s.worst_fast orelse 0,
    });
    if (filters.len == 0 and !sizes)
        try w.print("card: **Performance:** ref {d:.2}–{d:.2}× dropbox/rust-brotli 9.1.1 · fastest {d:.2}× google/brotli 1.2.0 (C, one-shot{s}) (measured <today>)\n", .{
            s.best_ref, s.worst_ref, s.worst_fast orelse 0, if (jcc_safe) ", built from source; both sides JCC-padded" else "",
        });
    try w.flush();
    return 0;
}
