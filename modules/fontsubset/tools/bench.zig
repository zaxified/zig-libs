// SPDX-License-Identifier: MIT

//! Comparative benchmark: `fontsubset` against fontTools' `subset` (pyftsubset),
//! the program behind the `**Performance:**` line of the maturity card
//! (CONVENTIONS.md §9, kept instrument kind 3), and against HarfBuzz's
//! `hb-subset`. fontTools is the reference of the survey, Python (with a few
//! compiled extensions); `hb-subset` (C++) is the fastest in the field
//! (`tools/bench_hbsubset.c`, compiled here with `cc` against the system's
//! libharfbuzz-subset; without it that side is left out and said so).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-fontsubset` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs python3 with
//! fontTools, for the third side cc and libharfbuzz-dev, and these fonts (Ubuntu packages fonts-dejavu-core, fonts-inter,
//! fonts-noto-cjk, fonts-ubuntu); run from the repository root.
//!
//! Both sides do the same job in one process, from the font's bytes in memory:
//! open the font, take the glyphs of a text, subset, write the subset into
//! memory (`tools/bench_fonttools.py` has fontTools' side). Process start and
//! Python's imports are outside the timing (the banner prints the imports).
//! Workloads `<font>_<mode>`: `web` keeps the character map and the subset
//! GSUB, GPOS and GDEF (`Options.cmap`; fontTools' defaults), `pdf` drops the
//! layout tables (`Options.cmap` off; fontTools with those tables dropped),
//! `load` only opens the font (not part of the verdict: fontTools reads a table
//! when it is asked for). Hinting is kept by both. fontTools also drops `MATH`,
//! which this module drops and whose variant glyphs would otherwise be added.
//! The variable font is pinned
//! at one location (`Options.axes`; fontTools' instancer, run on the subset). Counts are the
//! glyphs of the result and must agree. The two sides alternate for
//! `BENCH_ROUNDS` rounds (default 3); each round times this module as
//! `benchkit.timeIt` does (the best of five batches) and fontTools as the best
//! of three (two when one operation takes over a second). Printed per side: the
//! median of the rounds and their spread, (slowest - fastest) / median. Ratios
//! are wall time, the median of ours / the median of the other side. A glyph
//! count that differs from fontTools' ends the run; one that differs from
//! hb-subset's is printed, its closure being its own. Arguments filter
//! workloads.

const std = @import("std");
const bench = @import("benchkit");
const fontsubset = @import("fontsubset");

const bench_name = "bench-fontsubset";
const work_dir = ".zig-cache/bench-fontsubset";
const script = "modules/fontsubset/tools/bench_fonttools.py";
const hb_source = "modules/fontsubset/tools/bench_hbsubset.c";

const latin = "Příliš žluťoučký kůň úpěl ďábelské ódy. The quick brown fox jumps over the lazy dog. " ++
    "AVATAR Office 0123456789 fi ffl 1/2 “quotes” — (ÄÖÜ) @ #";

const Job = struct {
    name: []const u8,
    path: []const u8,
    face: u32 = 0,
    text: enum { latin, cjk } = .latin,
    axes: []const fontsubset.AxisValue = &.{},
};

const jobs = [_]Job{
    .{ .name = "dejavu", .path = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf" },
    .{ .name = "inter_cff", .path = "/usr/share/fonts/opentype/inter/Inter-Regular.otf" },
    .{ .name = "noto_cjk", .path = "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc", .text = .cjk },
    .{ .name = "ubuntu_var", .path = "/usr/share/fonts/truetype/ubuntu/Ubuntu[wdth,wght].ttf", .axes = &.{
        .{ .tag = "wght".*, .value = 600 },
        .{ .tag = "wdth".*, .value = 90 },
    } },
};

/// How many ideographs from U+4E00 on the CJK text has.
const cjk_chars = 300;

const Mode = enum { web, pdf, load };

const Op = struct { job: usize, mode: Mode, name: []const u8 };

const Ctx = struct {
    op: Op = undefined,
    gpa: std.mem.Allocator,
    fonts: [jobs.len][]const u8,
    texts: [jobs.len][]const u8,
};

fn subsetOnce(x: *Ctx) !u64 {
    const j = x.op.job;
    const font: fontsubset.Font = try .parse(x.fonts[j], jobs[j].face);
    if (x.op.mode == .load) return font.glyph_count;
    var set: fontsubset.GlyphSet = try .init(x.gpa);
    defer set.deinit(x.gpa);
    var it = (try std.unicode.Utf8View.init(x.texts[j])).iterator();
    while (it.nextCodepoint()) |cp| if (font.glyph(cp)) |g| {
        _ = try set.add(x.gpa, g);
    };
    const out = try fontsubset.subset(x.gpa, &font, &set, .{ .cmap = x.op.mode == .web, .axes = jobs[j].axes });
    defer x.gpa.free(out);
    const sub: fontsubset.Font = try .parse(out, 0);
    return sub.glyph_count;
}

const Timed = struct {
    median: f64,
    /// (slowest - fastest) / median.
    spread: f64,

    fn of(ns: []f64) Timed {
        std.mem.sort(f64, ns, {}, std.sort.asc(f64));
        const mid = ns.len / 2;
        const median = if (ns.len % 2 == 1) ns[mid] else (ns[mid - 1] + ns[mid]) / 2;
        return .{ .median = median, .spread = (ns[ns.len - 1] - ns[0]) / median };
    }
};

/// Compile the hb-subset side; null when there is no compiler or library.
fn buildHb(arena: std.mem.Allocator, io: std.Io, abs: []const u8) !?[]const u8 {
    const out = try arena.print("{s}/bench_hbsubset", .{abs});
    var child = std.process.spawn(io, .{
        .argv = &.{ "cc", "-O2", "-I/usr/include/harfbuzz", "-o", out, hb_source, "-lharfbuzz-subset", "-lharfbuzz" },
        .stdin = .close,
    }) catch return null;
    return switch (try child.wait(io)) {
        .exited => |code| if (code == 0) out else null,
        else => null,
    };
}

fn once(x: *Ctx) u64 {
    return subsetOnce(x) catch |e| std.debug.panic("{s}: {s}: {t}", .{ bench_name, jobs[x.op.job].name, e });
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const exe = try cwd.realPathFileAlloc(io, script, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = @max(1, if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3);

    var cjk: std.ArrayList(u8) = .empty;
    for (0..cjk_chars) |i| {
        var b: [4]u8 = undefined;
        const n = try std.unicode.utf8Encode(@intCast(0x4E00 + i), &b);
        try cjk.appendSlice(arena, b[0..n]);
    }

    const ctx = try arena.create(Ctx);
    ctx.* = .{ .gpa = std.heap.smp_allocator, .fonts = undefined, .texts = undefined };
    var ws: std.ArrayList(Op) = .empty;
    for (jobs, 0..) |job, i| {
        ctx.fonts[i] = cwd.readFileAlloc(io, job.path, arena, .limited(64 << 20)) catch |e| {
            std.debug.print("{s}: cannot read {s} ({t})\n", .{ bench_name, job.path, e });
            return 1;
        };
        ctx.texts[i] = switch (job.text) {
            .latin => latin,
            .cjk => cjk.items,
        };
        const text_file = try arena.print("{s}.txt", .{job.name});
        try dir.writeFile(io, .{ .sub_path = text_file, .data = ctx.texts[i] });
        var axes: std.ArrayList(u8) = .empty;
        for (job.axes, 0..) |a, k| try axes.print(arena, "{s}\"{s}\":{d}", .{ if (k == 0) "" else ",", &a.tag, a.value });
        for ([_]Mode{ .web, .pdf, .load }) |mode| {
            const name = try arena.print("{s}_{t}", .{ job.name, mode });
            try dir.writeFile(io, .{
                .sub_path = try arena.print("{s}.job", .{name}),
                .data = try arena.print("{{\"font\":\"{s}\",\"face\":{d},\"text\":\"{s}\",\"mode\":\"{t}\",\"axes\":{{{s}}}}}\n", .{ job.path, job.face, text_file, mode, axes.items }),
            });
            try ws.append(arena, .{ .job = i, .mode = mode, .name = name });
        }
    }

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const ours_ns = try arena.alloc(f64, rounds);
    const ref_ns = try arena.alloc(f64, rounds);
    const hb_ns = try arena.alloc(f64, rounds);
    const hb = try buildHb(arena, io, abs);
    var hb_banner: []const u8 = "";
    var hb_worst: f64 = 0;
    var hb_best: f64 = std.math.inf(f64);
    var banner: []const u8 = "";
    var worst: f64 = 0;
    var best: f64 = std.math.inf(f64);
    try w.print("{s:<18} {s:>12} {s:>7} {s:>14} {s:>7} {s:>9} {s:>12} {s:>7} {s:>9}  glyphs\n", .{ "workload", "ours ns", "spread", "fontTools ns", "spread", "ratio", "hb ns", "spread", "ratio" });
    try w.flush();
    for (ws.items) |op| {
        if (!bench.selected(op.name, filters)) continue;
        ctx.op = op;
        var count: u64 = 0;
        var hb_count: u64 = 0;
        for (0..rounds) |r| {
            const ref = try bench.foreign(arena, io, bench_name, exe, abs, op.name, &banner);
            const ours = bench.timeIt(io, .{ .fd = null }, once, .{ctx}, true);
            if (ours.count != ref.count) {
                std.debug.print("{s}: {s}: {d} glyphs here, {d} in fontTools\n", .{ bench_name, op.name, ours.count, ref.count });
                return 1;
            }
            if (hb) |exe_hb| {
                const theirs = try bench.foreign(arena, io, bench_name, exe_hb, abs, op.name, &hb_banner);
                hb_ns[r] = theirs.ns;
                hb_count = theirs.count;
            }
            ours_ns[r] = ours.ns;
            ref_ns[r] = ref.ns;
            count = ours.count;
        }
        const ours: Timed = .of(ours_ns);
        const ref: Timed = .of(ref_ns);
        const ratio = ours.median / ref.median;
        if (op.mode != .load) {
            worst = @max(worst, ratio);
            best = @min(best, ratio);
        }
        try w.print("{s:<18} {d:>12.0} {d:>6.0}% {d:>14.0} {d:>6.0}% {d:>9.5}", .{
            op.name, ours.median, 100 * ours.spread, ref.median, 100 * ref.spread, ratio,
        });
        if (hb != null) {
            const theirs: Timed = .of(hb_ns);
            const hb_ratio = ours.median / theirs.median;
            if (op.mode != .load) {
                hb_worst = @max(hb_worst, hb_ratio);
                hb_best = @min(hb_best, hb_ratio);
            }
            try w.print(" {d:>12.0} {d:>6.0}% {d:>9.5}", .{ theirs.median, 100 * theirs.spread, hb_ratio });
        }
        try w.print("  {d}", .{count});
        if (hb != null and hb_count != count) try w.print(" (hb-subset {d})", .{hb_count});
        try w.print("{s}\n", .{if (op.mode == .load) "  (not in the verdict)" else ""});
        try w.flush();
    }
    try w.print("reference: {s}\nrounds: {d}; ours/fontTools {d:.5} to {d:.5}\n", .{ std.mem.trimEnd(u8, banner, "\n"), rounds, best, worst });
    if (hb != null) {
        try w.print("{s}; ours/hb-subset {d:.5} to {d:.5}\n", .{ std.mem.trimEnd(u8, hb_banner, "\n"), hb_best, hb_worst });
    } else try w.writeAll("hb-subset: not measured (cc or libharfbuzz-subset missing)\n");
    try w.flush();
    return 0;
}
