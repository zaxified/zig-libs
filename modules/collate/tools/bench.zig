// SPDX-License-Identifier: MIT

//! Comparative benchmark: `collate` against ICU4C's collator (`ucol`), the
//! program behind the `**Performance:**` line of the maturity card
//! (CONVENTIONS.md §9, kept instrument kind 3). ICU is the reference AND the
//! fastest in the field (the other contenders of the survey, ICU4X and feruca,
//! are Rust crates that are not in the offline cargo registry here; feruca has
//! no locales and no sort keys; neither is measured, see SPEC).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-collate` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs `zig` on PATH (it
//! builds `tools/c_bench/foreign_bench.c` with `zig cc -O3 -march=native`) and
//! the system ICU4C (`libicui18n.so`, `libicuuc.so`, headers in
//! /usr/include/unicode; directory below or `LIBICU_DIR`). Run from the
//! repository root. The data differ in version: collate is CLDR 46 / ICU 76,
//! the system ICU is whatever the distribution ships (the banner says); this
//! measures speed only, the semantics oracle is `tools/interop.zig`.
//!
//! Corpora (fixed seed, written into `.zig-cache/bench-collate/`, one string per
//! line, 1024 strings = 512 pairs, the same files for both sides):
//!   short  5-12 lowercase ASCII letters      mixed  5-12 Latin letters with diacritics
//!   long   ~100 characters (words, spaces)   ascii  5-30 ASCII letters, digits, punctuation
//!   near   ~100 characters, a pair differs only in its last 3 characters
//!   de/cs/sv  5-12 letters of that language's alphabet (cs: with many "ch")
//!   cjk    2-6 CJK ideographs                th     5-12 Thai letters, vowels and tone marks
//!   ru     5-12 Cyrillic letters (some capital, some ё)
//!   el     5-12 Greek letters (some with tonos, some capital)
//!   ar     5-12 Arabic letters (some harakat)
//! Workloads `c_<name>` (one op = `compare` of the 512 pairs; ICU:
//! `ucol_strcollUTF8`; count = sum of results + 1, which must agree) and
//! `k_<name>` (one op = a sort key of each of the 1024 strings into a reused
//! buffer; ICU: `u_strFromUTF8` + `ucol_getSortKey`, the PostgreSQL way; count =
//! strings, the key formats differ). Neither side allocates per op. Rows are
//! ns per op: divide by 512 (c_) or 1024 (k_) for ns per pair / per key.
//! Ratios are ours/ICU by user-mode cycles; each side keeps its best of
//! `BENCH_ROUNDS` (default 5) alternating rounds. Arguments filter workloads.

const std = @import("std");
const bench = @import("benchkit");
const collate = @import("collate");

const bench_name = "bench-collate";
const work_dir = ".zig-cache/bench-collate";
const default_lib_dir = "/usr/lib/x86_64-linux-gnu";

const n_strings = 1024;

const Corpus = enum { short, mixed, long, ascii, near, de, cs, sv, cjk, th, ru, el, ar };

const Spec = struct { name: []const u8, ours_locale: []const u8, icu_locale: []const u8, corpus: Corpus };
const specs = [_]Spec{
    .{ .name = "root_short", .ours_locale = "root", .icu_locale = "", .corpus = .short },
    .{ .name = "root_mixed", .ours_locale = "root", .icu_locale = "", .corpus = .mixed },
    .{ .name = "root_long", .ours_locale = "root", .icu_locale = "", .corpus = .long },
    .{ .name = "root_ascii", .ours_locale = "root", .icu_locale = "", .corpus = .ascii },
    .{ .name = "root_near", .ours_locale = "root", .icu_locale = "", .corpus = .near },
    .{ .name = "de_mixed", .ours_locale = "de", .icu_locale = "de", .corpus = .de },
    .{ .name = "cs_short", .ours_locale = "cs", .icu_locale = "cs", .corpus = .cs },
    .{ .name = "sv_mixed", .ours_locale = "sv", .icu_locale = "sv", .corpus = .sv },
    .{ .name = "cjk_root", .ours_locale = "root", .icu_locale = "", .corpus = .cjk },
    .{ .name = "th_shifted", .ours_locale = "th", .icu_locale = "th", .corpus = .th },
    .{ .name = "ru_mixed", .ours_locale = "ru", .icu_locale = "ru", .corpus = .ru },
    .{ .name = "el_mixed", .ours_locale = "el", .icu_locale = "el", .corpus = .el },
    .{ .name = "ar_short", .ours_locale = "ar", .icu_locale = "ar", .corpus = .ar },
};

const Op = struct { keys: bool = false, w: usize = 0 };
const Work = bench.Work(Op);

const Ctx = struct {
    op: Op = .{},
    collators: [specs.len]collate.Collator,
    strings: [specs.len][n_strings][]const u8,
    keybuf: []u8,
};

/// ICU's result + 1 (`.lt` 0, `.eq` 1, `.gt` 2).
fn orderCode(o: std.math.Order) u64 {
    return switch (o) {
        .lt => 0,
        .eq => 1,
        .gt => 2,
    };
}

fn once(x: *Ctx) u64 {
    const c = x.collators[x.op.w];
    const ss = &x.strings[x.op.w];
    if (!x.op.keys) {
        var acc: u64 = 0;
        var j: usize = 0;
        while (j + 1 < n_strings) : (j += 2) {
            const o = c.compare(ss[j], ss[j + 1]);
            acc += orderCode(o);
        }
        return acc;
    }
    var bytes: usize = 0;
    for (ss) |s| {
        var w: std.Io.Writer = .fixed(x.keybuf);
        c.sortKey(&w, s) catch unreachable;
        bytes += w.buffered().len;
    }
    std.mem.doNotOptimizeAway(bytes);
    return n_strings;
}

// ---- corpora --------------------------------------------------------------

const lower = "abcdefghijklmnopqrstuvwxyz";
const mixed_extra = [_][]const u8{ "é", "è", "ê", "ë", "á", "à", "â", "ä", "å", "ã", "ç", "í", "ì", "î", "ï", "ñ", "ó", "ò", "ô", "ö", "ø", "ú", "ù", "û", "ü", "ý", "ÿ", "É", "Ö", "Ü", "Ñ", "Å", "Ø" };
const de_extra = [_][]const u8{ "ä", "ö", "ü", "ß", "Ä", "Ö", "Ü" };
const cs_extra = [_][]const u8{ "ch", "ch", "ch", "á", "č", "ď", "é", "ě", "í", "ň", "ó", "ř", "š", "ť", "ú", "ů", "ý", "ž" };
const sv_extra = [_][]const u8{ "å", "ä", "ö", "å", "ä", "ö", "Å", "Ä", "Ö" };
const ascii_extra = [_][]const u8{ "A", "B", "C", "D", "E", "F", "G", "H", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", " ", " ", "-", "_", ".", ",", "'" };

fn pick(r: std.Random, extra: []const []const u8, extra_per_mille: u32) []const u8 {
    if (extra.len > 0 and r.uintLessThan(u32, 1000) < extra_per_mille) return extra[r.uintLessThan(usize, extra.len)];
    const i = r.uintLessThan(usize, lower.len);
    return lower[i .. i + 1];
}

fn appendCp(arena: std.mem.Allocator, out: *std.ArrayList(u8), cp: u21) !void {
    var b: [4]u8 = undefined;
    const n = try std.unicode.utf8Encode(cp, &b);
    try out.appendSlice(arena, b[0..n]);
}

fn thaiCp(r: std.Random) u21 {
    const k = r.uintLessThan(u32, 100);
    if (k < 60) return 0x0E01 + r.uintLessThan(u21, 0x2E); // consonants
    if (k < 80) return 0x0E30 + r.uintLessThan(u21, 10); // vowels
    if (k < 90) return 0x0E40 + r.uintLessThan(u21, 5); // leading vowels
    return 0x0E48 + r.uintLessThan(u21, 4); // tone marks
}

fn cyrillicCp(r: std.Random) u21 {
    const k = r.uintLessThan(u32, 100);
    if (k < 5) return 0x0451; // ё
    if (k < 20) return 0x0410 + r.uintLessThan(u21, 32); // capitals
    return 0x0430 + r.uintLessThan(u21, 32);
}

const greek_tonos = [_]u21{ 0x03AC, 0x03AD, 0x03AE, 0x03AF, 0x03CC, 0x03CD, 0x03CE };

fn greekCp(r: std.Random) u21 {
    const k = r.uintLessThan(u32, 100);
    if (k < 15) return greek_tonos[r.uintLessThan(usize, greek_tonos.len)];
    if (k < 25) return 0x0391 + r.uintLessThan(u21, 17); // capitals Α..Ρ
    return 0x03B1 + r.uintLessThan(u21, 25); // α..ω
}

fn arabicCp(r: std.Random) u21 {
    if (r.uintLessThan(u32, 100) < 10) return 0x064B + r.uintLessThan(u21, 8); // harakat
    return 0x0627 + r.uintLessThan(u21, 0x064B - 0x0627);
}

fn genString(arena: std.mem.Allocator, r: std.Random, c: Corpus) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    switch (c) {
        .short, .mixed, .de, .cs, .sv => {
            const extra: []const []const u8 = switch (c) {
                .short => &.{},
                .mixed => &mixed_extra,
                .de => &de_extra,
                .cs => &cs_extra,
                else => &sv_extra,
            };
            const per_mille: u32 = if (c == .mixed or c == .cs) 300 else 150;
            const n = 5 + r.uintLessThan(usize, 8);
            for (0..n) |_| try out.appendSlice(arena, pick(r, extra, per_mille));
        },
        .ascii => {
            const n = 5 + r.uintLessThan(usize, 26);
            for (0..n) |_| try out.appendSlice(arena, pick(r, &ascii_extra, 400));
        },
        .long, .near => {
            var chars: usize = 0;
            const target = 90 + r.uintLessThan(usize, 21);
            var word: usize = 0;
            while (chars < target) : (chars += 1) {
                if (word >= 3 + r.uintLessThan(usize, 8)) {
                    try out.append(arena, ' ');
                    word = 0;
                } else {
                    try out.appendSlice(arena, pick(r, &mixed_extra, 100));
                    word += 1;
                }
            }
        },
        .cjk => {
            const n = 2 + r.uintLessThan(usize, 5);
            for (0..n) |_| {
                const cp = 0x4E00 + r.uintLessThan(u21, 0x9FA5 - 0x4E00);
                try appendCp(arena, &out, cp);
            }
        },
        .th, .ru, .el, .ar => {
            const n = 5 + r.uintLessThan(usize, 8);
            for (0..n) |_| try appendCp(arena, &out, switch (c) {
                .th => thaiCp(r),
                .ru => cyrillicCp(r),
                .el => greekCp(r),
                else => arabicCp(r),
            });
        },
    }
    return out.items;
}

/// A copy of `s` with its last 3 characters replaced by other letters.
fn nearOf(arena: std.mem.Allocator, r: std.Random, s: []const u8) ![]const u8 {
    var end = s.len;
    var cut: usize = 0;
    while (cut < 3 and end > 0) : (cut += 1) {
        end -= 1;
        while (end > 0 and (s[end] & 0xC0) == 0x80) end -= 1;
    }
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(arena, s[0..end]);
    for (0..3) |_| try out.appendSlice(arena, pick(r, &mixed_extra, 100));
    return out.items;
}

fn genCorpus(arena: std.mem.Allocator, seed: u64, c: Corpus) ![n_strings][]const u8 {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    var ss: [n_strings][]const u8 = undefined;
    var j: usize = 0;
    while (j < n_strings) : (j += 2) {
        ss[j] = try genString(arena, r, c);
        ss[j + 1] = if (c == .near) try nearOf(arena, r, ss[j]) else try genString(arena, r, c);
    }
    return ss;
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
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 5;

    const ctx = try arena.create(Ctx);
    ctx.* = .{ .collators = undefined, .strings = undefined, .keybuf = try arena.alloc(u8, 64 * 1024) };
    var manifest: std.ArrayList(u8) = .empty;
    for (specs, 0..) |sp, i| {
        ctx.collators[i] = try collate.Collator.init(sp.ours_locale, .{});
        ctx.strings[i] = try genCorpus(arena, 0xc011_a7e0 + i, sp.corpus);
        var txt: std.ArrayList(u8) = .empty;
        for (ctx.strings[i]) |s| {
            try txt.appendSlice(arena, s);
            try txt.append(arena, '\n');
        }
        const file = try arena.print("{s}.txt", .{sp.name});
        try dir.writeFile(io, .{ .sub_path = file, .data = txt.items });
        try manifest.print(arena, "{s}\t{s}\t{s}\n", .{ sp.name, sp.icu_locale, file });
    }
    try dir.writeFile(io, .{ .sub_path = "manifest.tsv", .data = manifest.items });

    const lib_dir = init.environ_map.get("LIBICU_DIR") orelse default_lib_dir;
    const libs = [_][]const u8{
        try arena.print("{s}/libicui18n.so.78", .{lib_dir}),
        try arena.print("{s}/libicuuc.so.78", .{lib_dir}),
        try arena.print("-Wl,-rpath,{s}", .{lib_dir}),
    };
    std.debug.print("{s}: reference library {s}\n", .{ bench_name, lib_dir });
    const exe = try bench.buildForeign(arena, io, bench_name, &.{ "zig", "cc" }, abs, "modules/collate/tools/c_bench/foreign_bench.c", &libs);

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    var ws: std.ArrayList(Work) = .empty;
    for (specs, 0..) |sp, i| {
        for ([_]bool{ false, true }) |keys| {
            // c_cjk_root is left out unless BENCH_CJK_COMPARE is set: ICU 78 and CLDR 46 order at
            // least one of its 512 pairs differently (a data-version difference, see SPEC), and a
            // differing result count fails the run.
            if (!keys and sp.corpus == .cjk and init.environ_map.get("BENCH_CJK_COMPARE") == null) continue;
            const name = try arena.print("{s}_{s}", .{ if (keys) "k" else "c", sp.name });
            try ws.append(arena, .{ .name = name, .op = .{ .keys = keys, .w = i }, .ref = name });
        }
    }
    // `BENCH_DUMP=<workload>`: print our result of every pair (-1/0/1), to diff against
    // the reference's `foreign_bench <dir> x_<workload>` when a count disagrees.
    if (init.environ_map.get("BENCH_DUMP")) |name| {
        for (specs, 0..) |sp, i| {
            if (!std.mem.eql(u8, sp.name, name)) continue;
            var j: usize = 0;
            while (j + 1 < n_strings) : (j += 2) {
                const o = ctx.collators[i].compare(ctx.strings[i][j], ctx.strings[i][j + 1]);
                try w.print("{d}\n", .{@as(i8, @intCast(orderCode(o))) - 1});
            }
        }
        for (0..3) |_| {
            ctx.op = .{ .keys = false, .w = 0 };
            try w.print("once: {d}\n", .{once(ctx)});
        }
        try w.flush();
        return 0;
    }
    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{exe}, .abs = abs, .filters = filters, .rounds = rounds }, ctx, once, ws.items, w);
    try w.print("reference: {s}\nworst ours/ICU = {d:.3} (best {d:.3})\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref });
    if (filters.len == 0)
        try w.print("card: **Performance:** ref {d:.2}–{d:.2}× ICU4C (ucol; ICU is also the fastest) (measured <today>)\n", .{ s.best_ref, s.worst_ref });
    try w.flush();
    return 0;
}
