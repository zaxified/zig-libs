// SPDX-License-Identifier: MIT

//! Comparative benchmark: `unitext`'s case mapping and normalization against
//! Rust (the reference): std `str::to_lowercase` / `to_uppercase` and the
//! `unicode-normalization` crate (`tools/rust_bench`, pinned by its Cargo.lock,
//! built offline), the program behind SPEC.md § Performance (CONVENTIONS.md §9,
//! kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-unitext` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs cargo and the two
//! crates in the registry (`cargo fetch --manifest-path
//! modules/unitext/tools/rust_bench/Cargo.toml`; no fetch happens here). Run from
//! the repository root.
//!
//! One op = the whole corpus (about 200 KiB of fixed-seed mixed text: Latin with
//! precomposed and decomposed accents, German sharp s, Greek with word-final
//! sigma, Cyrillic, CJK, fullwidth forms and ligatures, all in scripts and
//! characters that exist since Unicode 6, so Rust's 17.0 and our 18.0 tables
//! agree). Count = bytes of the result, which must agree.
//!   lower  `lower`           vs `str::to_lowercase`
//!   upper  `upper`           vs `str::to_uppercase`
//!   nfc    `normalize(.nfc)`  vs `.nfc()`
//!   nfd    `normalize(.nfd)`  vs `.nfd()`
//!   nfkc   `normalize(.nfkc)` vs `.nfkc()`
//! Both sides allocate their result per op. "Fastest": Rust is the only
//! compiled implementation measured; ICU and Go `x/text` are not built, so the
//! card line stays without a `fastest` claim.

const std = @import("std");
const bench = @import("benchkit");
const unitext = @import("unitext");

const bench_name = "bench-unitext";
const work_dir = ".zig-cache/bench-unitext";
const rust_manifest = "modules/unitext/tools/rust_bench/Cargo.toml";
const rust_target = work_dir ++ "/rust-target";
const rust_exe = rust_target ++ "/release/rust_bench";

const Op = enum { lower, upper, nfc, nfd, nfkc };

const Ctx = struct {
    op: Op = .lower,
    text: []const u8 = "",
};

fn once(c: *Ctx) u64 {
    const a = std.heap.smp_allocator;
    const out = switch (c.op) {
        .lower => unitext.lower(a, c.text, .{}),
        .upper => unitext.upper(a, c.text, .{}),
        .nfc => unitext.normalize(a, c.text, .nfc, .{}),
        .nfd => unitext.normalize(a, c.text, .nfd, .{}),
        .nfkc => unitext.normalize(a, c.text, .nfkc, .{}),
    } catch @panic("bench-unitext: operation failed");
    defer a.free(out);
    return out.len;
}

const pieces = [_][]const u8{
    "The Quick Brown Fox Jumps Over The Lazy Dog 0123456789. ",
    "Caf\u{e9} cr\u{e8}me br\u{fb}l\u{e9}e, na\u{ef}ve fa\u{e7}ade, \u{c5}ngstr\u{f6}m, \u{d1}o\u{f1}o. ",
    "Cafe\u{301} cre\u{300}me, Angstro\u{308}m, A\u{30a}, n\u{303}, o\u{323}\u{302}. ",
    "Stra\u{df}e, GRO\u{1e9e}, Fu\u{df}ball, \u{1e9e}. ",
    "\u{39f}\u{394}\u{39f}\u{3a3} \u{3b1}\u{3bd}\u{3b8}\u{3c1}\u{3c9}\u{3c0}\u{3bf}\u{3c2} \u{3a3}\u{39f}\u{3a6}\u{399}\u{391} \u{3ac}\u{3ad}\u{3ae}. ",
    "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}, \u{41c}\u{438}\u{440}! \u{419}\u{41e}\u{413}\u{423}\u{420}\u{422}, \u{451}\u{436}. ",
    "\u{65e5}\u{672c}\u{8a9e}\u{306e}\u{6587}\u{7ae0}\u{3001}\u{30ab}\u{30bf}\u{30ab}\u{30ca}\u{3001}\u{3072}\u{3089}\u{304c}\u{306a}\u{3002}\u{ac00}\u{ac01}\u{d55c}\u{ae00}. ",
    "\u{ff21}\u{ff22}\u{ff23}\u{ff41}\u{ff42}\u{ff43}\u{ff11}\u{ff12} \u{fb01}\u{fb02}\u{fb03} \u{2160}\u{2161} \u{2460}\u{2461} \u{33a1}. ",
    "\u{1e9b}\u{323} \u{212b} \u{2126} \u{1f80} \u{1fb3} \u{1fc3} \u{1ff3}. ",
};

fn corpus(arena: std.mem.Allocator) ![]const u8 {
    var prng = std.Random.DefaultPrng.init(0x756e_6974);
    const r = prng.random();
    var out: std.ArrayList(u8) = .empty;
    while (out.items.len < 200 * 1024) try out.appendSlice(arena, pieces[r.uintLessThan(usize, pieces.len)]);
    return out.items;
}

fn rustBuild(arena: std.mem.Allocator, io: std.Io, environ: *const std.process.Environ.Map) !void {
    var env = try environ.clone(arena);
    try env.put("CARGO_NET_OFFLINE", "true");
    std.debug.print("{s}: building the Rust side ...\n", .{bench_name});
    const res = std.process.run(arena, io, .{
        .argv = &.{ "cargo", "build", "--release", "--offline", "--locked", "--manifest-path", rust_manifest, "--target-dir", rust_target },
        .environ_map = &env,
    }) catch |e| {
        std.debug.print("{s}: could not run cargo ({t})\n", .{ bench_name, e });
        return error.RustBuildFailed;
    };
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}: cargo build failed:\n{s}\n", .{ bench_name, res.stderr });
        return error.RustBuildFailed;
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
    const args = try init.minimal.args.toSlice(arena);
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    var ctx: Ctx = .{ .text = try corpus(arena) };
    try dir.writeFile(io, .{ .sub_path = "corpus.txt", .data = ctx.text });
    try rustBuild(arena, io, init.environ_map);
    const exe = try cwd.realPathFileAlloc(io, rust_exe, arena);

    const W = bench.Work(Op);
    const ws = [_]W{
        .{ .name = "lower", .op = .lower, .ref = "lower", .wall_only = true },
        .{ .name = "upper", .op = .upper, .ref = "upper", .wall_only = true },
        .{ .name = "nfc", .op = .nfc, .ref = "nfc", .wall_only = true },
        .{ .name = "nfd", .op = .nfd, .ref = "nfd", .wall_only = true },
        .{ .name = "nfkc", .op = .nfkc, .ref = "nfkc", .wall_only = true },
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
    try w.print("\nworst ours/Rust = {d:.2} (best {d:.2})\n{s}", .{ s.worst_ref, s.best_ref, s.banner });
    try w.flush();
    return 0;
}
