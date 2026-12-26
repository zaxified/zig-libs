// SPDX-License-Identifier: MIT

//! Comparative benchmark: `crc32` against zlib's `crc32_z` (the reference)
//! and the field: zlib-ng, Rust's `crc32fast` and Go's `hash/crc32`, the
//! program behind the `**Performance:**` line of the maturity card
//! (CONVENTIONS.md §9, kept instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-crc32` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs `zig`, go 1.26.0
//! (standard library only) and `cargo` (the crate in
//! `tools/rust_bench/Cargo.lock`, fetched once) on PATH. Run from the
//! repository root. The two C libraries are built from source first:
//!
//!     git clone --depth 1 --branch v1.4 https://github.com/madler/zlib .zig-cache/foreign/zlib14
//!     (cd .zig-cache/foreign/zlib14 && CFLAGS="-O3 -march=native" ./configure --static && make libz.a)
//!     git clone --depth 1 --branch 2.4.0-rc2 https://github.com/zlib-ng/zlib-ng .zig-cache/foreign/zlibng
//!     (cd .zig-cache/foreign/zlibng && CFLAGS="-O3 -march=native" ./configure --static --zlib-compat && make libz.a)
//!
//! One op = one CRC of a 5 B / 12 B / 16 B / 31 B / 64 B / 1 KiB / 64 KiB / 1 MiB slice of
//! the same random buffer (`.zig-cache/bench-crc32/data.bin`, fixed seed). Every
//! side doubles the batch until it takes over 100 ms and keeps the best of
//! five, and reports the CRC itself, which must agree. The card's `ref` is the
//! worst ratio against zlib, `fastest` against the fastest side per row.

const std = @import("std");
const crc32 = @import("crc32");

const work_dir = ".zig-cache/bench-crc32";
const names = [_][]const u8{ "crc_5", "crc_12", "crc_16", "crc_31", "crc_64", "crc_1k", "crc_64k", "crc_1m" };
const sizes = [_]usize{ 5, 12, 16, 31, 64, 1024, 65536, 1 << 20 };

const Row = struct { ns: f64, count: u64 };

fn timeIt(io: std.Io, data: []const u8) Row {
    var n: usize = 1;
    while (true) {
        const t = std.Io.Clock.Timestamp.now(io, .awake);
        for (0..n) |_| std.mem.doNotOptimizeAway(crc32.hash(data));
        if (t.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds > 100_000_000) break;
        n *= 2;
    }
    var best: i96 = std.math.maxInt(i96);
    var crc: u32 = 0;
    for (0..5) |_| {
        const t = std.Io.Clock.Timestamp.now(io, .awake);
        for (0..n) |_| {
            crc = crc32.hash(data);
            std.mem.doNotOptimizeAway(crc);
        }
        best = @min(best, t.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds);
    }
    return .{ .ns = @as(f64, @floatFromInt(best)) / @as(f64, @floatFromInt(n)), .count = crc };
}

/// Run a foreign side and parse its `name\tns\tcount` lines.
fn foreign(arena: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8, cwd: ?[]const u8) !std.StringHashMapUnmanaged(Row) {
    const res = try std.process.run(arena, io, .{
        .argv = argv,
        .environ_map = env,
        .cwd = if (cwd) |c| .{ .path = c } else .inherit,
    });
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("bench-crc32: {s} failed:\n{s}\n", .{ argv[0], res.stderr });
        return error.ForeignSideFailed;
    }
    var rows: std.StringHashMapUnmanaged(Row) = .empty;
    var lines = std.mem.tokenizeScalar(u8, res.stdout, '\n');
    while (lines.next()) |line| {
        var f = std.mem.tokenizeScalar(u8, line, '\t');
        const name = f.next() orelse continue;
        const ns = try std.fmt.parseFloat(f64, f.next() orelse return error.BadForeignOutput);
        const count = try std.fmt.parseInt(u64, f.next() orelse return error.BadForeignOutput, 10);
        try rows.put(arena, name, .{ .ns = ns, .count = count });
    }
    return rows;
}

/// `cargo build --release --locked --offline` of `tools/rust_bench`, for this CPU.
fn buildRust(arena: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) ![]const u8 {
    var renv = try env.clone(arena);
    try renv.put("RUSTFLAGS", "-C target-cpu=native");
    const res = try std.process.run(arena, io, .{
        .argv = &.{ "cargo", "build", "--release", "--locked", "--offline", "--quiet", "--manifest-path", "modules/crc32/tools/rust_bench/Cargo.toml", "--target-dir", work_dir ++ "/rust-target" },
        .environ_map = &renv,
    });
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("bench-crc32: cargo build failed:\n{s}\n", .{res.stderr});
        return error.ForeignSideFailed;
    }
    return work_dir ++ "/rust-target/release/crc32_rust_bench";
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();

    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const data = try arena.alloc(u8, 1 << 20);
    var prng = std.Random.DefaultPrng.init(0x0b5e_55ed_c3c3);
    prng.random().bytes(data);
    try dir.writeFile(io, .{ .sub_path = "data.bin", .data = data });
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);

    var env = try init.environ_map.clone(arena);
    try env.put("GOTOOLCHAIN", "local");
    try env.put("GOPROXY", "off");
    try env.put("GOFLAGS", "-mod=readonly");

    const sides = [_][]const u8{ "zlib", "zlib-ng", "crc32fast", "go" };
    var results: [sides.len]std.StringHashMapUnmanaged(Row) = undefined;
    for ([_][]const u8{ "zlib14", "zlibng" }, results[0..2]) |lib, *out| {
        std.debug.print("bench-crc32: {s} ...\n", .{lib});
        const src = try arena.print(".zig-cache/foreign/{s}", .{lib});
        const exe = try arena.print("{s}/{s}_bench", .{ abs, lib });
        const cc = try std.process.run(arena, io, .{
            .argv = &.{ "zig", "cc", "-O3", "-march=native", "-I", src, "modules/crc32/tools/c_bench/zlib_bench.c", try arena.print("{s}/libz.a", .{src}), "-o", exe },
            .environ_map = &env,
        });
        if (cc.term != .exited or cc.term.exited != 0) {
            std.debug.print("bench-crc32: zig cc failed (is {s}/libz.a built? the recipe is in bench.zig):\n{s}\n", .{ src, cc.stderr });
            return 1;
        }
        out.* = foreign(arena, io, &env, &.{ exe, abs }, null) catch return 1;
    }
    std.debug.print("bench-crc32: Rust crc32fast ...\n", .{});
    results[2] = foreign(arena, io, &env, &.{ buildRust(arena, io, &env) catch return 1, abs }, null) catch return 1;
    std.debug.print("bench-crc32: Go hash/crc32 ...\n", .{});
    results[3] = foreign(arena, io, &env, &.{ "go", "run", ".", abs }, "modules/crc32/tools/go_bench") catch return 1;

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    try w.print("{s:<8} {s:>11}", .{ "ns/op", "ours" });
    for (sides) |side| try w.print(" {s:>11}", .{side});
    try w.print(" {s:>9} {s:>8}\n", .{ "ours/zlib", "/fast" });
    var ref: [2]f64 = .{ std.math.inf(f64), 0 };
    var fast: [2]f64 = .{ std.math.inf(f64), 0 };
    var mismatch = false;
    for (names, sizes) |name, size| {
        const ours = timeIt(io, data[0..size]);
        try w.print("{s:<8} {d:>11.1}", .{ name, ours.ns });
        var quickest = std.math.inf(f64);
        for (results) |rows| {
            const r = rows.get(name) orelse return error.MissingRow;
            quickest = @min(quickest, r.ns);
            if (r.count != ours.count) mismatch = true;
            try w.print(" {d:>11.1}", .{r.ns});
        }
        const r = ours.ns / results[0].get(name).?.ns;
        const f = ours.ns / quickest;
        ref = .{ @min(ref[0], r), @max(ref[1], r) };
        fast = .{ @min(fast[0], f), @max(fast[1], f) };
        try w.print(" {d:>9.2} {d:>8.2}\n", .{ r, f });
        try w.flush();
    }
    if (mismatch) {
        try w.writeAll("bench-crc32: FAILED -- a CRC differs between the sides\n");
        try w.flush();
        return 1;
    }
    try w.print("card: **Performance:** ref {d:.2}–{d:.2}× zlib 1.4 crc32_z · fastest {d:.2}–{d:.2}× (fastest of zlib, zlib-ng 2.4.0-rc2, crc32fast 1.5.6 and Go per row) (measured <today>)\n", .{ ref[0], ref[1], fast[0], fast[1] });
    try w.flush();
    return 0;
}
