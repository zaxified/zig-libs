// SPDX-License-Identifier: MIT

//! Comparative benchmark: `aes192` against OpenSSL's EVP AES-192 (the
//! reference), the program behind the `**Performance:**` line of the maturity
//! card (CONVENTIONS.md §9, kept instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-aes192` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs `zig` on PATH (it
//! builds `tools/c_bench/foreign_bench.c` with `zig cc -O3 -march=native`) and
//! the system OpenSSL 3 (`libcrypto.so.3`, path below or `LIBCRYPTO_SO`; no
//! headers needed). Run from the repository root.
//!
//! Workloads, over one 16 KiB message under a key set up once unless named:
//! `ecb_enc_16384` / `ecb_dec_16384` -- independent blocks (ours:
//! `encryptWide`/`decryptWide` at std's `optimal_parallel_blocks`, theirs: EVP
//! AES-192-ECB); `cbc_enc_16384` -- chained blocks, i.e. the latency of one
//! block (ours: `encrypt` on the XOR of the previous output, theirs: EVP
//! AES-192-CBC with the IV set per op); `ctr_16384` -- counter mode (ours:
//! `Aes192EncryptCtx.ctr`, which `std.crypto.core.modes.ctr` matches byte for
//! byte but Zig 0.17 runs 2.3x slower; theirs: EVP AES-192-CTR, IV set per op); `key_enc` / `key_dec` -- one
//! key schedule per op (ours: `Aes192EncryptCtx.init` / `Aes192DecryptCtx.init`,
//! burn included; theirs: `EVP_*Init_ex` with only the key on a context that
//! already holds the cipher). Inputs are written into `.zig-cache/bench-aes192/`
//! from fixed seeds.
//!
//! Method (`benchkit`): each side doubles its batch until it
//! takes over 100 ms and keeps the best of five; per workload the sides
//! alternate for `BENCH_ROUNDS` (default 3) rounds, each keeping its best; the
//! spread printed is (worst round − best round) / best round per side. Ratios
//! are ours/theirs by user-mode cycles when both sides count them (they do not
//! move with the clock), else by wall time. Before timing anything OpenSSL's
//! ECB, CBC and CTR outputs of the 16 KiB message must equal ours byte for
//! byte. `--vs=go` swaps the foreign side for `tools/go_bench` (Go's crypto/aes
//! and crypto/cipher; no ECB mode in Go, so its ECB rows loop `Block.Encrypt`
//! per 16-byte block; `key_enc`/`key_dec` are both `aes.NewCipher`). Arguments filter workloads by substring (no card line then).

const std = @import("std");
const bench = @import("benchkit");
const Work = bench.Work(Op);
const aes192 = @import("aes192");

const bench_name = "bench-aes192";
const work_dir = ".zig-cache/bench-aes192";
const default_so = "/usr/lib/x86_64-linux-gnu/libcrypto.so.3";
const len = 16384;
const wide = aes192.Block.parallel.optimal_parallel_blocks;

const Op = enum { ecb_enc, ecb_dec, cbc_enc, ctr, key_enc, key_dec };

const Ctx = struct {
    enc: aes192.Aes192EncryptCtx,
    dec: aes192.Aes192DecryptCtx,
    key: [24]u8,
    iv: [16]u8,
    msg: *[len]u8,
    out: *[len]u8,
    op: Op = undefined,
};

fn ecbEnc(c: aes192.Aes192EncryptCtx, out: *[len]u8, msg: *const [len]u8) void {
    var i: usize = 0;
    while (i < len) : (i += 16 * wide) c.encryptWide(wide, out[i..][0 .. 16 * wide], msg[i..][0 .. 16 * wide]);
}

fn ecbDec(c: aes192.Aes192DecryptCtx, out: *[len]u8, msg: *const [len]u8) void {
    var i: usize = 0;
    while (i < len) : (i += 16 * wide) c.decryptWide(wide, out[i..][0 .. 16 * wide], msg[i..][0 .. 16 * wide]);
}

fn cbcEnc(c: aes192.Aes192EncryptCtx, out: *[len]u8, msg: *const [len]u8, iv: [16]u8) void {
    var prev = iv;
    var i: usize = 0;
    while (i < len) : (i += 16) {
        var x: [16]u8 = undefined;
        for (&x, prev, msg[i..][0..16]) |*d, p, m| d.* = p ^ m;
        c.encrypt(out[i..][0..16], &x);
        prev = out[i..][0..16].*;
    }
}

fn once(x: *Ctx) usize {
    switch (x.op) {
        .ecb_enc => ecbEnc(x.enc, x.out, x.msg),
        .ecb_dec => ecbDec(x.dec, x.out, x.msg),
        .cbc_enc => cbcEnc(x.enc, x.out, x.msg, x.iv),
        .ctr => x.enc.ctr(x.out, x.msg, x.iv),
        .key_enc => {
            const c = aes192.Aes192EncryptCtx.init(x.key);
            std.mem.doNotOptimizeAway(&c);
            return 0;
        },
        .key_dec => {
            const c = aes192.Aes192DecryptCtx.init(x.key);
            std.mem.doNotOptimizeAway(&c);
            return 0;
        },
    }
    std.mem.doNotOptimizeAway(x.out);
    return len;
}

/// `--vs=awslc`: build `tools/rust_bench` (AWS-LC through aws-lc-sys, pinned
/// like hpke's) with cargo, offline; `CARGO_TARGET_DIR` from the environment
/// is honoured, else `<work dir>/target`. Returns the program's path.
fn buildAwslc(init: std.process.Init, abs: []const u8) ![]const u8 {
    const arena = init.arena.allocator();
    var env = try init.environ_map.clone(arena);
    const target = init.environ_map.get("CARGO_TARGET_DIR") orelse try arena.print("{s}/target", .{abs});
    try env.put("CARGO_TARGET_DIR", target);
    std.debug.print("{s}: building the AWS-LC side ...\n", .{bench_name});
    const cargo = std.process.run(arena, init.io, .{
        .argv = &.{ "cargo", "build", "--release", "--locked", "--offline", "--quiet", "--manifest-path", "modules/aes192/tools/rust_bench/Cargo.toml" },
        .environ_map = &env,
    }) catch |e| {
        std.debug.print("{s}: could not run cargo ({t}) -- --vs=awslc needs it\n", .{ bench_name, e });
        return error.CargoFailed;
    };
    if (cargo.term != .exited or cargo.term.exited != 0) {
        std.debug.print("{s}: cargo build failed:\n{s}\n", .{ bench_name, cargo.stderr });
        return error.CargoFailed;
    }
    return try arena.print("{s}/release/rust_bench", .{target});
}

/// `--vs=go`: build `tools/go_bench` (Go's standard library only: crypto/aes and
/// crypto/cipher, no module downloads) with the system `go`. Returns the program's path.
fn buildGo(init: std.process.Init, abs: []const u8) ![]const u8 {
    const arena = init.arena.allocator();
    var env = try init.environ_map.clone(arena);
    try env.put("GOFLAGS", "-mod=mod -buildvcs=false");
    try env.put("GOTOOLCHAIN", "local");
    try env.put("GOPROXY", "off");
    const out = try arena.print("{s}/go_bench", .{abs});
    std.debug.print("{s}: building the Go side ...\n", .{bench_name});
    const res = std.process.run(arena, init.io, .{
        .argv = &.{ "go", "build", "-o", out, "." },
        .cwd = .{ .path = "modules/aes192/tools/go_bench" },
        .environ_map = &env,
    }) catch |e| {
        std.debug.print("{s}: could not run go ({t}) -- --vs=go needs it\n", .{ bench_name, e });
        return error.GoFailed;
    };
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}: go build failed:\n{s}\n", .{ bench_name, res.stderr });
        return error.GoFailed;
    }
    return out;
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
    var vs_awslc = false;
    var vs_go = false;
    var filter_list: std.ArrayList([:0]const u8) = .empty;
    for (args[1..]) |a| {
        if (std.mem.eql(u8, a, "--vs=awslc")) vs_awslc = true else if (std.mem.eql(u8, a, "--vs=go")) vs_go = true else try filter_list.append(arena, a);
    }
    const filters = filter_list.items;
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    var prng = std.Random.DefaultPrng.init(0xae5_192_b3c4);
    const r = prng.random();
    var ctx: Ctx = undefined;
    r.bytes(&ctx.key);
    r.bytes(&ctx.iv);
    ctx.msg = try arena.create([len]u8);
    ctx.out = try arena.create([len]u8);
    r.bytes(ctx.msg);
    ctx.enc = .init(ctx.key);
    ctx.dec = .init(ctx.key);
    try dir.writeFile(io, .{ .sub_path = "key24.bin", .data = &ctx.key });
    try dir.writeFile(io, .{ .sub_path = "iv.bin", .data = &ctx.iv });
    try dir.writeFile(io, .{ .sub_path = "msg16384.bin", .data = ctx.msg });

    const so = init.environ_map.get("LIBCRYPTO_SO") orelse default_so;
    const exe = if (vs_go) try buildGo(init, abs) else if (vs_awslc) try buildAwslc(init, abs) else try bench.buildForeign(arena, io, bench_name, &.{ "zig", "cc" }, abs, "modules/aes192/tools/c_bench/foreign_bench.c", &.{so});
    const who = if (vs_go) "Go" else if (vs_awslc) "AWS-LC" else "OpenSSL";
    const pre = if (vs_go) "go_" else if (vs_awslc) "awslc_" else "ossl_";

    // Interop before timing: ECB both ways, CBC, CTR.
    try bench.foreignOnce(arena, io, bench_name, exe, abs, "interop");
    const checks = [_]struct { file: []const u8, op: Op }{ .{ .file = "ecb.bin", .op = .ecb_enc }, .{ .file = "cbc.bin", .op = .cbc_enc }, .{ .file = "ctr.bin", .op = .ctr } };
    for (checks) |c| {
        const theirs = try dir.readFileAlloc(io, try arena.print("{s}{s}", .{ pre, c.file }), arena, .limited(1 << 20));
        ctx.op = c.op;
        _ = once(&ctx);
        if (!std.mem.eql(u8, theirs, ctx.out)) {
            std.debug.print("bench-aes192: FAILED -- {s}'s {s} differs from ours\n", .{ who, c.file });
            return 1;
        }
        if (c.op == .ecb_enc) {
            const back = try arena.create([len]u8);
            ecbDec(ctx.dec, back, ctx.out);
            if (!std.mem.eql(u8, back, ctx.msg)) {
                std.debug.print("bench-aes192: FAILED -- ECB decrypt does not invert encrypt\n", .{});
                return 1;
            }
        }
    }

    var ws: std.ArrayList(Work) = .empty;
    for ([_]struct { []const u8, Op }{
        .{ "ecb_enc_16384", .ecb_enc }, .{ "ecb_dec_16384", .ecb_dec }, .{ "cbc_enc_16384", .cbc_enc },
        .{ "ctr_16384", .ctr },         .{ "key_enc", .key_enc },       .{ "key_dec", .key_dec },
    }) |w| try ws.append(arena, .{ .name = w[0], .op = w[1], .ref = w[0] });

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{exe}, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, ws.items, w);
    try w.print("reference: {s}\nworst ours/{s} = {d:.3} (best {d:.3})\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), who, s.worst_ref, s.best_ref });
    if (filters.len == 0 and vs_go)
        try w.print("card: ours/Go worst row {d:.2}× (best {d:.2}×) (measured <today>)\n", .{ s.worst_ref, s.best_ref })
    else if (filters.len == 0 and vs_awslc)
        try w.print("card: fastest {d:.2}× AWS-LC (worst row; best {d:.2}×) (measured <today>)\n", .{ s.worst_ref, s.best_ref })
    else if (filters.len == 0)
        try w.print("card: **Performance:** ref {d:.2}–{d:.2}× OpenSSL <version> EVP AES-192 · fastest ? (measured <today>)\n", .{ s.best_ref, s.worst_ref });
    try w.flush();
    return 0;
}
