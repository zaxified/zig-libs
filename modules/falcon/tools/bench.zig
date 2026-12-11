// SPDX-License-Identifier: MIT

//! Comparative benchmark: `falcon` against the Falcon Round-3 reference
//! implementation (falcon-sign.info `Falcon-impl-20211101`, MIT, Thomas
//! Pornin), the program behind the `**Performance:**` line of the maturity
//! card (CONVENTIONS.md §9, kept instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-falcon` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs `zig` on PATH and
//! the reference SOURCE TREE (path below or `FALCON_SRC`): the C side,
//! `tools/c_bench/falcon_bench.c`, is compiled by `zig cc -O3` together with
//! the reference's ten `.c` files, twice:
//!   ref      `-DFALCON_FPEMU=1`: integer-emulated floating point, the same
//!            design as this module (which never emits an FP instruction);
//!   fastest  `-DFALCON_FPNATIVE=1 -DFALCON_AVX2=1 -DFALCON_FMA=1 -mavx2 -mfma`:
//!            the reference's fastest x86-64 build.
//! Its Makefile is never run. If the tree is missing the program prints the
//! fetch recipe and exits 2. Run from the repository root.
//!
//! Workloads, per degree (Falcon-512, Falcon-1024), each timed per operation
//! on the SAME key pair (generated here, handed to the C side as the
//! reference's own private/public key encodings):
//!   keygen         a fresh key pair (ours `generateKeyPair`, theirs
//!                  `falcon_keygen_make`)
//!   sign           compressed signature from the plain key, the tree rebuilt
//!                  per signature (ours `signRandomized`, theirs
//!                  `falcon_sign_dyn`)
//!   expand         the expanded key (ours `ExpandedSigningKey.fromSigningKey`,
//!                  theirs `falcon_expand_privkey`)
//!   sign_expanded  compressed signature from the expanded key (ours
//!                  `ExpandedSigningKey.signRandomized`, theirs
//!                  `falcon_sign_tree`)
//!   verify         one compressed signature (ours `PublicKey.verify`, theirs
//!                  `falcon_verify`), on a reference signature
//! The randomness differs (ours a `DefaultPrng`, theirs SHAKE256); it costs
//! microseconds against milliseconds. Before timing, the reference must verify
//! our signature and we must verify its signature, at both degrees.

const std = @import("std");
const falcon = @import("falcon");

const work_dir = ".zig-cache/bench-falcon";
const default_src = ".zig-cache/foreign/Falcon-impl-20211101";
const recipe =
    \\bench-falcon: Falcon reference sources not found at {s}
    \\  fetch (and review before compiling) into .zig-cache/foreign/:
    \\    curl -LO https://falcon-sign.info/Falcon-impl-20211101.zip
    \\    echo "d9f982bd825b9903b57b686d6d26018dac173a1dff09f224cc39302f9d85a595  Falcon-impl-20211101.zip" | sha256sum -c
    \\    unzip Falcon-impl-20211101.zip   # then: FALCON_SRC=<dir>/Falcon-impl-20211101 zig build bench-falcon
    \\
;

const sources = [_][]const u8{ "codec.c", "common.c", "falcon.c", "fft.c", "fpr.c", "keygen.c", "rng.c", "shake.c", "sign.c", "vrfy.c" };

const Row = struct { ns: f64, count: u64 };

fn timeIt(io: std.Io, ctx: anytype, comptime f: fn (@TypeOf(ctx)) usize) Row {
    var n: usize = 1;
    while (true) {
        const t = std.Io.Clock.Timestamp.now(io, .awake);
        for (0..n) |_| std.mem.doNotOptimizeAway(f(ctx));
        if (t.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds > 100_000_000) break;
        n *= 2;
    }
    var best: i96 = std.math.maxInt(i96);
    var count: usize = 0;
    for (0..5) |_| {
        const t = std.Io.Clock.Timestamp.now(io, .awake);
        for (0..n) |_| count = f(ctx);
        best = @min(best, t.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds);
    }
    return .{ .ns = @as(f64, @floatFromInt(best)) / @as(f64, @floatFromInt(n)), .count = count };
}

fn Degree(comptime logn: u5) type {
    return struct {
        const SK = if (logn == 9) falcon.SigningKey else falcon.SigningKey1024;
        const EK = if (logn == 9) falcon.ExpandedSigningKey else falcon.ExpandedSigningKey1024;
        const PK = if (logn == 9) falcon.PublicKey else falcon.PublicKey1024;
        const gen = if (logn == 9) falcon.generateKeyPair else falcon.generateKeyPair1024;
        const signR = if (logn == 9) falcon.signRandomized else falcon.signRandomized1024;
        const field_max = if (logn == 9) falcon.max_sig_field_length else falcon.max_sig_field_length_1024;
        const label = if (logn == 9) "falcon-512" else "falcon-1024";

        const Ctx = struct {
            rng: std.Random,
            sk: *const SK,
            ek: *EK,
            pk: *const PK,
            msg: []const u8,
            nonce: *const [falcon.nonce_length]u8,
            field: []const u8,
            scratch_sk: *SK,
        };
        fn keygen(c: Ctx) usize {
            var pk: PK = undefined;
            gen(c.rng, c.scratch_sk, &pk) catch unreachable;
            std.mem.doNotOptimizeAway(&pk);
            return 1;
        }
        fn sign(c: Ctx) usize {
            var nonce: [falcon.nonce_length]u8 = undefined;
            var buf: [field_max]u8 = undefined;
            const len = signR(c.sk, c.msg, c.rng, &nonce, &buf) catch unreachable;
            std.mem.doNotOptimizeAway(&buf);
            return len;
        }
        fn expand(c: Ctx) usize {
            c.ek.fromSigningKey(c.sk);
            std.mem.doNotOptimizeAway(c.ek);
            return 1;
        }
        fn signExpanded(c: Ctx) usize {
            var nonce: [falcon.nonce_length]u8 = undefined;
            var buf: [field_max]u8 = undefined;
            const len = c.ek.signRandomized(c.msg, c.rng, &nonce, &buf) catch unreachable;
            std.mem.doNotOptimizeAway(&buf);
            return len;
        }
        fn verify(c: Ctx) usize {
            c.pk.verify(c.msg, c.nonce, c.field) catch unreachable;
            return 1;
        }
    };
}

const Lane = struct { name: []const u8, flags: []const []const u8 };
const lanes = [_]Lane{
    .{ .name = "ref", .flags = &.{"-DFALCON_FPEMU=1"} },
    .{ .name = "fastest", .flags = &.{ "-DFALCON_FPNATIVE=1", "-DFALCON_AVX2=1", "-DFALCON_FMA=1", "-mavx2", "-mfma" } },
};

fn buildLane(arena: std.mem.Allocator, io: std.Io, src: []const u8, abs: []const u8, lane: Lane) ![]const u8 {
    const exe = try arena.print("{s}/falcon_bench_{s}", .{ abs, lane.name });
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{ "zig", "cc", "-O3", "-w" });
    try argv.appendSlice(arena, lane.flags);
    try argv.append(arena, try arena.print("-I{s}", .{src}));
    try argv.append(arena, "modules/falcon/tools/c_bench/falcon_bench.c");
    for (sources) |s| try argv.append(arena, try arena.print("{s}/{s}", .{ src, s }));
    try argv.appendSlice(arena, &.{ "-o", exe });
    const cc = try std.process.run(arena, io, .{ .argv = argv.items });
    if (cc.term != .exited or cc.term.exited != 0) {
        std.debug.print("bench-falcon: zig cc failed for lane {s}:\n{s}\n", .{ lane.name, cc.stderr });
        return error.CcFailed;
    }
    return exe;
}

fn runLane(arena: std.mem.Allocator, io: std.Io, exe: []const u8, abs: []const u8, logn: u5, tag: []const u8, rows: *std.StringHashMapUnmanaged(Row), banner: *[]const u8) !void {
    const logn_s = try arena.print("{d}", .{logn});
    const res = try std.process.run(arena, io, .{ .argv = &.{ exe, abs, logn_s } });
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("bench-falcon: reference side {s} failed:\n{s}\n", .{ tag, res.stderr });
        return error.RefFailed;
    }
    banner.* = res.stderr;
    var lines = std.mem.tokenizeScalar(u8, res.stdout, '\n');
    while (lines.next()) |line| {
        var f = std.mem.tokenizeScalar(u8, line, '\t');
        const name = f.next() orelse continue;
        const ns = try std.fmt.parseFloat(f64, f.next() orelse return error.BadForeignOutput);
        const count = try std.fmt.parseInt(u64, f.next() orelse return error.BadForeignOutput, 10);
        try rows.put(arena, try arena.print("{s}_{s}", .{ tag, name }), .{ .ns = ns, .count = count });
    }
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const gpa = std.heap.page_allocator;

    const cwd = std.Io.Dir.cwd();
    const src = init.environ_map.get("FALCON_SRC") orelse default_src;
    cwd.access(io, src, .{}) catch {
        std.debug.print(recipe, .{src});
        return 2;
    };
    const src_abs = try cwd.realPathFileAlloc(io, src, arena);
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);

    var prng = std.Random.DefaultPrng.init(0xfa1c_0b3c);
    const rng = prng.random();
    const msg = "zig-libs bench-falcon message";
    try dir.writeFile(io, .{ .sub_path = "msg.bin", .data = msg });

    std.debug.print("bench-falcon: building the reference side (2 lanes) from {s} ...\n", .{src});
    var exes: [lanes.len][]const u8 = undefined;
    inline for (lanes, 0..) |lane, i| exes[i] = try buildLane(arena, io, src_abs, abs, lane);

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;

    var rows: std.StringHashMapUnmanaged(Row) = .empty;
    var banners: [lanes.len][]const u8 = undefined;
    var worst: f64 = 0;
    var best: f64 = std.math.inf(f64);
    var worst_f: f64 = 0;
    var best_f: f64 = std.math.inf(f64);
    var header_done = false;

    inline for (.{ 9, 10 }) |logn| {
        const D = Degree(logn);
        const sk = try gpa.create(D.SK);
        const scratch_sk = try gpa.create(D.SK);
        const ek = try gpa.create(D.EK);
        var pk: D.PK = undefined;
        try D.gen(rng, sk, &pk);
        ek.fromSigningKey(sk);

        try writeKeys(D, io, dir, sk, &pk, logn);

        // Our signature, in the reference's compressed format:
        // 0x30 + logn || nonce || compressed s2.
        var nonce: [falcon.nonce_length]u8 = undefined;
        var field: [D.field_max]u8 = undefined;
        const flen = try D.signR(sk, msg, rng, &nonce, &field);
        var zsig: [1 + falcon.nonce_length + D.field_max]u8 = undefined;
        zsig[0] = 0x30 + @as(u8, logn);
        zsig[1..][0..falcon.nonce_length].* = nonce;
        @memcpy(zsig[1 + falcon.nonce_length ..][0 .. flen - 1], field[1..flen]);
        try dir.writeFile(io, .{ .sub_path = try arena.print("sig_zig_{d}.bin", .{logn}), .data = zsig[0 .. falcon.nonce_length + flen] });

        inline for (lanes, 0..) |lane, i| try runLane(arena, io, exes[i], abs, logn, D.label ++ "_" ++ lane.name, &rows, &banners[i]);

        // The reference's signature must verify here.
        const csig = try dir.readFileAlloc(io, try arena.print("sig_c_{d}.bin", .{logn}), arena, .limited(4096));
        if (csig.len < 1 + falcon.nonce_length + 1 or csig[0] != 0x30 + @as(u8, logn)) return error.BadForeignOutput;
        const cnonce = csig[1..][0..falcon.nonce_length];
        const cfield = try arena.alloc(u8, csig.len - falcon.nonce_length);
        cfield[0] = 0x20 + @as(u8, logn);
        @memcpy(cfield[1..], csig[1 + falcon.nonce_length ..]);
        pk.verify(msg, cnonce, cfield) catch {
            std.debug.print("bench-falcon: FAILED -- a reference signature does not verify here ({s})\n", .{D.label});
            return 1;
        };

        if (!header_done) {
            try w.print("reference: {s}           {s}", .{ banners[0], banners[1] });
            try w.print("interop: each side verifies the other's signature at both degrees; same key pair on both sides\n", .{});
            try w.print("{s:<26} {s:>12} {s:>12} {s:>12} {s:>9} {s:>12}\n", .{ "workload", "ours ns", "ref ns", "fastest ns", "ours/ref", "ours/fastest" });
            header_done = true;
        }
        const ctx: D.Ctx = .{ .rng = rng, .sk = sk, .ek = ek, .pk = &pk, .msg = msg, .nonce = cnonce, .field = cfield, .scratch_sk = scratch_sk };
        inline for (.{ .{ "keygen", D.keygen }, .{ "sign", D.sign }, .{ "expand", D.expand }, .{ "sign_expanded", D.signExpanded }, .{ "verify", D.verify } }) |x| {
            const ours = timeIt(io, ctx, x[1]);
            const r = rows.get(D.label ++ "_ref_" ++ x[0]) orelse return error.MissingRow;
            const f = rows.get(D.label ++ "_fastest_" ++ x[0]) orelse return error.MissingRow;
            const ratio = ours.ns / r.ns;
            const ratio_f = ours.ns / f.ns;
            worst = @max(worst, ratio);
            best = @min(best, ratio);
            worst_f = @max(worst_f, ratio_f);
            best_f = @min(best_f, ratio_f);
            try w.print("{s:<26} {d:>12.0} {d:>12.0} {d:>12.0} {d:>9.2} {d:>12.2}\n", .{ D.label ++ " " ++ x[0], ours.ns, r.ns, f.ns, ratio, ratio_f });
            try w.flush();
        }
        ek.secureZero();
        sk.secureZero();
    }
    try w.print("\nours/ref: worst {d:.2}, best {d:.2}; ours/fastest: worst {d:.2}, best {d:.2}\n", .{ worst, best, worst_f, best_f });
    try w.print("card: **Performance:** ref {d:.2}–{d:.2}× Falcon-impl-20211101 FALCON_FPEMU · fastest {d:.2}–{d:.2}× Falcon-impl-20211101 FPNATIVE+AVX2 (measured <date>)\n", .{ best, worst, best_f, worst_f });
    try w.flush();
    return 0;
}

fn writeKeys(comptime D: type, io: std.Io, dir: std.Io.Dir, sk: *const D.SK, pk: *const D.PK, comptime logn: u5) !void {
    var skb: [if (logn == 9) falcon.SecretKey.encoded_length else falcon.SecretKey1024.encoded_length]u8 = undefined;
    sk.toSecretKeyBytes(&skb);
    var name_buf: [32]u8 = undefined;
    try dir.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&name_buf, "sk_{d}.bin", .{logn}), .data = &skb });
    const pkb = pk.toBytes();
    try dir.writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&name_buf, "pk_{d}.bin", .{logn}), .data = &pkb });
}
