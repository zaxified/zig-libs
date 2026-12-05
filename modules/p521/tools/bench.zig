// SPDX-License-Identifier: MIT

//! Comparative benchmark: `p521` against AWS-LC's P-521 ECDSA/ECDH (`aws-lc-sys` 0.44.0,
//! AWS-LC 5.5.0; its formally verified s2n-bignum kernels), the fastest
//! implementation in the field. The program behind the `fastest` ratio of the
//! maturity card's `**Performance:**` line (CONVENTIONS.md §9, kept instrument
//! kind 3). The `ref` OpenSSL figures of the card come from `openssl speed` by
//! hand (SPEC § Performance); this program has no OpenSSL side.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-p521` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs `cargo` (offline:
//! it builds `tools/rust_bench` with `cargo build --release --locked --offline`;
//! the crates are the pins of hpke's `tools/rust_bench`, in the local registry)
//! and a C toolchain with cmake for aws-lc-sys. `CARGO_TARGET_DIR` from the
//! environment is honoured, else `.zig-cache/bench-p521/target`. Run from the
//! repository root.
//!
//! Workloads (the card's rows): `keygen` (ours: `generateDeterministicInto`, a
//! seed per op; theirs: `EC_KEY_generate_key`, public point included), `ecdh`
//! (ours: `ecdhInto`; theirs: `ECDH_compute_key`; both parse and validate the
//! peer's SEC1 point per op), `sign` (hash + sign of a short message; ours RFC
//! 6979, theirs a random nonce), `verify` (hash + verify). Inputs are written
//! into `.zig-cache/bench-p521/`.
//!
//! Method (`benchkit`): each side doubles its batch until it takes over 100 ms
//! and keeps the best of five; per workload the sides alternate for
//! `BENCH_ROUNDS` (default 3) rounds, each keeping its best; the spread printed
//! is (worst round − best round) / best round per side. Ratios are ours/theirs
//! by user-mode cycles when both sides count them, else by wall time. Before
//! timing anything AWS-LC must accept our signature, we must accept its, and
//! the ECDH secrets must be equal. Arguments filter workloads by substring (no
//! card line then).

const std = @import("std");
const bench = @import("benchkit");
const Work = bench.Work(Op);
const p521 = @import("p521");

const bench_name = "bench-p521";
const work_dir = ".zig-cache/bench-p521";
const E = p521.EcdsaP521Sha512;
const F = E.SecretKey.encoded_length;
const PK = E.PublicKey.uncompressed_sec1_encoded_length;
const msg = "p521 bench message";

const Op = enum { keygen, ecdh, sign, verify };

const Ctx = struct {
    kp: E.KeyPair,
    peer: [PK]u8,
    sig: E.Signature,
    seed: [E.KeyPair.seed_length]u8,
    op: Op = undefined,
};

fn once(x: *Ctx) usize {
    switch (x.op) {
        .keygen => {
            x.seed[0] +%= 1;
            var kp: E.KeyPair = undefined;
            E.KeyPair.generateDeterministicInto(&kp, &x.seed) catch unreachable;
            std.mem.doNotOptimizeAway(&kp);
            return PK;
        },
        .ecdh => {
            var z: [F]u8 = undefined;
            p521.ecdhInto(&z, &x.kp.secret_key.bytes, &x.peer) catch unreachable;
            std.mem.doNotOptimizeAway(&z);
            return F;
        },
        .sign => {
            const s = x.kp.sign(msg, null) catch unreachable;
            std.mem.doNotOptimizeAway(&s);
            return 2 * F;
        },
        .verify => {
            x.sig.verify(msg, x.kp.public_key) catch unreachable;
            return 1;
        },
    }
}

fn buildAwslc(init: std.process.Init, abs: []const u8) ![]const u8 {
    const arena = init.arena.allocator();
    var env = try init.environ_map.clone(arena);
    const target = init.environ_map.get("CARGO_TARGET_DIR") orelse try arena.print("{s}/target", .{abs});
    try env.put("CARGO_TARGET_DIR", target);
    std.debug.print("{s}: building the AWS-LC side ...\n", .{bench_name});
    const cargo = std.process.run(arena, init.io, .{
        .argv = &.{ "cargo", "build", "--release", "--locked", "--offline", "--quiet", "--manifest-path", "modules/p521/tools/rust_bench/Cargo.toml" },
        .environ_map = &env,
    }) catch |e| {
        std.debug.print("{s}: could not run cargo ({t})\n", .{ bench_name, e });
        return error.CargoFailed;
    };
    if (cargo.term != .exited or cargo.term.exited != 0) {
        std.debug.print("{s}: cargo build failed:\n{s}\n", .{ bench_name, cargo.stderr });
        return error.CargoFailed;
    }
    return try arena.print("{s}/release/rust_bench", .{target});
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

    var ctx: Ctx = undefined;
    ctx.seed = @splat(0x42);
    try E.KeyPair.generateDeterministicInto(&ctx.kp, &ctx.seed);
    var other: E.KeyPair = undefined;
    ctx.seed[1] = 7;
    try E.KeyPair.generateDeterministicInto(&other, &ctx.seed);
    ctx.peer = other.public_key.toUncompressedSec1();
    ctx.sig = try ctx.kp.sign(msg, null);
    const pk = ctx.kp.public_key.toUncompressedSec1();
    const sigb = ctx.sig.toBytes();
    try dir.writeFile(io, .{ .sub_path = "sk.bin", .data = &ctx.kp.secret_key.bytes });
    try dir.writeFile(io, .{ .sub_path = "pk.bin", .data = &pk });
    try dir.writeFile(io, .{ .sub_path = "peer_pk.bin", .data = &ctx.peer });
    try dir.writeFile(io, .{ .sub_path = "msg.bin", .data = msg });
    try dir.writeFile(io, .{ .sub_path = "sig.bin", .data = &sigb });

    const exe = try buildAwslc(init, abs);

    // Interop before timing: AWS-LC verifies ours (inside `interop`), we verify
    // AWS-LC's signature, and the ECDH secrets are equal.
    try bench.foreignOnce(arena, io, bench_name, exe, abs, "interop");
    const theirs_sig = try dir.readFileAlloc(io, "awslc_sig.bin", arena, .limited(1 << 12));
    if (theirs_sig.len != 2 * F) {
        std.debug.print("{s}: FAILED -- AWS-LC's signature has {d} bytes\n", .{ bench_name, theirs_sig.len });
        return 1;
    }
    E.Signature.fromBytes(theirs_sig[0 .. 2 * F].*).verify(msg, ctx.kp.public_key) catch {
        std.debug.print("{s}: FAILED -- AWS-LC's signature does not verify here\n", .{bench_name});
        return 1;
    };
    const theirs_z = try dir.readFileAlloc(io, "awslc_z.bin", arena, .limited(1 << 12));
    var z: [F]u8 = undefined;
    try p521.ecdhInto(&z, &ctx.kp.secret_key.bytes, &ctx.peer);
    if (!std.mem.eql(u8, theirs_z, &z)) {
        std.debug.print("{s}: FAILED -- the ECDH secret differs from AWS-LC's\n", .{bench_name});
        return 1;
    }
    std.debug.print("{s}: interop OK (signature both ways, ECDH secret)\n", .{bench_name});

    var ws: std.ArrayList(Work) = .empty;
    for (std.enums.values(Op)) |op| try ws.append(arena, .{ .name = @tagName(op), .op = op, .ref = @tagName(op) });

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{exe}, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, ws.items, w);
    try w.print("AWS-LC: {s}\nworst ours/AWS-LC = {d:.3} (best {d:.3})\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref });
    if (filters.len == 0)
        try w.print("card: fastest {d:.2}× AWS-LC (worst row; best {d:.2}×) (measured <today>)\n", .{ s.worst_ref, s.best_ref });
    try w.flush();
    return 0;
}
