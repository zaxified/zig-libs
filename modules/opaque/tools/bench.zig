// SPDX-License-Identifier: MIT

//! Comparative benchmark: `opaque` against facebook/opaque-ke 4.0.1 (Rust; the
//! reference of the maturity card's Scope line), the program behind the
//! `**Performance:**` line (CONVENTIONS.md §9, kept instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-opaque` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs `cargo` and the
//! crates of `tools/rust_bench/Cargo.toml` in the cargo registry: nothing is
//! downloaded (`--offline`). On a first run the lockfile does not exist yet:
//! fetch it once WITH a network and review the crates before building (the
//! collection's rule for foreign code, SURVEY-PLAYBOOK.md):
//!   (cd modules/opaque/tools/rust_bench && cargo generate-lockfile && cargo fetch --locked)
//! Run from the repository root.
//!
//! Configuration: ristretto255-SHA512 / 3DH, the Identity KSF on both sides (a
//! real KSF would measure Argon2id, not the protocol). Workloads, each one a
//! whole role-side step of the protocol with the same inputs on both sides:
//!   register     the three registration steps (client request, server
//!                response, client finalize), password 16 bytes
//!   login        KE1, KE2, KE3 and the server's final check for a registered
//!                user: both parties, four calls
//!   login_server the server's KE2 step alone (generateKE2 /
//!                ServerLogin::start), the one a server runs per login attempt
//! Output counts (wire bytes produced, 288 / 480 / 320) must match between the
//! sides, which is also the coarse interop check the bench makes. The Rust
//! side draws its randomness from an OS-seeded CSPRNG inside the timed region
//! (it has no way not to); ours takes pre-drawn bytes, so the ratio slightly
//! flatters us by one ChaCha draw per random value: the workloads are
//! ~100 us each, the draw ~0.1 us.
//!
//! Method (`benchkit`): each side doubles its batch until it takes over
//! 100 ms and keeps the best of five; per workload the sides alternate for
//! `BENCH_ROUNDS` (default 3) rounds. `fastest` is not measured: the field's
//! fastest implementation is not known to be other than opaque-ke.

const std = @import("std");
const bench = @import("benchkit");
const Work = bench.Work(Op);
const opq = @import("opaque");

const bench_name = "bench-opaque";
const work_dir = ".zig-cache/bench-opaque";
const rust_manifest = "modules/opaque/tools/rust_bench/Cargo.toml";
const rust_target = ".zig-cache/opaque-rust-bench";

const Op = enum { register, login, login_server };

const password = "correct horse b"; // 14 bytes
const credential_identifier = "bench-user";

const Ctx = struct {
    op: Op = .register,
    server: opq.AkeKeyPair,
    oprf_seed: [opq.Nh]u8,
    blind: [opq.Ns]u8,
    login_blind: [opq.Ns]u8,
    record: opq.RegistrationRecord,
    ke1: opq.KE1,
};

fn fill(buf: []u8, tag: u8) void {
    for (buf, 0..) |*b, i| b.* = @truncate(i *% 131 +% tag);
}

fn blindFrom(tag: u8) [opq.Ns]u8 {
    var wide: [opq.Ristretto255Sha512.wide_length]u8 = undefined;
    fill(&wide, tag);
    var out: [opq.Ns]u8 = undefined;
    opq.scalarFromWideBytes(&wide, &out);
    return out;
}

fn registerOnce(x: *const Ctx, out: *opq.FinalizeRegistrationResult) !u64 {
    const req = try opq.createRegistrationRequest(password, &x.blind);
    const resp = try opq.createRegistrationResponse(req, x.server.public_key, credential_identifier, &x.oprf_seed);
    try opq.finalizeRegistrationRequest(password, &x.blind, resp, .{}, @splat(0x42), .identity, out);
    return req.toBytes().len + resp.toBytes().len + out.record.toBytes().len;
}

fn once(x: *Ctx) u64 {
    switch (x.op) {
        .register => {
            var out: opq.FinalizeRegistrationResult = undefined;
            return registerOnce(x, &out) catch unreachable;
        },
        .login => {
            var k1: opq.GenerateKE1Result = undefined;
            opq.generateKE1(password, &x.login_blind, @splat(0x51), &@as([opq.Nseed]u8, @splat(0x52)), &k1) catch unreachable;
            var k2: opq.GenerateKE2Result = undefined;
            opq.generateKE2(&x.server.private_key, x.server.public_key, x.record, credential_identifier, &x.oprf_seed, k1.ke1, .{}, "bench", @splat(0x53), @splat(0x54), &@as([opq.Nseed]u8, @splat(0x55)), &k2) catch unreachable;
            var k3: opq.GenerateKE3Result = undefined;
            opq.generateKE3(&k1.state, .{}, "bench", k2.ke2, .identity, &k3) catch unreachable;
            var sk: [opq.Nx]u8 = undefined;
            opq.serverFinish(&k2.state, k3.ke3, &sk) catch unreachable;
            return k1.ke1.toBytes().len + k2.ke2.toBytes().len + k3.ke3.toBytes().len;
        },
        .login_server => {
            var k2: opq.GenerateKE2Result = undefined;
            opq.generateKE2(&x.server.private_key, x.server.public_key, x.record, credential_identifier, &x.oprf_seed, x.ke1, .{}, "bench", @splat(0x53), @splat(0x54), &@as([opq.Nseed]u8, @splat(0x55)), &k2) catch unreachable;
            return k2.ke2.toBytes().len;
        },
    }
}

/// `cargo build --release --locked --offline` of `tools/rust_bench`, for the
/// host CPU like our side.
fn buildRust(arena: std.mem.Allocator, io: std.Io, environ: *const std.process.Environ.Map) ![]const u8 {
    var env = try environ.clone(arena);
    try env.put("RUSTFLAGS", "-C target-cpu=native");
    std.debug.print("{s}: building the Rust side ...\n", .{bench_name});
    const res = std.process.run(arena, io, .{
        .argv = &.{ "cargo", "build", "--release", "--locked", "--offline", "--quiet", "--manifest-path", rust_manifest, "--target-dir", rust_target },
        .environ_map = &env,
    }) catch |e| {
        std.debug.print("{s}: could not run cargo ({t}); the reference is opaque-ke 4.0.1\n", .{ bench_name, e });
        return error.RustBuildFailed;
    };
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}: cargo build failed:\n{s}\n", .{ bench_name, res.stderr });
        return error.RustBuildFailed;
    }
    return try arena.print("{s}/release/opaque_bench", .{rust_target});
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    var ctx: Ctx = undefined;
    ctx.op = .register;
    var seed: [opq.Nseed]u8 = undefined;
    fill(&seed, 0x11);
    try opq.deriveAkeKeyPair(&seed, &ctx.server);
    fill(&ctx.oprf_seed, 0x21);
    ctx.blind = blindFrom(0x31);
    ctx.login_blind = blindFrom(0x32);
    var fin: opq.FinalizeRegistrationResult = undefined;
    const reg_bytes = try registerOnce(&ctx, &fin);
    ctx.record = fin.record;
    var k1: opq.GenerateKE1Result = undefined;
    try opq.generateKE1(password, &ctx.login_blind, @splat(0x51), &@as([opq.Nseed]u8, @splat(0x52)), &k1);
    ctx.ke1 = k1.ke1;
    std.debug.print("{s}: ours: registration {d} B, KE1 {d} B, KE2 {d} B, KE3 {d} B\n", .{ bench_name, reg_bytes, opq.KE1.encoded_length, opq.KE2.encoded_length, opq.KE3.encoded_length });

    // BENCH_OURS_ONLY=1: our side alone (no cargo, no ratio): a check that the
    // workloads run, and the absolute numbers to compare with the reference's.
    if (init.environ_map.get("BENCH_OURS_ONLY") != null) {
        const cyc: bench.Cycles = .open();
        defer cyc.close();
        inline for (.{ Op.register, Op.login, Op.login_server }) |op| {
            ctx.op = op;
            const row = bench.timeIt(io, cyc, once, .{&ctx}, false);
            std.debug.print("{s}\t{d:.0} ns/op\t{d:.0} cycles/op\tcount {d}\n", .{ @tagName(op), row.ns, row.cycles, row.count });
        }
        return 0;
    }

    const rs_exe = try buildRust(arena, io, init.environ_map);
    const ws = [_]Work{
        .{ .name = "register", .op = .register, .ref = "register" },
        .{ .name = "login", .op = .login, .ref = "login" },
        .{ .name = "login_server", .op = .login_server, .ref = "login_server" },
    };
    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const s = try bench.drive(io, arena, .{
        .name = bench_name,
        .exes = &.{rs_exe},
        .abs = abs,
        .filters = filters,
        .rounds = rounds,
    }, &ctx, once, &ws, w);
    try w.print("reference: {s}\n", .{s.banner});
    try w.print("worst ref ratio (ours/opaque-ke): {d:.3}; fastest: not measured\n", .{s.worst_ref});
    try w.flush();
    return 0;
}
