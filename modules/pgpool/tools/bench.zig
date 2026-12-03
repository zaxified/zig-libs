// SPDX-License-Identifier: MIT

//! Comparative benchmark: `pgpool` against jackc/pgx v5 `pgxpool` (Go), the
//! reference on the card's Scope line, the program behind the
//! `**Performance:**` line of the maturity card (CONVENTIONS.md §9, kept
//! instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-pgpool` runs it (always
//! ReleaseFast). Run from the repository root. Arguments filter workloads.
//! Needs `podman` (rootless) and the image `modules/pg/tools/interop.zig`
//! names (pulled by `zig build interop-pg`), and go 1.26 with
//! github.com/jackc/pgx/v5 v5.11.0 and its dependencies in the module cache
//! (pinned by `tools/go_bench/go.mod`/`go.sum`; `GOPROXY=off`).
//!
//! Both sides make a pool of 4 connections to the same server (the pinned
//! image, trust authentication, 127.0.0.1), connect all four before the
//! timing, and run:
//!   acquire_release  one task: acquire and release an idle connection
//!   contended        8 tasks, 500 acquires and releases each, over the 4
//!                    connections (waiters, hand-offs); one operation is
//!                    the whole run, 4000 loans
//!   exec             one task: `SELECT $1::int4` through the pool
//!                    (`pgpool.exec`, `Pool.Exec`), a server round trip
//! Each side's defaults otherwise: a ping only after 1 s idle (both), the
//! release check of the transaction status (both). Tasks are `io.concurrent`
//! on `std.Io.Threaded` here and goroutines there: `contended` measures the
//! pool together with its runtime's wake-ups, which is what a user gets.
//! `exec` also carries each driver's protocol: pgx prepares the statement
//! once per connection and caches it; `pg` sends an unnamed Parse with every
//! call (one round trip either way).
//!
//! Ratios by wall time (the Go side has no cycle counter). Measure inside a
//! CPU shield with the same CPUs for both sides (`taskset -c 3,7 …`: Go's
//! GOMAXPROCS follows the affinity); the server runs in its own container
//! outside the shield. BENCH_ROUNDS (default 3) rounds, alternating the sides
//! per workload.

const std = @import("std");
const bench = @import("benchkit");
const pg = @import("pg");
const pgpool = @import("pgpool");

const bench_name = "bench-pgpool";
const work_dir = ".zig-cache/bench-pgpool";
const go_dir = "modules/pgpool/tools/go_bench";
const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";

const pool_size = 4;
const workers = 8;
const per_task = 500;

const Op = enum { acquire_release, contended, exec };

const Ctx = struct {
    io: std.Io,
    op: Op,
    pool: *pgpool.Pool,
};

fn fail(what: []const u8, e: anyerror) noreturn {
    std.debug.panic("{s}: {s}: {t}", .{ bench_name, what, e });
}

fn loans(p: *pgpool.Pool) void {
    for (0..per_task) |_| {
        const c = p.acquire(.{}) catch |e| fail("acquire", e);
        c.release();
    }
}

fn once(ctx: *Ctx) u64 {
    switch (ctx.op) {
        .acquire_release => {
            const c = ctx.pool.acquire(.{}) catch |e| fail("acquire", e);
            c.release();
            return 1;
        },
        .contended => {
            var fs: [workers]std.Io.Future(void) = undefined;
            for (&fs) |*f| f.* = ctx.io.concurrent(loans, .{ctx.pool}) catch |e| fail("concurrent", e);
            for (&fs) |*f| f.await(ctx.io);
            return workers * per_task;
        },
        .exec => {
            _ = pgpool.exec(ctx.pool, "SELECT $1::int4", .{ .values = &.{"1"} }, .{}) catch |e| fail("exec", e);
            return 1;
        },
    }
}

/// No environment variables, no files: the connection string says it all.
const NoEnv = struct {
    fn getenv(_: ?*anyopaque, _: []const u8) ?[]const u8 {
        return null;
    }
    fn readFile(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8) pg.config.ReadFileError!?[]u8 {
        return null;
    }
};

fn run(a: std.mem.Allocator, io: std.Io, argv: []const []const u8) ![]u8 {
    const res = try std.process.run(a, io, .{ .argv = argv, .stdout_limit = .limited(1 << 20), .stderr_limit = .limited(1 << 20) });
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}: {s} failed:\n{s}\n", .{ bench_name, argv[0], res.stderr });
        return error.CommandFailed;
    }
    return res.stdout;
}

fn freePort(io: std.Io) !u16 {
    const ip = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var l = try ip.listen(io, .{ .reuse_address = true });
    defer l.deinit(io);
    return l.socket.address.getPort();
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const gpa = std.heap.smp_allocator;
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    if (run(arena, io, &.{ "podman", "image", "exists", image })) |_| {} else |_| {
        std.debug.print("{s}: the image is missing; `zig build interop-pg` pulls it\n", .{bench_name});
        return 1;
    }
    const exe = try bench.goBuild(arena, io, bench_name, init.environ_map, .{ .exe = "go", .dir = go_dir, .abs = abs });

    // The server: trust authentication (connecting is not what is
    // measured), durability off.
    const port = try freePort(io);
    const raw_id = try run(arena, io, &.{
        "podman", "run",                             "-d",  "--rm",      "--network", "host",
        "-e",     "POSTGRES_HOST_AUTH_METHOD=trust", image, "postgres",  "-c",        try arena.print("port={d}", .{port}),
        "-c",     "listen_addresses=127.0.0.1",      "-c",  "fsync=off", "-c",        "synchronous_commit=off",
    });
    const id = std.mem.trim(u8, raw_id, " \n");
    defer _ = run(arena, io, &.{ "podman", "rm", "-f", "-t", "0", id }) catch {};

    const ci = try arena.print("host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable gssencmode=disable", .{port});
    // pgx takes a parameter it does not know as a server setting: no
    // `gssencmode` for it (it has no GSS encryption to turn off).
    try dir.writeFile(io, .{ .sub_path = "conninfo", .data = try arena.print("host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable", .{port}) });
    const env: pg.config.Environment = .{ .ctx = null, .getenvFn = NoEnv.getenv, .readFileFn = NoEnv.readFile, .default_socket_dir = "" };
    var cfg = try pg.Config.fromConninfo(gpa, ci, env, null);
    defer cfg.deinit();
    // initdb and a temporary socket-only server run first.
    for (0..300) |_| {
        if (pg.conn.connect(gpa, io, &cfg, null)) |c| {
            c.close();
            break;
        } else |_| {}
        try io.sleep(.fromMilliseconds(200), .awake);
    } else {
        std.debug.print("{s}: the server did not come up\n", .{bench_name});
        return 1;
    }

    const pool = try pgpool.init(gpa, io, &cfg, .{ .max_size = pool_size });
    defer pool.deinit();
    // All four connected and idle before the timing.
    var held: [pool_size]*pgpool.Pooled = undefined;
    for (&held) |*h| h.* = try pool.acquire(.{});
    for (held) |h| h.release();

    var ctx: Ctx = .{ .io = io, .op = .acquire_release, .pool = pool };
    const W = bench.Work(Op);
    var ws: [@typeInfo(Op).@"enum".field_names.len]W = undefined;
    inline for (@typeInfo(Op).@"enum".field_names, 0..) |name, i| ws[i] = .{ .name = name, .op = @field(Op, name), .ref = name, .wall_only = true };

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{exe}, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, &ws, w);
    const st = pool.stats();
    try w.print("pool: {d} connects, {d} closed (lifetime {d}, idle {d}, ping {d}, release {d}), {d} waited\n", .{ st.created, st.closed_lifetime + st.closed_idle + st.closed_ping + st.closed_release, st.closed_lifetime, st.closed_idle, st.closed_ping, st.closed_release, st.waited });
    try w.print("reference: {s}\nworst ours/pgxpool = {d:.3} (best {d:.3})\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref });
    if (filters.len == 0)
        try w.print("card: **Performance:** ref {d:.2}–{d:.2}× pgx v5.11.0 pgxpool (Go 1.26.8) · fastest ? (measured <today>)\n", .{ s.best_ref, s.worst_ref });
    try w.flush();
    return 0;
}
