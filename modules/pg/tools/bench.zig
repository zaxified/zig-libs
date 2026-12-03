// SPDX-License-Identifier: MIT

//! Comparative benchmark: `pg` against libpq of the pinned release (the
//! reference), the program behind the `**Performance:**` line of the
//! maturity card (CONVENTIONS.md §9, kept instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-pg` runs it (always
//! ReleaseFast). Run from the repository root. Arguments filter workloads.
//!
//! What it measures: the CLIENT's work per operation against one PostgreSQL
//! server of the pinned image. Both sides talk to the same server over
//! 127.0.0.1 and are compared by user-mode cycles of the client's own
//! thread, so the server's work and the round trips, the same for both,
//! stay out of the ratio. The workloads are `bench_work.zig`'s: a point
//! SELECT, 10k and 100k rows collected and streamed, COPY out and in, a
//! pipeline of 10k INSERTs, a connection with SCRAM over TLS (verify-full).
//! Each side reports the value bytes (rows, COPY), the results (pipeline)
//! or 1 (connect) per operation, and the counts must agree.
//!
//! The libpq side: `tools/libpq_bench.zig`, built here for glibc and run
//! inside the image's container (`--network host`, the work directory at
//! /w), where it `dlopen`s the image's `libpq.so.5` and times itself with
//! the same `benchkit.timeIt`. Its cycles come from the same counter, which
//! podman's default seccomp profile refuses (`perf_event_open`): that
//! container runs with `seccomp=unconfined` (rootless, a local program),
//! and with `--cgroups=disabled`, so it stays in this program's cgroup and
//! CPU affinity: pinned or shielded, both clients run on the same CPUs
//! (`taskset -c N` around the program pins them; the server is elsewhere).
//!
//! Needs `podman` (rootless) and the image `tools/interop.zig` names (pulled
//! by `zig build interop-pg`), and `zig` on PATH (or `ZIG=<path>`).
//! BENCH_ROUNDS (default 3) rounds, alternating the sides per workload.

const std = @import("std");
const bench = @import("benchkit");
const pg = @import("pg");
const work = @import("bench_work.zig");

const bench_name = "bench-pg";
const work_dir = ".zig-cache/bench-pg";
const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";
const certs_dir = "modules/pg/src/testdata/tls";

const Ctx = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    op: work.Op,
    c: *pg.conn.Conn,
    point: pg.conn.Statement,
    rows: pg.conn.Statement,
    ins: pg.conn.Statement,
    copy: work.CopyData,
    conninfo_tls: []const u8,
    env: pg.config.Environment,
};

fn valueBytes(row: pg.conn.Row) u64 {
    var n: u64 = 0;
    for (row.values) |v| if (v) |s| {
        std.mem.doNotOptimizeAway(s);
        n += s.len;
    };
    return n;
}

fn once(ctx: *Ctx) u64 {
    return onceOr(ctx) catch |e| {
        std.debug.print("{s}: {t} failed: {t}\n", .{ bench_name, ctx.op, e });
        if (ctx.c.serverError()) |se| std.debug.print("  server: {s}\n", .{se.messageText()});
        std.process.exit(1);
    };
}

fn onceOr(ctx: *Ctx) !u64 {
    const c = ctx.c;
    switch (ctx.op) {
        .point_select => {
            var rows = try ctx.point.query(.{ .values = &.{work.point_id} });
            defer rows.deinit();
            var n: u64 = 0;
            while (try rows.next()) |row| n += valueBytes(row);
            return n;
        },
        .rows_10k_collect, .rows_100k_collect => {
            var rows = try ctx.rows.query(.{ .values = &.{ctx.op.rowCount()} });
            defer rows.deinit();
            var res = try rows.collect(ctx.gpa);
            defer res.deinit();
            var n: u64 = 0;
            for (0..res.ntuples) |i| for (0..res.fields.len) |j| if (res.value(i, j)) |s| {
                std.mem.doNotOptimizeAway(s);
                n += s.len;
            };
            return n;
        },
        .rows_10k_stream, .rows_100k_stream => {
            var rows = try ctx.rows.query(.{ .values = &.{ctx.op.rowCount()} });
            defer rows.deinit();
            var n: u64 = 0;
            while (try rows.next()) |row| n += valueBytes(row);
            return n;
        },
        .copy_out_100k => {
            var co = try c.copyOut(work.copy_out_sql, .{});
            defer co.deinit();
            var n: u64 = 0;
            while (try co.next()) |b| n += b.len;
            _ = try co.finish();
            return n;
        },
        .copy_in_100k => {
            var ci = try c.copyIn(work.copy_in_sql, .{});
            defer ci.deinit();
            const w = ci.writer();
            var n: u64 = 0;
            for (0..work.copy_rows) |i| {
                const line = ctx.copy.line(i);
                try w.writeAll(line);
                n += line.len;
            }
            _ = try ci.finish();
            return n;
        },
        .pipeline_insert_10k => {
            var b = try c.batch(.{});
            defer b.deinit();
            for (0..work.pipeline_n) |_| try b.queryStatement(&ctx.ins, .{ .values = &.{ work.insert_values[0], work.insert_values[1] } });
            try b.sync();
            var n: u64 = 0;
            while (try b.next()) |item| switch (item) {
                .complete => n += 1,
                .sync => {},
                else => return error.UnexpectedItem,
            };
            return n;
        },
        .connect_scram_tls => {
            var cfg = try pg.Config.fromConninfo(ctx.gpa, ctx.conninfo_tls, ctx.env, null);
            defer cfg.deinit();
            const c2 = try pg.conn.connect(ctx.gpa, ctx.io, &cfg, null);
            c2.close();
            return 1;
        },
    }
}

/// Files of the host, read as libpq reads them (`sslrootcert`); no
/// environment variables.
const HostEnv = struct {
    io: std.Io,

    fn getenv(_: ?*anyopaque, _: []const u8) ?[]const u8 {
        return null;
    }

    fn readFile(ctx: ?*anyopaque, gpa: std.mem.Allocator, path: []const u8) pg.config.ReadFileError!?[]u8 {
        const e: *const HostEnv = @ptrCast(@alignCast(ctx.?));
        return std.Io.Dir.cwd().readFileAlloc(e.io, path, gpa, .limited(1 << 20)) catch |err| switch (err) {
            error.FileNotFound => null,
            error.OutOfMemory => error.OutOfMemory,
            else => error.ReadFailed,
        };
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
    const zig = init.environ_map.get("ZIG") orelse "zig";

    if (run(arena, io, &.{ "podman", "image", "exists", image })) |_| {} else |_| {
        std.debug.print("{s}: the image is missing; `zig build interop-pg` pulls it\n", .{bench_name});
        return 1;
    }

    // The libpq side, for glibc.
    std.debug.print("{s}: building the libpq side ...\n", .{bench_name});
    const libpq_exe = try arena.print("{s}/libpq_bench", .{abs});
    _ = try run(arena, io, &.{
        zig,                     "build-exe",     "-lc",                                      "-target",                                       "native-linux-gnu.2.36",
        "-OReleaseFast",         "--dep",         "benchkit",                                 "-Mroot=modules/pg/tools/libpq_bench.zig",       "-target",
        "native-linux-gnu.2.36", "-OReleaseFast", "-Mbenchkit=modules/benchkit/src/root.zig", try arena.print("-femit-bin={s}", .{libpq_exe}), "--cache-dir",
        ".zig-cache",
    });
    const side = try arena.print("{s}/libpq_side.sh", .{abs});
    try dir.writeFile(io, .{ .sub_path = "libpq_side.sh", .data = "#!/bin/sh\nexec podman run --rm --network host --security-opt label=disable --security-opt seccomp=unconfined --cgroups=disabled -v \"$1\":/w --entrypoint /w/libpq_bench " ++ image ++ " /w \"$2\"\n" });
    _ = try run(arena, io, &.{ "chmod", "+x", side });

    // The server: SCRAM for every TCP connection, TLS with the fixture
    // certificate (CN localhost), durability off (the server's work is not
    // what is measured).
    const port = try freePort(io);
    const certs_abs = try cwd.realPathFileAlloc(io, certs_dir, arena);
    const start = try arena.print("mkdir -p /tmp/certs && cp /certs/server.pem /certs/server.key /tmp/certs/ && " ++
        "chown -R postgres:postgres /tmp/certs && chmod 600 /tmp/certs/server.key && " ++
        "exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/certs/server.pem -c ssl_key_file=/tmp/certs/server.key " ++
        "-c listen_addresses=127.0.0.1 -c port={d} -c fsync=off -c synchronous_commit=off -c full_page_writes=off", .{port});
    const raw_id = try run(arena, io, &.{
        "podman", "run",                                     "-d",  "--rm",                                           "--network", "host",                                         "-e",           "POSTGRES_PASSWORD=" ++ work.scram_password,
        "-e",     "POSTGRES_HOST_AUTH_METHOD=scram-sha-256", "-e",  "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256", "-v",        try arena.print("{s}:/certs:ro", .{certs_abs}), "--entrypoint", "sh",
        image,    "-c",                                      start,
    });
    const id = std.mem.trim(u8, raw_id, " \n");
    defer _ = run(arena, io, &.{ "podman", "rm", "-f", "-t", "0", id }) catch {};

    const ci = try arena.print("host=127.0.0.1 port={d} user=postgres password={s} dbname=postgres sslmode=disable gssencmode=disable", .{ port, work.scram_password });
    const ci_tls = try arena.print("host=localhost hostaddr=127.0.0.1 port={d} user=postgres password={s} dbname=postgres sslmode=verify-full sslrootcert={{R}}/ca.pem gssencmode=disable", .{ port, work.scram_password });
    try dir.writeFile(io, .{ .sub_path = work.conninfo_file, .data = ci });
    try dir.writeFile(io, .{ .sub_path = work.conninfo_tls_file, .data = ci_tls });
    try dir.writeFile(io, .{ .sub_path = "ca.pem", .data = try cwd.readFileAlloc(io, certs_dir ++ "/ca.pem", arena, .limited(1 << 20)) });

    var host_env: HostEnv = .{ .io = io };
    const env: pg.config.Environment = .{ .ctx = &host_env, .getenvFn = HostEnv.getenv, .readFileFn = HostEnv.readFile, .default_socket_dir = "" };
    var cfg = try pg.Config.fromConninfo(gpa, ci, env, null);
    defer cfg.deinit();
    // initdb and a temporary socket-only server run first.
    const c = for (0..300) |_| {
        if (pg.conn.connect(gpa, io, &cfg, null)) |c| break c else |_| {}
        try io.sleep(.fromMilliseconds(200), .awake);
    } else {
        std.debug.print("{s}: the server did not come up\n", .{bench_name});
        return 1;
    };
    defer c.close();
    for (work.table_setup ++ work.session_setup) |sql| _ = try c.exec(sql, .{});

    var ctx: Ctx = .{
        .gpa = gpa,
        .io = io,
        .op = .point_select,
        .c = c,
        .point = try c.prepare(work.point_sql, .{}),
        .rows = try c.prepare(work.rows_sql, .{}),
        .ins = try c.prepare(work.insert_sql, .{}),
        .copy = try work.CopyData.init(arena),
        .conninfo_tls = try work.withRoot(arena, ci_tls, abs),
        .env = env,
    };

    const Work = bench.Work(work.Op);
    var ws: std.ArrayList(Work) = .empty;
    inline for (comptime std.meta.fieldNames(work.Op)) |name| {
        try ws.append(arena, .{ .name = name, .op = @field(work.Op, name), .ref = name });
    }

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{side}, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, ws.items, w);
    try w.print("reference: {s}\nworst ours/libpq = {d:.3} (best {d:.3})\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref });
    if (filters.len == 0)
        try w.print("card: **Performance:** ref {d:.2}–{d:.2}× libpq <version> · fastest ? (measured <today>)\n", .{ s.best_ref, s.worst_ref });
    try w.flush();
    return 0;
}
