// SPDX-License-Identifier: MIT

//! What a caller does with `pgpool`: a pool warmed at start (no database, no
//! start); several tasks each borrowing a connection for a query and giving
//! it back; `exec` and `query` on the pool itself; a borrower that leaves a
//! transaction open, whose connection is rolled back before anyone else gets
//! it; a backend the server ends; `reset`; the pool's counters; and a pool
//! whose server is down, which is still made and says why its acquires fail.
//!
//!   zig build run-example-pgpool -- "host=localhost user=postgres dbname=postgres"
//!
//! With no connection string only the server-down part runs (against an
//! in-memory dialer that refuses every connect), so the collection's example
//! build runs no network.

const std = @import("std");
const pg = @import("pg");
const pgpool = @import("pgpool");

fn worker(pool: *pgpool.Pool, n: u32, total: *std.atomic.Value(u64)) anyerror!void {
    var i: u32 = 0;
    while (i < n) : (i += 1) {
        const c = try pool.acquire(.{ .timeout = .fromSeconds(5) });
        defer c.release();
        var rows = try c.conn.query("SELECT $1::int * 2", .{ .values = &.{"21"} });
        defer rows.deinit();
        while (try rows.next()) |row| _ = total.fetchAdd(try std.fmt.parseInt(u64, row.get(0).?, 10), .monotonic);
    }
}

/// A dialer for a server that is down: every address refuses.
fn refuse(_: ?*anyopaque, _: std.Io, _: pg.conn.DialTarget, _: []u8, _: []u8) pg.conn.DialError!pg.conn.Transport {
    return error.ConnectFailed;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &stdout.interface;
    defer out.flush() catch {};

    // The server is down: the pool is made all the same; an acquire gets the
    // connect's error, and the pool keeps the diagnostic.
    {
        const cfg: pg.Config = .{ .hosts = &.{.{ .hostaddr = "127.0.0.1" }}, .user = "app", .tls = .{ .mode = .disable }, .dial = .{ .dial = refuse } };
        const pool = try pgpool.init(gpa, io, &cfg, .{ .max_size = 2 });
        defer pool.deinit();
        if (pool.acquire(.{})) |c| c.release() else |e| {
            const f = pgpool.lastConnectFailure(pool).?;
            try out.print("server down: acquire failed with {t}; {d} attempt(s), the first {t}\n", .{ e, f.diagnostic.attemptList().len, f.diagnostic.attemptList()[0].outcome });
        }
        const s = pool.stats();
        try out.print("  open {d}, connect failures {d}\n", .{ s.total, s.connect_failures });
    }

    if (args.len < 2) {
        try out.writeAll("usage: example-pgpool \"<connection string>\" (for the live part)\n");
        return;
    }

    var cfg = try pg.Config.fromConninfo(gpa, args[1], .none, null);
    defer cfg.deinit();
    // Rolled back on release instead of closed (pgxpool closes it).
    // A connection idle 100 ms or more is pinged before it is handed out.
    const pool = try pgpool.init(gpa, io, &cfg, .{ .max_size = 3, .min_size = 1, .on_release = .rollback, .ping_after_idle = .fromMilliseconds(100) });
    defer pool.deinit();
    // min_size now, or the error: a service refuses to start without its database.
    try pool.warm();
    try out.print("warmed: {d} open\n", .{pool.stats().total});

    // Keeps min_size (and the idle and lifetime limits) in the background.
    var maintenance = try io.concurrent(pgpool.Pool.run, .{ pool, .fromSeconds(30) });
    defer {
        pool.close();
        maintenance.await(io) catch {};
    }

    // Eight tasks over three connections.
    var total: std.atomic.Value(u64) = .init(0);
    var tasks: [8]std.Io.Future(anyerror!void) = undefined;
    for (&tasks) |*t| t.* = try io.concurrent(worker, .{ pool, 25, &total });
    for (&tasks) |*t| try t.await(io);
    try out.print("8 tasks x 25 queries: sum {d}\n", .{total.load(.monotonic)});

    // On the pool itself: a command, and rows that hold their connection.
    {
        const done = try pgpool.exec(pool, "SET application_name = 'pgpool-example'", .{}, .{});
        try out.print("exec: {s}\n", .{done.tag()});
        var rows = try pgpool.query(pool, "SELECT generate_series(1, 3)", .{}, .{});
        defer rows.deinit();
        var n: u32 = 0;
        while (try rows.next()) |_| n += 1;
        try out.print("query: {d} rows\n", .{n});
    }

    // A transaction left open: rolled back before the connection is reused.
    {
        const c = try pool.acquire(.{});
        _ = try c.conn.exec("BEGIN", .{});
        try out.print("borrower leaves: {t}\n", .{c.conn.transactionStatus()});
        c.release();
        const d = try pool.acquire(.{});
        defer d.release();
        try out.print("next borrower gets: {t}\n", .{d.conn.transactionStatus()});
    }

    // The server ends an idle connection (a restart, an administrator, a
    // proxy): the ping on acquire finds it dead, and the next one is used.
    {
        const a = try pool.acquire(.{});
        const b = try pool.acquire(.{});
        const victim = a.conn.backend_pid.?;
        var sql_buf: [64]u8 = undefined;
        _ = try b.conn.exec(try std.fmt.bufPrint(&sql_buf, "SELECT pg_terminate_backend({d})", .{victim}), .{});
        b.release();
        a.release(); // on top: taken first
        try io.sleep(.fromMilliseconds(150), .awake);
        const c = try pool.acquire(.{});
        defer c.release();
        _ = try c.conn.exec("SELECT 1", .{});
        try out.print("server ended backend {d}: acquire pinged it dead ({d} closed) and handed out backend {d}\n", .{ victim, pool.stats().closed_ping, c.conn.backend_pid.? });
    }

    // Every connection suspect (a failover, a password change): idle ones
    // closed now, borrowed ones when they come back.
    pool.reset();
    try out.print("reset: {d} closed, {d} open\n", .{ pool.stats().closed_reset, pool.stats().total });

    const s = pool.stats();
    try out.print("open {d} (idle {d}), acquired {d}, waited {d} ({d} ms in all), created {d}\n", .{ s.total, s.idle, s.acquired, s.waited, s.wait_ns / std.time.ns_per_ms, s.created });
}
