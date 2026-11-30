// SPDX-License-Identifier: MIT

//! What a caller does with `pg` to query PostgreSQL: parse a connection
//! string, complete it the way libpq does (here with no environment: the
//! caller passes everything), connect, run a parameterised query and read
//! its rows, show a server error's text, LISTEN and wait for a NOTIFY with a
//! bound, then a short pipeline.
//!
//!   zig build example-pg -- "host=localhost user=postgres dbname=postgres"
//!
//! With no connection string it prints the usage and exits 0 (the
//! collection's example build runs no network).

const std = @import("std");
const pg = @import("pg");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &stdout.interface;
    defer out.flush() catch {};

    if (args.len < 2) {
        try out.writeAll("usage: example-pg \"<connection string>\"\n");
        return;
    }

    // The connection string, then the effective options. `Environment.none`:
    // no PG* variables, no files, no home directory — a library consumer
    // hands everything over itself.
    var parsed = try pg.conninfo.parse(gpa, args[1]);
    defer parsed.deinit();
    var resolved = try pg.config.resolve(gpa, &parsed, .none, null);
    defer resolved.deinit();

    var diag: pg.conn.Diagnostic = .{};
    const c = pg.conn.connect(gpa, io, &resolved, .{}, &diag) catch |e| {
        try out.print("connect failed: {t} ({s})\n", .{ e, diag.message() });
        return;
    };
    defer c.close();
    try out.print("connected (TLS: {}), server {s}\n", .{ c.sslInUse(), c.parameter("server_version") orelse "?" });

    // A parameterised query: values as text, NULL as null; rows as the
    // server's bytes (typed decoding is the caller's).
    {
        var r = try c.execParams("SELECT n, n * $1::int FROM generate_series(1, 3) AS n", .{ .values = &.{"10"} });
        defer r.deinit();
        if (r.status == .tuples_ok) {
            for (0..r.ntuples) |row| try out.print("{s} -> {s}\n", .{ r.value(row, 0).?, r.value(row, 1).? });
        }
    }

    // A server error is a result, with libpq's text (cursor included).
    {
        var r = try c.pqExec("SELECT 1 FRM nowhere");
        defer r.deinit();
        if (r.status == .fatal_error) try out.print("SQLSTATE {s}:\n{s}", .{ r.errorField('C') orelse "?", r.error_message });
    }

    // LISTEN, a NOTIFY to ourselves, and a bounded wait for it.
    {
        var listen = try c.pqExec("LISTEN example_channel; NOTIFY example_channel, 'hello'");
        listen.deinit();
        if (try c.waitNotification(.fromSeconds(1))) |n0| {
            var n = n0;
            defer n.deinit(gpa);
            try out.print("NOTIFY {s}: {s}\n", .{ n.channel, n.payload });
        }
    }

    // A pipeline: two queries and a sync point in one round trip.
    try c.enterPipelineMode();
    try c.sendQueryParams("SELECT 'first'", .{});
    try c.sendQueryParams("SELECT 'second'", .{});
    try c.pipelineSync();
    while (true) {
        var r = (try c.getResult()) orelse continue; // null ends each query
        defer r.deinit();
        if (r.status == .pipeline_sync) break;
        if (r.status == .tuples_ok) try out.print("pipelined: {s}\n", .{r.value(0, 0).?});
    }
    try c.exitPipelineMode();
}
