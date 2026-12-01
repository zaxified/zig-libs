// SPDX-License-Identifier: MIT

//! What a caller does with `pg` to query PostgreSQL: a connection string
//! completed the way libpq does it into a typed `Config` (here with no
//! environment: the caller passes everything), connect, run a parameterised query and read
//! its rows as a stream, show a server error's text, LISTEN and wait for a
//! NOTIFY with a bound, then a short batch (pipeline).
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

    // The connection string, completed as libpq completes it, as a typed
    // `Config`. `Environment.none`: no PG* variables, no files, no home
    // directory — a library consumer hands everything over itself (a
    // consumer with typed settings fills a `pg.Config` without a string).
    var cfg = try pg.Config.fromConninfo(gpa, args[1], .none, null);
    defer cfg.deinit();

    var diag: pg.conn.Diagnostic = .{};
    const c = pg.conn.connect(gpa, io, &cfg, &diag) catch |e| {
        try out.print("connect failed: {t} ({s})\n", .{ e, diag.message() });
        return;
    };
    defer c.close();
    try out.print("connected (TLS: {}), server {s}\n", .{ c.sslInUse(), c.parameter("server_version") orelse "?" });

    // A parameterised query: values as text, NULL as null; rows streamed,
    // each borrowed until the next one, as the server's bytes (typed decoding
    // is the caller's).
    {
        var rows = try c.query("SELECT n, n * $1::int FROM generate_series(1, 3) AS n", .{ .values = &.{"10"} });
        defer rows.deinit();
        while (try rows.next()) |row| try out.print("{s} -> {s}\n", .{ row.get(0).?, row.get(1).? });
        try out.print("{s}\n", .{rows.complete().?.tag()});
    }

    // A server error is error.ServerError; the typed error writes libpq's
    // text (cursor included) on demand.
    if (c.exec("SELECT 1 FRM nowhere", .{})) |_| {} else |e| switch (e) {
        error.ServerError => {
            const se = c.serverError().?;
            try out.print("SQLSTATE {s}:\n{f}", .{ &se.sqlstate.code, se });
        },
        else => return e,
    }

    // LISTEN, a NOTIFY to ourselves, and a bounded wait for it.
    {
        var res = try c.simpleQuery("LISTEN example_channel; NOTIFY example_channel, 'hello'", .{});
        while (try res.next()) |_| {}
        res.deinit();
        if (try c.waitNotification(.fromSeconds(1))) |n0| {
            var n = n0;
            defer n.deinit(gpa);
            try out.print("NOTIFY {s}: {s}\n", .{ n.channel, n.payload });
        }
    }

    // A batch (the pipeline): two queries and a sync point in one round trip.
    var b = try c.batch(.{});
    defer b.deinit();
    try b.query("SELECT 'first'", .{});
    try b.query("SELECT 'second'", .{});
    try b.sync();
    while (try b.next()) |item| switch (item) {
        .rows => |rows| while (try rows.next()) |row| try out.print("batched: {s}\n", .{row.get(0).?}),
        .server_error => |se| try out.print("{f}", .{se}),
        .complete, .aborted, .sync => {},
    };
}
