// SPDX-License-Identifier: MIT

//! `pg-service`: a notes API on PostgreSQL. Migrations at start, a connection
//! pool, create/read/update/delete over HTTP.
//!
//! What it shows:
//!   - `pgmigrate` with the SQL files embedded in the binary (their order and
//!     names are checked at compile time), applied before the server listens;
//!   - `pgpool`: one pool for the process, `acquire` with a timeout, the
//!     connection released before the answer is written;
//!   - `pg`: parameterised queries (`$1`), a statement timeout, the
//!     connection string parsed the way libpq parses it;
//!   - `router` with path parameters and the application state behind it.
//!
//! The schema is in `src/schema/`. `smoke.sh` runs all of it against a real
//! PostgreSQL server.

const std = @import("std");
const http = @import("http");
const router = @import("router");
const pg = @import("pg");
const pgpool = @import("pgpool");
const pgmigrate = @import("pgmigrate");

// `std.log.info` is silent in ReleaseFast unless the level says otherwise,
// and the line "listening on …" is what a supervisor (and smoke.sh) waits for.
pub const std_options: std.Options = .{ .log_level = .info };

const schema = pgmigrate.list(&.{
    .{ .file = "0001_init.sql", .sql = @embedFile("schema/0001_init.sql") },
});

const Note = struct { id: i64, body: []const u8 };

const App = struct { gpa: std.mem.Allocator, pool: *pgpool.Pool };

/// Runs one statement and copies the `id, body` rows into `arena`.
/// The connection goes back to the pool before the answer is written.
fn select(app: *App, arena: std.mem.Allocator, sql: []const u8, values: []const ?[]const u8) ![]Note {
    const c = try app.pool.acquire(.{ .timeout = .fromSeconds(5) });
    defer c.release();
    // Without the timeout a lock or a silent server holds this slot for ever.
    var rows = try c.conn.query(sql, .{ .values = values, .timeout = .fromSeconds(10) });
    defer rows.deinit();
    var notes: std.ArrayList(Note) = .empty;
    while (try rows.next()) |row| try notes.append(arena, .{
        .id = try std.fmt.parseInt(i64, row.get(0).?, 10),
        .body = try arena.dupe(u8, row.get(1).?),
    });
    return notes.items;
}

const Action = enum { list, create, read, update, delete };

fn serve(ctx: *router.Ctx, comptime action: Action) anyerror!void {
    const app: *App = @ptrCast(@alignCast(ctx.state.?));
    var arena_state = std.heap.ArenaAllocator.init(app.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var id_text: []const u8 = "";
    if (action != .list and action != .create) {
        const text = ctx.params.get("id").?;
        // Digits only: `parseInt` alone takes `+1` and `1_0`.
        for (text) |d| if (!std.ascii.isDigit(d)) return status(ctx, 404);
        const id = std.fmt.parseInt(i64, text, 10) catch return status(ctx, 404);
        id_text = try arena.print("{d}", .{id}); // canonical form for the server
    }

    var body: []const u8 = "";
    if (action == .create or action == .update) {
        const raw = ctx.req.reader().allocRemaining(arena, .limited(64 * 1024)) catch |err| switch (err) {
            error.StreamTooLong => return status(ctx, 413),
            else => return err,
        };
        const Input = struct { body: []const u8 };
        const input = std.json.parseFromSliceLeaky(Input, arena, raw, .{}) catch return status(ctx, 400);
        // PostgreSQL text holds no NUL.
        if (std.mem.findScalar(u8, input.body, 0) != null) return status(ctx, 400);
        body = input.body;
    }

    const notes = (switch (action) {
        .list => select(app, arena, "SELECT id, body FROM notes ORDER BY id LIMIT 1000", &.{}),
        .create => select(app, arena, "INSERT INTO notes (body) VALUES ($1) RETURNING id, body", &.{body}),
        .read => select(app, arena, "SELECT id, body FROM notes WHERE id = $1::bigint", &.{id_text}),
        .update => select(app, arena, "UPDATE notes SET body = $2 WHERE id = $1::bigint RETURNING id, body", &.{ id_text, body }),
        .delete => select(app, arena, "DELETE FROM notes WHERE id = $1::bigint RETURNING id, body", &.{id_text}),
    }) catch |err| switch (err) {
        error.Timeout => return status(ctx, 503),
        else => return err,
    };

    if (action == .list) return sendJson(ctx, arena, 200, notes);
    if (notes.len == 0) return status(ctx, 404);
    if (action == .delete) return ctx.res.setStatus(204);
    try sendJson(ctx, arena, if (action == .create) 201 else 200, notes[0]);
}

fn route(comptime action: Action) router.Handler {
    return struct {
        fn handle(ctx: *router.Ctx) anyerror!void {
            return serve(ctx, action);
        }
    }.handle;
}

fn status(ctx: *router.Ctx, code: u16) anyerror!void {
    ctx.res.setStatus(code);
    try ctx.res.writeAll("error\n");
}

fn sendJson(ctx: *router.Ctx, arena: std.mem.Allocator, code: u16, value: anytype) !void {
    const json = try std.json.Stringify.valueAlloc(arena, value, .{});
    ctx.res.setStatus(code);
    try ctx.res.setHeader("Content-Type", "application/json");
    try ctx.res.writeAll(json);
}

fn usage() noreturn {
    std.log.err("usage: pg-service [--port N]   (the database: DATABASE_URL)", .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var port: u16 = 8083;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (!std.mem.eql(u8, args[i], "--port") or i + 1 == args.len) usage();
        i += 1;
        port = std.fmt.parseInt(u16, args[i], 10) catch usage();
    }

    const conninfo = init.environ_map.get("DATABASE_URL") orelse "host=127.0.0.1 user=app dbname=app";
    var cfg = try pg.Config.fromConninfo(gpa, conninfo, .none, null);
    defer cfg.deinit();
    // The pool's `acquire` timeout bounds the wait for a slot, not dialling.
    if (cfg.connect_timeout == null) cfg.connect_timeout = .fromSeconds(5);
    const pool = try pgpool.init(gpa, io, &cfg, .{ .max_size = 10 });
    defer pool.deinit();

    // Before the server listens. Several instances may start at once: one
    // migrates, the others wait for it.
    {
        const c = try pool.acquire(.{ .timeout = .fromSeconds(10) });
        defer c.release();
        var fault: pgmigrate.Fault = .{};
        _ = pgmigrate.apply(c.conn, &schema, .{ .component = "notes", .app_version = "1.0.0" }, &fault) catch |err| {
            std.log.err("migration {d} failed: {s} ({t})", .{ fault.version, fault.message(), err });
            return err;
        };
    }

    var app: App = .{ .gpa = gpa, .pool = pool };
    var r = router.Router.init(gpa);
    defer r.deinit();
    r.state = &app;
    try r.get("/notes", route(.list));
    try r.post("/notes", route(.create));
    try r.get("/notes/{id}", route(.read));
    try r.put("/notes/{id}", route(.update));
    try r.delete("/notes/{id}", route(.delete));

    var server = http.Server.init(io, gpa, .{
        .handler = r.handler(),
        .context = &r,
        .addr = "127.0.0.1",
        .port = port,
    });
    defer server.deinit();
    try server.bind();
    std.log.info("listening on http://127.0.0.1:{d}", .{port});
    try server.serve();
}
