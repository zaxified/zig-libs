// SPDX-License-Identifier: MIT

//! LIVE oracle for `pgerrcode`: the PostgreSQL server of the pinned release,
//! in its container, driven through `pg`.
//!
//! ## What it checks
//!
//!   - **Every name.** For each error code with a PL/pgSQL condition name,
//!     `DO $$ BEGIN RAISE <name>; END $$` must fail with a code our table
//!     gives the same name, and with exactly this code where the name is
//!     the code's alone: the server's own name table (`plerrcodes.h`,
//!     generated from the same errcodes.txt) against ours. A name the server
//!     does not know fails the statement with 42704. Five names belong to
//!     two codes (`modifying_sql_data_not_permitted` is 2F002 and 38002, …);
//!     PL/pgSQL raises the first. The success and warning classes (00, 01,
//!     02) are not PL/pgSQL conditions and are skipped.
//!   - **Errors the server makes.** A few statements that fail for a known
//!     reason (a duplicate key, a missing row of a foreign key, a NULL in a
//!     NOT NULL column, a CHECK, a division by zero, a syntax error, an
//!     unknown table, a statement timeout, a lock that is not available, an
//!     invalid text representation): `name` of the SQLSTATE the server sends
//!     must be the condition the statement meant.
//!
//! ## Usage
//!
//!     zig build interop-pgerrcode
//!
//! ## What it needs
//!
//!   - `podman` (rootless) and the pinned image (the digest of
//!     `modules/pg/tools/interop.zig`; pulled if missing).
//!
//! PostgreSQL is a black box here (PostgreSQL License): not distributed with
//! the module.

const std = @import("std");
const pg = @import("pg");
const pgerrcode = @import("pgerrcode");
const net = std.Io.net;

const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";

var failures: usize = 0;

fn check(ok: bool, comptime what: []const u8, args: anytype) void {
    if (ok) return;
    std.debug.print("FAIL: " ++ what ++ "\n", args);
    failures += 1;
}

/// The name belongs to no other code (aliases aside).
fn namedOnce(n: []const u8) bool {
    var count: usize = 0;
    for (pgerrcode.code.all) |c| {
        if (!c.alias and std.mem.eql(u8, c.name, n)) count += 1;
    }
    return count == 1;
}

/// The SQLSTATE `sql` fails with, or "00000" when it succeeds.
fn stateOf(c: *pg.conn.Conn, sql: []const u8) [5]u8 {
    _ = c.exec(sql, .{}) catch {
        if (c.serverError()) |se| return se.sqlstate.code;
        return "?????".*;
    };
    return "00000".*;
}

const made = [_]struct { before: []const u8 = "", sql: []const u8, want: []const u8 }{
    .{ .sql = "INSERT INTO t VALUES (1, 1, 1)", .want = "unique_violation" },
    .{ .sql = "INSERT INTO c VALUES (99)", .want = "foreign_key_violation" },
    .{ .sql = "INSERT INTO t VALUES (2, NULL, 1)", .want = "not_null_violation" },
    .{ .sql = "INSERT INTO t VALUES (3, 1, -1)", .want = "check_violation" },
    .{ .sql = "SELECT 1/0", .want = "division_by_zero" },
    .{ .sql = "SELEC 1", .want = "syntax_error" },
    .{ .sql = "SELECT * FROM no_such_table", .want = "undefined_table" },
    .{ .sql = "SELECT 'x'::int", .want = "invalid_text_representation" },
    .{ .before = "SET statement_timeout = 50", .sql = "SELECT pg_sleep(1)", .want = "query_canceled" },
    .{ .sql = "SELECT * FROM t FOR UPDATE NOWAIT", .want = "lock_not_available" },
    .{ .sql = "SELECT repeat('x', 3)::varchar(2)::char(1), 'abc'::varchar(2)", .want = "" }, // truncation by cast is silent
    .{ .sql = "INSERT INTO t VALUES (4, 1, 1, 1)", .want = "syntax_error" },
};

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map;

    const podman_version = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-pgerrcode: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(podman_version);
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-pgerrcode: pulling {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "pull", "-q", image }));
    }

    std.debug.print("interop-pgerrcode: step server\n", .{});
    var server = try Server.start(gpa, io, env);
    defer server.stop(gpa, io, env);

    const c = try connect(gpa, io, server.port, "postgres");
    defer c.close();

    std.debug.print("interop-pgerrcode: step names\n", .{});
    var raised: usize = 0;
    var shared: usize = 0;
    for (pgerrcode.code.all) |code| {
        if (code.alias or code.kind != .err) continue;
        var buf: [160]u8 = undefined;
        const sql = try std.mem.print(&buf, "DO $$ BEGIN RAISE {s}; END $$", .{code.name});
        const got = stateOf(c, sql);
        const got_name = pgerrcode.name(&got) orelse "(none)";
        check(std.mem.eql(u8, got_name, code.name), "RAISE {s}: server {s} ({s}), table {s}", .{ code.name, &got, got_name, &code.sqlstate });
        if (namedOnce(code.name))
            check(std.mem.eql(u8, &got, &code.sqlstate), "RAISE {s}: server {s}, table {s}", .{ code.name, &got, &code.sqlstate })
        else
            shared += 1;
        raised += 1;
    }
    std.debug.print("interop-pgerrcode: {d} conditions raised, {d} of them by a name two codes share\n", .{ raised, shared });
    // four pairs of error codes (2F002/38002, 2F003/38003, 2F004/38004,
    // 22004/39004), and 22001, whose name the warning 01004 shares
    check(shared == 9, "codes raised by a shared name: {d}, want 9", .{shared});

    std.debug.print("interop-pgerrcode: step server errors\n", .{});
    try exec(c, "CREATE TABLE p (id int PRIMARY KEY)");
    try exec(c, "CREATE TABLE c (p int REFERENCES p)");
    try exec(c, "CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL, w int CHECK (w >= 0))");
    try exec(c, "INSERT INTO t VALUES (1, 1, 1)");
    // a second session holds the row, so NOWAIT finds it locked
    const holder = try connect(gpa, io, server.port, "postgres");
    defer holder.close();
    try exec(holder, "BEGIN");
    try exec(holder, "SELECT * FROM t FOR UPDATE");
    for (made) |m| {
        if (m.before.len > 0) try exec(c, m.before);
        const got = stateOf(c, m.sql);
        if (m.want.len == 0) {
            check(std.mem.eql(u8, &got, "00000"), "{s}: failed with {s}", .{ m.sql, &got });
            continue;
        }
        const n = pgerrcode.name(&got) orelse "(none)";
        check(std.mem.eql(u8, n, m.want), "{s}: server {s} = {s}, want {s}", .{ m.sql, &got, n, m.want });
        check(pgerrcode.kindOf(&got) == .err, "{s}: kind", .{m.sql});
        _ = c.exec("SET statement_timeout = 0", .{}) catch {};
    }
    try exec(holder, "ROLLBACK");

    if (failures != 0) {
        std.debug.print("interop-pgerrcode: {d} failure(s)\n", .{failures});
        return 1;
    }
    std.debug.print("interop-pgerrcode: all checks passed\n", .{});
    return 0;
}

// ── connection and server ─────────────────────────────────────────────────────

fn connect(gpa: std.mem.Allocator, io: std.Io, port: u16, dbname: []const u8) !*pg.conn.Conn {
    var buf: [192]u8 = undefined;
    const ci = try std.mem.print(&buf, "host=127.0.0.1 port={d} user=postgres dbname={s} sslmode=disable application_name=pgerrcode", .{ port, dbname });
    var p = try pg.conninfo.parse(gpa, ci);
    defer p.deinit();
    var r = try pg.config.resolve(gpa, &p, .none, null);
    defer r.deinit();
    var cfg = try pg.Config.fromResolved(gpa, &r, .none);
    defer cfg.deinit();
    var d: pg.conn.Diagnostic = .{};
    return pg.conn.connect(gpa, io, &cfg, &d) catch |e| {
        std.debug.print("interop-pgerrcode: connect ({s}) failed: {t} {s}\n", .{ dbname, e, d.message() });
        return e;
    };
}

fn exec(c: *pg.conn.Conn, sql: []const u8) !void {
    _ = c.exec(sql, .{}) catch |e| {
        const msg: []const u8 = if (c.serverError()) |se| se.messageText() else "";
        std.debug.print("interop-pgerrcode: {s}: {t} {s}\n", .{ sql, e, msg });
        return e;
    };
}

const Server = struct {
    id: []u8,
    port: u16,

    fn start(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !Server {
        const port = try freePort(io);
        var port_arg: [16]u8 = undefined;
        const port_set = try std.mem.print(&port_arg, "port={d}", .{port});
        const raw_id = try run(gpa, io, env, &.{
            "podman",                     "run",                             "-d",     "--rm",                     "--network", "host",
            "-e",                         "POSTGRES_HOST_AUTH_METHOD=trust", "-e",     "POSTGRES_PASSWORD=unused", image,       "-c",
            "listen_addresses=127.0.0.1", "-c",                              port_set,
        });
        defer gpa.free(raw_id);
        const id = try gpa.dupe(u8, std.mem.trim(u8, raw_id, " \n"));
        errdefer {
            kill(gpa, io, env, id);
            gpa.free(id);
        }
        for (0..300) |_| {
            if (ready(gpa, io, port)) return .{ .id = id, .port = port };
            try io.sleep(.fromMilliseconds(200), .awake);
        }
        return error.ServerNotReady;
    }

    fn stop(s: *Server, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) void {
        kill(gpa, io, env, s.id);
        gpa.free(s.id);
    }

    fn kill(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, id: []const u8) void {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {
            std.debug.print("interop-pgerrcode: could not remove container {s}\n", .{id});
        }
    }

    fn freePort(io: std.Io) !u16 {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        var l = try ip.listen(io, .{ .reuse_address = true });
        defer l.deinit(io);
        return l.socket.address.getPort();
    }

    fn ready(gpa: std.mem.Allocator, io: std.Io, port: u16) bool {
        var buf: [128]u8 = undefined;
        const ci = std.mem.print(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable connect_timeout=2", .{port}) catch return false;
        var p = pg.conninfo.parse(gpa, ci) catch return false;
        defer p.deinit();
        var r = pg.config.resolve(gpa, &p, .none, null) catch return false;
        defer r.deinit();
        var cfg = pg.Config.fromResolved(gpa, &r, .none) catch return false;
        defer cfg.deinit();
        const c = pg.conn.connect(gpa, io, &cfg, null) catch return false;
        defer c.close();
        _ = c.exec("SELECT 1", .{}) catch return false;
        return true;
    }
};

fn run(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) ![]u8 {
    const res = try std.process.run(gpa, io, .{ .argv = argv, .environ_map = env, .timeout = .{ .duration = .{ .raw = .fromSeconds(300), .clock = .awake } } });
    defer gpa.free(res.stderr);
    errdefer gpa.free(res.stdout);
    switch (res.term) {
        .exited => |code| if (code == 0) return res.stdout,
        else => {},
    }
    std.debug.print("interop-pgerrcode: {s} failed: {s}\n", .{ argv[0], res.stderr });
    return error.CommandFailed;
}
