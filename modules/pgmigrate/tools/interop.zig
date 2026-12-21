// SPDX-License-Identifier: MIT

//! LIVE oracle for `pgmigrate`: the PostgreSQL server of the pinned release,
//! in its container, driven through `pg`, and its own `psql` for the script.
//!
//! ## What it checks
//!
//!   - A fresh database gets every version once; a second run finds nothing.
//!   - A file that fails in its second statement leaves nothing behind, says
//!     where, and the mended one runs without any repair.
//!   - A changed text, another name, a missing version: refused, nothing done.
//!   - 50 programs started at once: each version is applied exactly once.
//!   - A backend ended in the middle of a file: the lock is free, the next run
//!     applies the whole file.
//!   - `CREATE INDEX CONCURRENTLY` under the held lock; two statements in a
//!     file outside a transaction are refused.
//!   - A role without rights reads the state and is not let in.
//!   - A program older than the database; a database without a history and its
//!     baseline; two components in one database, each with its own lock.
//!   - Timeouts of the caller do not end a file and are there again after it;
//!     a table in use is waited for, then the file is tried again.
//!   - The script run by psql gives the same history; run again it stops.
//!
//! ## Usage
//!
//!     zig build interop-pgmigrate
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
const pgmigrate = @import("pgmigrate");
const net = std.Io.net;
const Migration = pgmigrate.Migration;
const Conn = pg.conn.Conn;

const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";

var failures: std.atomic.Value(usize) = .init(0);

fn check(ok: bool, comptime what: []const u8, args: anytype) void {
    if (ok) return;
    std.debug.print("FAIL: " ++ what ++ "\n", args);
    _ = failures.fetchAdd(1, .monotonic);
}

fn expectErr(want: anyerror, got: anytype, comptime what: []const u8) void {
    if (got) |_| check(false, what ++ ": no error", .{}) else |e| check(e == want, what ++ ": {t}", .{e});
}

const files = pgmigrate.list(&.{
    .{ .file = "0001_init.sql", .sql = "CREATE TABLE a (id int PRIMARY KEY, t text);\nINSERT INTO a SELECT n, 'x' FROM generate_series(1, 100) n;" },
    .{ .file = "0002_b.sql", .sql = "-- pgmigrate: compatible\nCREATE TABLE b (id int REFERENCES a)" },
    .{ .file = "0003_index.sql", .sql = "-- pgmigrate: no-transaction\n-- pgmigrate: compatible\nCREATE INDEX CONCURRENTLY IF NOT EXISTS a_t ON a (t);" },
});

/// `files`, a fourth one added.
fn four(sql: []const u8) [4]Migration {
    return files ++ [_]Migration{Migration.parse(.{ .file = "0004_more.sql", .sql = sql }) catch unreachable};
}

const Runner = struct {
    port: u16,
    gpa: std.mem.Allocator,
    io: std.Io,
    db: []const u8,
    migrations: []const Migration,
    component: ?[]const u8 = null,
    /// When set: connected, the runner waits until this many are, then applies.
    barrier: ?*std.atomic.Value(u32) = null,
    together: u32 = 0,
    applied: u32 = 0,
    err: ?anyerror = null,
    fault: pgmigrate.Fault = .{},

    fn run(r: *Runner) void {
        const c = connect(r.gpa, r.io, r.port, r.db, "postgres") catch |e| {
            r.err = e;
            return;
        };
        defer c.close();
        if (r.barrier) |b| {
            _ = b.fetchAdd(1, .acq_rel);
            while (b.load(.acquire) < r.together) std.atomic.spinLoopHint();
        }
        var o: pgmigrate.Options = .{};
        if (r.component) |name| o.component = name;
        r.applied = pgmigrate.apply(c, r.migrations, o, &r.fault) catch |e| {
            r.err = e;
            return;
        };
    }
};

pub fn main(init: std.process.Init) !u8 {
    // the checks run on a leak-checking allocator: a leaked allocation (a
    // result set never closed) is a failure, not a line on stderr
    var sa: std.heap.SafeAllocator = .init(init.gpa, .{});
    const rc = checks(init, sa.allocator()) catch |e| {
        _ = sa.deinitLog(false);
        return e;
    };
    const leaks = sa.deinit();
    if (leaks != 0) {
        std.debug.print("interop-pgmigrate: {d} leaked allocation(s)\n", .{leaks});
        return 1;
    }
    return rc;
}

fn step(comptime name: []const u8) void {
    std.debug.print("interop-pgmigrate: step " ++ name ++ "\n", .{});
}

const Ctx = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    port: u16,
    admin: *Conn,

    /// A connection to a database made for one step.
    fn fresh(x: *const Ctx, comptime db: []const u8) !*Conn {
        try exec(x.admin, "CREATE DATABASE " ++ db);
        return connect(x.gpa, x.io, x.port, db, "postgres");
    }
};

fn count(c: *Conn, sql: []const u8) !i64 {
    var rows = try c.query(sql, .{});
    defer rows.deinit();
    var n: i64 = -1;
    while (try rows.next()) |r| n = std.fmt.parseInt(i64, r.get(0) orelse "", 10) catch -1;
    return n;
}

fn checks(init: std.process.Init, gpa: std.mem.Allocator) !u8 {
    const io = init.io;
    const env = init.environ_map;

    const podman_version = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-pgmigrate: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(podman_version);
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-pgmigrate: pulling {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "pull", "-q", image }));
    }

    step("server");
    var server = try Server.start(gpa, io, env);
    defer server.stop(gpa, io, env);
    const admin = try connect(gpa, io, server.port, "postgres", "postgres");
    defer admin.close();
    const x: Ctx = .{ .gpa = gpa, .io = io, .port = server.port, .admin = admin };
    var fault: pgmigrate.Fault = .{};

    step("fresh");
    {
        const c = try x.fresh("fresh");
        defer c.close();
        const before = try pgmigrate.inspect(c, &files, .{});
        check(before.state == .pending and before.state.pending == 3 and before.may_apply, "fresh: {any}", .{before.state});
        check(try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'schema_history'") == 0, "inspect wrote something", .{});
        check(try pgmigrate.apply(c, &files, .{ .app_version = "1.2.3" }, &fault) == 3, "three versions", .{});
        check(try pgmigrate.apply(c, &files, .{}, &fault) == 0, "the second run did something", .{});
        const after = try pgmigrate.inspect(c, &files, .{});
        check(after.state == .current and after.applied == 3, "after: {any}", .{after.state});
        check(try count(c, "SELECT count(*) FROM schema_history WHERE component = 'main' AND app_version = '1.2.3' AND applied_by = 'postgres' AND millis >= 0 AND length(checksum) = 64") == 3, "history rows", .{});
        check(try count(c, "SELECT count(*) FROM pg_index WHERE indexrelid = 'a_t'::regclass AND indisvalid") == 1, "the concurrent index", .{});
        check(try count(c, "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'") == 0, "the lock stayed", .{});

        step("failed file");
        const bad = four("CREATE TABLE half (id int);\n\nINSERT INTO half VALUES (1);\nINSERT INTO half (nic) VALUES (1);");
        expectErr(error.ServerError, pgmigrate.apply(c, &bad, .{}, &fault), "a wrong file");
        check(fault.version == 4 and std.mem.eql(u8, &fault.sqlstate, "42703") and fault.line == 4, "fault: {d} {s} line {d} {s}", .{ fault.version, fault.sqlstate, fault.line, fault.message() });
        check(try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'half'") == 0, "half of a file stayed", .{});
        check((try pgmigrate.inspect(c, &bad, .{})).state.pending == 1, "the failed one still waits", .{});
        const good = four("CREATE TABLE half (id int); SELECT pg_catalog.set_config('search_path', '', false); SET statement_timeout = 1");
        check(try pgmigrate.apply(c, &good, .{}, &fault) == 1, "the mended one", .{});
        check(try count(c, "SELECT count(*) FROM half") == 0, "search_path did not come back", .{});

        step("differs");
        var other = good;
        other[1].sql = "-- pgmigrate: compatible\nCREATE TABLE b (id int REFERENCES a) ";
        var r = try pgmigrate.inspect(c, &other, .{});
        check(r.state == .differs and r.state.differs.version == 2 and r.state.differs.what == .checksum, "checksum: {any}", .{r.state});
        expectErr(error.Differs, pgmigrate.apply(c, &other, .{}, &fault), "apply over a changed file");
        other = good;
        other[2].name = "idx";
        r = try pgmigrate.inspect(c, &other, .{});
        check(r.state == .differs and r.state.differs.version == 3 and r.state.differs.what == .name and std.mem.eql(u8, r.state.differs.name(), "index"), "name: {any}", .{r.state});
        try exec(c, "BEGIN");
        try exec(c, "DELETE FROM schema_history WHERE version = 2");
        r = try pgmigrate.inspect(c, &good, .{});
        check(r.state == .differs and r.state.differs.version == 2 and r.state.differs.what == .missing, "missing: {any}", .{r.state});
        expectErr(error.InTransaction, pgmigrate.apply(c, &good, .{}, &fault), "inside a transaction");
        try exec(c, "ROLLBACK");

        step("older program");
        r = try pgmigrate.inspect(c, &files, .{});
        check(r.state == .newer and r.state.newer.version == 4 and !r.state.newer.compatible, "newer: {any}", .{r.state});
        expectErr(error.Newer, pgmigrate.apply(c, &files, .{}, &fault), "an older program");
        // one that is not compatible among them is enough
        r = try pgmigrate.inspect(c, files[0..1], .{});
        check(!r.state.newer.compatible, "compatible: {any}", .{r.state});
        try exec(c, "DELETE FROM schema_history WHERE version = 4");
        r = try pgmigrate.inspect(c, files[0..1], .{});
        check(r.state.newer.compatible and r.state.newer.version == 3, "compatible: {any}", .{r.state});
        check(try pgmigrate.apply(c, files[0..1], .{}, &fault) == 0, "a compatible database is left alone", .{});

        step("components");
        const second = pgmigrate.list(&.{.{ .file = "1_other.sql", .sql = "CREATE TABLE other (id int)" }});
        r = try pgmigrate.inspect(c, &second, .{ .component = "second" });
        check(r.state == .pending and r.applied == 0, "a second component: {any}", .{r.state});
        check(try pgmigrate.apply(c, &second, .{ .component = "second" }, &fault) == 1, "its version", .{});
        check((try pgmigrate.inspect(c, &files, .{})).state == .current, "the first one is as it was", .{});
        expectErr(error.BadOption, pgmigrate.inspect(c, &files, .{ .component = "" }), "no component");
        // a table with another identifier and place
        try exec(c, "CREATE SCHEMA \"Odd \"\"one\"");
        try exec(c, "SET search_path = \"Odd \"\"one\"");
        check(try pgmigrate.apply(c, &second, .{ .table = "my \"history\"" }, &fault) == 1, "quoted names", .{});
        check((try pgmigrate.inspect(c, &second, .{ .table = "my \"history\"" })).state == .current, "quoted names, read", .{});
        try exec(c, "SET search_path = nowhere");
        expectErr(error.NoSchema, pgmigrate.inspect(c, &second, .{}), "no schema");
    }

    step("50 programs");
    {
        const c = try x.fresh("many");
        defer c.close();
        var all: [5]Migration = undefined;
        @memcpy(all[0..4], &four("CREATE TABLE d (id int); SELECT pg_sleep(0.2)"));
        all[4] = try Migration.parse(.{ .file = "0005_e.sql", .sql = "CREATE TABLE e (id int)" });
        var rs: [50]Runner = undefined;
        var ts: [50]std.Thread = undefined;
        for (&rs, &ts) |*r, *t| {
            r.* = .{ .port = server.port, .gpa = gpa, .io = io, .db = "many", .migrations = &all };
            t.* = try std.Thread.spawn(.{}, Runner.run, .{r});
        }
        var total: u32 = 0;
        for (&rs, &ts) |*r, t| {
            t.join();
            if (r.err) |e| check(false, "a runner: {t} {s}", .{ e, r.fault.message() });
            check(r.applied == 0 or r.applied == 5, "a runner applied {d}", .{r.applied});
            total += r.applied;
        }
        check(total == 5, "50 programs applied {d}", .{total});
        check(try count(c, "SELECT count(*) FROM schema_history") == 5, "history of 50 programs", .{});
    }

    step("20 components at once");
    {
        // each its own lock, one history table that none of them finds: its creation must not
        // make one of them fail (found by review 2026-12-21: 23505/42P07 from concurrent
        // CREATE TABLE IF NOT EXISTS)
        const c = try x.fresh("comps");
        defer c.close();
        const one = [_]Migration{try Migration.parse(.{ .file = "0001_one.sql", .sql = "SELECT pg_sleep(0.05)" })};
        var names: [20][8]u8 = undefined;
        var rs: [20]Runner = undefined;
        var ts: [20]std.Thread = undefined;
        var ready: std.atomic.Value(u32) = .init(0);
        for (&rs, &ts, &names, 0..) |*r, *t, *nb, i| {
            r.* = .{ .port = server.port, .gpa = gpa, .io = io, .db = "comps", .migrations = &one, .component = try std.mem.print(nb, "c{d}", .{i}), .barrier = &ready, .together = rs.len };
            t.* = try std.Thread.spawn(.{}, Runner.run, .{r});
        }
        for (&rs, &ts) |*r, t| {
            t.join();
            if (r.err) |e| check(false, "a component: {t} {s} {s}", .{ e, &r.fault.sqlstate, r.fault.message() });
            check(r.err != null or r.applied == 1, "a component applied {d}", .{r.applied});
        }
        check(try count(c, "SELECT count(*) FROM schema_history") == 20, "history of 20 components", .{});
    }

    step("ended in the middle");
    {
        const c = try x.fresh("ended");
        defer c.close();
        const slow = four("CREATE TABLE d (id int); SELECT pg_sleep(60)");
        var r: Runner = .{ .port = server.port, .gpa = gpa, .io = io, .db = "ended", .migrations = &slow };
        const t = try std.Thread.spawn(.{}, Runner.run, .{&r});
        for (0..100) |_| {
            if (try count(c, "SELECT count(*) FROM pg_stat_activity WHERE datname = 'ended' AND wait_event = 'PgSleep'") == 1) break;
            try io.sleep(.fromMilliseconds(50), .awake);
        } else check(false, "the slow file did not start", .{});
        // a short wait for the one that holds the lock
        expectErr(error.Busy, pgmigrate.apply(c, &slow, .{ .wait = .fromMilliseconds(300) }, &fault), "a held lock");
        const Stop = struct {
            fn no(_: ?*anyopaque, e: pgmigrate.Event) bool {
                return e != .waiting;
            }
        };
        expectErr(error.Stopped, pgmigrate.apply(c, &slow, .{ .observer = .{ .func = Stop.no } }, &fault), "stopped while waiting");
        // another component does not wait
        const second = pgmigrate.list(&.{.{ .file = "1_other.sql", .sql = "CREATE TABLE other (id int)" }});
        check(try pgmigrate.apply(c, &second, .{ .component = "second", .wait = .fromMilliseconds(0) }, &fault) == 1, "the other component waited", .{});
        try exec(c, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'ended' AND wait_event = 'PgSleep'");
        t.join();
        check(r.err != null, "an ended backend went unnoticed", .{});
        check(try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'd'") == 0, "half of a file stayed", .{});
        const quick = four("CREATE TABLE d (id int)");
        check(try pgmigrate.apply(c, &quick, .{}, &fault) == 1, "after an ended one", .{});
    }

    step("outside a transaction");
    {
        const c = try x.fresh("notx");
        defer c.close();
        const pair = four("-- pgmigrate: no-transaction\nCREATE TABLE p (id int); CREATE TABLE q (id int)");
        expectErr(error.ServerError, pgmigrate.apply(c, &pair, .{}, &fault), "two statements");
        check(std.mem.eql(u8, &fault.sqlstate, "42601"), "two statements: {s} {s}", .{ fault.sqlstate, fault.message() });
        check((try pgmigrate.inspect(c, &pair, .{})).applied == 3, "the ones before stay", .{});
        const ends = four("CREATE TABLE p (id int); COMMIT; CREATE TABLE q (id int)");
        expectErr(error.TransactionEnded, pgmigrate.apply(c, &ends, .{}, &fault), "a file with COMMIT");
        check(fault.version == 4, "a file with COMMIT: version {d}", .{fault.version});
    }

    step("rights");
    {
        const c = try x.fresh("rights");
        defer c.close();
        try exec(x.admin, "CREATE ROLE clerk LOGIN");
        const u = try connect(gpa, io, server.port, "rights", "clerk");
        defer u.close();
        var r = try pgmigrate.inspect(u, &files, .{});
        check(r.state == .pending and !r.may_apply, "a clerk before: {any}", .{r});
        expectErr(error.NotOwner, pgmigrate.apply(u, &files, .{}, &fault), "a clerk");
        expectErr(error.NotOwner, pgmigrate.baseline(u, &files, 1, .{}), "a clerk's baseline");
        _ = try pgmigrate.apply(c, files[0..2], .{}, &fault);
        r = try pgmigrate.inspect(u, &files, .{});
        check(r.state == .pending and r.state.pending == 1 and !r.may_apply, "a clerk after: {any}", .{r});
        expectErr(error.NotOwner, pgmigrate.apply(u, &files, .{}, &fault), "a clerk after");
        try exec(x.admin, "GRANT postgres TO clerk");
        check((try pgmigrate.inspect(u, &files, .{})).may_apply, "a member of the owner", .{});
    }

    step("timeouts");
    {
        const c = try x.fresh("timeouts");
        defer c.close();
        _ = try pgmigrate.apply(c, &files, .{}, &fault);
        const d = try connect(gpa, io, server.port, "timeouts", "postgres");
        defer d.close();
        try exec(c, "SET statement_timeout = 100");
        try exec(c, "SET idle_in_transaction_session_timeout = 60000");
        try exec(c, "SET lock_timeout = 77");
        const slow = four("SELECT pg_sleep(0.4); ALTER TABLE a ADD COLUMN z int");
        try exec(d, "BEGIN");
        try exec(d, "LOCK TABLE a IN ACCESS SHARE MODE");
        var tries: u32 = 0;
        const Count = struct {
            fn retries(p: ?*anyopaque, e: pgmigrate.Event) bool {
                if (e == .retrying) @as(*u32, @ptrCast(@alignCast(p.?))).* += 1;
                return true;
            }
        };
        expectErr(error.ServerError, pgmigrate.apply(c, &slow, .{ .lock_timeout_ms = 100, .lock_tries = 2, .observer = .{ .ctx = &tries, .func = Count.retries } }, &fault), "a table in use");
        check(std.mem.eql(u8, &fault.sqlstate, "55P03") and tries == 1, "a table in use: {s}, {d} retries", .{ fault.sqlstate, tries });
        try exec(d, "ROLLBACK");
        check(try pgmigrate.apply(c, &slow, .{}, &fault) == 1, "longer than the caller's statement_timeout", .{});
        check(try count(c, "SELECT count(*) WHERE current_setting('statement_timeout') = '100ms' AND current_setting('lock_timeout') = '77ms' AND current_setting('idle_in_transaction_session_timeout') = '1min'") == 1, "the caller's settings did not come back", .{});
    }

    step("baseline");
    {
        const c = try x.fresh("base");
        defer c.close();
        try exec(c, "CREATE EXTENSION pg_stat_statements");
        check((try pgmigrate.inspect(c, &files, .{})).state == .pending, "an extension's views are not tables of the application", .{});
        try exec(c, "CREATE TABLE a (id int PRIMARY KEY, t text)");
        check((try pgmigrate.inspect(c, &files, .{})).state == .unmanaged, "tables without a history", .{});
        expectErr(error.Unmanaged, pgmigrate.apply(c, &files, .{}, &fault), "tables without a history");
        check(try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'schema_history'") == 0, "a refused run wrote", .{});
        expectErr(error.NotConsecutive, pgmigrate.baseline(c, &files, 4, .{}), "a baseline beyond the files");
        expectErr(error.NotConsecutive, pgmigrate.baseline(c, &files, 0, .{}), "a baseline of 0");
        try pgmigrate.baseline(c, &files, 1, .{});
        check(try pgmigrate.apply(c, &files, .{}, &fault) == 2, "after the baseline", .{});
        check(try count(c, "SELECT count(*) FROM a") == 0, "the baseline ran its file", .{});
        expectErr(error.Managed, pgmigrate.baseline(c, &files, 2, .{}), "a second baseline");
    }

    step("script");
    {
        const c = try x.fresh("script");
        defer c.close();
        _ = try pgmigrate.apply(c, files[0..1], .{}, &fault);
        var text: std.Io.Writer.Allocating = .init(gpa);
        defer text.deinit();
        const all = four("CREATE TABLE p (t text DEFAULT 'a;''b') -- no semicolon");
        try pgmigrate.writeScript(&text.writer, &all, 1, .{ .app_version = "it's \\ 2" });
        const path = ".zig-cache/pgmigrate-interop.sql";
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = text.written() });
        defer std.Io.Dir.cwd().deleteFile(io, path) catch {};
        var pbuf: [80]u8 = undefined;
        const dest = try std.mem.print(&pbuf, "{s}:/tmp/s.sql", .{server.id[0..12]});
        gpa.free(try run(gpa, io, env, &.{ "podman", "cp", path, dest }));
        var port_buf: [8]u8 = undefined;
        const psql = [_][]const u8{ "podman", "exec", server.id[0..12], "psql", "-X", "-q", "-h", "127.0.0.1", "-p", try std.mem.print(&port_buf, "{d}", .{server.port}), "-U", "postgres", "-d", "script", "-f", "/tmp/s.sql" };
        gpa.free(try run(gpa, io, env, &psql));
        check((try pgmigrate.inspect(c, &all, .{})).state == .current, "the script's history", .{});
        check(try count(c, "SELECT count(*) FROM schema_history WHERE version > 1 AND app_version = 'it''s \\ 2'") == 3, "the script's app_version", .{});
        if (run(gpa, io, env, &psql)) |o| {
            gpa.free(o);
            check(false, "the script ran twice", .{});
        } else |_| {}
        check(try count(c, "SELECT count(*) FROM schema_history") == 4, "a second run of the script wrote", .{});
    }

    if (failures.load(.monotonic) != 0) {
        std.debug.print("interop-pgmigrate: {d} failure(s)\n", .{failures.load(.monotonic)});
        return 1;
    }
    std.debug.print("interop-pgmigrate: all checks passed\n", .{});
    return 0;
}

fn connect(gpa: std.mem.Allocator, io: std.Io, port: u16, db: []const u8, user: []const u8) !*Conn {
    var buf: [192]u8 = undefined;
    const ci = try std.mem.print(&buf, "host=127.0.0.1 port={d} user={s} dbname={s} sslmode=disable application_name=pgmigrate", .{ port, user, db });
    var cfg = try pg.Config.fromConninfo(gpa, ci, .none, null);
    defer cfg.deinit();
    var d: pg.conn.Diagnostic = .{};
    return pg.conn.connect(gpa, io, &cfg, &d) catch |e| {
        std.debug.print("interop-pgmigrate: connect failed: {t} {s}\n", .{ e, d.message() });
        return e;
    };
}

fn exec(c: *pg.conn.Conn, sql: []const u8) !void {
    _ = c.exec(sql, .{}) catch |e| {
        const msg: []const u8 = if (c.serverError()) |se| se.messageText() else "";
        std.debug.print("interop-pgmigrate: {s}: {t} {s}\n", .{ sql, e, msg });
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
            std.debug.print("interop-pgmigrate: could not remove container {s}\n", .{id});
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
    std.debug.print("interop-pgmigrate: {s} failed: {s}\n", .{ argv[0], res.stderr });
    return error.CommandFailed;
}
