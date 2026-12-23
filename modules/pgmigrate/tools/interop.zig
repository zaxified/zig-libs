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
//!   - A file that ends its transaction, also one that begins another, and one
//!     whose index an earlier build left invalid are not recorded.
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

/// An observer that writes the events down: `a1` applying version 1, `d1` applied, `r1` retrying,
/// `w` waiting. It says no after the `applied` of `stop_after` (0: never).
const Tape = struct {
    n: usize = 0,
    kind: [32]u8 = undefined,
    version: [32]u32 = undefined,
    retries: u32 = 0,
    waits: u32 = 0,
    stop_after: u32 = 0,

    fn see(p: ?*anyopaque, e: pgmigrate.Event) bool {
        const t: *Tape = @ptrCast(@alignCast(p.?));
        var kind: u8 = 'w';
        var v: u32 = 0;
        switch (e) {
            .waiting => t.waits += 1,
            .applying => |m| {
                kind = 'a';
                v = m.version;
            },
            .applied => |a| {
                kind = 'd';
                v = a.migration.version;
            },
            .retrying => |m| {
                kind = 'r';
                v = m.version;
                t.retries += 1;
            },
        }
        if (kind != 'w' and t.n < t.kind.len) {
            t.kind[t.n] = kind;
            t.version[t.n] = v;
            t.n += 1;
        }
        return !(kind == 'd' and t.stop_after != 0 and v == t.stop_after);
    }

    fn observer(t: *Tape) pgmigrate.Options.Observer {
        return .{ .ctx = t, .func = see };
    }

    /// The events but `waiting` as text: `a1d1a2d2`.
    fn story(t: *const Tape, buf: []u8) []const u8 {
        var w: std.Io.Writer = .fixed(buf);
        for (t.kind[0..t.n], t.version[0..t.n]) |k, v| w.print("{c}{d}", .{ k, v }) catch break;
        return w.buffered();
    }
};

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
    observer: ?pgmigrate.Options.Observer = null,
    repeatable: []const Migration = &.{},
    values: []const pgmigrate.Placeholder = &.{},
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
        var o: pgmigrate.Options = .{ .observer = r.observer, .repeatable = r.repeatable, .placeholders = .{ .values = r.values } };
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

/// A session that waits for an advisory lock another holds (and keeps it when it gets it).
const Waiter = struct {
    c: *Conn,
    sql: []const u8,

    fn run(w: *Waiter) void {
        _ = w.c.exec(w.sql, .{}) catch {};
    }
};

fn textInto(c: *Conn, buf: []u8, sql: []const u8) ![]const u8 {
    var rows = try c.query(sql, .{});
    defer rows.deinit();
    var n: usize = 0;
    while (try rows.next()) |r| {
        const v = r.get(0) orelse "";
        n = @min(v.len, buf.len);
        @memcpy(buf[0..n], v[0..n]);
    }
    return buf[0..n];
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
        check(std.mem.find(u8, fault.message(), "\"nic\"") != null, "fault message: {s}", .{fault.message()});
        check(try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'half'") == 0, "half of a file stayed", .{});
        check((try pgmigrate.inspect(c, &bad, .{})).state.pending == 1, "the failed one still waits", .{});
        {
            // a wrong file is not a table in use: no second try
            var tape: Tape = .{};
            expectErr(error.ServerError, pgmigrate.apply(c, &bad, .{ .observer = tape.observer() }, &fault), "a wrong file, observed");
            check(tape.retries == 0 and std.mem.eql(u8, &fault.sqlstate, "42703"), "a wrong file was tried {d} more times", .{tape.retries});
            // the message keeps whole characters: 801 bytes of the server's, 512 fit, a character of two
            // bytes straddles the end
            const wide = four("DO $$ BEGIN RAISE EXCEPTION '%', 'a' || repeat('\u{e9}', 400); END $$");
            expectErr(error.ServerError, pgmigrate.apply(c, &wide, .{}, &fault), "a long message");
            check(fault.message().len == 511 and fault.message()[0] == 'a' and std.unicode.utf8ValidateSlice(fault.message()) and fault.line == 0, "a long message: {d} bytes, line {d}", .{ fault.message().len, fault.line });
            // exactly the buffer
            const exact = four("DO $$ BEGIN RAISE EXCEPTION '%', repeat('b', 512); END $$");
            expectErr(error.ServerError, pgmigrate.apply(c, &exact, .{}, &fault), "a message of 512 bytes");
            check(fault.message().len == 512 and fault.version == 4, "a message of 512 bytes: {d}", .{fault.message().len});
        }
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

    step("target");
    {
        // Flyway's `target`: stops at N, a later apply goes on, below the database's version is nothing
        const c = try x.fresh("target");
        defer c.close();
        check(try pgmigrate.apply(c, &files, .{ .target = 2 }, &fault) == 2, "target 2", .{});
        check(try count(c, "SELECT count(*) FROM schema_history") == 2, "target 2: rows", .{});
        check(try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'a_t'") == 0, "target 2: the third ran", .{});
        check((try pgmigrate.inspect(c, &files, .{ .target = 2 })).state == .current, "target 2: current", .{});
        check((try pgmigrate.inspect(c, &files, .{})).state.pending == 1, "target 2: one waits", .{});
        check(try pgmigrate.apply(c, &files, .{ .target = 1 }, &fault) == 0, "a target below the database", .{});
        check(try pgmigrate.apply(c, &files, .{ .target = 0 }, &fault) == 0, "target 0", .{});
        check(try count(c, "SELECT count(*) FROM schema_history") == 2, "below: rows", .{});
        check(try pgmigrate.apply(c, &files, .{ .target = 99 }, &fault) == 1, "a target past the list continues", .{});
        check(try count(c, "SELECT count(*) FROM pg_index WHERE indexrelid = 'a_t'::regclass AND indisvalid") == 1, "the third, after the target", .{});
        check((try pgmigrate.inspect(c, &files, .{})).state == .current, "target: all done", .{});
    }

    step("placeholders");
    {
        // Flyway's placeholders: the replaced text runs (in a transaction and outside one), the checksum is of the file as written
        const c = try x.fresh("placeholders");
        defer c.close();
        const fs = pgmigrate.list(&.{
            .{ .file = "0001_a.sql", .sql = "CREATE SCHEMA ${s};\nCREATE TABLE ${S}.t (id int, note text DEFAULT '${note}')" },
            .{ .file = "0002_i.sql", .sql = "-- pgmigrate: no-transaction\nCREATE INDEX CONCURRENTLY IF NOT EXISTS t_${ix} ON ${s}.t (id)" },
        });
        const vals = [_]pgmigrate.Placeholder{ .{ .name = "s", .value = "app" }, .{ .name = "note", .value = "plain" }, .{ .name = "ix", .value = "id" } };
        // one without a value stops the run before anything is done
        expectErr(error.UnknownPlaceholder, pgmigrate.apply(c, &fs, .{ .placeholders = .{ .values = vals[0..2] } }, &fault), "an unknown placeholder");
        check(fault.version == 2 and std.mem.eql(u8, fault.message(), "${ix}"), "unknown placeholder fault: {d} {s}", .{ fault.version, fault.message() });
        check(try count(c, "SELECT count(*) FROM pg_namespace WHERE nspname = 'app'") == 0 and try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'schema_history'") == 0, "unknown placeholder: something was done", .{});
        check(try pgmigrate.apply(c, &fs, .{ .placeholders = .{ .values = &vals } }, &fault) == 2, "placeholders applied", .{});
        check(try count(c, "SELECT count(*) FROM app.t") == 0, "the table of the replaced name", .{});
        check(try count(c, "SELECT count(*) FROM pg_index WHERE indexrelid = 'app.t_id'::regclass AND indisvalid") == 1, "the index outside a transaction", .{});
        check(try count(c, "SELECT count(*) FROM pg_attrdef d WHERE d.adrelid = 'app.t'::regclass AND pg_get_expr(d.adbin, d.adrelid) = '''plain''::text'") == 1, "a value in a string", .{});
        var sums: [64]u8 = undefined;
        const got = try textInto(c, &sums, "SELECT checksum FROM schema_history WHERE version = 1");
        check(std.mem.eql(u8, got, &fs[0].checksum()), "the checksum is of the file as written: {s}", .{got});
        // another value is no difference
        const other = [_]pgmigrate.Placeholder{ .{ .name = "s", .value = "zz" }, .{ .name = "note", .value = "n" }, .{ .name = "ix", .value = "q" } };
        check((try pgmigrate.inspect(c, &fs, .{ .placeholders = .{ .values = &other } })).state == .current, "another value: current", .{});
        check(try pgmigrate.apply(c, &fs, .{ .placeholders = .{ .values = &other } }, &fault) == 0, "another value: nothing to do", .{});
        // none passed: the text is the server's to read (`${` is a syntax error there)
        const c2 = try x.fresh("placeholders_off");
        defer c2.close();
        expectErr(error.ServerError, pgmigrate.apply(c2, &fs, .{}, &fault), "no placeholders passed");
        check(fault.version == 1 and std.mem.eql(u8, &fault.sqlstate, "42601"), "no placeholders: {d} {s}", .{ fault.version, fault.sqlstate });
    }

    step("code");
    {
        // a version that is a function: inside the version's transaction, rolled back with its row when it fails
        const c = try x.fresh("code");
        defer c.close();
        const Probe = struct {
            var in_tx: bool = false;
            var fail: bool = true;
            fn fix(_: ?*anyopaque, conn: *Conn) anyerror!void {
                in_tx = conn.transactionStatus() == .in_transaction;
                _ = try conn.exec("UPDATE prices SET amount = amount * 2", .{});
                _ = try conn.exec("INSERT INTO prices VALUES (7)", .{});
                if (fail) return error.NotToday;
            }
            fn broken(_: ?*anyopaque, conn: *Conn) anyerror!void {
                _ = try conn.exec("INSERT INTO prices VALUES (8)", .{});
                _ = try conn.exec("INSERT INTO nowhere VALUES (1)", .{});
            }
        };
        const base = pgmigrate.list(&.{
            .{ .file = "0001_prices.sql", .sql = "CREATE TABLE prices (amount int); INSERT INTO prices VALUES (1), (2)" },
            .{ .file = "0002_double.code", .code = .{ .func = Probe.fix, .identity = "double 1" } },
            .{ .file = "0003_after.sql", .sql = "CREATE TABLE after (id int)" },
        });
        expectErr(error.CodeFailed, pgmigrate.apply(c, &base, .{}, &fault), "a code version that fails");
        check(fault.version == 2 and fault.code_error != null and std.mem.eql(u8, fault.code_error.?, "NotToday"), "code fault: {d}", .{fault.version});
        check(Probe.in_tx, "the code ran outside a transaction", .{});
        check(try count(c, "SELECT count(*) FROM prices") == 2 and try count(c, "SELECT sum(amount) FROM prices") == 3, "the work of the failed code stayed", .{});
        check(try count(c, "SELECT count(*) FROM schema_history") == 1, "the row of the failed code stayed", .{});
        // a server error inside the code is the server's
        var broken = base;
        broken[1].code.?.func = Probe.broken;
        expectErr(error.ServerError, pgmigrate.apply(c, &broken, .{}, &fault), "a server error in the code");
        check(fault.version == 2 and std.mem.eql(u8, &fault.sqlstate, "42P01"), "code server error: {d} {s}", .{ fault.version, fault.sqlstate });
        check(try count(c, "SELECT count(*) FROM prices") == 2, "the insert before the server error stayed", .{});
        // mended: committed with its row, and the file after it runs
        Probe.fail = false;
        check(try pgmigrate.apply(c, &base, .{}, &fault) == 2, "the mended code", .{});
        check(try count(c, "SELECT sum(amount) FROM prices") == 13 and try count(c, "SELECT count(*) FROM prices") == 3, "the work of the code", .{});
        check(try count(c, "SELECT count(*) FROM schema_history WHERE version = 2 AND name = 'double' AND checksum = encode(sha256('double 1'), 'hex')") == 1, "the code's row", .{});
        check(try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'after'") == 1, "the file after the code", .{});
        var changed = base;
        changed[1].code.?.identity = "double 2";
        check((try pgmigrate.inspect(c, &changed, .{})).state.differs.version == 2, "a changed identity", .{});
    }

    step("repeatable");
    {
        // Flyway's repeatable migrations: after the versions, again when the text changes, each run a row
        const c = try x.fresh("rep");
        defer c.close();
        const vs = pgmigrate.list(&.{.{ .file = "0001_a.sql", .sql = "CREATE TABLE a (id int, note text)" }});
        const rs = pgmigrate.listRepeatable(&.{
            .{ .file = "R__view.sql", .sql = "CREATE OR REPLACE VIEW av AS SELECT ${col} AS c FROM a" },
            .{ .file = "R__fn.sql", .sql = "CREATE OR REPLACE FUNCTION af() RETURNS int LANGUAGE sql AS 'SELECT 1'" },
        });
        var vals = [_]pgmigrate.Placeholder{.{ .name = "col", .value = "1" }};
        var o: pgmigrate.Options = .{ .repeatable = &rs, .placeholders = .{ .values = &vals }, .app_version = "9.9" };
        const before = try pgmigrate.inspect(c, &vs, o);
        check(before.state == .pending and before.repeatable_pending == 2, "repeatable before: {any} {d}", .{ before.state, before.repeatable_pending });
        var tape: Tape = .{};
        o.observer = tape.observer();
        check(try pgmigrate.apply(c, &vs, o, &fault) == 1, "repeatable: the versions", .{});
        var sbuf: [32]u8 = undefined;
        check(std.mem.eql(u8, tape.story(&sbuf), "a1d1a0d0a0d0"), "repeatable events: {s}", .{tape.story(&sbuf)});
        o.observer = null;
        check(try count(c, "SELECT count(*) FROM schema_history_repeatable WHERE component = 'main' AND length(checksum) = 64 AND applied_by = 'postgres' AND millis >= 0 AND app_version = '9.9'") == 2, "repeatable rows", .{});
        check(try count(c, "SELECT count(*) FROM pg_views WHERE viewname = 'av'") == 1 and try count(c, "SELECT af()") == 1, "repeatable objects", .{});
        check(try count(c, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'schema_history'") == 9, "the history table changed", .{});
        check(try count(c, "SELECT count(*) FROM information_schema.table_privileges WHERE table_name = 'schema_history_repeatable' AND grantee = 'PUBLIC' AND privilege_type = 'SELECT'") == 1, "grant on the table of runs", .{});
        check(try count(c, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'schema_history_repeatable' AND column_name = 'id' AND is_identity = 'YES'") == 1, "identity id", .{});
        check(try count(c, "SELECT count(*) FROM pg_indexes WHERE tablename = 'schema_history_repeatable' AND indexdef LIKE '%(component, name, id)%'") == 1, "index on component, name, id", .{});
        check((try pgmigrate.inspect(c, &vs, o)).repeatable_pending == 0, "repeatable: nothing due", .{});
        check(try pgmigrate.apply(c, &vs, o, &fault) == 0 and try count(c, "SELECT count(*) FROM schema_history_repeatable") == 2, "repeatable: not again", .{});
        // a changed value of a placeholder runs the one that holds it, and the old row stays
        vals[0].value = "2";
        check((try pgmigrate.inspect(c, &vs, o)).repeatable_pending == 1, "repeatable: another value", .{});
        _ = try pgmigrate.apply(c, &vs, o, &fault);
        check(try count(c, "SELECT count(*) FROM schema_history_repeatable") == 3 and try count(c, "SELECT count(*) FROM schema_history_repeatable WHERE name = 'view'") == 2, "repeatable: appended", .{});
        check(try count(c, "SELECT count(*) FROM pg_views WHERE viewname = 'av' AND definition LIKE '%2%'") == 1, "repeatable: the new text ran", .{});
        // the latest row of a name is its state
        check((try pgmigrate.inspect(c, &vs, o)).repeatable_pending == 0, "repeatable: the latest row decides", .{});
        vals[0].value = "1";
        check((try pgmigrate.inspect(c, &vs, o)).repeatable_pending == 1, "repeatable: the old value is a change again", .{});
        vals[0].value = "2";
        // one that fails rolls back with its row; the versions and the other repeatable stay
        var bad = rs;
        bad[1].sql = "CREATE OR REPLACE VIEW av AS SELECT nope FROM a";
        o.repeatable = &bad;
        expectErr(error.ServerError, pgmigrate.apply(c, &vs, o, &fault), "a failing repeatable");
        check(fault.version == 0 and fault.migration != null and std.mem.eql(u8, fault.migration.?.name, "view") and std.mem.eql(u8, &fault.sqlstate, "42703"), "repeatable fault: {s}", .{fault.sqlstate});
        check(try count(c, "SELECT count(*) FROM schema_history_repeatable") == 3 and try count(c, "SELECT count(*) FROM pg_views WHERE viewname = 'av' AND definition LIKE '%2%'") == 1, "repeatable: the failed one stayed", .{});
        // a database whose history was made without them: the history is as it was, the table of runs comes
        const c2 = try x.fresh("rep_late");
        defer c2.close();
        check(try pgmigrate.apply(c2, &vs, .{}, &fault) == 1, "late: the versions", .{});
        check(try count(c2, "SELECT count(*) FROM pg_class WHERE relname = 'schema_history_repeatable'") == 0, "late: a table of runs without a use", .{});
        o.repeatable = &rs;
        vals[0].value = "1";
        check(try pgmigrate.apply(c2, &vs, o, &fault) == 0, "late: apply", .{});
        check(try count(c2, "SELECT count(*) FROM schema_history_repeatable") == 2, "late: the runs", .{});
        // the target does not hold them back
        const c3 = try x.fresh("rep_target");
        defer c3.close();
        const v2 = pgmigrate.list(&.{
            .{ .file = "0001_a.sql", .sql = "CREATE TABLE a (id int, note text)" },
            .{ .file = "0002_b.sql", .sql = "CREATE TABLE b (id int)" },
        });
        check(try pgmigrate.apply(c3, &v2, .{ .target = 1, .repeatable = &rs, .placeholders = .{ .values = &vals } }, &fault) == 1, "rep target", .{});
        check(try count(c3, "SELECT count(*) FROM schema_history_repeatable") == 2 and try count(c3, "SELECT count(*) FROM pg_class WHERE relname = 'b'") == 0, "the target and the repeatable", .{});
        // 10 programs at once: each repeatable file runs once
        const c4 = try x.fresh("rep_many");
        defer c4.close();
        var runners: [10]Runner = undefined;
        var threads: [10]std.Thread = undefined;
        for (&runners, &threads) |*r, *t| {
            r.* = .{ .port = server.port, .gpa = gpa, .io = io, .db = "rep_many", .migrations = &vs, .repeatable = &rs, .values = &vals };
            t.* = try std.Thread.spawn(.{}, Runner.run, .{r});
        }
        for (&runners, &threads) |*r, t| {
            t.join();
            if (r.err) |e| check(false, "a repeatable runner: {t} {s}", .{ e, r.fault.message() });
        }
        check(try count(c4, "SELECT count(*) FROM schema_history_repeatable") == 2, "10 programs: runs {d}", .{try count(c4, "SELECT count(*) FROM schema_history_repeatable")});
    }

    step("repeatable script");
    {
        // the script for psql: a repeatable file runs when its latest row has another checksum, so a second run changes nothing
        const c = try x.fresh("rep_script");
        defer c.close();
        const vs = pgmigrate.list(&.{.{ .file = "0001_a.sql", .sql = "CREATE TABLE a (id int)" }});
        const rs = pgmigrate.listRepeatable(&.{.{ .file = "R__view.sql", .sql = "CREATE OR REPLACE VIEW av AS SELECT ${col} AS c FROM a" }});
        const vals = [_]pgmigrate.Placeholder{.{ .name = "col", .value = "1" }};
        var text: std.Io.Writer.Allocating = .init(gpa);
        defer text.deinit();
        try pgmigrate.writeScript(&text.writer, &vs, 0, .{ .repeatable = &rs, .placeholders = .{ .values = &vals } });
        const path = ".zig-cache/pgmigrate-interop-rep.sql";
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = text.written() });
        defer std.Io.Dir.cwd().deleteFile(io, path) catch {};
        var pbuf: [80]u8 = undefined;
        const dest = try std.mem.print(&pbuf, "{s}:/tmp/r.sql", .{server.id[0..12]});
        gpa.free(try run(gpa, io, env, &.{ "podman", "cp", path, dest }));
        var port_buf: [8]u8 = undefined;
        const psql = [_][]const u8{ "podman", "exec", server.id[0..12], "psql", "-X", "-q", "-h", "127.0.0.1", "-p", try std.mem.print(&port_buf, "{d}", .{server.port}), "-U", "postgres", "-d", "rep_script", "-f", "/tmp/r.sql" };
        gpa.free(try run(gpa, io, env, &psql));
        check(try count(c, "SELECT count(*) FROM schema_history_repeatable") == 1 and try count(c, "SELECT count(*) FROM pg_views WHERE viewname = 'av'") == 1, "the script's repeatable", .{});
        check((try pgmigrate.inspect(c, &vs, .{ .repeatable = &rs, .placeholders = .{ .values = &vals } })).repeatable_pending == 0, "the script's checksum is the module's", .{});
        // the versions part stops a second run (as before), so the run of the repeatable part alone is tried with the versions skipped
        text.clearRetainingCapacity();
        try pgmigrate.writeScript(&text.writer, &vs, 1, .{ .repeatable = &rs, .placeholders = .{ .values = &vals } });
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = text.written() });
        gpa.free(try run(gpa, io, env, &.{ "podman", "cp", path, dest }));
        gpa.free(try run(gpa, io, env, &psql));
        check(try count(c, "SELECT count(*) FROM schema_history_repeatable") == 1, "a second run of the script ran the repeatable again", .{});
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
        // Both connect BEFORE the one that will hold the lock, so that their backends come first in
        // pg_stat_activity: a query that took the first row it saw would take one of these.
        const elsewhere = try x.fresh("elsewhere");
        defer elsewhere.close();
        const wc = try connect(gpa, io, server.port, "ended", "postgres");
        const slow = four("CREATE TABLE d (id int); SELECT pg_sleep(60)");
        var r: Runner = .{ .port = server.port, .gpa = gpa, .io = io, .db = "ended", .migrations = &slow };
        const t = try std.Thread.spawn(.{}, Runner.run, .{&r});
        for (0..100) |_| {
            if (try count(c, "SELECT count(*) FROM pg_stat_activity WHERE datname = 'ended' AND wait_event = 'PgSleep'") == 1) break;
            try io.sleep(.fromMilliseconds(50), .awake);
        } else check(false, "the slow file did not start", .{});
        // The same number held in another database, and a foreign session waiting for it in this one:
        // neither is the one that holds the lock here.
        var kb: [24]u8 = undefined;
        var lock_sql: [64]u8 = undefined;
        const take = std.mem.print(&lock_sql, "SELECT pg_advisory_lock({s})", .{std.mem.print(&kb, "{d}", .{pgmigrate.lockKey(.{})}) catch unreachable}) catch unreachable;
        try exec(elsewhere, take);
        var waiter: Waiter = .{ .c = wc, .sql = take };
        const wt = try std.Thread.spawn(.{}, Waiter.run, .{&waiter});
        for (0..100) |_| {
            if (try count(c, "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted") == 1) break;
            try io.sleep(.fromMilliseconds(50), .awake);
        } else check(false, "the foreign waiter did not queue", .{});
        // a short wait for the one that holds the lock
        var holder: pgmigrate.Holder = .{};
        expectErr(error.Busy, pgmigrate.apply(c, &slow, .{ .wait = .fromMilliseconds(300), .holder = &holder }, &fault), "a held lock");
        // the one that holds it: the backend of the runner, which is in pg_sleep
        {
            var wbuf: [200]u8 = undefined;
            const want = try textInto(c, &wbuf, "SELECT pid::text || '|' || application_name || '|' || state || '|' || (backend_start IS NOT NULL)::text FROM pg_stat_activity WHERE datname = 'ended' AND wait_event = 'PgSleep'");
            var buf: [200]u8 = undefined;
            const got = std.mem.print(&buf, "{d}|{s}|{s}|{}", .{ holder.pid, holder.applicationName(), holder.state(), holder.backendStart().len > 0 }) catch "";
            check(holder.found() and std.mem.eql(u8, got, want), "the holder of the lock: got '{s}', the server has '{s}'", .{ got, want });
            check(holder.queryStart().len > 0 and holder.pid != 0, "the holder's query_start", .{});
        }
        // told with the holder known: the observer reads it at every `waiting`
        {
            const Seen = struct {
                var pid: u32 = 0;
                fn f(ctx: ?*anyopaque, e: pgmigrate.Event) bool {
                    if (e == .waiting) pid = @as(*pgmigrate.Holder, @ptrCast(@alignCast(ctx.?))).pid;
                    return true;
                }
            };
            var h2: pgmigrate.Holder = .{};
            expectErr(error.Busy, pgmigrate.apply(c, &slow, .{ .wait = .fromMilliseconds(300), .holder = &h2, .observer = .{ .ctx = &h2, .func = Seen.f } }, &fault), "a held lock, observed");
            check(Seen.pid != 0 and Seen.pid == holder.pid, "the observer saw holder {d}, not {d}", .{ Seen.pid, holder.pid });
        }
        const Stop = struct {
            fn no(_: ?*anyopaque, e: pgmigrate.Event) bool {
                return e != .waiting;
            }
        };
        expectErr(error.Stopped, pgmigrate.apply(c, &slow, .{ .observer = .{ .func = Stop.no } }, &fault), "stopped while waiting");
        // another component does not wait
        const second = pgmigrate.list(&.{.{ .file = "1_other.sql", .sql = "CREATE TABLE other (id int)" }});
        var untouched: pgmigrate.Holder = .{ .pid = 99 };
        check(try pgmigrate.apply(c, &second, .{ .component = "second", .wait = .fromMilliseconds(0), .holder = &untouched }, &fault) == 1, "the other component waited", .{});
        check(untouched.pid == 99, "a free lock asked for its holder", .{});
        try exec(c, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'ended' AND wait_event = 'PgSleep'");
        t.join();
        wt.join();
        wc.close(); // it holds the lock now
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
        // The server says "in a transaction" again; it is not the module's.
        const again = four("CREATE TABLE IF NOT EXISTS p (id int); COMMIT; BEGIN; CREATE TABLE q2 (id int)");
        expectErr(error.TransactionEnded, pgmigrate.apply(c, &again, .{}, &fault), "a file with COMMIT and BEGIN");
        check((try pgmigrate.inspect(c, &again, .{})).applied == 3, "a file with COMMIT and BEGIN was recorded", .{});
    }

    step("an index left invalid");
    {
        const c = try x.fresh("invalid");
        defer c.close();
        _ = try pgmigrate.apply(c, &files, .{}, &fault);
        try exec(c, "CREATE TABLE twice (i int)");
        try exec(c, "INSERT INTO twice VALUES (1), (1)");
        expectErr(error.ServerError, exec(c, "CREATE UNIQUE INDEX CONCURRENTLY twice_i ON twice (i)"), "a unique index over equal rows");
        check(try count(c, "SELECT count(*) FROM pg_index WHERE indexrelid = 'twice_i'::regclass AND NOT indisvalid") == 1, "the server left no invalid index", .{});
        const index = four("-- pgmigrate: no-transaction\nCREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS twice_i ON twice (i)");
        expectErr(error.InvalidIndex, pgmigrate.apply(c, &index, .{}, &fault), "an invalid index");
        check((try pgmigrate.inspect(c, &index, .{})).applied == 3, "an invalid index was recorded", .{});
        try exec(c, "DROP INDEX twice_i");
        try exec(c, "DELETE FROM twice WHERE ctid = (SELECT min(ctid) FROM twice)");
        check(try pgmigrate.apply(c, &index, .{}, &fault) == 1, "after the index was dropped", .{});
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

    step("observer");
    {
        // the order of the events, and `false` after a file is applied: stopped before the next, but
        // not after the last
        const c = try x.fresh("obs");
        defer c.close();
        var buf: [64]u8 = undefined;
        var tape: Tape = .{};
        check(try pgmigrate.apply(c, &files, .{ .observer = tape.observer() }, &fault) == 3, "observed run", .{});
        check(std.mem.eql(u8, tape.story(&buf), "a1d1a2d2a3d3"), "events: {s}", .{tape.story(&buf)});

        const c2 = try x.fresh("obs2");
        defer c2.close();
        tape = .{ .stop_after = 2 };
        expectErr(error.Stopped, pgmigrate.apply(c2, &files, .{ .observer = tape.observer() }, &fault), "stopped after 2");
        check(std.mem.eql(u8, tape.story(&buf), "a1d1a2d2"), "events: {s}", .{tape.story(&buf)});
        check(try count(c2, "SELECT count(*) FROM schema_history") == 2, "stopped: the applied ones stay", .{});

        const c3 = try x.fresh("obs3");
        defer c3.close();
        tape = .{ .stop_after = 3 };
        check(try pgmigrate.apply(c3, &files, .{ .observer = tape.observer() }, &fault) == 3, "no after the last one is no stop", .{});
        check(try count(c3, "SELECT count(*) FROM schema_history") == 3, "the last one is there", .{});
    }

    step("nothing to apply");
    {
        // no versions at all: nothing is made, not even the history
        const c = try x.fresh("nothing");
        defer c.close();
        check(try pgmigrate.apply(c, &[_]Migration{}, .{}, &fault) == 0, "no migrations", .{});
        check(try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'schema_history'") == 0, "a history for nothing", .{});
    }

    step("history of version 0");
    {
        const c = try x.fresh("zero");
        defer c.close();
        _ = try pgmigrate.apply(c, files[0..1], .{}, &fault);
        try exec(c, "ALTER TABLE schema_history DROP CONSTRAINT schema_history_version_check");
        try exec(c, "INSERT INTO schema_history (component, version, name, checksum) VALUES ('main', 0, 'x', 'y')");
        expectErr(error.BadHistory, pgmigrate.inspect(c, &files, .{}), "a version 0 in the history");
    }

    step("a long setting");
    {
        // the caller's search_path of 256, 257 and 5000 bytes (the module once refused more than 256) is kept and comes back
        const c = try x.fresh("longset");
        defer c.close();
        for ([_]usize{ 256, 257, 5000 }, 1..) |len, i| {
            var sql_buf: [96]u8 = undefined;
            try exec(c, try std.fmt.bufPrint(&sql_buf, "SELECT set_config('search_path', 'public' || repeat(' ', {d}), false)", .{len - 6}));
            check(try count(c, "SELECT length(current_setting('search_path'))") == len, "the setting is not {d} bytes", .{len});
            check(try pgmigrate.apply(c, files[0..i], .{}, &fault) == 1, "a setting of {d} bytes", .{len});
            check(try count(c, "SELECT length(current_setting('search_path'))") == len, "the setting of {d} bytes did not come back", .{len});
        }
    }

    step("a file that opens a transaction");
    {
        // outside a transaction, a file whose one statement is BEGIN leaves the connection in one:
        // it is rolled back at the end, the caller's connection is idle
        const c = try x.fresh("opentx");
        defer c.close();
        try exec(c, "SET lock_timeout = 77");
        const open = [_]Migration{try Migration.parse(.{ .file = "0001_open.sql", .sql = "-- pgmigrate: no-transaction\nBEGIN" })};
        _ = pgmigrate.apply(c, &open, .{}, &fault) catch {};
        check(c.transactionStatus() == .idle, "the connection was left in a transaction: {t}", .{c.transactionStatus()});
        check(try count(c, "SELECT count(*) WHERE current_setting('lock_timeout') = '77ms'") == 1, "the caller's lock_timeout did not come back", .{});
        check(try count(c, "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'") == 0, "the lock stayed", .{});
    }

    step("retries");
    {
        const c = try x.fresh("retries");
        defer c.close();
        _ = try pgmigrate.apply(c, &files, .{}, &fault);
        const d = try connect(gpa, io, server.port, "retries", "postgres");
        defer d.close();
        const slow = four("SELECT pg_sleep(0.1); ALTER TABLE a ADD COLUMN z int");
        try exec(d, "BEGIN");
        try exec(d, "LOCK TABLE a IN ACCESS SHARE MODE");
        var tape: Tape = .{};
        const t0 = std.Io.Clock.awake.now(io);
        expectErr(error.ServerError, pgmigrate.apply(c, &slow, .{ .lock_timeout_ms = 100, .lock_tries = 3, .observer = tape.observer() }, &fault), "three tries");
        const took = t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
        check(tape.retries == 2 and std.mem.eql(u8, &fault.sqlstate, "55P03") and fault.version == 4, "three tries: {d} retries, {s}", .{ tape.retries, fault.sqlstate });
        // three files of 0.2 s and a pause before each new try
        check(took >= 1400, "three tries took {d} ms: no pause between them", .{took});
        // 0 tries is one
        tape = .{};
        expectErr(error.ServerError, pgmigrate.apply(c, &slow, .{ .lock_timeout_ms = 100, .lock_tries = 0, .observer = tape.observer() }, &fault), "no tries");
        check(tape.retries == 0, "no tries, {d} retries", .{tape.retries});
        try exec(d, "ROLLBACK");
        check(try pgmigrate.apply(c, &slow, .{ .lock_tries = 0 }, &fault) == 1, "a file is tried once at least", .{});
    }

    step("deadlock");
    {
        // the file locks a, then waits for b, which the other connection holds, and the other asks for
        // a: the server breaks it by ending the one that has waited longer, the file; it is tried again
        const c = try x.fresh("deadlock");
        defer c.close();
        _ = try pgmigrate.apply(c, &files, .{}, &fault);
        const d = try connect(gpa, io, server.port, "deadlock", "postgres");
        defer d.close();
        const cross = four("LOCK TABLE a IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(0.3); LOCK TABLE b IN ACCESS EXCLUSIVE MODE");
        try exec(d, "BEGIN");
        try exec(d, "LOCK TABLE b IN ACCESS EXCLUSIVE MODE");
        var tape: Tape = .{};
        var r: Runner = .{ .port = server.port, .gpa = gpa, .io = io, .db = "deadlock", .migrations = &cross, .observer = tape.observer() };
        const t = try std.Thread.spawn(.{}, Runner.run, .{&r});
        for (0..200) |_| {
            if (try count(c, "SELECT count(*) FROM pg_locks WHERE NOT granted AND relation = 'b'::regclass") == 1) break;
            try io.sleep(.fromMilliseconds(50), .awake);
        } else check(false, "the file did not wait for b", .{});
        try exec(d, "LOCK TABLE a IN ACCESS EXCLUSIVE MODE");
        try exec(d, "ROLLBACK");
        t.join();
        check(r.err == null and r.applied == 1, "after a deadlock: {any} {d}", .{ r.err, r.applied });
        check(tape.retries == 1 and std.mem.eql(u8, &r.fault.sqlstate, "40P01"), "after a deadlock: {d} retries, {s}", .{ tape.retries, r.fault.sqlstate });
    }

    step("baseline: lock, whole list, one transaction");
    {
        // the lock of the component: another session holds it, the baseline waits and gives up
        const c = try x.fresh("blocked");
        defer c.close();
        const d = try connect(gpa, io, server.port, "blocked", "postgres");
        defer d.close();
        var kb: [24]u8 = undefined;
        var sql: [64]u8 = undefined;
        const key = try std.mem.print(&kb, "{d}", .{pgmigrate.lockKey(.{})});
        try exec(d, try std.mem.print(&sql, "SELECT pg_advisory_lock({s})", .{key}));
        var tape: Tape = .{};
        expectErr(error.Busy, pgmigrate.baseline(c, &files, 1, .{ .wait = .fromMilliseconds(1000), .observer = tape.observer() }), "a baseline under a held lock");
        // told with every try, a try every 200 ms: a handful, not a loop without a pause
        check(tape.waits >= 2 and tape.waits <= 10, "waiting told {d} times in a second", .{tape.waits});
        check(try count(c, "SELECT count(*) FROM pg_class WHERE relname = 'schema_history'") == 0, "a refused baseline wrote", .{});
        try exec(d, "SELECT pg_advisory_unlock_all()");
        try pgmigrate.baseline(c, &files, 1, .{});
        check(try count(c, "SELECT count(*) FROM schema_history") == 1, "the baseline after the lock was freed", .{});

        // the last version is a version
        const c2 = try x.fresh("whole");
        defer c2.close();
        try exec(c2, "CREATE TABLE a (id int PRIMARY KEY, t text)");
        try pgmigrate.baseline(c2, &files, 3, .{});
        check((try pgmigrate.inspect(c2, &files, .{})).state == .current, "a baseline of every version", .{});
        check(try count(c2, "SELECT count(*) FROM schema_history WHERE millis IS NULL") == 3, "baseline rows", .{});

        // one transaction: a version that cannot be written takes the ones before it back
        const c3 = try x.fresh("atomic");
        defer c3.close();
        try exec(c3, "CREATE TABLE schema_history (component text NOT NULL, version integer NOT NULL, name text NOT NULL, checksum text NOT NULL, compatible boolean NOT NULL DEFAULT false, applied_at timestamptz NOT NULL DEFAULT now(), applied_by text NOT NULL DEFAULT current_user, app_version text, millis integer, PRIMARY KEY (component, version), CHECK (version < 2))");
        expectErr(error.ServerError, pgmigrate.baseline(c3, &files, 2, .{}), "a baseline that fails in the second row");
        check(try count(c3, "SELECT count(*) FROM schema_history") == 0, "a baseline that failed left a row", .{});
        check(c3.transactionStatus() == .idle, "a baseline that failed left a transaction", .{});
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
