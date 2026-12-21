// SPDX-License-Identifier: MIT

//! LIVE oracle for `numseries`: the PostgreSQL server of the pinned release,
//! in its container, driven through `pg`.
//!
//! ## What it checks
//!
//!   - **Gapless.** Numbers taken in a transaction that rolls back come back
//!     (the next one is the same); committed ones move on; a new day starts
//!     at 1; the pattern `{YY}{MM}{DD}{####}` gives `2612160001`.
//!   - **Serialized.** While one transaction holds a number of a series, a
//!     second one waiting for the same series runs into its `lock_timeout`
//!     (55P03); another series is not held up.
//!   - **Concurrent writers.** 8 threads, each on its own connection, take
//!     numbers in transactions that store a document and commit, or roll
//!     back every third time: the stored documents carry exactly 1…N, no
//!     gap, no duplicate, and the counter ends at N.
//!   - **Sequence mode.** Refuses to run inside a transaction; outside it
//!     every call uses a number up.
//!   - **A full counter.** `{#}` hands out 1…9, then `CounterExhausted`, and
//!     the counter stays at 9.
//!   - **Wrong state.** Gapless outside a transaction is refused.
//!   - **The table.** An invalid date takes no number; the counter table refuses
//!     a counter of 0 (23514); a table name needing quotes works in all three
//!     calls and one with a NUL byte is `BadTableName` in each.
//!
//! ## Usage
//!
//!     zig build interop-numseries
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
const numseries = @import("numseries");
const net = std.Io.net;

const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";

var failures: std.atomic.Value(usize) = .init(0);

fn check(ok: bool, comptime what: []const u8, args: anytype) void {
    if (ok) return;
    std.debug.print("FAIL: " ++ what ++ "\n", args);
    _ = failures.fetchAdd(1, .monotonic);
}

const store: numseries.Store = .{};
const dec16: numseries.Date = .{ .year = 2026, .month = 12, .day = 16 };
const dec17: numseries.Date = .{ .year = 2026, .month = 12, .day = 17 };

fn eqNum(got: anyerror![]const u8, want: []const u8) bool {
    const g = got catch return false;
    return std.mem.eql(u8, g, want);
}

const Worker = struct {
    port: u16,
    gpa: std.mem.Allocator,
    io: std.Io,
    series: numseries.Series,
    index: usize,
    committed: usize = 0,
    err: ?anyerror = null,

    fn run(w: *Worker) void {
        w.work() catch |e| {
            w.err = e;
        };
    }

    fn work(w: *Worker) !void {
        const c = try connect(w.gpa, w.io, w.port);
        defer c.close();
        for (0..30) |i| {
            try exec(c, "BEGIN");
            var buf: [32]u8 = undefined;
            const n = try store.next(c, w.series, dec16, &buf);
            _ = try c.exec("INSERT INTO doc (number) VALUES ($1)", .{ .values = &.{n} });
            if ((i + w.index) % 3 == 0) {
                try exec(c, "ROLLBACK");
            } else {
                try exec(c, "COMMIT");
                w.committed += 1;
            }
        }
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
        std.debug.print("interop-numseries: {d} leaked allocation(s)\n", .{leaks});
        return 1;
    }
    return rc;
}

fn checks(init: std.process.Init, gpa: std.mem.Allocator) !u8 {
    const io = init.io;
    const env = init.environ_map;

    const podman_version = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-numseries: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(podman_version);
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-numseries: pulling {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "pull", "-q", image }));
    }

    std.debug.print("interop-numseries: step server\n", .{});
    var server = try Server.start(gpa, io, env);
    defer server.stop(gpa, io, env);

    const a = try connect(gpa, io, server.port);
    defer a.close();
    const b = try connect(gpa, io, server.port);
    defer b.close();
    try store.ensure(a);
    try store.ensure(a); // a second time is fine

    const fv: numseries.Series = .{ .code = "FV", .pattern = try .parse("{YY}{MM}{DD}{####}") };
    const other: numseries.Series = .{ .code = "OBJ", .pattern = try .parse("OBJ{YYYY}{#####}") };
    var buf: [32]u8 = undefined;

    std.debug.print("interop-numseries: step gapless\n", .{});
    if (store.next(a, fv, dec16, &buf)) |_| check(false, "gapless outside a transaction was allowed", .{}) else |e| check(e == error.NotInTransaction, "gapless outside: {t}", .{e});
    // a failed transaction is named as such, in both modes
    try exec(a, "BEGIN");
    _ = a.exec("SELECT 1/0", .{}) catch {};
    if (store.next(a, fv, dec16, &buf)) |_| check(false, "gapless in a failed transaction was allowed", .{}) else |e| check(e == error.TransactionFailed, "gapless, failed transaction: {t}", .{e});
    try exec(a, "ROLLBACK");
    try exec(a, "BEGIN");
    check(eqNum(store.next(a, fv, dec16, &buf), "2612160001"), "the first number is not 2612160001", .{});
    check(eqNum(store.next(a, fv, dec16, &buf), "2612160002"), "second in the same transaction", .{});
    try exec(a, "ROLLBACK");
    check((try store.last(a, fv, dec16)) == 0, "rollback left a counter", .{});
    try exec(a, "BEGIN");
    check(eqNum(store.next(a, fv, dec16, &buf), "2612160001"), "after rollback the number comes back", .{});
    try exec(a, "COMMIT");
    try exec(a, "BEGIN");
    check(eqNum(store.next(a, fv, dec16, &buf), "2612160002"), "after commit it moves on", .{});
    check(eqNum(store.next(a, fv, dec17, &buf), "2612170001"), "a new day starts at 1", .{});
    try exec(a, "COMMIT");
    check((try store.last(a, fv, dec16)) == 2, "last of the 16th", .{});

    std.debug.print("interop-numseries: step serialized\n", .{});
    try exec(a, "BEGIN");
    _ = try store.next(a, fv, dec16, &buf);
    try exec(b, "BEGIN");
    try exec(b, "SET LOCAL lock_timeout = 200");
    if (store.next(b, fv, dec16, &buf)) |_| {
        check(false, "a second writer of the same series was not held up", .{});
    } else |e| {
        const state: []const u8 = if (b.serverError()) |se| &se.sqlstate.code else "";
        check(e == error.ServerError and std.mem.eql(u8, state, "55P03"), "second writer: {t} {s}", .{ e, state });
    }
    try exec(b, "ROLLBACK");
    try exec(b, "BEGIN");
    check(eqNum(store.next(b, other, dec16, &buf), "OBJ202600001"), "another series is free", .{});
    try exec(b, "COMMIT");
    try exec(a, "ROLLBACK");

    std.debug.print("interop-numseries: step concurrent\n", .{});
    try exec(a, "CREATE TABLE doc (number text PRIMARY KEY)");
    const many: numseries.Series = .{ .code = "MANY", .pattern = try .parse("{YYYY}{MM}{DD}{######}") };
    var workers: [8]Worker = undefined;
    var threads: [8]std.Thread = undefined;
    for (&workers, &threads, 0..) |*w, *t, i| {
        w.* = .{ .port = server.port, .gpa = gpa, .io = io, .series = many, .index = i };
        t.* = try std.Thread.spawn(.{}, Worker.run, .{w});
    }
    var committed: usize = 0;
    for (&workers, &threads) |*w, t| {
        t.join();
        if (w.err) |e| check(false, "worker {d}: {t}", .{ w.index, e });
        committed += w.committed;
    }
    {
        var rows = try a.query("SELECT number FROM doc ORDER BY number", .{});
        defer rows.deinit();
        var used: std.ArrayList(u64) = .empty;
        defer used.deinit(gpa);
        while (try rows.next()) |r| {
            const m = many.pattern.match(r.get(0) orelse "") orelse {
                check(false, "a stored number does not match the pattern", .{});
                continue;
            };
            try used.append(gpa, m.counter);
        }
        check(used.items.len == committed, "stored {d}, committed {d}", .{ used.items.len, committed });
        var gap_buf: [16]u64 = undefined;
        const g = numseries.gaps(used.items, committed, &gap_buf);
        check(g.len == 0, "gaps: {any}", .{g});
        for (used.items, 1..) |v, want| check(v == want, "counter {d} at {d}", .{ v, want });
        check((try store.last(a, many, dec16)) == committed, "counter ends at N", .{});
    }
    std.debug.print("interop-numseries: {d} documents committed by 8 writers\n", .{committed});

    std.debug.print("interop-numseries: step sequence\n", .{});
    const seq: numseries.Series = .{ .code = "ORD", .pattern = try .parse("ORD{#####}"), .mode = .sequence };
    try exec(a, "BEGIN");
    if (store.next(a, seq, dec16, &buf)) |_| check(false, "sequence inside a transaction was allowed", .{}) else |e| check(e == error.InTransaction, "sequence inside: {t}", .{e});
    _ = a.exec("SELECT 1/0", .{}) catch {};
    if (store.next(a, seq, dec16, &buf)) |_| check(false, "sequence in a failed transaction was allowed", .{}) else |e| check(e == error.TransactionFailed, "sequence, failed transaction: {t}", .{e});
    try exec(a, "ROLLBACK");
    check(eqNum(store.next(a, seq, dec16, &buf), "ORD00001"), "sequence 1", .{});
    check(eqNum(store.next(a, seq, dec17, &buf), "ORD00002"), "sequence 2, never resets", .{});

    std.debug.print("interop-numseries: step exhausted\n", .{});
    const tiny: numseries.Series = .{ .code = "TINY", .pattern = try .parse("T{#}"), .mode = .sequence };
    for (1..10) |i| {
        const n = try store.next(a, tiny, dec16, &buf);
        check(n[1] == '0' + @as(u8, @intCast(i)), "tiny {d}: {s}", .{ i, n });
    }
    if (store.next(a, tiny, dec16, &buf)) |n| check(false, "tenth number {s}", .{n}) else |e| check(e == error.CounterExhausted, "full counter: {t}", .{e});
    check((try store.last(a, tiny, dec16)) == 9, "a full counter stays at 9", .{});

    std.debug.print("interop-numseries: step table\n", .{});
    // an invalid date is refused before any number is taken
    try exec(a, "BEGIN");
    const feb30: numseries.Date = .{ .year = 2026, .month = 2, .day = 30 };
    if (store.next(a, fv, feb30, &buf)) |_| check(false, "an invalid date was numbered", .{}) else |e| check(e == error.InvalidDate, "invalid date: {t}", .{e});
    if (store.last(a, fv, feb30)) |_| check(false, "last read an invalid date", .{}) else |e| check(e == error.InvalidDate, "last, invalid date: {t}", .{e});
    // a buffer too short for the number is refused before the counter moves
    const before = try store.last(a, fv, dec16);
    if (store.next(a, fv, dec16, buf[0 .. fv.pattern.len - 1])) |n| check(false, "a short buffer got {s}", .{n}) else |e| check(e == error.NoSpaceLeft, "short buffer: {t}", .{e});
    check((try store.last(a, fv, dec16)) == before, "a short buffer took a number", .{});
    try exec(a, "ROLLBACK");
    // the counter table never holds a counter below 1
    if (a.exec("INSERT INTO numseries_counter (series, period, last_value) VALUES ('Z', '', 0)", .{})) |_| {
        check(false, "the counter table took a counter of 0", .{});
    } else |e| {
        const state: []const u8 = if (a.serverError()) |se| &se.sqlstate.code else "";
        check(e == error.ServerError and std.mem.eql(u8, state, "23514"), "counter 0: {t} {s}", .{ e, state });
    }
    // a table name with a quote, a space and SQL in it is one identifier
    const odd: numseries.Store = .{ .table = "odd \"na;me\" --" };
    try odd.ensure(a);
    try exec(a, "BEGIN");
    check(eqNum(odd.next(a, fv, dec16, &buf), "2612160001"), "a table name that needs quoting", .{});
    check((try odd.last(a, fv, dec16)) == 1, "last in a quoted table", .{});
    try exec(a, "ROLLBACK");
    check((try odd.last(a, fv, dec16)) == 0, "rollback in a quoted table", .{});
    // `out` of exactly the pattern's length is enough: only a shorter one is refused
    try exec(a, "BEGIN");
    check(eqNum(odd.next(a, fv, dec16, buf[0..fv.pattern.len]), "2612160001"), "a buffer of exactly the pattern's length", .{});
    try exec(a, "ROLLBACK");
    // `last` reads a counter table of its own shape only: a NULL or a non-number is `NoRow`, not "no number yet"
    try exec(a, "CREATE TABLE ns_nullable (series text, period text, last_value bigint)");
    try exec(a, "INSERT INTO ns_nullable VALUES ('FV', '2026-12-16', NULL)");
    const nullable: numseries.Store = .{ .table = "ns_nullable" };
    if (nullable.last(a, fv, dec16)) |v| check(false, "last read a NULL counter as {d}", .{v}) else |e| check(e == error.NoRow, "last, NULL counter: {t}", .{e});
    try exec(a, "CREATE TABLE ns_text (series text, period text, last_value text)");
    try exec(a, "INSERT INTO ns_text VALUES ('FV', '2026-12-16', 'abc'), ('FV', '2026-12-17', '7')");
    const texty: numseries.Store = .{ .table = "ns_text" };
    if (texty.last(a, fv, dec16)) |v| check(false, "last read 'abc' as {d}", .{v}) else |e| check(e == error.NoRow, "last, non-number counter: {t}", .{e});
    check((texty.last(a, fv, dec17) catch 0) == 7, "last read a counter of '7'", .{});
    // a table name that cannot be quoted (NUL) is refused by every call
    const bad: numseries.Store = .{ .table = "a\x00b" };
    if (bad.ensure(a)) |_| check(false, "ensure took a NUL table name", .{}) else |e| check(e == error.BadTableName, "ensure, bad table: {t}", .{e});
    try exec(a, "BEGIN");
    if (bad.next(a, fv, dec16, &buf)) |_| check(false, "next took a NUL table name", .{}) else |e| check(e == error.BadTableName, "next, bad table: {t}", .{e});
    try exec(a, "ROLLBACK");
    if (bad.last(a, fv, dec16)) |_| check(false, "last took a NUL table name", .{}) else |e| check(e == error.BadTableName, "last, bad table: {t}", .{e});

    try counterSteps(a, &buf);

    if (failures.load(.monotonic) != 0) {
        std.debug.print("interop-numseries: {d} failure(s)\n", .{failures.load(.monotonic)});
        return 1;
    }
    std.debug.print("interop-numseries: all checks passed\n", .{});
    return 0;
}

fn expectErr(comptime what: []const u8, got: anytype, want: anyerror) void {
    if (got) |v| check(false, what ++ ": returned {any}, want {t}", .{ v, want }) else |e| check(e == want, what ++ ": {t}, want {t}", .{ e, want });
}

/// `setCounter` and `adopt`. Expected values follow from the contract (only forward, the next number
/// is the value plus one, a rollback gives the counter back) and the pattern's own text.
fn counterSteps(a: *pg.conn.Conn, buf: *[32]u8) !void {
    std.debug.print("interop-numseries: step set counter\n", .{});
    const set: numseries.Series = .{ .code = "SET", .pattern = try .parse("S{YY}{MM}{####}") };
    expectErr("setCounter outside a transaction", store.setCounter(a, set, dec16, 1000), error.NotInTransaction);
    try exec(a, "BEGIN");
    check((try store.setCounter(a, set, dec16, 1000)) == true, "a start value moves the counter", .{});
    check((try store.last(a, set, dec16)) == 1000, "last after a start value", .{});
    check(eqNum(store.next(a, set, dec16, buf), "S26121001"), "the next number is the value plus one", .{});
    check((try store.setCounter(a, set, dec16, 1001)) == false, "the value it already has is no move", .{});
    check((try store.setCounter(a, set, dec16, 500)) == false, "a lower value is refused, not applied", .{});
    check((try store.last(a, set, dec16)) == 1001, "a lower value left the counter", .{});
    check(eqNum(store.next(a, set, dec16, buf), "S26121002"), "numbering goes on after a refused lower value", .{});
    try exec(a, "ROLLBACK");
    check((try store.last(a, set, dec16)) == 0, "a rollback gives the start value back", .{});
    try exec(a, "BEGIN");
    check((try store.setCounter(a, set, dec16, 1000)) == true, "start value again", .{});
    try exec(a, "COMMIT");
    check((try store.last(a, set, dec16)) == 1000, "a committed start value stays", .{});
    try exec(a, "BEGIN");
    check((try store.setCounter(a, set, dec16, 0)) == false, "0 moves nothing", .{});
    expectErr("a value beyond the counter's width", store.setCounter(a, set, dec16, 10000), error.CounterExhausted);
    check((try store.setCounter(a, set, dec16, 9999)) == true, "the largest value", .{});
    expectErr("next after the largest value", store.next(a, set, dec16, buf), error.CounterExhausted);
    check((try store.last(a, set, dec16)) == 9999, "a full counter stays full", .{});
    // the pattern resets monthly: the 17th is the same counter, January is another
    check((try store.setCounter(a, set, dec17, 5)) == false, "the same month, a lower value", .{});
    check((try store.setCounter(a, set, .{ .year = 2027, .month = 1, .day = 5 }, 5)) == true, "another month has its own counter", .{});
    check((try store.last(a, set, dec16)) == 9999, "another month left this one", .{});
    expectErr("an invalid date", store.setCounter(a, set, .{ .year = 2026, .month = 2, .day = 30 }, 5), error.InvalidDate);
    _ = a.exec("SELECT 1/0", .{}) catch {};
    expectErr("setCounter in a failed transaction", store.setCounter(a, set, dec16, 9999), error.TransactionFailed);
    try exec(a, "ROLLBACK");
    // a series that has no counter yet: 0 writes nothing (the table refuses a counter below 1), 1 is a move
    const zero: numseries.Series = .{ .code = "ZERO", .pattern = try .parse("Z{###}") };
    try exec(a, "BEGIN");
    check((try store.setCounter(a, zero, dec16, 0)) == false, "0 on a fresh series moves nothing", .{});
    check((try store.last(a, zero, dec16)) == 0, "0 on a fresh series wrote a row", .{});
    expectErr("an invalid date, value 0", store.setCounter(a, zero, .{ .year = 2026, .month = 2, .day = 30 }, 0), error.InvalidDate);
    check((try store.setCounter(a, zero, dec16, 1)) == true, "1 on a fresh series is a move", .{});
    check(eqNum(store.next(a, zero, dec16, buf), "Z002"), "next after setting 1", .{});
    try exec(a, "ROLLBACK");
    // a sequence is set outside any transaction
    const seq: numseries.Series = .{ .code = "SETQ", .pattern = try .parse("Q{####}"), .mode = .sequence };
    check((try store.setCounter(a, seq, dec16, 5)) == true, "sequence start value", .{});
    check(eqNum(store.next(a, seq, dec16, buf), "Q0006"), "sequence next after a start value", .{});
    try exec(a, "BEGIN");
    expectErr("a sequence inside a transaction", store.setCounter(a, seq, dec16, 9), error.InTransaction);
    try exec(a, "ROLLBACK");

    std.debug.print("interop-numseries: step adopt\n", .{});
    const ado: numseries.Series = .{ .code = "ADO", .pattern = try .parse("A{YYYY}-{MM}-{####}") };
    try exec(a, "BEGIN");
    check((try store.adopt(a, ado, dec16, "A2026-12-0042")) == true, "an imported number raises the counter", .{});
    check((try store.last(a, ado, dec16)) == 42, "last after adopt", .{});
    check((try store.adopt(a, ado, dec16, "A2026-12-0007")) == false, "an older imported number is no move", .{});
    check((try store.last(a, ado, dec16)) == 42, "an older number left the counter", .{});
    expectErr("a number of another month", store.adopt(a, ado, dec16, "A2026-11-0100"), error.WrongPeriod);
    expectErr("a number of another year", store.adopt(a, ado, dec16, "A2025-12-0100"), error.WrongPeriod);
    expectErr("a number of another series", store.adopt(a, ado, dec16, "B2026-12-0100"), error.NotThisSeries);
    expectErr("a number with counter 0", store.adopt(a, ado, dec16, "A2026-12-0000"), error.NotThisSeries);
    expectErr("a number of the wrong length", store.adopt(a, ado, dec16, "A2026-12-100"), error.NotThisSeries);
    expectErr("adopt, invalid date", store.adopt(a, ado, .{ .year = 2026, .month = 13, .day = 1 }, "A2026-12-0100"), error.InvalidDate);
    check((try store.last(a, ado, dec16)) == 42, "refused numbers left the counter", .{});
    check(eqNum(store.next(a, ado, dec16, buf), "A2026-12-0043"), "numbering continues after the imported one", .{});
    try exec(a, "COMMIT");
    // a two-digit year in the number must be the date's
    const yy: numseries.Series = .{ .code = "YY", .pattern = try .parse("{YY}-{####}") };
    try exec(a, "BEGIN");
    check((try store.adopt(a, yy, dec16, "26-0010")) == true, "a two-digit year", .{});
    expectErr("a two-digit year of another year", store.adopt(a, yy, dec16, "27-0010"), error.WrongPeriod);
    try exec(a, "ROLLBACK");
}

fn connect(gpa: std.mem.Allocator, io: std.Io, port: u16) !*pg.conn.Conn {
    var buf: [192]u8 = undefined;
    const ci = try std.mem.print(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable application_name=numseries", .{port});
    var cfg = try pg.Config.fromConninfo(gpa, ci, .none, null);
    defer cfg.deinit();
    var d: pg.conn.Diagnostic = .{};
    return pg.conn.connect(gpa, io, &cfg, &d) catch |e| {
        std.debug.print("interop-numseries: connect failed: {t} {s}\n", .{ e, d.message() });
        return e;
    };
}

fn exec(c: *pg.conn.Conn, sql: []const u8) !void {
    _ = c.exec(sql, .{}) catch |e| {
        const msg: []const u8 = if (c.serverError()) |se| se.messageText() else "";
        std.debug.print("interop-numseries: {s}: {t} {s}\n", .{ sql, e, msg });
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
            std.debug.print("interop-numseries: could not remove container {s}\n", .{id});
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
    std.debug.print("interop-numseries: {s} failed: {s}\n", .{ argv[0], res.stderr });
    return error.CommandFailed;
}
