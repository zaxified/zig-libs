// SPDX-License-Identifier: MIT

//! `apply`, `inspect` and `baseline` over an in-memory server (`pg.Config.dial`): a session
//! that speaks enough of the protocol (startup, the extended protocol's Parse/Bind/Describe/
//! Execute/Sync, simple Query) and models what pgmigrate asks of PostgreSQL: the history
//! table's rows (kept in a transaction until COMMIT, thrown away by ROLLBACK), the advisory
//! lock, the transaction state in ReadyForQuery. It records every statement it is given, with
//! the transaction state it ran in, and fails the ones that hold a marker the test names.
//! No socket, no thread; what the real server says is checked by `tools/interop.zig`.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Reader = Io.Reader;
const Writer = Io.Writer;
const pg = @import("pg");
const pgmigrate = @import("root.zig");
const Migration = pgmigrate.Migration;

const Row = struct {
    component: []u8,
    version: u32,
    name: []u8,
    checksum: []u8,
    compatible: bool,
};

pub const Fake = struct {
    gpa: Allocator,
    r: Reader,
    w: Writer,
    inbox: std.ArrayList(u8) = .empty,
    outbox: std.ArrayList(u8) = .empty,
    out_pos: usize = 0,
    started: bool = false,
    ext: bool = false,
    /// The statement and arguments of the extended message under way.
    sql: std.ArrayList(u8) = .empty,
    params: std.ArrayList(?[]u8) = .empty,
    /// 'I', 'T' or 'E', as ReadyForQuery says.
    status: u8 = 'I',
    has_table: bool = false,
    has_rtable: bool = false,
    /// The name of the history table (the repeatable one is this and `_repeatable`).
    table: []const u8 = "schema_history",
    others: bool = false,
    may_apply: bool = true,
    /// Rows of the history table, and those a transaction has written and not committed.
    history: std.ArrayList(Row) = .empty,
    pending: std.ArrayList(Row) = .empty,
    /// The runs of repeatable files (Row.version is the run's id), and those not committed yet.
    runs: std.ArrayList(Row) = .empty,
    runs_pending: std.ArrayList(Row) = .empty,
    /// The app_version the last run row was written with (null: NULL).
    last_app: [16]u8 = undefined,
    last_app_len: usize = 0,
    last_app_null: bool = true,
    /// Every statement, as `<status> <text>`.
    log: std.ArrayList([]u8) = .empty,
    /// A statement that holds this text fails (XX000) and ends the transaction it is in.
    fail_on: ?[]const u8 = null,
    terminated: bool = false,
    /// Statements the model does not know, run in a transaction and not committed yet, and committed.
    work_pending: usize = 0,
    work_committed: usize = 0,
    next_run: u32 = 0,
    c: *pg.conn.Conn = undefined,
    /// The transaction under way has `SET LOCAL pgmigrate.in_file`.
    marked: bool = false,
    /// A session-wide `SET pgmigrate.in_file`, which outlives the transaction.
    session_marked: bool = false,
    /// An index of the name asked for is invalid.
    invalid_index: bool = false,
    /// Clean-up statements that ran where a cancellation could reach them.
    unprotected_cleanup: usize = 0,

    fn stream(r: *Reader, w: *Writer, limit: Io.Limit) Reader.StreamError!usize {
        const s: *Fake = @fieldParentPtr("r", r);
        if (s.out_pos == s.outbox.items.len) {
            s.outbox.clearRetainingCapacity();
            s.out_pos = 0;
            s.answer() catch return error.ReadFailed;
            if (s.outbox.items.len == 0) return error.EndOfStream;
        }
        const n = try w.write(limit.sliceConst(s.outbox.items[s.out_pos..]));
        s.out_pos += n;
        return n;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const s: *Fake = @fieldParentPtr("w", w);
        const gpa = s.gpa;
        s.inbox.appendSlice(gpa, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            s.inbox.appendSlice(gpa, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| s.inbox.appendSlice(gpa, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }

    const vtable: pg.conn.Transport.VTable = .{ .close = close };

    fn dial(ctx: ?*anyopaque, io: Io, target: pg.conn.DialTarget, rbuf: []u8, wbuf: []u8) pg.conn.DialError!pg.conn.Transport {
        _ = io;
        _ = target;
        const s: *Fake = @ptrCast(@alignCast(ctx.?));
        s.r = .{ .vtable = &.{ .stream = stream }, .buffer = rbuf, .seek = 0, .end = 0 };
        s.w = .{ .buffer = wbuf, .vtable = &.{ .drain = drain } };
        return .{ .reader = &s.r, .writer = &s.w, .ctx = s, .vtable = &vtable };
    }

    fn close(ctx: ?*anyopaque, io: Io) void {
        _ = io;
        const s: *Fake = @ptrCast(@alignCast(ctx.?));
        s.answer() catch {};
    }

    // ---- the protocol -------------------------------------------------------

    fn say(s: *Fake, tag: u8, payload: []const u8) !void {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(payload.len + 4), .big);
        try s.outbox.append(s.gpa, tag);
        try s.outbox.appendSlice(s.gpa, &len);
        try s.outbox.appendSlice(s.gpa, payload);
    }

    fn answer(s: *Fake) !void {
        var i: usize = 0;
        const in = s.inbox.items;
        while (true) {
            if (!s.started) {
                if (in.len - i < 8) break;
                const len = std.mem.readInt(u32, in[i..][0..4], .big);
                if (in.len - i < len) break;
                const code = std.mem.readInt(u32, in[i + 4 ..][0..4], .big);
                i += len;
                if (code == 196608) {
                    s.started = true;
                    try s.say('R', "\x00\x00\x00\x00");
                    try s.say('S', "client_encoding\x00UTF8\x00");
                    try s.say('S', "standard_conforming_strings\x00on\x00");
                    try s.say('K', "\x00\x00\x30\x39\x01\x02\x03\x04");
                    try s.say('Z', "I");
                } else {
                    try s.outbox.append(s.gpa, 'N'); // no TLS, no GSS encryption
                }
                continue;
            }
            if (in.len - i < 5) break;
            const len = std.mem.readInt(u32, in[i + 1 ..][0..4], .big);
            if (in.len - i < 1 + len) break;
            const tag = in[i];
            const body = in[i + 5 .. i + 1 + len];
            i += 1 + len;
            switch (tag) {
                'P' => {
                    const nul = std.mem.findScalar(u8, body, 0).?; // the statement's name
                    const text = body[nul + 1 ..];
                    s.sql.clearRetainingCapacity();
                    try s.sql.appendSlice(s.gpa, text[0..std.mem.findScalar(u8, text, 0).?]);
                },
                'B' => try s.bind(body),
                'D', 'E' => {},
                'S' => {
                    s.ext = true;
                    try s.run(s.sql.items);
                    try s.say('Z', &.{s.status});
                },
                'Q' => {
                    s.ext = false;
                    try s.run(body[0 .. body.len - 1]);
                    try s.say('Z', &.{s.status});
                },
                'X' => s.terminated = true,
                else => return error.Unexpected,
            }
        }
        std.mem.copyForwards(u8, s.inbox.items[0 .. in.len - i], in[i..]);
        s.inbox.shrinkRetainingCapacity(in.len - i);
    }

    fn bind(s: *Fake, body: []const u8) !void {
        for (s.params.items) |p| if (p) |x| s.gpa.free(x);
        s.params.clearRetainingCapacity();
        var at = (std.mem.findScalar(u8, body, 0).?) + 1; // the portal
        at += std.mem.findScalar(u8, body[at..], 0).? + 1; // the statement
        const nfmt = std.mem.readInt(u16, body[at..][0..2], .big);
        at += 2 + 2 * @as(usize, nfmt);
        const n = std.mem.readInt(u16, body[at..][0..2], .big);
        at += 2;
        for (0..n) |_| {
            const len = std.mem.readInt(i32, body[at..][0..4], .big);
            at += 4;
            if (len < 0) {
                try s.params.append(s.gpa, null);
            } else {
                const l: usize = @intCast(len);
                try s.params.append(s.gpa, try s.gpa.dupe(u8, body[at..][0..l]));
                at += l;
            }
        }
    }

    fn param(s: *const Fake, i: usize) []const u8 {
        return if (s.params.items[i]) |p| p else "";
    }

    // ---- replies -------------------------------------------------------------

    fn complete(s: *Fake, tag: []const u8) !void {
        if (s.ext) try s.say('1', "");
        if (s.ext) try s.say('2', "");
        if (s.ext) try s.say('n', "");
        var buf: [64]u8 = undefined;
        try s.say('C', std.mem.print(&buf, "{s}\x00", .{tag}) catch unreachable);
    }

    fn be16(v: u16) [2]u8 {
        var b: [2]u8 = undefined;
        std.mem.writeInt(u16, &b, v, .big);
        return b;
    }

    fn be32(v: u32) [4]u8 {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        return b;
    }

    /// A result set of text columns.
    fn rows(s: *Fake, ncols: u16, data: []const []const ?[]const u8) !void {
        if (s.ext) try s.say('1', "");
        if (s.ext) try s.say('2', "");
        var t: std.ArrayList(u8) = .empty;
        defer t.deinit(s.gpa);
        try t.appendSlice(s.gpa, &be16(ncols));
        for (0..ncols) |_| {
            try t.appendSlice(s.gpa, "c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x19\xff\xff\xff\xff\xff\xff\x00\x00");
        }
        try s.say('T', t.items);
        for (data) |row| {
            var d: std.ArrayList(u8) = .empty;
            defer d.deinit(s.gpa);
            try d.appendSlice(s.gpa, &be16(@intCast(row.len)));
            for (row) |v| if (v) |x| {
                try d.appendSlice(s.gpa, &be32(@intCast(x.len)));
                try d.appendSlice(s.gpa, x);
            } else try d.appendSlice(s.gpa, "\xff\xff\xff\xff");
            try s.say('D', d.items);
        }
        try s.say('C', "SELECT\x00");
    }

    fn failure(s: *Fake, code: []const u8, msg: []const u8) !void {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(s.gpa);
        try p.print(s.gpa, "SERROR\x00VERROR\x00C{s}\x00M{s}\x00P1\x00\x00", .{ code, msg });
        try s.say('E', p.items);
        if (s.status == 'T') s.status = 'E';
    }

    // ---- the model -------------------------------------------------------------

    fn dupeRow(s: *Fake, component: []const u8, version: u32, name: []const u8, checksum: []const u8, compatible: bool) !Row {
        return .{
            .component = try s.gpa.dupe(u8, component),
            .version = version,
            .name = try s.gpa.dupe(u8, name),
            .checksum = try s.gpa.dupe(u8, checksum),
            .compatible = compatible,
        };
    }

    /// A version the database already has.
    pub fn seed(s: *Fake, version: u32, m: *const Migration) !void {
        s.has_table = true;
        try s.history.append(s.gpa, try s.dupeRow("main", version, m.name, &m.checksum(), m.compatible));
    }

    fn freeRow(s: *Fake, r: Row) void {
        s.gpa.free(r.component);
        s.gpa.free(r.name);
        s.gpa.free(r.checksum);
    }

    fn commit(s: *Fake) !void {
        try s.history.appendSlice(s.gpa, s.pending.items);
        s.pending.clearRetainingCapacity();
        try s.runs.appendSlice(s.gpa, s.runs_pending.items);
        s.runs_pending.clearRetainingCapacity();
        s.work_committed += s.work_pending;
        s.work_pending = 0;
    }

    fn rollback(s: *Fake) void {
        s.work_pending = 0;
        for (s.runs_pending.items) |r| s.freeRow(r);
        s.runs_pending.clearRetainingCapacity();
        for (s.pending.items) |r| s.freeRow(r);
        s.pending.clearRetainingCapacity();
    }

    fn run(s: *Fake, sql: []const u8) !void {
        const entry = try s.gpa.print("{c} {s}", .{ s.status, sql });
        try s.log.append(s.gpa, entry);
        const eql = std.mem.eql;
        if (eql(u8, sql, "ROLLBACK") or std.mem.find(u8, sql, "pg_advisory_unlock") != null) {
            const old = testing.io.swapCancelProtection(.blocked);
            _ = testing.io.swapCancelProtection(old);
            if (old == .unblocked) s.unprotected_cleanup += 1;
        }
        if (eql(u8, sql, "ROLLBACK")) {
            s.marked = false;
            s.rollback();
            s.status = 'I';
            return s.complete("ROLLBACK");
        }
        if (s.status == 'E') return s.failure("25P02", "current transaction is aborted");
        if (s.fail_on) |marker| if (std.mem.find(u8, sql, marker) != null) return s.failure("XX000", "injected failure");
        if (eql(u8, sql, "BEGIN")) {
            s.status = 'T';
            return s.complete("BEGIN");
        }
        // A file that marks the whole session and then ends its transaction.
        if (eql(u8, sql, "SET pgmigrate.in_file = 'on'; COMMIT")) {
            s.session_marked = true;
            s.marked = false;
            s.status = 'I';
            return s.complete("COMMIT");
        }
        if (eql(u8, sql, "SET LOCAL pgmigrate.in_file = 'on'")) {
            s.marked = true;
            return s.complete("SET");
        }
        if (std.mem.find(u8, sql, "current_setting('pgmigrate.in_file'") != null) return s.rows(1, &.{&.{flag(s.marked or s.session_marked)}});
        // A file that ends its transaction and begins another.
        if (std.mem.find(u8, sql, "COMMIT; BEGIN") != null) {
            s.marked = false;
            return s.complete("BEGIN");
        }
        // A file that opens a transaction.
        if (std.mem.find(u8, sql, "BEGIN ISOLATION") != null) {
            s.status = 'T';
            return s.complete("BEGIN");
        }
        if (std.mem.find(u8, sql, "NOT i.indisvalid") != null) return s.rows(1, &.{&.{flag(s.invalid_index)}});
        if (eql(u8, sql, "COMMIT")) {
            s.marked = false;
            try s.commit();
            s.status = 'I';
            return s.complete("COMMIT");
        }
        if (std.mem.find(u8, sql, "current_setting($1)") != null) return s.rows(4, &.{&.{ "public", "0", "0", "0" }});
        if (std.mem.find(u8, sql, "FROM pg_namespace n") != null) {
            return s.rows(5, &.{&.{ "public", flag(s.has_table), flag(s.others), flag(s.may_apply), flag(s.has_rtable) }});
        }
        if (std.mem.find(u8, sql, "pg_try_advisory_lock") != null or std.mem.find(u8, sql, "pg_advisory_unlock") != null) {
            return s.rows(1, &.{&.{"t"}});
        }
        if (std.mem.startsWith(u8, sql, "SELECT version, name, checksum, compatible FROM")) {
            var out: std.ArrayList([]const ?[]const u8) = .empty;
            defer out.deinit(s.gpa);
            var cells: std.ArrayList([4]?[]const u8) = .empty;
            defer cells.deinit(s.gpa);
            var nums: [64][12]u8 = undefined;
            var n: usize = 0;
            for (s.history.items) |r| {
                if (!eql(u8, r.component, s.param(0))) continue;
                const v = std.mem.print(&nums[n], "{d}", .{r.version}) catch unreachable;
                n += 1;
                try cells.append(s.gpa, .{ v, r.name, r.checksum, flag(r.compatible) });
            }
            for (cells.items) |*cell| try out.append(s.gpa, cell);
            return s.rows(4, out.items);
        }
        var pre: [200]u8 = undefined;
        const ins_hist = std.mem.print(&pre, "INSERT INTO \"public\".\"{s}\" (component, version", .{s.table}) catch unreachable;
        var pre2: [200]u8 = undefined;
        const ins_rep = std.mem.print(&pre2, "INSERT INTO \"public\".\"{s}_repeatable\" (component, name", .{s.table}) catch unreachable;
        if (std.mem.startsWith(u8, sql, ins_hist)) {
            const version = std.fmt.parseInt(u32, s.param(1), 10) catch unreachable;
            const row = try s.dupeRow(s.param(0), version, s.param(2), s.param(3), eql(u8, s.param(4), "t"));
            if (s.status == 'I') try s.history.append(s.gpa, row) else try s.pending.append(s.gpa, row);
            return s.complete("INSERT 0 1");
        }
        if (std.mem.startsWith(u8, sql, "SELECT checksum FROM ") and std.mem.find(u8, sql, "_repeatable\"") != null) {
            // the latest run of the name (the greatest id; `ASC` would be the first)
            if (!s.has_rtable) return s.failure("42P01", "relation does not exist");
            const asc = std.mem.find(u8, sql, " ASC ") != null;
            var best: ?Row = null;
            for (s.runs.items) |r| {
                if (!eql(u8, r.component, s.param(0)) or !eql(u8, r.name, s.param(1))) continue;
                if (best == null or (if (asc) r.version < best.?.version else r.version > best.?.version)) best = r;
            }
            if (best) |b| return s.rows(1, &.{&.{b.checksum}});
            return s.rows(1, &.{});
        }
        if (std.mem.startsWith(u8, sql, ins_rep)) {
            if (!s.has_rtable) return s.failure("42P01", "relation does not exist");
            s.next_run += 1;
            s.last_app_null = s.params.items[3] == null;
            s.last_app_len = if (s.params.items[3]) |a| a.len else 0;
            if (s.params.items[3]) |a| @memcpy(s.last_app[0..a.len], a);
            const row = try s.dupeRow(s.param(0), s.next_run, s.param(1), s.param(2), false);
            if (s.status == 'I') try s.runs.append(s.gpa, row) else try s.runs_pending.append(s.gpa, row);
            return s.complete("INSERT 0 1");
        }
        if (std.mem.find(u8, sql, "CREATE TABLE IF NOT EXISTS") != null) {
            if (std.mem.find(u8, sql, "_repeatable\"") != null) {
                s.has_rtable = true;
                return s.complete("CREATE TABLE");
            }
            s.has_table = true;
            return s.complete("CREATE TABLE");
        }
        // (the work of the files and the code under test, not the module's own statements)
        if (std.mem.startsWith(u8, sql, "UPDATE ") or std.mem.startsWith(u8, sql, "CREATE ")) {
            if (s.status == 'I') s.work_committed += 1 else s.work_pending += 1;
        }
        return s.complete("OK");
    }

    fn flag(b: bool) []const u8 {
        return if (b) "t" else "f";
    }

    // ---- what a test asks ---------------------------------------------------

    /// How many statements held `text`.
    pub fn ran(s: *const Fake, text: []const u8) usize {
        var n: usize = 0;
        for (s.log.items) |e| {
            if (std.mem.find(u8, e, text) != null) n += 1;
        }
        return n;
    }

    /// Index of the first statement that held `text` (the end of the log: none).
    pub fn first(s: *const Fake, text: []const u8) usize {
        for (s.log.items, 0..) |e, i| {
            if (std.mem.find(u8, e, text) != null) return i;
        }
        return s.log.items.len;
    }

    /// The state the first statement holding `text` ran in ('I', 'T', 'E'; 0: none).
    pub fn statusOf(s: *const Fake, text: []const u8) u8 {
        const i = s.first(text);
        return if (i < s.log.items.len) s.log.items[i][0] else 0;
    }

    /// The names of the runs of repeatable files, in order, as `a,b,a`.
    pub fn runNames(s: *const Fake, buf: []u8) []const u8 {
        var w: std.Io.Writer = .fixed(buf);
        for (s.runs.items, 0..) |r, i| w.print("{s}{s}", .{ if (i == 0) "" else ",", r.name }) catch break;
        return w.buffered();
    }

    pub fn versions(s: *const Fake, buf: []u32) []const u32 {
        var n: usize = 0;
        for (s.history.items) |r| {
            buf[n] = r.version;
            n += 1;
        }
        return buf[0..n];
    }

    pub fn deinit(s: *Fake) void {
        const gpa = s.gpa;
        for (s.history.items) |r| s.freeRow(r);
        s.history.deinit(gpa);
        for (s.pending.items) |r| s.freeRow(r);
        s.pending.deinit(gpa);
        for (s.runs.items) |r| s.freeRow(r);
        s.runs.deinit(gpa);
        for (s.runs_pending.items) |r| s.freeRow(r);
        s.runs_pending.deinit(gpa);
        for (s.log.items) |e| gpa.free(e);
        s.log.deinit(gpa);
        for (s.params.items) |p| if (p) |x| gpa.free(x);
        s.params.deinit(gpa);
        s.sql.deinit(gpa);
        s.inbox.deinit(gpa);
        s.outbox.deinit(gpa);
    }
};

/// A connection to a `Fake`.
pub const Rig = struct {
    f: Fake = undefined,
    c: *pg.conn.Conn = undefined,

    pub fn open(rig: *Rig) !void {
        rig.f = .{ .gpa = testing.allocator, .r = undefined, .w = undefined };
        const cfg: pg.Config = .{
            .hosts = &.{.{ .hostaddr = "127.0.0.1" }},
            .user = "u",
            .tls = .{ .mode = .disable },
            .dial = .{ .ctx = &rig.f, .dial = Fake.dial },
        };
        rig.c = try pg.conn.connect(testing.allocator, testing.io, &cfg, null);
        rig.f.c = rig.c;
    }

    pub fn close(rig: *Rig) void {
        rig.c.close();
        rig.f.deinit();
    }
};

// ---- the lists ---------------------------------------------------------------

const three = pgmigrate.list(&.{
    .{ .file = "0001_a.sql", .sql = "CREATE TABLE a (id int)" },
    .{ .file = "0002_b.sql", .sql = "CREATE TABLE b (id int)" },
    .{ .file = "0003_c.sql", .sql = "CREATE TABLE c (id int)" },
});

fn versionsOf(rig: *const Rig, buf: *[16]u32) []const u32 {
    return rig.f.versions(buf);
}

// ---- target ----------------------------------------------------------------

const Stopper = struct {
    after: u32,
    fn see(p: ?*anyopaque, e: pgmigrate.Event) bool {
        const s: *const Stopper = @ptrCast(@alignCast(p.?));
        return switch (e) {
            .applied => |a| a.migration.version != s.after,
            else => true,
        };
    }
};

test "target: apply stops at N, inspect counts up to it, a later apply goes on" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    const c = rig.c;
    var o: pgmigrate.Options = .{ .target = 2 };
    try testing.expectEqual(@as(u32, 3), (try pgmigrate.inspect(c, &three, .{})).state.pending);
    try testing.expectEqual(@as(u32, 2), (try pgmigrate.inspect(c, &three, o)).state.pending);
    try testing.expectEqual(@as(u32, 2), try pgmigrate.apply(c, &three, o, null));
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, versionsOf(&rig, &buf));
    try testing.expectEqual(@as(usize, 0), rig.f.ran("CREATE TABLE c"));
    // up to the target there is nothing left: current, and a second apply does nothing
    const r = try pgmigrate.inspect(c, &three, o);
    try testing.expect(r.state == .current);
    try testing.expectEqual(@as(u32, 2), r.applied);
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(c, &three, o, null));
    // without it the third waits, and goes on from where the first stopped
    try testing.expectEqual(@as(u32, 1), (try pgmigrate.inspect(c, &three, .{})).state.pending);
    o.target = null;
    try testing.expectEqual(@as(u32, 1), try pgmigrate.apply(c, &three, o, null));
    try testing.expectEqualSlices(u32, &.{ 1, 2, 3 }, versionsOf(&rig, &buf));
    try testing.expectEqual(@as(usize, 1), rig.f.ran("CREATE TABLE a"));
}

test "target: below the database's version nothing is applied and nothing is refused; 0 and beyond the list" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    const c = rig.c;
    try testing.expectEqual(@as(u32, 3), try pgmigrate.apply(c, &three, .{}, null));
    // Flyway: a target below the current version is no error and does nothing
    for ([_]u32{ 0, 1, 2, 3 }) |t| {
        try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(c, &three, .{ .target = t }, null));
        try testing.expect((try pgmigrate.inspect(c, &three, .{ .target = t })).state == .current);
    }
    try testing.expectEqual(@as(usize, 0), rig.f.ran("CREATE TABLE d"));
    try testing.expectEqualSlices(u32, &.{ 1, 2, 3 }, versionsOf(&rig, &buf));
}

test "target: 0 applies nothing, a target past the list is the whole list" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    const c = rig.c;
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(c, &three, .{ .target = 0 }, null));
    try testing.expectEqual(@as(usize, 0), versionsOf(&rig, &buf).len);
    try testing.expect((try pgmigrate.inspect(c, &three, .{ .target = 0 })).state == .current);
    try testing.expectEqual(@as(usize, 0), rig.f.ran("CREATE TABLE a"));
    // an upper bound, as in Flyway (whose `failOnMissingTarget` is off by default)
    try testing.expectEqual(@as(u32, 3), (try pgmigrate.inspect(c, &three, .{ .target = 99 })).state.pending);
    try testing.expectEqual(@as(u32, 3), try pgmigrate.apply(c, &three, .{ .target = 99 }, null));
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(c, &three, .{ .target = std.math.maxInt(u32) }, null));
}

test "target: the observer may stop before the next file, but not after the last one of the target" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    // saying no after version 2 with the target 2: nothing is left to stop before
    var st: Stopper = .{ .after = 2 };
    const ob: pgmigrate.Options.Observer = .{ .ctx = &st, .func = Stopper.see };
    try testing.expectEqual(@as(u32, 2), try pgmigrate.apply(rig.c, &three, .{ .target = 2, .observer = ob }, null));
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, versionsOf(&rig, &buf));
    // after version 3 with the target 3, the same
    st.after = 3;
    try testing.expectEqual(@as(u32, 1), try pgmigrate.apply(rig.c, &three, .{ .observer = ob }, null));
}

test "target: saying no after version 1 stops before 2 even with a target of 3" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    var st: Stopper = .{ .after = 1 };
    const ob: pgmigrate.Options.Observer = .{ .ctx = &st, .func = Stopper.see };
    try testing.expectError(error.Stopped, pgmigrate.apply(rig.c, &three, .{ .target = 3, .observer = ob }, null));
    try testing.expectEqualSlices(u32, &.{1}, versionsOf(&rig, &buf));
}

test "target: a failing file inside the target leaves the ones before it" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    rig.f.fail_on = "CREATE TABLE b";
    var fault: pgmigrate.Fault = .{};
    try testing.expectError(error.ServerError, pgmigrate.apply(rig.c, &three, .{ .target = 3 }, &fault));
    try testing.expectEqual(@as(u32, 2), fault.version);
    try testing.expectEqualSlices(u32, &.{1}, versionsOf(&rig, &buf));
    try testing.expectEqual(@as(usize, 0), rig.f.pending.items.len);
}

// ---- placeholders -----------------------------------------------------------

const pl = pgmigrate.list(&.{
    .{ .file = "0001_a.sql", .sql = "CREATE TABLE ${schema}.a (id int)" },
    .{ .file = "0002_b.sql", .sql = "-- pgmigrate: no-transaction\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ${name}_i ON ${schema}.a (id)" },
});

fn values(schema: []const u8, name: []const u8, buf: *[2]pgmigrate.Placeholder) pgmigrate.Placeholders {
    buf.* = .{ .{ .name = "schema", .value = schema }, .{ .name = "NAME", .value = name } };
    return .{ .values = buf };
}

test "placeholders: the replaced text runs, in a transaction and outside one; the checksum is of the file as written" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var vb: [2]pgmigrate.Placeholder = undefined;
    const o: pgmigrate.Options = .{ .placeholders = values("app", "ix", &vb) };
    try testing.expectEqual(@as(u32, 2), try pgmigrate.apply(rig.c, &pl, o, null));
    try testing.expectEqual(@as(usize, 1), rig.f.ran("CREATE TABLE app.a (id int)"));
    try testing.expectEqual(@as(usize, 1), rig.f.ran("CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_i ON app.a (id)"));
    try testing.expectEqual(@as(usize, 0), rig.f.ran("${"));
    try testing.expectEqual(@as(u8, 'T'), rig.f.statusOf("CREATE TABLE app.a"));
    try testing.expectEqual(@as(u8, 'I'), rig.f.statusOf("CREATE INDEX CONCURRENTLY"));
    // Flyway's decision for a versioned migration: the checksum is of the resource, not of the replaced text
    for (rig.f.history.items, 0..) |r, i| try testing.expectEqualStrings(&pl[i].checksum(), r.checksum);
    // so another value is no difference, and nothing is applied again
    var vb2: [2]pgmigrate.Placeholder = undefined;
    const o2: pgmigrate.Options = .{ .placeholders = values("other", "zz", &vb2) };
    try testing.expect((try pgmigrate.inspect(rig.c, &pl, o2)).state == .current);
    try testing.expect((try pgmigrate.inspect(rig.c, &pl, .{})).state == .current);
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &pl, o2, null));
    try testing.expectEqual(@as(usize, 0), rig.f.ran("other"));
}

test "placeholders: none passed, the file goes to the server as written" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    try testing.expectEqual(@as(u32, 2), try pgmigrate.apply(rig.c, &pl, .{}, null));
    try testing.expectEqual(@as(usize, 1), rig.f.ran("CREATE TABLE ${schema}.a (id int)"));
    try testing.expectEqual(@as(usize, 1), rig.f.ran("${name}_i ON ${schema}.a"));
}

test "placeholders: an unknown one refuses the run before any file runs, and the fault names it" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var fault: pgmigrate.Fault = .{};
    // the second file's `name` has no value: the first one does not run either
    const o: pgmigrate.Options = .{ .placeholders = .{ .values = &.{.{ .name = "schema", .value = "app" }} } };
    try testing.expectError(error.UnknownPlaceholder, pgmigrate.apply(rig.c, &pl, o, &fault));
    try testing.expectEqual(@as(u32, 2), fault.version);
    try testing.expectEqualStrings("${name}", fault.message());
    try testing.expectEqualStrings("00000", &fault.sqlstate);
    try testing.expectEqual(@as(usize, 0), rig.f.ran("CREATE TABLE"));
    try testing.expectEqual(@as(usize, 0), rig.f.history.items.len);
    try testing.expect(!rig.f.has_table);
    // another prefix and suffix are in the message
    const o2: pgmigrate.Options = .{ .placeholders = .{ .values = &.{.{ .name = "x", .value = "y" }}, .prefix = "${", .suffix = "}" } };
    try testing.expectError(error.UnknownPlaceholder, pgmigrate.apply(rig.c, &pl, o2, &fault));
    try testing.expectEqual(@as(u32, 1), fault.version);
    try testing.expectEqualStrings("${schema}", fault.message());
    // up to the target only: a later file's placeholder is not looked at yet
    const o3: pgmigrate.Options = .{ .target = 1, .placeholders = .{ .values = &.{.{ .name = "schema", .value = "app" }} } };
    try testing.expectEqual(@as(u32, 1), try pgmigrate.apply(rig.c, &pl, o3, &fault));
}

test "placeholders: a file that fails after the replacement rolls back with its row" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var vb: [2]pgmigrate.Placeholder = undefined;
    rig.f.fail_on = "app.a";
    var fault: pgmigrate.Fault = .{};
    try testing.expectError(error.ServerError, pgmigrate.apply(rig.c, &pl, .{ .placeholders = values("app", "ix", &vb) }, &fault));
    try testing.expectEqual(@as(usize, 0), rig.f.history.items.len + rig.f.pending.items.len);
}

// ---- migrations as code -------------------------------------------------------

const Counter = struct { n: u32 = 0 };

fn bump(ctx: ?*anyopaque, c: *pg.conn.Conn) anyerror!void {
    const k: *Counter = @ptrCast(@alignCast(ctx.?));
    k.n += 1;
    _ = try c.exec("UPDATE prices SET amount = amount * 2", .{});
}

fn boom(_: ?*anyopaque, c: *pg.conn.Conn) anyerror!void {
    _ = try c.exec("UPDATE prices SET amount = 0", .{});
    return error.Boom;
}

fn serverFail(_: ?*anyopaque, c: *pg.conn.Conn) anyerror!void {
    _ = try c.exec("UPDATE prices SET amount = 0", .{});
    _ = try c.exec("SELECT explode", .{});
}

fn commits(_: ?*anyopaque, c: *pg.conn.Conn) anyerror!void {
    _ = try c.exec("UPDATE prices SET amount = 1", .{});
    _ = try c.exec("COMMIT", .{});
}

fn cancelled(_: ?*anyopaque, _: *pg.conn.Conn) anyerror!void {
    return error.Canceled;
}

var counter: Counter = .{};

const mixed = pgmigrate.list(&.{
    .{ .file = "0001_prices.sql", .sql = "CREATE TABLE prices (amount int)" },
    .{ .file = "0002_double.code", .code = .{ .func = bump, .ctx = &counter, .identity = "double 1", .compatible = true } },
    .{ .file = "0003_after.sql", .sql = "CREATE TABLE after (id int)" },
});

fn withCode(func: *const fn (?*anyopaque, *pg.conn.Conn) anyerror!void) [3]Migration {
    var m = mixed;
    m[1].code.?.func = func;
    return m;
}

test "code: mixed with files in one ordered list, in the version's transaction, with its row" {
    counter = .{};
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    try testing.expectEqual(@as(u32, 3), try pgmigrate.apply(rig.c, &mixed, .{}, null));
    try testing.expectEqual(@as(u32, 1), counter.n);
    try testing.expectEqualSlices(u32, &.{ 1, 2, 3 }, rig.f.versions(&buf));
    // between the file before and the file after, in a transaction that is committed with its row
    try testing.expectEqual(@as(u8, 'T'), rig.f.statusOf("UPDATE prices"));
    try testing.expect(rig.f.first("CREATE TABLE prices") < rig.f.first("UPDATE prices"));
    try testing.expect(rig.f.first("UPDATE prices") < rig.f.first("CREATE TABLE after"));
    var begins: usize = 0;
    var commits_before_update: usize = 0;
    for (rig.f.log.items, 0..) |e, i| {
        if (std.mem.eql(u8, e[2..], "BEGIN")) begins += 1;
        if (std.mem.eql(u8, e[2..], "COMMIT") and i < rig.f.first("UPDATE prices")) commits_before_update += 1;
    }
    try testing.expectEqual(@as(usize, 3), begins);
    try testing.expectEqual(@as(usize, 1), commits_before_update);
    try testing.expectEqual(@as(usize, 3), rig.f.work_committed);
    // its row: the caller's name, the caller's compatible mark, a checksum of the caller's value
    const row = rig.f.history.items[1];
    try testing.expectEqualStrings("double", row.name);
    try testing.expect(row.compatible);
    // sha256("double 1"), python3 -c 'import hashlib;print(hashlib.sha256(b"double 1").hexdigest())'
    try testing.expectEqualStrings("cc8fed75322e0aaed9243a62cb7bc2c044b5877711e1461e758ab1f65eb0c6e1", row.checksum);
}

test "code: the checksum is of the identity, a changed one is a difference, the function is not looked at" {
    counter = .{};
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    try testing.expectEqual(@as(u32, 3), try pgmigrate.apply(rig.c, &mixed, .{}, null));
    try testing.expect((try pgmigrate.inspect(rig.c, &mixed, .{})).state == .current);
    // another function under the same identity: the same version
    const other = withCode(boom);
    try testing.expect((try pgmigrate.inspect(rig.c, &other, .{})).state == .current);
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &other, .{}, null));
    try testing.expectEqual(@as(u32, 1), counter.n);
    var changed = mixed;
    changed[1].code.?.identity = "double 2";
    const r = try pgmigrate.inspect(rig.c, &changed, .{});
    try testing.expect(r.state == .differs and r.state.differs.version == 2 and r.state.differs.what == .checksum);
    try testing.expectError(error.Differs, pgmigrate.apply(rig.c, &changed, .{}, null));
    // a file of the same name and number is not the code
    var as_file = mixed;
    as_file[1] = try Migration.parse(.{ .file = "0002_double.sql", .sql = "other" });
    try testing.expect((try pgmigrate.inspect(rig.c, &as_file, .{})).state == .differs);
}

test "code: an error rolls the version back with its work and its row, the versions before stay" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    var fault: pgmigrate.Fault = .{};
    const failing = withCode(boom);
    try testing.expectError(error.CodeFailed, pgmigrate.apply(rig.c, &failing, .{}, &fault));
    try testing.expectEqual(@as(u32, 2), fault.version);
    try testing.expectEqualStrings("Boom", fault.code_error.?);
    try testing.expect(fault.migration.? == &failing[1]);
    try testing.expectEqual(@as(u32, 0), fault.line);
    try testing.expectEqualSlices(u32, &.{1}, rig.f.versions(&buf));
    try testing.expectEqual(@as(usize, 1), rig.f.work_committed); // the CREATE TABLE of version 1
    try testing.expectEqual(@as(usize, 0), rig.f.work_pending);
    try testing.expectEqual(@as(usize, 1), rig.f.ran("UPDATE prices SET amount = 0"));
    try testing.expectEqual(@as(u8, 'I'), rig.f.status);
    try testing.expectEqual(@as(usize, 0), rig.f.ran("CREATE TABLE after"));
    // the mended one goes on from there, without a repair
    try testing.expectEqual(@as(u32, 2), try pgmigrate.apply(rig.c, &mixed, .{}, &fault));
    try testing.expectEqualSlices(u32, &.{ 1, 2, 3 }, rig.f.versions(&buf));
}

test "code: a server error inside the code is the server's, with its message" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    var fault: pgmigrate.Fault = .{};
    rig.f.fail_on = "explode";
    const failing = withCode(serverFail);
    try testing.expectError(error.ServerError, pgmigrate.apply(rig.c, &failing, .{}, &fault));
    try testing.expectEqual(@as(u32, 2), fault.version);
    try testing.expectEqualStrings("XX000", &fault.sqlstate);
    try testing.expectEqualStrings("injected failure", fault.message());
    try testing.expect(fault.code_error == null);
    try testing.expectEqual(@as(u32, 0), fault.line);
    try testing.expectEqualSlices(u32, &.{1}, rig.f.versions(&buf));
    try testing.expectEqual(@as(usize, 0), rig.f.work_pending);
    try testing.expectEqual(@as(u8, 'I'), rig.f.status);
}

test "code: ending the transaction is TransactionEnded, Canceled goes through as it is" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var fault: pgmigrate.Fault = .{};
    const ends = withCode(commits);
    try testing.expectError(error.TransactionEnded, pgmigrate.apply(rig.c, &ends, .{}, &fault));
    try testing.expectEqual(@as(u32, 2), fault.version);
    const cancels = withCode(cancelled);
    try testing.expectError(error.Canceled, pgmigrate.apply(rig.c, &cancels, .{}, &fault));
    try testing.expect(fault.code_error == null);
}

test "code: not run above the target, and nothing in it is looked at as SQL" {
    counter = .{};
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    try testing.expectEqual(@as(u32, 1), try pgmigrate.apply(rig.c, &mixed, .{ .target = 1 }, null));
    try testing.expectEqual(@as(u32, 0), counter.n);
    // placeholders are for files
    var vb: [2]pgmigrate.Placeholder = undefined;
    try testing.expectEqual(@as(u32, 2), try pgmigrate.apply(rig.c, &mixed, .{ .placeholders = values("x", "y", &vb) }, null));
    try testing.expectEqual(@as(u32, 1), counter.n);
}

test "code: the name, the extension and the body have to agree; a script cannot hold code" {
    const bad = [_]pgmigrate.File{
        .{ .file = "0002_double.sql", .sql = "", .code = .{ .func = bump, .identity = "x" } },
        .{ .file = "0002_double.code", .sql = "SELECT 1", .code = .{ .func = bump, .identity = "x" } },
        .{ .file = "0002_double.code", .sql = "SELECT 1" },
        .{ .file = "0002_double.code" },
        .{ .file = "0002_Double.code", .code = .{ .func = bump, .identity = "x" } },
        .{ .file = "0_double.code", .code = .{ .func = bump, .identity = "x" } },
        .{ .file = "2.code", .code = .{ .func = bump, .identity = "x" } },
    };
    for (bad) |f| try testing.expectError(error.BadFileName, Migration.parse(f));
    const m = try Migration.parse(.{ .file = "0002_double.code", .code = .{ .func = bump, .identity = "x" } });
    try testing.expect(m.code != null and m.transaction and !m.compatible and m.sql.len == 0);
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.CodeMigration, pgmigrate.writeScript(&out.writer, &mixed, 0, .{}));
    try testing.expectEqual(@as(usize, 0), out.written().len);
    // the part of the list that is files only is a script
    try testing.expectError(error.CodeMigration, pgmigrate.writeScript(&out.writer, &mixed, 1, .{}));
    try pgmigrate.writeScript(&out.writer, &mixed, 2, .{});
}

test "code: baseline writes its row without running it" {
    counter = .{};
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    rig.f.others = true;
    var buf: [16]u32 = undefined;
    try pgmigrate.baseline(rig.c, &mixed, 2, .{});
    try testing.expectEqual(@as(u32, 0), counter.n);
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, rig.f.versions(&buf));
    try testing.expectEqualStrings(&mixed[1].checksum(), rig.f.history.items[1].checksum);
    try testing.expectEqual(@as(u32, 1), try pgmigrate.apply(rig.c, &mixed, .{}, null));
}

// ---- repeatable migrations ------------------------------------------------------

const reps = pgmigrate.listRepeatable(&.{
    .{ .file = "R__views.sql", .sql = "CREATE OR REPLACE VIEW v AS SELECT ${col} FROM a" },
    .{ .file = "R__functions.sql", .sql = "CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1'" },
});

fn runs(rig: *const Rig, buf: *[128]u8) []const u8 {
    return rig.f.runNames(buf);
}

test "repeatable: run after the versions, in the order of the names, and not again until the text changes" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [128]u8 = undefined;
    var vb: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "id" }};
    const o: pgmigrate.Options = .{ .repeatable = &reps, .placeholders = .{ .values = &vb } };
    // the list is by name, whatever the order of the files
    try testing.expectEqualStrings("functions", reps[0].name);
    try testing.expectEqualStrings("views", reps[1].name);
    try testing.expect(reps[0].kind == .repeatable and reps[0].version == 0);
    const before = try pgmigrate.inspect(rig.c, &three, o);
    try testing.expectEqual(@as(u32, 2), before.repeatable_pending);
    try testing.expectEqual(@as(u32, 3), before.state.pending);
    // apply returns the versions; the repeatable ones come after all of them
    try testing.expectEqual(@as(u32, 3), try pgmigrate.apply(rig.c, &three, o, null));
    try testing.expectEqualStrings("functions,views", runs(&rig, &buf));
    try testing.expect(rig.f.first("CREATE TABLE c") < rig.f.first("CREATE OR REPLACE FUNCTION"));
    try testing.expect(rig.f.first("CREATE OR REPLACE FUNCTION") < rig.f.first("CREATE OR REPLACE VIEW v AS SELECT id FROM a"));
    try testing.expectEqual(@as(u8, 'T'), rig.f.statusOf("CREATE OR REPLACE VIEW"));
    // the table of the runs is made once, and the history table is not touched for it
    try testing.expectEqual(@as(usize, 1), rig.f.ran("CREATE TABLE IF NOT EXISTS \"public\".\"schema_history_repeatable\""));
    try testing.expectEqual(@as(usize, 1), rig.f.ran("CREATE TABLE IF NOT EXISTS \"public\".\"schema_history\" "));
    const after = try pgmigrate.inspect(rig.c, &three, o);
    try testing.expect(after.state == .current);
    try testing.expectEqual(@as(u32, 0), after.repeatable_pending);
    // nothing changed: nothing runs
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &three, o, null));
    try testing.expectEqualStrings("functions,views", runs(&rig, &buf));
    // one text changed: that one runs again, the other does not, and the old row stays (append-only)
    var changed = reps;
    changed[0].sql = "CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 2'";
    const o2: pgmigrate.Options = .{ .repeatable = &changed, .placeholders = o.placeholders };
    try testing.expectEqual(@as(u32, 1), (try pgmigrate.inspect(rig.c, &three, o2)).repeatable_pending);
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &three, o2, null));
    try testing.expectEqualStrings("functions,views,functions", runs(&rig, &buf));
    // (the table of the runs is made once, under the lock that makes the history table)
    try testing.expectEqual(@as(usize, 1), rig.f.ran("CREATE TABLE IF NOT EXISTS \"public\".\"schema_history_repeatable\""));
    try testing.expectEqual(@as(usize, 2), rig.f.ran("pg_advisory_xact_lock(159247952021101644)"));
    try testing.expectEqual(@as(u32, 0), (try pgmigrate.inspect(rig.c, &three, o2)).repeatable_pending);
    // and the first text is again a change (the latest row decides, not any row)
    try testing.expectEqual(@as(u32, 1), (try pgmigrate.inspect(rig.c, &three, o)).repeatable_pending);
    // the versions' state is its own
    try testing.expect((try pgmigrate.inspect(rig.c, &three, o2)).state == .current);
}

test "repeatable: the checksum is of the text after the placeholders, a changed value runs it again" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [128]u8 = undefined;
    var a: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "id" }};
    var b: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "note" }};
    const oa: pgmigrate.Options = .{ .repeatable = &reps, .placeholders = .{ .values = &a } };
    const ob: pgmigrate.Options = .{ .repeatable = &reps, .placeholders = .{ .values = &b } };
    _ = try pgmigrate.apply(rig.c, &three, oa, null);
    try testing.expectEqual(@as(u32, 0), (try pgmigrate.inspect(rig.c, &three, oa)).repeatable_pending);
    // only the view holds the placeholder
    try testing.expectEqual(@as(u32, 1), (try pgmigrate.inspect(rig.c, &three, ob)).repeatable_pending);
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &three, ob, null));
    try testing.expectEqualStrings("functions,views,views", runs(&rig, &buf));
    try testing.expectEqual(@as(usize, 1), rig.f.ran("CREATE OR REPLACE VIEW v AS SELECT note FROM a"));
    // the recorded sum is that of the replaced text, which is not the raw one
    try testing.expectEqualStrings(&sumOf("CREATE OR REPLACE VIEW v AS SELECT note FROM a"), rig.f.runs.items[2].checksum);
    try testing.expect(!std.mem.eql(u8, &reps[1].checksum(), rig.f.runs.items[2].checksum));
    // none passed: the text as written (and ${col} is the server's to read)
    try testing.expectEqual(@as(u32, 1), (try pgmigrate.inspect(rig.c, &three, .{ .repeatable = &reps })).repeatable_pending);
}

fn sumOf(text: []const u8) Migration.Checksum {
    return (Migration{ .version = 1, .name = "x", .sql = text }).checksum();
}

test "repeatable: not held back by the target (Flyway), and an unknown placeholder stops before anything runs" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [128]u8 = undefined;
    var vb: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "id" }};
    var fault: pgmigrate.Fault = .{};
    // a placeholder with no value in a repeatable file: nothing is done, versions included
    var other: [1]pgmigrate.Placeholder = .{.{ .name = "zz", .value = "id" }};
    try testing.expectError(error.UnknownPlaceholder, pgmigrate.apply(rig.c, &three, .{ .repeatable = &reps, .placeholders = .{ .values = &other } }, &fault));
    try testing.expectEqual(@as(u32, 0), fault.version);
    try testing.expectEqualStrings("views", fault.migration.?.name);
    try testing.expectEqualStrings("${col}", fault.message());
    try testing.expectEqual(@as(usize, 0), rig.f.ran("CREATE TABLE"));
    const o: pgmigrate.Options = .{ .target = 2, .repeatable = &reps, .placeholders = .{ .values = &vb } };
    try testing.expectEqual(@as(u32, 2), try pgmigrate.apply(rig.c, &three, o, null));
    try testing.expectEqualStrings("functions,views", runs(&rig, &buf));
    try testing.expectEqual(@as(usize, 0), rig.f.ran("CREATE TABLE c"));
    try testing.expect((try pgmigrate.inspect(rig.c, &three, o)).state == .current);
}

test "repeatable: a failing one rolls back with its row, the versions stay, the next apply tries it again" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [128]u8 = undefined;
    var vb: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "id" }};
    var fault: pgmigrate.Fault = .{};
    const o: pgmigrate.Options = .{ .repeatable = &reps, .placeholders = .{ .values = &vb } };
    rig.f.fail_on = "CREATE OR REPLACE VIEW";
    try testing.expectError(error.ServerError, pgmigrate.apply(rig.c, &three, o, &fault));
    try testing.expectEqual(@as(u32, 0), fault.version);
    try testing.expectEqualStrings("views", fault.migration.?.name);
    try testing.expectEqualStrings("XX000", &fault.sqlstate);
    var vbuf: [16]u32 = undefined;
    try testing.expectEqualSlices(u32, &.{ 1, 2, 3 }, rig.f.versions(&vbuf));
    try testing.expectEqualStrings("functions", runs(&rig, &buf));
    try testing.expectEqual(@as(usize, 0), rig.f.runs_pending.items.len);
    try testing.expectEqual(@as(u32, 1), (try pgmigrate.inspect(rig.c, &three, o)).repeatable_pending);
    rig.f.fail_on = null;
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &three, o, null));
    try testing.expectEqualStrings("functions,views", runs(&rig, &buf));
}

test "repeatable: another component has its own runs, a database that has a history gets the table later" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [128]u8 = undefined;
    var vb: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "id" }};
    // a program without repeatable files, as before: no table of runs
    try testing.expectEqual(@as(u32, 3), try pgmigrate.apply(rig.c, &three, .{}, null));
    try testing.expect(!rig.f.has_rtable);
    try testing.expectEqual(@as(usize, 0), rig.f.ran("_repeatable"));
    try testing.expectEqual(@as(u32, 0), (try pgmigrate.inspect(rig.c, &three, .{})).repeatable_pending);
    // the same database, a program that has them: the table is made beside the history, which is as it was
    const o: pgmigrate.Options = .{ .repeatable = &reps, .placeholders = .{ .values = &vb } };
    try testing.expectEqual(@as(u32, 2), (try pgmigrate.inspect(rig.c, &three, o)).repeatable_pending);
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &three, o, null));
    try testing.expect(rig.f.has_rtable);
    try testing.expectEqual(@as(usize, 1), rig.f.ran("CREATE TABLE IF NOT EXISTS \"public\".\"schema_history\" "));
    try testing.expectEqualStrings("functions,views", runs(&rig, &buf));
    // the component's name is part of the state
    var vb2: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "id" }};
    const o2: pgmigrate.Options = .{ .component = "other", .repeatable = &reps, .placeholders = .{ .values = &vb2 } };
    try testing.expectEqual(@as(u32, 2), (try pgmigrate.inspect(rig.c, &.{}, o2)).repeatable_pending);
}

test "repeatable: the observer is told of each, and Stopped is for a run that has one after it" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var vb: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "id" }};
    const base: pgmigrate.Options = .{ .repeatable = &reps, .placeholders = .{ .values = &vb } };
    // said no after the last version: a repeatable file is still to run
    var st: Stopper = .{ .after = 3 };
    var o = base;
    o.observer = .{ .ctx = &st, .func = Stopper.see };
    try testing.expectError(error.Stopped, pgmigrate.apply(rig.c, &three, o, null));
    try testing.expectEqual(@as(usize, 0), rig.f.runs.items.len);
    // the versions are done; one repeatable file is due, the observer says no after it, and it is the last
    var all: pgmigrate.Options = base;
    all.repeatable = reps[1..];
    st.after = 0;
    var seen: Seen = .{};
    all.observer = .{ .ctx = &seen, .func = Seen.see };
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &three, all, null));
    try testing.expectEqual(@as(u32, 1), seen.repeatable_applying);
    try testing.expectEqual(@as(u32, 1), seen.repeatable_applied);
}

/// A connection that is never touched: a call that does not refuse before the server is asked dies.
fn nowhere() *pg.conn.Conn {
    return @ptrFromInt(@alignOf(pg.conn.Conn));
}

const Seen = struct {
    repeatable_applying: u32 = 0,
    repeatable_applied: u32 = 0,
    fn see(p: ?*anyopaque, e: pgmigrate.Event) bool {
        const s: *Seen = @ptrCast(@alignCast(p.?));
        switch (e) {
            .applying => |m| if (m.kind == .repeatable) {
                s.repeatable_applying += 1;
            },
            .applied => |a| if (a.migration.kind == .repeatable) {
                s.repeatable_applied += 1;
                return false;
            },
            else => {},
        }
        return true;
    }
};

test "repeatable: a file outside a transaction runs as one statement, the row after it" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    const one = pgmigrate.listRepeatable(&.{.{ .file = "R__index.sql", .sql = "-- pgmigrate: no-transaction\nCREATE INDEX CONCURRENTLY IF NOT EXISTS i ON a (id)" }});
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &.{}, .{ .repeatable = &one }, null));
    try testing.expectEqual(@as(u8, 'I'), rig.f.statusOf("CREATE INDEX CONCURRENTLY"));
    try testing.expectEqual(@as(usize, 1), rig.f.runs.items.len);
    // no version to apply: no history table either
    try testing.expect(!rig.f.has_table and rig.f.has_rtable);
}

test "repeatable: names, the list and the table's name are checked before the server is asked" {
    const c = nowhere();
    const p = Migration.parse;
    const m = try p(.{ .file = "R__a_1.sql", .sql = "-- pgmigrate: no-transaction\nSELECT 1" });
    try testing.expect(m.kind == .repeatable and m.version == 0 and !m.transaction and std.mem.eql(u8, m.name, "a_1"));
    for ([_][]const u8{ "R__.sql", "R__A.sql", "R__a b.sql", "R__a.txt", "R__a", "r__a.sql", "R_a.sql", "R__a-b.sql" }) |f| {
        try testing.expectError(error.BadFileName, p(.{ .file = f, .sql = "" }));
    }
    try testing.expectError(error.UnknownDirective, p(.{ .file = "R__a.sql", .sql = "-- pgmigrate: compatible\nSELECT 1" }));
    try testing.expectError(error.BadFileName, p(.{ .file = "R__a.code", .code = .{ .func = bump, .identity = "x" } }));
    // a repeatable one is no version
    try testing.expectError(error.NotConsecutive, pgmigrate.check(&.{m}));
    // the list: only repeatable files, in order, none twice
    const x = try p(.{ .file = "R__x.sql", .sql = "" });
    try pgmigrate.checkRepeatable(&.{ m, x });
    try testing.expectError(error.NotConsecutive, pgmigrate.checkRepeatable(&.{ x, m }));
    try testing.expectError(error.NotConsecutive, pgmigrate.checkRepeatable(&.{ m, m }));
    try testing.expectError(error.BadFileName, pgmigrate.checkRepeatable(&.{three[0]}));
    try testing.expectError(error.BadFileName, pgmigrate.checkRepeatable(&.{.{ .version = 0, .name = "a'b", .sql = "", .kind = .repeatable }}));
    try testing.expectError(error.NotConsecutive, pgmigrate.apply(c, &three, .{ .repeatable = &.{ x, m } }, null));
    try testing.expectError(error.BadFileName, pgmigrate.inspect(c, &three, .{ .repeatable = three[0..1] }));
    // the table of the runs has 11 bytes more than the history's: 52 fit, 53 do not
    const t52: [52]u8 = @splat('t');
    const t53: [53]u8 = @splat('t');
    try testing.expectError(error.BadOption, pgmigrate.apply(c, &three, .{ .table = &t53, .repeatable = &.{m} }, null));
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.BadOption, pgmigrate.writeScript(&out.writer, &three, 0, .{ .table = &t53, .repeatable = &.{m} }));
    try pgmigrate.writeScript(&out.writer, &three, 3, .{ .table = &t52, .repeatable = &.{m} });
    // without repeatable files the length of the table's name is as it was
    const t63: [63]u8 = @splat('t');
    out.clearRetainingCapacity();
    try pgmigrate.writeScript(&out.writer, &three, 3, .{ .table = &t63 });
}

test "repeatable: the script runs one only when its latest row has another checksum" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var vb: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "id" }};
    try pgmigrate.writeScript(&out.writer, &three, 3, .{ .component = "it's", .app_version = "1", .repeatable = &reps, .placeholders = .{ .values = &vb } });
    const text = out.written();
    // the table of the runs is made with the history, in the same transaction
    const hist = std.mem.find(u8, text, "CREATE TABLE IF NOT EXISTS \"schema_history\" (").?;
    const rt = std.mem.find(u8, text, "CREATE TABLE IF NOT EXISTS \"schema_history_repeatable\" (").?;
    const commit = std.mem.find(u8, text, "COMMIT;\n").?;
    try testing.expect(hist < rt and rt < commit);
    try testing.expect(std.mem.find(u8, text, "UNIQUE (component, name, id)") != null);
    // each one: asked of the table, run when it differs, by name order, with the replaced text and its sum
    const f = std.mem.find(u8, text, "-- R__functions\n").?;
    const v = std.mem.find(u8, text, "-- R__views\n").?;
    try testing.expect(f < v);
    try testing.expect(std.mem.find(u8, text, "WHERE component = 'it''s' AND name = 'views' ORDER BY id DESC LIMIT 1), '') <> '" ++ sumOf("CREATE OR REPLACE VIEW v AS SELECT id FROM a") ++ "' AS pgmigrate_run \\gset\n\\if :pgmigrate_run\nBEGIN;\nCREATE OR REPLACE VIEW v AS SELECT id FROM a\n;\nINSERT INTO \"schema_history_repeatable\" (component, name, checksum, app_version) VALUES ('it''s', 'views', '") != null);
    try testing.expect(std.mem.endsWith(u8, text, "'1');\nCOMMIT;\n\\endif\n"));
    // an unknown placeholder is refused
    out.clearRetainingCapacity();
    try testing.expectError(error.UnknownPlaceholder, pgmigrate.writeScript(&out.writer, &three, 3, .{ .repeatable = &reps, .placeholders = .{ .values = &.{.{ .name = "x", .value = "y" }} } }));
}

test "repeatable: a table of 52 bytes has room for the table of the runs; baseline neither looks at them nor refuses on them" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [128]u8 = undefined;
    const t52: [52]u8 = @splat('t');
    rig.f.table = &t52;
    var vb: [1]pgmigrate.Placeholder = .{.{ .name = "col", .value = "id" }};
    const o: pgmigrate.Options = .{ .table = &t52, .repeatable = &reps, .placeholders = .{ .values = &vb } };
    try testing.expectEqual(@as(u32, 3), try pgmigrate.apply(rig.c, &three, o, null));
    try testing.expectEqualStrings("functions,views", runs(&rig, &buf));
    try testing.expectEqual(@as(u32, 0), (try pgmigrate.inspect(rig.c, &three, o)).repeatable_pending);
    // baseline: a placeholder without a value in a repeatable file is not its business
    var rig2: Rig = .{};
    try rig2.open();
    defer rig2.close();
    rig2.f.others = true;
    var none: [1]pgmigrate.Placeholder = .{.{ .name = "zz", .value = "" }};
    try pgmigrate.baseline(rig2.c, &three, 3, .{ .repeatable = &reps, .placeholders = .{ .values = &none } });
    try testing.expectEqual(@as(usize, 0), rig2.f.ran("_repeatable"));
}

test "repeatable: a version number, a function or a kind that is not repeatable is refused in the list" {
    var m = try Migration.parse(.{ .file = "R__a.sql" });
    m.version = 1;
    try testing.expectError(error.BadFileName, pgmigrate.checkRepeatable(&.{m}));
    m.version = 0;
    m.code = .{ .func = bump, .identity = "x" };
    try testing.expectError(error.BadFileName, pgmigrate.checkRepeatable(&.{m}));
    try testing.expectError(error.BadFileName, Migration.parse(.{ .file = "R__a.sql", .code = .{ .func = bump, .identity = "x" } }));
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const a = try Migration.parse(.{ .file = "R__a.sql" });
    const b = try Migration.parse(.{ .file = "R__b.sql" });
    try testing.expectError(error.NotConsecutive, pgmigrate.writeScript(&out.writer, &three, 3, .{ .repeatable = &.{ b, a } }));
    try testing.expectError(error.BadFileName, pgmigrate.writeScript(&out.writer, &three, 3, .{ .repeatable = three[0..1] }));
}

test "repeatable: a program that may not write is refused when only a repeatable file is due, the target never holds one back" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [128]u8 = undefined;
    try testing.expectEqual(@as(u32, 3), try pgmigrate.apply(rig.c, &three, .{}, null));
    rig.f.may_apply = false;
    try testing.expectError(error.NotOwner, pgmigrate.apply(rig.c, &three, .{ .repeatable = &reps }, null));
    try testing.expectEqualStrings("", runs(&rig, &buf));
    rig.f.may_apply = true;
    // the database is above the target: the versions stay, the repeatable files run all the same
    try testing.expectEqual(@as(u32, 0), try pgmigrate.apply(rig.c, &three, .{ .target = 1, .repeatable = &reps }, null));
    try testing.expectEqualStrings("functions,views", runs(&rig, &buf));
}

test "repeatable: the app version is written with the run, and NULL without one" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    _ = try pgmigrate.apply(rig.c, &three, .{ .repeatable = &reps }, null);
    try testing.expect(rig.f.last_app_null);
    var changed = reps;
    changed[0].sql = "CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 3'";
    _ = try pgmigrate.apply(rig.c, &three, .{ .repeatable = &changed, .app_version = "7.1" }, null);
    try testing.expect(!rig.f.last_app_null);
    try testing.expectEqualStrings("7.1", rig.f.last_app[0..rig.f.last_app_len]);
}

test "code: a version that is the last one is committed" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    var buf: [16]u32 = undefined;
    try testing.expectEqual(@as(u32, 2), try pgmigrate.apply(rig.c, mixed[0..2], .{}, null));
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, rig.f.versions(&buf));
    try testing.expectEqual(@as(u8, 'I'), rig.f.status);
}

// ---- what a file does to its transaction -------------------------------------

test "a file that commits and begins again is TransactionEnded, not recorded" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    const one = pgmigrate.list(&.{.{ .file = "0001_a.sql", .sql = "CREATE TABLE a (id int); COMMIT; BEGIN" }});
    try testing.expectError(error.TransactionEnded, pgmigrate.apply(rig.c, &one, .{}, null));
    try testing.expectEqual(@as(usize, 0), rig.f.history.items.len);
    try testing.expectEqual(@as(usize, 0), rig.f.pending.items.len);
}

test "a file that sets the mark for the session and commits is TransactionEnded" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    const one = pgmigrate.list(&.{.{ .file = "0001_a.sql", .sql = "SET pgmigrate.in_file = 'on'; COMMIT" }});
    try testing.expectError(error.TransactionEnded, pgmigrate.apply(rig.c, &one, .{}, null));
    try testing.expectEqual(@as(usize, 0), rig.f.history.items.len);
}

test "a file outside a transaction that opens one is TransactionEnded, not recorded" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    const one = pgmigrate.list(&.{.{ .file = "0001_a.sql", .sql = "-- pgmigrate: no-transaction\nBEGIN ISOLATION LEVEL SERIALIZABLE" }});
    try testing.expectError(error.TransactionEnded, pgmigrate.apply(rig.c, &one, .{}, null));
    try testing.expectEqual(@as(usize, 0), rig.f.history.items.len);
    try testing.expectEqual(@as(usize, 0), rig.f.pending.items.len);
}

test "an index left invalid by an earlier build is InvalidIndex, not applied" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    const one = pgmigrate.list(&.{.{ .file = "0001_a.sql", .sql = "-- pgmigrate: no-transaction\nCREATE INDEX CONCURRENTLY IF NOT EXISTS i ON a (id)" }});
    rig.f.invalid_index = true;
    try testing.expectError(error.InvalidIndex, pgmigrate.apply(rig.c, &one, .{}, null));
    try testing.expectEqual(@as(usize, 0), rig.f.history.items.len);
    rig.f.invalid_index = false;
    try testing.expectEqual(@as(u32, 1), try pgmigrate.apply(rig.c, &one, .{}, null));
}

test "the rollback and the unlock cannot swallow a cancellation" {
    var rig: Rig = .{};
    try rig.open();
    defer rig.close();
    rig.f.fail_on = "CREATE TABLE b";
    const Task = struct {
        fn run(c: *pg.conn.Conn) void {
            _ = pgmigrate.apply(c, &three, .{}, null) catch {};
        }
    };
    var future = try testing.io.concurrent(Task.run, .{rig.c});
    future.await(testing.io);
    try testing.expect(rig.f.ran("ROLLBACK") > 0 and rig.f.ran("pg_advisory_unlock") > 0);
    try testing.expectEqual(@as(usize, 0), rig.f.unprotected_cleanup);
}
