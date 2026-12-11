// SPDX-License-Identifier: MIT

//! The pg layer over an in-memory server (`pg.Config.dial`): every dial is a
//! session that answers the simple protocol as it is written to (an empty
//! query, BEGIN, ROLLBACK, a failing statement) and the extended one (every
//! statement a command with no rows), and can be killed to stand for a
//! server restart. No socket and no thread.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const Writer = Io.Writer;
const Reader = Io.Reader;
const pg = @import("pg");
const pgpool = @import("root.zig");

const Session = struct {
    server: *Server,
    r: Reader,
    w: Writer,
    /// What the client wrote and the server has not read yet.
    inbox: std.ArrayList(u8) = .empty,
    /// What the server said and the client has not read yet.
    outbox: std.ArrayList(u8) = .empty,
    out_pos: usize = 0,
    started: bool = false,
    tx: u8 = 'I',
    /// Reads fail from here on: the server went away.
    dead: bool = false,
    closed: bool = false,
    terminated: bool = false,
    /// Every query text, joined by `;`.
    log: std.ArrayList(u8) = .empty,

    fn stream(r: *Reader, w: *Writer, limit: Io.Limit) Reader.StreamError!usize {
        const s: *Session = @fieldParentPtr("r", r);
        if (s.dead) return error.ReadFailed;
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
        const s: *Session = @fieldParentPtr("w", w);
        const gpa = s.server.gpa;
        if (s.dead) return error.WriteFailed;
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

    /// Every whole message in the inbox, answered.
    fn answer(s: *Session) !void {
        const gpa = s.server.gpa;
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
                    try s.outbox.append(gpa, 'N'); // no TLS, no GSS encryption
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
                'Q' => try s.query(body[0 .. body.len - 1]),
                'X' => s.terminated = true,
                // The extended protocol: every statement a command with no
                // rows (no parameters described), answered on Sync.
                'P' => {
                    const name_end = std.mem.indexOfScalar(u8, body, 0) orelse return error.Unexpected;
                    const rest = body[name_end + 1 ..];
                    const sql = rest[0 .. std.mem.indexOfScalar(u8, rest, 0) orelse return error.Unexpected];
                    if (s.log.items.len > 0) try s.log.append(gpa, ';');
                    try s.log.appendSlice(gpa, sql);
                    try s.say('1', "");
                },
                'B' => try s.say('2', ""),
                'D' => {
                    if (body[0] == 'S') try s.say('t', "\x00\x00");
                    try s.say('n', "");
                },
                'E' => try s.say('C', "UPDATE 1\x00"),
                'C' => try s.say('3', ""),
                'S' => try s.say('Z', &.{s.tx}),
                'H' => {},
                else => return error.Unexpected,
            }
        }
        std.mem.copyForwards(u8, s.inbox.items[0 .. in.len - i], in[i..]);
        s.inbox.shrinkRetainingCapacity(in.len - i);
    }

    fn query(s: *Session, sql: []const u8) !void {
        const gpa = s.server.gpa;
        if (s.log.items.len > 0) try s.log.append(gpa, ';');
        try s.log.appendSlice(gpa, sql);
        if (sql.len == 0) {
            try s.say('I', "");
        } else if (s.tx == 'E' and !std.mem.eql(u8, sql, "ROLLBACK")) {
            try s.say('E', "SERROR\x00VERROR\x00C25P02\x00Mcurrent transaction is aborted\x00\x00");
        } else if (std.mem.eql(u8, sql, "BEGIN")) {
            try s.say('C', "BEGIN\x00");
            s.tx = 'T';
        } else if (std.mem.eql(u8, sql, "ROLLBACK")) {
            if (s.server.fail_rollback)
                try s.say('E', "SERROR\x00VERROR\x0058000\x00Mrollback failed\x00\x00")
            else
                try s.say('C', "ROLLBACK\x00");
            s.tx = 'I';
        } else if (std.mem.eql(u8, sql, "FAIL")) {
            try s.say('E', "SERROR\x00VERROR\x00C42000\x00Mboom\x00\x00");
            if (s.tx == 'T') s.tx = 'E';
        } else {
            try s.say('C', "SELECT 0\x00");
        }
        const odd = sql.len == 0 or std.mem.eql(u8, sql, "ROLLBACK");
        try s.say('Z', &.{if (odd) s.server.odd_status orelse s.tx else s.tx});
    }

    fn say(s: *Session, tag: u8, payload: []const u8) !void {
        const gpa = s.server.gpa;
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(payload.len + 4), .big);
        try s.outbox.append(gpa, tag);
        try s.outbox.appendSlice(gpa, &len);
        try s.outbox.appendSlice(gpa, payload);
    }

    fn deinit(s: *Session) void {
        const gpa = s.server.gpa;
        s.inbox.deinit(gpa);
        s.outbox.deinit(gpa);
        s.log.deinit(gpa);
    }
};

const Server = struct {
    gpa: std.mem.Allocator,
    sessions: std.ArrayList(*Session) = .empty,
    /// Dials fail (the server is down).
    down: bool = false,
    /// The transaction status reported after an empty query or a ROLLBACK,
    /// whatever the session's: a server (or a proxy) that misbehaves.
    odd_status: ?u8 = null,
    /// ROLLBACK fails (the session still ends up idle).
    fail_rollback: bool = false,

    fn dialer(sv: *Server) pg.conn.Dialer {
        return .{ .ctx = sv, .dial = dial };
    }

    const vtable: pg.conn.Transport.VTable = .{ .close = close };

    fn dial(ctx: ?*anyopaque, io: Io, target: pg.conn.DialTarget, rbuf: []u8, wbuf: []u8) pg.conn.DialError!pg.conn.Transport {
        _ = io;
        _ = target;
        const sv: *Server = @ptrCast(@alignCast(ctx.?));
        if (sv.down) return error.ConnectFailed;
        const s = sv.gpa.create(Session) catch return error.ConnectFailed;
        s.* = .{
            .server = sv,
            .r = .{ .vtable = &.{ .stream = Session.stream }, .buffer = rbuf, .seek = 0, .end = 0 },
            .w = .{ .buffer = wbuf, .vtable = &.{ .drain = Session.drain } },
        };
        sv.sessions.append(sv.gpa, s) catch {
            sv.gpa.destroy(s);
            return error.ConnectFailed;
        };
        return .{ .reader = &s.r, .writer = &s.w, .ctx = s, .vtable = &vtable };
    }

    fn close(ctx: ?*anyopaque, io: Io) void {
        _ = io;
        const s: *Session = @ptrCast(@alignCast(ctx.?));
        // What was written last (a Terminate) is read before the end.
        s.answer() catch {};
        s.closed = true;
    }

    fn deinit(sv: *Server) void {
        for (sv.sessions.items) |s| {
            s.deinit();
            sv.gpa.destroy(s);
        }
        sv.sessions.deinit(sv.gpa);
    }

    fn log(sv: *Server, i: usize) []const u8 {
        return sv.sessions.items[i].log.items;
    }
};

fn configFor(sv: *Server) pg.Config {
    return .{ .hosts = &.{.{ .hostaddr = "127.0.0.1" }}, .user = "u", .tls = .{ .mode = .disable }, .dial = sv.dialer() };
}

/// No timing in the way unless a test asks.
const quiet: pgpool.Options = .{ .max_size = 2, .max_lifetime = null, .max_idle = null, .ping_after_idle = null };

fn run(c: *pg.conn.Conn, sql: []const u8) !void {
    var res = try c.simpleQuery(sql, .{});
    defer res.deinit();
    while (try res.next()) |rows| while (try rows.next()) |_| {};
}

test "a pooled pg connection: queries, release keeps it, the next acquire reuses the same session" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    const p = try pgpool.init(testing.allocator, io, &cfg, quiet);
    try testing.expectEqual(@as(usize, 0), sv.sessions.items.len);
    const a = try p.acquire(.{});
    try run(a.conn, "SELECT 1");
    a.release();
    const b = try p.acquire(.{});
    try run(b.conn, "SELECT 2");
    b.release();
    try testing.expectEqual(@as(usize, 1), sv.sessions.items.len);
    try testing.expectEqualStrings("SELECT 1;SELECT 2", sv.log(0));
    p.deinit();
    try testing.expect(sv.sessions.items[0].closed);
    try testing.expect(sv.sessions.items[0].terminated);
}

test "ping: an empty query after idleness; a connection whose server went away is replaced" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var o = quiet;
    o.ping_after_idle = .zero;
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    const b = try p.acquire(.{});
    try testing.expectEqualStrings("", sv.log(0)); // pinged (an empty query), nothing else yet
    try testing.expectEqual(@as(usize, 1), sv.sessions.items.len);
    try run(b.conn, "SELECT 1");
    b.release();
    sv.sessions.items[0].dead = true; // a server restart
    const c = try p.acquire(.{});
    try testing.expectEqual(@as(usize, 2), sv.sessions.items.len);
    try testing.expect(sv.sessions.items[0].closed);
    try testing.expectEqual(@as(u64, 1), p.stats().closed_ping);
    try run(c.conn, "SELECT 2");
    c.release();
    try testing.expectEqualStrings("SELECT 2", sv.log(1));
}

test "release: a connection left in a transaction is closed (the default)" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    const p = try pgpool.init(testing.allocator, io, &cfg, quiet);
    defer p.deinit();
    const a = try p.acquire(.{});
    try run(a.conn, "BEGIN");
    a.release();
    try testing.expect(sv.sessions.items[0].closed);
    const s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.closed_release);
    try testing.expectEqual(@as(u32, 0), s.total);
    try testing.expectEqualStrings("BEGIN", sv.log(0)); // no ROLLBACK sent
}

test "release with .rollback: a transaction, even a failed one, is rolled back and the connection reused" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var o = quiet;
    o.on_release = .rollback;
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    try run(a.conn, "BEGIN");
    try testing.expectEqual(pg.conn.TransactionStatus.in_transaction, a.conn.transactionStatus());
    a.release();
    const b = try p.acquire(.{});
    try testing.expectEqual(pg.conn.TransactionStatus.idle, b.conn.transactionStatus());
    try run(b.conn, "BEGIN");
    try testing.expectError(error.ServerError, run(b.conn, "FAIL"));
    try testing.expectEqual(pg.conn.TransactionStatus.in_error, b.conn.transactionStatus());
    b.release();
    const c = try p.acquire(.{});
    c.release();
    try testing.expectEqual(@as(usize, 1), sv.sessions.items.len);
    try testing.expectEqualStrings("BEGIN;ROLLBACK;BEGIN;FAIL;ROLLBACK", sv.log(0));
    try testing.expectEqual(@as(u64, 0), p.stats().closed_release);
}

test "release: a command still in progress closes the connection, even with .rollback" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var o = quiet;
    o.on_release = .rollback;
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    // Sent, its replies not read (the borrower dropped the results).
    _ = try a.conn.simpleQuery("SELECT 1", .{});
    try testing.expectEqual(pg.conn.TransactionStatus.active, a.conn.transactionStatus());
    a.release();
    try testing.expect(sv.sessions.items[0].closed);
    try testing.expectEqual(@as(u64, 1), p.stats().closed_release);
}

const Hooks = struct {
    resets: u32 = 0,
    checks: u32 = 0,
    accept: bool = true,

    fn reset(ctx: ?*anyopaque, c: *pg.conn.Conn) bool {
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        h.resets += 1;
        run(c, "DISCARD ALL") catch return false;
        return h.accept;
    }

    fn check(ctx: ?*anyopaque, c: *pg.conn.Conn) bool {
        _ = c;
        const h: *Hooks = @ptrCast(@alignCast(ctx.?));
        h.checks += 1;
        return h.accept;
    }
};

test "reset hook: runs on every release of an idle connection; false closes it" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var h: Hooks = .{};
    var o = quiet;
    o.reset = .{ .ctx = &h, .run = Hooks.reset };
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    try testing.expectEqual(@as(u32, 1), h.resets);
    try testing.expectEqualStrings("DISCARD ALL", sv.log(0));
    h.accept = false;
    const b = try p.acquire(.{});
    b.release();
    try testing.expectEqual(@as(u32, 2), h.resets);
    try testing.expect(sv.sessions.items[0].closed);
    try testing.expectEqual(@as(u64, 1), p.stats().closed_release);
}

test "check hook: runs before an idle connection is handed out; false closes it and a new one is made" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var h: Hooks = .{};
    var o = quiet;
    o.check = .{ .ctx = &h, .run = Hooks.check };
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    const a = try p.acquire(.{}); // new: not checked
    try testing.expectEqual(@as(u32, 0), h.checks);
    a.release();
    h.accept = false;
    const b = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 1), h.checks);
    try testing.expectEqual(@as(usize, 2), sv.sessions.items.len);
    try testing.expect(sv.sessions.items[0].closed);
    b.release();
}

test "hooks: check runs once per acquire of an idle connection, a refusal hands out another session; a refused reset shrinks the pool" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var h: Hooks = .{};
    var o = quiet;
    o.check = .{ .ctx = &h, .run = Hooks.check };
    o.reset = .{ .ctx = &h, .run = Hooks.reset };
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    // pgx's BeforeAcquire / AfterRelease are `check` / `reset`.
    const a = try p.acquire(.{}); // new: not checked
    const first = a.conn;
    a.release();
    try testing.expectEqual(@as(u32, 1), h.resets);
    var i: u32 = 0;
    while (i < 3) : (i += 1) {
        const x = try p.acquire(.{});
        try testing.expect(x.conn == first); // the same idle connection, once checked per acquire
        try testing.expectEqual(i + 1, h.checks);
        x.release();
    }
    try testing.expectEqual(@as(usize, 1), sv.sessions.items.len);
    try testing.expectEqual(@as(u32, 1), p.stats().total);

    // check refuses: the idle connection is closed, a different one is handed out.
    h.accept = false;
    const b = try p.acquire(.{});
    try testing.expectEqual(@as(usize, 2), sv.sessions.items.len);
    try testing.expect(sv.sessions.items[0].closed);
    try testing.expect(!sv.sessions.items[1].closed);
    try testing.expectEqual(@as(u32, 1), p.stats().total);
    // reset refuses on release: closed instead of returned, the pool is empty.
    b.release();
    try testing.expect(sv.sessions.items[1].closed);
    try testing.expectEqual(@as(u32, 0), p.stats().total);
    try testing.expectEqual(@as(u32, 0), p.stats().idle);
}

test "server down: the pool is made, acquire fails with the connect's error, lastConnectFailure says why until a connect succeeds" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator, .down = true };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var o = quiet;
    o.min_size = 1;
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    try testing.expect(pgpool.lastConnectFailure(p) == null);
    try testing.expect(!p.maintain());
    try testing.expectError(error.ConnectionFailed, p.acquire(.{}));
    const f = pgpool.lastConnectFailure(p).?;
    try testing.expectEqual(error.ConnectionFailed, f.err);
    const attempts = f.diagnostic.attemptList();
    try testing.expectEqual(@as(usize, 1), attempts.len);
    try testing.expectEqual(pg.conn.Diagnostic.Attempt.Verdict.unreachable_address, attempts[0].outcome);
    sv.down = false;
    const a = try p.acquire(.{});
    a.release();
    try testing.expect(pgpool.lastConnectFailure(p) == null);
}

test "the configuration is copied: the caller's may go once the pool is made" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    var cfg = try pg.Config.fromConninfo(testing.allocator, "hostaddr=127.0.0.1 user=someone dbname=app sslmode=disable gssencmode=disable", .none, null);
    cfg.dial = sv.dialer();
    const p = try pgpool.init(testing.allocator, io, &cfg, quiet);
    defer p.deinit();
    @memset(@constCast(cfg.user), 'x');
    cfg.deinit();
    const a = try p.acquire(.{});
    a.release();
    try testing.expectEqual(@as(usize, 1), sv.sessions.items.len);
}

test "the options reach the core and the manager" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var o = quiet;
    o.max_size = 3;
    o.min_size = 1;
    o.max_lifetime = .fromSeconds(70);
    o.max_lifetime_jitter = .fromSeconds(7);
    o.max_idle = .fromSeconds(60);
    o.ping_after_idle = .fromSeconds(3);
    o.keepalive = .fromSeconds(30);
    o.leak_threshold = .fromSeconds(40);
    o.max_waiting = 5;
    o.retry_min = .fromSeconds(2);
    o.retry_max = .fromSeconds(9);
    o.on_release = .rollback;
    o.call_timeout = .fromSeconds(4);
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    try testing.expectEqual(@as(u32, 3), p.max_size);
    try testing.expectEqual(@as(u32, 1), p.min_size);
    try testing.expectEqual(o.max_lifetime, p.max_lifetime);
    try testing.expectEqual(o.max_lifetime_jitter.?, p.jitter);
    try testing.expectEqual(o.max_idle, p.max_idle);
    try testing.expectEqual(o.ping_after_idle, p.ping_after_idle);
    try testing.expectEqual(o.keepalive, p.keepalive);
    try testing.expectEqual(o.leak_threshold, p.leak_threshold);
    try testing.expectEqual(o.max_waiting, p.max_waiting);
    try testing.expectEqual(o.retry_min, p.retry_min);
    try testing.expectEqual(o.retry_max, p.retry_max);
    try testing.expectEqual(pgpool.OnRelease.rollback, p.manager.on_release);
    try testing.expectEqual(o.call_timeout, p.manager.call_timeout);
}

test "ping: a connection the server reports in a transaction after the empty query is replaced" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var o = quiet;
    o.ping_after_idle = .zero;
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    sv.odd_status = 'T';
    const b = try p.acquire(.{});
    sv.odd_status = null;
    try testing.expectEqual(@as(usize, 2), sv.sessions.items.len);
    try testing.expectEqual(@as(u64, 1), p.stats().closed_ping);
    b.release();
}

test "release with .rollback: a ROLLBACK that fails, or leaves the session in a transaction, closes the connection" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var o = quiet;
    o.on_release = .rollback;
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    try run(a.conn, "BEGIN");
    sv.fail_rollback = true;
    a.release();
    sv.fail_rollback = false;
    try testing.expect(sv.sessions.items[0].closed);
    try testing.expectEqual(@as(u64, 1), p.stats().closed_release);
    const b = try p.acquire(.{});
    try run(b.conn, "BEGIN");
    sv.odd_status = 'T';
    b.release();
    sv.odd_status = null;
    try testing.expect(sv.sessions.items[1].closed);
    try testing.expectEqual(@as(u64, 2), p.stats().closed_release);
}

fn openTx(ctx: ?*anyopaque, c: *pg.conn.Conn) bool {
    _ = ctx;
    run(c, "BEGIN") catch return false;
    return true;
}

test "reset hook: one that leaves a transaction open closes the connection" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var o = quiet;
    o.reset = .{ .run = openTx };
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    try testing.expect(sv.sessions.items[0].closed);
    try testing.expectEqual(@as(u64, 1), p.stats().closed_release);
}

test "exec: acquires, runs the statement, releases; the connection is reused" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    const p = try pgpool.init(testing.allocator, io, &cfg, quiet);
    defer p.deinit();
    const done = try pgpool.exec(p, "UPDATE t SET n = n + 1", .{}, .{});
    try testing.expectEqualStrings("UPDATE 1", done.tag());
    _ = try pgpool.exec(p, "UPDATE t SET n = 0", .{}, .{});
    try testing.expectEqual(@as(usize, 1), sv.sessions.items.len);
    try testing.expectEqualStrings("UPDATE t SET n = n + 1;UPDATE t SET n = 0", sv.log(0));
    const s = p.stats();
    try testing.expectEqual(@as(u32, 1), s.idle);
    try testing.expectEqual(@as(u64, 2), s.acquired);
}

test "detach: the pg connection is the caller's, the slot is free" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    var o = quiet;
    o.max_size = 1;
    const p = try pgpool.init(testing.allocator, io, &cfg, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    const conn = a.detach();
    try testing.expectEqual(@as(u32, 0), p.stats().total);
    const b = try p.acquire(.{}); // the slot, for a new connection
    try testing.expectEqual(@as(usize, 2), sv.sessions.items.len);
    try run(conn, "SELECT 1");
    conn.close();
    try testing.expect(sv.sessions.items[0].closed);
    b.release();
}

test "query: the rows hold the connection; deinit releases it" {
    const io = testing.io;
    var sv: Server = .{ .gpa = testing.allocator };
    defer sv.deinit();
    const cfg = configFor(&sv);
    const p = try pgpool.init(testing.allocator, io, &cfg, quiet);
    defer p.deinit();
    var rows = try pgpool.query(p, "UPDATE t SET n = 1", .{}, .{});
    try testing.expectEqual(@as(u32, 1), p.stats().in_use);
    try testing.expect(try rows.next() == null);
    try testing.expectEqualStrings("UPDATE 1", rows.rows.complete().?.tag());
    rows.deinit();
    const s = p.stats();
    try testing.expectEqual(@as(u32, 0), s.in_use);
    try testing.expectEqual(@as(u32, 1), s.idle);
    // A refused statement: the connection goes back all the same.
    sv.sessions.items[0].dead = true;
    if (pgpool.query(p, "UPDATE t SET n = 2", .{}, .{})) |r| {
        var rr = r;
        rr.deinit();
        return error.TestUnexpectedResult;
    } else |_| {}
    try testing.expectEqual(@as(u32, 0), p.stats().in_use);
}
